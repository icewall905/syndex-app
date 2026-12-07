#!/usr/bin/env python3
"""Reconcile an operator-enrolled Reporting Client fleet against a staged release."""
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import time
import urllib.request
from urllib.parse import urlsplit

from siteconf import get


PRIVATE = Path("/etc/syndex-scout-reporting")
RELEASE_FILES = (
    "tools/install_resource_probe.sh",
    "tools/resource_probe.py",
    "hub/syndex_reporting.py",
    "tools/systemd/syndex-resource-probe.service",
    "tools/systemd/syndex-resource-probe.timer",
)
AGENT_ID = re.compile(r"[a-z0-9][a-z0-9_.-]{0,62}")
HOST_KEY = re.compile(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}")
MODES = {(True, False): "install", (False, True): "update", (True, True): "both"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def trusted_file(path, *, secret=False):
    info = path.lstat()
    if path.is_symlink() or not path.is_file() or info.st_uid != 0 or info.st_mode & (0o077 if secret else 0o022):
        raise ValueError(f"{path.name} must be a root-owned regular file with restricted permissions")
    return path


def observations(url, token):
    origin = urlsplit(url)
    if (origin.scheme != "https" or not origin.hostname or origin.username is not None
            or origin.path not in ("", "/") or origin.query or origin.fragment):
        raise ValueError("Configure an HTTPS Syndex hub origin")
    request = urllib.request.Request(
        url.rstrip("/") + "/api/lab/view?view=scout_reporting&fresh=1",
        headers={"Authorization": "Bearer " + token},
    )
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as reply:
        body = json.loads(reply.read(1_048_577))
    if (not isinstance(body, dict) or type(body.get("install")) is not bool
            or type(body.get("update")) is not bool or not isinstance(body.get("addresses"), list)
            or any(not isinstance(addr, str) for addr in body["addresses"])):
        raise ValueError("Syndex did not return valid Scout Reporting Client settings")
    return body


def enrolled_hosts(hosts, networks, protected):
    targets = {}
    agents = set()
    for addr, host in hosts.items():
        ip = ipaddress.IPv4Address(addr)
        agent, key = host["agent"], host["host_key"]
        if (addr in protected or not any(ip in net and ip not in (net.network_address, net.broadcast_address)
                                        for net in networks)
                or not AGENT_ID.fullmatch(agent) or agent in agents or not HOST_KEY.fullmatch(key)):
            raise ValueError(f"Invalid managed client enrollment for {addr}")
        targets[addr] = (agent, key)
        agents.add(agent)
    return targets


def stage_release(source, destination):
    # Resolve a release switch once, then use a private copy for all hosts in the batch.
    source = source.resolve(strict=True)
    if not source.is_relative_to(PRIVATE / "releases"):
        raise ValueError("The approved release must be under the worker's release directory")
    digest = hashlib.sha256()
    for name in RELEASE_FILES:
        path = source / name
        if path.resolve(strict=True) != path:
            raise ValueError("The approved release must contain regular files")
        for parent in path.parents:
            info = parent.stat()
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError("The approved release needs root-owned directories")
        data = trusted_file(path).read_bytes()
        digest.update(hashlib.sha256(data).digest())
        output = destination / name
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(data)
    return digest.hexdigest()


def install(stage, target, agent, key, mode, private):
    known_hosts = stage / "known_hosts"
    known_hosts.write_text(f"{target} {key}\n")
    ssh_config = stage / "ssh_config"
    ssh_config.write_text(
        f"Host {target}\n"
        f"  UserKnownHostsFile {known_hosts}\n"
        "  GlobalKnownHostsFile /dev/null\n"
        "  HostKeyAlgorithms ssh-ed25519\n"
        "  UpdateHostKeys no\n"
        "  IdentitiesOnly yes\n"
        "  IdentityAgent none\n"
        "  ClearAllForwardings yes\n"
        f"  IdentityFile {trusted_file(private / 'ssh-key', secret=True)}\n"
    )
    command = ["/bin/bash", str(stage / RELEASE_FILES[0])]
    config = private / f"{agent}.metrics.json"
    if mode != "update" and config.exists():
        command.extend(["--config", str(trusted_file(config, secret=True))])
    command.extend(["--managed", mode, agent, "--ssh", f"root@{target}"])
    with subprocess.Popen(
        command, env={**os.environ, "SYNDEX_PROBE_SSH_CONFIG": str(ssh_config)},
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
    ) as process:
        try:
            return process.wait(timeout=80)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            raise


def reconcile(targets, status, state, state_file, private):
    mode = MODES.get((status["install"], status["update"]))
    if not mode:
        return
    with tempfile.TemporaryDirectory(prefix="scout-reporting-") as directory:
        stage = Path(directory)
        release = stage_release(private / "release", stage)
        now = time.time()
        observed = set(status["addresses"])
        attempted = 0
        for target, (agent, key) in targets.items():
            fingerprint = hashlib.sha256(f"{release}:{agent}:{key}".encode()).hexdigest()
            previous = state.get(target, {})
            retrying = previous.get("attempt") == [fingerprint, mode] and previous.get("retry_at", 0) > now
            if target not in observed or previous.get("applied") == fingerprint or retrying:
                continue
            try:
                code = install(stage, target, agent, key, mode, private)
            except (OSError, ValueError, subprocess.SubprocessError):
                code = 1
            if code == 0:
                state[target] = {"applied": fingerprint}
                print(f"{agent}: release applied", flush=True)
            else:
                state[target] = {"attempt": [fingerprint, mode], "retry_at": now + (3600 if code == 20 else 600)}
                status_text = "client state outside enabled actions" if code == 20 else "installation or update failed"
                print(f"{agent}: {status_text}", flush=True)
            temporary = state_file.with_suffix(".tmp")
            temporary.write_text(json.dumps(state))
            temporary.replace(state_file)
            attempted += 1
            if attempted == 4:
                break


def main():
    private = PRIVATE
    state_file = Path(os.environ["STATE_DIRECTORY"]) / "state.json"
    targets = enrolled_hosts(
        get("metrics.scout_reporting", {}),
        [ipaddress.ip_network(net) for net in get("site.networks", [])],
        set(get("ssh.protected_hosts", [])) | set(get("ssh.root_hosts", {})),
    )
    if not targets:
        return
    info = private.lstat()
    if private.is_symlink() or not private.is_dir() or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("The Scout Reporting Client worker needs a root-only configuration directory")
    with state_file.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = json.loads(state_file.read_text()) if state_file.exists() else {}
        token = trusted_file(private / "api-token", secret=True).read_text().strip()
        reconcile(targets, observations(get("site.hub_url", ""), token), state, state_file, private)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise SystemExit(f"Scout Reporting Client worker stopped ({type(error).__name__})") from None
