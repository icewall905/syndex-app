#!/usr/bin/env python3
"""Install and update the Linux Reporting Client from its configured Syndex hub."""
import argparse
import fcntl
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import tarfile
import tempfile
import urllib.request
from urllib.parse import urlsplit


CONFIG = Path("/etc/syndex-resource-probe")
METRICS = CONFIG / "metrics.json"
POLICY = CONFIG / "updates.json"
UPDATER = Path("/usr/local/sbin/syndex-agent-update")
SYSTEMD = Path("/etc/systemd/system")
UPDATE_UNITS = ("syndex-agent-update.service", "syndex-agent-update.timer")
FILES = (
    "tools/install_resource_probe.sh",
    "tools/resource_probe.py",
    "hub/syndex_reporting.py",
    "tools/systemd/syndex-resource-probe.service",
    "tools/systemd/syndex-resource-probe.timer",
    "tools/syndex_agent.py",
    *(f"tools/systemd/{unit}" for unit in UPDATE_UNITS),
)
SHA256 = re.compile(r"[0-9a-f]{64}")
AGENT_ID = re.compile(r"[a-z0-9][a-z0-9_.-]{0,62}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
CODE = re.compile(r"(device-[a-f0-9]{24})\.[0-9]{10}\.[a-f0-9]{64}")
MAX_DOWNLOAD = 2 * 1024 * 1024
MAX_ARCHIVE = 8 * 1024 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def https_origin(value):
    url = urlsplit(value)
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.path not in ("", "/") or url.query or url.fragment
            or not re.fullmatch(r"[a-zA-Z0-9.-]+(?::[0-9]{1,5})?", url.netloc)
            or any(char.isspace() for char in value) or url.port == 0):
        raise ValueError("A Syndex HTTPS origin is required.")
    return value.rstrip("/")


def download(origin, path, limit):
    with urllib.request.build_opener(NoRedirect()).open(origin + path, timeout=30) as reply:
        body = reply.read(limit + 1)
    if len(body) > limit:
        raise ValueError("The hub's Reporting Client download exceeds its size limit.")
    return body


def available_release(origin):
    manifest = json.loads(download(origin, "/reporting-client/manifest.json", 4096))
    digest = manifest.get("sha256") if isinstance(manifest, dict) else None
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise ValueError("The hub did not publish a valid Reporting Client release manifest.")
    return digest


def unpack_release(package, digest, stage):
    if hashlib.sha256(package).hexdigest() != digest:
        raise ValueError("The Reporting Client release checksum did not match.")
    with gzip.GzipFile(fileobj=io.BytesIO(package)) as compressed:
        data = compressed.read(MAX_ARCHIVE + 1)
    if len(data) > MAX_ARCHIVE:
        raise ValueError("The Reporting Client archive exceeds its size limit.")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        members = archive.getmembers()
        if (len(members) != len(FILES) or {m.name for m in members} != set(FILES)
                or any(not member.isfile() or not member.size for member in members)):
            raise ValueError("The Reporting Client archive contains unexpected files.")
        for member in members:
            path = stage / member.name
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source, path.open("wb") as target:
                shutil.copyfileobj(source, target)


def private_json(path, *, root_owned=True):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd) as file:
        info = os.fstat(file.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077
                or (root_owned and info.st_uid != 0) or info.st_size > 8192):
            raise ValueError("Enrollment and update files must be private regular files.")
        value = json.load(file)
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object in the client configuration.")
    return value


def redeem_enrollment(origin, code):
    match = CODE.fullmatch(code)
    if not match:
        raise ValueError("Use a fresh enrollment command from Settings → Reporting Client.")
    agent = match[1]
    CONFIG.mkdir(mode=0o700, exist_ok=True)
    pending = CONFIG / "pending-enrollment.json"
    data = private_json(pending) if pending.exists() else {}
    if data.get("agent") != agent or data.get("url") != origin or not TOKEN.fullmatch(data.get("token", "")):
        data = {"agent": agent, "url": origin, "token": secrets.token_urlsafe(32)}
        write_file(pending, json.dumps(data).encode(), 0o600)
    payload = json.dumps({"code": code, "token_hash": hashlib.sha256(data["token"].encode()).hexdigest()}).encode()
    request = urllib.request.Request(origin + "/api/reporting/enrollment", data=payload,
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as reply:
            result = json.loads(reply.read(1024))
    except urllib.error.HTTPError as error:
        if error.code in (400, 403, 409):
            raise ValueError("The enrollment code was rejected. Generate a new command in Settings.") from None
        raise
    if not isinstance(result, dict) or result.get("agent") != agent:
        raise ValueError("The hub returned an unexpected enrollment result.")
    pending.replace(METRICS)


def enrollment(origin, config, code=None):
    if code and not (METRICS.exists() or METRICS.is_symlink()):
        redeem_enrollment(origin, code)
    if METRICS.exists() or METRICS.is_symlink():
        existing = True
        data = private_json(METRICS)
    else:
        existing = False
        if not config:
            raise ValueError("Generate an install command under Settings → Reporting Client or provide an enrollment with --config.")
        data = private_json(Path(config), root_owned=False)
    agent, url, token = (data.get(key) for key in ("agent", "url", "token"))
    if (not isinstance(agent, str) or not AGENT_ID.fullmatch(agent)
            or not isinstance(url, str) or https_origin(url) != origin
            or not isinstance(token, str) or not TOKEN.fullmatch(token)):
        raise ValueError("The enrollment file must belong to this Syndex hub.")
    return agent, None if existing else data


def write_file(path, data, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
    try:
        temporary.write_bytes(data)
        temporary.chmod(mode)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def systemctl(*args):
    subprocess.run(["systemctl", *args], check=True, timeout=120)


def apply_release(origin, digest, agent, credentials, *, update):
    package = download(origin, f"/reporting-client/{digest}.tar.gz", MAX_DOWNLOAD)
    with tempfile.TemporaryDirectory(prefix="syndex-agent-") as directory:
        stage = Path(directory)
        unpack_release(package, digest, stage)
        command = ["bash", str(stage / "tools/install_resource_probe.sh")]
        if credentials is not None:
            config = stage / "enrollment.json"
            write_file(config, json.dumps(credentials).encode(), 0o600)
            command.extend(["--config", str(config)])
        command.extend(["--managed", "update" if update else "both", agent, "--self-managed"])
        applied = subprocess.run(command, timeout=240, check=False)
        if applied.returncode == 20:
            if update:
                print("Reporting Client is paused or missing. Release was left pending.")
                return
            raise ValueError("The installed Reporting Client is paused. Start its timer before reinstalling.")
        applied.check_returncode()
        write_file(UPDATER, (stage / "tools/syndex_agent.py").read_bytes(), 0o755)
        for unit in UPDATE_UNITS:
            write_file(SYSTEMD / unit, (stage / "tools/systemd" / unit).read_bytes(), 0o644)
        systemctl("daemon-reload")
        write_file(POLICY, json.dumps({"origin": origin, "sha256": digest}).encode(), 0o600)
        if not update:
            systemctl("enable", "--now", UPDATE_UNITS[1])
        print("Syndex Reporting Client is current. Daily update checks are configured.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--origin", help="configured Syndex HTTPS origin for initial installation")
    operation.add_argument("--update", action="store_true", help="check the installed client's update origin")
    enrollment_options = parser.add_mutually_exclusive_group()
    enrollment_options.add_argument("--config", type=Path, help="private device enrollment JSON")
    enrollment_options.add_argument("--enrollment-code", help="one-time enrollment from Syndex Settings")
    args = parser.parse_args(argv)
    if os.geteuid() != 0 or os.uname().sysname != "Linux" or not Path("/run/systemd/system").is_dir():
        parser.exit(1, "Run this installer as root on Linux with systemd. Proxmox VE is detected by the client.\n")
    if args.update and (args.config or args.enrollment_code):
        parser.error("Enrollment options are only used for installation")
    try:
        with open("/run/lock/syndex-agent-update.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if CONFIG.exists() or CONFIG.is_symlink():
                info = CONFIG.lstat()
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                    raise ValueError("The client configuration directory must be protected and owned by root.")
            policy = private_json(POLICY) if args.update else {}
            origin = https_origin(policy["origin"] if args.update else args.origin)
            digest = available_release(origin)
            if args.update and digest == policy.get("sha256"):
                print("Syndex Reporting Client is current.")
                return
            agent, credentials = enrollment(origin, args.config, args.enrollment_code)
            apply_release(origin, digest, agent, credentials, update=args.update)
    except urllib.error.URLError:
        parser.exit(1, "Could not reach the Reporting Client release on this hub over HTTPS.\n")
    except (OSError, KeyError, TypeError, json.JSONDecodeError, tarfile.TarError, subprocess.SubprocessError):
        parser.exit(1, "Reporting Client installation or update failed. Check the systemd journal.\n")
    except ValueError as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
