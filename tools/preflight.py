#!/usr/bin/env python3
"""Check a private Syndex configuration before installation without contacting the lab."""
import argparse
import ipaddress
import json
from pathlib import Path
import os
import re
import shutil
import subprocess
import tomllib
from urllib.parse import urlsplit


def result(name, passed, guidance):
    return {"check": name, "status": "pass" if passed else "fail",
            "guidance": "" if passed else guidance}


def origins(site):
    for key in ("hub_url", "status_url"):
        value = site.get(key, "")
        if not isinstance(value, str):
            return False
        try:
            url = urlsplit(value)
            if (url.scheme not in {"https", "http"} or not url.hostname or url.username
                    or url.password or url.query or url.fragment or url.path not in {"", "/"}):
                return False
            if url.port is not None and not 1 <= url.port <= 65535:
                return False
        except ValueError:
            return False
    return True


def network_scope(values):
    if not isinstance(values, list) or not values:
        return False
    try:
        nets = [ipaddress.ip_network(value) for value in values if isinstance(value, str)]
        return len(nets) == len(values) and all(net.prefixlen > 0 for net in nets)
    except ValueError:
        return False


def compose_worker(values):
    try:
        subnet = ipaddress.IPv4Network(values["SYNDEX_COMPOSE_SUBNET"])
        dynamic = ipaddress.IPv4Network(values["SYNDEX_COMPOSE_DYNAMIC_RANGE"])
        worker = ipaddress.IPv4Address(values["SYNDEX_COMPOSE_WORKER_IP"])
    except (KeyError, ValueError):
        return False
    return (dynamic.subnet_of(subnet) and worker in subnet and worker not in dynamic
            and worker not in {subnet.network_address, subnet.broadcast_address, subnet.network_address + 1})


def available(*command):
    if not shutil.which(command[0]):
        return False
    try:
        return subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=5, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def env_file(path):
    if not path.is_file():
        return {}
    values = {}
    for line in path.read_text().splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() and not key.lstrip().startswith("#"):
            values[key.strip()] = value.strip().strip("'\"")
    return values


def run(root, config, mode):
    try:
        with config.open("rb") as handle:
            data = tomllib.load(handle)
    except (OSError, ValueError):
        return [result("Private configuration", False, "Copy site.example to site and fix the TOML syntax.")]
    get = lambda key: data.get(key, {}) if isinstance(data.get(key), dict) else {}
    site, hub, db = (get(key) for key in ("site", "hub", "db"))
    port = hub.get("port")
    ignore = root / ".gitignore"
    if (root / ".git").exists():
        private = shutil.which("git") and subprocess.run(
            ["git", "check-ignore", "--no-index", "--", str(config)],
            cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ).returncode == 0
    else:
        private = ignore.exists() and config.resolve().is_relative_to((root / "site").resolve())
    checks = [
        result("Private configuration", private, "Place installation configuration in an ignored path."),
        result("Operator name", isinstance(site.get("owner"), str) and bool(site["owner"].strip()),
               "Set site.owner to the person or team who handles approvals."),
        result("Dashboard and status origins", origins(site),
               "Set bare HTTP(S) origins in site.hub_url and site.status_url."),
        result("Network scope", network_scope(site.get("networks")),
               "Set site.networks to explicit CIDR ranges. Default routes are too broad."),
        result("Hub port", type(port) is int and (port == 9457 if mode == "compose" else 1 <= port <= 65535),
               "Use hub.port = 9457 with Compose and change HUB_PORT for the published port."
               if mode == "compose" else "Set hub.port to an integer between 1 and 65535."),
        result("Database name", isinstance(db.get("name"), str)
               and bool(re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]{0,62}", db["name"])),
               "Use a SQL identifier of up to 63 characters in db.name."),
    ]
    if mode == "compose":
        example = env_file(root / "deploy/.env.example")
        private_env = env_file(root / "deploy/.env")
        secrets = ("POSTGRES_PASSWORD", "SEARXNG_SECRET", "LAB_TOKEN", "WAZUH_AGENT_TOKEN", "DASHBOARD_PASSWORD")
        values = {**example, **private_env, **os.environ}
        checks.extend((
            result("Docker Compose", available("docker", "compose", "version"), "Install Docker and the Compose plugin."),
            result("Docker daemon access", available("docker", "info"), "Start Docker and check your account's access."),
            result("Worker IP reservation", compose_worker(values),
                   "Keep the static worker IP inside the subnet, away from the gateway and dynamic pool."),
            result("Compose credentials", not private_env or all(values.get(key) for key in secrets),
                   "Complete the required values in deploy/.env. A first run can generate them."),
        ))
    else:
        checks.append(result("OpenSSH client", bool(shutil.which("ssh")), "Install the OpenSSH client."))
        for key in ("hub", "db", "worker"):
            target = get(key).get("ssh")
            checks.append(result(f"{key.title()} SSH target", isinstance(target, str)
                                 and bool(re.fullmatch(r"[A-Za-z0-9_.-]+@[A-Za-z0-9_.:-]+", target)),
                                 f"Set {key}.ssh to a user@host target."))
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("compose", "split"), default="compose")
    parser.add_argument("--config", type=Path, help="Defaults to site/syndex.toml in this checkout.")
    parser.add_argument("--json", action="store_true", help="Emit structured results without config values.")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    config = args.config.absolute() if args.config else root / "site/syndex.toml"
    checks = run(root, config, args.mode)
    if args.json:
        print(json.dumps(checks))
    else:
        for check in checks:
            print(f"{check['status'].upper():4} {check['check']}")
            if check["guidance"]:
                print(f"     {check['guidance']}")
    return int(any(check["status"] == "fail" for check in checks))


if __name__ == "__main__":
    raise SystemExit(main())
