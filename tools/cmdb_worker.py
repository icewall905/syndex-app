#!/usr/bin/env python3
"""Run queued discovery jobs (one, or --drain N) or a pass of health checks.
Health runs the typed checks from site/health/checks (tools/health_engine.py; due ones, or --all) plus the legacy TCP
check of every CMDB item with a port and no typed check. Container/systemd checks and the Sablier asleep test read
real state over read-only SSH (syndex-ro, see RO_KEY)."""
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
if __name__ == "__main__" and not __import__("os").environ.get("SYNDEX_RENDERED") and __import__("os").path.exists(__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "site", "values.tsv")):
    __import__("os").execv(__import__("sys").executable, [__import__("sys").executable, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "tools", "sitevals.py"), "run", __import__("os").path.abspath(__file__), *__import__("sys").argv[1:]])

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
import sys
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import health_engine  # noqa: E402
from collect_inventory import patch_state, proxmox, services  # noqa: E402
from siteconf import get, lab_base  # noqa: E402


NETWORKS = tuple(map(ipaddress.ip_network, get("site.networks")))
# Traefik API: its sablier-* middlewares list the containers Sablier stops when idle and starts on demand
TRAEFIK_API = os.environ.get("TRAEFIK_API") or get("traefik.api")
# Read-only SSH to docker hosts (tools/ro_probe.sh). The key is a forced command, /usr/local/sbin/syndex-ro, so
# this worker can run exactly these and nothing else (anything else exits 64):
#   help                 list the commands
#   containers           every container: name, state, sablier.enable, sablier.group
#   state NAME [NAME..]  up to 40 containers: name, status, exit code, finished at, OOM-killed, restarting[, health (v2)]
#   unit NAME [NAME..]   (v2) up to 40 systemd units: name, ActiveState, SubState, Result
# The health pass uses `state` once per Sablier host to tell a Sablier stop from a crash.
RO_KEY = os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", "/etc/agents-cmdb"), "ro_key")
RO_KNOWN = os.path.join(os.environ.get("STATE_DIRECTORY", "/var/lib/agents-cmdb"), "known_hosts")
QUIET_EXIT = {0, 137, 143}  # docker stop: clean exit, SIGKILL after timeout, SIGTERM


def target(value):
    ip = ipaddress.ip_address(value)
    if not any(ip in network and ip not in (network.network_address, network.broadcast_address) for network in NETWORKS):
        raise ValueError("address outside the configured homelab networks")
    return str(ip)


def health_target(value):
    """TCP health checks may also point at public internet addresses (external servers); discovery stays lab-only."""
    ip = ipaddress.ip_address(value)
    if ip.version == 4 and ip.is_global:
        return str(ip)
    return target(value)


def call(base, token, path, body=None):
    payload = None if body is None else json.dumps(body, separators=(",", ":")).encode()
    request = Request(base + path, data=payload, headers={"X-Lab-Token": token, "Content-Type": "application/json"})
    with urlopen(request, timeout=15) as response:
        result = json.load(response)
    if result.get("error") or result.get("ok") is False:
        raise RuntimeError(result.get("error", "CMDB request failed"))
    return result


def discover(action, jump):
    job = action({"action": "cmdb_claim"})["job"]
    if not job:
        print("No discovery jobs queued")
        return False
    try:
        return collect(action, jump, job)
    except Exception as error:
        # close the job as failed so the drain timer does not reclaim it every lease
        action({"action": "cmdb_finish", "job_id": job["job_id"], "lease": job["lease"], "services": [],
                "more": False, "failed": True, "note": f"worker error: {str(error)[:300]}"})
        raise


def collect(action, jump, job):
    evidence = services(jump, target(job["target"]))
    records = [{**row, "state": row["status"]} for row in evidence["services"]]
    batch = []
    batches = []
    for row in records:
        if len(batch) == 25 or (batch and len(json.dumps(batch + [row]).encode()) > 5800):
            batches.append(batch)
            batch = []
        batch.append(row)
    batches.append(batch)
    guests = []
    if job.get("inspect_proxmox"):
        _, report = proxmox(jump, target(job["target"]))
        if report:
            node, _, rows = report
            guests = [
                {"node": node, "vmid": row["vmid"], "kind": row["type"],
                 "name": (row.get("name") or f"Guest {row['vmid']}")[:160], "status": row.get("status", "unknown")}
                for row in rows if row.get("node") == node and row.get("type") in {"lxc", "qemu"}
            ]
        evidence["checks"]["proxmox"] = "ok" if report else "unavailable"
        evidence["ok"] = evidence["ok"] or report is not None
    for index, batch in enumerate(batches):
        port = None
        for row in batch:
            if row["kind"] != "docker" or row["state"] != "running" or row["name"].lower() != (job.get("subject") or "").lower():
                continue
            published = set(re.findall(r"0\.0\.0\.0:(\d{1,5})->\d{1,5}/tcp", row.get("ports", "")))
            if len(published) == 1:
                candidate = int(published.pop())
                if 1 <= candidate <= 65535:
                    try:
                        with socket.create_connection((target(job["target"]), candidate), timeout=3):
                            port = candidate
                    except OSError:
                        pass
        action({
            "action": "cmdb_finish", "job_id": job["job_id"], "lease": job["lease"],
            "services": batch, "verified_port": port, "more": bool(guests) or index + 1 < len(batches), "failed": not evidence["ok"],
            "checked": [k for k, v in evidence["checks"].items() if v in ("ok", "not-installed")],
            "note": f"{len(records)} services observed. " + ", ".join(f"{k}: {v}" for k, v in evidence["checks"].items()),
        })
    for offset in range(0, len(guests), 25):
        action({
            "action": "cmdb_finish", "job_id": job["job_id"], "lease": job["lease"],
            "services": [], "guests": guests[offset:offset + 25], "more": offset + 25 < len(guests),
            "failed": False, "note": f"{len(records)} services and {len(guests)} local guests observed",
            "checked": [k for k, v in evidence["checks"].items() if v in ("ok", "not-installed")],
        })
    print(f"Discovery {job['job_id']}: {len(records)} services observed on {job['target']}")
    return True


def sweep(action, view, jump, workers=6):
    """Queue a discovery job for every primary server that answers on SSH, then drain them in parallel.
    Addresses listed as another server's alias (its second NIC) are skipped so services are not doubled."""
    hosts = primary_servers(view)
    with ThreadPoolExecutor(max_workers=32) as pool:
        alive = [h for h, ok in zip(hosts, pool.map(lambda h: reachable(h, 22), hosts)) if ok]
    for host in alive:
        action({"action": "cmdb_discover", "entity": f"server:{host}", "target": host, "message": "daily sweep"})
    print(f"Sweep: {len(alive)} of {len(hosts)} primary servers answer on SSH, queued")
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda _: drain(action, jump, len(alive)), range(workers)))
    ok = all(results)
    for extra in (lambda: patches(action, jump, alive), lambda: certs(action)):
        try:   # a failing patch/cert collection must not hide the discovery result, and vice versa
            ok = extra() and ok
        except Exception as error:  # noqa: BLE001
            print(f"Sweep extra failed: {error}")
            ok = False
    return ok


def patches(action, jump, hosts, workers=8):
    """Pending updates, reboot flag and kernel per host (read-only apt-get -s), stored by patch_status."""
    with ThreadPoolExecutor(max_workers=workers) as pool:
        rows = list(pool.map(lambda h: patch_state(jump, h), hosts))
    for i in range(0, len(rows), 10):
        action({"action": "patch_status", "hosts": rows[i:i + 10]})
    good = [r for r in rows if r["ok"]]
    print(f"Patches: {len(good)} of {len(rows)} hosts read, {sum(1 for r in good if r['security'])} with security updates, "
          f"{sum(1 for r in good if r['reboot_required'] or r['kernel_pending'])} need a reboot")
    for r in rows:
        if not r["ok"]:
            print(f"  {r['host']}: {r.get('error')}")
    return True


def cert_probe(hostname, traefik, timeout=8, *, verify=True):
    """Certificate Traefik serves for this SNI name: expiry, issuer, whether it verifies for the name."""
    out = {"hostname": hostname, "traefik": traefik}
    raw_ctx = ssl.create_default_context()
    raw_ctx.check_hostname, raw_ctx.verify_mode = False, ssl.CERT_NONE
    try:
        with socket.create_connection((traefik, 443), timeout=timeout) as raw, raw_ctx.wrap_socket(raw, server_hostname=hostname) as s:
            cert = health_engine._decode_der(s.getpeercert(binary_form=True))
    except (OSError, ssl.SSLError) as error:
        return {**out, "error": f"TLS handshake failed: {error}"[:300]}
    out["not_after"] = int(ssl.cert_time_to_seconds(cert["notAfter"]))
    out["issuer"] = dict(x[0] for x in cert.get("issuer", ())).get("organizationName") or dict(x[0] for x in cert.get("issuer", ())).get("commonName", "?")
    out["subject"] = ",".join(v for k, v in cert.get("subjectAltName", ()) if k == "DNS")[:200]
    if not verify:
        return out
    try:
        with socket.create_connection((traefik, 443), timeout=timeout) as raw, \
                ssl.create_default_context().wrap_socket(raw, server_hostname=hostname):
            out["verified"] = True
    except ssl.SSLCertVerificationError as error:
        out["verified"], out["error"] = False, f"not trusted for {hostname}: {error.verify_message}"[:300]
    except (OSError, ssl.SSLError) as error:
        out["verified"], out["error"] = None, f"verify handshake failed: {error}"[:300]
    return out


# Literal hostnames from v3 rules and multi-argument Host matchers in legacy rules.
HOST_MATCHER = re.compile(r'\bHost\(\s*((?:`[^`]+`|"[^"]+")(?:\s*,\s*(?:`[^`]+`|"[^"]+"))*)\s*\)')
DNS_NAME = re.compile(r'(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*')


def tls_router_hosts(api):
    """One SNI probe per literal hostname, independent of CMDB backend discovery."""
    hosts = {}
    uncovered = []
    page = 1
    while page:
        with urlopen(f"{api.rstrip('/')}/api/http/routers?per_page=1000&page={page}", timeout=10) as response:
            routers = json.load(response)
            next_page = int(response.headers.get("X-Next-Page", 0))
        if not isinstance(routers, list) or (next_page and next_page < page):
            raise ValueError("invalid Traefik router inventory")
        for router in routers:
            if router.get("status") != "enabled" or router.get("tls") is None:
                continue
            name = router["name"]
            rule = router.get("rule", "")
            names = {
                host.lower()
                for args in HOST_MATCHER.findall(rule)
                for host in re.findall(r'[`"]([^`"]+)[`"]', args)
                if DNS_NAME.fullmatch(host.lower())
            }
            if not names or "HostRegexp(" in rule:
                uncovered.append(name)
            for host in names:
                hosts.setdefault(host, name)
        # On the last page Traefik can return the current page as X-Next-Page.
        page = next_page if next_page > page else 0
    return hosts, uncovered


def certs(action, workers=16, *, dry_run=False):
    """Probe the certificates served by the configured Traefik API instance on port 443."""
    if not TRAEFIK_API:
        print("Certs: no Traefik API configured")
        return True
    instance = next((i["address"] for i in get("traefik.instances", []) if i.get("role") == "internal"), None)
    traefik = target(instance or urlsplit(TRAEFIK_API).hostname)
    hosts, uncovered = tls_router_hosts(TRAEFIK_API)
    if uncovered:
        print("Certs: no finite hostname coverage for routers " + ", ".join(sorted(uncovered)))
    if not hosts:
        print("Certs: no TLS router hostnames found")
        return False

    def probe(item):
        host, router = item
        verify = health_engine.certificate_requires_trust(host)
        return {**cert_probe(host, traefik, verify=verify), "router": router}

    started = int(time.time()) - 1
    with ThreadPoolExecutor(max_workers=workers) as pool:
        rows = list(pool.map(probe, sorted(hosts.items())))
    if not dry_run:
        for i in range(0, len(rows), 50):
            last = i + 50 >= len(rows)
            action({"action": "patch_tls", "certs": rows[i:i + 50], "finish": last,
                    **({"started": started, "traefik": traefik} if last else {})})
    else:
        for row in rows:
            if row.get("error"):
                print(f"  {row['hostname']}: {row['error']}")
    now = time.time()
    soon = sorted((r for r in rows if r.get("not_after")), key=lambda r: r["not_after"])
    print(f"Certs: {len(rows)} hostnames, {sum(1 for r in rows if r.get('error'))} with errors"
          + (f", soonest {soon[0]['hostname']} in {(soon[0]['not_after'] - now) / 86400:.0f} days" if soon else ""))
    return True


def primary_servers(view):
    """Every inventory server address in the lab networks, minus addresses that are another server's alias."""
    servers = view("inventory")["servers"]
    aliases = {a for row in servers for a in row.get("aliases") or [] if a != row["host"]}
    hosts = []
    for row in servers:
        try:
            hosts.append(target(row["host"]))
        except ValueError:
            continue
    return sorted({h for h in hosts if h not in aliases}, key=ipaddress.ip_address)


def drain(action, jump, limit):
    """Claim and finish jobs until the queue is empty or `limit` jobs ran. One bad job does not stop the rest."""
    done = failed = 0
    while done + failed < limit:
        try:
            if not discover(action, jump):
                break
            done += 1
        except Exception as error:  # noqa: BLE001 - lease expires and the job is reclaimed later
            failed += 1
            print(f"Discovery job failed: {error}")
    print(f"Drained {done} job(s), {failed} failed")
    return failed == 0


def sablier_map(api=TRAEFIK_API):
    """{docker host: {"names": {container: middleware}, "groups": {group: middleware}, "sablier": (host, port)}}
    from Traefik's enabled sablier middlewares. Empty when Traefik does not answer: checks then work as before."""
    try:
        with urlopen(api.rstrip("/") + "/api/http/middlewares?per_page=1000", timeout=5) as response:
            middlewares = json.load(response)
    except (OSError, ValueError):
        return {}
    out = {}
    for m in middlewares:
        cfg = (m.get("plugin") or {}).get("sablier")
        url = urlsplit(str((cfg or {}).get("sablierUrl") or ""))
        if not cfg or m.get("status") != "enabled" or not url.hostname:
            continue
        name = str(m.get("name", "")).split("@")[0]
        entry = out.setdefault(url.hostname, {"names": {}, "groups": {}, "sablier": (url.hostname, url.port or 10000)})
        for container in str(cfg.get("names") or "").split(","):
            if container.strip():
                entry["names"][container.strip().lower()] = name
        if cfg.get("group"):
            entry["groups"][str(cfg["group"]).lower()] = name
    return out


def on_demand(sablier, key, host):
    """Middleware name when this service's container is one Sablier manages, else None."""
    entry = sablier.get(host)
    if not entry or not key.startswith("service:"):
        return None
    container = key.split(":", 2)[2].lower()
    if container in entry["names"]:
        return entry["names"][container]
    # group middlewares (label sablier.group): containers named after the group, e.g. vscode, vscode-1
    return next((mw for group, mw in entry["groups"].items() if re.fullmatch(re.escape(group) + r"([-_].+)?", container)), None)


def reachable(host, port):
    try:
        with socket.create_connection((host, port), timeout=3):
            return True
    except OSError:
        return False


def ro(host, *words):
    """Run one syndex-ro command on host (see RO_KEY above). Returns stdout; raises RuntimeError on any failure."""
    cmd = ["ssh", "-i", RO_KEY, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=5",
           "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={RO_KNOWN}", "-o", "LogLevel=ERROR",
           f"syndexro@{host}", " ".join(words)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError(str(error)) from error
    if r.returncode and not (r.returncode == 1 and "No such" in r.stderr):  # 1 + No such: unknown names, rest printed
        lines = (r.stderr or r.stdout).strip().splitlines()
        raise RuntimeError(lines[-1] if lines else f"ssh exit {r.returncode}")
    return r.stdout


def container_states(host, names):
    """{name: {status, exit, finished, oom, restarting}} via `syndex-ro state`, max 40 names per call."""
    out = {}
    for i in range(0, len(names), 40):
        for line in ro(host, "state", *names[i:i + 40]).splitlines():
            f = line.split("\t")
            if len(f) >= 6:   # v2 adds a 7th column (Docker health)
                out[f[0].lstrip("/").lower()] = {"status": f[1], "exit": int(f[2] or 0), "finished": f[3][:19].replace("T", " "),
                                                 "oom": f[4] == "true", "restarting": f[5] == "true"}
    return out


def judge(st, port, mw):
    """(status, detail) for a closed port from the container's real state."""
    if st is None:
        return "down", "TCP connection failed and no container of that name exists on the host"
    if st["restarting"]:
        return "down", f"Container is restarting in a loop (last exit {st['exit']})"
    if st["status"] in ("running", "paused"):
        return "down", f"Container is {st['status']} but port {port} does not accept connections"
    if st["oom"]:
        return "down", f"Container was killed for running out of memory at {st['finished']} UTC"
    if mw and (st["status"] == "created" or st["exit"] in QUIET_EXIT):
        return "asleep", f"Stopped by Sablier while idle ({mw}) at {st['finished']} UTC; starts on the next request through Traefik"
    return "down", f"Container {st['status']} with exit code {st['exit']} at {st['finished']} UTC"


def load_secrets():
    """KEY=value lines from the health.env credential (LoadCredential=health_env:/etc/agents-cmdb/health.env)."""
    cred = os.environ.get("CREDENTIALS_DIRECTORY")
    path = os.path.join(cred, "health_env") if cred else "/etc/agents-cmdb/health.env"
    out = {}
    try:
        with open(path) as f:
            for line in f:
                key, sep, value = line.strip().partition("=")
                if sep and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", key):
                    out[key] = value.strip().strip('"')
    except OSError:
        pass
    return out


def sablier_judge(results, sablier):
    """Failed checks of containers on Sablier hosts: ask the host what the container is doing (one SSH call per host)
    and turn a Sablier idle stop into "asleep". results rows: dict(entity, host, port, container, status, detail)."""
    alive, probe = {}, {}
    for r in results:
        if r["status"] == "down" and r["host"] in sablier and r["entity"].startswith("service:"):
            probe.setdefault(r["host"], []).append(r)
    for host, rows in probe.items():
        try:
            names = {r["container"] for r in rows}
            states = container_states(host, sorted(n for n in names if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", n)))
        except RuntimeError as error:
            states = error
        for r in rows:
            mw = on_demand(sablier, r["entity"], host)
            if not isinstance(states, RuntimeError):
                st, det = judge(states.get(r["container"].lower()), r["port"], mw)
                if st == "asleep" or r["kind"] == "tcp":   # typed http/container checks keep their own wording unless asleep
                    r["status"], r["detail"] = st, det
                continue
            if not mw:
                continue
            # no container state: fall back to "Sablier answers, so it can wake it"
            sab = sablier[host]["sablier"]
            if sab not in alive:
                alive[sab] = reachable(*sab)
            if alive[sab]:
                r["status"], r["detail"] = "asleep", f"Stopped by Sablier while idle ({mw}), probably; container state unknown ({states})"
            elif r["kind"] == "tcp":
                r["detail"] = f"TCP connection failed, and Sablier at {sab[0]}:{sab[1]} does not answer to wake it"


def batched_ro(checks):
    """One `syndex-ro state|unit` call per host and verb (40 names each) instead of one SSH per check, which tripped
    sshd MaxStartups on hosts with many checks. Returns an ro() stand-in that answers from those results."""
    want = {}
    for c in checks:
        s = c["spec"]
        verb, name = {"container": ("state", s.get("container")), "systemd": ("unit", s.get("unit"))}.get(s["kind"], (None, None))
        if verb and name:
            want.setdefault((s["host"], verb), set()).add(name)
    lines, errors = {}, {}

    def fetch(key):
        host, verb = key
        names = sorted(want[key])
        try:
            for i in range(0, len(names), 40):
                for line in ro(host, verb, *names[i:i + 40]).splitlines():
                    if line.strip():
                        lines[(host, verb, line.split("\t")[0].lstrip("/").lower())] = line
        except RuntimeError as error:
            errors[key] = error

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(fetch, want))

    def answer(host, verb, *names):
        if (host, verb) not in want:
            return ro(host, verb, *names)
        if (host, verb) in errors:
            raise errors[(host, verb)]
        return "\n".join(lines[(host, verb, n.lower())] for n in names if (host, verb, n.lower()) in lines)
    return answer


def slow_health_check(spec):
    return (spec["kind"] in ("container", "systemd", "backup")
            or spec.get("timeout", 0) > 10
            or (spec["kind"] == "http" and spec.get("method") == "POST"))


def health(action, data, only=None, dry_run=False, recovery_view=None):
    """One pass: typed checks from site/health/checks (data["checks"], due ones) and legacy TCP checks of CIs without any."""
    started = time.monotonic()
    first_recorded = first_routine_recorded = None
    secrets, failed = load_secrets(), 0
    match = (lambda key: key == only or key.startswith(only + "#") or key.split("#")[0] == only) if only else (lambda key: True)
    typed = [c for c in data.get("checks", []) if match(c["id"])]
    legacy = {k: v for k, v in data.get("legacy", {}).items() if match(k)}

    ro_prefetch = None

    def run_typed(c, use_prefetch=True):
        observed_at = datetime.now(timezone.utc).isoformat()
        spec = c["spec"]
        probe_ro = ro if os.path.exists(RO_KEY) else None
        if use_prefetch and ro_prefetch and spec["kind"] in ("container", "systemd"):
            probe_ro = ro_prefetch.result()
        bad = health_engine.validate(spec)   # app edits (health_edit) reach here without tools/health.py validate
        res = ({"status": "error", "detail": "invalid check: " + "; ".join(bad[:3])} if bad
               else health_engine.run(spec, ro=probe_ro, secrets=secrets, feeds=data.get("feeds")))
        entity = spec["entity"]
        return {"id": c["id"], "hash": c["hash"], "entity": entity, "kind": spec["kind"],
                "host": spec.get("host") or (entity.split(":")[1] if ":" in entity else ""),
                "port": spec.get("port"), "container": spec.get("container") or entity.split(":", 2)[-1],
                "observed_at": observed_at, **res}

    def run_legacy(item):
        key, settings = item
        host, port = health_target(settings["target"]), settings["port"]
        up = reachable(host, port)
        return {"entity": key, "kind": "tcp", "host": host, "port": port, "container": key.split(":", 2)[-1],
                "status": "up" if up else "down", "detail": "TCP connection accepted" if up else "TCP connection failed"}

    followups = {}

    def record_typed(results, recovering=False, routine=False):
        nonlocal failed, first_recorded, first_routine_recorded
        for r in results:
            print(f"{r['id']}: {r['status']} {r['detail'] if r['status'] != 'up' or dry_run else ''}".rstrip())
        if dry_run:
            return True
        accepted = True
        for i in range(0, len(results), 50):
            batch = [{k: r.get(k) for k in ("id", "hash", "status", "detail", "latency_ms", "observed_at")}
                     for r in results[i:i + 50]]
            try:
                out = action({"action": "health_results", "results": batch, "recovering": recovering,
                              "container_followups": not only})
                for check in out.get("container_followups", []):
                    followups[check["id"]] = check
                if out.get("recorded", len(batch) - out.get("stale", 0)):
                    elapsed = time.monotonic() - started
                    if first_recorded is None:
                        first_recorded = elapsed
                        print(f"Health first result recorded after {elapsed:.2f}s", flush=True)
                    if routine and first_routine_recorded is None:
                        first_routine_recorded = elapsed
                        print(f"Health first routine result recorded after {elapsed:.2f}s", flush=True)
                if out.get("stale"):
                    accepted = False
                    print(f"{out['stale']} result(s) refused: check changed or a newer result was recorded")
            except (RuntimeError, OSError) as error:
                accepted = False
                failed += len(batch)
                print(f"health_results batch NOT RECORDED ({error})")
        return accepted

    def run_trial(t):
        """A check correction (lab_check_fix): the old and the corrected check side by side, on fresh host data."""
        probe_ro = ro if os.path.exists(RO_KEY) else None
        out = {"id": t["id"], "hash": t["hash"]}
        for side in ("old", "new"):
            bad = health_engine.validate(t[side])
            res = ({"status": "error", "detail": "invalid check: " + "; ".join(bad[:3])} if bad
                   else health_engine.run(t[side], ro=probe_ro, secrets=secrets))
            out[side] = {"status": res["status"], "detail": res["detail"]}
        return out

    with ThreadPoolExecutor(max_workers=12) as pool, ThreadPoolExecutor(max_workers=4) as slow_pool:
        gateway = data.get("gateway") if recovery_view and not dry_run and not only else None
        if gateway:
            result = run_typed(gateway)
            if record_typed([result]) and result["status"] == "up":
                recovery = recovery_view()
                candidates = recovery.get("checks", [])
                first = list(pool.map(run_typed, candidates))
                record_typed(first, recovering=True)
                passing = [c for c, r in zip(candidates, first) if r["status"] in ("up", "degraded")]
                if passing or recovery.get("gateway_pending"):
                    time.sleep(5)
                    confirmation = run_typed(gateway)
                    if record_typed([confirmation]) and confirmation["status"] == "up":
                        record_typed(list(pool.map(run_typed, passing)), recovering=True)
                attempted = {c["id"] for c in candidates}
                typed = [c for c in typed if c["id"] not in attempted]
            typed = [c for c in typed if c["id"] != gateway["id"]]
        if os.path.exists(RO_KEY):
            ro_prefetch = slow_pool.submit(batched_ro, typed)
        sablier = sablier_map()
        scheduled = {c["id"] for c in typed}
        pending = {(slow_pool if slow_health_check(c["spec"]) else pool).submit(run_typed, c) for c in typed}
        batch, needs_sablier = [], []
        deadline = None
        while pending or followups:
            for key, check in followups.items():
                if key not in scheduled:
                    pending.add(slow_pool.submit(run_typed, check, False))
                    scheduled.add(key)
            followups.clear()
            if not pending:
                break
            timeout = None if deadline is None else max(0, deadline - time.monotonic())
            done, pending = wait(pending, timeout=timeout, return_when=FIRST_COMPLETED)
            for future in done:
                result = future.result()
                if (result["status"] == "down" and result["host"] in sablier
                        and result["entity"].startswith("service:")):
                    needs_sablier.append(result)
                    continue
                if not batch:
                    deadline = time.monotonic() + 1
                batch.append(result)
                if len(batch) == 50:
                    record_typed(batch, routine=True)
                    batch.clear()
                    deadline = None
            if deadline is not None and (not pending or time.monotonic() >= deadline):
                record_typed(batch, routine=True)
                batch.clear()
                deadline = None
        sablier_judge(needs_sablier, sablier)
        record_typed(needs_sablier, routine=True)
        trials = [] if only else list(slow_pool.map(run_trial, data.get("trials", [])[:50]))
        for t in trials:
            print(f"correction {t['id']}: now {t['old']['status']} {t['old']['detail']}; corrected {t['new']['status']} {t['new']['detail']}")
        if trials and not dry_run:
            try:
                print(f"corrections: {action({'action': 'health_trials', 'results': trials}).get('trials')}")
            except (RuntimeError, OSError) as error:   # tried again next pass
                print(f"health_trials NOT RECORDED ({error})")
        legacy_results = list(pool.map(run_legacy, legacy.items()))
    sablier_judge(legacy_results, sablier)
    for r in legacy_results:
        if not dry_run:
            try:  # one refused result must not stop the rest of the pass
                action({"action": "cmdb_health_result", "entity": r["entity"], "target": r["host"], "port": r["port"],
                        "status": r["status"], "detail": r["detail"]})
            except RuntimeError as error:
                failed += 1
                print(f"{r['entity']}: {r['status']} NOT RECORDED ({error})")
                continue
        print(f"{r['entity']}: {r['status']} {r['detail'] if r['status'] != 'up' else ''}".rstrip())
    print(f"{len(scheduled)} typed, {len(legacy_results)} legacy TCP checks{' (dry run, nothing recorded)' if dry_run else ''}")
    print(f"Health pass completed in {time.monotonic() - started:.2f}s", flush=True)
    if failed:
        raise SystemExit(f"{failed} health result(s) not recorded")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["discover", "health", "probe", "patches", "certs"],
                        help="probe: run check specs given as a JSON list on stdin, print JSON results (tools/health.py test --remote); "
                             "patches [HOST..]: pending updates per host (default: every primary server); certs: Traefik TLS expiry")
    parser.add_argument("hosts", nargs="*", help="patches: these hosts only")
    parser.add_argument("--base", default=None, help="labagent-view/action base (default: siteconf.lab_base())")
    parser.add_argument("--health-hub", default=os.environ.get("SYNDEX_HEALTH_HUB"),
                        help="use this Syndex hub URL for health reads and writes")
    parser.add_argument("--token-file", type=Path)
    parser.add_argument("--jump", default=get("jumphost.ssh"))
    parser.add_argument("--drain", type=int, metavar="N", default=0,
                        help="discover: keep claiming until no job is queued or N jobs ran (default: one job)")
    parser.add_argument("--sweep", action="store_true",
                        help="discover: queue every primary server that answers SSH, then drain in parallel")
    parser.add_argument("--only", metavar="ENTITY|CHECK_ID", help="health: just this CI or check (runs even if not due)")
    parser.add_argument("--all", action="store_true", help="health: run every typed check, due or not")
    parser.add_argument("--dry-run", action="store_true", help="health or certs: run and print, record nothing")
    args = parser.parse_args()
    if args.mode == "probe":   # no DB access: just run the given specs with this host's ro key
        specs = json.load(sys.stdin)
        bad = [e for c in specs for e in health_engine.validate(c)]
        if bad:
            raise SystemExit("invalid spec: " + "; ".join(bad[:5]))
        rof = ro if os.path.exists(RO_KEY) else None
        print(json.dumps([{"id": health_engine.check_id(c), **health_engine.run(c, ro=rof, secrets=load_secrets())} for c in specs]))
        return
    if args.mode == "certs" and args.dry_run:
        raise SystemExit(0 if certs(None, dry_run=True) else 1)
    token_path = args.token_file or Path(__file__).resolve().parents[1] / ".secrets/lab_token"
    token = os.environ.get("LAB_TOKEN") if args.token_file is None else None
    token = token or token_path.read_text().strip()
    if args.mode == "health" and args.health_hub:
        hub = args.health_hub.rstrip("/")
        print("Health transport: Syndex hub", flush=True)

        def health_view(slug):
            return call(hub, token, "/internal/health?" + urlencode({"slug": slug}))

        health(lambda body: call(hub, token, "/internal/health", body),
               health_view("all" if args.all or args.only else ""), only=args.only, dry_run=args.dry_run,
               recovery_view=lambda: health_view("recovery"))
        return
    base = (args.base or lab_base()).rstrip("/")
    def action(body):
        return call(base, token, "/labagent-action", {**body, "actor": "worker"})
    view = lambda v, slug="": call(base, token, "/labagent-view?" + urlencode({"view": v, "slug": slug}))
    if args.mode == "discover" and args.sweep:
        raise SystemExit(0 if sweep(action, view, args.jump) else 1)
    if args.mode == "patches":
        hosts = [target(h) for h in args.hosts] or [h for h in primary_servers(view) if reachable(h, 22)]
        raise SystemExit(0 if patches(action, args.jump, hosts) else 1)
    if args.mode == "certs":
        raise SystemExit(0 if certs(action) else 1)
    if args.mode == "discover" and args.drain > 0:
        raise SystemExit(0 if drain(action, args.jump, args.drain) else 1)
    if args.mode == "discover":
        discover(action, args.jump)
    else:
        query = urlencode({"view": "health_due", "slug": "all" if args.all or args.only else ""})
        health(action, call(base, token, "/labagent-view?" + query), only=args.only, dry_run=args.dry_run,
               recovery_view=lambda: view("health_due", "recovery"))


if __name__ == "__main__":
    main()
