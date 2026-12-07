#!/usr/bin/env python3
"""Accept authenticated Syndex probe snapshots and expose them to Prometheus."""

import argparse
from datetime import datetime
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

AGENT_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
ENROLLMENT = re.compile(r"(device-[a-f0-9]{24})\.([0-9]{10})\.([a-f0-9]{64})")
TOKEN_HASH = re.compile(r"[a-f0-9]{64}")
MAX_BODY = 512 * 1024
MAX_SERIES = 12000
STALE_AFTER = 180
DATA = Path(os.environ.get("METRICS_DATA_DIR", "/data"))
WRITE_LOCK = threading.Lock()

# Only fields used by the metrics schema cross into Prometheus.
HOST_FIELDS = {
    "memory": ("memory", (), ("total_bytes", "available_bytes", "swap_total_bytes", "swap_free_bytes")),
    "network": ("network", ("interface",), ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets",
                                              "rx_errors", "tx_errors", "rx_dropped", "tx_dropped")),
    "disk_io": ("disk", ("device",), ("read_bytes", "write_bytes", "io_ms", "reads", "writes")),
}
SECTIONS = {
    "filesystems": ("filesystem", ("mount", "type"), ("total_bytes", "used_bytes", "available_bytes", "used_percent")),
    "gpus": ("gpu", ("vendor", "device", "name"), ("utilization_percent", "memory_used_bytes",
                                                 "memory_total_bytes", "temperature_c", "power_watts")),
    "temperatures": ("sensor", ("id", "chip", "label"), ("celsius",)),
    "smart": ("smart", ("device", "driver"), ("temperature_c", "power_on_hours", "nvme_percent_used",
                                               "nvme_media_errors", "nvme_critical_warning")),
    "docker": ("docker", ("name",), ("cpu_percent", "memory_used_bytes", "memory_limit_bytes", "memory_percent",
                                       "rx_bytes", "tx_bytes", "read_bytes", "write_bytes", "pids")),
    "pve_storage": ("pve_storage", ("storage", "type"), ("enabled", "active", "shared", "total", "used", "avail")),
    "pve_guests": ("pve_guest", ("vmid", "type"), ("cpu", "maxcpu", "mem", "maxmem", "memhost",
                                                   "disk", "maxdisk", "netin", "netout", "diskread", "diskwrite",
                                                   "uptime", "template")),
}
PVE_GROUPS = {
    "node": ((), ("cpu", "iowait", "uptime", "cores", "threads", "sockets", "ksm_shared_bytes",
                 "memory_total_bytes", "memory_used_bytes", "memory_free_bytes", "swap_total_bytes",
                 "swap_used_bytes", "swap_free_bytes", "root_total_bytes", "root_used_bytes", "root_free_bytes",
                 "load_1m", "load_5m", "load_15m")),
    "cluster": (("cluster",), ("members", "online", "quorate")),
    "ha": (("resource", "state"), ("present",)),
    "interfaces": (("interface", "type"), ("active", "autostart")),
    "replication": (("job", "target"), ("enabled", "last_sync", "next_sync", "duration", "failures")),
    "backup_jobs": (("job", "storage"), ("enabled", "next_run")),
    "backup_tasks": ((), ("running", "completed_in_window", "failed_in_window", "last_end",
                          "last_duration", "last_success")),
    "backup_storage": (("storage", "type"), ("readable", "backups", "latest")),
    "backup_guests": (("storage", "vmid"), ("count", "latest", "latest_size_bytes", "latest_verified")),
    "guest_snapshots": (("vmid", "type"), ("count", "latest")),
    "guest_runtime_lxc": (("vmid", "type"), ("swap", "maxswap", "pressurecpufull", "pressurecpusome",
                                   "pressureiofull", "pressureiosome", "pressurememoryfull", "pressurememorysome")),
    "guest_filesystem": (("vmid", "type", "mount", "fstype"),
                         ("collection_ok", "total_bytes", "used_bytes", "used_percent")),
    "guest_runtime_qemu": (("vmid", "type"), ("balloon", "balloon_min", "pressurecpufull", "pressurecpusome",
                                    "pressureiofull", "pressureiosome", "pressurememoryfull", "pressurememorysome")),
    "disks": (("device", "type", "health"), ("size_bytes", "wear_remaining_percent")),
    "zfs": (("pool", "health"), ("healthy", "size_bytes", "allocated_bytes", "free_bytes",
                                "fragmentation_percent", "capacity_percent")),
    "ceph": (("health",), ("healthy", "quorum", "osds", "osds_up", "osds_in", "pgs", "objects",
                          "bytes_used", "bytes_avail", "bytes_total", "read_bytes_per_second",
                          "write_bytes_per_second")),
    "ceph_pools": (("pool",), ("bytes_used", "max_avail", "objects", "percent_used", "stored_raw")),
    "updates": ((), ("pending",)),
}


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def atomic(path, content):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as staging:
        temp = Path(staging.name)
        try:
            staging.write(content)
            staging.flush()
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def label(value):
    return str(value)[:256].replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"').replace("\r", "")


def metric_rows(agent, payload):
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise ValueError("unsupported snapshot schema")
    rows = {}

    def add(metric, value, **labels):
        if type(value) is bool:
            value = int(value)
        if type(value) not in (int, float) or not math.isfinite(value):
            return
        attrs = ",".join(f'{key}="{label(item)}"' for key, item in {"agent": agent, **labels}.items())
        rows[f"syndex_probe_{metric}{{{attrs}}}"] = value
        if len(rows) > MAX_SERIES:
            raise ValueError("too many time series")

    def get_section(name, default):
        section = payload.get(name, {})
        if not isinstance(section, dict):
            raise ValueError("invalid section")
        status = section.get("status")
        if status in ("ok", "unsupported", "error"):
            add("section_ok", int(status == "ok"), section=name)
            add("section_supported", int(status != "unsupported"), section=name)
        return section.get("data", default) if status == "ok" else default

    host = get_section("host", {})
    add("duration_seconds", payload.get("duration_seconds"))
    add("uptime_seconds", host.get("uptime_seconds"))
    for period, value in zip(("1m", "5m", "15m"), host.get("load_average", [])):
        add("load", value, period=period)
    for cpu, fields in host.get("cpu", {}).items():
        add("cpu_used_percent", fields.get("used_percent"), cpu=cpu)
    for section, (prefix, labels, fields) in HOST_FIELDS.items():
        data = host.get(section, {})
        for key, values in data.items() if labels else (("", data),):
            for field in fields:
                suffix = "_total" if labels else ""
                add(f"{prefix}_{field}{suffix}", values.get(field), **dict(zip(labels, (key,))))

    for section, (prefix, labels, fields) in SECTIONS.items():
        for entry in get_section(section, []):
            attrs = {key: entry[key] for key in labels}
            if section == "pve_storage":
                total, used = entry.get("total"), entry.get("used")
                if type(total) in (int, float) and total > 0 and type(used) in (int, float):
                    add("pve_storage_used_percent", 100 * used / total, **attrs)
            if section == "smart" and entry.get("status") in ("passed", "failed"):
                add("smart_passed", int(entry["status"] == "passed"), **attrs)
            if section == "pve_guests":
                add("pve_guest_running", int(entry.get("status") == "running"), **attrs)
                add("pve_guest_info", 1, **attrs, name=entry.get("name") or "")
            for field in fields:
                add(f"{prefix}_{field}", entry.get(field), **attrs)
    pve_details = get_section("pve_details", {})
    for group, (labels, fields) in PVE_GROUPS.items():
        section = pve_details.get(group, {})
        if section.get("status") in ("ok", "unsupported", "error"):
            add("pve_collection_ok", int(section["status"] == "ok"), group=group)
            add("pve_collection_supported", int(section["status"] != "unsupported"), group=group)
            add("pve_collection_timestamp_seconds", section.get("sampled_at"), group=group)
        if section.get("status") != "ok":
            continue
        for entry in section.get("data", []):
            attrs = {key: entry[key] for key in labels}
            for field in fields:
                add(f"pve_{group}_{field}", entry.get(field), **attrs)
            if group == "node":
                add("pve_node_info", 1, **{key: entry[key] for key in ("version", "kernel", "subscription")})
    for unit in get_section("systemd", []):
        state = unit.get("active")
        add("systemd_unit_active", int(state == "active"), unit=unit["unit"])
        add("systemd_unit_failed", int(state == "failed"), unit=unit["unit"])
    return "\n".join(f"{key} {value}" for key, value in sorted(rows.items())) + "\n"


def authenticate(agent, header):
    if not AGENT_ID.fullmatch(agent) or not header.startswith("Bearer "):
        return False
    token = header[7:]
    if not TOKEN.fullmatch(token):
        return False
    try:
        registered = (DATA / "agents" / agent).read_text().strip()
    except FileNotFoundError:
        return False
    return hmac.compare_digest(digest(token), registered)


def register_device(code, token_hash, now):
    match = ENROLLMENT.fullmatch(code)
    if not match or not TOKEN_HASH.fullmatch(token_hash):
        return 400, {"error": "invalid enrollment"}
    agent, expiry, signature = match.groups()
    key = (DATA / "reporting-enrollment.key").read_bytes()
    if len(key) != 32:
        raise OSError("invalid reporting enrollment key")
    expected = hmac.new(key, f"reporting-enrollment:{agent}.{expiry}".encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature) or not now < int(expiry) <= now + 905:
        return 403, {"error": "invalid or expired enrollment code"}
    path = DATA / "agents" / agent
    revoked = DATA / "enrollment-revoked" / agent
    with WRITE_LOCK:
        if revoked.exists():
            return 409, {"error": "enrollment was revoked"}
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            if not hmac.compare_digest(path.read_text().strip(), token_hash):
                return 409, {"error": "enrollment code already used"}
        else:
            with os.fdopen(fd, "w") as stream:
                stream.write(token_hash)
            if revoked.exists():
                path.unlink(missing_ok=True)
                return 409, {"error": "enrollment was revoked"}
    return 200, {"agent": agent}


def ingest(agent, payload, now):
    timestamp = datetime.fromisoformat(payload["sampled_at"])
    if timestamp.tzinfo is None:
        raise ValueError("snapshot timestamp requires a timezone")
    stamp = timestamp.timestamp()
    if not now - STALE_AFTER <= stamp <= now + 30:
        raise ValueError("snapshot timestamp outside accepted window")
    rows = metric_rows(agent, payload)
    path = DATA / "snapshots" / agent
    with WRITE_LOCK:
        try:
            existing = float(path.read_text().split("\n", 1)[0])
        except FileNotFoundError:
            existing = -1
        if stamp <= existing:
            return False
        atomic(path, f"{stamp}\n{rows}".encode())
    return True


def scrape(now):
    output = []
    for path in sorted((DATA / "agents").iterdir()):
        agent = path.name
        if not AGENT_ID.fullmatch(agent):
            continue
        try:
            timestamp, rows = (DATA / "snapshots" / agent).read_text().split("\n", 1)
        except FileNotFoundError:
            output.append(f'syndex_probe_up{{agent="{agent}"}} 0\n')
            continue
        fresh = now - STALE_AFTER <= float(timestamp) <= now + 30
        output.append(f'syndex_probe_up{{agent="{agent}"}} {int(fresh)}\n')
        output.append(f'syndex_probe_last_sample_timestamp_seconds{{agent="{agent}"}} {timestamp}\n')
        if fresh:
            output.append(rows)
    return "".join(output).encode()


class Receiver(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # The host service records delivery failures. Scrapes need no request log.

    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def send_body(self, status, body, content_type="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            return self.send_body(200, b'{"ok":true}')
        if self.path != "/metrics":
            return self.send_body(404, b"")
        return self.send_body(200, scrape(time.time()), "text/plain; version=0.0.4; charset=utf-8")

    def do_POST(self):
        if self.path == "/enroll":
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 1024 or self.headers.get_content_type() != "application/json":
                    raise ValueError
                request = json.loads(self.rfile.read(size))
                status, result = register_device(request["code"], request["token_hash"], int(time.time()))
            except (ValueError, KeyError, TypeError):
                return self.send_body(400, b'{"error":"invalid enrollment"}')
            except OSError:
                return self.send_body(503, b'{"error":"enrollment storage unavailable"}')
            return self.send_body(status, json.dumps(result).encode())
        if self.path not in ("/ingest", "/authorize"):
            return self.send_body(404, b"")
        agent = self.headers.get("X-Syndex-Agent", "")
        try:
            if not authenticate(agent, self.headers.get("Authorization", "")):
                return self.send_body(401, b'{"error":"unknown agent or token"}')
            if self.path == "/authorize":
                return self.send_body(200, b'{"ok":true}')
            count = int(self.headers.get("Content-Length", "0"))
            if not 0 < count <= MAX_BODY:
                return self.send_body(413, b'{"error":"invalid snapshot size"}')
            if self.headers.get_content_type() != "application/json":
                return self.send_body(415, b'{"error":"expected application/json"}')
            ingested = ingest(agent, json.loads(self.rfile.read(count)), time.time())
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
            return self.send_body(422, b'{"error":"invalid metrics snapshot or timestamp"}')
        except OSError:
            return self.send_body(503, b'{"error":"metrics storage unavailable"}')
        return self.send_body(202, json.dumps({"accepted": ingested}).encode())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action")
    enroll = sub.add_parser("enroll", help="register one agent and emit its private configuration on stdout")
    enroll.add_argument("agent")
    enroll.add_argument("url")
    revoke = sub.add_parser("revoke", help="revoke an agent credential")
    revoke.add_argument("agent")
    args = parser.parse_args()
    for name in ("agents", "snapshots"):
        (DATA / name).mkdir(mode=0o700, exist_ok=True)
    if args.action:
        if not AGENT_ID.fullmatch(args.agent):
            parser.error("agent ID must contain 1–63 lowercase letters, digits, dots, underscores or hyphens")
        path = DATA / "agents" / args.agent
        if args.action == "revoke":
            if re.fullmatch(r"device-[a-f0-9]{24}", args.agent):
                revoked = DATA / "enrollment-revoked"
                revoked.mkdir(mode=0o700, exist_ok=True)
                atomic(revoked / args.agent, b"")
            path.unlink(missing_ok=True)
            (DATA / "snapshots" / args.agent).unlink(missing_ok=True)
            return
        url = urlsplit(args.url)
        if url.scheme != "https" or not url.netloc or url.username or url.path not in ("", "/") or url.query or url.fragment:
            parser.error("use the HTTPS origin of the Syndex hub")
        secret = secrets.token_urlsafe(32)
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            parser.error("agent already enrolled; revoke it before re-enrolling")
        with os.fdopen(fd, "w") as stream:
            stream.write(digest(secret))
        json.dump({"agent": args.agent, "url": args.url.rstrip("/"), "token": secret}, sys.stdout)
        print()
        return
    ThreadingHTTPServer(("0.0.0.0", 9464), Receiver).serve_forever()


if __name__ == "__main__":
    main()
