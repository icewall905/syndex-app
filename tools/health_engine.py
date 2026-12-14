"""Typed health checks (health/README.md): validate a check spec, run it, return a status.

Stdlib only (plus siteconf.py next to it); shared by tools/cmdb_worker.py (the worker host) and tools/health.py (workstation).
run() never raises: a check that cannot run returns status "error".
"""

import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import sys
import time
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from siteconf import get  # noqa: E402

NETWORKS = tuple(map(ipaddress.ip_network, get("site.networks")))
DOMAINS = tuple(get("site.domains"))
HOSTNAME = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*(?:"
                      + "|".join(map(re.escape, DOMAINS)) + r")$")  # own domains, apex too
# [health] allowlists: (host, PBS datastore) for backup checks, (host, dataset) for artifact checks
PBS_STORES = tuple(tuple(x) for x in get("health.pbs_stores", []))
ARTIFACT_DATASETS = tuple(tuple(x) for x in get("health.artifact_datasets", []))
CERT_TRUST_DOMAINS = tuple(domain.lower().strip(".") for domain in get("site.domains", []))
# for error messages: "a.b.c.x" for a /24 (else the CIDR), and "*.<domain> / *.<domain>"
_NETS_TEXT = ", ".join(".".join(str(n.network_address).split(".")[:3]) + ".x" if n.version == 4 and n.prefixlen == 24
                       else str(n) for n in NETWORKS)
_DOMAINS_TEXT = " / ".join(f"*.{d}" for d in DOMAINS)
_HOST_RULE = f"must be {_NETS_TEXT} or a {_DOMAINS_TEXT} name"
ENTITY = re.compile(r"^(server|service|guest|group:route|group:backup):[^\x00-\x1f]{1,470}$")
CHECK_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$")
SECRET_REF = re.compile(r"\$\{([A-Z][A-Z0-9_]{0,63})\}")
SECRET_HEADERS = {"authorization", "cookie", "x-api-key", "api-key", "x-auth-token", "token", "proxy-authorization"}
STATUSES = ("up", "degraded", "down", "error")
BODY_LIMIT = 256 * 1024

COMMON = {"entity": str, "name": str, "kind": str, "note": str, "interval": int, "fails_to_alert": int,
          "enabled": bool, "critical": bool, "priority": int}
KINDS = {
    "http": {"url": str, "method": str, "expect_status": list, "keyword": str, "not_keyword": str, "json": dict,
             "follow_redirects": bool, "verify_tls": bool, "host_header": str, "headers": dict, "max_ms": int, "timeout": int, "json_body": dict},
    "tcp": {"host": str, "port": int, "timeout": int},
    "tls": {"host": str, "port": int, "sni": str, "warn_days": int, "crit_days": int, "timeout": int, "verify": bool},
    "dns": {"server": str, "query": str, "type": str, "expect": list, "timeout": int},
    "container": {"host": str, "container": str, "require_healthy": bool},
    "systemd": {"host": str, "unit": str},
    "disk": {"host": str, "volume": str, "warn_pct": int, "crit_pct": int},
    "backup": {"host": str, "store": str, "namespace": str, "guest_name": str, "backup_type": str, "backup_id": int,
               "max_age_hours": int, "max_unverified_hours": int},
    "artifact": {"host": str, "dataset": str, "max_age_hours": int},
    # evaluated by the hub in SQL (lab_inventory_eval) from the daily discovery sweep, never by the worker
    "inventory": {"except": list, "max_age_hours": int},
    # judged from collected data (sql/patching.sql, health_due "feeds"), not a live probe
    "patches": {"host": str, "max_security_days": int, "max_reboot_days": int, "stale_hours": int},
    "certs": {"host": str, "warn_days": int, "crit_days": int, "stale_hours": int, "scope": str},
}
REQUIRED = {"http": ("url",), "tcp": ("host", "port"), "tls": ("host",), "dns": ("server", "query"),
            "container": ("host", "container"), "systemd": ("host", "unit"), "disk": ("host", "volume"),
            "backup": ("host", "store", "backup_type", "backup_id", "max_age_hours", "max_unverified_hours"),
            "artifact": ("host", "dataset", "max_age_hours"), "inventory": (),
            "patches": ("host",), "certs": ("host",)}
EXCEPT_NAME = re.compile(r"^[A-Za-z0-9*][A-Za-z0-9_.@:*-]{0,127}$")


def allowed_host(value):
    """True for an IP in site.networks (not network/broadcast) or a name in (or under) site.domains."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return bool(HOSTNAME.match(str(value).lower()))
    return any(ip in n and ip not in (n.network_address, n.broadcast_address) for n in NETWORKS)


def _public_ipv4(value):
    """A globally routable IPv4 address (an external server); TCP checks only, like lab_health_target in SQL."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.version == 4 and ip.is_global


def _status_ok(code, expect):
    for item in expect:
        if isinstance(item, int) and code == item:
            return True
        if isinstance(item, str):
            lo, _, hi = item.partition("-")
            if lo.isdigit() and (hi or lo).isdigit() and int(lo) <= code <= int(hi or lo):
                return True
    return False


def validate(check):
    """List of problems with one check (empty = valid). Does not touch the network."""
    errs = []
    if not isinstance(check, dict):
        return ["check is not a table"]
    kind = check.get("kind")
    if kind not in KINDS:
        return [f"kind must be one of {', '.join(KINDS)}"]
    fields = COMMON | KINDS[kind]
    for key, value in check.items():
        if key not in fields:
            errs.append(f"unknown field '{key}' for kind {kind}")
        elif not isinstance(value, fields[key]) or (fields[key] is int and isinstance(value, bool)):
            errs.append(f"'{key}' must be {fields[key].__name__}")
    if errs:
        return errs
    for key in ("entity", "name", "note") + REQUIRED[kind]:
        if check.get(key) in (None, ""):
            errs.append(f"'{key}' is required")
    if errs:
        return errs
    if not ENTITY.match(check["entity"]):
        errs.append("entity must look like service:<ip>:<name>, server:<ip>, guest:<ip>:<vmid>, group:route:<traefik>:<router> or group:backup:<pbs>:<guest>")
    if not CHECK_NAME.match(check["name"]):
        errs.append("name: lowercase letters, digits, - or _, max 40")
    if len(check["note"]) > 300:
        errs.append("note: max 300 characters")
    if "priority" in check and (not 1 <= check["priority"] <= 99 or check.get("critical") is not True):
        errs.append("priority: 1-99 (1 = most important), only on a critical check")
    interval = check.get("interval", 120)
    if interval < 60 or interval % 60 or interval > 86400:
        errs.append("interval: a multiple of 60 seconds, 60-86400")
    if not 1 <= check.get("fails_to_alert", 3) <= 60:
        errs.append("fails_to_alert: 1-60")
    if "timeout" in check and not 1 <= check["timeout"] <= 30:
        errs.append("timeout: 1-30 seconds")
    for key in ("host", "server"):
        if key in check and not allowed_host(check[key]) and not (kind == "tcp" and key == "host" and _public_ipv4(check[key])):
            errs.append(f"{key}: {_HOST_RULE}" + (" (tcp: or a public IPv4 address)" if kind == "tcp" else ""))
    if "port" in check and not 1 <= check["port"] <= 65535:
        errs.append("port: 1-65535")
    if kind == "http":
        u = urlsplit(check["url"])
        if u.scheme not in ("http", "https") or not u.hostname:
            errs.append("url: http:// or https:// with a host")
        elif not allowed_host(u.hostname):
            errs.append(f"url host: {_HOST_RULE}")
        if u.username or u.password:
            errs.append("url: no credentials in the URL")
        method = check.get("method", "GET")
        if method not in ("GET", "HEAD", "POST"):
            errs.append("method: GET, HEAD, or POST with json_body")
        elif (method == "POST") != ("json_body" in check):
            errs.append("method: POST only together with json_body (a read-only probe, e.g. a 1-token chat completion), json_body only with POST")
        elif "json_body" in check and len(json.dumps(check["json_body"])) > 4096:
            errs.append("json_body: at most 4 KB")
        for item in check.get("expect_status", []):
            if not (isinstance(item, int) and 100 <= item <= 599) and not (isinstance(item, str) and re.fullmatch(r"[1-5]\d\d(-[1-5]\d\d)?", item)):
                errs.append(f"expect_status: {item!r} is not a code (200) or range (\"200-299\")")
        j = check.get("json")
        if j is not None:
            if set(j) - {"path", "equals", "exists"} or not isinstance(j.get("path"), str) or not j["path"]:
                errs.append("json: { path = \"a.b\", equals = <value> } or { path = \"a.b\", exists = true }")
            elif ("equals" in j) == ("exists" in j):
                errs.append("json: give exactly one of equals / exists")
        for name, value in check.get("headers", {}).items():
            if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,64}", name):
                errs.append(f"headers: bad header {name!r}")
            elif name.lower() in SECRET_HEADERS and not SECRET_REF.search(value):
                errs.append(f"headers: {name} must use a ${{SECRET_NAME}} placeholder, never a literal value")
        if "host_header" in check and not re.fullmatch(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", check["host_header"].lower()):
            errs.append("host_header: a DNS name (the connection still goes to the url host, which must be allowed)")
        if "max_ms" in check and not 1 <= check["max_ms"] <= 30000:
            errs.append("max_ms: 1-30000")
    elif kind == "tls":
        if not 0 <= check.get("crit_days", 7) <= check.get("warn_days", 21) <= 365:
            errs.append("tls: 0 <= crit_days <= warn_days <= 365")
        if "sni" in check and not allowed_host(check["sni"]):
            errs.append(f"sni: must be a {_DOMAINS_TEXT} name or homelab IP")
    elif kind == "dns":
        if check.get("type", "A") not in ("A", "AAAA", "CNAME"):
            errs.append("type: A, AAAA or CNAME")
        if not re.fullmatch(r"(?=.{1,253}$)([A-Za-z0-9_-]{1,63}\.)*[A-Za-z0-9_-]{1,63}\.?", check["query"]):
            errs.append("query: a DNS name")
        if not all(isinstance(x, str) for x in check.get("expect", [])):
            errs.append("expect: list of strings")
        try:
            ipaddress.ip_address(check["server"])
        except ValueError:
            errs.append("server: an IP address")
    elif kind == "container" and not NAME_RE.match(check["container"]):
        errs.append("container: a Docker container name")
    elif kind == "systemd" and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}", check["unit"]):
        errs.append("unit: a systemd unit name")
    elif kind == "disk":
        if not NAME_RE.fullmatch(check["volume"]):
            errs.append("volume: root or a named mount from the probe policy")
        if not 1 <= check.get("warn_pct", 85) < check.get("crit_pct", 92) <= 100:
            errs.append("volume: 1 <= warn_pct < crit_pct <= 100")
    elif kind == "backup":
        if (check["host"], check["store"]) not in PBS_STORES:
            errs.append("store: " + (" or ".join(f"{s} on {h}" for h, s in PBS_STORES) or "no PBS stores configured ([health].pbs_stores)"))
        spaces = [".", *get("health.pbs_namespaces", [])]
        if check.get("namespace", ".") not in spaces:
            errs.append("namespace: " + ", ".join(spaces[1:] + ["."]) + " (. = root namespace; health.pbs_namespaces)")
        if "guest_name" in check and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", check["guest_name"]):
            errs.append("guest_name: expected lowercase PBS backup note")
        if check["backup_type"] not in ("vm", "ct") or not 10 <= check["backup_id"] <= 999_999_999:
            errs.append("backup: type vm or ct and a numeric Proxmox guest ID")
        if not 1 <= check["max_age_hours"] <= check["max_unverified_hours"] <= 8760:
            errs.append("backup: 1 <= max_age_hours <= max_unverified_hours <= 8760")
    elif kind == "inventory":
        if not check["entity"].startswith("server:"):
            errs.append("inventory: entity must be a server (the incident's anchor; its own health is not affected)")
        if not 1 <= check.get("max_age_hours", 30) <= 168:
            errs.append("max_age_hours: 1-168")
        for i, x in enumerate(check.get("except", [])):
            if not isinstance(x, dict) or set(x) != {"host", "name", "reason"} or not all(isinstance(v, str) and v for v in x.values()):
                errs.append(f"except[{i}]: {{ host, name, reason }}, all non-empty strings")
            elif x["host"] != "*" and not allowed_host(x["host"]):
                errs.append(f"except[{i}].host: a lab IP or *")
            elif not EXCEPT_NAME.match(x["name"]):
                errs.append(f"except[{i}].name: unit or container name, * as wildcard")
    elif kind == "artifact":
        if (check["host"], check["dataset"]) not in ARTIFACT_DATASETS:
            errs.append("dataset: " + (", ".join(f"{d} on {h}" for h, d in ARTIFACT_DATASETS)
                                       or "no datasets configured ([health].artifact_datasets)"))
        if not 1 <= check["max_age_hours"] <= 8760:
            errs.append("max_age_hours: 1-8760")
    elif kind == "patches":
        if not 1 <= check.get("max_security_days", 30) <= 365 or not 1 <= check.get("max_reboot_days", 30) <= 365:
            errs.append("patches: max_security_days and max_reboot_days 1-365")
    elif kind == "certs":
        if check.get("scope", "all") not in ("all", "trusted", "expiry_only"):
            errs.append("certs scope: all, trusted or expiry_only")
        if not 0 <= check.get("crit_days", 3) <= check.get("warn_days", 14) <= 365:
            errs.append("certs: 0 <= crit_days <= warn_days <= 365")
    if kind in ("patches", "certs") and not 1 <= check.get("stale_hours", 50) <= 720:
        errs.append("stale_hours: 1-720")
    return errs


def check_id(check):
    return f"{check['entity']}#{check['name']}"


def spec_hash(check):
    """Stable hash of what the check does (worker sends it back so a stale config can't record results)."""
    body = {k: v for k, v in check.items() if k not in ("note",)}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]


def secret_names(check):
    return sorted({m for v in check.get("headers", {}).values() for m in SECRET_REF.findall(v)})


# ------------------------------------------------------------------ runners

def _res(status, detail, started=None, **metrics):
    out = {"status": status, "detail": str(detail)[:240]}
    if started is not None:
        out["latency_ms"] = int((time.monotonic() - started) * 1000)
    if metrics:
        out["metrics"] = metrics
    return out


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _json_path(data, path):
    for part in path.split("."):
        if isinstance(data, list) and part.lstrip("-").isdigit() and -len(data) <= int(part) < len(data):
            data = data[int(part)]
        elif isinstance(data, dict) and part in data:
            data = data[part]
        else:
            raise KeyError(path)
    return data


def run_http(c, secrets):
    headers = {"User-Agent": "syndex-health/1", "Accept": "*/*"}
    for name, value in c.get("headers", {}).items():
        missing = [n for n in SECRET_REF.findall(value) if n not in secrets]
        if missing:
            return _res("error", f"secret {missing[0]} is not set in /etc/agents-cmdb/health.env")
        headers[name] = SECRET_REF.sub(lambda m: secrets[m.group(1)], value)
    if c.get("host_header"):
        headers["Host"] = c["host_header"]
    ctx = ssl.create_default_context()
    if not c.get("verify_tls", True):
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    handlers = [HTTPSHandler(context=ctx)] + ([] if c.get("follow_redirects", True) else [_NoRedirect()])
    opener = build_opener(*handlers)
    data = None
    if "json_body" in c:
        data = json.dumps(c["json_body"]).encode()
        headers["Content-Type"] = "application/json"
    req = Request(c["url"], data=data, method=c.get("method", "GET"), headers=headers)
    started = time.monotonic()
    try:
        try:
            resp = opener.open(req, timeout=c.get("timeout", 10))
        except HTTPError as e:   # 4xx/5xx (and unfollowed 3xx) still answer: judge the code
            resp = e
        code = resp.status if hasattr(resp, "status") else resp.code
        body = resp.read(BODY_LIMIT) if c.get("method", "GET") != "HEAD" else b""
        resp.close()
    except (URLError, OSError, ssl.SSLError, ValueError) as e:
        reason = getattr(e, "reason", e)
        return _res("down", f"no HTTP answer: {reason}", started)
    ms = int((time.monotonic() - started) * 1000)
    if code == 503 and urlsplit(c["url"]).path.startswith("/api/metrics/"):
        try:   # the Syndex metrics store itself is not answering for most probes: a monitoring error, not an outage
            doc = json.loads(body.decode("utf-8", "replace"))
            if isinstance(doc, dict) and doc.get("monitor_error") is True:
                return _res("error", f"monitoring: {str(doc.get('error') or 'metrics store unavailable')[:160]}", started, code=code)
        except ValueError:
            pass
    expect = c.get("expect_status", ["200-399"])
    if not _status_ok(code, expect):
        return _res("down", f"HTTP {code}, expected {', '.join(map(str, expect))}", started, code=code)
    text = body.decode("utf-8", "replace")
    if c.get("keyword") and c["keyword"] not in text:
        return _res("down", f"HTTP {code} but keyword {c['keyword']!r} not in the page", started, code=code)
    if c.get("not_keyword") and c["not_keyword"] in text:
        return _res("down", f"HTTP {code} and the page contains {c['not_keyword']!r}", started, code=code)
    if c.get("json"):
        j = c["json"]
        try:
            doc = json.loads(text)
            value = _json_path(doc, j["path"])
            if "equals" in j and value != j["equals"]:
                want = j["equals"]
                if isinstance(value, list) and isinstance(want, list):   # name only the differences, untruncated
                    extra = [x for x in value if x not in want]
                    gone = [x for x in want if x not in value]
                    # optional top-level "readings" {item: number} (resource alerts): current values of the extras
                    rd = doc.get("readings") if isinstance(doc, dict) and isinstance(doc.get("readings"), dict) else {}
                    vals = [f"{x}={rd[x]:g}" for x in extra if isinstance(rd.get(x), (int, float))]
                    parts = ([f"{j['path']}: " + ", ".join(map(str, extra))] if extra else []) \
                        + ([f"no longer {j['path']}: " + ", ".join(map(str, gone))] if gone else []) \
                        + (["readings: " + ", ".join(vals)] if vals else [])
                    evidence = doc.get("evidence", {})
                    if isinstance(evidence, dict):
                        parts.extend(f"{x}: {evidence[x]}" for x in extra if isinstance(evidence.get(x), str))
                    return _res("down", f"HTTP {code}, " + "; ".join(parts)[:400], started, code=code)
                return _res("down", f"HTTP {code}, {j['path']} = {json.dumps(value)[:60]}, expected {json.dumps(want)[:60]}", started, code=code)
        except ValueError:
            return _res("down", f"HTTP {code} but the body is not JSON", started, code=code)
        except KeyError:
            if j.get("exists", True):
                return _res("down", f"HTTP {code} but JSON has no {j['path']}", started, code=code)
    if c.get("max_ms") and ms > c["max_ms"]:
        return _res("degraded", f"HTTP {code} in {ms} ms (slower than {c['max_ms']} ms)", started, code=code)
    return _res("up", f"HTTP {code} in {ms} ms", started, code=code)


def run_tcp(c):
    started = time.monotonic()
    try:
        with socket.create_connection((c["host"], c["port"]), timeout=c.get("timeout", 3)):
            return _res("up", "TCP connection accepted", started)
    except OSError as e:
        return _res("down", f"TCP connection failed ({e.strerror or e})", started)


def _decode_der(der):
    """Parse a peer certificate that was not verified (getpeercert() is empty then). CPython-only helper."""
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as f:
        f.write(ssl.DER_cert_to_PEM_cert(der))
        f.flush()
        return ssl._ssl._test_decode_cert(f.name)


def run_tls(c):
    host, port, sni = c["host"], c.get("port", 443), c.get("sni", c["host"])
    started = time.monotonic()
    verify = c.get("verify", True)
    ctx = ssl.create_default_context()
    if not verify:   # self-signed: skip chain/name checks, still judge expiry
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=c.get("timeout", 10)) as raw, \
                ctx.wrap_socket(raw, server_hostname=sni) as s:
            cert = s.getpeercert() if verify else _decode_der(s.getpeercert(binary_form=True))
    except ssl.SSLCertVerificationError as e:
        return _res("down", f"certificate invalid for {sni}: {e.verify_message}", started)
    except (OSError, ssl.SSLError) as e:
        return _res("down", f"TLS handshake failed: {e}", started)
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    days = (expires - datetime.now(timezone.utc)).total_seconds() / 86400
    issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "?")
    detail = ("" if verify else "unverified ") + f"certificate for {sni} expires {expires:%Y-%m-%d} ({days:.0f} days), issuer {issuer}"
    if days < c.get("crit_days", 7):
        return _res("down", detail, started, days=round(days, 1))
    if days < c.get("warn_days", 21):
        return _res("degraded", detail, started, days=round(days, 1))
    return _res("up", detail, started, days=round(days, 1))


def _dns_name(msg, off):
    labels, jumped, end = [], False, None
    for _ in range(64):
        n = msg[off]
        if n & 0xC0 == 0xC0:
            if not jumped:
                end = off + 2
            off, jumped = ((n & 0x3F) << 8) | msg[off + 1], True
        elif n == 0:
            return ".".join(labels), (end if jumped else off + 1)
        else:
            labels.append(msg[off + 1:off + 1 + n].decode("ascii", "replace"))
            off += 1 + n
    raise ValueError("DNS name loop")


def run_dns(c):
    qtype = {"A": 1, "AAAA": 28, "CNAME": 5}[c.get("type", "A")]
    qid = int(time.time() * 1000) & 0xFFFF
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in c["query"].rstrip(".").split(".")) + b"\0"
    q += struct.pack(">HH", qtype, 1)
    started = time.monotonic()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(c.get("timeout", 3))
            s.sendto(q, (c["server"], 53))
            msg, _ = s.recvfrom(4096)
        rid, flags, qd, an = struct.unpack(">HHHH", msg[:8])
        if rid != qid:
            return _res("down", "DNS answer with the wrong id", started)
        rcode = flags & 0xF
        if rcode:
            return _res("down", f"DNS {['NOERROR','FORMERR','SERVFAIL','NXDOMAIN','NOTIMP','REFUSED'][rcode] if rcode < 6 else rcode} for {c['query']}", started)
        off = 12
        for _ in range(qd):
            _, off = _dns_name(msg, off)
            off += 4
        answers = []
        for _ in range(an):
            _, off = _dns_name(msg, off)
            rtype, _, _, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
            off += 10
            rdata = msg[off:off + rdlen]
            if rtype == 1 and rdlen == 4:
                answers.append(str(ipaddress.IPv4Address(rdata)))
            elif rtype == 28 and rdlen == 16:
                answers.append(str(ipaddress.IPv6Address(rdata)))
            elif rtype == 5:
                answers.append(_dns_name(msg, off)[0])
            off += rdlen
    except (OSError, ValueError, struct.error, IndexError) as e:
        return _res("down", f"no DNS answer from {c['server']}: {e}", started)
    if not answers:
        return _res("down", f"{c['server']} returned no {c.get('type', 'A')} record for {c['query']}", started)
    expect = c.get("expect")
    if expect and not set(a.rstrip(".") for a in answers) & set(e.rstrip(".") for e in expect):
        return _res("down", f"{c['query']} -> {', '.join(answers)[:120]}, expected one of {', '.join(expect)[:80]}", started)
    return _res("up", f"{c['query']} -> {', '.join(answers)[:160]}", started)


UNREACHABLE = re.compile(r"Connection timed out|No route to host|Host is down|Network is unreachable|Connection refused")


def run_container(c, ro):
    """`syndex-ro state NAME`: name, status, exit, finished, oom, restarting[, health] (health = v2)."""
    started = time.monotonic()
    try:
        out = ro(c["host"], "state", c["container"])
    except RuntimeError as e:
        if "No such" in str(e):
            return _res("down", f"no container named {c['container']} on {c['host']}", started)
        if UNREACHABLE.search(str(e)):   # the host itself is gone: that is an outage, not a broken check
            return _res("down", f"host {c['host']} unreachable over SSH ({e})"[:240], started)
        return _res("error", f"cannot read container state on {c['host']}: {e}", started)
    f = next((line.split("\t") for line in out.splitlines() if line.strip()), None)
    if not f or len(f) < 6:
        return _res("down", f"no container named {c['container']} on {c['host']}", started)
    status, code, finished, oom, restarting = f[1], f[2], f[3][:19].replace("T", " "), f[4] == "true", f[5] == "true"
    health = f[6] if len(f) > 6 else None
    if restarting:
        return _res("down", f"container restarting in a loop (last exit {code})", started)
    if status != "running":
        why = "killed for running out of memory" if oom else f"exit code {code}"
        return _res("down", f"container {status} ({why}) since {finished} UTC", started, exit=code)
    if health is None:
        if c.get("require_healthy"):
            return _res("error", "require_healthy needs syndex-ro v2 on this host (tools/ro_probe.sh)", started)
        return _res("up", "container running", started)
    if health in ("", "none"):
        return _res("up", "container running (no Docker healthcheck)", started)
    if health == "healthy" or not c.get("require_healthy", True):
        return _res("up", f"container running, {health}", started)
    if health == "starting":
        return _res("degraded", "container running, healthcheck starting", started)
    return _res("down", f"container running but {health}", started)


def run_systemd(c, ro):
    """`syndex-ro unit NAME` (v2): name, ActiveState, SubState, Result."""
    started = time.monotonic()
    try:
        out = ro(c["host"], "unit", c["unit"])
    except RuntimeError as e:
        if "not allowed" in str(e):
            return _res("error", f"systemd checks need syndex-ro v2 on {c['host']} (tools/ro_probe.sh)", started)
        if UNREACHABLE.search(str(e)):
            return _res("down", f"host {c['host']} unreachable over SSH ({e})"[:240], started)
        return _res("error", f"cannot read unit state on {c['host']}: {e}", started)
    f = next((line.split("\t") for line in out.splitlines() if line.strip()), [])
    if len(f) < 4:
        return _res("error", f"unexpected syndex-ro answer: {out[:80]!r}", started)
    _, active, sub, result = f[:4]
    if active == "active":
        return _res("up", f"{c['unit']} active ({sub})", started)
    if active in ("activating", "reloading"):
        return _res("degraded", f"{c['unit']} {active} ({sub})", started)
    return _res("down", f"{c['unit']} {active} ({sub}, result {result})", started)


def run_disk(c, ro):
    started = time.monotonic()
    try:
        percentage = int(ro(c["host"], "disk", c["volume"]).strip())
    except (RuntimeError, ValueError) as e:
        return _res("error", f"cannot read {c['volume']} filesystem use: {e}", started)
    status = "down" if percentage >= c.get("crit_pct", 92) else "degraded" if percentage >= c.get("warn_pct", 85) else "up"
    return _res(status, f"{c['volume']} filesystem is {percentage}% full", started)


def run_backup(c, ro):
    started = time.monotonic()
    try:
        guest = [c["guest_name"]] if "guest_name" in c else []
        latest, verified, verification = ro(c["host"], "backup", c["store"], c.get("namespace", "."),
                                            c["backup_type"], str(c["backup_id"]), *guest).split()
        latest, verified = int(latest), int(verified)
    except (RuntimeError, ValueError) as e:
        return _res("error", f"cannot read PBS snapshot state: {e}", started)
    label = f"{c['store']} {c['backup_type']}/{c['backup_id']}"
    now = time.time()
    if latest <= 0:
        return _res("down", f"{label}: no complete snapshot", started)
    age = (now - latest) / 3600
    if age < -0.1 or verified > latest:
        return _res("error", f"{label}: inconsistent PBS snapshot timestamps", started)
    if verification == "failed":
        return _res("down", f"{label}: latest snapshot failed PBS verification", started)
    if age > c["max_age_hours"]:
        # stale or unverified = warning (degraded): older restore points still exist; sql/health.sql opens a warning incident
        return _res("degraded", f"{label}: latest complete snapshot is {age:.1f} hours old (limit {c['max_age_hours']} h)", started)
    if not verified or (now - verified) / 3600 > c["max_unverified_hours"]:
        return _res("degraded", f"{label}: no snapshot passed PBS verification within {c['max_unverified_hours']} hours", started)
    verified_age = (now - verified) / 3600
    return _res("up", f"{label}: latest snapshot {age:.1f} h old, last verified snapshot {verified_age:.1f} h old", started)


def run_artifact(c, ro):
    started = time.monotonic()
    dataset = c["dataset"]
    try:
        timestamp = int(ro(c["host"], "artifact", dataset).strip())
    except (RuntimeError, ValueError) as e:
        return _res("error", f"cannot read {dataset} backup freshness: {e}", started)
    if timestamp <= 0:
        if dataset == "restore-test":
            return _res("down", "the last restore test failed or none has run (worker host: /var/lib/syndex-restore-test/result.json)", started)
        return _res("down", f"{dataset}: no matching backup", started)
    age = (time.time() - timestamp) / 3600
    if age < -0.1:
        return _res("error", f"{dataset}: backup timestamp is in the future", started)
    status = "down" if age > c["max_age_hours"] else "up"
    if dataset == "restore-test":
        return _res(status, f"last restore test passed {age:.1f} h ago (limit {c['max_age_hours']} h)", started)
    return _res(status, f"{dataset}: latest backup {age:.1f} h old (limit {c['max_age_hours']} h)", started)


def _ago(now, ts):
    return f"{(now - ts) / 86400:.0f} days" if ts else "?"


def run_patches(c, feeds):
    """Pending updates of one host from the daily sweep. Never down: unpatched is a risk, not an outage."""
    now, row = feeds.get("now") or time.time(), (feeds.get("patches") or {}).get(c["host"])
    if not row or not row.get("observed_at"):
        return _res("error", "no patch data for this host yet (collected by the daily sweep: cmdb_worker.py patches)"
                    + (f"; last attempt: {row['error']}" if row and row.get("error") else ""))
    if now - row["observed_at"] > c.get("stale_hours", 50) * 3600:
        return _res("error", f"patch data is {_ago(now, row['observed_at'])} old (last attempt: {row.get('error') or 'none'})")
    if row.get("pkg_manager") != "apt":
        return _res("up", f"no apt on this host ({row.get('pkg_manager')}): updates not tracked")
    sec, since, parts, bad = row.get("security_n", 0), row.get("security_since"), [], False
    if sec:
        names = ", ".join(row.get("security") or [])
        parts.append(f"{sec} security update{'s' if sec > 1 else ''} pending for {_ago(now, since)} ({names}"
                     + (", ..." if sec > len(row.get("security") or []) else "") + ")")
        bad |= bool(since) and now - since > c.get("max_security_days", 30) * 86400
    if row.get("reboot_required"):
        k = (f", kernel {row.get('kernel_running')} -> {row.get('kernel_installed')}"
             if row.get("kernel_installed") and row.get("kernel_installed") != row.get("kernel_running") else "")
        parts.append(f"reboot required for {_ago(now, row.get('reboot_since'))}{k}")
        bad |= bool(row.get("reboot_since")) and now - row["reboot_since"] > c.get("max_reboot_days", 30) * 86400
    if row.get("other_n"):
        parts.append(f"{row['other_n']} other update{'s' if row['other_n'] > 1 else ''}")
    if row.get("lists_at") and now - row["lists_at"] > 7 * 86400:
        parts.append(f"package lists {_ago(now, row['lists_at'])} old")
    return _res("degraded" if bad else "up", "; ".join(parts) or "no pending updates")


def certificate_requires_trust(hostname):
    return any(hostname == domain or hostname.endswith("." + domain) for domain in CERT_TRUST_DOMAINS)


def run_certs(c, feeds):
    """Certificates of every hostname the given Traefik routes (sql/patching.sql lab_tls_cert)."""
    now, rows = feeds.get("now") or time.time(), (feeds.get("certs") or {}).get(c["host"])
    if not rows:
        return _res("error", "no certificate data for this Traefik yet (cmdb_worker.py certs)")
    scope = c.get("scope", "all")
    if scope != "all":
        stale_s = c.get("stale_hours", 50) * 3600
        current = any(now - (r.get("observed_at") or 0) <= stale_s for r in rows)
        rows = [r for r in rows if certificate_requires_trust(r["host"]) == (scope == "trusted")]
        if not rows and current:   # the Traefik routes no hostname of this scope any more: nothing can expire
            return _res("up", f"no hostnames in scope {scope}")
    if not rows:
        return _res("error", f"no certificate data for scope {scope}")
    fresh = [r for r in rows if now - (r.get("observed_at") or 0) <= c.get("stale_hours", 50) * 3600]
    if not fresh:
        return _res("error", "certificate data is stale (cmdb_worker.py certs has not run for over "
                    f"{c.get('stale_hours', 50)} h)")
    bad = [r for r in fresh if r.get("error") or r.get("verified") is False or not r.get("not_after")]
    dated = sorted((r for r in fresh if r.get("not_after")), key=lambda r: r["not_after"])
    crit = [r for r in dated if (r["not_after"] - now) / 86400 < c.get("crit_days", 3)]
    warn = [r for r in dated if (r["not_after"] - now) / 86400 < c.get("warn_days", 14)]
    fmt = lambda r: f"{r['host']} {((r['not_after'] - now) / 86400):.0f}d"
    if crit or bad:
        why = [fmt(r) for r in crit[:4]] + [f"{r['host']}: {r.get('error') or 'certificate not valid for this name'}" for r in bad[:3]]
        affected = {r["host"] for r in crit + bad}
        return _res("down", f"{len(affected)} of {len(fresh)} hostnames: " + "; ".join(why))
    soon = dated[0] if dated else None
    if warn:
        return _res("degraded", f"{len(warn)} of {len(fresh)} certificates expire within {c.get('warn_days', 14)} days: "
                    + ", ".join(fmt(r) for r in warn[:6]))
    return _res("up", f"{len(fresh)} hostnames, soonest expiry {fmt(soon)} ({soon.get('issuer', '?')})" if soon else f"{len(fresh)} hostnames")


def run(check, ro=None, secrets=None, feeds=None):
    """Run one validated check. ro(host, *words) -> stdout runs a syndex-ro command (None = unavailable).
    feeds: collected data for the patches / certs kinds (health_due "feeds")."""
    try:
        kind = check["kind"]
        if kind in ("patches", "certs"):
            if not feeds:
                return _res("error", f"{kind} checks judge collected data; run them through the health worker")
            return (run_patches if kind == "patches" else run_certs)(check, feeds)
        if kind == "http":
            return run_http(check, secrets or {})
        if kind == "tcp":
            return run_tcp(check)
        if kind == "tls":
            return run_tls(check)
        if kind == "dns":
            return run_dns(check)
        if kind == "inventory":
            return _res("error", "inventory checks are evaluated by the hub (lab_inventory_eval), not by the worker")
        if ro is None:
            return _res("error", f"{kind} checks run from the worker host (read-only SSH key); use --remote")
        return {"container": run_container, "systemd": run_systemd,
                "disk": run_disk, "backup": run_backup, "artifact": run_artifact}[kind](check, ro)
    except Exception as e:  # noqa: BLE001 - a bug in one check must not stop the pass
        return _res("error", f"check crashed: {type(e).__name__}: {e}")
