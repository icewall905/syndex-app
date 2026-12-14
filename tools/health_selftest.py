#!/usr/bin/env python3
"""Offline self-test of tools/health_engine.py: validator rules and every runner against local fixtures.
Run: python3 tools/health_selftest.py   (exit 1 on any failure)"""

import http.server
import json
import os
import socket
import sys
import threading

# fixtures use example addresses: always validate against the example config
os.environ["SYNDEX_CONFIG"] = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "site.example", "syndex.toml")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import health_engine as he  # noqa: E402

FAILS = []


def expect(name, got, want):
    if got != want:
        FAILS.append(f"{name}: got {got!r}, want {want!r}")


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        routes = {"/ok": (200, "all good"), "/json": (200, json.dumps({"status": "ok", "db": {"up": True}, "list": [1, 2]})),
                  "/maint": (200, "in maintenance"), "/500": (500, "boom"), "/401": (401, '{"error":"unauthorized"}'),
                  "/host": (200, self.headers.get("Host", "")), "/auth": (200, self.headers.get("Authorization", "")),
                  "/api/metrics/health/a": (503, '{"ok":false,"monitor_error":true,"error":"metrics store has recent samples from only 1 of 9 probes"}'),
                  "/api/metrics/health/b": (503, '{"ok":false,"error":"no recent usable resource sample"}'),
                  "/other/monitor": (503, '{"monitor_error":true}')}
        if self.path == "/redir":
            self.send_response(302); self.send_header("Location", "/ok"); self.end_headers(); return
        code, body = routes.get(self.path, (404, "nope"))
        self.send_response(code); self.end_headers(); self.wfile.write(body.encode())

    def do_POST(self):   # /echo returns the JSON body it got
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        ok = self.path == "/echo" and self.headers.get("Content-Type") == "application/json"
        self.send_response(200 if ok else 400); self.end_headers(); self.wfile.write(body if ok else b"bad")


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{srv.server_port}"
closed = socket.socket(); closed.bind(("127.0.0.1", 0)); closed_port = closed.getsockname()[1]; closed.close()

base_check = {"entity": "service:192.0.2.23:x", "name": "web", "note": "n"}
# ---- validator
expect("valid http", he.validate({**base_check, "kind": "http", "url": "https://x.example.net/health", "json": {"path": "a", "equals": 1}}), [])
expect("bad kind", bool(he.validate({**base_check, "kind": "ping"})), True)
expect("unknown field", any("unknown field" in e for e in he.validate({**base_check, "kind": "tcp", "host": "192.0.2.23", "port": 1, "foo": 1})), True)
expect("outside host", any("url host" in e for e in he.validate({**base_check, "kind": "http", "url": "https://example.com/"})), True)
expect("literal secret", any("placeholder" in e for e in he.validate({**base_check, "kind": "http", "url": "https://x.example.net/",
                                                                        "headers": {"Authorization": "Bearer abc"}})), True)
expect("secret placeholder ok", he.validate({**base_check, "kind": "http", "url": "https://x.example.net/", "headers": {"Authorization": "Bearer ${X_TOKEN}"}}), [])
expect("interval", any("interval" in e for e in he.validate({**base_check, "kind": "tcp", "host": "192.0.2.23", "port": 1, "interval": 90})), True)
expect("interval 60 ok", any("interval" in e for e in he.validate({**base_check, "kind": "tcp", "host": "192.0.2.23", "port": 1, "interval": 60})), False)
expect("bool is not int", any("'port' must be int" in e for e in he.validate({**base_check, "kind": "tcp", "host": "192.0.2.23", "port": True})), True)
expect("post refused", any("method" in e for e in he.validate({**base_check, "kind": "http", "url": "https://x.example.net/", "method": "POST"})), True)
expect("note required", any("'note'" in e for e in he.validate({"entity": "server:192.0.2.7", "name": "a", "kind": "tcp", "host": "192.0.2.7", "port": 22})), True)
expect("hash ignores note", he.spec_hash({**base_check, "kind": "tcp"}) == he.spec_hash({**base_check, "kind": "tcp", "note": "other"}), True)

# ---- http
r = lambda **c: he.run({"kind": "http", **c})["status"]
expect("http ok", r(url=base + "/ok", keyword="good"), "up")
expect("http keyword missing", r(url=base + "/ok", keyword="nope"), "down")
expect("http not_keyword", r(url=base + "/maint", not_keyword="maintenance"), "down")
expect("http 500", r(url=base + "/500"), "down")
expect("http 401 expected", r(url=base + "/401", expect_status=[401], keyword="unauthorized"), "up")
expect("http json equals", r(url=base + "/json", json={"path": "db.up", "equals": True}), "up")
expect("http json list index", r(url=base + "/json", json={"path": "list.1", "equals": 2}), "up")
expect("http json wrong", r(url=base + "/json", json={"path": "status", "equals": "bad"}), "down")
expect("http json exists missing", r(url=base + "/json", json={"path": "nope", "exists": True}), "down")
expect("http json exists false", r(url=base + "/json", json={"path": "nope", "exists": False}), "up")
expect("http redirect followed", r(url=base + "/redir", keyword="good"), "up")
expect("http redirect not followed", r(url=base + "/redir", follow_redirects=False, expect_status=[302]), "up")
expect("http host header", r(url=base + "/host", host_header="matrix.example.org", keyword="matrix.example.org"), "up")
expect("metrics store down is a monitoring error", r(url=base + "/api/metrics/health/a", expect_status=[200]), "error")
expect("one silent probe is down", r(url=base + "/api/metrics/health/b", expect_status=[200]), "down")
expect("monitor_error honoured only for the metrics API", r(url=base + "/other/monitor", expect_status=[200]), "down")
expect("http secret", he.run({"kind": "http", "url": base + "/auth", "headers": {"Authorization": "Bearer ${T}"}, "keyword": "Bearer s3"}, secrets={"T": "s3"})["status"], "up")
expect("http secret missing", he.run({"kind": "http", "url": base + "/auth", "headers": {"Authorization": "Bearer ${T}"}})["status"], "error")
expect("http slow", r(url=base + "/ok", max_ms=1) in ("up", "degraded"), True)
expect("http post json_body", r(url=base + "/echo", method="POST", json_body={"ping": 1}, json={"path": "ping", "equals": 1}), "up")
expect("valid post", he.validate({**base_check, "kind": "http", "url": "https://x.example.net/v1/chat/completions", "method": "POST", "json_body": {"a": 1}}), [])
expect("json_body without post", any("method" in e for e in he.validate({**base_check, "kind": "http", "url": "https://x.example.net/", "json_body": {"a": 1}})), True)
expect("http refused", r(url=f"http://127.0.0.1:{closed_port}/", timeout=2), "down")
# ---- tcp
expect("tcp up", he.run({"kind": "tcp", "host": "127.0.0.1", "port": srv.server_port})["status"], "up")
expect("tcp down", he.run({"kind": "tcp", "host": "127.0.0.1", "port": closed_port})["status"], "down")


# ---- container / systemd through a fake syndex-ro
def fake_ro(host, verb, *names):
    if verb == "state":
        rows = {"app": "/app\trunning\t0\t0001-01-01T00:00:00Z\tfalse\tfalse\thealthy",
                "sick": "/sick\trunning\t0\t0001-01-01T00:00:00Z\tfalse\tfalse\tunhealthy",
                "old": "/old\trunning\t0\t0001-01-01T00:00:00Z\tfalse\tfalse",
                "dead": "/dead\texited\t137\t2026-11-28T10:00:00Z\ttrue\tfalse\tnone"}
        if names[0] not in rows:
            raise RuntimeError("Error: No such container: " + names[0])
        return rows[names[0]] + "\n"
    if verb == "unit":
        return {"ok.service": "ok.service\tactive\trunning\tsuccess", "bad.service": "bad.service\tfailed\tfailed\texit-code"}[names[0]] + "\n"
    raise RuntimeError("not allowed: " + verb)


c = lambda name, **k: he.run({"kind": "container", "host": "192.0.2.23", "container": name, **k}, ro=fake_ro)["status"]
expect("container healthy", c("app"), "up")
expect("container unhealthy", c("sick"), "down")
expect("container unhealthy tolerated", c("sick", require_healthy=False), "up")
expect("container v1 ok", c("old"), "up")
expect("container v1 require_healthy", c("old", require_healthy=True), "error")
expect("container exited", c("dead"), "down")
expect("container missing", c("ghost"), "down")
expect("container without ro", he.run({"kind": "container", "host": "192.0.2.23", "container": "app"})["status"], "error")
u = lambda unit: he.run({"kind": "systemd", "host": "192.0.2.23", "unit": unit}, ro=fake_ro)["status"]
expect("unit active", u("ok.service"), "up")
expect("unit failed", u("bad.service"), "down")
expect("unit on v1 host", he.run({"kind": "systemd", "host": "192.0.2.23", "unit": "x"}, ro=lambda *a: (_ for _ in ()).throw(RuntimeError("not allowed: unit")))["status"], "error")

now = 1800000000
proxy = "192.0.2.60"
cert_feed = {"now": now, "certs": {proxy: [
    {"host": "app.example.net", "verified": True, "observed_at": now, "not_after": now + 13 * 86400},
    {"host": "app.home.arpa", "observed_at": now, "not_after": now - 86400},
]}}
cert_check = {"kind": "certs", "host": proxy}
expect("certificate warning with an expired internal alias", he.run({**cert_check, "scope": "trusted"}, feeds=cert_feed)["status"], "degraded")
expect("expired internal alias", he.run({**cert_check, "scope": "expiry_only"}, feeds=cert_feed)["status"], "down")
expect("all certificates by default", he.run(cert_check, feeds=cert_feed)["status"], "down")
only_public = {"now": now, "certs": {proxy: cert_feed["certs"][proxy][:1]}}
expect("no internal alias left", he.run({**cert_check, "scope": "expiry_only"}, feeds=only_public)["status"], "up")
stale_public = {"now": now, "certs": {proxy: [{**cert_feed["certs"][proxy][0], "observed_at": now - 99 * 3600}]}}
expect("no internal alias, stale data", he.run({**cert_check, "scope": "expiry_only"}, feeds=stale_public)["status"], "error")

srv.shutdown()
import subprocess  # noqa: E402
if subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "health_fields.py"), "--check"]).returncode:
    FAILS.append("hub/static/health-fields.json matches health_engine (run tools/health_fields.py)")
for f in FAILS:
    print("FAIL", f)
print(f"{'FAILED' if FAILS else 'ok'}: {len(FAILS)} failure(s)")
sys.exit(1 if FAILS else 0)
