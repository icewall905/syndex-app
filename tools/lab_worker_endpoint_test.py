"""The hub's /internal/labagent-view|action routes for the worker timers, without a database or n8n.

Run: python3 tools/lab_worker_endpoint_test.py
"""
import json
import os
import sys
import threading
import time
import types
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.update(LAB_TOKEN="test-token", WAZUH_AGENT_TOKEN="test-wazuh", DASHBOARD_USER="owner",
                  DASHBOARD_PASSWORD="test-password", SYNDEX_DB_DSN="dbname=syndex_test",
                  SYNDEX_LAB_WORKER_IPS="127.0.0.1", USERS_FILE="/nonexistent/users.json",
                  SYNDEX_MATRIX_HOOK_SECRET="m" * 32, SYNDEX_MATRIX_HOOK_FORWARD="matrix-example")
sys.modules.setdefault("psycopg", types.ModuleType("psycopg"))   # the stubs below replace every database call
sys.path[:0] = [str(ROOT / "hub"), str(ROOT / "tools")]
import server  # noqa: E402

calls = []
server.lab_action_reply = lambda raw, timeout=40: calls.append(("action", json.loads(raw), timeout)) or b'{"ok":true,"job":null}'
server.lab_view_reply = lambda qs, timeout: calls.append(("view", qs, timeout)) or b'{"servers":[]}'

httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
threading.Thread(target=httpd.serve_forever, daemon=True).start()
hub = f"http://127.0.0.1:{httpd.server_address[1]}"


def request(path, body=None, token="test-token"):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(hub + path, data=data, headers={"X-Lab-Token": token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


# The workers' own transport, pointed at the hub through SYNDEX_LAB_HUB.
os.environ["SYNDEX_LAB_HUB"] = hub
import siteconf  # noqa: E402
import cmdb_worker  # noqa: E402

base = siteconf.lab_base()
assert base == hub + "/internal", base
assert cmdb_worker.call(base, "test-token", "/labagent-action", {"action": "cmdb_claim", "actor": "worker"}) == {"ok": True, "job": None}
assert cmdb_worker.call(base, "test-token", "/labagent-view?view=inventory&slug=") == {"servers": []}
assert calls[0][:2] == ("action", {"action": "cmdb_claim", "actor": "worker"}) and calls[0][2] == 120
assert calls[1][0] == "view" and calls[1][1] == "view=inventory&slug=" and calls[1][2] >= 60

# The actor is one of the worker actors; anything else is recorded as the worker.
request("/internal/labagent-action", {"action": "patch_poll", "plan_id": 1, "actor": "patch"})
request("/internal/labagent-action", {"action": "patch_poll", "plan_id": 1, "actor": "admin"})
assert [c[1]["actor"] for c in calls[-2:]] == ["patch", "worker"]

# Refusals never reach the database.
before = len(calls)
assert request("/internal/labagent-action", {"action": "cmdb_claim"}, token="wrong")[0] == 403
assert request("/internal/labagent-action", {"action": "approve_plan", "id": 1})[0] == 400
assert request("/internal/labagent-action", ["cmdb_claim"])[0] == 400
assert request("/internal/labagent-view?view=users")[0] == 400
assert request("/internal/labagent-view?view=inventory", token="wrong")[0] == 403
server.LAB_WORKER_IPS = frozenset(("192.0.2.10",))
assert request("/internal/labagent-view?view=inventory")[0] == 404
server.LAB_WORKER_IPS = frozenset(("127.0.0.1",))
assert len(calls) == before

# Inbound webhooks: checked here, answered 202, handed to the n8n webhook in the background.
forwarded = threading.Event()
sent = []
server.n8n = lambda path, method="GET", body=None, headers=None, timeout=40: (
    sent.append((path, method, body, headers)), forwarded.set(), b"{}")[-1]


def hook(path, body, method="POST", headers=None):
    req = urllib.request.Request(hub + path, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


alert = json.dumps({"rule": {"id": "5710", "level": 10}}).encode()
assert hook("/hooks/wazuh-alert", alert, headers={"X-Wazuh-Token": "test-wazuh", "Content-Type": "application/json"}) == 202
assert forwarded.wait(5) and sent[-1][:3] == ("wazuh-alert-agent", "POST", alert)
assert sent[-1][3]["X-Wazuh-Token"] == "test-wazuh"
forwarded.clear()
event = b'--x\r\nContent-Disposition: form-data; name="event"\r\n\r\n{"content":{"body":"hi"}}\r\n--x--\r\n'
kind = "multipart/form-data; boundary=x"
assert hook("/hooks/matrix/" + "m" * 32, event, "PUT", {"Content-Type": kind}) == 202
assert forwarded.wait(5) and sent[-1][:3] == ("matrix-example", "PUT", event) and sent[-1][3]["Content-Type"] == kind
count = len(sent)
assert hook("/hooks/wazuh-alert", alert, headers={"X-Wazuh-Token": "wrong"}) == 404
assert hook("/hooks/wazuh-alert", alert) == 404
assert hook("/hooks/matrix/" + "n" * 32, event, "PUT") == 404
assert hook("/hooks/wazuh-alert", b"", headers={"X-Wazuh-Token": "test-wazuh"}) == 400
assert hook("/hooks/matrix/" + "m" * 32, event, "DELETE") in (405, 501)
time.sleep(0.2)
assert len(sent) == count

# Settings > Inbound webhooks: admins see the Matrix address with its secret; others do not.
import base64  # noqa: E402


def settings_hooks(auth):
    req = urllib.request.Request(hub + "/api/hooks", headers={"Authorization": "Basic " + base64.b64encode(auth.encode()).decode()})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, None


status, shown = settings_hooks("owner:test-password")
assert status == 200 and shown["matrix"]["url"].endswith("/hooks/matrix/" + "m" * 32) and shown["matrix"]["method"] == "PUT"
assert shown["wazuh"]["url"].endswith("/hooks/wazuh-alert") and "test-wazuh" not in json.dumps(shown)
assert settings_hooks("owner:wrong")[0] == 401

# Wazuh stats and plain actions go straight to SQL; actions that start an LLM run still go to the n8n workflow.
queries = []
server.db_call = lambda query, params, timeout: queries.append((query, params)) or b'{"ok":true}'
sent.clear()
assert server.wazuh_stats_reply() == b'{"ok":true}' and queries[-1] == ("SELECT wazuh_stats(%s)::text", ("test-wazuh",))
assert server.wazuh_act({"action": "snooze", "id": 7, "note": "\u00e6"}) == {"ok": True}
assert "wazuh_action" in queries[-1][0] and json.loads(queries[-1][1][1]) == {"action": "snooze", "id": 7, "note": "\u00e6"}
for action in sorted(server.WAZUH_LLM_ACTIONS):
    server.wazuh_act({"action": action, "id": 7})
assert [x[0] for x in sent] == ["wazuh-agent-action"] * len(server.WAZUH_LLM_ACTIONS) and len(queries) == 2

# Without SYNDEX_LAB_HUB the workers keep the n8n webhook base.
del os.environ["SYNDEX_LAB_HUB"]
os.environ["N8N_BASE"] = "https://n8n.example.net/webhook/"
assert siteconf.lab_base() == "https://n8n.example.net/webhook"
httpd.shutdown()
print("Worker routes, inbound webhooks and Wazuh SQL routing: tokens, source IP, allowlists, actor, forwarding, and the SYNDEX_LAB_HUB switch.")
