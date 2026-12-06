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

# Autosave uses the configured hub. Only the health worker may apply check files.
import health
health.view("health_edits")
assert calls[-1][:2] == ("view", "view=health_edits&slug=")
configured_worker = server.HEALTH_WORKER_IP
server.HEALTH_WORKER_IP = "192.0.2.10"
assert request("/internal/labagent-action", {"action": "health_sync_batch"})[0] == 400
server.HEALTH_WORKER_IP = "127.0.0.1"
assert request("/internal/labagent-action", {"action": "health_sync_batch", "actor": "operator"})[0] == 200
assert calls[-1][1]["actor"] == "deploy"
server.HEALTH_WORKER_IP = configured_worker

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
legacy_n8n_transport = server.n8n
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

# wazuh.runtime = native: the hub stores the alert itself (native_wazuh_ingest) and forwards nothing.
legacy_reply = server.lab_action_reply
replies = iter([{"runtime": "native", "queued": True, "disposition": "new"},
                {"runtime": "native", "queued": False, "disposition": "deduped"},
                {"runtime": "native", "rejected": True},
                {"runtime": "n8n"}])
server.lab_action_reply = lambda raw, timeout=40: calls.append(("action", json.loads(raw), timeout)) or json.dumps(next(replies)).encode()
headers = {"X-Wazuh-Token": "test-wazuh", "Content-Type": "application/json"}
assert hook("/hooks/wazuh-alert", alert, headers=headers) == 202 and server._wazuh_native_wake.is_set()
assert calls[-1][1] == {"action": "native_wazuh_ingest", "token": "test-wazuh", "alert": json.loads(alert)}
server._wazuh_native_wake.clear()
assert hook("/hooks/wazuh-alert", alert, headers=headers) == 202 and not server._wazuh_native_wake.is_set()
assert hook("/hooks/wazuh-alert", alert, headers=headers) == 404   # the database's token disagrees
assert hook("/hooks/wazuh-alert", b"[1]", headers=headers) == 400
time.sleep(0.2)
assert len(sent) == count
assert hook("/hooks/wazuh-alert", alert, headers=headers) == 202   # n8n still owns intake: forwarded
assert forwarded.wait(5) and sent[-1][:3] == ("wazuh-alert-agent", "POST", alert)
forwarded.clear()


def broken(raw, timeout=40):
    raise OSError("database down")


server.lab_action_reply = broken   # no database: n8n's wazuh_ingest still takes the native path after takeover
assert hook("/hooks/wazuh-alert", alert, headers=headers) == 202 and forwarded.wait(5)
forwarded.clear()
server.lab_action_reply = legacy_reply

# Native Matrix decodes Hookshot's multipart event and fails closed if SQL is unavailable.
server.MATRIX_NATIVE = True
server._matrix_client = types.SimpleNamespace(room_id="!room:example.net", user_id="@bot:example.net")
matrix_path = "/hooks/matrix/" + "m" * 32
matrix_event = {"event_id": "$fixture", "room_id": "!room:example.net", "sender": "@reader:example.net",
                "type": "m.room.message", "content": {"msgtype": "m.text", "body": "Hello"}}
matrix_body = b'--x\r\nContent-Disposition: form-data; name="event"\r\n\r\n' + json.dumps(matrix_event).encode() + b'\r\n--x--\r\n'
replies = iter([{"runtime": "native", "ok": True}, {"runtime": "native", "ok": True}, {"runtime": "n8n"}])
server.lab_action_reply = lambda raw, timeout=40: calls.append(("action", json.loads(raw), timeout)) or json.dumps(next(replies)).encode()
before = len(sent)
assert hook(matrix_path, matrix_body, "PUT", {"Content-Type": kind}) == 202
assert calls[-1][1]["event"]["event_id"] == "$fixture"
assert hook(matrix_path, event, "PUT", {"Content-Type": kind}) == 202  # Valid JSON event that is not for this room.
assert calls[-1][1]["event"] is None
assert len(sent) == before
assert hook(matrix_path, matrix_body, "PUT", {"Content-Type": kind}) == 202
assert forwarded.wait(5) and sent[-1][:3] == ("matrix-example", "PUT", matrix_body)
forwarded.clear()
server.lab_action_reply = broken
assert hook(matrix_path, matrix_body, "PUT", {"Content-Type": kind}) == 503
assert not forwarded.is_set()
server.MATRIX_NATIVE = False
server._matrix_client = None
server.lab_action_reply = legacy_reply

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

# Wazuh stats and plain actions (bulk too) go straight to SQL; actions that start an LLM run go to the n8n
# workflow while n8n owns Wazuh, and to the native queues (wazuh_native_request) once wazuh.runtime = native.
queries, runtime = [], [b'{"runtime":"n8n"}']
server.db_call = lambda query, params, timeout: queries.append((query, params)) or (
    runtime[0] if "wazuh_native_request" in query else b'{"ok":true}')
sent.clear()
assert server.wazuh_stats_reply() == b'{"ok":true}' and queries[-1] == ("SELECT wazuh_stats(%s)::text", ("test-wazuh",))
assert server.wazuh_act({"action": "snooze", "id": 7, "note": "\u00e6"}) == {"ok": True}
assert "wazuh_action" in queries[-1][0] and json.loads(queries[-1][1][1]) == {"action": "snooze", "id": 7, "note": "\u00e6"}
assert server.wazuh_act({"action": "bulk", "op": "reanalyze", "group_ids": [7]}) == {"ok": True}
assert "wazuh_action(" in queries[-1][0] and not sent
for action in sorted(server.WAZUH_LLM_ACTIONS):
    server.wazuh_act({"action": action, "id": 7})
assert [x[0] for x in sent] == ["wazuh-agent-action"] * len(server.WAZUH_LLM_ACTIONS)
assert sum("wazuh_native_request" in q for q, _ in queries) == len(server.WAZUH_LLM_ACTIONS)
sent.clear()
server._wazuh_native_wake.clear(); server._wazuh_check_wake.clear()
runtime[0] = b'{"ok":true,"run":"investigate","runtime":"native"}'
assert server.wazuh_act({"action": "investigate", "group_id": 7, "note": "why"})["run"] == "investigate"
assert server._wazuh_check_wake.is_set() and not server._wazuh_native_wake.is_set() and not sent
runtime[0] = b'{"ok":true,"run":"analyze","runtime":"native"}'
assert server.wazuh_act({"action": "reanalyze", "group_id": 7})["run"] == "analyze" and server._wazuh_native_wake.is_set()
runtime[0] = b'{"ok":false,"error":"Saved agent plans are manual-only"}'
assert server.wazuh_act({"action": "approve_saved_plan", "group_id": 7})["ok"] is False and not sent

# The public API must keep this pilot unavailable by default and refuse API tokens.
admin = "Basic " + base64.b64encode(b"owner:test-password").decode()
dry_run = {"action": "native_repair_shadow_request", "host": "192.0.2.23", "template": "container_start:sample-web"}
pilot_calls = []
server.repair_shadow_request = lambda body: pilot_calls.append(body) or {"ok": True, "id": 12}
server.token_user = lambda _: ("token:pilot-fixture", "admin")
server.SSH_GATE = "agent@gate.example.net"
server.REPAIR_SHADOW = False


def pilot(body, auth=admin, content_type="application/json"):
    return hook("/api/lab/action", json.dumps(body).encode(),
                headers={"Authorization": auth, "Content-Type": content_type})


assert pilot(dry_run) == 404 and pilot_calls == []
server.REPAIR_SHADOW = True
assert pilot(dry_run, "Bearer fixture") == 403
assert pilot(dry_run, content_type="text/plain") == 403
assert pilot_calls == []
assert pilot(dry_run) == 200 and pilot_calls == [dry_run]
server.REPAIR_SHADOW = False
assert pilot({"action": "native_repair_shadow_cancel", "id": -1}) == 400
assert pilot({"action": "native_repair_shadow_cancel", "id": 12}) == 200
assert calls[-1][1] == {"action": "native_repair_shadow_cancel", "id": 12}

# The retired collector leaves stored legacy Replay reachable and only native runs cancelable.
server.NATIVE_COLLECTOR = True
sent.clear()
req = urllib.request.Request(hub + "/api/lab/live?slug=dispatcher&id=23", headers={"Authorization": admin})
with urllib.request.urlopen(req, timeout=5) as response:
    assert response.status == 200
assert calls[-1][1] == {"action": "run", "slug": "dispatcher", "id": "23"}
assert pilot({"action": "cancel_run", "slug": "dispatcher", "id": "23"}) == 409
assert pilot({"action": "cancel_run", "slug": "dispatcher", "id": "8000000000000001"}) == 200
assert calls[-1][1]["action"] == "native_cancel" and not sent
server.NATIVE_COLLECTOR = False

# Exiting installations cannot silently acknowledge an alert or Matrix event via a retired workflow.
server.N8N_EXIT = True
server.lab_action_reply = broken
server.db_call = lambda *args: (_ for _ in ()).throw(OSError("fixture database unavailable"))
forwarded.clear()
assert hook("/hooks/wazuh-alert", alert, headers=headers) == 503
assert hook(matrix_path, matrix_body, "PUT", {"Content-Type": kind}) == 503
assert pilot({"action": "kuma_run_late", "command_id": 12}) == 409
assert not forwarded.is_set()
try:
    legacy_n8n_transport("never-request-this")
except OSError as error:
    assert str(error) == "Legacy n8n transport is disabled"
else:
    raise AssertionError("Native-only mode allowed a legacy network request")
server.N8N_EXIT = False

# Without SYNDEX_LAB_HUB the workers keep the n8n webhook base.
del os.environ["SYNDEX_LAB_HUB"]
os.environ["N8N_BASE"] = "https://n8n.example.net/webhook/"
assert siteconf.lab_base() == "https://n8n.example.net/webhook"
os.environ["SYNDEX_N8N_EXIT"] = "1"
try:
    siteconf.lab_base()
except SystemExit as error:
    assert "SYNDEX_LAB_HUB" in str(error)
else:
    raise AssertionError("Native-only worker mode accepted N8N_BASE")
# Delivery is independent of Inbox notifications and acknowledges only a confirmed publish.
config = {
    "server": "https://ntfy.example.net", "topic": "fixture", "token": "",
    "enabled": False, "wazuh_digest": True,
}
counts = {"needs_action": 9, "events": 30, "suppressed": 1, "false_positive": 4, "stuck": 0}
jobs = []
messages = []
os.environ["SYNDEX_NATIVE_WAZUH"] = "1"
server.DB_DSN = "fixture"
server.load_ntfy = lambda: config.copy()


def digest_action(body):
    jobs.append(body)
    return {"ok": True, "claimed": body.get("ready", False), "counts": counts}


def fail_digest(*args):
    raise ValueError("fixture publish failed")


server.lab_act = digest_action
server.publish_ntfy = lambda *args: messages.append(args)
server.check_ntfy_wazuh_digest()
assert [j["action"] for j in jobs] == ["native_wazuh_digest_claim", "native_wazuh_digest_finish"]
assert jobs[0]["lease"] == jobs[1]["lease"]
assert messages[0][1] == "Wazuh hourly digest" and "9 findings" in messages[0][2]
jobs.clear()
config["wazuh_digest"] = False
server.check_ntfy_wazuh_digest()
assert len(jobs) == 1 and not jobs[0]["ready"] and len(messages) == 1
jobs.clear()
assert server.ntfy_op({"op": "test_wazuh_digest"})[0] == 200
assert not jobs and messages[-1][1] == "Wazuh digest test"
config["wazuh_digest"] = True
server.publish_ntfy = fail_digest
try:
    server.check_ntfy_wazuh_digest()
except ValueError as error:
    assert str(error) == "fixture publish failed"
else:
    raise AssertionError("Digest publish failure was swallowed")
assert [j["action"] for j in jobs] == ["native_wazuh_digest_claim", "native_wazuh_digest_retry"]
assert jobs[0]["lease"] == jobs[1]["lease"]

httpd.shutdown()
print("Worker routes, inbound webhooks and Wazuh SQL routing: tokens, source IP, allowlists, actor, forwarding, and the SYNDEX_LAB_HUB switch.")
