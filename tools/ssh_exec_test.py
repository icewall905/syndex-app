"""The native read-only SSH executor end to end, without a database, jumphost or target host:
hub ssh_check -> fake ssh (gate mode) -> tools/ssh_gate.py -> fake ssh (host mode) -> the wrapper under sh locally.

Run: python3 tools/ssh_exec_test.py
"""
import json
import os
import stat
import sys
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
tmp = Path(tempfile.mkdtemp())
(tmp / "gate.json").write_text(json.dumps({"networks": ["192.0.2.0/24"], "domains": ["example.net"], "root_hosts": ["192.0.2.1"]}))
fake = tmp / "ssh"
fake.write_text(f"""#!/bin/sh
# gate mode (the hub's call ends with -T <gate>): run the gate; host mode: run the remote script here with sh
for a; do last=$a; done
case " $* " in *" -T "*) SYNDEX_SSH_GATE_CONF={tmp}/gate.json exec {sys.executable} {ROOT}/tools/ssh_gate.py;; esac
echo "$*" > {tmp}/remote.txt
echo "$last" | sed 's/ | sudo -n -H sh$//; s/ | sh$//' | sh | sh
""")
fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
os.environ["PATH"] = f"{tmp}:{os.environ['PATH']}"
os.environ.update(LAB_TOKEN="test-token", WAZUH_AGENT_TOKEN="test-wazuh", DASHBOARD_USER="owner", DASHBOARD_PASSWORD="x",
                  SYNDEX_DB_DSN="dbname=syndex_test", SYNDEX_SSH_GATE="agent@gate.example.net", SYNDEX_SSH_GATE_DIR=str(tmp),
                  USERS_FILE="/nonexistent/users.json", OVERSEER_OFF="1")
sys.modules.setdefault("psycopg", types.ModuleType("psycopg"))
sys.path[:0] = [str(ROOT / "hub")]
import server  # noqa: E402

server.SITE = {"site": {"networks": ["192.0.2.0/24"], "domains": ["example.net"]}}
calls, ctx = [], {"calls": 1, "max_calls": 25, "blocked": 0, "max_blocked": 5, "elapsed_s": 0, "max_minutes": 20,
                  "granted": False, "allows_power": False, "allow": ["systemd-analyze"], "judge_mode": "off"}


judge = {"eligible": True, "answer": '{"verdict": "allow", "risk": "low", "why": "reads only"}', "seen": []}


def db_call(query, params, timeout):
    calls.append((query.split("(")[0], params))
    if "lab_ssh_begin" in query:
        return json.dumps(ctx).encode()
    if "lab_judge_eligible" in query:
        return json.dumps({"ok": judge["eligible"]}).encode()
    if "lab_judge_record" in query:   # kuma_judge_record: only allow + low passes
        p = json.loads(params[1]); judge["seen"].append(p)
        return json.dumps({"allow": p["verdict"] == "allow" and p["risk"] == "low", "why": p["why"]}).encode()
    return json.dumps({"ok": True, "blocked": 1}).encode()


def completion(role, messages, timeout, tools=None, extra=None):
    assert role == "judge" and extra == {"temperature": 0} and "Command to judge" in messages[1]["content"]
    if judge["answer"] is None:
        raise OSError("model down")
    return {"choices": [{"message": {"content": judge["answer"]}}]}


server.local_agent_completion = completion


server.db_call = db_call
check = server.ssh_check
assert check("192.0.2.5", "echo 'hello world' | wc -w", "wazuh", "42") == "2", check("192.0.2.5", "echo hi", "wazuh", "42")
assert "agent@192.0.2.5" in (tmp / "remote.txt").read_text()
assert calls[0] == ("SELECT lab_ssh_begin", ("test-token", "42", "192.0.2.5")) and len(calls) == 1
check("192.0.2.1", "uptime >/dev/null; true")
assert "root@192.0.2.1" in (tmp / "remote.txt").read_text()
assert check("192.0.2.5", "printf 'a\\nb' >&2; false") == "[stderr]\na\nb\n\n[exit code 1]"
assert check("192.0.2.5", "true") == "Command ran successfully but produced no output."
long = check("192.0.2.5", "seq 1 3000")
assert "chars cut" in long and long.endswith("3000") and len(long) < 4200

# refused by the hub: counted and logged, never sent
calls.clear()
r = check("192.0.2.5", "systemctl restart nginx", "wazuh", "42")
assert r.startswith("BLOCKED: systemctl: read subcommands only") and [c[0] for c in calls] == ["SELECT lab_ssh_begin", "SELECT lab_ssh_block"]
assert calls[1][1][2:5] == ("wazuh", "192.0.2.5", "systemctl restart nginx")
ctx["blocked"] = 5
assert "already BLOCKED" in check("192.0.2.5", "uptime")
ctx["blocked"] = 0

# a read-only rule from the database reaches the gate, which applies it again
assert "BLOCKED" not in check("192.0.2.5", "systemd-analyze --version >/dev/null; echo ok")
# the gate refuses on its own when the hub's guard is looser than it (simulated: the hub skips its guard)
import ssh_guard  # noqa: E402
orig = ssh_guard.decide
ssh_guard.decide = lambda host, command, ctx, nets, domains=(): {"allowed": "yes", "host": host, "command": command, "mode": "read-only"}
errors = []
server.report_error = lambda *a, **k: errors.append(a)
r = check("192.0.2.5", "touch /tmp/x")
ssh_guard.decide = orig
assert r.startswith('BLOCKED: "touch" is not on the read-only allowlist') and "(jumphost gate)" in r and errors
# safety judge: a parser refusal with the judge on goes to the model; allow + low runs it through the gate's filter
ctx["judge_mode"] = "readonly"
calls.clear()
assert check("192.0.2.5", "python3 -c 'print(6*7)'", "wazuh", "42") == "42"
assert [c[0] for c in calls] == ["SELECT lab_ssh_begin", "SELECT lab_judge_eligible", "SELECT lab_judge_record"]
p = judge["seen"][-1]
assert p["kind"] == "readonly" and p["verdict"] == "allow" and p["piece"] == "python3 -c 'print(6*7)'" and p["exec"] == "42"
# the gate's safety filter still stops what it flags, and the judge never sees hard-denied commands
assert "safety filter flagged it" in check("192.0.2.5", "python3 -V; docker volume prune -f")
calls.clear()
assert check("192.0.2.5", "reboot").startswith("BLOCKED: hard-denied") and "SELECT lab_judge_eligible" not in [c[0] for c in calls]
# deny, medium risk, garbage and a model error all block (and count)
for answer in ('{"verdict": "deny", "risk": "low", "why": "writes"}', '{"verdict": "allow", "risk": "medium", "why": "?"}', "no json", None):
    judge["answer"] = answer; calls.clear()
    assert check("192.0.2.5", "python3 -V").startswith('BLOCKED: "python3"'), answer
    assert calls[-1][0] == "SELECT lab_ssh_block"
assert judge["seen"][-1]["why"].startswith("judge failed: OSError") and judge["seen"][-1]["verdict"] == "deny"
judge["eligible"], judge["answer"] = False, '{"verdict": "allow", "risk": "low", "why": "x"}'
n = len(judge["seen"])
assert check("192.0.2.5", "python3 -V").startswith("BLOCKED") and len(judge["seen"]) == n
ctx["judge_mode"] = "off"

# approved fix runs stay on n8n until the change executor
ctx["granted"] = True
assert "approved fix runs" in check("192.0.2.5", "systemctl restart nginx")
print("Native SSH executor: hub guard, budget/audit calls, safety judge, gate re-check and filter, root hosts, output format.")
