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
import urllib.error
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
if [ "${{SSH_TEST_CONNECT_TIMEOUT:-}}" = always ] || {{
  [ "${{SSH_TEST_CONNECT_TIMEOUT:-}}" = once ] && [ ! -e {tmp}/connect-attempt ];
}}; then
  touch {tmp}/connect-attempt
  echo 'ssh: connect to host 192.0.2.5 port 22: Connection timed out' >&2
  exit 255
fi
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
        allow = p["verdict"] == "allow" and p["risk"] == "low"
        return json.dumps({"allow": allow, "why": p["why"], "command_id": 17 if allow else None}).encode()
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
assert [c[0] for c in calls] == ["SELECT lab_ssh_begin", "SELECT lab_judge_eligible", "SELECT lab_judge_record", "SELECT lab_judged_ssh_result"]
assert calls[-1][1][1] == 17 and json.loads(calls[-1][1][2]) == {"status": "completed", "attempts": 1, "code": 0}
p = judge["seen"][-1]
assert p["kind"] == "readonly" and p["verdict"] == "allow" and p["piece"] == "python3 -c 'print(6*7)'" and p["exec"] == "42"
os.environ["SSH_TEST_CONNECT_TIMEOUT"] = "once"
calls.clear()
assert check("192.0.2.5", "python3 -c 'print(6*7)'", "wazuh", "42") == "42"
assert [c[0] for c in calls].count("SELECT lab_judge_record") == 1
assert json.loads(calls[-1][1][2]) == {"status": "completed", "attempts": 2, "code": 0}
os.environ["SSH_TEST_CONNECT_TIMEOUT"] = "always"
assert "Connection timed out" in check("192.0.2.5", "python3 -V", "wazuh", "42")
assert json.loads(calls[-1][1][2]) == {"status": "connect_timeout", "attempts": 2, "code": 255}
del os.environ["SSH_TEST_CONNECT_TIMEOUT"]
assert "exit code 1" in check("192.0.2.5", "python3 -V; false", "wazuh", "42")
assert json.loads(calls[-1][1][2]) == {"status": "command_failed", "attempts": 1, "code": 1}
# the gate's safety filter still stops what it flags, and the judge never sees hard-denied commands
assert "safety filter flagged it" in check("192.0.2.5", "python3 -V; docker volume prune -f")
assert json.loads(calls[-1][1][2])["status"] == "gate_refused"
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

# Repair dry runs stop at the jumphost and only queue a review after its proof matches.
config_path = tmp / "gate.json"
gate_conf = json.loads(config_path.read_text())
config_path.write_text(json.dumps({**gate_conf, "protected_hosts": []}))
proposal = {"host": "192.0.2.5", "template": "container_start:sample-web", "command": "ignored field"}
(tmp / "remote.txt").unlink()
submitted = []
server.lab_act = lambda payload: submitted.append(payload) or {"ok": True, "status": "pending", "id": 12}
assert server.repair_shadow_request(proposal)["id"] == 12
assert not (tmp / "remote.txt").exists()
assert submitted[0]["action"] == "native_repair_shadow_request"
assert "ignored field" not in submitted[0]["command"]
config_path.write_text(json.dumps({**gate_conf, "protected_hosts": [proposal["host"]]}))
assert server.repair_shadow_request(proposal)["ok"] and len(submitted) == 2   # a protected host gets a plan to approve
assert not (tmp / "remote.txt").exists()
print("Repair dry run: matching jumphost proof queues a review without opening target SSH.")

# Native execution uses the typed plan, a successful claim, and the repair-specific pinned host key file.
import io
from unittest.mock import patch
from repair_templates import build_repair_preview

sys.path.insert(0, str(ROOT / "tools"))
import ssh_gate

known_hosts = tmp / "repair-known-hosts"
known_hosts.write_text("fixture-host-key\n")
conf = {**gate_conf, "protected_hosts": [], "native_repair_claim_url": "http://192.0.2.164:9457/internal/repair-claim",
        "native_repair_targets": {proposal["host"]: [proposal["template"]]}, "native_repair_known_hosts": str(known_hosts)}
config_path.write_text(json.dumps(conf))
plan = build_repair_preview(proposal, conf["networks"], [])
attempt = {"mode": "repair_execute", "host": plan["host"], "template": plan["template"],
           "preview_sha256": plan["preview_sha256"], "capability": "a" * 43, "id": 12}
assert ssh_gate.decide({**attempt, "command": "ignored field"}, conf)[1]
assert ssh_gate.decide({**attempt, "preview_sha256": "0" * 64}, conf)[1]
assert ssh_gate.decide({**attempt, "host": "192.0.2.6"}, conf)[1]
assert ssh_gate.decide(attempt, {**conf, "root_hosts": [proposal["host"]]})[1]
assert ssh_gate.decide(attempt, {**conf, "native_repair_claim_url": "https://example.net/internal/repair-claim"})[1]

for granted in (False, True):
    with patch.object(ssh_gate, "CONF", str(config_path)), patch.object(
        ssh_gate.sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(attempt).encode()))
    ), patch.object(ssh_gate, "claim_repair", return_value=granted), patch.object(
        ssh_gate.subprocess, "run", return_value=types.SimpleNamespace(returncode=0, stdout=b"PLAN_OK\n", stderr=b"")
    ) as target, patch("builtins.print"):
        assert ssh_gate.main() == 0
        assert target.call_count == int(granted)
        if granted:
            args = target.call_args.args[0]
            assert "StrictHostKeyChecking=yes" in args and "UserKnownHostsFile=" + str(known_hosts) in args
print("Native repair gate refuses a changed plan and opens pinned target SSH only after a claim.")

# Result classification runs with synthetic stdout only. No target SSH or claim.
for template, code, marker, expected in (
    ("cve_module_block:sctp", 0, "PLAN_CVE_MITIGATED", "verified"),
    ("cve_module_block:sctp", 1, "PLAN_CVE_MITIGATED", "failed"),
    ("unit_start:fixture.service", 0, "PLAN_CVE_MITIGATED", "failed"),
    ("unit_start:fixture.service", 0, "PLAN_OK", "verified"),
    ("cve_module_block:sctp", 1, "PLAN_STALE", "stale"),
):
    fixture = {"id": 12, "host": "192.0.2.20", "template": template, "restart_id": "", "preview_sha256": "0"*64}
    with patch.object(server, "ssh_gate_process", return_value=types.SimpleNamespace(
        returncode=0, stdout=json.dumps({"code": code, "stdout": marker + "\n"})
    )), patch.object(server, "lab_act") as store_result:
        server.run_native_repair(fixture, "fixture", "fixture")
        assert store_result.call_args.args[0]["status"] == expected
for template, reply, expected in (
    ("draft:fix", {"code": 1, "stdout": "changed\nPLAN_UNDONE\n"}, ("failed", "undone")),
    ("draft:fix", {"code": 1, "stdout": "PLAN_UNDO_FAILED\n"}, ("failed", "failed")),
    ("draft:fix", {"code": 1, "stdout": "PLAN_UNDONE\nmore output"}, ("failed", "unknown")),
    ("draft:fix", {"code": 1, "stdout": ""}, ("failed", "unknown")),
    ("draft:fix", {"refused": "no", "stdout": ""}, ("failed", None)),
    ("draft:fix", {"code": 1, "stdout": "PLAN_STALE\n"}, ("stale", None)),
    ("draft:fix", {"code": 124, "stdout": ""}, ("indeterminate", None)),
    ("unit_start:fixture.service", {"code": 1, "stdout": ""}, ("failed", None)),
):
    fixture = {"id": 12, "host": "192.0.2.20", "template": template, "restart_id": "", "preview_sha256": "0"*64, "command": "fixture"}
    with patch.object(server, "ssh_gate_process", return_value=types.SimpleNamespace(returncode=0, stdout=json.dumps(reply))), \
            patch.object(server, "lab_act") as store_result:
        server.run_native_repair(fixture, "fixture", "fixture")
        sent = store_result.call_args.args[0]
        assert (sent["status"], sent.get("undo")) == expected, (reply, sent)
print("Native repair result handling accepts the success marker for its template and a zero exit.")

# Timer and Run now share the same database claim, with an asynchronous manual execution.
scout_id = "8000000000000000"
scout_claim = {"start": True, "runtime": "native", "exec_id": scout_id, "polish": False}
scout_observations = {"hosts": [{"addr": "192.0.2.5", "src": "sweep"}]}
with patch.object(server, "NATIVE_AGENTS", True), patch.object(
    server, "SITE", {"network": {"scout_overlay": []}}
), patch.object(server, "scout_nightly_evidence", return_value=scout_observations) as acquire, patch.object(
    server, "lab_act", side_effect=[{"runtime": "n8n", "start": False}, scout_claim, {"ok": True},
                                    scout_claim, {"ok": True}]
) as action:
    assert server.run_scout_nightly(manual=True)["runtime"] == "n8n"
    acquire.assert_not_called()
    assert server.run_scout_nightly()["id"] == scout_id
    original_thread = server.threading.Thread
    started = []

    def make_thread(**kwargs):
        worker = original_thread(**kwargs)
        started.append(worker)
        return worker

    with patch.object(server.threading, "Thread", side_effect=make_thread):
        assert server.run_scout_nightly(manual=True)["id"] == scout_id
    started[0].join(timeout=5)
    assert not started[0].is_alive()
    assert [call.args[0] for call in action.call_args_list] == [
        {"action": "native_scout_claim", "manual": True, "ready": True},
        {"action": "native_scout_claim", "manual": False, "ready": True},
        {"action": "native_scout_record", "id": scout_id, "obs": scout_observations, "failure": None},
        {"action": "native_scout_claim", "manual": True, "ready": True},
        {"action": "native_scout_record", "id": scout_id, "obs": scout_observations, "failure": None},
    ]
print("Native Scout timer and Run now route through the shared claim and recording path.")

# Shadow reads the database plan, exercises acquisition, and never claims or records a run.
with patch.object(server, "lab_act", return_value={"networks": "192.0.2.0/24"}) as action, patch.object(
    server, "scout_nightly_evidence", return_value=scout_observations
) as acquire, patch("builtins.print") as output:
    assert server.scout_shadow_cli([]) == 0
    assert action.call_args_list[0].args[0] == {"action": "native_scout_shadow_plan"}
    assert action.call_count == 1
    assert acquire.call_args.args[0]["exec_id"].startswith("scout-shadow:")
    assert json.loads(output.call_args.args[0])["observations"] == 1
    assert "192.0.2." not in output.call_args.args[0]
print("Native Scout shadow reads a plan and reports counts without claiming or writing inventory.")

# Compare the saved legacy proposals to a fresh model answer without executing either.
polish_export = {"data": {"resultData": {"runData": {
    stage: [{"startTime": 1000, "data": {"main": [[{"json": row}]]}}]
    for stage, row in {
        "Ingest": {"w": {"ok": True, "new": [{"addr": "192.0.2.5", "added": True}], "unpolished": []}},
        "Build Prompt": {"max_steps": 1},
        "Parse edits": {"ops": [{"action": "cmdb_edit", "entity": "server:192.0.2.5",
                                "details": {"name": "legacy"}}]},
    }.items()
}}}}
answer = {"edits": [{"entity": "server:192.0.2.5", "details": {"name": "native", "description": "Fixture"}}]}
with patch.object(server, "lab_act", return_value={"networks": "192.0.2.0/24"}) as action, patch.object(
    server, "scout_nightly_evidence"
) as acquire, patch.object(server.sys, "stdin", io.StringIO(json.dumps(polish_export))), patch.object(
    server, "local_agent_completion", return_value={"choices": [{"message": {"content": json.dumps(answer)}}]}
) as complete, patch("builtins.print") as output:
    assert server.scout_shadow_cli(["--legacy-stdin", "--polish-only"]) == 0
    assert action.call_count == 1
    assert action.call_args.args[0] == {"action": "native_scout_shadow_plan"}
    acquire.assert_not_called()
    assert complete.call_args.args[0] == "scout"
    rendered = output.call_args.args[0]
    comparison = json.loads(rendered)
    assert comparison["matching_targets"] == 1 and comparison["native_only_targets"] == 1
    assert "192.0.2." not in rendered and "Fixture" not in rendered
print("Native Scout polish shadow compares proposal targets without applying either set of edits.")

# Approval-mode chat can queue an enrolled template through its own run, with no executor call.
approval_job = {"kind": "native_approval", "run_id": "8000000000000001"}
proposal_args = {"host": "192.0.2.5", "template": "unit_start:fixture.service",
                 "restart_id": "", "issue": "The fixture service has stopped."}
tool_call = {"id": "plan", "type": "function",
             "function": {"name": "propose_repair", "arguments": json.dumps(proposal_args)}}
with patch.object(server, "assist_native_call", return_value={"ok": True}) as lifecycle, patch.object(
    server, "repair_shadow_request", return_value={"ok": True, "status": "pending", "id": 29}
) as submit, patch.object(server, "run_native_repair") as execute, patch.object(
    server, "local_agent_completion", side_effect=[{"choices": [{"message": {"tool_calls": [tool_call]}}]},
        {"choices": [{"message": {"content": "Request 29 is pending review."}}]}]
) as model:
    reply, steps = server.assist_native_reply(approval_job, [], "Start the fixture service.")
    assert "pending review" in reply and steps[0]["ok"]
    assert submit.call_args.kwargs == {"native": True, "assistant_run": approval_job["run_id"]}
    assert submit.call_args.args[0] == proposal_args
    execute.assert_not_called()
    assert any(step.kwargs.get("step", {}).get("n") == "Queue repair proposal" for step in lifecycle.call_args_list)
    offered = model.call_args_list[0].args[3]
    assert any(tool["function"]["name"] == "propose_repair" for tool in offered)

for owner in ("n8n", "native"):
    with patch.object(server, "ASSIST_NATIVE_SAY", True), patch.object(server, "REPAIR_EXEC", True), patch.object(
        server, "chat_load", return_value={"id": "fixture", "user": "owner", "title": "Fixture", "messages": []}
    ), patch.object(server, "chat_public", return_value={}), patch.object(server, "assist_start_job") as start, patch.object(
        server, "lab_act", return_value={"runtime": owner, "ok": owner == "native", "id": approval_job["run_id"]}
    ):
        status, _ = server._assist_op("owner", {"op": "say", "id": "fixture", "text": "Start the fixture service."})
        if owner == "native":
            assert status == 200 and start.call_args.args[1] == "native_approval"
        else:
            assert status == 409
            start.assert_not_called()
print("Assistant approval chat follows ownership and queues a typed proposal without executing it.")

with patch.object(server, "SITE", {"site": {"networks": ["192.0.2.0/24"]}}), patch.object(
    server, "ssh_check", return_value="up 1 day"
) as check_host:
    expected_check = {"host": "192.0.2.5", "check": "uptime"}
    assert server.native_host_diagnostics("assistant", approval_job["run_id"], expected_check) == {"result": "up 1 day"}
    check_host.assert_called_once_with("192.0.2.5", "uptime", "assistant", approval_job["run_id"])
    for rejected in (dict(expected_check, host="198.51.100.5"), dict(expected_check, check="uptime; reboot")):
        assert "error" in server.native_host_diagnostics("assistant", approval_job["run_id"], rejected)
    assert check_host.call_count == 1
    check_host.return_value = "BLOCKED: fixture"
    assert "error" in server.native_host_diagnostics("assistant", approval_job["run_id"], expected_check)
print("Assistant approval diagnostics use fixed checks and the existing run-scoped SSH guard.")

with patch.object(server, "SITE", {"site": {"networks": ["192.0.2.0/24"]}}), patch.object(
    server, "ssh_check", return_value="workload evidence"
) as check_host:
    for check, target in (
        ("unit_state", "sample@instance.service"),
        ("unit_journal", "sample.service"),
        ("container_state", "sample-worker"),
        ("container_logs", "sample-worker"),
        ("container_networks", "sample-worker"),
        ("docker_network", "sample_default"),
        ("mounts", None),
        ("interfaces", None),
        ("routes", None),
        ("memory", None),
        ("disk_inodes", None),
        ("kernel_warnings", None),
        ("resource_pressure", None),
    ):
        args = {"host": "192.0.2.5", "check": check, "target": target}
        assert server.native_host_diagnostics("dispatcher", 1, args) == {"result": "workload evidence"}
        command = check_host.call_args.args[1]
        verdict = ssh_guard.decide(args["host"], command, {"allow": [], "calls": 0, "max_calls": 1},
                                   ["192.0.2.0/24"], [])
        assert (verdict["allowed"], verdict["mode"]) == ("yes", "read-only"), verdict
    check_host.reset_mock()
    for check, target in (("unit_journal", "--unit=other"), ("unit_state", "x.service; reboot"),
                          ("container_logs", "--follow"), ("container_state", "x/../y"),
                          ("unit_journal", None), ("memory", "unexpected")):
        assert "error" in server.native_host_diagnostics(
            "dispatcher", 1, {"host": "192.0.2.5", "check": check, "target": target})
    check_host.assert_not_called()
    request = {"host": "192.0.2.5", "check": "dependency_dns", "target": "auth.example.net"}
    for container in ("", "sample-worker"):
        assert server.native_host_diagnostics("dispatcher", 1, {**request, "container": container}) == {
            "result": "workload evidence",
        }
        command = check_host.call_args.args[1]
        verdict = ssh_guard.decide(request["host"], command, {"allow": [], "calls": 0, "max_calls": 1},
                                   ["192.0.2.0/24"], [])
        assert (verdict["allowed"], verdict["mode"]) == ("yes", "read-only"), verdict
        assert ("docker exec sample-worker" in command) == bool(container)
    check_host.return_value = "Exit code 2, no output."
    assert "no address" in server.native_host_diagnostics("dispatcher", 1, {**request, "container": ""})["result"]
    check_host.reset_mock()
    for options in ({"target": "auth.example.net; id"}, {"target": "--help"}, {"container": "--privileged"}):
        assert "error" in server.native_host_diagnostics("dispatcher", 1, {**request, "container": "", **options})
    check_host.assert_not_called()
print("Dispatcher targeted diagnostics pass the read-only guard and reject invalid workload selectors.")

# The durable result, not the model's wording, supplies the chat's approval reference.
for failed in (False, True):
    job = dict(approval_job, id="turn-fixture")
    chat = {"id": "chat-fixture", "job": job["id"], "messages": []}
    native_reply = {"side_effect": ValueError("model fixture")} if failed else {"return_value": ("No request number.", [])}
    with patch.object(server, "chat_load", return_value=chat), patch.object(server, "chat_save"), patch.object(
        server, "report_error"
    ), patch.object(server, "assist_native_reply", **native_reply), patch.object(
        server, "assist_native_call", return_value={"ok": True, "status": "error" if failed else "success",
                                                   "repair_request": 29}
    ):
        server._assist_run(job, chat["id"], "Start the fixture service.")
    assert chat["messages"][-1]["repair_request"] == 29
    assert chat["messages"][-1]["role"] == ("error" if failed else "assistant")
print("Assistant chat retains the database repair reference after a reply or model failure.")

# Compare proposals from saved evidence without invoking the database or SSH.
from repair_templates import build_repair_preview

shadow_site = {"site": {"networks": ["192.0.2.0/24"]},
               "ssh": {"native_repair_targets": {"192.0.2.5": ["unit_start:fixture.service"]}}}
shadow_plan = build_repair_preview(proposal_args, shadow_site["site"]["networks"], [])
shadow_capture = {"text": "Start the fixture service.",
                  "legacy_proposals": [{"host": shadow_plan["host"], "command": shadow_plan["command"]}]}
with patch.object(server, "SITE", shadow_site), patch.object(server, "lab_act") as database, patch.object(
    server, "ssh_gate_process"
) as gate, patch.object(server, "local_agent_completion", side_effect=[
    {"choices": [{"message": {"tool_calls": [tool_call]}}]},
    {"choices": [{"message": {"content": "Review the proposed repair."}}]},
]), patch.object(server.sys, "stdin", io.StringIO(json.dumps(shadow_capture))), patch("builtins.print") as output:
    assert server.assistant_shadow_cli([]) == 0
    database.assert_not_called()
    gate.assert_not_called()
    report = json.loads(output.call_args.args[0])
    assert report["exact_plan_matches"] == 1 and report["decision_agreement"] is True
    assert "192.0.2." not in output.call_args.args[0]
print("Assistant approval shadow compares exact plan decisions without calling the database or SSH.")

from native_agents import assistant_approval_chat

budget_prompts, transcripts = [], []
def diagnostic_model(messages, tools):
    transcripts.append(messages[:-1])
    assert messages[-1]["role"] == "user"
    budget_prompts.append(messages[-1]["content"])
    message = {"content": "Diagnostic summary."}
    if tools is not None:
        message = {"tool_calls": [{"id": str(len(budget_prompts)), "function": {
            "name": "health_summary", "arguments": "{}"}}]}
    return {"choices": [{"message": message}]}

reply, diagnostics = assistant_approval_chat([], diagnostic_model, lambda *args: {}, lambda *args: None)
assert reply == "Diagnostic summary." and len(diagnostics) == 4
assert all(f"{remaining} calls remain" in prompt for remaining, prompt in zip(range(4, 0, -1), budget_prompts))
assert "Answer from the available evidence" in budget_prompts[-1]
assert "Call one tool at a time." in transcripts[0][0]["content"]
assert all(current[:len(previous)] == previous for previous, current in zip(transcripts, transcripts[1:]))

from native_agents import assistant_readonly

batch = [{"id": str(i), "function": {"name": "health_summary", "arguments": "{}"}} for i in range(3)]
with patch.object(server, "local_agent_completion", side_effect=[
    {"choices": [{"message": {"tool_calls": batch}}]},
    {"choices": [{"message": {"content": "Diagnostic summary."}}]},
]) as complete, patch.object(server, "lab_view", return_value={}) as read:
    reply, diagnostics = assistant_readonly([], complete, read, lambda *args: None, max_calls=1)
    assert reply == "Diagnostic summary." and len(diagnostics) == 1
    read.assert_called_once()
    messages, offered = complete.call_args.args
    assert offered is None
    assert [message["tool_call_id"] for message in messages if message["role"] == "tool"] == ["0", "1", "2"]

# A queued background request must honor its caller deadline even with a long queue setting.
config = {"roles": {"overseer": {"queue_seconds": 600}}}
with patch.object(server, "_llm_flight", {"assistant": 1}), patch.object(server, "llm_priority",
        side_effect=lambda cfg, slug: 0 if slug == "assistant" else 3), patch.object(
        server._llm_cv, "wait") as wait:
    clock = [0]

    def advance(seconds):
        assert 0 < seconds <= 2
        clock[0] += seconds

    wait.side_effect = advance
    with patch.object(server.time, "monotonic", side_effect=lambda: clock[0]):
        assert not server.llm_acquire(config, "overseer", deadline=2)
    wait.assert_called_once_with(2)

# A waiting Assistant request gets the next shared endpoint slot ahead of queued background work.
model = {"base_url": "https://example.net/v1", "max_concurrent": 1}
config = {"roles": {}, "models": [model]}
waiting = {slug: server.threading.Event() for slug in ("dispatcher", "assistant")}
original_wait = server._llm_cv.wait


def track_wait(seconds):
    waiting[server.threading.current_thread().name].set()
    return original_wait(seconds)


with patch.object(server, "load_llm", return_value=config), patch.object(server._llm_cv, "wait", side_effect=track_wait):
    acquired = []

    def claim(slug):
        if server.llm_ep_acquire(config, model, 5, slug):
            acquired.append(slug)
            server.llm_ep_release(model)

    assert server.llm_ep_acquire(config, model, 0, "status")
    workers = []
    try:
        for slug in waiting:
            worker = server.threading.Thread(target=claim, args=(slug,), name=slug)
            workers.append(worker)
            worker.start()
            assert waiting[slug].wait(2)
    finally:
        server.llm_ep_release(model)
        for worker in workers:
            worker.join(timeout=6)
    assert acquired == ["assistant", "dispatcher"]
    assert not server._llm_ep_waiters

# While an Assistant turn runs a tool, Status falls back even if there is no model request in flight.
status_admissions = []


def tool_in_progress(_job, _messages, _text):
    status_admissions.append((server.llm_acquire(config, "status"),
                              server.llm_ep_acquire(config, model, 0, "status")))
    raise OSError("test turn failed")


with patch.object(server, "chat_load", return_value={"messages": []}), patch.object(
    server, "assist_native_reply", side_effect=tool_in_progress
), patch.object(server, "report_error"):
    server._assist_run({"kind": "native", "id": "test"}, "test", "Question")
assert status_admissions == [(False, False)]
assert server.llm_acquire(config, "status")
server.llm_release("status")

# Native model retries share one time budget and only retry transient errors.
from urllib.error import HTTPError

for code, calls in ((503, 2), (403, 1)):
    with patch.object(server, "local_agent_completion", side_effect=[
        HTTPError("https://example.net", code, "", {}, None), {"choices": []},
    ]) as model, patch.object(server.time, "sleep") as pause:
        if code == 503:
            assert server.retry_native_completion("dispatcher", [], 30, None, None) == {"choices": []}
            pause.assert_called_once_with(2)
            assert 0 < model.call_args.args[2] <= 30
        else:
            try:
                server.retry_native_completion("dispatcher", [], 30, None, None)
            except HTTPError as error:
                assert error.code == 403
            else:
                raise AssertionError("A forbidden request must fail")
            pause.assert_not_called()
        assert model.call_count == calls

# Native Dispatcher produces a bounded report and cannot claim stale recovery.
from datetime import datetime, timedelta, timezone
from native_agents import DISPATCH_MAX_TURNS, investigate_dispatch

for observed_at, expected_status in (
    (datetime.now(timezone.utc) - timedelta(seconds=30), "not_needed"),
    (datetime.now(timezone.utc) - timedelta(hours=2), "needs_human"),
):
    with patch.object(server, "local_agent_completion", side_effect=[
        {"choices": [{"message": {"content": "not JSON"}}]},
        {"choices": [{"message": {"content": '{"summary":"The endpoint responds.","fix_status":"not_needed"}'}}]},
    ]) as model:
        result = investigate_dispatch({"context": {"other_checks_of_this_ci": [
            {"id": "sibling", "status": "down", "detail": "Connection refused", "hourly": [0] * 1000}
        ], "checks": [{"id": "direct", "status": "down", "hourly": [0] * 1000,
                       "uptime_24h": 99.3, "spec": {"port": 8080, "internal_token": "fixture"}}]},
            "evidence": {"interval_s": 60,
            "current": {"status": "up", "at": observed_at.isoformat()}}},
            model, lambda *args: {}, lambda *args: None)
        assert result["fix_status"] == expected_status
        initial = model.call_args_list[0].args[0]
        assert "Call one tool at a time." in initial[0]["content"] and initial[-1]["content"] == f"{DISPATCH_MAX_TURNS - 1} calls remain."
        replay_context = json.loads(initial[1]["content"])
        assert replay_context["context"]["other_checks_of_this_ci"] == [
            {"id": "sibling", "status": "down", "detail": "Connection refused"}
        ]
        assert replay_context["context"]["checks"] == [
            {"id": "direct", "status": "down", "uptime_24h": 99.3, "spec": {"port": 8080}}
        ]
        assert model.call_args.args[1] is None
        assert "Format the investigation" in model.call_args.args[0][0]["content"]
print("Dispatcher retries report formatting without tools and requires fresh recovery evidence.")

# A gateway failure after a read gets one compact, tool-free report attempt.
for final in (
    {"choices": [{"message": {"content": json.dumps({
        "summary": "The uptime check was unavailable.", "fix_status": "needs_fix",
        "proposed_fix": {"host": "192.0.2.5", "template": "unit_start:fixture.service"},
    })}}]},
    urllib.error.HTTPError("http://example.net", 502, "Bad Gateway", {}, None),
):
    with patch.object(server, "local_agent_completion", side_effect=[
        {"choices": [{"message": {"tool_calls": [{"id": "uptime", "function": {
            "name": "host_diagnostics", "arguments": '{"host":"192.0.2.5","check":"uptime"}',
        }}]}}]},
        urllib.error.HTTPError("http://example.net", 502, "Bad Gateway", {}, None),
        final,
    ]) as model:
        report = investigate_dispatch({"title": "Fixture", "context": {"history": "x" * 50_000}},
                                      model, lambda *args: {"error": "Permission denied"}, lambda *args: None)
        assert report["fix_status"] == "needs_human"
        assert "proposed_fix" not in report
        assert "HTTP 502" in report["summary"]
        assert report["checks"] == ["host_diagnostics failed and its evidence was unavailable."]
        messages, offered = model.call_args.args
        assert offered is None and len(messages[1]["content"]) < 2000
        assert "Permission denied" in messages[1]["content"]
print("Dispatcher preserves its evidence when both model attempts fail and cannot send a repair.")

# A Dispatcher worker publishes its proposal once and leaves the run for review.
from native_agents import run_dispatcher_investigation

dispatch_context = {"source": "fixture", "title": "Fixture investigation"}
proposed = {"host": "192.0.2.5", "template": "unit_start:fixture.service"}
response = {"summary": "The fixture service is down.", "fix_status": "needs_fix", "proposed_fix": proposed}
dispatch_actions = []


def dispatch_action(body):
    dispatch_actions.append(body["action"])
    return {"native_dispatch_claim": {"kind": "dispatch", "exec_id": scout_id},
            "native_dispatch_context": {"ok": True, "evidence": dispatch_context},
            "native_dispatch_check": {"ok": True}, "native_dispatch_step": {"ok": True}}[body["action"]]


with patch.object(server, "local_agent_completion", return_value={
    "choices": [{"message": {"content": json.dumps(response)}}]
}) as complete, patch.object(server, "repair_shadow_request", return_value={"ok": True, "id": 29}) as propose:
    assert run_dispatcher_investigation(dispatch_action, complete, lambda *args: {},
                                       propose) == {"ok": True, "id": 29}
    assert "native_dispatch_finish" not in dispatch_actions
    propose.assert_called_once()
print("Dispatcher worker leaves a successfully queued plan waiting for manual review.")

recommendation = "Restore the missing fixture package, then verify its listener from the monitor."
rejection = "Select a standard repair template and a permitted target"
draft = {"target": "192.0.2.20", "change": "Restore package configuration",
         "preconditions": "Verify the package version and its missing file",
         "verification": "Check the listener from the monitor", "rollback": "Restore the previous file",
         "script": ""}
with patch.object(server, "local_agent_completion", return_value={
    "choices": [{"message": {"content": json.dumps({
        **response, "recommendations": [recommendation], "needs_action": [rejection], "repair_draft": draft,
    })}}]
}) as complete:
    report = run_dispatcher_investigation(
        lambda body: body["report"] if body["action"] == "native_dispatch_finish" else dispatch_action(body),
        complete, lambda *args: {}, lambda *args: {"ok": False, "error": rejection},
    )
    assert report["fix_status"] == "needs_human"
    assert report["needs_action"] == [recommendation]
    assert report["repair_draft"] == draft
    assert any(rejection in check for check in report["checks"])
print("Dispatcher surfaces the operator recommendation when its template is rejected.")

# A broken approval transport must preserve an evidence-backed draft; a report
# without enough evidence must identify the exact next check.
def unavailable_approval(*args):
    raise OSError("approval service unavailable")

with patch.object(server, "local_agent_completion", return_value={
    "choices": [{"message": {"content": json.dumps({**response, "repair_draft": draft})}}]
}) as complete:
    report = run_dispatcher_investigation(
        lambda body: body["report"] if body["action"] == "native_dispatch_finish" else dispatch_action(body),
        complete, lambda *args: {}, unavailable_approval,
    )
    assert report["fix_status"] == "needs_human" and report["repair_draft"] == draft
    assert any("Approval service unavailable" in check for check in report["checks"])
from native_agents import dispatch_partial

partial = dispatch_partial("gateway unavailable", {"kind": "tcp", "check_id": "fixture#port"}, [])
assert "fixture#port" in partial["needs_action"][0] and "bind address" in partial["needs_action"][0]

with patch.object(server, "lab_act", side_effect=[
    {"id": scout_id}, {"ok": True, "waiting": True}, {"kind": "none", "why": "empty"},
]) as dispatch:
    assert server.dispatcher_investigation_tick()["kind"] == "none"
    assert [call.args[0]["action"] for call in dispatch.call_args_list] == [
        "native_dispatch_pending", "native_dispatch_reconcile", "native_dispatch_claim",
    ]
print("Dispatcher tick checks persisted approval and claims available investigation work independently.")

# These fixtures reproduce the evidence shapes found in route recovery and smoke checks.
from native_agents import DISPATCH_CONTEXT_BYTES, DISPATCH_CONVERSATION_BYTES, dispatch_context, dispatch_json_size, dispatch_turn

now = datetime.now(timezone.utc)
route_check = {
    "check_id": "group:route:192.0.2.5:fixture#route",
    "ci": "group:route:192.0.2.5:fixture",
    "kind": "http",
    "enabled": True,
    "interval_s": 120,
    "check": {"url": "https://example.net/", "expect_status": [200, 404]},
    "current": {"status": "up", "at": now.isoformat(), "detail": "HTTP 404 in 38 ms"},
}
with patch.object(server, "local_agent_completion", return_value={"choices": [{"message": {
    "content": '{"summary":"The route is fine.","fix_status":"not_needed"}',
}}]}) as model:
    report = investigate_dispatch({"source": "health", "evidence": route_check}, model, None, lambda *_: None)
    assert report["recovery"] == "reachable" and report["fix_status"] == "needs_human"
    assert "still needs confirmation" in report["summary"]
    intermittent = {**route_check, "recent_outages": 3}
    report = investigate_dispatch({"source": "health", "evidence": intermittent}, model, None, lambda *_: None)
    assert report["recovery"] == "intermittent" and report["fix_status"] == "needs_human"

# A turn whose reasoning used the whole output cap returns no answer: the run formats what it read instead of
# failing with ValueError.
truncated = iter([{"choices": [{"message": {"content": None, "reasoning_content": "Let me assemble the evidence..."},
                                "finish_reason": "length"}]},
                  {"choices": [{"message": {"content": '{"summary":"Listener down.","fix_status":"needs_human"}'}}]}])
report = investigate_dispatch({"source": "health", "evidence": {**route_check, "current": {
    **route_check["current"], "status": "down"}}}, lambda *_a, **_k: next(truncated), None, lambda *_: None)
assert report["summary"] == "Listener down." and report["fix_status"] == "needs_human", report

verification = {
    **route_check,
    "ci": "service:192.0.2.5:fixture",
    "check_id": "service:192.0.2.5:fixture#http",
    "check": {"url": "https://example.net/ready"},
    "current": {**route_check["current"], "detail": "HTTP 200 in 5 ms"},
}
with patch.object(server, "local_agent_completion") as model:
    report = investigate_dispatch({"source": "ci", "instructions": "Verification only",
                                   "verification": [verification]}, model, None, lambda *_: None)
    assert report["fast_path"] and report["verified_checks"] == {verification["check_id"]: now.isoformat()}
    model.assert_not_called()

oversized = dispatch_context({
    "evidence": verification, "title": "Résumé", "context": {f"entry{i}": "é" * 50_000 for i in range(20)},
})
assert dispatch_json_size(oversized) <= DISPATCH_CONTEXT_BYTES and oversized["evidence"]["current"] == verification["current"]
base = [{"role": "system", "content": "System"}, {"role": "user", "content": json.dumps(oversized, ensure_ascii=False)}]
exchanges = []
for index in range(12):
    identifier = f"call-{index}"
    exchanges += [{"role": "assistant", "tool_calls": [{"id": identifier}]},
                  {"role": "tool", "tool_call_id": identifier, "content": "é" * 1300}]
guidance = {"role": "user", "content": "Answer from the available evidence."}
trimmed = dispatch_turn(base + exchanges + [guidance])
assert dispatch_json_size(trimmed) <= DISPATCH_CONVERSATION_BYTES
assert trimmed[:2] == base and trimmed[-2]["tool_call_id"] == "call-11" and trimmed[-1] == guidance
assert [m["tool_calls"][0]["id"] for m in trimmed if m["role"] == "assistant"] == [
    m["tool_call_id"] for m in trimmed if m["role"] == "tool"]
print("Dispatcher uses a bounded transcript and distinguishes verified smoke checks, HTTP 404 and intermittent failures.")

# Test the real worker adapter, including authorization failure caching across runs and deadline propagation.
def dispatch_health_action(body):
    return {"native_dispatch_pending": {}, "native_dispatch_claim": {"kind": "dispatch", "exec_id": scout_id},
            "native_dispatch_context": {"ok": True, "evidence": {
                "source": "health", "evidence": {**route_check, "check": {"url": "https://example.net:8443/chat"},
                                                "current": {**route_check["current"], "status": "down"}},
            }}, "native_dispatch_check": {"ok": True}, "native_dispatch_step": {"ok": True},
            "native_dispatch_finish": {"ok": True}}[body["action"]]


def read_unit_once():
    return {"choices": [{"message": {"tool_calls": [{"id": "test-auth", "function": {
        "name": "workload_diagnostics",
        "arguments": '{"host":"192.0.2.5","check":"unit_journal","target":"sample.service"}',
    }}]}}]}


with patch.object(server, "lab_act", side_effect=dispatch_health_action) as dispatch_action, \
        patch.object(server, "reporting_investigation_context", side_effect=lambda context: context), \
        patch.object(server, "_dispatcher_ssh_unavailable", {}), \
        patch.object(server, "native_host_diagnostics", return_value={
            "error": "Permission denied (publickey,password)",
        }) as diagnostic, \
        patch.object(server, "local_agent_completion", side_effect=[
            read_unit_once(), {"choices": [{"message": {"content": '{"summary":"Review","fix_status":"needs_human"}'}}]},
            read_unit_once(), {"choices": [{"message": {"content": '{"summary":"Review","fix_status":"needs_human"}'}}]},
        ]) as model:
    assert server.dispatcher_investigation_tick()["ok"]
    assert server.dispatcher_investigation_tick()["ok"]
    diagnostic.assert_called_once_with("dispatcher", scout_id, {
        "host": "192.0.2.5", "check": "unit_journal", "target": "sample.service",
    })
    workload_steps = [call.args[0]["step"] for call in dispatch_action.call_args_list
                      if call.args[0].get("step", {}).get("tool") == "workload_diagnostics"]
    assert workload_steps and all(step["n"] == "Check host" for step in workload_steps)
    assert model.call_args_list[1].kwargs["extra"]["_dispatcher_turn"] == "read"
    assert model.call_args.kwargs["extra"]["_dispatcher_avoid"] == "example.net:8443"
    assert model.call_args.kwargs["extra"]["_dispatcher_trace"] == f"dispatch:{scout_id}"
    assert model.call_args.args[2] <= 90

print("Dispatcher reuses authentication failures and passes deadline, model routing, and trace options to the gateway.")

diagnostic_draft = {
    "purpose": "diagnostic", "target": "192.0.2.5", "change": "Check startup ordering",
    "preconditions": "Read the local boot timing only.", "verification": "The boot ordering is shown.",
    "rollback": "No changes.", "script": "systemd-analyze critical-chain sample.service",
}

for host in ("192.0.2.5", "198.51.100.5"):
    command = diagnostic_draft["script"]
    tool_call = {"choices": [{"message": {"tool_calls": [{"id": "test-command", "function": {
        "name": "ssh_check", "arguments": json.dumps({"host": host, "command": command}),
    }}]}}]}
    report_turn = {"choices": [{"message": {"content": json.dumps({
        "summary": "Startup ordering needs review.", "fix_status": "needs_human", "repair_draft": diagnostic_draft,
    })}}]}
    with patch.object(server, "SITE", {"site": {"networks": ["192.0.2.0/24"]}}), \
            patch.object(server, "lab_act", side_effect=dispatch_health_action) as action, \
            patch.object(server, "reporting_investigation_context", side_effect=lambda context: context), \
            patch.object(server, "_dispatcher_ssh_unavailable", {}), \
            patch.object(server, "ssh_check", return_value="BLOCKED: command needs review") as ssh, \
            patch.object(server, "local_agent_completion", side_effect=[tool_call, report_turn]):
        assert server.dispatcher_investigation_tick()["ok"]
        if host == "192.0.2.5":
            ssh.assert_called_once_with(host, command, "dispatcher", scout_id)
        else:
            ssh.assert_not_called()
        assert action.call_args.args[0]["report"]["repair_draft"] == diagnostic_draft
print("Dispatcher uses the shared SSH guard for in-scope shell diagnostics and retains a blocked diagnostic draft.")

# A handback says what the operator should do: no bare "human", no gate refusal, and never nothing.
from native_agents import (DISPATCH_SOLUTION_PROMPT, actionable_handoff, assistant_readonly, dispatch_enrollment_hint,
                           dispatch_handoff, dispatch_monitoring, dispatch_next_check, dispatch_report)

for placeholder in ("human", "Human.", "N/A", "none", "Manual review", "Review the available evidence before taking action.",
                    "Select a standard repair template and a permitted target", "Standard repair target is not enrolled",
                    "too short"):
    assert not actionable_handoff(placeholder), placeholder
assert actionable_handoff("Roll back the sample-web deploy on 192.0.2.5, then watch the listener for five minutes.")
down_check = {**route_check, "ci": "service:192.0.2.5:fixture", "check_id": "service:192.0.2.5:fixture#http",
              "current": {**route_check["current"], "status": "down"}}
handback = {"summary": "The service is down.", "fix_status": "needs_human",
            "needs_action": ["human", "Review the available evidence before taking action.", "Roll back the sample-web deploy."],
            "recommendations": ["none", "Check the proxy logs after the rollback."]}
dispatch_handoff(handback, down_check)
assert handback["needs_action"] == ["Roll back the sample-web deploy."]
handback = {"summary": "The service is down.", "needs_action": ["human"], "recommendations": ["none"]}
dispatch_handoff(handback, down_check)
assert handback["needs_action"] == [dispatch_next_check(down_check)]
handback = {"summary": "The service is down.", "needs_action": ["human"], "recommendations": [], "repair_draft": draft}
dispatch_handoff(handback, {})
assert handback["needs_action"] == ["Review the proposed change, preconditions, verification and rollback in the repair draft."]

hint = dispatch_enrollment_hint({"host": "192.0.2.5", "template": "container_restart:sample-web"})
assert (hint.startswith("192.0.2.5 is not enrolled for this repair, so it needs you.")
        and '"container_restart:sample-web"' in hint and '"container_restart:*"' in hint
        and hint.endswith("restart the container sample-web by hand.")), hint
assert dispatch_enrollment_hint({"host": "192.0.2.5", "template": "cve_sysctl:kernel.io_uring_disabled=2"}) is None
print("Dispatcher handbacks carry one thing to do, name the enrollment to add, and never show a bare placeholder.")

# A report that hands the incident back without one usable line gets a single second opinion on the second-try
# model role. The second report is used only when it says what to do.
unusable = {"choices": [{"message": {"content": json.dumps({
    "summary": "The service is down.", "fix_status": "needs_human", "needs_action": ["human"], "recommendations": ["none"]})}}]}
usable = {"choices": [{"message": {"content": json.dumps({
    "summary": "The service is down.", "fix_status": "needs_human",
    "needs_action": ["Start sample.service on 192.0.2.5 and confirm the listener answers."], "recommendations": []})}}]}
context = {"source": "health", "evidence": down_check}
with patch.object(server, "local_agent_completion", return_value=unusable) as first, \
        patch.object(server, "local_agent_completion", return_value=usable) as second:
    report = investigate_dispatch(context, first, None, lambda *_: None, reformat=second)
    first.assert_called_once()
    second.assert_called_once()
    assert report["needs_action"] == ["Start sample.service on 192.0.2.5 and confirm the listener answers."]
    retry = second.call_args.args[0]
    assert retry[0]["content"].startswith(DISPATCH_SOLUTION_PROMPT) and second.call_args.args[1] is None
    assert "human" in json.loads(retry[-1]["content"])["previous_answer"]
with patch.object(server, "local_agent_completion", return_value=unusable) as first, \
        patch.object(server, "local_agent_completion", return_value=unusable) as second:
    report = investigate_dispatch(context, first, None, lambda *_: None, reformat=second)
    assert report["needs_action"] == ["human"] and first.call_count == second.call_count == 1
with patch.object(server, "local_agent_completion", return_value={"choices": [{"message": {"content": json.dumps({
        **response, "repair_draft": draft, "needs_action": ["human"], "recommendations": []})}}]}) as model:
    report = investigate_dispatch(context, model, None, lambda *_: None)
    assert model.call_count == 1 and report["repair_draft"] == draft   # the draft is the handback
with patch.object(server, "local_agent_completion", return_value=unusable) as first, \
        patch.object(server, "local_agent_completion", side_effect=OSError("gateway down")) as second:
    report = investigate_dispatch(context, first, None, lambda *_: None, reformat=second)
    assert report["summary"] == "The service is down." and report["fix_status"] == "needs_human"
print("Dispatcher asks the second-try model once for a usable handback and keeps its own report otherwise.")

# Monitoring proposals and the expected-recovery flag only travel with a handback, never with a repair proposal.
proposal = {"check_id": down_check["check_id"], "action": "path", "value": "/healthz", "host": "",
            "reason": "The service answers its health probe on /healthz since the upgrade."}
kept = dispatch_monitoring([
    proposal,
    {**proposal, "action": "park", "value": "", "reason": "The workload was switched off on purpose."},
    {**proposal, "check_id": "server:192.0.2.5#inventory", "action": "except", "value": "demo.service",
     "host": "192.0.2.5", "reason": "The unit demonstrates a failure."},
    {**proposal, "reason": " "},                                                       # no evidence
    {**proposal, "check_id": "server:192.0.2.5#inventory", "action": "except", "value": ""},   # no name
    {**proposal, "action": "reboot"},                                                  # unknown action
    {**proposal, "value": "x" * 500}, "nonsense", None,
])
assert [fix["action"] for fix in kept] == ["path", "park", "except"], kept
assert all(set(fix) == {"check_id", "action", "value", "host", "reason"} for fix in kept)
# a surplus value or host is dropped, not the proposal
assert dispatch_monitoring([{**proposal, "action": "drop_keyword", "value": "ready", "host": "192.0.2.9"},
                            {**proposal, "action": "replace_keyword", "value": "Ready now"},
                            {**proposal, "action": "replace_keyword", "value": ""}]) == [
    {**proposal, "action": "drop_keyword", "value": ""}, {**proposal, "action": "replace_keyword", "value": "Ready now"}]
partial_offer = dispatch_report(json.dumps({"summary": "s", "fix_status": "needs_human", "monitoring_fixes": [{**proposal, "reason": ""}]}))
assert "monitoring_fixes" not in partial_offer and "1 monitoring proposal(s) were incomplete" in partial_offer["checks"][-1]
# seen live: "evidence" for the reason, and unused fields left out
assert dispatch_monitoring([{"check_id": proposal["check_id"], "action": "path", "value": "/healthz", "evidence": proposal["reason"]}]) == [proposal]
assert dispatch_monitoring("none") == [] and len(dispatch_monitoring([proposal] * 5)) == 3

handback_context = {"source": "health", "title": "Fixture investigation", "evidence": down_check}


def handback_action(body):
    dispatch_actions.append(body["action"])
    return {"native_dispatch_claim": {"kind": "dispatch", "exec_id": scout_id},
            "native_dispatch_context": {"ok": True, "evidence": handback_context},
            "native_dispatch_check": {"ok": True}, "native_dispatch_step": {"ok": True},
            "native_dispatch_finish": body.get("report") or {"ok": True}}[body["action"]]


watching = {"summary": "The proxy reloaded; the check should answer again.", "fix_status": "needs_human",
            "expect_recovery": True, "needs_action": ["Read the proxy error log if the check is still down in 20 minutes."],
            "monitoring_fixes": [proposal]}
with patch.object(server, "local_agent_completion", return_value={"choices": [{"message": {"content": json.dumps(watching)}}]}) as model:
    report = run_dispatcher_investigation(handback_action, model, lambda *_: {}, lambda *_: {"ok": True})
    assert report["expect_recovery"] is True and report["monitoring_fixes"] == kept[:1]
    assert "native_dispatch_finish" in dispatch_actions
with patch.object(server, "local_agent_completion", return_value={"choices": [{"message": {"content": json.dumps({
        **watching, "fix_status": "needs_fix", "proposed_fix": {"host": "192.0.2.5", "template": "unit_start:sample.service", "restart_id": ""},
        "needs_action": ["Start sample.service on 192.0.2.5."]})}}]}) as model, \
        patch.object(server, "repair_shadow_request", return_value={"ok": True, "id": 31}) as propose:
    assert run_dispatcher_investigation(handback_action, model, lambda *_: {}, propose) == {"ok": True, "id": 31}
    sent = propose.call_args.args[1]
    assert "expect_recovery" not in sent and "monitoring_fixes" not in sent and "proposed_fix" not in sent
assert dispatch_report(json.dumps({**watching, "fix_status": "not_needed"}))["expect_recovery"] is False
print("Dispatcher carries monitoring proposals and the expected-recovery flag with a handback only.")

# The gate's refusal is replaced by what to do about the enrollment.
with patch.object(server, "local_agent_completion", return_value={"choices": [{"message": {"content": json.dumps({
    **response, "proposed_fix": {"host": "192.0.2.5", "template": "container_restart:sample-web", "restart_id": ""},
    "needs_action": ["Restart the sample-web container on 192.0.2.5."]})}}]}) as model:
    report = run_dispatcher_investigation(
        handback_action, model, lambda *_: {},
        lambda *_: {"ok": False, "error": "Standard repair target is not enrolled for this template"})
    assert report["fix_status"] == "needs_human" and report["needs_action"][0] == hint
    assert report["needs_action"][1] == "Restart the sample-web container on 192.0.2.5."
    assert any("Repair proposal could not be queued. Standard repair target is not enrolled" in check for check in report["checks"])
print("Dispatcher tells the operator which enrollment a refused repair needs.")

# A crashed workload gets its standard repair even when the model only describes it. A clean exit, or a code that
# `docker stop` also leaves, waits for the operator; a report that says to wait or park proposes nothing.
from native_agents import dispatch_has_solution, dispatch_observed, dispatch_standard_repair


def container_reads(state, name="fixture", host="192.0.2.5"):
    return {("workload_diagnostics", json.dumps({"host": host, "check": "container_state", "target": name}, sort_keys=True)):
            {"result": f"/{name} {state}"}}


workload = {"source": "health", "evidence": down_check}
described = {"fix_status": "needs_human", "summary": "The container crashed."}
start = {"host": "192.0.2.5", "template": "container_start:fixture", "restart_id": ""}
for state, expected in (("exited 1 false 0", start), ("exited 137 false 0 unhealthy", {**start, "ask": True}),
                        ("exited 0 false 0", None), ("running 0 false 3 unhealthy", {**start, "template": "container_restart:fixture"}),
                        ("running 0 false 0 healthy", None)):
    assert dispatch_standard_repair(workload, described, container_reads(state)) == expected, state
assert dispatch_standard_repair(workload, described, container_reads("exited 1 false 0", name="other")) is None
assert dispatch_standard_repair(workload, described, container_reads("exited 1 false 0", host="192.0.2.6")) is None
assert dispatch_standard_repair(workload, described, {("workload_diagnostics", json.dumps(
    {"host": "192.0.2.5", "check": "unit_state", "target": "fixture.service"})): {"result": "Id=fixture.service\nActiveState=failed"}}
    )["template"] == "unit_start:fixture.service"
for extra in ({"expect_recovery": True}, {"partial": True}, {"fix_status": "not_needed"},
              {"monitoring_fixes": [{"action": "park"}]}):
    assert dispatch_standard_repair(workload, {**described, **extra}, container_reads("exited 1 false 0")) is None, extra
for state, ask in (("exited 137 false 0", False), ("exited 0 false 0", True), ("running 0 false 0", True)):
    reads = iter([{"choices": [{"message": {"tool_calls": [{"id": "s", "function": {"name": "workload_diagnostics",
        "arguments": '{"host":"192.0.2.5","check":"container_state","target":"fixture"}'}}]}}]},
        {"choices": [{"message": {"content": json.dumps({**response, "proposed_fix": start})}}]}])
    sent = []
    run_dispatcher_investigation(handback_action, lambda *_: next(reads), lambda *_: {"result": f"/fixture {state}"},
                                 lambda run, report, fields: sent.append(fields) or {"ok": True, "id": 40})
    assert sent[0].get("ask", False) is ask, (state, sent)
print("Dispatcher proposes the standard repair its own reads call for and asks before starting a clean exit.")

# A handback on a protected host without a plan gets one second attempt that must carry a plan.
protected = {**workload, "standard_repairs": {"192.0.2.5": {"templates": ["container_start:*"], "approval": "always"}}}
bare = {"summary": "The service is down.", "fix_status": "needs_human",
        "needs_action": ["Look at the service on the protected host and decide what to do."], "recommendations": []}
question = {"text": "Should this service stay switched off?", "answers": ["Yes, leave it off", "No, start it again"]}
scripts = {"host": "192.0.2.5", "precheck_script": "test -f /etc/sample.conf", "script": "systemctl restart sample.service",
           "verify_script": "systemctl is-active --quiet sample.service", "undo_script": "true"}
runnable = {**draft, **scripts}
assert not dispatch_has_solution(protected, bare) and not dispatch_has_solution(workload, bare)
assert not dispatch_has_solution(protected, {**bare, "repair_draft": draft})   # words alone cannot be approved
for extra in ({"repair_draft": runnable}, {"question": question}, {"monitoring_fixes": [proposal]}, {"expect_recovery": True},
              {"repair_draft": {**draft, "purpose": "diagnostic"}}):
    assert dispatch_has_solution(protected, {**bare, **extra}), extra
# a host Syndex cannot change is served by the written steps
root_login = {**workload, "standard_repairs": {"192.0.2.5": {"templates": [], "approval": "always", "drafts": False}}}
assert dispatch_has_solution(root_login, {**bare, "repair_draft": draft}) and not dispatch_has_solution(root_login, bare)
answer_of = lambda body: {"choices": [{"message": {"content": json.dumps(body)}}]}
for second_answer, planned in (({**bare, "repair_draft": draft}, True), (bare, False)):
    with patch.object(server, "local_agent_completion", return_value=answer_of(bare)) as first, \
            patch.object(server, "local_agent_completion", return_value=answer_of(second_answer)) as second:
        report = investigate_dispatch(protected, first, None, lambda *_: None, reformat=second)
        assert second.call_args.args[0][0]["content"].startswith(DISPATCH_SOLUTION_PROMPT) and second.call_count == 1
        assert ("repair_draft" in report) is planned
with patch.object(server, "local_agent_completion", return_value=answer_of({**bare, "repair_draft": {
        **runnable, "script": "docker system prune -af"}})) as first, \
        patch.object(server, "local_agent_completion", return_value=answer_of({**bare, "question": question})) as second:
    report = investigate_dispatch(workload, first, None, lambda *_: None, reformat=second)
    assert "not runnable: Docker system prune" in second.call_args.args[0][0]["content"] and report["question"] == question
print("Dispatcher asks once more when a handback brings nothing to press.")

for bad in (None, {"text": "Which one?", "answers": ["Only one"]}, {"text": "Which one?", "answers": ["a", "a"]},
            {"text": "Which one?", "answers": ["a", "b", "c", "d"]}, {"text": "", "answers": ["a", "b"]}, {"text": "Which one?", "answers": "ab"}):
    assert "question" not in dispatch_report(json.dumps({**bare, "question": bad})), bad

# A runnable draft goes to the approval queue; a refused one comes back as written steps with the reason.
finished = []


def draft_action(body):
    if body["action"] == "native_dispatch_finish":
        finished.append(body["report"])
        return {"ok": True}
    return handback_action(body)


for outcome in ({"ok": True, "id": 41}, {"ok": False, "error": "the host is not enrolled for repair drafts"}):
    sent = []
    result = run_dispatcher_investigation(draft_action, lambda *_: answer_of({**bare, "repair_draft": runnable, "question": question}),
                                          lambda *_: {}, lambda run, report, fields: sent.append((report, fields)) or outcome)
    assert len(sent) == 1 and sent[0][1]["draft"]["precheck"] == scripts["precheck_script"] and sent[0][1]["host"] == "192.0.2.5"
    assert sent[0][0]["fix_status"] == "needs_fix" and sent[0][0]["repair_draft"]["offered"] and "question" not in sent[0][0]
    assert result == outcome if outcome["ok"] else finished[-1]["repair_draft"]["refused"] == outcome["error"]
assert finished[-1]["question"] == question and "offered" not in finished[-1]["repair_draft"]
for extra in ({"expect_recovery": True}, {"repair_draft": draft}):   # wait first, or nothing to run
    sent = []
    run_dispatcher_investigation(draft_action, lambda *_: answer_of({**bare, "repair_draft": runnable, **extra}),
                                 lambda *_: {}, lambda *args: sent.append(args) or {"ok": True})
    assert not sent, extra

# The hub offers a draft only for an enrolled host, has the gate confirm it, and never sends a claim hash for it.
from repair_templates import DRAFT_SCRIPTS, build_draft_preview
request = {**draft, "host": "192.0.2.5", **{part: scripts[key] for key, part in
           (("precheck_script", "precheck"), ("script", "script"), ("verify_script", "verify"), ("undo_script", "undo"))}}
draft_site = {"site": {"networks": ["192.0.2.0/24"]}, "ssh": {"repair_draft_hosts": ["192.0.2.5"], "protected_hosts": ["192.0.2.5"]}}


def confirm(sent_request, timeout):
    return types.SimpleNamespace(returncode=0, stdout=json.dumps({key: sent_request[key] for key in ("mode", "host", "preview_sha256")}))


with patch.object(server, "SITE", draft_site), patch.object(server, "REPAIR_EXEC", True), patch.object(server, "DB_DSN", "x"), \
        patch.object(server, "ssh_gate_target", return_value="gate"), patch.object(server, "ssh_gate_process", side_effect=confirm) as gate, \
        patch.object(server, "lab_act", return_value={"ok": True, "id": 42}) as stored:
    offer = lambda fields: server.repair_shadow_request({"draft": fields, "issue": "Down."}, native=True, dispatch={"id": "8", "report": {}})
    assert offer(request)["ok"]
    body, asked = stored.call_args.args[0], gate.call_args.args[0]
    assert body["action"] == "native_dispatch_propose" and "auto_claim_hash" not in body and body["template"].startswith("draft:")
    assert asked["mode"] == "draft_preview" and asked["command"] == body["command"] and scripts["script"] in body["command"]
    assert body["reason"].startswith("Repair plan\n") and "No automatic rollback" in body["reason"]
    stored.reset_mock()
    for bad in ({**request, "host": "192.0.2.6"}, {**request, "script": "rm -rf /srv/x"}, {**request, "undo": ""}):
        assert not offer(bad)["ok"], bad
    # only a Dispatcher run may offer one
    assert not server.repair_shadow_request({"draft": request}, native=True)["ok"] and not stored.called
print("Runnable drafts are offered for approval, never run on their own, and come back as steps when refused.")

# What the investigation is told, the restart identity read from the host, and recurring repairs on protected hosts.
with patch.object(server, "SITE", {"ssh": {"root_hosts": {"192.0.2.1": "router"}, "protected_hosts": ["192.0.2.7"],
        "repair_draft_hosts": ["192.0.2.7"], "native_repair_targets": {"192.0.2.5": ["compose_recover:example:engine:proxy"]},
        "native_repair_default": {"hosts": ["192.0.2.5", "192.0.2.7"], "kinds": ["container_start"]}}}):
    assert server.standard_repair_kinds("192.0.2.5") == {
        "templates": ["container_start:*", "compose_recover:example:engine:proxy"], "approval": "policy", "drafts": False}
    assert server.standard_repair_kinds("192.0.2.7") == {"templates": ["container_start:*"], "approval": "always", "drafts": True}
    assert server.standard_repair_kinds("192.0.2.1") == {"templates": [], "approval": "always", "drafts": False}
    # the same calls with and without a database in the environment
    with patch.object(server, "DB_DSN", ""), patch.object(server, "lab_act", return_value={"ok": True}) as recurring, \
            patch.object(server, "run_native_repair") as ran:
        server.run_recurring_repair({"dispatch_id": 1, "incident_id": 2, "host": "192.0.2.7", "template": "container_start:web"}, "c", "h")
        assert [call.args[0]["action"] for call in recurring.call_args_list] == ["native_recurring_skip"] and not ran.called
for template, output, expected in (("container_restart:web", "a" * 64 + " unhealthy", "a" * 64),
                                   ("container_restart:web", "a" * 64 + " healthy", ""),
                                   ("unit_restart:web.service", "b" * 32, "b" * 32), ("unit_restart:web.service", "", ""),
                                   ("container_restart:web;id", "a" * 64 + " unhealthy", "")):
    with patch.object(server, "ssh_check", return_value=output):
        assert server.observed_restart_id("192.0.2.5", template, "dispatcher", 1) == expected, template
print("Investigations see which repairs a host takes; protected hosts never repeat a repair without approval.")

# Tools are offered while the run has time for them; a named tool may show a longer result.
loop_catalog = {"peek": ("lab", None, "A read.")}
loop_replies = iter([{"choices": [{"message": {"tool_calls": [{"id": "c1", "function": {"name": "peek", "arguments": "{}"}}]}}]},
                     {"choices": [{"message": {"content": "Done."}}]}])
loop_seen = []
loop_clock = iter([True, False])


def loop_model(messages, offered):
    loop_seen.append((offered is not None, messages))
    return next(loop_replies)


answer, _steps = assistant_readonly([{"role": "user", "content": "Look"}], loop_model,
                                    lambda target, args: {"result": "x" * 9000}, lambda *_a, **_k: None,
                                    prompt="P", catalog=loop_catalog, max_calls=2, max_turns=3, serial_tools=True,
                                    tool_output_limits={"peek": 7000}, has_time=lambda: next(loop_clock))
assert answer == "Done." and [seen[0] for seen in loop_seen] == [True, False]
assert loop_seen[0][1][-1]["content"] == "2 calls remain."
assert loop_seen[1][1][-1]["content"].startswith("Time is short: answer from the available evidence.")
shown = [message for message in loop_seen[1][1] if message["role"] == "tool"][0]["content"]
assert len(shown) == 7000 + len("\n[truncated]") and shown.endswith("\n[truncated]")
loop_seen.clear()
loop_replies = iter([{"choices": [{"message": {"content": "Done."}}]}])
assert assistant_readonly([{"role": "user", "content": "Look"}], loop_model, lambda target, args: {}, lambda *_a, **_k: None,
                          prompt="P", catalog=loop_catalog, serial_tools=True, has_time=lambda: False) == ("Done.", [])
assert loop_seen[0][0] is False and loop_seen[0][1][-1]["content"].startswith("Time is short:")
print("Dispatcher offers tools while the run has time for them and asks for the report when it does not.")

# The container listing puts the containers that need a look first and stays compact.
ps_output = "\n".join([
    "api Up 2 hours", "db Up 3 days (healthy)", "worker Restarting (1) 20 seconds ago", "web Up 5 minutes (unhealthy)",
    "old Exited (137) 2 days ago", "cache Up 1 hour (healthy)", "batch Created", "mail Up 6 hours",
    *[f"service{i} Up 2 days" for i in range(40)]])
listing = server.container_listing(ps_output)
lines = listing["result"].splitlines()
assert lines[0] == "44 running, 1 unhealthy, 1 restarting, 2 stopped. Unhealthy, restarting and stopped containers are listed first.", lines[0]
assert lines[1:5] == ["batch Created", "old Exited (137) 2 days ago", "web Up 5 minutes (unhealthy)",
                      "worker Restarting (1) 20 seconds ago"], lines[1:5]
assert len(listing["result"]) < len(ps_output) + 200 and "api Up 2 hours" in lines
with patch.object(server, "ssh_check", return_value=ps_output) as ssh, \
        patch.object(server, "SITE", {"site": {"networks": ["192.0.2.0/24"]}}):
    assert server.native_host_diagnostics("dispatcher", scout_id, {"host": "192.0.2.5", "check": "running_containers"}) == listing
    assert ssh.call_args.args[1] == "docker ps -a --format '{{.Names}} {{.Status}}'"
with patch.object(server, "ssh_check", return_value="BLOCKED: refused"), \
        patch.object(server, "SITE", {"site": {"networks": ["192.0.2.0/24"]}}):
    assert server.native_host_diagnostics("dispatcher", scout_id, {"host": "192.0.2.5", "check": "running_containers"}) == {
        "error": "BLOCKED: refused"}
print("Dispatcher reads a compact container listing with the containers that need a look first.")

# The settle worker: it closes what a previous hub process left open, then gives CVE mitigations that ended without
# an answer their read-only checks. A check that could not run says nothing; only the marker means "in place".
from ipaddress import ip_network
from repair_templates import template_plan

settle_templates = ["cve_module_block:cifs", "cve_sysctl:kernel.io_uring_disabled=2", "cve_unit_mask:foo.service",
                    "cve_pkg_remove:cifs-utils", "cve_sshd_option:LoginGraceTime=0", "cve_setuid_strip:/usr/bin/pkexec"]
settle_outputs = iter(["modprobe: FATAL ...\nCVE_MITIGATED", "Exit code 1, no output.",
                       "[exit code 124 - TIMED OUT after 170 s]", "BLOCKED: refused by the guard",
                       "ssh: connect to host 192.0.2.5 port 22 [exit code 255 - ssh could not connect/authenticate]",
                       None])                                                   # a plan that cannot be built makes no SSH call
settle_expected = ["mitigated", "absent", "unknown", "unknown", "unknown", "unknown"]
settle_rows = [{"ok": True, "id": 40 + n, "host": "192.0.2.5", "template": template} for n, template in enumerate(settle_templates)]
settle_rows[5]["host"] = "198.51.100.5"                                         # outside site.networks: no plan
settle_calls, settle_results = [], []


def settle_action(body):
    if body["action"] == "native_repair_verify_claim":
        return settle_rows.pop(0) if settle_rows else {"ok": True}
    if body["action"] == "native_repair_verify":
        settle_results.append((body["id"], body["result"]))
    return {"ok": True}


def settle_ssh(host, command, agent, exec_id):
    settle_calls.append((host, command, agent, exec_id))
    return next(settle_outputs)


with patch.object(server, "lab_act", side_effect=settle_action) as settle_store, \
        patch.object(server, "ssh_gate_target", return_value=True), \
        patch.object(server, "SITE", {"site": {"networks": ["192.0.2.0/24"]}}), \
        patch.object(server, "ssh_check", side_effect=settle_ssh) as settle_ssh_check:
    server.native_repair_settle_tick()
    assert settle_results == [(40, "mitigated"), (41, "absent"), (42, "unknown")], settle_results
    assert [call.args[0]["action"] for call in settle_store.call_args_list] == [
        "native_repair_settle"] + ["native_repair_verify_claim", "native_repair_verify"] * 3   # three checks per tick
    server.native_repair_settle_tick()
    server.native_repair_settle_tick()
    assert [r[0] for r in settle_results] == [40, 41, 42, 43, 44, 45] and [r[1] for r in settle_results] == settle_expected, settle_results
    assert settle_calls[0][2:] == ("repair-native", "repair-settle-40")
    for (host, command, _agent, _exec), template in zip(settle_calls, settle_templates[:5], strict=True):
        plan = template_plan(template, host="192.0.2.5", networks=(ip_network("192.0.2.0/24"),), protected_hosts=[], covers=[])
        assert command == plan["verify"] and host == "192.0.2.5", template
    assert len(settle_calls) == 5                                   # the row without a plan made no SSH call
with patch.object(server, "lab_act", side_effect=settle_action) as settle_store, \
        patch.object(server, "ssh_gate_target", return_value=False), patch.object(server, "SITE", {"site": {"networks": []}}), \
        patch.object(server, "ssh_check") as settle_ssh_check:
    server.native_repair_settle_tick()
    assert [call.args[0]["action"] for call in settle_store.call_args_list] == ["native_repair_settle"]
    settle_ssh_check.assert_not_called()                            # without the gate nothing is checked, rows are kept
print("Settle worker closes orphaned repairs and checks ended CVE mitigations read-only, saying nothing when a check could not run.")

# The gateway negotiates structured output and drops it for providers that reject it.
from unittest.mock import Mock

provider = {"id": "fixture", "model": "fixture", "thinking_switch": True}
gateway = Mock()
gateway.headers = {}
provider_reply = server.LlmBuffered(types.SimpleNamespace(status=200, headers={}), b'{"choices":[]}')
with patch.object(server, "llm_ep_acquire", return_value=True), \
        patch.object(server, "llm_ep_release"), patch.object(server, "llm_stat"), \
        patch.object(server, "log_llm_timing"), \
        patch.object(server, "llm_request", side_effect=[
            urllib.error.HTTPError("https://example.net", 422, "Unsupported schema", {}, None),
            provider_reply,
        ]) as upstream:
    server.Handler._llm_forward(gateway, {"messages": []}, "dispatcher", [provider], Mock(), {"roles": {}},
                                {"request": "fixture", "role_wait_ms": 8, "dispatcher_turn": "report", "avoided_primary": True})
    assert json.loads(upstream.call_args_list[0].args[2])["response_format"]["type"] == "json_schema"
    assert "response_format" not in json.loads(upstream.call_args_list[1].args[2])
    gateway.send_header.assert_any_call("X-Syndex-Model-Fallback", "1")
    assert any(call.args[0] == "X-Syndex-Model-Wait-Ms" for call in gateway.send_header.call_args_list)
print("Dispatcher gateway falls back from an unsupported report schema and reports fallback and wait timing.")

# Settings uses genuine OpenSSH keys. The SSH shim above checks the normal gate protocol without networking.
import subprocess
from email.message import Message

with tempfile.TemporaryDirectory() as directory:
    directory = Path(directory)
    key_path = directory / "fixture_key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key_path], check=True)
    private_key = key_path.read_text()
    host_key = key_path.with_suffix(".pub").read_text()
    settings_file = directory / "ssh-settings.json"
    headers = Message()
    headers["Content-Type"] = "application/json"
    handler = Mock(headers=headers, send_json=lambda code, response: (code, json.loads(response)))

    def settings(body=None, user="owner", role="admin"):
        raw = json.dumps(body).encode() if body is not None else None
        return server.Handler.ssh_settings(handler, user, role, raw)

    with patch.object(server, "SSH_SETTINGS_FILE", str(settings_file)), patch.object(server, "audit") as audit:
        status, original = settings()
        assert status == 200 and original["mode"] == "deployment"
        body = {"mode": "settings", "revision": original["revision"], "host": "gate.example.net",
                "user": "agent", "port": 2222, "host_key": host_key, "private_key": private_key}
        assert settings(body, user="token:fixture")[0] == 403
        assert settings(user="viewer", role="viewer")[0] == 403
        assert settings(body | {"host": "-invalid"})[0] == 400
        assert settings(body | {"host_key": "ssh-ed25519 invalid"})[0] == 400
        assert settings(body | {"private_key": "invalid"})[0] == 400
        assert not settings_file.exists()

        status, saved = settings(body)
        assert status == 200 and saved["has_private_key"]
        assert "private_key" not in saved and settings() == (200, saved)
        assert private_key not in str(audit.call_args)
        assert stat.S_IMODE(settings_file.stat().st_mode) == 0o600
        assert settings(body)[0] == 409
        assert settings(body | {"revision": saved["revision"], "private_key": "", "port": 22})[0] == 400
        status, kept = settings(body | {"revision": saved["revision"], "private_key": ""})
        assert status == 200 and kept["has_private_key"]
        assert server.load_ssh_settings()["private_key"] == private_key

        process = server.ssh_gate_process({"host": "192.0.2.5", "command": "uptime", "allow": []}, timeout=5)
        assert process.returncode == 0 and json.loads(process.stdout)["code"] == 0
        assert settings({"mode": "disabled", "revision": kept["revision"]})[0] == 200
        assert not server.ssh_gate_target()
        assert private_key not in settings_file.read_text()
        assert settings({"mode": "deployment", "revision": settings()[1]["revision"]})[0] == 200
        assert server.ssh_gate_target() == server.SSH_GATE
print("SSH settings preserve the deployment fallback, validate keys and gate connections, and keep credentials private.")
