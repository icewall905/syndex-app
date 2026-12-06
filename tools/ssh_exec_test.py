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
assert not server.repair_shadow_request(proposal)["ok"] and len(submitted) == 1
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

budget_prompts = []
def diagnostic_model(messages, tools):
    budget_prompts.append(messages[0]["content"])
    message = {"content": "Diagnostic summary."}
    if tools is not None:
        message = {"tool_calls": [{"id": str(len(budget_prompts)), "function": {
            "name": "health_summary", "arguments": "{}"}}]}
    return {"choices": [{"message": message}]}

reply, diagnostics = assistant_approval_chat([], diagnostic_model, lambda *args: {}, lambda *args: None)
assert reply == "Diagnostic summary." and len(diagnostics) == 4
assert all(f"{remaining} calls remain" in prompt for remaining, prompt in zip(range(4, 0, -1), budget_prompts))
assert "Answer from the available evidence" in budget_prompts[-1]

# Native Dispatcher produces a bounded report and cannot claim stale recovery.
from datetime import datetime, timedelta, timezone
from native_agents import investigate_dispatch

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
        ]}, "evidence": {"interval_s": 60,
            "current": {"status": "up", "at": observed_at.isoformat()}}},
            model, lambda *args: {}, lambda *args: None)
        assert result["fix_status"] == expected_status
        assert "Call one tool at a time. 9 calls remain." in model.call_args_list[0].args[0][0]["content"]
        replay_context = json.loads(model.call_args_list[0].args[0][1]["content"])
        assert replay_context["context"]["other_checks_of_this_ci"] == [
            {"id": "sibling", "status": "down", "detail": "Connection refused"}
        ]
        assert model.call_args.args[1] is None
print("Dispatcher retries report formatting without tools and requires fresh recovery evidence.")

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

with patch.object(server, "lab_act", side_effect=[{"id": scout_id}, {"ok": True, "waiting": True}]) as dispatch:
    assert server.dispatcher_investigation_tick()["waiting"]
    assert [call.args[0]["action"] for call in dispatch.call_args_list] == [
        "native_dispatch_pending", "native_dispatch_reconcile",
    ]
print("Dispatcher tick resumes repair review from persisted state before claiming another job.")
