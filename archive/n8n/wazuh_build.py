#!/usr/bin/env python3
"""Generate the wazuh-ssh-guard workflow JSON (n8n/generated/wazuh-ssh-guard.json).

The Guard node's code lives in n8n/wazuh_guard.js (test: node n8n/wazuh_guard_test.js).
wazuh-alert-agent has no builder: n8n/workflows/wazuh-alert-agent.json (published from your live copy in site/n8n/live/
by tools/sanitize_workflow.py) is its source; push it with tools/push_workflow.py (the old generator here described a design that is gone)."""
# real site values: when run from a repo checkout, run a rendered copy instead (tools/sitevals.py run)
if __name__ == "__main__" and not __import__("os").environ.get("SYNDEX_RENDERED") and __import__("os").path.exists(__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "site", "values.tsv")):
    __import__("os").execv(__import__("sys").executable, [__import__("sys").executable, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "tools", "sitevals.py"), "run", __import__("os").path.abspath(__file__), *__import__("sys").argv[1:]])
import json, os, sys, uuid

S = sys.argv[1] if len(sys.argv) > 1 else __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "generated")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from n8nids import cred, wf as wf_ref  # noqa: E402
GUARD_ID = wf_ref("wazuh-ssh-guard")
PG = cred("db")


def node(name, typ, tv, params, pos, **extra):
    n = {"id": str(uuid.uuid5(uuid.NAMESPACE_URL, "wazuh-agent/" + name)), "name": name,
         "type": typ, "typeVersion": tv, "position": pos, "parameters": params}
    n.update(extra)
    return n


def pgq(name, query, repl, pos):
    p = {"operation": "executeQuery", "query": query, "options": {}}
    if repl:
        p["options"]["queryReplacement"] = repl
    return node(name, "n8n-nodes-base.postgres", 2.5, p, pos, credentials=PG)


def if_yes(name, expr, pos, value="yes"):
    return node(name, "n8n-nodes-base.if", 2.2, {
        "conditions": {"options": {"caseSensitive": True, "leftValue": "", "typeValidation": "loose", "version": 2},
                       "conditions": [{"id": str(uuid.uuid5(uuid.NAMESPACE_URL, name)), "leftValue": expr,
                                       "rightValue": value, "operator": {"type": "string", "operation": "equals"}}],
                       "combinator": "and"}, "options": {}}, pos)


def code(name, js, pos):
    return node(name, "n8n-nodes-base.code", 2, {"jsCode": js}, pos)


def main(*targets):
    return {"main": [[{"node": t, "type": "main", "index": 0} for t in targets]]}


def wf_inputs(fields):
    return {"mappingMode": "defineBelow",
            "value": fields,
            "matchingColumns": [],
            "schema": [{"id": k, "displayName": k, "required": False, "defaultMatch": False, "display": True,
                        "canBeUsedToMatch": True, "type": "string", "removed": False} for k in fields],
            "attemptToConvertTypes": False, "convertFieldsToString": False}


# ------------------------------------------------------------------ guard
GUARD_JS = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "wazuh_guard.js")).read().strip()
# nmap targets: the example prefixes in the file (used by its test) -> this site's site.networks (/24 each)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools"))
from siteconf import get as site_get  # noqa: E402
_pfx = [".".join(n.split("/")[0].split(".")[:3]) + "." for n in site_get("site.networks")]
GUARD_JS = GUARD_JS.replace("const NMAP_NETS = ['192.0.2.', '198.51.100.'];", "const NMAP_NETS = " + json.dumps(_pfx).replace('"', "'").replace("','", "', '") + ";")

BLOCKED_JS = r"""
const j = $('Guard').first().json;
return [{ json: { result: `BLOCKED: ${j.reason}. Do not retry variants of this command; put it in your recommendations instead.` } }];
"""

# Long command output fills the agent's context and every later step re-reads it: keep the head and the tail (the
# tail holds PLAN_OK / exit codes of fix runs) and say how much was cut.
TRIM_JS = r"""
const MAX = 4000, HEAD = 2400;
return $input.all().map(it => {
  const j = { ...it.json };
  const r = typeof j.result === 'string' ? j.result : null;
  if (r && r.length > MAX)
    j.result = r.slice(0, HEAD) + `\n... [${r.length - MAX} chars cut: narrow the command (grep, tail -n, head -n) to see them] ...\n` + r.slice(-(MAX - HEAD));
  return { json: j };
});
"""

guard_nodes = [
    node("Start", "n8n-nodes-base.executeWorkflowTrigger", 1.1,
         {"workflowInputs": {"values": [{"name": "command"}, {"name": "host"}, {"name": "parent_exec"}, {"name": "agent"}]}}, [0, 300]),
    pgq("Read Switch", "SELECT wazuh_setting('auto_remediate') AS auto_remediate, EXISTS (SELECT 1 FROM wazuh_remediation WHERE status = 'planning' AND exec_id = $1) AS planning, wazuh_tool_tick($1) AS calls, (SELECT blocked FROM wazuh_tool_calls WHERE exec_id = $1) AS blocked, (SELECT extract(epoch FROM now() - first_at)::int FROM wazuh_tool_calls WHERE exec_id = $1) AS elapsed_s, coalesce(nullif(wazuh_setting('max_run_minutes'), '')::int, 20) AS max_minutes, coalesce(nullif(wazuh_setting('max_blocked_calls'), '')::int, 5) AS max_blocked, g.granted, g.allows_power, CASE WHEN g.granted THEN wazuh_setting('max_fix_tool_calls') ELSE wazuh_setting('max_tool_calls') END::int AS max_calls, kuma_readonly_rules($2) AS allow, coalesce((SELECT value FROM kuma_agent_settings WHERE key = 'auto_judge'), 'off') AS judge_mode FROM (SELECT m.id IS NOT NULL AS granted, coalesce(m.plan->>'allows_power', 'false') = 'true' AS allows_power FROM (SELECT 1) one LEFT JOIN LATERAL (SELECT id, plan FROM wazuh_remediation WHERE status = 'running' AND exec_id = $1 AND requested_at > now() - interval '60 minutes' ORDER BY id DESC LIMIT 1) m ON true) g;",
        "={{ [ String($json.parent_exec || 'unknown'), String($json.host || '').trim() ] }}", [220, 300]),
    code("Guard", GUARD_JS, [440, 300]),
    if_yes("Allowed?", "={{ $json.allowed }}", [660, 300]),
    node("Run via SSH_jumphost_tool", "n8n-nodes-base.executeWorkflow", 1.3, {
        "workflowId": {"__rl": True, "value": wf_ref("lab-ssh-guard"), "mode": "list", "cachedResultName": "lab-ssh-guard",
                       "cachedResultUrl": "/workflow/" + wf_ref("lab-ssh-guard")},
        "workflowInputs": wf_inputs({"command": "={{ $json.command }}", "host": "={{ $json.host }}", "agent": "wazuh",
                                     "parent_exec": "={{ $('Start').first().json.parent_exec || '' }}", "service": "",
                                     "force_approval": "={{ $json.force || '' }}"}),
        "options": {"waitForSubWorkflow": True}}, [880, 200]),
    if_yes("Judge?", "={{ $json.judge }}", [880, 400]),
    node("Ask safety judge", "n8n-nodes-base.executeWorkflow", 1.3, {
        "workflowId": {"__rl": True, "value": wf_ref("syndex-judge"), "mode": "list", "cachedResultName": "syndex-judge",
                       "cachedResultUrl": "/workflow/" + wf_ref("syndex-judge")},
        "workflowInputs": wf_inputs({"kind": "readonly", "command": "={{ $json.command }}", "host": "={{ $json.host }}",
                                     "agent": "={{ $('Start').first().json.agent || '' }}", "reason": "={{ $json.reason }}",
                                     "piece": "={{ $json.piece || '' }}", "exec": "={{ $('Start').first().json.parent_exec || '' }}",
                                     "command_id": ""}),
        "options": {"waitForSubWorkflow": True}}, [1100, 320], onError="continueRegularOutput"),
    if_yes("Judge allowed?", "={{ String($json.allow) }}", [1320, 320], value="true"),
    code("Judged", "return [{ json: { ...$('Guard').first().json, allowed: 'yes', force: '', mode: 'judge' } }];", [1540, 240]),
    pgq("Count block", "SELECT wazuh_tool_block($1) AS blocked, kuma_log_rejection($1, $2, $3, $4, $5, $6);",
        "={{ [ String($('Start').first().json.parent_exec || 'unknown'), $('Start').first().json.agent || '', $('Guard').first().json.host, $('Guard').first().json.command, $('Guard').first().json.reason, $('Guard').first().json.piece || '' ] }}", [1540, 440]),
    code("Blocked", BLOCKED_JS.strip(), [1760, 440]),
    code("Trim output", TRIM_JS.strip(), [1100, 200]),
    node("About", "n8n-nodes-base.stickyNote", 1, {"content": "## wazuh-ssh-guard\nCalled by every agent's ssh_check (Wazuh, Dispatcher, Overseer, Scout, Assistant) and the Wazuh fix runs. Built by n8n/wazuh_build.py; Guard code in n8n/wazuh_guard.js.\n\n- Read-only for everything except an approved fix run: a small shell parser allows pipes, ; && ||, loops, $( ), docker/pct exec, curl to lab addresses... when every command inside is on the read-only allowlist. No writes, no > except /dev/null.\n- Approved fix run (wazuh_remediation running, exec_id = this execution): anything goes to lab-ssh-guard with no per-command approval. Disk wiping blocked; reboot/shutdown only if the plan has allows_power.\n- Budget per execution: wazuh.max_tool_calls / max_fix_tool_calls (Settings > Security triage); after wazuh.max_run_minutes (20) since the first command or wazuh.max_blocked_calls BLOCKED replies every further read-only call is refused with \"write your report\".\n- Read-only rules (Settings > Repair approvals, kuma_readonly_rules) let a sub-command prefix through. A command the parser refuses goes to syndex-judge when the safety judge is on; allowed ones still pass lab-ssh-guard's safety filter.", "height": 300, "width": 420}, [0, 0]),
]
guard = {
    "name": "wazuh-ssh-guard",
    "nodes": guard_nodes,
    "connections": {
        "Start": main("Read Switch"),
        "Read Switch": main("Guard"),
        "Guard": main("Allowed?"),
        "Allowed?": {"main": [[{"node": "Run via SSH_jumphost_tool", "type": "main", "index": 0}],
                              [{"node": "Judge?", "type": "main", "index": 0}]]},
        "Judge?": {"main": [[{"node": "Ask safety judge", "type": "main", "index": 0}],
                            [{"node": "Count block", "type": "main", "index": 0}]]},
        "Ask safety judge": main("Judge allowed?"),
        "Judge allowed?": {"main": [[{"node": "Judged", "type": "main", "index": 0}],
                                    [{"node": "Count block", "type": "main", "index": 0}]]},
        "Judged": main("Run via SSH_jumphost_tool"),
        "Count block": main("Blocked"),
        "Run via SSH_jumphost_tool": main("Trim output"),
    },
    "settings": {"executionOrder": "v1", "callerPolicy": "workflowsFromSameOwner"},
}

json.dump(guard, open(f"{S}/wazuh-ssh-guard.json", "w"), indent=2)
print("ok")

# rendered run (tools/sitevals.py run): put the output back into the repo with example values
if __import__("os").environ.get("SYNDEX_ROOT"):
    import os as _os
    sys.path.insert(0, _os.path.join(_os.environ["SYNDEX_ROOT"], "tools"))
    import sitevals
    sitevals.scrub_into(S, _os.path.join(_os.environ["SYNDEX_ROOT"], "archive", "n8n", "generated"))
