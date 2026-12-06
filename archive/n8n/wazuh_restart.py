"""Build the restart support into the sanitized Wazuh workflow before import."""

from pathlib import Path


START = "// BEGIN Syndex restart template\n"
END = "// END Syndex restart template\n"
PROMPT = (
    "For non-CVE operational findings, when read-only checks show a single restart is the whole fix, "
    "use proposed_fix.template and proposed_fix.restart_id. For a running/unhealthy Docker container use "
    "\"container_restart:<container name>\" and its full inspect Id. For an active but unresponsive systemd service "
    "use \"unit_restart:<canonical unit>.service\" and its InvocationID "
    "(systemctl show --property=InvocationID --value). Use the alert's verified host and leave command empty. "
    "The approval policy decides whether the restart can run automatically. Escalate dependency, configuration, "
    "disk, crash-loop or security issues instead."
)


def build_restart_support(workflow):
    nodes = {node["name"]: node["parameters"] for node in workflow["nodes"]}
    prompt = nodes["Build Prompt"]
    anchor = "Only needs_action may carry a proposed_fix."
    if PROMPT not in prompt["jsCode"]:
        if prompt["jsCode"].count(anchor) != 1:
            raise ValueError("Wazuh repair prompt has changed")
        prompt["jsCode"] = prompt["jsCode"].replace(anchor, anchor + "\n" + PROMPT)
        prompt["jsCode"] = prompt["jsCode"].replace(
            "Robin gets exactly one message: your plan, which he approves or denies. Nothing runs before he approves it, and it runs unattended afterwards, so it must stand on its own:",
            "Custom scripts go to Robin for approval and run unattended afterwards, so the script must stand on its own:",
        )

    plan = nodes["Build repair plan"]
    code = plan["jsCode"]
    if code.startswith(START):
        _, separator, code = code.partition(END)
        if not separator:
            raise ValueError("Missing end marker for Wazuh restart template")
    else:
        anchor = "  ? agentFixPlan(verdict.proposed_fix, { service: 'Wazuh group #' + c.group_id, issue, attempt: 1 })"
        if code.count(anchor) != 1:
            raise ValueError("Wazuh repair plan builder has changed")
        code = code.replace(anchor, (
            "  ? (verdict.proposed_fix?.host === c.candidateHost && restartPlan(verdict.proposed_fix,\n"
            "      { service: 'Wazuh group #' + c.group_id }))\n"
            "    || agentFixPlan(verdict.proposed_fix, { service: 'Wazuh group #' + c.group_id, issue, attempt: 1 })"
        ))
    template = Path(__file__).with_name("restart_plan.js").read_text(encoding="utf-8")
    plan["jsCode"] = START + template + END + code
