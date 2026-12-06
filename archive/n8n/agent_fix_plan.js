// Shared by the Kuma, Wazuh and Dispatcher plan nodes (inlined; lab_build.py reads this file).
// The model's own plan. Robin approves this exact script once before it runs.
function agentFixPlan(fix, { service, issue, attempt }) {
  if (!fix || typeof fix !== 'object') return null;
  const host = String(fix.host || '').trim();
  const command = String(fix.command || '').replace(/\r/g, '').trim();
  if (!/^(?:192\.0\.2|198\.51\.100)\.(?:[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-4])$/.test(host)) return null;
  if (!command || command.length > 3500) return null;
  if (/(?:^|[;&|(\s])(?:\S*\/)?(?:mkfs(?:\.\w+)?|wipefs)(?![\w-])|\brm\s+-[a-z]*r[a-z]*\s+\/(?:\s|$)|\bdd\s[^\n]*\bof=\/dev\//i.test(command)) return null;
  const one = v => String(v || '').replace(/\s+/g, ' ').trim().slice(0, 700);
  const risk = ['low', 'medium', 'high'].includes(String(fix.risk).toLowerCase()) ? String(fix.risk).toLowerCase() : 'unrated';
  return {
    host, service, command, agentWritten: true,
    force_approval: [
      'Repair plan',
      'Issue: ' + (one(fix.summary) || one(issue) || 'see the command'),
      'Change: ' + (one(fix.change) || 'see the command'),
      'Before changing anything: the script re-checks what the fix relies on and stops with PLAN_STALE if that changed.',
      'Verification: ' + (one(fix.verification) || 'the script prints PLAN_OK only when its own check passes'),
      'Risk: ' + risk,
      'If verification fails: ' + (attempt < 2
        ? 'the agent reports the output and may ask once more with a different plan.'
        : 'the agent reports it for review. No further attempts.'),
      'Written by the agent' + (attempt > 1 ? ' (second attempt)' : '') + '. Review the exact command before approving.',
    ].join('\n'),
  };
}

// Template plans state the finding generically; lead with the agent's explanation.
function withIssue(plan, issue) {
  const text = String(issue || '').replace(/\s+/g, ' ').trim().slice(0, 700);
  if (!plan || plan.agentWritten || !text) return plan;
  return { ...plan, force_approval: plan.force_approval.replace(/^Repair plan\n/, 'Repair plan\nIssue: ' + text + '\n') };
}

function parseAgentJson(j) {
  const text = String((j && (j.output || j.text)) || '').replace(/<think>[\s\S]*?<\/think>/gi, '').trim();
  const tryParse = s => { try { return JSON.parse(s); } catch (e) { return null; } };
  const block = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  let r = block ? tryParse(block[1]) : null;
  if (!r) { const a = text.indexOf('{'), b = text.lastIndexOf('}'); if (a !== -1 && b > a) r = tryParse(text.slice(a, b + 1)); }
  return r && typeof r === 'object' ? r : {};
}

// Deterministic repair templates. kuma_gate (sql/kuma_agent.sql) auto-approves these exact scripts when
// kuma_agent_settings.auto_repair = 'on' (protected targets and rate limits are enforced there too).
// Keep the text in step with kuma_auto_policy(); n8n/agent_fix_plan_test.js checks both.
const TEMPLATE_PROTECTED_HOSTS = ['192.0.2.7', '192.0.2.10', '192.0.2.12', '192.0.2.29', '192.0.2.41', '192.0.2.55', '192.0.2.60', '192.0.2.81', '192.0.2.150', '198.51.100.1', '198.51.100.16'];
const TEMPLATE_PROTECTED_NAME = /(n8n|postgres|mariadb|mysql|redis|traefik|haproxy|synapse|qdrant|wazuh|authentik|ssh|network|docker\.service|containerd)/i;
function templatePlan(t, { host, service, issue }) {
  const m = /^(container_start|unit_start|unit_start_inactive):([a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127})$/.exec(String(t || '').trim());
  if (!m || !/^(?:192\.0\.2|198\.51\.100)\.(?:[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-4])$/.test(host)) return null;
  const [, kind, name] = m;
  if (TEMPLATE_PROTECTED_HOSTS.includes(host) || TEMPLATE_PROTECTED_NAME.test(name)) return null;
  let command, change, verification, state;
  if (kind === 'container_start') {
    if (name.includes('@')) return null;
    command = [
      "s=$(sudo -n docker inspect --type container --format '{{.State.Status}}' " + name + ') || { echo PLAN_STALE; exit 1; }',
      '[ "$s" = exited ] || { echo PLAN_STALE; exit 1; }',
      'sudo -n docker start ' + name + ' || exit 1',
      'i=0; while [ $i -lt 30 ]; do s=$(sudo -n docker inspect --type container --format \'{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}\' ' + name + '); case "$s" in running/healthy|running/) echo PLAN_OK; exit 0;; esac; sleep 5; i=$((i+1)); done',
      'echo "$s"; exit 1',
    ].join('\n');
    change = 'start the existing stopped container ' + name + ' once (no recreate, no image pull, no config change)';
    verification = 'the container is running (and healthy, if it has a healthcheck) within 150 s';
    state = 'exited';
  } else {
    if (!/\.service$/.test(name)) return null;
    state = kind === 'unit_start_inactive' ? 'inactive' : 'failed';
    const activeState = '[ "$(systemctl show --property=ActiveState --value ' + name + ')" = ' + state + ' ]';
    const canonical = '[ "$(systemctl show --property=Id --value ' + name + ')" = "' + name + '" ]';
    command = [
      (state === 'inactive' ? activeState + ' && ' + canonical : activeState) + ' || { echo PLAN_STALE; exit 1; }',
      'sudo -n systemctl start ' + name + ' || exit 1',
      'sleep 5; systemctl is-active --quiet ' + name + ' && echo PLAN_OK || { systemctl status --no-pager -n 20 ' + name + '; exit 1; }',
    ].join('\n');
    change = 'start the ' + state + ' systemd unit ' + name + ' once (no config change)';
    verification = 'systemd reports the unit active 5 s after the start';
  }
  const text = String(issue || '').replace(/\s+/g, ' ').trim().slice(0, 700);
  return {
    host, service, command, template: kind + ':' + name,
    force_approval: [
      'Repair plan',
      'Issue: ' + (text || 'see the command'),
      'Change: ' + change + '.',
      'Before changing anything: the script confirms the target is still ' + state + ', otherwise PLAN_STALE.',
      'Verification: ' + verification + '.',
      'Risk: low',
      'Standard template: automatic execution depends on the repair policy and target permissions.',
    ].join('\n'),
  };
}
