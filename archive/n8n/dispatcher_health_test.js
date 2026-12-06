const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const read = file => fs.readFileSync(path.join(__dirname, file), 'utf8');
const assess = new Function(
  read('agent_fix_plan.js') + '\n' + read('dispatcher_health.js') + '\nreturn assessHealthDispatch;',
)();
const now = Date.parse('2026-01-02T10:00:00Z');
const observed = new Date(now - 30000).toISOString();
const dispatch = {
  title: 'Test unit is down',
  evidence: {
    kind: 'systemd', enabled: true, interval_s: 120, other_open: 0, other_unhealthy: 0,
    check_id: 'service:192.0.2.21:demo#unit',
    check: { host: '192.0.2.21', unit: 'demo.service' },
    current: { status: 'down', at: observed, detail: 'demo.service failed (failed, result exit-code)' },
    history: [],
    dependencies: [{ kind: 'runs_on', ci: 'server:192.0.2.21', status: 'up', confidence: 'verified', checked_at: observed }],
  },
};

const unit = assess(dispatch, now);
assert.equal(unit.plan.template, 'unit_start:demo.service');
assert.equal(unit.plan.manual_only, true);
assert.match(unit.plan.command, /PLAN_STALE/);
assert.match(unit.plan.command, /PLAN_OK/);
assert.equal(unit.report.fix_status, 'needs_fix');
const container = structuredClone(dispatch);
container.evidence.kind = 'container';
container.evidence.check = { host: '192.0.2.21', container: 'test-app' };
container.evidence.current.detail = 'container exited (exit code 1) since 2026-01-02 09:59:30 UTC';
assert.equal(assess(container, now).plan.template, 'container_start:test-app');

for (const [label, change] of [
  ['owner instructions', d => d.instructions = 'Investigate only'],
  ['recovery', d => d.evidence.resolved_at = observed],
  ['healthy check', d => d.evidence.current.status = 'up'],
  ['sibling alert', d => d.evidence.other_open = 1],
  ['other failing check', d => d.evidence.other_unhealthy = 1],
  ['old sample', d => d.evidence.current.at = new Date(now - 181000).toISOString()],
  ['repeat failure', d => d.evidence.history = [{ id: 1 }]],
  ['unknown placement', d => d.evidence.dependencies = []],
  ['different host', d => d.evidence.dependencies[0].ci = 'server:192.0.2.22'],
  ['failed dependency', d => d.evidence.dependencies[0].status = 'down'],
  ['old dependency sample', d => d.evidence.dependencies[0].checked_at = new Date(now - 301000).toISOString()],
  ['protected target', d => {
    d.evidence.check.host = '192.0.2.7';
    d.evidence.dependencies[0].ci = 'server:192.0.2.7';
  }],
  ['different object in observation', d => d.evidence.current.detail = 'other.service failed (failed, result exit-code)'],
  ['manual stop', d => d.evidence.current.detail = 'demo.service inactive (dead, result success)'],
  ['dependency failure', d => d.evidence.current.detail = 'demo.service failed (failed, result dependency)'],
]) {
  const example = structuredClone(dispatch);
  change(example);
  assert.equal(assess(example, now).plan, undefined, label);
}
for (const detail of ['container exited (exit code 0) since just now', 'container restarting in a loop (last exit 1)',
  'container exited (killed for running out of memory) since just now']) {
  container.evidence.current.detail = detail;
  assert.equal(assess(container, now).plan, undefined, detail);
}

const workflow = JSON.parse(read('generated/labagent-dispatcher.json'));
const nodes = Object.fromEntries(workflow.nodes.map(node => [node.name, node]));
const run = (node, inputs, current) => new Function('$', '$json', nodes[node].parameters.jsCode)(
  name => {
    if (!(name in inputs)) throw new Error('Node was skipped');
    return { first: () => ({ json: inputs[name] }) };
  },
  current,
)[0].json;
const claim = { Claim: { d: { ...dispatch, id: 1 } } };
const fast = { fast: unit };
const planned = run('Build plan', claim, fast);
assert.equal(planned.plan.manual_only, true);
const denied = run('Parse Report', {
  ...claim, 'Record fast assessment': fast, 'Build plan': planned,
  'Request plan approval': { result: 'REJECTED: Robin DENIED it' },
});
assert.equal(denied.rep.fix_status, 'needs_human');
assert.equal(denied.rep.plan_decided, true);
const normal = run('Parse Report', {
  ...claim, 'Record fast assessment': { fast: null },
  Dispatcher: { output: '{"summary":"Still investigating","fix_status":"needs_human"}' },
});
assert.equal(normal.rep.summary, 'Still investigating');

const grouped = { Claim: { d: { ...claim.Claim.d, source: 'health', fast_mode: 'on', context: {
  repair_storm: 2, repair_target: 'service:192.0.2.21:demo', remaining_checks: [],
} } } };
const prompt = run('Build Prompt', grouped);
assert.equal(prompt.assess_fast, false);
assert.match(prompt.system, /GROUPED HEALTH FOLLOW-UP/);
const groupedPlan = {
  ...grouped, 'Build plan': planned, 'Request plan approval': { result: 'PLAN_OK' },
  Dispatcher: { output: '{"summary":"Started the service","fix_status":"needs_fix"}' },
};
const independentCheck = nodes['Needs independent check?'].parameters.conditions.conditions[0].leftValue;
const requiresIndependentCheck = new Function('$', `return ${independentCheck.slice(3, -2)};`);
assert.equal(requiresIndependentCheck(name => ({ first: () => ({ json: groupedPlan[name] }) })), true);
assert.equal(run('Parse Report', groupedPlan).rep.fix_status, 'needs_human');
assert.equal(run('Parse Report', { ...groupedPlan, 'Check independent recovery': { probe: { status: 'up' } } }).rep.fix_status, 'fixed');
const proposed = run('Parse Report', {
  ...grouped, Dispatcher: { output: JSON.stringify({
    summary: 'Container renamed', fix_status: 'needs_human',
    monitoring_fixes: [{ check_id: 'service:192.0.2.21:demo#container', container: 'current-name', evidence: 'Replacement is healthy' }],
  }) },
});
assert.equal(proposed.rep.monitoring_fixes[0].container, 'current-name');

console.log('Dispatcher fast-path and report checks passed');
