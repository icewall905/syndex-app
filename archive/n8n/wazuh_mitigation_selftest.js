const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
// real site values: run a rendered copy (tools/sitevals.py run), as the Python tools do
if (!process.env.SYNDEX_RENDERED && fs.existsSync(path.join(__dirname, '..', '..', 'site', 'values.tsv'))) {
  const r = require('node:child_process').spawnSync('python3', [path.join(__dirname, '..', '..', 'tools', 'sitevals.py'), 'run', 'node', path.relative(path.join(__dirname, '..', '..'), __filename)], { stdio: 'inherit' });
  process.exit(r.status ?? 1);
}
const workflow = require('./workflows/wazuh-alert-agent.json');
const nodes = new Map(workflow.nodes.map(node => [node.name, node]));
const item = json => ({ json });

function run(name, input, upstream = {}) {
  const $input = { first: () => input[0], all: () => input };
  const $ = key => ({
    first: () => item(upstream[key]),
    all: () => upstream[key],
    isExecuted: key in upstream,
  });
  return new Function('$input', '$', nodes.get(name).parameters.jsCode)($input, $);
}

function condition(name, json) {
  const expression = nodes.get(name).parameters.conditions.conditions[0].leftValue;
  return new Function('$json', 'return ' + expression.slice(3, -2))(json);
}

const cve = 'CVE-2024-12345';
const host = '192.0.2.84';
const advisory = 'https://vendor.example/security/advisory';
const raw = { group_id: 10, agent: host, description: 'Package alert', alert: { data: { vulnerability: { cve: cve.toLowerCase(), severity: 'Critical' } } } };
const build = r => run('Build Prompt', [item({ r })])[0].json;
const prompt = build(raw);
assert.equal(prompt.cve, cve);
assert.equal(prompt.cveSeverity, 'critical');
assert.equal(condition('Research CVE?', prompt), true);
assert.equal(condition('Research CVE?', build({ ...raw, alert: {} })), false);
assert.equal(condition('Research CVE?', { ...prompt, cveSeverity: 'medium' }), false);
assert.equal(condition('Research CVE?', { ...prompt, cveSeverity: null }), true);
assert.equal(condition('Prepare saved repair?', { ...prompt, repairVerdict: {} }), true);

function lookups(p) {
  return run('Build CVE lookups', [item(p)]);
}

const requests = lookups(prompt);
assert.equal(requests.length, 4);
assert.ok(requests.every(({ json }) => json.url.includes(cve) && !json.url.includes(host)));
const previousMitigation = { ...prompt, mitigationApplied: '2026-11-22' };
assert.equal(lookups(previousMitigation).length, 2);

function response(index, json) {
  return { json, pairedItem: { item: index } };
}

const bundled = run('Attach CVE research', [
  response(3, { error: 'timeout' }),
  response(2, { statusCode: 200, body: { results: [null, { url: advisory, content: 'Temporary guidance' }] } }),
  response(0, { statusCode: 200, body: { cveMetadata: { cveId: cve, state: 'PUBLISHED' },
    containers: { cna: { workarounds: [{ lang: 'en', value: 'CNA workaround.' }] } } } }),
  response(1, { statusCode: 503, body: 'Service unavailable' }),
], { 'Build Prompt': prompt, 'Add CVE context': prompt, 'Build CVE lookups': requests })[0].json;
assert.deepEqual(bundled.cveLookups.map(x => x.status), ['published', 'HTTP 503', 'results', 'unavailable']);
assert.match(bundled.userPrompt, /CNA workaround/);
assert.match(bundled.userPrompt, /Temporary guidance/);

function parse(output, p = prompt) {
  return run('Parse Verdict', [item(output)], { 'Build Prompt': p, 'Attach CVE research': bundled })[0].json.result;
}
const noAssessment = parse({ output: JSON.stringify({ verdict: 'needs_action', severity: 'medium' }) });
assert.equal(noAssessment.severity, 'critical');
assert.equal(noAssessment.mitigation_research.status, 'research_incomplete');
assert.equal(noAssessment.cve_lookups.length, 4);
assert.equal(parse({ error: 'timeout' }).severity, 'critical');

const fix = {
  host, cve_change: 'mitigate', summary: 'Temporarily disable an unused feature.',
  change: 'Disable the affected feature.', command: 'test -r /tmp/test && echo PLAN_CVE_MITIGATED',
  undo: 'echo restore', verification: 'Confirm the listener is disabled.', risk: 'medium',
};
const verdict = {
  verdict: 'needs_action', severity: 'critical', patch_available: false, host_reachable: true,
  proposed_fix: fix, mitigation_research: {
    status: 'compensating_control', sources: [{ url: advisory, finding: 'Feature configuration.' }],
    applicability: 'The affected feature is enabled on the host.',
    impact: 'Clients cannot use the optional listener until restored.',
  },
};

function plan(v, p = prompt) {
  return run('Build repair plan', [item({})], {
    'Build Prompt': { ...p, alertLog: '' }, 'Parse Verdict': { result: v },
  })[0].json;
}

const approvedCandidate = plan(verdict);
assert.equal(approvedCandidate.plan.cveChange, 'mitigate');
assert.equal(approvedCandidate.plan.mitigation.undo, fix.undo);
assert.equal(approvedCandidate.plan.mitigation.sources[0].url, advisory);
assert.match(approvedCandidate.plan.force_approval, /^Repair plan\nFix and snooze for 7 days/);
assert.match(approvedCandidate.plan.force_approval, /remaining exposure/);
assert.equal(approvedCandidate.result.guarded_plan_ready, true);
const documented = plan({ ...verdict, mitigation_research: {
  ...verdict.mitigation_research, status: 'documented_workaround',
} });
assert.equal(documented.plan.mitigation.basis, 'documented_workaround');
for (const rejected of [
  { ...verdict, patch_available: null },
  { ...verdict, patch_available: true },
  { ...verdict, host_reachable: false },
  { ...verdict, mitigation_research: { ...verdict.mitigation_research, sources: [] } },
  { ...verdict, proposed_fix: { ...fix, host: '192.0.2.85' } },
  { ...verdict, proposed_fix: { ...fix, undo: '' } },
  { ...verdict, proposed_fix: { ...fix, command: '# PLAN_CVE_MITIGATED\necho unchecked' } },
]) {
  const result = plan(rejected);
  assert.equal(result.plan, null);
  assert.equal(result.result.mitigation_research.status, 'manual_review');
  assert.equal(result.result.recommendations[0].command, null);
}

const savedVerdict = { ...verdict, mitigation_research: undefined, guarded_plan_ready: true };
assert.equal(plan(savedVerdict, { ...prompt, repairVerdict: savedVerdict }).plan.command, fix.command);
const recheck = plan({ verdict: 'needs_action', patch_available: null }, previousMitigation);
assert.equal(recheck.plan, null);
assert.match(recheck.result.summary, /Patch availability could not be confirmed.*7 days/);
assert.equal(plan(verdict, previousMitigation).plan, null);
const patch = { ...fix, cve_change: 'patch', command: "printf '%s\\n' 'PLAN_CVE_PATCHED'" };
assert.equal(plan({ ...verdict, patch_available: true, proposed_fix: patch }, previousMitigation).plan.cveChange, 'patch');

assert.equal(workflow.connections['Check Snoozes'].main[0][0].node, 'Claim Due Snooze');
assert.equal(workflow.connections['Has repair plan?'].main[0][0].node, 'Request plan approval');
assert.equal(workflow.connections['Retry fix?'].main[1][0].node, 'Record repair outcome');
console.log('Wazuh CVE research, plan admission, and recheck routing passed.');
