// Helper for llm_eval.py. Reads one JSON request on stdin, writes one JSON answer on stdout.
//   {"op": "prompt", "workflow": "archive/n8n/generated/x.json", "node": "Build Prompt", "fixture": {...}}
//     runs that n8n Code node with $('<name>').first().json = fixture.nodes[name], $json = fixture.json,
//     $input.first().json = fixture.input and returns the items it builds (system/user prompt text).
//   {"op": "plan", "fix": {...}, "service": "...", "issue": "..."}
//     runs templatePlan / agentFixPlan from archive/n8n/agent_fix_plan.js on a model's proposed_fix, the same
//     gate the live workflows use, and says whether each accepts it.
const fs = require('fs'), path = require('path');
const root = path.resolve(__dirname, '..', '..');
const req = JSON.parse(fs.readFileSync(0, 'utf8'));

function runCode(code, fx) {
  const nodes = fx.nodes || {};
  const item = j => ({ json: j });
  const $ = name => {
    if (!(name in nodes)) throw new Error(`fixture has no node "${name}"`);
    const v = nodes[name];
    return { first: () => item(v), all: () => (Array.isArray(v) ? v : [v]).map(item), item: item(v) };
  };
  const $input = { first: () => item(fx.input || fx.json || {}), all: () => [item(fx.input || fx.json || {})] };
  const fn = new Function('$', '$json', '$input', '$execution', code);
  return fn($, fx.json || {}, $input, { id: 'eval' });
}

let out;
if (req.op === 'prompt') {
  const wf = JSON.parse(fs.readFileSync(path.join(root, req.workflow), 'utf8'));
  const node = wf.nodes.find(n => n.name === req.node);
  if (!node) throw new Error(`no node "${req.node}" in ${req.workflow}`);
  out = (runCode(node.parameters.jsCode, req.fixture || {}) || []).map(i => i.json);
} else if (req.op === 'plan') {
  eval(fs.readFileSync(path.join(root, 'n8n', 'agent_fix_plan.js'), 'utf8')
    + ';globalThis.templatePlan = templatePlan; globalThis.agentFixPlan = agentFixPlan;');
  const fix = req.fix || {};
  const ctx = { host: String(fix.host || ''), service: req.service || '', issue: req.issue || '', attempt: 1 };
  const t = fix.template ? templatePlan(fix.template, ctx) : null;
  const a = agentFixPlan(fix, ctx);
  out = { template_ok: !!t, template_command: t && t.command, agent_ok: !!a };
} else {
  throw new Error('unknown op ' + req.op);
}
process.stdout.write(JSON.stringify(out));
