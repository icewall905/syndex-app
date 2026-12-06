// Tests the read-only guard (n8n/wazuh_guard.js, the Guard node of wazuh-ssh-guard): node n8n/wazuh_guard_test.js
const fs = require('fs');
const code = fs.readFileSync(process.argv[2] || require('path').join(__dirname, 'wazuh_guard.js'), 'utf8');
const run = (command, granted = false, blocked = 0, elapsed_s = 0, allow = [], judge_mode = 'off') => {
  const $ = () => ({ first: () => ({ json: { host: '192.0.2.73', command } }) });
  const $input = { first: () => ({ json: { granted, calls: 1, max_calls: 40, blocked, max_blocked: 5, elapsed_s, max_minutes: 20, allow, judge_mode } }) };
  return new Function('$', '$input', code)($, $input)[0].json;
};
// Cases shared with the Python port (hub/ssh_guard.py, tools/ssh_guard_test.py).
const V = JSON.parse(fs.readFileSync(require('path').join(__dirname, 'guard_vectors.json'), 'utf8'));
const ok = V.allow, bad = V.block;
let fail = 0;
for (const c of ok) { const r = run(c); if (r.allowed !== 'yes') { fail++; console.log('SHOULD ALLOW:', c, '->', r.reason); } }
for (const c of bad) { const r = run(c); if (r.allowed === 'yes') { fail++; console.log('SHOULD BLOCK:', c); } }
// after max_blocked BLOCKED replies even read-only commands are refused (write the report); approved fix runs are not affected
if (run('uptime', false, 4).allowed !== 'yes') { fail++; console.log('SHOULD ALLOW below the blocked limit'); }
if (run('uptime', false, 5).allowed === 'yes' || !/already BLOCKED/.test(run('uptime', false, 5).reason)) { fail++; console.log('SHOULD STOP after 5 blocked'); }
if (run('uptime', false, 0, 1199).allowed !== 'yes') { fail++; console.log('SHOULD ALLOW inside the time limit'); }
if (run('uptime', false, 0, 1201).allowed === 'yes' || !/TIME LIMIT/.test(run('uptime', false, 0, 1201).reason)) { fail++; console.log('SHOULD STOP after 20 min'); }
if (run('systemctl restart nginx', true, 0, 5000).allowed !== 'yes') { fail++; console.log('approved fix run must ignore the time limit'); }
if (run('systemctl restart nginx', true, 9).allowed !== 'yes') { fail++; console.log('approved fix run must ignore the blocked count'); }
// read-only rules (Settings › Repair approvals): a prefix covers that sub-command anywhere in the line, nothing else
const RULES = V.rules, ruleCases = V.rule_cases;
for (const [c, want] of ruleCases) { const r = run(c, false, 0, 0, RULES); if (r.allowed !== want) { fail++; console.log(`RULE ${want === 'yes' ? 'SHOULD ALLOW' : 'SHOULD BLOCK'}:`, c, r.reason || ''); } }
if (run('systemd-analyze blame').allowed === 'yes') { fail++; console.log('rules must come from the input'); }
// blocked piece + judge flag: parser refusals are judgeable when the judge is on; limits and hard rules never
{ const r = run("echo x; docker exec c sh -c 'python3 -V'", false, 0, 0, [], 'readonly');
  if (r.piece !== 'python3 -V' || r.judge !== 'yes') { fail++; console.log('piece/judge:', r.piece, r.judge); } }
if (run('python3 -V', false, 0, 0, [], 'off').judge !== 'no') { fail++; console.log('judge off must not judge'); }
if (run('reboot', false, 0, 0, [], 'all').judge !== 'no') { fail++; console.log('hard deny must not be judged'); }
if (run('uptime', false, 5, 0, [], 'all').judge !== 'no') { fail++; console.log('limits must not be judged'); }
if (run('cat /etc/shadow', false, 0, 0, ['cat'], 'all').allowed === 'yes') { fail++; console.log('rules must not open secrets'); }
console.log(fail ? `${fail} failures` : `all ${ok.length + bad.length + 3} cases pass`);
