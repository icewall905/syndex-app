#!/usr/bin/env node
// Store runs the collector missed (still in n8n) into lab_activity, so their replay links work.
// Usage: tools/backfill_runs.js <slug> <exec_id>... > batch.json   then   SELECT lab_ingest(<each line>)
// Prints one lab_ingest payload per line (no watermark: it never moves last_exec_id). Uses ~/.n8n-api-key.
const fs = require('fs'), os = require('os'), path = require('path'), vm = require('vm');
const ctx = {}; vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'n8n', 'collector.js'), 'utf8'), ctx);
const KEY = fs.readFileSync(path.join(os.homedir(), '.n8n-api-key'), 'utf8').trim();
const API = 'https://n8n.example.net/api/v1';
const get = async p => { const r = await fetch(API + p, { headers: { 'X-N8N-API-KEY': KEY } }); return r.ok ? r.json() : { error: r.status }; };
const KIND = { wazuh: 'wazuh', kuma: 'kuma' };

(async () => {
  const [slug, ...ids] = process.argv.slice(2);
  if (!slug || !ids.length) { console.error('usage: backfill_runs.js <slug> <exec_id>...'); process.exit(2); }
  const wfs = {};
  for (const id of ids) {
    const d = await get(`/executions/${id}?includeData=true`);
    if (!d.id || !d.data) { console.error(`${id}: ${d.error || 'no data'} (pruned?)`); continue; }
    const wf = wfs[d.workflowId] || (wfs[d.workflowId] = await get(`/workflows/${d.workflowId}`));
    const res = ctx.summarizeExecution(d, wf, KIND[slug] || 'generic');
    process.stdout.write(JSON.stringify({ slug, runs: [res.row] }, (k, v) => typeof v === 'string' ? v.replace(/\0/g, '') : v) + '\n');   // Postgres jsonb rejects NUL
    console.error(`${id}: ok`);
  }
})();
