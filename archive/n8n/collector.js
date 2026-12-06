// Summarize n8n executions into lab_activity rows (+ kuma_log calls for the Uptime Kuma agent).
// Shared by the n8n "Summarize" Code node and the local test harness: summarizeExecution(d, wf, kind)
function summarizeExecution(d, wf, kind) {
  const rd = (d.data && d.data.resultData) || {};
  const r = rd.runData || {};
  const nodes = {};
  for (const n of (wf.nodes || [])) nodes[n.name] = n;
  const out1 = name => { try { return r[name][0].data.main[0][0].json; } catch (e) { return null; } };
  const clip = (v, n) => { if (v === undefined || v === null) return null; const s = typeof v === 'string' ? v : JSON.stringify(v); return s.length > n ? s.slice(0, n) + '…' : s; };

  // fallback model nodes = those wired to an agent on ai_languageModel index 1
  const fallbackNodes = new Set();
  for (const [src, conns] of Object.entries(wf.connections || {})) {
    const lm = conns.ai_languageModel || [];
    for (const e of (lm[0] || [])) if (e.index === 1) fallbackNodes.add(src);
  }
  const tools = []; let llm = 0, fallback = false, agentRan = false, agentOut = null, agentStart = 0;
  for (const [name, runs] of Object.entries(r)) {
    const t = (nodes[name] && nodes[name].type) || '';
    if (/\.agent$|agentTool$/.test(t)) {
      agentRan = true;
      for (const run of runs) {
        const o = run.data && run.data.main && run.data.main[0] && run.data.main[0][0] && run.data.main[0][0].json;
        if (o && o.output !== undefined && (run.startTime || 0) >= agentStart) { agentOut = o.output; agentStart = run.startTime || 0; }
      }
    }
    if (/lmChat/i.test(t)) { llm += runs.length; if (fallbackNodes.has(name) && runs.some(x => x.executionStatus === 'success')) fallback = true; }
    const isTool = runs.some(x => (x.inputOverride && x.inputOverride.ai_tool) || (x.data && x.data.ai_tool));
    if (!isTool) continue;
    for (const run of runs) {
      const inp = ((run.inputOverride || {}).ai_tool || [[]])[0];
      const input = inp && inp[0] ? { ...inp[0].json } : {};
      delete input.toolCallId; delete input.id;
      const o = (((run.data || {}).ai_tool || [[]])[0] || [])[0];
      const oj = o ? o.json : null;
      let text = oj ? (oj.result !== undefined ? oj.result : oj.response !== undefined ? oj.response : oj) : (run.error && run.error.message);
      if (Array.isArray(text)) text = text.map(x => typeof x === 'string' ? x : (x && typeof x.text === 'string') ? x.text : JSON.stringify(x)).join('\n');
      const errored = run.executionStatus === 'error' || !!(oj && oj.error) || /^(BLOCKED|REJECTED|Dangerous command rejected)/.test(String(text || ''));
      tools.push({ tool: name, at: run.startTime, ms: run.executionTime, ok: !errored,
        input: Object.keys(input).length ? Object.fromEntries(Object.entries(input).map(([k, v]) => [k, clip(v, 1500)])) : null,
        output: clip(text, 1500) });
    }
  }
  tools.sort((a, b) => (a.at || 0) - (b.at || 0));

  // execution path (every node run in start order) and model calls with token usage, for Replay Theater
  const path = [], models = []; let tin = 0, tout = 0, mms = 0;
  for (const [name, runs] of Object.entries(r)) {
    const t = (nodes[name] && nodes[name].type) || '';
    for (const run of runs) {
      path.push({ n: name, type: t.split('.').pop(), t: run.startTime || 0, ms: run.executionTime || 0, s: run.executionStatus || 'success' });
      if (!/lmChat/i.test(t)) continue;
      const j = ((((run.data || {}).ai_languageModel || [[]])[0] || [])[0] || {}).json || {};
      const u = j.tokenUsage || j.tokenUsageEstimate || {};
      const pi = Number(u.promptTokens || u.input_tokens || 0), co = Number(u.completionTokens || u.output_tokens || 0);
      let text = null;
      try {
        const g = j.response.generations[0][0];
        text = g.text || (g.message && g.message.kwargs && g.message.kwargs.tool_calls && g.message.kwargs.tool_calls.length
          ? 'calls ' + g.message.kwargs.tool_calls.map(c => c.name).join(', ') : null);
        if (!text && g.message && g.message.kwargs && g.message.kwargs.additional_kwargs && g.message.kwargs.additional_kwargs.tool_calls)
          text = 'calls ' + g.message.kwargs.additional_kwargs.tool_calls.map(c => (c.function || {}).name).join(', ');
        if (!text && g.generationInfo && g.generationInfo.finish_reason === 'tool_calls') text = '→ decided to call a tool';
      } catch (e) {}
      tin += pi; tout += co; mms += run.executionTime || 0;
      models.push({ node: name, t: run.startTime || 0, ms: run.executionTime || 0, in: pi, out: co, ok: run.executionStatus !== 'error',
        fallback: fallbackNodes.has(name), text: clip(text, 1200), error: run.error ? clip(run.error.message, 300) : undefined });
    }
  }
  path.sort((a, b) => a.t - b.t || 0); models.sort((a, b) => a.t - b.t);

  const fast = out1('Record fast assessment')?.fast;
  if (fast?.plan) {
    agentRan = true;
    agentOut ??= out1('Parse Report')?.rep || fast.report;
  }

  // what started it
  let trigger = null;
  const pm = out1('Parse Matrix Event'); const sc = out1('Service Config'); const ing = out1('Ingest Alert');
  if (pm && pm.query) trigger = pm.query;
  else if (sc && sc.alertMsg) trigger = sc.alertMsg;
  else if (ing && ing.r) trigger = [ing.r.agent, ing.r.description].filter(Boolean).join(' · ') || null;
  else if (((out1('Webhook') || {}).body || {}).msg) trigger = out1('Webhook').body.msg;
  else {
    for (const [name, runs] of Object.entries(r)) {
      const j = out1(name); if (!j) continue;
      const v = [j.chatInput, j.query, j.prompt, j.body && j.body.msg, j.body && j.body.action, j.body && j.body.message].find(x => typeof x === 'string' && x.trim());
      if (v) { trigger = v; break; }
    }
  }
  const canceled = d.status === 'canceled' || d.status === 'cancelled';
  const err = !canceled && rd.error ? (rd.error.message || String(rd.error)) : null;
  const row = {
    id: Number(d.id), started: d.startedAt, stopped: d.stoppedAt, status: canceled ? 'canceled' : d.status,
    trigger: clip(trigger, 2000), output: clip(agentOut, 8000), tools, tool_count: tools.length,
    tool_errors: tools.filter(t => !t.ok).length, llm_calls: llm, fallback, agent_ran: agentRan,
    error: err ? clip(err, 2000) : null, error_node: err ? (rd.lastNodeExecuted || null) : null,
    path: path.slice(0, 300), models: models.slice(0, 80), tokens_in: tin, tokens_out: tout, model_ms: mms,
  };
  return { row, kuma: kind === 'kuma' ? kumaCalls(d, r, out1) : [] };
}

// Port of the one-off backfill classifier: one 'received' + one outcome per Kuma execution.
function kumaCalls(d, r, out1) {
  const ex = String(d.id); const calls = [];
  const b = (out1('Webhook') || {}).body || {};
  const mon = b.monitor || {}; const hb = b.heartbeat || {};
  const target = (mon.url && mon.url !== 'https://') ? mon.url : [mon.hostname, mon.port].filter(Boolean).join(':') || null;
  calls.push([ex, { kind: 'received', at: d.startedAt, monitor: mon.name, monitor_type: mon.type, target, alert_status: hb.status, alert_msg: hb.msg || b.msg }]);
  const svc = (out1('Service Config') || {}).serviceName || mon.name || '?';
  const end = d.stoppedAt || d.startedAt; const rd = d.data.resultData; const last = rd.lastNodeExecuted;
  const err = rd.error ? rd.error.message : null;
  const note = (kind, src, extra) => { const n = (out1(src) || {}).notification || {}; calls.push([ex, { kind, at: end, title: n.title, message: n.message, priority: n.priority, ...(extra || {}) }]); };
  const str = v => typeof v === 'string' ? v : undefined;
  if (d.status === 'running' || d.status === 'waiting' || d.status === 'new') {
    if (r['Agent Slot Available?'] && r['Preflight Probe']) calls.push([ex, { kind: 'investigating', at: end, title: `[${svc}] agent investigating` }]);
  } else if (r['Parse Agent Output']) {
    const j = out1('Parse Agent Output') || {};
    note('agent_report', 'Parse Agent Output', { agent_status: str(j.status), verified: str(j.verified), root_cause: str(j.root_cause),
      actions: Array.isArray(j.actions) ? j.actions.map(a => typeof a === 'string' ? a : JSON.stringify(a)) : undefined,
      next_steps: str(j.next_steps), kb_note: str(j.kb_note) });
  } else if (d.status === 'error' || d.status === 'crashed') {
    calls.push([ex, { kind: 'agent_error', at: end, priority: 8, error: err, title: `[${svc}] Agent crashed in ${last} - no report, no Gotify`,
      message: `The run stopped with an error in node "${last}": ${err}\nNo notification was sent and the agent lease was not released.` }]);
  } else if (r['Explain Not Admitted']) note('not_investigated', 'Explain Not Admitted');
  else if (r['Describe Blip']) note('blip', 'Describe Blip');
  else if (r['Gotify Reboot All Clear']) { const g = out1('Gotify Reboot All Clear') || {}; calls.push([ex, { kind: 'reboot_all_clear', at: end, title: g.title, message: g.message, priority: g.priority || 3 }]); }
  else if (last === 'First For This Boot?') calls.push([ex, { kind: 'reboot_dup', at: end, priority: 1, title: `[${svc}] host rebooted - already reported for this boot`, message: 'Silent: the all-clear for this boot was already sent.' }]);
  else if (r['Gotify External Outage']) note('external_outage', 'Classify External');
  else if (r['Describe Back Up']) note('external_back_up', 'Describe Back Up');
  else if (last === 'Outside Reboot Window?') calls.push([ex, { kind: 'reboot_window', at: end, priority: 2, title: `[${svc}] down right after a host reboot - up again, no agent`, message: 'Silent: recovered inside the reboot window.' }]);
  else if (last === 'Agent Slot Available?') calls.push([ex, { kind: 'not_investigated', at: end, priority: 3, title: `[${svc}] down - not investigated (cooldown or agents busy)`, message: 'Silent: no notification was sent.' }]);
  else if (last === 'Still Down?') calls.push([ex, { kind: 'blip', at: end, priority: 2, title: `[${svc}] short outage - up again before investigation`, message: 'Silent: no notification was sent.' }]);
  for (const c of calls) for (const k of Object.keys(c[1])) if (c[1][k] === undefined || c[1][k] === null) delete c[1][k];
  return calls;
}

// Workflow definition -> what it is set up to do (schedules, webhooks, models) for the "will be doing" view
function workflowMeta(wf, running) {
  const nodes = wf.nodes || [];
  const schedules = [];
  for (const n of nodes) {
    if (!/scheduleTrigger|cron$/i.test(n.type) || n.disabled) continue;
    for (const iv of ((n.parameters.rule || {}).interval || [{}])) {
      const f = iv.field || 'days';
      const every = iv[f + 'Interval'] || iv.minutesInterval || iv.hoursInterval || 1;
      let label = f === 'cronExpression' ? `cron ${iv.expression}` : `every ${every > 1 ? every + ' ' : ''}${f.replace(/s$/, '')}${every > 1 ? 's' : ''}`;
      if (f === 'hours' && iv.triggerAtMinute !== undefined) label += ` at :${String(iv.triggerAtMinute).padStart(2, '0')}`;
      if (f === 'days' && iv.triggerAtHour !== undefined) label += ` at ${String(iv.triggerAtHour).padStart(2, '0')}:${String(iv.triggerAtMinute || 0).padStart(2, '0')}`;
      schedules.push({ node: n.name, label, field: f, every, minute: iv.triggerAtMinute, hour: iv.triggerAtHour });
    }
  }
  const webhooks = nodes.filter(n => /\.webhook$/.test(n.type) && !n.disabled).map(n => ({ node: n.name, method: n.parameters.httpMethod || 'GET', path: n.parameters.path }));
  const models = [...new Set(nodes.filter(n => /lmChat/i.test(n.type)).map(n => {
    const m = n.parameters.model; return typeof m === 'object' && m ? (m.value || m.cachedResultName) : m;
  }).filter(Boolean))];
  const tools = nodes.filter(n => /tool/i.test(n.type) && !/Trigger/.test(n.type)).map(n => n.name);
  // what starts it and which other workflows it starts (sub-workflows, tool workflows, n8n webhooks)
  const triggers = nodes.filter(n => /Trigger$|\.webhook$/.test(n.type) && !n.disabled).map(n => ({ node: n.name, type: n.type.split('.').pop() }));
  const calls = [];
  for (const n of nodes) {
    if (n.disabled) continue;
    const w = (n.parameters || {}).workflowId;
    if (/executeWorkflow$|toolWorkflow$/.test(n.type) && w) calls.push({ node: n.name, how: /tool/.test(n.type) ? 'tool' : 'sub', id: typeof w === 'object' ? w.value : w, name: typeof w === 'object' ? (w.cachedResultName || '') : '' });
    const m = /httpRequest/.test(n.type) && String((n.parameters || {}).url || '').match(/\/webhook\/([\w-]+)/);
    if (m) calls.push({ node: n.name, how: 'webhook', path: m[1] });
  }
  const graph = { nodes: nodes.filter(n => !/stickyNote/.test(n.type)).map(n => ({ name: n.name, type: n.type.split('.').pop(), x: (n.position || [0, 0])[0], y: (n.position || [0, 0])[1], off: !!n.disabled })), edges: [] };
  for (const [src, conns] of Object.entries(wf.connections || {}))
    for (const [kind, outs] of Object.entries(conns || {}))
      for (const out of (outs || [])) for (const e of (out || [])) if (e && e.node) graph.edges.push([src, e.node, kind]);
  return { graph, active: !!wf.active, updated: wf.updatedAt, name: wf.name, node_count: nodes.length, agents: nodes.filter(n => /\.agent$/.test(n.type)).map(n => n.name),
    schedules, webhooks, models, tools, triggers, calls, error_workflow: (wf.settings || {}).errorWorkflow || null,
    running: (running || []).map(e => ({ id: Number(e.id), started: e.startedAt, status: e.status })) };
}
