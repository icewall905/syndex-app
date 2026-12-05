/* Replay Theater: full-screen playback of one agent run over its workflow graph.
   Steps come from lab_activity.path (every node run in order) + models (LLM calls with tokens) + tools.
   Runs collected before the path existed replay their tool calls only. */
const TH = { steps: [], i: -1, playing: false, speed: 1, follow: true, timer: null, anim: null };
const ROLES = [
  [/lmChat/i, 'model', '--s3', 'Language model'],
  [/agent$/i, 'agent', '--s7', 'AI agent'],
  [/embeddings|memory/i, 'aux', '--neutral', 'Embeddings / memory'],
  [/tool|vectorStore/i, 'tool', '--s2', 'Tool'],
  [/trigger|webhook/i, 'trigger', '--s1', 'Trigger'],
  [/postgres|redis|qdrant/i, 'db', '--s4', 'Database'],
  [/gotify|matrix|respondToWebhook|email|telegram/i, 'notify', '--s5', 'Notification'],
];
function roleOf(type) { for (const [re, role, color, label] of ROLES) if (re.test(type || '')) return { role, color, label }; return { role: 'logic', color: '--ink-2', label: 'Logic' }; }

// ---------------------------------------------------------------- steps
function thBuildSteps(run, graph) {
  const tools = run.tools || [], models = run.models || [], path = run.path || [];
  const gtype = {}; ((graph || {}).nodes || []).forEach(n => gtype[n.name] = n.type);
  const t0 = run.at ? new Date(run.at).getTime() : (path[0] || {}).t || (tools[0] || {}).at || 0;
  const steps = [], usedT = new Set(), usedM = new Set();
  if (path.length) {
    path.forEach((p, k) => {
      const r = roleOf(p.type);
      if (k === 0 && r.role === 'trigger') return steps.push({ kind: 'trigger', node: p.n, t: p.t, ms: p.ms });
      if (r.role === 'model') {
        let mi = models.findIndex((m, j) => !usedM.has(j) && m.node === p.n && m.t === p.t);
        if (mi < 0) mi = models.findIndex((m, j) => !usedM.has(j) && m.node === p.n);
        if (mi >= 0) usedM.add(mi);
        return steps.push({ kind: 'model', node: p.n, t: p.t, ms: p.ms, state: p.s, target: p.target,
          ok: !['error', 'crashed'].includes(p.s), m: models[mi] || { node: p.n, ms: p.ms } });
      }
      let ti = tools.findIndex((x, j) => !usedT.has(j) && x.tool === p.n && x.at === p.t);
      if (ti < 0 && r.role === 'tool') ti = tools.findIndex((x, j) => !usedT.has(j) && x.tool === p.n);
      if (ti >= 0) { usedT.add(ti); return steps.push({ kind: 'tool', node: p.n, t: p.t, ms: p.ms, ok: tools[ti].ok, tool: tools[ti] }); }
      steps.push({ kind: 'node', node: p.n, type: p.type, t: p.t, ms: p.ms, state: p.s, target: p.target,
        ok: !['error', 'crashed'].includes(p.s) });
    });
  } else {
    const trig = ((graph || {}).nodes || []).find(n => roleOf(n.type).role === 'trigger');
    steps.push({ kind: 'trigger', node: trig && trig.name, t: t0 });
    tools.forEach(x => steps.push({ kind: 'tool', node: x.tool, t: x.at, ms: x.ms, ok: x.ok, tool: x }));
  }
  // n8n stamps an AI agent node with the start of its LAST model call, so it would appear after all the model/tool
  // calls it made. Move each agent step in front of the run of sub-calls just before it and stretch it over them.
  const isSub = x => x.kind === 'model' || x.kind === 'tool' || (x.kind === 'node' && roleOf(x.type || gtype[x.node]).role === 'aux');
  for (let ai = 0; ai < steps.length; ai++) {
    const a = steps[ai];
    if (a.kind !== 'node' || roleOf(a.type || gtype[a.node]).role !== 'agent' || a.moved) continue;
    let j = ai; while (j > 0 && isSub(steps[j - 1])) j--;
    if (j === ai) continue;
    const end = (a.t || 0) + (a.ms || 0);
    steps.splice(ai, 1);
    steps.splice(j, 0, { ...a, moved: true, t: steps[j].t, ms: end - steps[j].t });
  }
  if (steps[0] && steps[0].kind !== 'trigger') steps.unshift({ kind: 'trigger', t: t0 });
  const agent = [...path].reverse().find(p => roleOf(p.type).role === 'agent') || ((graph || {}).nodes || []).find(n => roleOf(n.type).role === 'agent');
  const end = run.stopped ? new Date(run.stopped).getTime() : (steps[steps.length - 1].t || t0) + (steps[steps.length - 1].ms || 0);
  if (run.output) steps.push({ kind: 'answer', node: agent && (agent.n || agent.name), t: end });
  if (run.error) steps.push({ kind: 'error', node: run.error_node, t: end, ok: false });
  if (run.status === 'canceled') steps.push({ kind: 'canceled', t: end });
  steps.forEach(s => { s.type = s.type || gtype[s.node] || ''; });
  return { steps, t0 };
}

// ---------------------------------------------------------------- graph
function thGraphSVG(g) {
  const sub = new Set(g.edges.filter(e => e[2] !== 'main').map(e => e[0]));
  const N = {};
  g.nodes.forEach(n => {
    const r = roleOf(n.type), isSub = sub.has(n.name);
    N[n.name] = { ...n, ...r, sub: isSub, cx: n.x + 50, cy: n.y + (isSub ? 40 : 50) };
  });
  const W = 168, H = 50, R = 30;
  const xs = Object.values(N).map(n => n.cx), ys = Object.values(N).map(n => n.cy);
  const box = xs.length ? { x: Math.min(...xs) - 140, y: Math.min(...ys) - 90, x2: Math.max(...xs) + 140, y2: Math.max(...ys) + 110 } : { x: 0, y: 0, x2: 800, y2: 400 };
  const edges = g.edges.filter(e => N[e[0]] && N[e[1]]).map(([s, d, k], i) => {
    const a = N[s], b = N[d];
    let p;
    if (k === 'main') {
      const x1 = a.cx + (a.sub ? R : W / 2), y1 = a.cy, x2 = b.cx - (b.sub ? R : W / 2), y2 = b.cy;
      const dx = Math.max(60, Math.abs(x2 - x1) / 2);
      p = x2 > x1 - 20 ? `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`
        : `M${x1},${y1} C${x1 + 120},${y1} ${x1 + 120},${y1 + 110} ${(x1 + x2) / 2},${Math.max(y1, y2) + 110} S${x2 - 120},${y2} ${x2},${y2}`;
    } else {
      const x1 = a.cx, y1 = a.cy - R, x2 = b.cx, y2 = b.cy + H / 2;
      p = `M${x1},${y1} C${x1},${y1 - 50} ${x2},${y2 + 50} ${x2},${y2}`;
    }
    return `<path class="e ${k === 'main' ? 'main' : 'ai'}" data-s="${esc(s)}" data-d="${esc(d)}" data-k="${k}" d="${p}"/>`;
  }).join('');
  const short = (s, n) => s.length > n ? s.slice(0, n - 1) + '…' : s;
  const nodes = Object.values(N).map(n => n.sub
    ? `<g class="n sub r-${n.role}${n.off ? ' off' : ''}" data-n="${esc(n.name)}" style="--c:var(${n.color})" transform="translate(${n.cx},${n.cy})">
        <circle class="halo" r="${R + 10}"/><circle class="body" r="${R}"/><text class="ic" y="6">${n.role === 'model' ? '🧠' : n.role === 'aux' ? '◇' : '⚙'}</text>
        <text class="lbl" y="${R + 20}">${esc(short(n.name, 16))}</text><text class="bdg" y="${-R - 12}"></text><title>${esc(n.name)} · ${esc(n.type)}</title></g>`
    : `<g class="n r-${n.role}${n.off ? ' off' : ''}" data-n="${esc(n.name)}" style="--c:var(${n.color})" transform="translate(${n.cx},${n.cy})">
        <rect class="halo" x="${-W / 2 - 9}" y="${-H / 2 - 9}" width="${W + 18}" height="${H + 18}" rx="18"/>
        <rect class="body" x="${-W / 2}" y="${-H / 2}" width="${W}" height="${H}" rx="11"/><rect class="stripe" x="${-W / 2}" y="${-H / 2}" width="7" height="${H}" rx="3"/>
        <text class="lbl" x="${-W / 2 + 16}" y="-2">${esc(short(n.name, 19))}</text><text class="typ" x="${-W / 2 + 16}" y="15">${esc(short(n.type, 24))}</text>
        <text class="bdg" y="${-H / 2 - 12}"></text><title>${esc(n.name)} · ${esc(n.type)}</title></g>`).join('');
  TH.N = N; TH.box = box;
  return `<svg id="thsvg" xmlns="http://www.w3.org/2000/svg" preserveAspectRatio="xMidYMid meet"><defs>
      <marker id="tharr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" class="arr"/></marker></defs>
    <g id="thedges">${edges}</g><g id="thnodes">${nodes}</g></svg>`;
}
function thSetView(v, animate) {
  const svg = $('#thsvg'); if (!svg) return;
  cancelAnimationFrame(TH.anim);
  const from = TH.vb || v, t0 = performance.now(), dur = animate ? Math.max(180, 520 / Math.sqrt(TH.speed)) : 0;
  const step = now => {
    const k = dur ? Math.min(1, (now - t0) / dur) : 1, e = 1 - Math.pow(1 - k, 3);
    const c = { x: from.x + (v.x - from.x) * e, y: from.y + (v.y - from.y) * e, w: from.w + (v.w - from.w) * e, h: from.h + (v.h - from.h) * e };
    svg.setAttribute('viewBox', `${c.x} ${c.y} ${c.w} ${c.h}`); TH.vb = c;
    if (k < 1) TH.anim = requestAnimationFrame(step);
  };
  TH.anim = requestAnimationFrame(step);
}
function thAspect() { const el = $('#thgraph'); return el ? Math.max(0.3, el.clientHeight / Math.max(1, el.clientWidth)) : 0.5; }
function thFitView(animate) {
  const b = TH.box; if (!b) return;
  let w = b.x2 - b.x, h = b.y2 - b.y; const a = thAspect();
  if (h / w < a) h = w * a; else w = h / a;
  thSetView({ x: (b.x + b.x2) / 2 - w / 2, y: (b.y + b.y2) / 2 - h / 2, w, h }, animate);
}
function thFocusNode(name, animate, other) {
  const n = TH.N && TH.N[name]; if (!n) return;
  const o = other && TH.N[other];
  const cx = o ? (n.cx + o.cx) / 2 : n.cx, cy = o ? (n.cy + o.cy) / 2 : n.cy;
  const a = thAspect(); let w = Math.min(1100, TH.box.x2 - TH.box.x);
  if (o) w = Math.max(w, Math.abs(n.cx - o.cx) + 500, (Math.abs(n.cy - o.cy) + 300) / a);
  thSetView({ x: cx - w / 2, y: cy - w * a / 2, w, h: w * a }, animate);
}
function thWireGraphNav() {
  const el = $('#thgraph'); if (!el) return;
  el.onwheel = e => {
    e.preventDefault(); if (!TH.vb) return;
    TH.follow = false; thCtlState();
    const r = el.getBoundingClientRect(), fx = (e.clientX - r.left) / r.width, fy = (e.clientY - r.top) / r.height;
    const k = e.deltaY > 0 ? 1.15 : 1 / 1.15, v = TH.vb, w = v.w * k, h = v.h * k;
    thSetView({ x: v.x + (v.w - w) * fx, y: v.y + (v.h - h) * fy, w, h }, false);
  };
  let drag = null;
  el.onpointerdown = e => { if (e.button !== 0) return; drag = { x: e.clientX, y: e.clientY, vb: { ...TH.vb } }; el.setPointerCapture(e.pointerId); };
  el.onpointermove = e => {
    if (!drag || !TH.vb) return;
    const r = el.getBoundingClientRect(), sx = drag.vb.w / r.width, sy = drag.vb.h / r.height;
    const dx = (e.clientX - drag.x) * sx, dy = (e.clientY - drag.y) * sy;
    if (Math.abs(dx) + Math.abs(dy) > 4 && TH.follow) { TH.follow = false; thCtlState(); }
    thSetView({ ...drag.vb, x: drag.vb.x - dx, y: drag.vb.y - dy }, false);
  };
  el.onpointerup = () => { drag = null; };
}

// ---------------------------------------------------------------- panel
const TH_WAKE = { kuma: ['Uptime Kuma reported a monitor change', 'The monitoring system called this workflow\'s webhook.'],
  wazuh: ['Wazuh raised a security alert', 'The SIEM forwards every alert of level 10 or higher here.'],
  matrix: ['A chat message arrived', 'Someone wrote to the bot in Matrix.'],
  dispatcher: ['A fix job was dispatched', 'Someone pressed "Dispatch agent" in the Inbox.'] };
// plain-language caption for one step: [what is happening, why it matters]
function thNarrate(s, i) {
  const S = TH.steps, lastModel = S.map(x => x.kind).lastIndexOf('model');
  if (s.kind === 'canceled') return ['The operator canceled this run', 'Syndex no longer accepts new results from this run.'];
  if (TH.run.runtime === 'native' && s.kind === 'trigger') return ['Syndex claimed the work', 'The database recorded who owns this run.'];
  if (TH.run.runtime === 'native' && s.kind === 'model')
    return [s.state === 'running' ? 'Model request in progress' : 'Model request recorded', s.target || s.node];
  if (s.kind === 'trigger') return TH_WAKE[TH.slug] || ['The workflow was triggered', 'n8n starts every run at its trigger node.'];
  if (s.kind === 'model') {
    const m = s.m || {}, tool = /decided to call a tool/.test(m.text || ''), next = S.slice(i + 1).find(x => x.kind === 'tool');
    if (tool) return [`The local model read ${num(m.in)} tokens and chose a tool${next ? ': ' + next.node : ''}`, 'It runs on the homelab GPU, not in the cloud. It sees the instructions, the alert and every tool result so far, then decides the next move.'];
    if (i === lastModel) return [`The local model writes its conclusion (${num(m.out)} tokens)`, 'No more tools needed: it has enough evidence to answer.'];
    return [`The local model thinks it over (${num(m.in)} tokens in, ${num(m.out)} out)`, 'Each model call is one turn of the agent loop: read everything so far, decide what to do next.'];
  }
  if (s.kind === 'tool') {
    const L = toolLabel(s.tool || {});
    if (L.kind === 'ssh') return [`Running a shell command on ${L.host || 'a host'}`, 'The model chose this command. Read-only looks run at once; anything that changes a host waits for your yes.'];
    if (/knowledge|qdrant|vector|kb/i.test(s.node)) return ['Searching the homelab knowledge base', 'Past incidents and documentation, stored as embeddings, so the agent learns from earlier fixes.'];
    if (/brave|search|web/i.test(s.node)) return ['Searching the web', 'For error messages or docs the knowledge base does not cover.'];
    return [`Using the tool “${s.node}”`, 'A capability wired to the agent; the model picks when to use it.'];
  }
  if (s.kind === 'answer') return ['The agent finished and reported back', TH.slug === 'kuma' ? 'An independent probe then checks whether the service is really up.' : 'The answer is stored, shown here, and sent as a notification.'];
  if (s.kind === 'error') return [`The run failed in ${s.node || '?'}`, 'The hub flags failed runs in the Inbox so nobody misses them.'];
  const t = s.type || '', n = s.node;
  if (/agent$/i.test(t)) return ['The AI agent starts its reasoning loop', 'It alternates: ask the model → run the tool it picked → feed back the result, until the model answers.'];
  if (/postgres|redis/i.test(t)) return [`Database step: ${n}`, 'Postgres holds the state: history, de-duplication, settings, locks.'];
  if (/gotify|matrix|email|telegram/i.test(t)) return [`Sending a notification: ${n}`, 'The phone gets a push message with the result.'];
  if (/respondToWebhook/i.test(t)) return [`Replying to the caller: ${n}`, 'The system that triggered the run gets its answer.'];
  if (/\.if$|switch|filter/i.test(t)) return [`Deciding which way to go: ${n}`, 'A plain rule, not AI: simple cases are handled without the model.'];
  if (/httpRequest/i.test(t)) return [`Calling an API: ${n}`, 'For example Uptime Kuma, n8n or a health check.'];
  if (/executeWorkflow/i.test(t)) return [`Handing off to a sub-workflow: ${n}`, 'Reusable building blocks, such as the SSH guard.'];
  if (/code/i.test(t)) return [`Preparing data: ${n}`, 'A small script shapes the input or parses the model\'s output.'];
  if (/wait/i.test(t)) return [`Waiting: ${n}`, 'Pausing, for example for an approval or a retry.'];
  return [`Workflow step: ${n}`, 'Ordinary automation around the AI part.'];
}
function thStepTitle(s) {
  return { trigger: 'Triggered', node: s.node, model: 'Model call', tool: s.node, answer: "Agent's answer",
    error: 'Failed', canceled: 'Canceled' }[s.kind] || s.node;
}
function thStepIcon(s) { return { trigger: '⚡', node: '◆', model: '🧠', tool: '⚙', answer: '✔', error: '✕', canceled: '■' }[s.kind] || '•'; }
function thStepPanel(s, k, animate) {
  const run = TH.run, off = s.t && TH.t0 ? '+' + dur((s.t - TH.t0) / 1000) : '';
  const head = (sub) => `<div class="sh"><span class="si k-${s.kind}">${thStepIcon(s)}</span><div><div class="st1">${esc(thStepTitle(s))}</div><div class="st2">${sub}</div></div><span class="mono small">${off}</span></div>`;
  if (s.kind === 'canceled') return head(esc(run.trace?.end || 'Canceled by an operator'));
  if (['canceled', 'crashed'].includes(s.state)) return head(s.state === 'canceled' ? 'Canceled' : 'Worker interrupted');
  if (run.runtime === 'native' && run.slug === 'status') {
    const section = { 'Status tick': 'tick', 'Public wording': 'model', 'Publish wording': 'publication' }[s.node];
    const details = section && nativeStatusTrace(run, section);
    if (details) {
      const state = run.status === 'running' ? 'In progress' : run.status === 'canceled' ? 'Canceled' : 'Interrupted';
      return head(s.ms != null ? decimal(s.ms / 1000, 2) + ' s' : state) + details;
    }
  }
  if (s.kind === 'trigger') return head(esc(s.node || 'start') + ' · ' + clock(run.at)) + (run.trigger ? `<div class="md big">${md(run.trigger)}</div>` : '<div class="small">No request text was captured.</div>');
  if (run.runtime === 'native' && s.kind === 'node' && (s.target || s.node === 'Store report')) {
    const trace = nativeAgentTrace(run, s.target);
    if (trace) return head(esc(s.target || s.node)) + trace;
  }
  if (s.kind === 'node') { const r = roleOf(s.type); return head(`${esc(r.label)} · <span class="mono">${esc(s.type)}</span>`) + `<div class="nodeinfo"><span class="pill">${s.ms != null ? decimal(s.ms / 1000, 2) + ' s' : ''}</span>${s.ok === false ? '<span class="tag crit">error</span>' : '<span class="tag up">ok</span>'}</div>`; }
  if (s.kind === 'model') {
    const m = s.m || {}, tps = m.out && m.ms ? decimal(m.out / (m.ms / 1000), 0) : null;
    return head(`<span class="mono">${esc(s.target || m.model || s.node)}</span>${m.fallback ? ' · <b>fallback model</b>' : ''}`) +
      `<div class="think ${animate ? 'on' : ''}"><span></span><span></span><span></span> thinking on the local GPU…</div>
       <div class="mstats ${animate ? 'hide' : ''}"><div><b>${num(m.in)}</b><span>tokens read</span></div><div><b>${num(m.out)}</b><span>tokens written</span></div><div><b>${m.ms ? decimal(m.ms / 1000, 1) + ' s' : '–'}</b><span>${tps ? tps + ' tok/s' : 'time'}</span></div></div>
       ${m.text ? `<div class="mtext ${animate ? 'hide' : ''}">${esc(m.text)}</div>` : ''}${m.error ? `<div class="err small">${esc(m.error)}</div>` : ''}`;
  }
  if (s.kind === 'tool') return head(`tool call · ${s.tool.ms != null ? decimal(s.tool.ms / 1000, 1) + ' s' : ''}`) + stepHTML(s.tool, k, TH.t0, animate).replace('class="step', 'class="step solo');
  if (s.kind === 'answer') {
    const v = run.verified ? `<span class="tag ${/up|ok|pass/i.test(run.verified) ? 'up' : 'crit'}">probe: ${esc(run.verified)}</span>` : '';
    return head(`after ${dur((s.t - TH.t0) / 1000)} · ${run.tool_count} tool calls ${v}`) + `<div class="md big">${md(agentOutput(run.output))}</div>`;
  }
  return head('in ' + esc(s.node || '?')) + `<div class="term err">${esc(run.error || '')}</div>`;
}
function thAnimateTool(box, s, done) {
  const cmd = box.querySelector('.cmd'), outp = box.querySelector('.outp'), stepEl = box.querySelector('.step');
  if (stepEl) stepEl.style.display = '';
  if (!cmd) return done();
  const full = cmd.dataset.full || ''; let k = 0;
  const per = Math.max(3, Math.min(20, 1400 / Math.max(1, full.length))) / TH.speed;
  const type = () => {
    k = Math.min(full.length, k + 3); cmd.textContent = full.slice(0, k);
    if (k < full.length) TH.timer = setTimeout(type, per);
    else TH.timer = setTimeout(() => { if (outp) outp.style.display = ''; thMarkBusy(false); done(); }, Math.min(2000, 350 + (s.ms || 600) / 20) / TH.speed);
  };
  type();
}

// ---------------------------------------------------------------- render one step
function thMarkBusy(on) { document.querySelectorAll('#thnodes .n.busy').forEach(n => { if (!on) { n.classList.remove('busy'); const b = n.querySelector('.bdg'); if (b) b.textContent = ''; } }); }
function thRender(i, animate) {
  const S = TH.steps, s = S[i]; if (!s) return;
  TH.i = i;
  const vis = new Set(), bad = new Set();
  for (let k = 0; k <= i; k++) { if (S[k].node) vis.add(S[k].node); if (S[k].ok === false && S[k].node) bad.add(S[k].node); }
  // the agent "hosting" the current sub-node call, and the previous main-flow node
  // a sub-node (model, tool) can be wired to several agents; the host is the one that actually ran in this run
  const ranHere = new Set(S.map(x => x.node));
  const hostOf = n => { const es = (TH.graph.edges || []).filter(x => x[0] === n && x[2] !== 'main'); const e = es.find(x => ranHere.has(x[1])) || es[0]; return e && e[1]; };
  const host = (s.kind === 'model' || s.kind === 'tool') ? hostOf(s.node) : null;
  let prev = null; for (let k = i - 1; k >= 0; k--) { if (S[k].node && S[k].node !== s.node && (S[k].kind === 'node' || S[k].kind === 'trigger')) { prev = S[k].node; break; } }
  document.querySelectorAll('#thnodes .n').forEach(g => {
    const n = g.dataset.n;
    g.classList.toggle('vis', vis.has(n)); g.classList.toggle('bad', bad.has(n));
    g.classList.toggle('cur', n === s.node); g.classList.toggle('host', n === host);
    const busy = n === s.node && animate && (s.kind === 'model' || s.kind === 'tool');
    g.classList.toggle('busy', busy);
    const b = g.querySelector('.bdg'); if (b) b.textContent = busy ? (s.kind === 'model' ? 'thinking…' : 'running…') : '';
  });
  document.querySelectorAll('#thedges .e').forEach(e => {
    const a = e.dataset.s, d = e.dataset.d;
    e.classList.toggle('on', vis.has(a) && vis.has(d));
    e.classList.toggle('flow', (e.dataset.k === 'main' && d === s.node && a === prev) || (e.dataset.k !== 'main' && a === s.node && d === host));
  });
  if (TH.follow && TH.graph.nodes.length && s.node && TH.N[s.node]) thFocusNode(s.node, true, host);
  // panel
  const box = $('#thstep'); box.innerHTML = thStepPanel(s, i, animate); box.scrollTop = 0;
  const cap = $('#thcap'); if (cap) { const [say, why] = thNarrate(s, i); cap.style.setProperty('--c', `var(${s.kind === 'model' ? '--s3' : s.kind === 'tool' ? '--s2' : s.kind === 'error' ? '--critical' : s.kind === 'answer' ? '--good' : '--s1'})`);
    cap.innerHTML = `<span class="cn">Step ${i + 1} of ${S.length}</span><span class="cs">${thStepIcon(s)} ${esc(say)}</span><span class="cw">${esc(why)}</span>`; }
  // log
  $('#thlog').innerHTML = S.slice(Math.max(0, i - 7), i + 1).map((x, j) => {
    const k = Math.max(0, i - 7) + j;
    return `<button class="lg ${k === i ? 'now' : ''} ${x.ok === false ? 'bad' : ''}" data-k="${k}"><span class="si k-${x.kind}">${thStepIcon(x)}</span><span class="lt">${esc(x.kind === 'tool' ? toolLabel(x.tool).cmd || x.node : x.kind === 'model' ? `${x.node} · ${num((x.m || {}).in)}→${num((x.m || {}).out)} tok` : thStepTitle(x))}</span><span class="mono small">${x.t && TH.t0 ? '+' + dur((x.t - TH.t0) / 1000) : ''}</span></button>`;
  }).reverse().join('');
  $('#thlog').querySelectorAll('.lg').forEach(b => b.onclick = () => { thPause(); thGo(+b.dataset.k, false); });
  // stats so far
  let tin = 0, tout = 0, mc = 0, tc = 0; const hosts = new Set();
  for (let k = 0; k <= i; k++) { const x = S[k]; if (x.kind === 'model') { mc++; tin += (x.m || {}).in || 0; tout += (x.m || {}).out || 0; } if (x.kind === 'tool') { tc++; const h = (x.tool.input || {}).host; if (h) hosts.add(h); } }
  const el = s.t && TH.t0 ? (s.t - TH.t0) / 1000 + (s.kind === 'answer' ? 0 : (s.ms || 0) / 1000) : 0;
  $('#thstats').innerHTML = [['elapsed', dur(el)], ['model calls', mc], ['tokens', num(tin + tout)], ['tool calls', tc], ['hosts', hosts.size || '–']]
    .map(([l, v]) => `<div><b>${v}</b><span>${l}</span></div>`).join('');
  // scrubber
  document.querySelectorAll('#thscrub .tk').forEach((t, k) => { t.classList.toggle('done', k < i); t.classList.toggle('now', k === i); });
  $('#thpos').textContent = `${i + 1} / ${S.length}`;
  return box;
}
function thDelayFor(s) {
  const base = { trigger: 1600, node: 380 + Math.min(700, (s.ms || 0) / 15), model: 1000 + Math.min(2600, (s.ms || 0) / 7), tool: 1300, answer: 0, error: 0 }[s.kind];
  return (base == null ? 600 : base) / TH.speed;
}
function thGo(i, animate) {
  if (!$('#theater') || !TH.steps.length) return;
  clearTimeout(TH.timer);
  i = Math.max(0, Math.min(TH.steps.length - 1, i));
  const s = TH.steps[i], box = thRender(i, animate);
  const next = extra => { if (!TH.playing) return; if (i >= TH.steps.length - 1) { TH.playing = false; thCtlState(); return; } TH.timer = setTimeout(() => thGo(i + 1, true), extra); };
  if (animate && s.kind === 'model') {
    const d = thDelayFor(s);
    TH.timer = setTimeout(() => {
      box.querySelectorAll('.hide').forEach(x => x.classList.remove('hide')); const t = box.querySelector('.think'); if (t) t.classList.remove('on');
      thMarkBusy(false); next(d * 0.45);
    }, d * 0.55);
  } else if (animate && s.kind === 'tool') thAnimateTool(box, s, () => next(thDelayFor(s)));
  else if (s.kind === 'answer' || s.kind === 'error') { TH.playing = false; thCtlState(); }
  else if (!TH.live) next(thDelayFor(s));
  if (TH.live) TH.liveFollow = i >= TH.steps.length - 1 || TH.playing;
}
function thPlay() { if (TH.i >= TH.steps.length - 1) TH.i = -1; TH.playing = true; thCtlState(); thGo(TH.i + 1, true); }
function thPause() { TH.playing = false; clearTimeout(TH.timer); thMarkBusy(false); thCtlState(); }
function thCtlState() {
  const p = $('#thplay'); if (!p) return;
  p.textContent = TH.playing ? '❚❚' : '▶'; p.title = TH.playing ? 'Pause (space)' : 'Play (space)';
  document.querySelectorAll('#thspeed button').forEach(b => b.setAttribute('aria-pressed', String(+b.dataset.s === TH.speed)));
  $('#thfollow').setAttribute('aria-pressed', String(TH.follow));
}

// ---------------------------------------------------------------- open / close
async function openTheater(slug, id, opt = {}) {
  closeTheater();
  TH.live = !!opt.live; TH.slug = slug; TH.id = id;
  document.body.insertAdjacentHTML('beforeend', `<div class="theater" id="theater" role="dialog" aria-label="Replay">
    <div class="thtop"><div class="thttl" id="thttl">Loading run #${esc(id)}…</div><span class="spacer"></span>
      <div class="thctl"><button class="btn" id="thstart" title="Start (Home)">⏮</button><button class="btn" id="thprev" title="Step back (←)">◀</button>
        <button class="btn primary" id="thplay" title="Play (space)">▶</button><button class="btn" id="thnext" title="Step forward (→)">▶▏</button><button class="btn" id="thend" title="End (End)">⏭</button></div>
      <div class="thspeed" id="thspeed">${[0.5, 1, 2, 4, 8].map(s => `<button class="chip" data-s="${s}">${s}×</button>`).join('')}</div>
      <button class="chip" id="thfollow" title="Camera follows the active node (F)">Follow</button><button class="chip" id="thfit" title="Show whole workflow">Fit</button>
      <button class="chip" id="thpresent" title="Presenter mode: bigger text (P)">Presenter</button><button class="iconbtn" id="thclose" title="Close (Esc)">✕</button></div>
    <div class="thmain"><div class="thgraphw"><div class="thgraph" id="thgraph"><div class="empty">Loading…</div></div><div class="thcap" id="thcap"></div>
      <details class="thhelp" id="thhelp"><summary>How to read this</summary><ul>
        <li>Boxes are execution steps. Round nodes attached by dashed lines represent model or tool calls.</li>
        <li>Press ▶ and the run plays back in order: <b>filled</b> nodes have run, the <b>glowing</b> one is running now, and moving lines show where the data went.</li>
        <li>The agent loops: the model reads everything so far → picks a tool → the tool's output goes back to the model → until it answers.</li>
        <li>Token counts reflect usage reported by the model provider.</li>
        <li>Keys: space play/pause · ← → step · F follow camera · P presenter mode.</li></ul></details></div>
      <div class="thside"><div class="thstats" id="thstats"></div><div class="thstep" id="thstep"></div><div class="thlogh">Recent steps</div><div class="thlog" id="thlog"></div></div></div>
    <div class="thbot"><span class="mono small" id="thpos"></span><div class="thscrub" id="thscrub"></div><span class="mono small" id="thtot"></span></div></div>`);
  document.documentElement.classList.add('thopen');
  if (!/^#(replay|live)=/.test(location.hash)) TH.prevHash = location.hash;   // restored on close, so page filters survive
  const diagnostic = !TH.live && ['guard', 'budget', 'verification'].includes(opt.diagnostic) ? opt.diagnostic : '';
  const hv = `#${TH.live ? 'live' : 'replay'}=${slug}:${id}${diagnostic ? '&diagnostic=' + diagnostic : ''}`; if (location.hash !== hv) history.replaceState(null, '', location.pathname + location.search + hv);
  const theater = $('#theater');
  $('#thclose').onclick = closeTheater;
  try {
    const live = () => api(`/api/lab/live?slug=${encodeURIComponent(slug)}&id=${encodeURIComponent(id)}`);
    let r = TH.live ? await live() : await act({ action: 'run', slug, id });
    if (!TH.live && r.ok === false && /not found/i.test(r.error || '')) {   // the hub never stored it: n8n may still have the execution
      const l = await live().catch(() => null); if (l && l.ok !== false && l.run) r = l;
    }
    if (!theater.isConnected) return;
    if (r.ok === false) throw new Error(/not found/i.test(r.error || '') ? TH_GONE : r.error || 'failed');
    const run = r.run; TH.run = run; TH.graph = r.graph || { nodes: [], edges: [] }; TH.graph.nodes = TH.graph.nodes || []; TH.graph.edges = TH.graph.edges || [];
    const b = thBuildSteps(run, TH.graph); TH.steps = b.steps; TH.t0 = b.t0; TH.vb = null;
    const a = agentBy(slug);
    $('#thttl').innerHTML = `${badge(slug)}${TH.live ? `<span class="livebadge" id="thlive"><i></i>${r.live ? 'LIVE' : 'finished'}</span>` : ''}<span class="tr">${esc((run.trigger || 'run #' + id).slice(0, 90))}</span>
      <span class="small mono">${clock(run.at)} · ${dur(run.secs)} real time · ${run.tokens_in ? num(run.tokens_in + run.tokens_out) + ' tokens · ' : ''}${runExecutionLink(run, r.workflow_id || a.workflow_id)}</span>${runTimingHTML(run)}`;
    $('#thgraph').innerHTML = TH.graph.nodes.length ? thGraphSVG(TH.graph) + `<div class="thlegend">${ROLES.map(x => `<span style="--c:var(${x[2]})">${x[3]}</span>`).join('')}</div>${run.path ? '' : '<div class="thnote">Collected before step tracing existed: only tool calls replay.</div>'}`
      : '<div class="empty">Workflow graph not collected yet (the hub syncs every 2 min).</div>';
    $('#thscrub').innerHTML = TH.steps.map((s, k) => `<button class="tk k-${s.kind} ${s.ok === false ? 'bad' : ''}" data-k="${k}" title="${esc(thStepIcon(s) + ' ' + (s.kind === 'tool' ? s.node + ': ' + (toolLabel(s.tool).cmd || '').slice(0, 80) : thStepTitle(s)))}${s.t && TH.t0 ? ' · +' + dur((s.t - TH.t0) / 1000) : ''}"></button>`).join('');
    $('#thtot').textContent = dur(run.secs);
    $('#thscrub').querySelectorAll('.tk').forEach(t => t.onclick = () => { thPause(); thGo(+t.dataset.k, false); });
    $('#thstart').onclick = () => { thPause(); thGo(0, false); };
    $('#thend').onclick = () => { thPause(); thGo(TH.steps.length - 1, false); };
    $('#thprev').onclick = () => { thPause(); thGo(TH.i - 1, false); };
    $('#thnext').onclick = () => { thPause(); thGo(TH.i + 1, true); };
    $('#thplay').onclick = () => TH.playing ? thPause() : thPlay();
    document.querySelectorAll('#thspeed button').forEach(b => b.onclick = () => { TH.speed = +b.dataset.s; thCtlState(); try { localStorage.setItem('lab-speed', TH.speed); } catch (e) {} });
    $('#thfollow').onclick = () => { TH.follow = !TH.follow; thCtlState(); if (TH.follow) thFocusNode(TH.steps[TH.i].node, true); else thFitView(true); };
    $('#thfit').onclick = () => { TH.follow = false; thCtlState(); thFitView(true); };
    $('#thpresent').onclick = () => { const t = $('#theater'); t.classList.toggle('present'); $('#thpresent').setAttribute('aria-pressed', String(t.classList.contains('present'))); setTimeout(() => { if (theater.isConnected) TH.follow ? thFocusNode(TH.steps[TH.i].node, false) : thFitView(false); }, 50); };
    try { TH.speed = +localStorage.getItem('lab-speed') || 1; } catch (e) {}
    thWireGraphNav(); thFitView(false); thCtlState();
    if (TH.live && r.live && !(run.path || []).length) $('#thgraph').insertAdjacentHTML('beforeend', '<div class="thnote" id="thwait">Running now. Recorded steps will appear here as they become available.</div>');
    if (TH.live) { thGo(Math.max(0, TH.steps.length - 1), false); TH.liveFollow = true; if (r.live) TH.poll = setTimeout(thPoll, 3000); else thLiveDone(); }
    else {
      const match = { guard: /^BLOCKED:/i, budget: /TOOL BUDGET USED/i }[opt.diagnostic];
      const index = match ? TH.steps.findIndex(step => step.kind === 'tool' && match.test(step.tool?.output || ''))
        : opt.diagnostic === 'verification' ? TH.steps.findIndex(step => step.kind === 'answer') : 0;
      thGo(Math.max(index, 0), false); if (TH.follow) setTimeout(() => { if (theater.isConnected) thFocusNode(TH.steps[TH.i].node, true); }, 700); }
  } catch (e) { if (theater.isConnected) { $('#thttl').textContent = `Run #${id}`; $('#thgraph').innerHTML = `<div class="${e.message === TH_GONE ? 'empty' : 'err'}" style="padding:20px">${esc(e.message)}</div>`; } }
}
const TH_KEEP_DAYS = 3;   // n8n execution retention (measured 2026-11-28: oldest kept execution ~2.7 days old)
const TH_GONE = `Replay no longer available: n8n keeps executions for about ${TH_KEEP_DAYS} days, and the hub did not store this run.`;
// live mode: poll the running execution, append new steps and play them as they arrive
async function thPoll() {
  const theater = $('#theater');
  if (!theater || !TH.live) return;
  try {
    const r = await api(`/api/lab/live?slug=${encodeURIComponent(TH.slug)}&id=${encodeURIComponent(TH.id)}`);
    if (!theater.isConnected) return;
    if (r.ok !== false && r.run) {
      const atEnd = TH.i >= TH.steps.length - 1;
      TH.run = r.run;
      const b = thBuildSteps(r.run, TH.graph); const grew = b.steps.length !== TH.steps.length;
      TH.steps = b.steps; TH.t0 = b.t0;
      if (grew) { thScrub(); const w = $('#thwait'); if (w && (r.run.path || []).length) w.remove(); }
      $('#thtot').textContent = dur(r.run.secs);
      if (grew && TH.liveFollow && atEnd && !TH.playing) { TH.playing = true; thCtlState(); thGo(TH.i + 1, true); }
      if (!r.live) {
        if (!grew && !TH.playing) thGo(TH.i, false);
        return thLiveDone();
      }
    }
  } catch (e) {}
  if (theater.isConnected) TH.poll = setTimeout(thPoll, 3000);
}
function thLiveDone() { const b = $('#thlive'); if (b) { b.classList.add('done'); b.lastChild.textContent = 'finished'; } }
function thScrub() {
  $('#thscrub').innerHTML = TH.steps.map((s, k) => `<button class="tk k-${s.kind} ${s.ok === false ? 'bad' : ''} ${k < TH.i ? 'done' : ''} ${k === TH.i ? 'now' : ''}" data-k="${k}" title="${esc(thStepIcon(s) + ' ' + (s.kind === 'tool' ? s.node + ': ' + (toolLabel(s.tool).cmd || '').slice(0, 80) : thStepTitle(s)))}${s.t && TH.t0 ? ' · +' + dur((s.t - TH.t0) / 1000) : ''}"></button>`).join('');
  $('#thscrub').querySelectorAll('.tk').forEach(t => t.onclick = () => { thPause(); TH.liveFollow = +t.dataset.k === TH.steps.length - 1; thGo(+t.dataset.k, false); });
  $('#thpos').textContent = `${TH.i + 1} / ${TH.steps.length}`;
}
function closeTheater() {
  clearTimeout(TH.poll); TH.live = false;
  clearTimeout(TH.timer); cancelAnimationFrame(TH.anim); TH.playing = false;
  const t = $('#theater'); if (t) t.remove();
  document.documentElement.classList.remove('thopen');
  if (/^#(replay|live)=/.test(location.hash)) history.replaceState(null, '', location.pathname + location.search + (TH.prevHash || ''));
}
document.addEventListener('keydown', e => {
  if (!$('#theater') || /INPUT|TEXTAREA/.test((e.target || {}).tagName)) return;
  const k = e.key;
  if (k === 'Escape') { e.stopImmediatePropagation(); closeTheater(); }
  else if (k === ' ') { e.preventDefault(); TH.playing ? thPause() : thPlay(); }
  else if (k === 'ArrowRight') { e.preventDefault(); thPause(); thGo(TH.i + 1, true); }
  else if (k === 'ArrowLeft') { e.preventDefault(); thPause(); thGo(TH.i - 1, false); }
  else if (k === 'Home') { thPause(); thGo(0, false); }
  else if (k === 'End') { thPause(); thGo(TH.steps.length - 1, false); }
  else if (k === 'f' || k === 'F') $('#thfollow').click();
  else if (k === 'p' || k === 'P') $('#thpresent').click();
  else if (/^[1-5]$/.test(k)) { TH.speed = [0.5, 1, 2, 4, 8][+k - 1]; thCtlState(); }
}, true);
window.addEventListener('resize', () => { if ($('#theater') && TH.steps.length) TH.follow ? thFocusNode(TH.steps[TH.i].node, false) : thFitView(false); });
function replayFromHash() { const m = location.hash.match(/^#(replay|live)=([\w-]+):(\d+)(?:&diagnostic=(guard|budget|verification))?$/); if (m) openTheater(m[2], m[3], { live: m[1] === 'live', diagnostic: m[4] }); }
