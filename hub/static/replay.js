/* Replay Theater: one agent run told as a story. The hub builds the story (hub/run_story.py) and the Android app
   renders the same one. Three views of the same steps:
   - Stage: the agent in the middle and everything it talks to around it (the model, each host, the web, Syndex).
     The active connection glows; a running step pulses and counts its seconds.
   - Story: what happened, step by step, in plain words, with the model's reasoning and every command and result.
   - Timeline: where the time went, one lane per actor; click to jump.
   Live mode polls the run and shows the step in progress while it runs (the agents record each step as running
   before they start it), so a long model call or command never looks like a hang. */
const TH = { steps: [], i: -1, playing: false, speed: 1, timer: null, tick: null, poll: null, story: null, run: null, skew: 0, follow: true };
const TH_ICON = { agent: '🤖', model: '🧠', host: '🖥', web: '🌐', syndex: '📚', notify: '🔔' };
const TH_KIND = { start: ['⚡', '--s1'], prepare: ['📥', '--s4'], research: ['🔎', '--s5'], think: ['🧠', '--s3'],
  command: ['›_', '--s2'], search: ['🌐', '--s5'], read: ['📖', '--s4'], write: ['✎', '--s6'], propose: ['🛠', '--warning'],
  store: ['💾', '--s4'], deliver: ['📨', '--s8'], step: ['◆', '--neutral'], answer: ['✔', '--good'], error: ['✕', '--critical'],
  canceled: ['■', '--neutral'] };
const thKind = s => TH_KIND[s.kind] || ['•', '--neutral'];
const thNow = () => Date.now() - TH.skew;
const thMs = s => s.state === 'running' ? Math.max(0, thNow() - (s.t || thNow())) : s.ms;
const thSecs = ms => ms == null ? '' : ms < 1000 ? `${Math.round(ms)} ms` : ms < 60000 ? `${decimal(ms / 1000, ms < 10000 ? 1 : 0)} s` : dur(ms / 1000);
const thOff = s => s.t && TH.story.t0 ? '+' + dur(Math.max(0, s.t - TH.story.t0) / 1000) : '';
const thActor = id => (TH.story.actors || []).find(a => a.id === id) || { id, kind: 'agent', label: id };

function fetchLiveReplay(slug, id) {
  return api(`/api/lab/live?slug=${encodeURIComponent(slug)}&id=${encodeURIComponent(id)}`);
}

function replayStepPreview(reply) {
  const step = reply.story?.steps?.at(-1);
  if (!step) return '<span class="syn-step-placeholder">Waiting for the first log entry…</span>';
  const [icon, color] = thKind(step);
  const state = step.blocked ? 'Blocked' : step.state === 'error' ? 'Failed' : step.state === 'canceled' ? 'Canceled'
    : step.state === 'running' ? (step.kind === 'think' ? 'Thinking' : 'In progress')
      : reply.live ? 'Latest step' : 'Finished';
  const detail = [step.command, step.query, step.output, step.text, step.model]
    .find(value => typeof value === 'string' && value.trim());
  const line = detail?.trim().replace(/\s+/g, ' ');
  const excerpt = line && line.length > 200 ? line.slice(0, 199).trimEnd() + '…' : line;
  return `<span class="syn-step-head" style="--step-color:var(${color})">
    <span class="syn-step-icon" aria-hidden="true">${icon}</span>
    <strong>${esc(step.title || 'Run step')}</strong><span class="syn-step-state">${state}</span>
  </span>${excerpt ? `<code class="syn-step-excerpt">${esc(excerpt)}</code>` : ''}`;
}

// ---------------------------------------------------------------- stage: the agent and what it talks to
function thLayout(actors) {
  const pos = { agent: [320, 200], model: [320, 62] };
  const others = actors.filter(a => a.id !== 'agent' && a.id !== 'model');
  others.forEach((a, k) => {
    const n = others.length, f = n === 1 ? 0.5 : k / (n - 1);
    const ang = Math.PI * (-0.05 + 1.1 * f);   // a lower arc, left to right
    pos[a.id] = [320 + 235 * Math.cos(Math.PI - ang), 205 + 135 * Math.sin(ang)];
  });
  return pos;
}
function thStageSVG() {
  const actors = TH.story.actors || [], pos = TH.pos = thLayout(actors), [ax, ay] = pos.agent;
  const a = agentBy(TH.story.slug);
  const edges = actors.filter(x => x.id !== 'agent').map(x => {
    const [x2, y2] = pos[x.id], mx = (ax + x2) / 2 + (y2 - ay) * 0.12, my = (ay + y2) / 2 - (x2 - ax) * 0.12;
    return `<path class="e" data-a="${esc(x.id)}" d="M${ax},${ay} Q${mx},${my} ${x2},${y2}"/>`;
  }).join('');
  const label = x => {
    const m = /^(.*) \((.*)\)$/.exec(x.label || '');
    return m ? `<text class="lbl" y="47">${esc(m[1])}</text><text class="sub" y="62">${esc(m[2])}</text>`
      : `<text class="lbl" y="47">${esc(x.label)}</text>`;
  };
  const sats = actors.filter(x => x.id !== 'agent').map(x => `<g class="sat k-${esc(x.kind)}" data-a="${esc(x.id)}" transform="translate(${pos[x.id]})">
      <circle class="halo" r="38"/><circle class="body" r="29"/><text class="ic" y="8">${TH_ICON[x.kind] || '•'}</text>${label(x)}
      <g class="cnt"><circle r="11" cx="24" cy="-22"/><text x="24" y="-18"></text></g><text class="busy" y="-42"></text></g>`).join('');
  return `<svg id="thsvg" viewBox="0 0 640 400" preserveAspectRatio="xMidYMid meet" xmlns="http://www.w3.org/2000/svg">
    <g id="thedges">${edges}</g>${sats}
    <g class="hub" transform="translate(${ax},${ay})" style="--c:var(${a.color})"><circle class="ring" r="54"/><circle class="body" r="44"/>
      <text class="ic" y="9">${TH_ICON.agent}</text><text class="lbl" y="72">${esc(a.name)}</text></g></svg>`;
}
function thStage(i) {
  const S = TH.steps, s = S[i]; if (!s || !$('#thsvg')) return;
  const used = {}; for (let k = 0; k <= i; k++) used[S[k].actor] = (used[S[k].actor] || 0) + 1;
  const live = s.state === 'running';
  document.querySelectorAll('#thsvg .sat').forEach(g => {
    const id = g.dataset.a, on = id === s.actor;
    g.classList.toggle('used', !!used[id]); g.classList.toggle('cur', on); g.classList.toggle('live', on && live);
    g.classList.toggle('bad', on && s.state === 'error');
    g.querySelector('.cnt').style.display = used[id] ? '' : 'none'; g.querySelector('.cnt text').textContent = used[id] || '';
    g.querySelector('.busy').textContent = on && live ? (s.kind === 'think' ? 'thinking ' : 'running ') + thSecs(thMs(s)) : '';
  });
  document.querySelectorAll('#thedges .e').forEach(e => {
    const on = e.dataset.a === s.actor;
    e.classList.toggle('used', !!used[e.dataset.a]); e.classList.toggle('flow', on); e.classList.toggle('live', on && live);
    e.classList.toggle('bad', on && s.state === 'error');
  });
  const hub = document.querySelector('#thsvg .hub'); if (hub) hub.classList.toggle('done', ['answer', 'error', 'canceled'].includes(s.kind));
}
function thCaption(s) {
  const cap = $('#thcap'); if (!cap) return;
  const [ic, c] = thKind(s);
  const sub = s.kind === 'think' && s.thought ? `<q>${esc(s.thought.length > 260 ? s.thought.slice(0, 259) + '…' : s.thought)}</q>`
    : s.kind === 'command' && s.command ? `<code>${esc(s.command.split('\n')[0].slice(0, 140))}</code>` : `<span>${esc(s.why || '')}</span>`;
  const evidence = TH.story.beats?.includes(s.i) && (s.output || (s.kind === 'answer' || s.kind === 'start' ? s.text : ''));
  const excerpt = evidence ? `<p class="th-evidence">${esc(evidence.length > 360 ? evidence.slice(0, 359) + '…' : evidence)}</p>` : '';
  cap.style.setProperty('--c', `var(${c})`);
  cap.innerHTML = `<span class="cn">Step ${s.i + 1} of ${TH.steps.length}${s.state === 'running' ? ' · <b>in progress</b>' : ''}</span>
    <span class="cs"><i>${ic}</i> ${esc(s.title)}</span>${sub}${excerpt}`;
}

// ---------------------------------------------------------------- phases and stats
function thPhases(i) {
  const el = $('#thphases'); const P = TH.story.phases || [];
  if (!el) return; if (!P.length) { el.innerHTML = ''; return; }
  const S = TH.steps, s = S[i] || {}, seen = {}, bad = {};
  for (let k = 0; k <= i; k++) if (S[k].phase) { seen[S[k].phase] = 1; if (S[k].state === 'error' && S[k].node === S[k].phase) bad[S[k].phase] = 1; }
  const atEnd = i === S.length - 1 && !TH.story.live;
  el.innerHTML = P.map(p => {
    const st = bad[p.name] ? 'error' : !atEnd && p.name === s.phase && !['answer', 'error', 'canceled'].includes(s.kind) ? 'now' : seen[p.name] ? 'done' : atEnd ? 'skipped' : 'todo';
    return `<span class="ph ${st}" title="${esc(p.name)}"><i></i>${esc(p.label)}</span>`;
  }).join('<span class="phar">→</span>');
}
function thStats(i) {
  const S = TH.steps; let model = 0, tools = 0, mc = 0, tc = 0, tok = 0; const hosts = new Set();
  for (let k = 0; k <= i; k++) {
    const x = S[k], ms = thMs(x) || 0;
    if (x.kind === 'think') { mc++; model += ms; tok += (x.tokens_in || 0) + (x.tokens_out || 0); }
    else if (['command', 'search', 'read', 'write', 'propose', 'research'].includes(x.kind)) { if (x.kind !== 'research') tc++; tools += ms; if (x.host) hosts.add(x.host); }
  }
  const s = S[i] || {}, el = s.t && TH.story.t0 ? s.t - TH.story.t0 + (thMs(s) || 0) : 0;
  const share = el > 0 ? ` <small>${Math.min(100, Math.round(100 * model / el))}%</small>` : '';
  $('#thstats').innerHTML = [['elapsed', thSecs(el) || '0 s'], ['thinking', thSecs(model) + share], ['tools', thSecs(tools)],
    ['model calls', mc], ['tool calls', tc], ['tokens', num(tok)], ['hosts', hosts.size || '–']]
    .map(([l, v]) => `<div><b>${v}</b><span>${l}</span></div>`).join('');
}

// ---------------------------------------------------------------- story cards
function thClip(text, lines) {
  const all = String(text ?? '').split('\n');
  return all.length > lines ? all.slice(0, lines).join('\n') + `\n… ${all.length - lines} more lines` : all.join('\n');
}
function thBody(s, cur) {
  const out = s.output != null && s.output !== '' ? `<pre class="out ${s.state === 'error' ? 'err' : ''}">${esc(cur ? s.output : thClip(s.output, 4))}</pre>` : '';
  const run = s.state === 'running';
  const wait = run ? (() => {
    const exp = (TH.story.expect_ms || {})[s.kind], ms = thMs(s);
    const pct = exp ? Math.min(96, 100 * ms / exp) : null;
    return `<div class="thwait"><span class="dots"><i></i><i></i><i></i></span><span data-live="${s.i}">${s.kind === 'think' ? 'Thinking' : 'Running'} for ${thSecs(ms)}</span>${exp ? `<span class="small">usually about ${thSecs(exp)} in this run</span>` : ''}
      ${pct != null ? `<div class="thbar"><b style="width:${pct}%"></b></div>` : '<div class="thbar indet"><b></b></div>'}</div>`;
  })() : '';
  switch (s.kind) {
    case 'start': return s.text ? `<div class="md">${md(cur ? s.text : s.text.slice(0, 280))}</div>` : '';
    case 'think': {
      const tps = s.tokens_out && s.ms ? Math.round(s.tokens_out / (s.ms / 1000)) : null;
      const stats = [s.tokens_in != null && `${num(s.tokens_in)} tokens read`, s.tokens_out != null && `${num(s.tokens_out)} written`, tps && `${tps} tok/s`,
        s.wait_ms != null && `${(s.wait_ms / 1000).toFixed(1)} s queued`, s.generation_ms != null && `${(s.generation_ms / 1000).toFixed(1)} s inference`,
        s.model && `<span class="mono">${esc(s.model)}</span>`, s.fallback && '<b>fallback model</b>'].filter(Boolean);
      return wait + (s.thought ? `<blockquote class="thought">${esc(cur ? s.thought : s.thought.slice(0, 220) + (s.thought.length > 220 ? '…' : ''))}</blockquote>` : '')
        + (s.calls?.length ? `<div class="calls">${s.calls.map(c => `<span>${esc(c)}</span>`).join('')}</div>` : '')
        + (stats.length && !run ? `<div class="mline">${stats.join(' · ')}</div>` : '')
        + (cur && TH.run.runtime === 'native' ? thTrace(s) : '');
    }
    case 'command': return `<div class="term"><span class="p">${sshPrompt(s.host)}</span> <span class="cmd">${esc(cur ? s.command || '' : (s.command || '').split('\n')[0].slice(0, 160))}</span>${s.blocked ? '<span class="tag crit">blocked</span>' : ''}</div>` + wait + out;
    case 'search': case 'read': case 'write': case 'research': case 'propose':
      return (s.query && !s.title.includes(s.query.slice(0, 30)) ? `<div class="q mono">${esc(s.query)}</div>` : '') + wait + out;
    case 'step': return s.nodes ? `<div class="small">${s.nodes.map(esc).join(' → ')}</div>` : (s.type ? `<div class="small mono">${esc(s.type)}</div>` : '');
    case 'answer': return `<div class="md big">${md(cur ? s.text : s.text.slice(0, 400) + (s.text.length > 400 ? '…' : ''))}</div>`;
    case 'error': return `<div class="term err">${esc(s.text || '')}</div>`;
    case 'canceled': return s.text ? `<div class="small">${esc(s.text)}</div>` : '';
    default: return wait + (cur ? thTrace(s) : '');
  }
}
function thTrace(s) {   // native Status, Wiki and Overseer runs keep their own trace details
  const run = TH.run; if (run.runtime !== 'native') return '';
  if (run.slug === 'status') {
    const section = { 'Status tick': 'tick', 'Public wording': 'model', 'Publish wording': 'publication' }[s.node];
    return section ? nativeStatusTrace(run, section) : '';
  }
  return ['think', 'store'].includes(s.kind) ? nativeAgentTrace(run, s.target) : '';
}
function thCard(s, cur) {
  const [ic, c] = thKind(s), actor = thActor(s.actor), ms = thMs(s);
  return `<article class="thc k-${s.kind} st-${s.state}${cur ? ' cur' : ''}" data-k="${s.i}" style="--c:var(${c})">
    <header><span class="ti">${ic}</span><div class="tt"><b>${esc(s.title)}</b><small>${esc(actor.id === 'agent' ? '' : actor.label)}${actor.id === 'agent' ? '' : ' · '}${thOff(s)}</small></div>
      <span class="td ${s.state === 'running' ? 'run' : ''}" ${s.state === 'running' ? `data-live="${s.i}"` : ''}>${s.state === 'running' ? thSecs(ms) : ms ? thSecs(ms) : ''}</span></header>
    <div class="tb">${thBody(s, cur)}</div>${cur && s.why && s.kind !== 'start' ? `<div class="why">${esc(s.why)}</div>` : ''}</article>`;
}
function thFeed(i, animate) {
  const feed = $('#thfeed'); if (!feed) return;
  const upto = TH.live ? TH.steps.length - 1 : Math.max(i, TH.revealed ?? -1);
  feed.innerHTML = TH.steps.slice(0, upto + 1).map(s => thCard(s, s.i === i)).join('')
    + (TH.live && TH.story.live && TH.steps[TH.steps.length - 1]?.state !== 'running'
      ? `<article class="thc k-wait"><header><span class="ti">⏳</span><div class="tt"><b>Waiting for the next step</b><small>The agent is between steps</small></div></header></article>` : '');
  feed.querySelectorAll('.thc[data-k]').forEach(c => c.onclick = e => { if (e.target.closest('a,summary,pre,.term,blockquote')) return; thPause(); thGo(+c.dataset.k, false); });
  const cur = feed.querySelector('.thc.cur');
  if (cur) feed.scrollTo({ top: cur.offsetTop - feed.offsetTop - 8, behavior: animate ? 'smooth' : 'auto' });
  if (animate && cur) {
    cur.classList.add('enter');
    const cmd = cur.querySelector('.cmd'), outp = cur.querySelector('pre.out'), th = cur.querySelector('.thought');
    if (cmd && TH.steps[i].state !== 'running') thType(cmd, outp); else if (th) thType(th, null);
  }
}
function thType(el, after) {
  const full = el.textContent; let k = 0; el.textContent = ''; if (after) after.style.visibility = 'hidden';
  const step = Math.max(2, Math.ceil(full.length / 60));
  const go = () => { k = Math.min(full.length, k + step); el.textContent = full.slice(0, k);
    if (k < full.length) TH.typer = setTimeout(go, 16 / TH.speed); else if (after) after.style.visibility = ''; };
  clearTimeout(TH.typer); go();
}

// ---------------------------------------------------------------- timeline: one lane per actor
function thTimeline(i) {
  const el = $('#thtime'); if (!el) return;
  const st = TH.story, S = TH.steps, t0 = st.t0;
  const last = S[S.length - 1] || {};
  const end = st.end ? new Date(st.end).getTime() : st.live ? thNow() : (last.t || t0) + (last.ms || 0);
  const total = Math.max(1000, (typeof end === 'number' ? end : t0) - t0);
  const lanes = (st.actors || []).filter(a => a.id !== 'agent');
  const x = t => Math.max(0, Math.min(100, 100 * ((t || t0) - t0) / total));
  const bars = id => S.filter(s => s.actor === id).map(s => {
    const w = Math.max(0.35, 100 * (thMs(s) || 0) / total), [, c] = thKind(s);
    return `<button class="tb ${s.state}${s.i === i ? ' now' : ''}${s.i > i && !TH.live ? ' later' : ''}" data-k="${s.i}" style="left:${x(s.t)}%;width:${w}%;--c:var(${c})" title="${esc(s.title)} · ${thSecs(thMs(s))}"></button>`;
  }).join('');
  const marks = S.filter(s => s.actor === 'agent').map(s => `<button class="mk k-${s.kind}${s.i === i ? ' now' : ''}" data-k="${s.i}" style="left:${x(s.t)}%" title="${esc(s.title)}"></button>`).join('');
  const cur = S[i] || {}, head = x((cur.t || t0) + (cur.kind === 'answer' ? 0 : thMs(cur) || 0));
  el.innerHTML = `<div class="tl"><span class="ln">Run</span><div class="tr">${marks}</div></div>`
    + lanes.map(a => `<div class="tl"><span class="ln" title="${esc(a.label)}">${TH_ICON[a.kind] || ''} ${esc(a.label.replace(/ \(.*\)$/, ''))}</span><div class="tr">${bars(a.id)}</div></div>`).join('')
    + `<div class="tl axis"><span class="ln"></span><div class="tr"><span>0 s</span><span>${thSecs(total / 2)}</span><span>${thSecs(total)}</span><i class="head" style="left:${head}%"></i></div></div>`;
  el.querySelectorAll('[data-k]').forEach(b => b.onclick = () => { thPause(); thGo(+b.dataset.k, false); });
  $('#thpos').textContent = `${i + 1} / ${S.length}`;
  $('#thtot').textContent = thSecs(total);
}

// ---------------------------------------------------------------- playback
function thRender(i, animate) {
  const s = TH.steps[i]; if (!s) return;
  TH.i = i; if (!TH.live) TH.revealed = Math.max(TH.revealed ?? -1, i);
  thStage(i); thCaption(s); thPhases(i); thStats(i); thFeed(i, animate); thTimeline(i);
}
function thDelay(s) {
  const base = { start: 1800, prepare: 800, research: 1600, think: 1400 + Math.min(2600, (s.ms || 0) / 12) + Math.min(1800, (s.thought || '').length * 4),
    command: 1300 + Math.min(1500, (s.command || '').length * 6), search: 1400, read: 1100, write: 1100, propose: 1800, store: 800,
    deliver: 900, step: 600 }[s.kind];
  return (base ?? 700) / TH.speed;
}
function thGo(i, animate) {
  if (!$('#theater') || !TH.steps.length) return;
  clearTimeout(TH.timer);
  i = Math.max(0, Math.min(TH.steps.length - 1, i));
  thRender(i, animate);
  const s = TH.steps[i];
  if (TH.live) TH.follow = i >= TH.steps.length - 1;
  if (!TH.playing) return;
  if (i >= TH.steps.length - 1) { TH.playing = false; thCtlState(); return; }
  TH.timer = setTimeout(() => thGo(i + 1, true), thDelay(s));
}
function thPlay() { thPause(); if (TH.i >= TH.steps.length - 1) { TH.i = -1; TH.revealed = -1; } TH.playing = true; thCtlState(); thGo(TH.i + 1, true); }
function thPause() {
  TH.playing = false;
  clearTimeout(TH.timer);
  clearInterval(TH.guideTimer);
  TH.guideTimer = null;
  const guidePlay = $('#thguide-play');
  if (guidePlay) guidePlay.textContent = 'Play guided';
  thCtlState();
}
function thCtlState() {
  const p = $('#thplay'); if (!p) return;
  p.textContent = TH.playing ? '❚❚' : '▶'; p.title = TH.playing ? 'Pause (space)' : 'Play (space)';
  document.querySelectorAll('#thspeed button').forEach(b => b.setAttribute('aria-pressed', String(+b.dataset.s === TH.speed)));
}
// a running step counts its seconds without a new request
function thTick() {
  const s = TH.steps[TH.i];
  if (s && s.state === 'running') {
    document.querySelectorAll('[data-live]').forEach(el => {
      const x = TH.steps[+el.dataset.live]; if (!x) return;
      el.textContent = el.classList.contains('td') ? thSecs(thMs(x)) : `${x.kind === 'think' ? 'Thinking' : 'Running'} for ${thSecs(thMs(x))}`;
    });
    const exp = (TH.story.expect_ms || {})[s.kind], bar = document.querySelector('.thc.cur .thbar:not(.indet) b');
    if (bar && exp) bar.style.width = Math.min(96, 100 * thMs(s) / exp) + '%';
    thStage(TH.i); thStats(TH.i);
  }
  if (TH.live && TH.story.live) thTimeline(TH.i);
}

// ---------------------------------------------------------------- open / close
function thWireSteering(theater, slug, id) {
  const form = theater.querySelector('#thsteer');
  const note = form.querySelector('textarea');
  const send = form.querySelector('button');
  const status = form.querySelector('[role="status"]');
  const refresh = () => {
    const active = form.dataset.active === 'true';
    form.hidden = !active && !note.value && !status.textContent;
    note.readOnly = !active || form.dataset.sending === 'true';
    send.disabled = note.readOnly || !note.value.trim();
  };
  note.oninput = () => { status.textContent = ''; refresh(); };
  form.onsubmit = async e => {
    e.preventDefault();
    if (send.disabled) return;
    form.dataset.sending = 'true';
    status.textContent = 'Sending…';
    refresh();
    try {
      await act({ action: 'steer_run', slug, id: String(id), note: note.value.trim() });
      note.value = '';
      status.textContent = 'Queued for the next model turn, if the run has one.';
    } catch (error) {
      status.textContent = error.message || 'Could not send the note.';
    } finally {
      form.dataset.sending = 'false';
      refresh();
    }
  };
  form.addEventListener('steeringchange', refresh);
}

function thApply(r) {
  TH.run = r.run; TH.story = r.story; TH.steps = r.story.steps;
  TH.skew = r.story.now ? Date.now() - r.story.now : 0;
  const form = $('#thsteer');
  form.dataset.active = String(r.live === true && r.can_steer === true);
  form.dispatchEvent(new Event('steeringchange'));
}
async function openTheater(slug, id, opt = {}) {
  closeTheater();
  TH.live = !!opt.live; TH.slug = slug; TH.id = id; TH.revealed = -1; TH.follow = true;
  document.body.insertAdjacentHTML('beforeend', `<div class="theater" id="theater" role="dialog" aria-label="Replay">
    <div class="thtop"><div class="thttl" id="thttl">Loading run #${esc(id)}…</div><span class="spacer"></span>
      <div class="thctl"><button class="btn" id="thstart" title="Start (Home)">⏮</button><button class="btn" id="thprev" title="Step back (←)">◀</button>
        <button class="btn primary" id="thplay" title="Play (space)">▶</button><button class="btn" id="thnext" title="Step forward (→)">▶▏</button><button class="btn" id="thend" title="Latest step (End)">⏭</button></div>
      <div class="thspeed" id="thspeed">${[0.5, 1, 2, 4, 8].map(s => `<button class="chip" data-s="${s}">${s}×</button>`).join('')}</div>
      <span id="threpair"></span><button class="chip" id="thpresent" title="Presenter mode: bigger text (P)">Presenter</button><button class="iconbtn" id="thclose" title="Close (Esc)">✕</button></div>
    <div id="thguide" hidden></div><div class="thphases" id="thphases"></div>
    <div class="thmain"><div class="thstage"><div class="thsvgw" id="thstagebox"><div class="empty">Loading…</div></div><div class="thcap" id="thcap"></div></div>
      <div class="thside"><div class="thstats" id="thstats"></div><div class="thfeed" id="thfeed"></div>
        <form class="thsteer" id="thsteer" hidden>
          <label for="thnote">Steering note</label>
          <textarea id="thnote" rows="2" maxlength="1000" placeholder="Guide this investigation…"></textarea>
          <div class="thsteer-actions"><span class="small" role="status"></span><button class="btn primary" type="submit" disabled>Send note</button></div>
        </form></div></div>
    <div class="thbot"><div class="thtime" id="thtime"></div><div class="thpos"><span class="mono small" id="thpos"></span><span class="mono small" id="thtot"></span></div></div></div>`);
  document.documentElement.classList.add('thopen');
  if (!/^#(replay|live)=/.test(location.hash)) TH.prevHash = location.hash;   // restored on close, so page filters survive
  const diagnostic = !TH.live && ['guard', 'budget', 'verification'].includes(opt.diagnostic) ? opt.diagnostic : '';
  const setHash = () => { const hv = `#${TH.live ? 'live' : 'replay'}=${slug}:${id}${diagnostic ? '&diagnostic=' + diagnostic : ''}`; if (location.hash !== hv) history.replaceState(null, '', location.pathname + location.search + hv); };
  setHash();
  const theater = $('#theater');
  thWireSteering(theater, slug, id);
  $('#thclose').onclick = closeTheater;
  try {
    let r = TH.live ? await fetchLiveReplay(slug, id) : await act({ action: 'run', slug, id });
    if (!theater.isConnected) return;
    if (r.ok === false) throw new Error(/not found/i.test(r.error || '') ? TH_GONE : r.error || 'failed');
    if (!r.story) throw new Error('This hub does not serve Replay stories yet. Reload the page after the hub update.');
    if (r.live && !TH.live) { TH.live = true; setHash(); }   // a run still in progress opens live
    thApply(r);
    const run = r.run;
    if (!TH.live) wireRecurringRepair($('#threpair'), run);
    const models = [...new Set((r.story.steps || []).filter(step => step.kind === 'think' && step.state === 'ok' && step.model).map(step => [step.model, step.parameters ? `${decimal(step.parameters / 1e9)}B parameters` : '', step['local'] ? 'local' : ''].filter(Boolean).join(' · ')))];
    const provenance = models.length ? models.join(', ') : !TH.live && run.llm_calls === 0 ? 'Rules and checks only' : '';
    $('#thttl').innerHTML = `${badge(slug)}${TH.live ? `<span class="livebadge" id="thlive"><i></i>${r.live ? 'LIVE' : 'finished'}</span>` : ''}<span class="tr">${esc((run.trigger || 'run #' + id).split('\n')[0].slice(0, 110))}</span>
      <span class="small mono">${clock(run.at)} · ${dur(run.secs)} real time · ${run.tokens_in ? num(run.tokens_in + run.tokens_out) + ' tokens · ' : ''}${runExecutionLink(run)}</span>${provenance ? `<span class="small">${esc(provenance)}</span>` : ''}${run.fallback ? '<span class="small">Fallback model used</span>' : ''}${runTimingHTML(run)}${run.automatic_repair ? automaticRepairHTML(run.automatic_repair) : ''}`;
    const guide = $('#thguide');
    if (!TH.live && TH.story.beats?.length) {
      guide.hidden = false;
      guide.setAttribute('aria-label', 'Guided steps');
      guide.innerHTML = '<button class="btn" id="thguide-play">Play guided</button>' + TH.story.beats.map((index, number) =>
        `<button class="btn" data-beat="${index}">${number + 1}. ${esc(TH.steps[index].title)}</button>`).join('');
      $('#thguide-play').onclick = () => {
        if (TH.guideTimer) return thPause();
        thPause();
        let beat = 0;
        thGo(TH.story.beats[beat], false);
        $('#thguide-play').textContent = 'Pause guided';
        TH.guideTimer = setInterval(() => {
          if (++beat >= TH.story.beats.length) return thPause();
          thGo(TH.story.beats[beat], false);
        }, 45000 / TH.story.beats.length);
      };
      guide.querySelectorAll('[data-beat]').forEach(button => button.onclick = () => {
        thPause();
        thGo(Number(button.dataset.beat), false);
      });
    }
    $('#thstagebox').innerHTML = thStageSVG();
    $('#thstart').onclick = () => { thPause(); thGo(0, false); };
    $('#thend').onclick = () => { thPause(); TH.revealed = TH.steps.length - 1; thGo(TH.steps.length - 1, false); };
    $('#thprev').onclick = () => { thPause(); thGo(TH.i - 1, false); };
    $('#thnext').onclick = () => { thPause(); thGo(TH.i + 1, true); };
    $('#thplay').onclick = () => TH.playing ? thPause() : thPlay();
    document.querySelectorAll('#thspeed button').forEach(b => b.onclick = () => { TH.speed = +b.dataset.s; thCtlState(); try { localStorage.setItem('lab-speed', TH.speed); } catch (e) {} });
    $('#thpresent').onclick = () => { const t = $('#theater'); t.classList.toggle('present'); $('#thpresent').setAttribute('aria-pressed', String(t.classList.contains('present'))); };
    try { TH.speed = +localStorage.getItem('lab-speed') || 1; } catch (e) {}
    thCtlState();
    TH.tick = setInterval(thTick, 500);
    if (TH.live) { thGo(TH.steps.length - 1, false); if (r.live) TH.poll = setTimeout(thPoll, 2500); else thLiveDone(); }
    else {
      const find = { guard: s => s.blocked, budget: s => /TOOL BUDGET USED/i.test(s.output || ''), verification: s => s.kind === 'answer' }[opt.diagnostic];
      const index = find ? TH.steps.findIndex(find) : -1;
      if (index >= 0) { TH.revealed = index; thGo(index, false); } else thGo(0, false);
    }
  } catch (e) { if (theater.isConnected) { $('#thttl').textContent = `Run #${id}`; $('#thstagebox').innerHTML = `<div class="${e.message === TH_GONE ? 'empty' : 'err'}" style="padding:20px">${esc(e.message)}</div>`; } }
}
const TH_GONE = 'Replay is not available: Syndex has no record of this run.';
// live mode: poll the running run; new steps play in as they arrive while the viewer follows the latest one
async function thPoll() {
  const theater = $('#theater');
  if (!theater || !TH.live) return;
  try {
    const r = await fetchLiveReplay(TH.slug, TH.id);
    if (!theater.isConnected) return;
    if (r.ok !== false && r.story) {
      const before = TH.steps.length, follow = TH.follow, actors = (TH.story.actors || []).length;
      thApply(r);
      if ((r.story.actors || []).length !== actors) $('#thstagebox').innerHTML = thStageSVG();
      if (follow) thGo(TH.steps.length - 1, TH.steps.length !== before); else thGo(Math.min(TH.i, TH.steps.length - 1), false);
      if (!r.live) return thLiveDone();
    }
  } catch (e) {}
  if (theater.isConnected) TH.poll = setTimeout(thPoll, 2500);
}
function thLiveDone() {
  const b = $('#thlive');
  if (b) { b.classList.add('done'); b.lastChild.textContent = 'finished'; }
  wireRecurringRepair($('#threpair'), TH.run);
}
function closeTheater() {
  clearTimeout(TH.poll); clearInterval(TH.tick); clearTimeout(TH.typer); TH.live = false;
  thPause();
  const t = $('#theater'); if (t) t.remove();
  document.documentElement.classList.remove('thopen');
  if (/^#(replay|live)=/.test(location.hash)) history.replaceState(null, '', location.pathname + location.search + (TH.prevHash || ''));
}
document.addEventListener('keydown', e => {
  if (!$('#theater') || /INPUT|TEXTAREA/.test((e.target || {}).tagName) || e.target.closest?.('#thsteer')) return;
  const k = e.key;
  if (k === 'Escape') { e.stopImmediatePropagation(); closeTheater(); }
  else if (k === ' ') { e.preventDefault(); TH.playing ? thPause() : thPlay(); }
  else if (k === 'ArrowRight' || k === 'ArrowDown') { e.preventDefault(); thPause(); thGo(TH.i + 1, true); }
  else if (k === 'ArrowLeft' || k === 'ArrowUp') { e.preventDefault(); thPause(); thGo(TH.i - 1, false); }
  else if (k === 'Home') { thPause(); thGo(0, false); }
  else if (k === 'End') { $('#thend').click(); }
  else if (k === 'p' || k === 'P') $('#thpresent').click();
  else if (/^[1-5]$/.test(k)) { TH.speed = [0.5, 1, 2, 4, 8][+k - 1]; thCtlState(); }
}, true);
function replayFromHash() { const m = location.hash.match(/^#(replay|live)=([\w-]+):(\d+)(?:&diagnostic=(guard|budget|verification))?$/); if (m) openTheater(m[2], m[3], { live: m[1] === 'live', diagnostic: m[4] }); }
