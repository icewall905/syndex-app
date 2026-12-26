shell('overview');
prepareCharts();
let data = null, feedFilter = 'all', seen = new Set(), showAll = false;
const STATUS_C = { success: '--good', error: '--critical', crashed: '--critical', canceled: '--neutral', running: '--s1', waiting: '--s4' };

let inFlight, refreshAgain = false, snapshot;
const rendered = new Map();

function changed(section, value) {
  const key = JSON.stringify(value);
  if (rendered.get(section) === key) return false;
  rendered.set(section, key);
  return true;
}

function refresh(fresh = false) {
  if (inFlight) {
    refreshAgain ||= fresh;
    return inFlight;
  }
  inFlight = loadOverview(fresh);
  return inFlight;
}

async function loadOverview(fresh) {
  const error = $('#overview-error');
  if ($('main').hasAttribute('data-content-loading')) $('.load-placeholder').hidden = false;
  $('#refresh-overview').disabled = true;
  try {
    const next = await view('overview', null, fresh);
    const { generated, snapshot_age_seconds: age = 0, ...state } = next;
    const key = JSON.stringify([state, Math.floor(Date.now() / 60000)]);
    if (!refreshAgain && (key !== snapshot || LAB.failed || clearingQueue.inbox.size || clearingQueue.approvals.size)) {
      data = next;
      await render();
      snapshot = key;
      finishPageLoading();
    }
    LAB.last = Date.now();
    LAB.failed = false;
    error.hidden = age < 15;
    if (!error.hidden) error.textContent = 'Showing an overview from ' + dur(age) + ' ago. Refreshing in the background.';
  } catch (e) {
    LAB.failed = true;
    oops(e, 'Overview');
    if ($('main').hasAttribute('data-content-loading')) $('.load-placeholder').hidden = true;
    error.textContent = (data ? 'Showing the last update. ' : '') + 'Refresh failed: ' + e.message;
    error.hidden = false;
    workspaceReady();
  } finally {
    inFlight = null;
    $('#refresh-overview').disabled = false;
    if (refreshAgain) {
      refreshAgain = false;
      refresh(true);
    }
  }
}

const ACTIVITY_WINDOW_SECONDS = 30 * 60;

function updateActivityTimes() {
  const now = Date.now();
  for (const bar of document.querySelectorAll('[data-activity-since]')) {
    const age = Math.max(0, (now - Number(bar.dataset.activitySince)) / 1000);
    bar.style.setProperty('--extent', Math.min(100, 100 * age / ACTIVITY_WINDOW_SECONDS) + '%');
  }
  for (const time of document.querySelectorAll('#syn-activity-recent time')) {
    const label = ago(time.dateTime);
    if (time.textContent !== label) time.textContent = label;
  }
}

const stepPreviews = new Map();
let pollingSteps = false;

function syncStepPreviews(running) {
  const keys = new Set();
  for (const { slug, exec } of running) {
    if (!exec) continue;
    const key = `${slug}:${exec}`;
    keys.add(key);
    if (!stepPreviews.has(key)) stepPreviews.set(key, { slug, exec, next: 0 });
  }
  for (const key of stepPreviews.keys()) {
    if (!keys.has(key)) stepPreviews.delete(key);
  }
}

async function pollStepPreviews() {
  if (pollingSteps || document.hidden || $('#theater')) return;
  const now = Date.now();
  const due = [...stepPreviews.entries()].filter(([, run]) => !run.finished && run.next <= now)
    .sort(([, a], [, b]) => a.next - b.next).slice(0, 2);
  if (!due.length) return;
  pollingSteps = true;
  try {
    await Promise.all(due.map(async ([key, run]) => {
      run.next = now + 5000;
      let html;
      try {
        const reply = await fetchLiveReplay(run.slug, run.exec);
        if (reply.ok === false || !reply.story) throw new Error('No Replay story');
        html = replayStepPreview(reply);
        run.finished = reply.live === false;
      } catch {
        html = run.html || '<span class="syn-step-placeholder">Live step unavailable. Retrying…</span>';
      }
      if (stepPreviews.get(key) !== run || run.html === html) return;
      run.html = html;
      const preview = document.querySelector(`[data-step-preview="${CSS.escape(key)}"]`);
      if (preview) preview.innerHTML = html;
    }));
  } finally {
    pollingSteps = false;
  }
}

function renderLiveActivity(snapshot, rows) {
  if (!data) return;
  const runs = data.recent || [];
  const triggers = new Map(runs.map(run => [run.slug + ':' + run.id, run.trigger]));
  const recent = runs.filter(r => ['success', 'partial', 'error', 'crashed', 'canceled'].includes(r.status));
  const running = rows.filter(row => row.kind === 'run').map(row => ({
    ...row, reason: triggers.get(row.slug + ':' + row.exec)
      || (row.what.startsWith('working on: ') ? row.what.slice(12) : '') || SYN.source[row.slug],
  })).sort((a, b) => new Date(a.since) - new Date(b.since));
  const agents = data.agents.map(agent => ({
    ...agent, meta: { ...agent.meta, running: running.filter(row => row.slug === agent.slug)
      .map(row => ({ id: row.exec, started: row.since, href: row.href })) },
  }));
  const hero = { ...data, agents, pending: snapshot.pending || data.pending };
  const need = synNeeds(hero);
  if (changed('hero', [agents.map(a => [a.slug, a.name, a.color, a.icon, a.meta.active, a.meta.running, need[a.slug]]),
    hero.pending?.length, Object.values(need).reduce((sum, n) => sum + n, 0)])) {
    $('#synmap').innerHTML = synMap(hero);
    $('#synsay').innerHTML = synSentence(hero);
    $('#synchips').innerHTML = synChips(hero);
  }

  const queued = rows.filter(row => row.kind === 'queue').length;
  const waiting = rows.filter(row => row.kind === 'wait').length;
  const active = $('#syn-activity-runs');
  syncStepPreviews(running);
  if (!active.contains(document.activeElement) && changed('live runs', [running, queued, waiting])) {
    active.innerHTML = `<dl class="syn-counts">
      <div><dt>Running</dt><dd class="${running.length ? 'running' : ''}">${num(running.length)}</dd></div>
      <div><dt>Queued</dt><dd>${num(queued)}</dd></div>
      <div><dt>Awaiting approval</dt><dd>${waiting ? `<a href="#approvals">${num(waiting)}</a>` : '0'}</dd></div>
    </dl>` + (running.length ? `
      <div class="syn-axis" aria-hidden="true"><span>30 min ago</span><span>15 min ago</span><span>Now</span></div>
      <ul class="syn-run-list" aria-label="Running executions">${running.map(row => {
        const agent = agentBy(row.slug);
        const { reason } = row;
        const since = row.since ? new Date(row.since).getTime() : NaN;
        const key = `${row.slug}:${row.exec}`;
        const preview = stepPreviews.get(key);
        return `<li><a class="syn-live-run" href="${esc(row.href)}">
          <span class="syn-run-name">${badge(agent.slug)}${reason ? `<span title="${esc(reason)}">${esc(reason)}</span>` : ''}</span>
          <span class="syn-run-time"${Number.isFinite(since) ? ` data-run-since="${esc(row.since)}"` : ''}>${Number.isFinite(since) ? dur(Math.max(0, (Date.now() - since) / 1000)) : 'Running'}</span>
          <span class="syn-run-track" aria-hidden="true" style="--run-color:var(${esc(agent.color)})">${Number.isFinite(since) ? `<i data-activity-since="${since}"></i>` : ''}</span>
          ${preview ? `<span class="syn-step-preview" data-step-preview="${esc(key)}">${preview.html || '<span class="syn-step-placeholder">Loading latest step…</span>'}</span>` : ''}
        </a></li>`;
      }).join('')}</ul>` : '<p class="syn-idle">No runs in progress.</p>');
    updateActivityTimes();
  }
  pollStepPreviews();

  const completed = $('#syn-activity-recent');
  const latest = recent.slice(0, 2);
  if (!completed.contains(document.activeElement) && changed('activity recent', latest)) {
    completed.hidden = !latest.length;
    completed.innerHTML = latest.length ? `<h3>Recent runs</h3><ul>${latest.map(run => {
      const agent = agentBy(run.slug);
      const outcome = ({ success: 'Succeeded', partial: 'Partial', error: 'Failed', crashed: 'Crashed', canceled: 'Canceled' })[run.status];
      return `<li><button type="button" class="syn-finished" data-agent="${esc(run.slug)}" data-run="${esc(run.id)}">${badge(agent.slug)}
        <span class="syn-finished-reason" title="${esc(run.trigger)}">${esc(run.trigger || 'Execution #' + run.id)}</span>
        <span class="syn-finished-status" data-status="${esc(run.status)}">${outcome}</span>
        <span class="syn-finished-duration" title="Execution duration">${dur(run.secs)}</span>
        <time datetime="${esc(run.at)}">${esc(ago(run.at))}</time>
      </button></li>`;
    }).join('')}</ul>` : '';
  }
}

LAB.onActivity = renderLiveActivity;
$('#syn-activity-recent').onclick = event => {
  const button = event.target.closest('[data-run]');
  if (button) openRun(button.dataset.agent, button.dataset.run);
};
for (const panel of [$('#syn-activity-runs'), $('#syn-activity-recent')]) {
  panel.addEventListener('focusout', event => {
    if (panel.contains(event.relatedTarget)) return;
    queueMicrotask(() => {
      const snapshot = LAB.runningSnapshot;
      if (snapshot) renderLiveActivity(snapshot, agentActivityRows(snapshot));
    });
  });
}

LAB.refresh = refresh;
LAB.redraw = () => { if (data) render(); };
$('#refresh-overview').onclick = () => refresh(true);
$('.overview-queue').addEventListener('focusout', () => queueMicrotask(() => {
  if (data) render();
}));
$('.overview-metrics').ontoggle = () => { if (data && $('.overview-metrics').open) renderMetrics(data); };

function render() {
  const d = data, att = {};
  const items = visibleInboxRows(d.attention.filter(x => x.kind !== 'approval'));
  const approvals = visibleQueueRows('approvals', [...(d.pending || []), ...(d.late_plans || [])], approvalQueueKey);
  const visibleApprovals = new Set(approvals.map(approvalQueueKey));
  const pend = (d.pending || []).filter(x => visibleApprovals.has(approvalQueueKey(x)));
  const late = (d.late_plans || []).filter(x => visibleApprovals.has(approvalQueueKey(x)));
  items.filter(x => x.kind !== 'wazuh_bundle').forEach(x => att[x.slug] = (att[x.slug] || 0) + 1);
  pend.forEach(x => att[x.agent || 'kuma'] = (att[x.agent || 'kuma'] || 0) + 1);
  if (changed("tabs", [d.agents.map(a => [a.slug, a.name, a.kind, a.color]), att])) tabs(d.agents, att);
  nowRunning(d.snapshot_age_seconds > 15 && LAB.runningSnapshot ? LAB.runningSnapshot : d);

  // approvals: always first, big buttons for the phone
  $('#apprsub').textContent = [pend.length ? `${pend.length} request${pend.length > 1 ? 's' : ''} paused until you decide` : '',
    late.length ? `${late.length} expired plan${late.length > 1 ? 's' : ''} you can still run` : ''].filter(Boolean).join(' · ');
  // keep a card stable while it has focus, unless that card is no longer in the list (decided, cleared or expired)
  const focused = $('#appr').querySelector('.appr:focus-within');
  const stillListed = focused && [...pend, ...late].some(c => String(c.id) === focused.dataset.id);
  if (!stillListed && changed('approvals', [pend, late, d.approval_timeout])) { $('#appr').innerHTML = approvalsHTML(pend, d.approval_timeout, late); wireApprovals($('#appr'), () => refresh(true)); }
  document.title = (pend.length ? `(${pend.length}) ` : '') + 'Syndex';
  if (changed('auto actions', d.auto_actions)) renderAuto(d.auto_actions || {});

  // KPIs
  const A = d.agents, sum = k => A.reduce((s, a) => s + Number(a[k] || 0), 0);
  const tools30 = Object.values(d.tools_by_agent || {}).reduce((s, n) => s + Number(n), 0);
  const ssh = (d.tools || []).filter(t => /ssh|command/i.test(t.tool)).reduce((s, t) => s + t.n, 0);
  const ok = d.status.success || 0, all = Object.values(d.status).reduce((s, n) => s + n, 0);
  const openAtt = items.filter(x => x.kind !== 'wazuh_bundle').length;
  const tk = d.tokens || {};
  const metrics = [
    ['Needs you', openAtt + pend.length, pend.length ? pend.length + ' approval(s) waiting' : 'open Inbox items', openAtt + pend.length > 0, pend.length ? '#approvals' : '#inbox'],
    ['Agents online', A.filter(a => a.meta && a.meta.active).length + ' / ' + A.length, 'Syndex agents, active', false, '/agents.html'],
    ['Agent runs · 24 h', num(sum('runs_24h')), num(sum('runs_7d')) + ' in 7 days', false, '/history.html#period=24h'],
    ['Tool calls · 30 d', num(tools30), num(ssh) + ' were shell commands', false, '/history.html#period=30d&f=tools'],
    ['Tokens on local GPU · 30 d', tk.in ? (tk.in + tk.out >= 1e6 ? decimal((tk.in + tk.out) / 1e6, 1) + 'M' : num(tk.in + tk.out)) : '–', tk.model_secs ? `${num(tk.calls)} model calls · ≈${Math.round(tk.out / tk.model_secs * 1) || '–'} tok/s written` : 'counting (backfill running)', false, '/history.html#period=30d&f=llm'],
    ['Workflow success', all ? num(ok / all, { style: 'percent' }) : '–', num(all) + ' executions, 30 d', false, '/history.html#period=30d&f=failed'],
    ['Fallback model used', num(sum('fallback_7d')), 'runs in 7 d', false, '/history.html#f=fallback'],
  ];
  const metricCards = rows => rows.map(([l, v, n, alert, href]) => `<a class="kpi ${alert ? 'alert' : ''}" href="${href}"><div class="label">${l}</div><div class="value">${v}</div><div class="note">${n}</div></a>`).join('');

  const [needs, online, runs, tools, tokens, success, fallback] = metrics;
  const recovery = d.critical_recovery;
  if (recovery) {
    const median = recovery.median_minutes == null ? 'No recoveries yet' : `${num(recovery.median_minutes)} min median`;
    metrics.push(['Priority checks down', num(recovery.open), 'Service health incidents', recovery.open > 0, '/service-health.html']);
    metrics.push(['Recovered · 7 d', num(recovery.recovered), `${num(recovery.without_approval)} without Dispatcher approval · ${median}`, false, '/service-health.html']);
  }
  if (changed('key metrics', [needs, online, runs, success])) $('#kpis').innerHTML = metricCards([needs, online, runs, success]);
  if (changed('run outcomes', [d.outcomes_7d, pend.length])) {
    const target = $('#run-outcomes');
    if (target) target.innerHTML = ['verified', 'approval', 'budget', 'incomplete', 'failed'].map(key =>
      `<a class="tag" href="${key === 'approval' ? '#approvals' : '/history.html#period=7d&f=' + key}">${esc(RUN_OUTCOMES[key])} <b>${num(key === 'approval' ? pend.length : d.outcomes_7d?.[key] || 0)}</b></a>`).join('');
  }
  if (changed('extra metrics', [tools, tokens, fallback, recovery])) $('#more-kpis').innerHTML = metricCards([tools, tokens, fallback, ...metrics.slice(7)]);

  // agent cards
  const agentCardsChanged = changed('agents', A.map(a => [
    a.slug, a.name, a.kind, a.color, a.icon, a.description, a.headline, a.last_run,
    a.meta?.active, a.meta?.running?.length, a.meta?.models, a.meta?.tools?.length,
  ]));
  if (agentCardsChanged) {
    $('#agents').innerHTML = A.map(a => {
      const m = a.meta || {}, h = a.headline || {};
      const hs = Object.entries(h).slice(0, 4).map(([k, v]) => `<div class="stat ${/action|down now|failed|open failures/i.test(k) && v > 0 ? 'alert' : ''}" data-href="${statHref(a, k)}" title="Show these"><b>${num(v)}</b><span>${esc(k)}</span></div>`).join('');
      return `<a class="agent" href="${PAGE_FOR(a)}" style="--c:var(${a.color})">
        <div class="head"><span class="hexav">${ICONS[a.icon] || ICONS.bot}</span><div style="flex:1;min-width:0"><h3>${esc(a.name)}</h3><p class="role">${esc(synRole(a))}</p></div></div>
        <p class="desc">${esc(a.description || '')}</p>
        <div class="stats">${hs}</div>
        <div class="spark"><canvas id="sp-${a.slug}"></canvas></div>
        <div class="meta"><span class="duty ${synDuty(a)[0]}">${synDuty(a)[1]}</span>
          ${(m.models || []).map(x => `<span class="pill">LLM ${esc(x)}</span>`).join('')}
          <span class="pill">${(m.tools || []).length} tools</span><span>last run ${ago(a.last_run)}</span></div>
      </a>`;
    }).join('');
    $('#agents').querySelectorAll('.stat[data-href]').forEach(el => el.onclick = e => { e.preventDefault(); e.stopPropagation(); location.href = el.dataset.href; });
  }
  const sparkChanged = changed('spark', [d.daily, document.documentElement.dataset.theme, document.documentElement.dataset.palette]);
  const sparks = agentCardsChanged || sparkChanged ? A.map(a => {
    const series = d.daily.slice(-14).map(x => (x.agents || {})[a.slug] || 0);
    return chart('sp-' + a.slug, { type: 'bar', data: { labels: d.daily.slice(-14).map(x => dayLabel(x.day)), datasets: [{ data: series, backgroundColor: css(a.color), borderRadius: 3, maxBarThickness: 12 }] },
      options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { ...tip, backgroundColor: css('--ink'), callbacks: { label: c => c.raw + ' runs' } } }, scales: { x: { display: false }, y: { display: false, beginAtZero: true } } } });
  }) : [];

  if (changed('showcase recent', [d.recent_decisions, d.routine_status_hour])) {
    const target = $('#showcase-recent');
    const decisions = d.recent_decisions || [];
    target.innerHTML = (decisions.length ? '<h3>Recent decisions</h3>' + decisions.map(run =>
      `<p><a href="/history.html#replay=${encodeURIComponent(run.slug)}:${encodeURIComponent(run.id)}">${esc(run.title || 'Dispatcher investigation')}</a>
      <span class="small">Live lab · ${esc(ago(run.at))} · ${esc(RUN_OUTCOMES[run.outcome])}</span><br>${esc(run.summary)}</p>`).join('') : '')
      + (d.routine_status_hour ? `<p class="small">Status checked ${num(d.routine_status_hour)} times in the last hour with no wording changes.</p>` : '');
  }

  const acknowledged = d.acknowledged_health || [];
  const acknowledgedSection = $('#acknowledged-health');
  if (changed('acknowledged-health', acknowledged)) {
    acknowledgedSection.hidden = !acknowledged.length;
    acknowledgedSection.innerHTML = '<h2>Acknowledged health issues still open</h2><ul>' + acknowledged.map(item =>
      `<li><a href="/cmdb.html#/incident?t=INC-H-${encodeURIComponent(item.id)}">${esc(item.title)}</a></li>`).join('') + '</ul>';
  }

  // inbox
  if (!inboxCardHasFocus($('#att'), items) && changed('inbox', [items, showAll])) {
    const shown = showAll ? items : items.slice(0, 8);
    $('#bulk').innerHTML = bulkHTML(items); wireBulk($('#bulk'), items);
    $('#att').innerHTML = inboxHTML(shown); wireInbox($('#att'), shown);
    $('#attmore').innerHTML = items.length > 8 ? `<button class="btn" id="showall" style="margin-top:10px">${showAll ? 'Show fewer' : `Show all ${items.length}`}</button>` : '';
    if ($('#showall')) $('#showall').onclick = () => { showAll = !showAll; render(); $('#showall')?.focus(); };
  }
  $('#inboxsub').textContent = items.length ? `${items.length} open · what is needed and what you can do` : 'nothing open';
  if ($('.overview-metrics').open) renderMetrics(d);
  renderFeed();
  return Promise.all(sparks);
}

function renderMetrics(d) {
  if (!changed('metrics', [d.daily, d.tools, d.status, d.tools_by_agent, d.dispatches, document.documentElement.dataset.theme, document.documentElement.dataset.palette, d.agents.map(a => [a.slug, a.name, a.color])])) return;
  const A = d.agents;
  // dispatcher runs
  const ds = d.dispatches || [];
  $('#disps').innerHTML = ds.length ? ds.map(x => `<div class="item" data-ex="${x.replay ? x.exec_id : ''}" data-gone="${x.exec_id && !x.replay ? 1 : ''}">${badge(x.slug)}<div class="ttl">${esc(x.title || '')}</div><div class="when">${ago(x.at)}</div>
    <div class="det"><span class="st" style="--c:var(${x.health_state === 'recovered' ? '--good' : x.status === 'done' ? (x.fix_status === 'fixed' ? '--good' : '--s1') : x.status === 'failed' ? '--critical' : '--s4'})">${esc(x.status)}${x.health_state && x.health_state !== 'open' ? ' · ' + esc(x.health_state) : x.fix_status ? ' · ' + esc(x.fix_status) : ''}</span> ${esc(short(x.summary || '', 200))}</div></div>`).join('')
    : '<div class="empty">None yet. Use “Send agent” on an Inbox item.</div>';
  $('#disps').querySelectorAll('.item').forEach(el => el.onclick = () => el.dataset.ex ? openTheater('dispatcher', el.dataset.ex) : toast(el.dataset.gone ? 'Replay no longer available' : 'Not started yet'));

  // charts
  bars('cDaily', d.daily.map(x => dayLabel(x.day)), A.map(a => ({ label: a.name, data: d.daily.map(x => (x.agents || {})[a.slug] || 0), backgroundColor: css(a.color) })), { stacked: true });
  legend('lDaily', A.map(a => [a.name, a.color]));
  const tl = (d.tools || []).slice(0, 10);
  bars('cTools', tl.map(t => t.tool.length > 22 ? t.tool.slice(0, 21) + '…' : t.tool), [{ label: 'Calls', data: tl.map(t => t.n), backgroundColor: css('--s1') }], { horizontal: true });
  const st = Object.entries(d.status).sort((a, b) => b[1] - a[1]);
  donut('cStatus', st.map(s => s[0]), st.map(s => s[1]), st.map(s => css(STATUS_C[s[0]] || '--neutral')));
  legend('lStatus', st.map(s => [s[0], STATUS_C[s[0]] || '--neutral', s[1]]));
  const ta = A.map(a => [a, Number((d.tools_by_agent || {})[a.slug] || 0)]).filter(x => x[1] > 0);
  donut('cToolsAgent', ta.map(x => x[0].name), ta.map(x => x[1]), ta.map(x => css(x[0].color)));
  legend('lToolsAgent', ta.map(x => [x[0].name, x[0].color, x[1]]));

}

function statHref(a, k) {
  const base = PAGE_FOR(a);
  if (a.kind === 'kuma') return /down/i.test(k) ? '/kuma.html#down' : /verified/i.test(k) ? '/kuma.html#f=verified' : /agent/i.test(k) ? '/kuma.html#f=agent' : /attention|open/i.test(k) ? '/kuma.html#attention' : '/kuma.html#f=all';
  if (a.kind === 'wazuh') return /alerts 24h/i.test(k) ? '/wazuh/#events' : /action|attention|open/i.test(k) ? '/wazuh/#f=needs_action' : /not an issue/i.test(k) ? '/wazuh/#f=false_positive' : /fix|resolved/i.test(k) ? '/wazuh/#f=resolved' : '/wazuh/#groups';
  const h = `/history.html#agent=${encodeURIComponent(a.slug)}&period=all`;
  return h + (/open fail/i.test(k) ? '&f=open' : /fail|error/i.test(k) ? '&f=failed' : /ssh/i.test(k) ? '&f=ssh' : /tool/i.test(k) ? '&f=tools' : '');
}
function renderFeed() {
  const q = $('#feedq').value.trim().toLowerCase();
  if (changed('feedchips', data.agents.map(a => [a.slug, a.name]))) {
    $('#feedchips').innerHTML = [['all', 'All agents'], ...data.agents.map(a => [a.slug, a.name])].map(([k, l]) => `<button class="chip" data-k="${k}" aria-pressed="${feedFilter === k}">${esc(l)}</button>`).join('');
    $('#feedchips').querySelectorAll('.chip').forEach(c => c.onclick = () => { feedFilter = c.dataset.k; $('#feedchips').querySelectorAll('.chip').forEach(chip => chip.setAttribute('aria-pressed', chip.dataset.k === feedFilter)); renderFeed(); });
  }
  const rows = data.recent.filter(r => (feedFilter === 'all' || r.slug === feedFilter) && (!q || JSON.stringify(r).toLowerCase().includes(q)));
  if (!changed('feed', [rows, q, feedFilter])) return;
  const first = !seen.size;
  $('#feed').innerHTML = rows.length ? rows.map(r => {
    const fresh = !first && !seen.has(r.slug + r.id);
    return `<div class="item ${fresh ? 'fresh' : ''}" data-slug="${r.slug}" data-id="${r.id}">${badge(r.slug)}
      <div class="ttl">${esc((r.trigger || (r.error ? 'Run failed in ' + (r.error_node || '?') : 'run #' + r.id)).slice(0, 160))}</div>
      <div class="when">${ago(r.at)}</div>
      <div class="det"><span class="st" style="--c:var(${STATUS_C[r.status] || '--neutral'})">${esc(r.status)}</span> · ${dur(r.secs)} · ${r.tool_count} tool calls${r.tools_used && r.tools_used.length ? ' (' + r.tools_used.map(esc).join(', ') + ')' : ''}${r.fallback ? ' · <b>fallback model</b>' : ''}${r.output ? ' — ' + esc(agentOutput(r.output).slice(0, 150)) : ''}</div>
      ${r.tool_count || r.has_path ? '<button class="thmini" data-th="1" title="Open Replay Theater">▶ replay</button>' : ''}</div>`;
  }).join('') : '<div class="empty">No runs match.</div>';
  seen = new Set(data.recent.map(r => r.slug + r.id));
  $('#feed').querySelectorAll('.item').forEach(el => el.onclick = e => e.target.closest('[data-th]') ? openTheater(el.dataset.slug, el.dataset.id) : openRun(el.dataset.slug, el.dataset.id));
}
$('#feedq').oninput = () => data && renderFeed();
setInterval(updateActivityTimes, 1000);
setInterval(pollStepPreviews, 2500);
document.addEventListener('visibilitychange', pollStepPreviews);
refresh();
setInterval(() => { if (!document.hidden && !$('#drawer').classList.contains('open') && !$('#dlg').open && !$('#mdlg').open && !$('#theater')) refresh(); }, 10000);

// ---------------------------------------------------------------- handled automatically (kuma_auto_actions)
// Automatic decisions and execution outcomes from the last 7 days.
function autoKind(c) {
  const n = String(c.note || '');
  return n.startsWith('judge:') || n.startsWith('auto: judge') ? ['Safety judge', n.replace(/^(judge:|auto: judge)\s*/, '')]
    : n.startsWith('auto: allowlist') ? ['Your rule', 'exact command allowed in Settings']
    : !n.startsWith('auto:') ? ['Approved repair', n]
    : ['Standard plan', n.replace(/^auto:\s*/, '')];
}
// A repair the agents ran on their own, as three plain answers: what was wrong, what was done, how it ended.
const AUTO_RESULT = { ok: 'Solved', warn: 'Not run', bad: 'Not solved', running: 'Running', unknown: 'Unknown' };
const JUDGED_SSH_RESULT = {
  completed: 'Completed on host',
  command_failed: 'Command returned an error',
  connect_timeout: 'SSH connection to host timed out',
  ssh_failed: 'SSH connection or sign-in failed',
  timed_out: 'SSH or command timed out',
  gate_refused: 'Blocked by the jumphost safety check',
  gate_timeout: 'Jumphost did not respond in time',
  gate_error: 'Jumphost returned an error',
};
function autoIncident(c, kind, why, judged, plan) {
  const st = AUTO_RESULT[c.result_state] ? c.result_state : 'unknown';
  const cap = s => { s = String(s || '').trim(); return s ? s[0].toUpperCase() + s.slice(1) : '—'; };
  return `<div class="autorow autoinc ${st}${c.seen ? '' : ' new'}" data-id="${c.id}">
    <div class="autohead">${badge(c.agent || 'kuma')}<span class="autores ${st}">${AUTO_RESULT[st]}</span>
      ${c.ticket ? incLink(c.ticket) : ''}<b class="autotitle">${esc(c.title || c.service || 'Repair')}</b>
      <span class="small">${ago(c.requested_at)} · <span class="mono">${esc(c.host || '?')}</span></span></div>
    <dl class="autosum">
      <dt>What was wrong</dt><dd>${esc(cap(c.wrong))}</dd>
      <dt>What I did</dt><dd>${esc(cap(c.did))}</dd>
      <dt>The result</dt><dd class="res">${esc(cap(c.result))}${c.late_status ? ' · ' + esc(c.late_status) : ''}</dd>
    </dl>
    <details><summary class="small">${esc(kind)}${judged ? ' · judge: ' + esc(why) : ''} · command and plan</summary>
      ${plan ? `<div class="why plan-summary">${esc(c.reason.slice('Repair plan\n'.length))}</div>` : ''}
      <div class="term"><span class="p">${sshPrompt(c.host)}</span> ${esc(c.command)}</div></details>
    <div class="btns">
      ${c.exec_id ? `<button class="btn ctx" data-a="ctx" data-exec="${esc(c.exec_id)}" data-agent="${esc(c.agent || 'kuma')}">Open run</button>` : ''}
      ${judged ? `<button class="btn" data-a="allow">Always allow</button><button class="btn" data-a="never">Never automatic</button>` : ''}
      ${c.seen ? '' : '<button class="btn" data-a="seen">Seen</button>'}
    </div></div>`;
}
// A health check Syndex corrected after two passing trials (lab_check_fix).
function checkFixRow(c) {
  const st = AUTO_RESULT[c.result_state] ? c.result_state : 'unknown';
  return `<div class="autorow autoinc ${st}${c.seen ? '' : ' new'}" data-id="${c.id}">
    <div class="autohead">${badge(c.agent)}<span class="autores ${st}">${c.status === 'undone' ? 'Undone' : AUTO_RESULT[st]}</span>
      ${incLink(c.ticket)}<b class="autotitle">${esc(c.title)}</b>
      <span class="small">${ago(c.requested_at)} · <span class="mono">${esc(c.service)}</span></span></div>
    <dl class="autosum">
      <dt>What was wrong</dt><dd>${esc(c.wrong)}</dd>
      <dt>What I did</dt><dd>Corrected the check: <span class="mono">${esc(c.change_from)}</span> → <span class="mono">${esc(c.change_to)}</span></dd>
      <dt>The result</dt><dd class="res">${esc(c.result)}</dd>
    </dl>
    <div class="btns">
      ${c.exec_id ? `<button class="btn ctx" data-a="ctx" data-exec="${esc(c.exec_id)}" data-agent="dispatcher">Open run</button>` : ''}
      ${c.status === 'applied' ? '<button class="btn" data-a="undo">Undo</button>' : ''}
      ${c.seen ? '' : '<button class="btn" data-a="seen">Seen</button>'}
    </div></div>`;
}
function renderAuto(a) {
  const rows = a.rows || [], unseen = Number(a.unseen || 0);
  $('#autoopen').hidden = !rows.length;
  $('#autosub').innerHTML = rows.length ? `${unseen ? `<b>${unseen} new</b> · ` : ''}${rows.length} in the last 7 days` : '';
  $('#autoseen').hidden = !unseen;
  $('#auto').innerHTML = rows.map(c => {
    const [kind, why] = autoKind(c), judged = kind === 'Safety judge';
    const plan = String(c.reason || '').startsWith('Repair plan\n');
    if (c.class === 'check_fix') return checkFixRow(c);
    if (c.class === 'repair_plan' || c.undo === 'failed') return autoIncident(c, kind, why, judged, plan);
    const readOnly = c.class === 'investigation_judged';
    const action = readOnly ? 'allowed a read-only check on' : plan ? 'ran a repair plan on' : 'ran a command on';
    const outcome = readOnly ? JUDGED_SSH_RESULT[c.ssh_result?.status] || 'Execution outcome unavailable' : '';
    return `<details class="autorow${c.seen ? '' : ' new'}" data-id="${c.id}">
      <summary>${badge(c.agent || 'kuma')}<b>${esc(kind)}</b> ${action} <span class="mono">${esc(c.host || '?')}</span>
        <span class="small">${ago(c.requested_at)}${outcome ? ' · ' + esc(outcome) : ''}${c.late_status ? ' · ' + esc(c.late_status) : ''}</span></summary>
      ${plan ? `<div class="why plan-summary">${esc(c.reason.slice('Repair plan\n'.length))}</div>` : c.reason ? `<div class="why">${readOnly ? 'Initial allowlist refusal' : 'Stopped first because'}: ${esc(c.reason)}</div>` : ''}
      <div class="why">${readOnly ? 'Why the judge allowed it: ' : judged ? 'Judge: ' : ''}${esc(why)}</div>
      ${c.ssh_result?.attempts > 1 ? '<div class="why">Retried once after the SSH connection timed out.</div>' : ''}
      <div class="term"><span class="p">${sshPrompt(c.host)}</span> ${esc(c.command)}</div>
      <div class="btns">
        ${c.exec_id ? `<button class="btn ctx" data-a="ctx" data-exec="${esc(c.exec_id)}" data-agent="${esc(c.agent || 'kuma')}">Open run</button>` : ''}
        ${judged ? `<button class="btn" data-a="allow">${readOnly ? 'Add rule for future checks' : 'Always allow'}</button><button class="btn" data-a="never">${readOnly ? 'Prevent future judge approvals' : 'Never automatic'}</button>` : ''}
        ${readOnly ? '<div class="why">Adding a rule lets future checks use the blocked subcommand on any host without asking the judge.</div>' : ''}
        ${c.seen ? '' : '<button class="btn" data-a="seen">Seen</button>'}
      </div></details>`;
  }).join('') || '<div class="empty">No automatic activity in the last 7 days.</div>';
}
$('#autoopen').onclick = () => $('#autosect').showModal();
$('#autoseen').onclick = async () => {
  try { await act({ action: 'command_seen' }); refresh(true); } catch (e) { toast('Failed: ' + e.message, { err: true }); }
};
$('#auto').onclick = async ev => {
  const b = ev.target.closest('button[data-a]'), row = b?.closest('.autorow');
  if (!b || !row) return;
  if (b.dataset.a === 'ctx') {
    $('#autosect').close();
    return openContext(b.dataset.agent, b.dataset.exec);
  }
  const id = Number(row.dataset.id);
  const body = b.dataset.a === 'undo' ? { action: 'health_fix_undo', id, by: LAB.me?.user }
    : b.dataset.a === 'seen' ? { action: 'command_seen', id }
    : { action: 'command_allow', id, kind: b.dataset.a === 'never' ? 'never' : undefined, by: LAB.me?.user };
  b.disabled = true;
  try {
    await act(body);
    if (body.action === 'command_allow') await act({ action: 'command_seen', id });
    toast(b.dataset.a === 'undo' ? 'Undone. The old check is back.' : b.dataset.a === 'never' ? 'The judge will leave this command to you' : b.dataset.a === 'allow' ? 'Allowed - rules are in Settings › Repair approvals' : 'Marked seen');
    refresh(true);
  } catch (e) { toast('Failed: ' + e.message, { err: true }); b.disabled = false; }
};
