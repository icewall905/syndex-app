/* Agents page: agent roles, schedules and the Overseer log. */
shell('agents');
let ov = null, os = null, sc = null, ofilter = 'all', sfilter = 'all';

const DOCS = {
  wazuh: { does: 'Triages Wazuh security alerts of level 10 and up. Groups repeats, decides real issue vs. noise, and for a real issue investigates on the host and proposes one fix plan.',
    steps: ['Wazuh posts an alert to the hub; repeats join an open alert group', 'Agent checks the host read-only (ssh_check), searches the knowledge base and the web; OOM alerts get a fixed docker inspect over SSH_jumphost_tool', 'Verdict: not an issue, needs action, or fix plan', 'Review a repair plan in Approvals before it can run', 'Eligible snoozes resume and the hourly schedule delivers a digest when policy calls for one'] },
  kuma: { does: 'Investigates Uptime Kuma DOWN alerts. Probes the service from the network and on the host, finds why it is down and proposes a fix: a known template (start container / unit) or its own plan.',
    steps: ['Kuma posts DOWN / UP to the webhook', 'Preflight probe + diagnostics over SSH_jumphost_tool: fixed commands written in code, not by the AI, no approval', 'Agent digs further read-only (ssh_check) and writes a verdict', 'Repair proposal goes to Approvals; verify probe after it ran', 'Failed verification → one retry with a different plan'] },
  matrix: { does: 'Your chat agent in Matrix. Answers questions about the homelab, checks hosts read-only, proposes repairs for approval, and can remember room notes.',
    steps: ['A Matrix message reaches the webhook (hookshot)', 'Agent can read Syndex, recall room notes and propose repairs', 'Reply goes back to the Matrix room'] },
  dispatcher: { does: 'The fixer you send yourself: “Send agent” on any Inbox item. Gets the item’s context and your instructions, investigates read-only and hands you one fix plan.',
    steps: ['You press “Send agent” on an Inbox item', 'Queued behind other fix jobs (one at a time)', 'Read-only investigation (ssh_check, knowledge base, web)', 'Repair proposal goes to Approvals', 'Report back to the Inbox item; fixed items are acknowledged'] },
  overseer: { does: 'Keeps the CMDB honest. Every two hours it takes one item with open gaps or unconfirmed connections, checks it on the real hosts, and proposes one set of CMDB changes: approve, reject, add or retire links, close or re-queue gaps. It also investigates Syndex errors.',
    steps: ['Every 2 h: the item with the most open gaps and unconfirmed links (each item at most once a week)', 'Reads the CMDB record (cmdb_lookup) and checks the hosts read-only: Proxmox config, MACs, ARP, ports', 'One change set → lab-ssh-guard → your phone', 'Applied in one transaction as “overseer”: pre-check, change, re-read; any mismatch rolls it all back', 'Host-side fixes (e.g. cloned guests sharing a MAC) come back as exact commands for you', 'Also: page crashes, failed API calls and failed hub runs, once per error per 6 h'] },
};

DOCS.scout = { does: 'The quiet network scout. It keeps a list of every device on the home networks (MAC, addresses, names, OS, open ports, with history), notices new or changed devices within minutes from the router\'s own tables, and identifies each one with a careful single-host scan. Every night it also sweeps the LAN, flags devices that went quiet and fills in missing names and descriptions. It only looks at hosts and never changes them.',
  steps: ['Every 5 min syndex-scout-watch reads the router\'s ARP table, DHCP leases and WireGuard handshakes (read-only, no scanning); a new device or a known address with another MAC goes to the Inbox at once', 'Each new or changed device gets one careful scan from the jumphost: TCP ports with versions, OS guess, NetBIOS/mDNS/UPnP names, capped at the scan rate in Settings; known devices are rescanned a few per night', 'Every 15 min syndex-scout checks the start time from Settings (default 01:00) and runs once a night; Run now starts it at once', 'Nightly ARP ping sweep of the LAN from the jumphost (nmap -sn, rate-capped); the WireGuard overlay is read from handshakes, never scanned', 'New devices go into the CMDB and the Inbox; a device silent for 3 nights shows up as quiet, after 14 the Scout asks to remove it', 'Its AI identifies new devices and writes missing names and descriptions, using read-only tools only', 'Edits are checked in the database: names and descriptions only, never over text you wrote', 'Removal is soft: Restore on the CMDB item brings it back, and a device that answers again comes back on its own'] };

DOCS.wiki = { does: 'Keeps the wiki correct. A few pages at a time, when the other agents are quiet, it checks what each page says (hosts, addresses, routes, containers, paths, backup and health state) against the CMDB and the live lab, and corrects what is wrong. Every change is a revision you can revert; pages you lock are only flagged.',
  steps: ['Every 15 min, checks the Wiki schedule, allowed hours, daily cap, and whether other agents are busy', 'Prioritizes new host pages queued by Scout and the CMDB', 'Reviews linked CMDB records and Scout inventory for new host pages', 'Records a verdict and saves supported corrections as a new revision', 'Its model calls wait for every other agent at the hub gateway (Agent settings > AI models)'] };

async function refresh(fresh) {
  $('#refresh').disabled = true;
  $('.load-placeholder').hidden = false;
  try {
    [ov, os, sc] = await Promise.all([view('overview', null, fresh), view('overseer', null, fresh), view('scout', null, fresh)]);
    LAB.last = Date.now(); LAB.failed = false; $('#err').hidden = true;
    render();
    finishPageLoading();
  } catch (e) {
    LAB.failed = true; oops(e, 'Agents page');
    $('.load-placeholder').hidden = true;
    $('#err').textContent = 'Could not load: ' + e.message; $('#err').hidden = false;
    workspaceReady();
  } finally { $('#refresh').disabled = false; }
}
LAB.refresh = refresh; LAB.redraw = () => ov && render();
$('#refresh').onclick = () => refresh(true);

function render() {
  const A = ov.agents, att = {};
  ov.attention.filter(x => x.kind !== 'approval' && x.kind !== 'wazuh_bundle').forEach(x => att[x.slug] = (att[x.slug] || 0) + 1);
  (ov.pending || []).forEach(x => att[x.agent || 'kuma'] = (att[x.agent || 'kuma'] || 0) + 1);
  tabs(A, att); nowRunning(ov);

  // coming up (moved here from the overview)
  const now = [];
  A.forEach(a => ((a.meta || {}).running || []).forEach(r => now.push(`<a class="nowitem running" href="#live=${esc(a.slug)}:${r.id}" style="--c:var(${a.color})">${badge(a.slug)}<div class="t" data-run-since="${r.started}">${dur((Date.now() - new Date(r.started)) / 1000)}</div><div class="l">running now · execution #${r.id}</div></a>`)));
  A.forEach(a => ((a.meta || {}).schedules || []).forEach(s => {
    if (a.slug === 'scout') {  // the 15-min trigger only checks the start time from Settings
      if (sc) now.push(`<a class="nowitem" href="/agent-settings.html#f=scout">${badge(a.slug)}<div class="t">${sc.next_run ? clock(sc.next_run) : 'off'}</div><div class="l">nightly sweep · start time in Settings</div></a>`);
      return;
    }
    const n = a.meta.native_next ? new Date(a.meta.native_next) : nextRun(s);
    now.push(`<div class="nowitem">${badge(a.slug)}<div class="t">${clockTime(n)}</div><div class="l">${esc(s.node)} · ${esc(s.label)}</div></div>`); }));
  A.forEach(a => { const ev = triggersOf(a).filter(t => t.kind !== 'schedule'); if (ev.length) now.push(`<div class="nowitem">${badge(a.slug)}<div class="t">on event</div><div class="l">${ev.map(t => esc(t.short)).join(' · ')}</div></div>`); });
  $('#now').innerHTML = now.join('') || '<div class="empty">Nothing scheduled.</div>';

  // one card per agent
  $('#listsub').textContent = `${A.length} agents · ${A.filter(a => a.meta && a.meta.active).length} active`;
  $('#amap').innerHTML = A.map(agentCard).join('');

  renderOverseer();
  renderModelUse();
}

// Model use: every number links to the runs behind it (History, filtered to the agent and period)
const muTok = n => n >= 1e6 ? num(n / 1e6, { maximumFractionDigits: 1 }) + 'M' : n >= 1e3 ? num(Math.round(n / 1e3)) + 'k' : num(n);
function renderModelUse() {
  const mu = ov.model_use || [], top = ov.top_runs || [];
  const hist = (slug, period) => `/history.html#agent=${encodeURIComponent(slug)}&period=${period}&f=llm`;
  $('#mkpis').innerHTML = mu.length ? mu.map(m => `<a class="kpi" href="${hist(m.slug, '30d')}">
      <div class="label">${badge(m.slug)}</div><div class="value">${muTok(m.tokens_in + m.tokens_out)}</div>
      <div class="note">${num(m.runs)} runs · ${muTok(Math.round((m.tokens_in + m.tokens_out) / Math.max(m.runs, 1)))}/run · ${muTok(m.tokens_7d || 0)} in 7 d</div></a>`).join('')
    : '<div class="empty">No model calls recorded in 30 days.</div>';
  $('#mlist').innerHTML = top.length ? top.map(r => `<div class="item" data-slug="${esc(r.slug)}" data-id="${esc(r.id)}">
      <div class="ttl">${badge(r.slug)} <a href="${hist(r.slug, '7d')}">#${esc(r.id)}</a> ${esc(short(r.trigger || '', 100))}</div>
      <div class="when">${ago(r.at)}</div>
      <div class="det">${muTok(r.tokens)} tokens · ${num(r.llm_calls)} model calls · ${num(r.tool_count)} tool calls · ${dur(r.secs || 0)} · ${esc(r.status)}</div>
      ${r.replay ? `<button class="thmini" data-th="${esc(r.id)}" title="Open Replay Theater">▶ replay</button>` : ''}</div>`).join('')
    : '<div class="empty">No runs with model calls in 7 days.</div>';
  $('#mlist').querySelectorAll('[data-th]').forEach(b => b.onclick = () => openTheater(b.closest('.item').dataset.slug, b.dataset.th));
}

function triggersOf(a) {
  const m = a.meta || {}, out = [];
  (m.schedules || []).forEach(s => out.push({ kind: 'schedule', short: s.label, text: `<b>Schedule</b> ${esc(s.node)}: ${esc(s.label)}` }));
  const manual = {
    wazuh: 'Wazuh alerts',
    matrix: 'Matrix messages',
    assistant: 'Assistant messages',
    dispatcher: 'Inbox requests',
    overseer: 'Syndex error reports',
    scout: 'Run now',
  }[a.slug];
  if (manual && m.runtime === 'native') out.push({ kind: 'event', short: manual, text: esc(manual) });
  return out;
}

function agentCard(a) {
  const m = a.meta || {};
  const d = a.slug === 'overseer' && m.runtime === 'native' ? {
    does: 'Investigates Syndex errors and reviews gaps and unconfirmed CMDB relationships.',
    steps: ['Browser and server reports enter the Syndex database queue',
      'Every two hours, select one CI with gaps or unconfirmed links',
      'Review health checks, observations and related records',
      'Approve a proposed change set in the Inbox to apply it directly in Syndex'],
  } : a.slug === 'wiki' && m.runtime === 'native' ? {
    does: 'Reviews Wiki revisions against their linked CMDB evidence.',
    steps: ['Select due pages within the configured hours and daily cap',
      'Review each pinned revision and record the evidence and verdict',
      'Apply a supported correction only while the page and its claim are current'],
  } : DOCS[a.slug] || { does: a.description || '', steps: [] };
  const runs = `/history.html#agent=${encodeURIComponent(a.slug)}&period=`;
  return `<article class="acard" style="--c:var(${a.color})" id="a-${esc(a.slug)}">
    <header><span class="hexav">${ICONS[a.icon] || ICONS.bot}</span><div class="hd"><h3><a href="${PAGE_FOR(a)}">${esc(a.name)}</a></h3><p class="role">${esc(synRole(a))}</p>
      <div class="meta"><span class="duty ${synDuty(a)[0]}">${synDuty(a)[1]}</span>
      <span>${m.runtime === 'native' ? 'Runs in Syndex' : 'Historical agent'}</span></div></div>
      <div class="nums"><a href="${runs}24h"><b>${num(a.runs_24h)}</b><span>runs 24 h</span></a><a href="${runs}7d"><b>${num(a.runs_7d)}</b><span>7 days</span></a><a href="${runs}all"><b>${ago(a.last_run)}</b><span>last run</span></a></div></header>
    <p class="does">${esc(d.does)}</p>
    <div class="cols">
      <div><h4>Starts on</h4><ul class="trig">${triggersOf(a).map(t => `<li>${t.text}</li>`).join('') || '<li class="muted">nothing (manual)</li>'}</ul>
        ${m.native_skip ? `<p class="small muted">${esc(m.native_skip)}</p>` : ''}
        ${d.steps.length ? `<h4>What happens</h4><ol class="steps">${d.steps.map(s => `<li>${esc(s)}</li>`).join('')}</ol>` : ''}</div>
      <div><h4>Tools and models</h4><div class="pills">${(m.models || []).map(x => `<span class="pill">LLM ${esc(x)}</span>`).join('')}${(m.tools || []).map(x => `<span class="pill">${esc(x)}</span>`).join('')}</div></div>
    </div>
  </article>`;
}

const OST = { running: '--s1', done: '--good', failed: '--critical', skipped: '--neutral', canceled: '--neutral' };
function renderOverseer() {
  renderScout();
  const ev = os.events || [], c = os.counts || {};
  $('#okpis').innerHTML = [
    ['CMDB cases · 7 d', num(c.cmdb_7d), 'items checked on the hosts', false, 'cmdb'],
    ['Syndex errors · 24 h', num(c.errors_24h), 'reports, repeats included', c.errors_24h > 0, 'recent'],
    ['Fixed · 7 d', num(c.fixed_7d), 'approved plan ran and verified', false, 'fixed'],
  ].map(([l, v, n, al, f]) => `<a class="kpi ${al ? 'alert' : ''}" href="#overseer" data-of="${f}"><div class="label">${l}</div><div class="value">${v}</div><div class="note">${n}</div></a>`).join('');
  $('#okpis').querySelectorAll('[data-of]').forEach(k => k.onclick = () => { ofilter = k.dataset.of; renderOverseer(); });
  const F = { all: ['All', () => true], cmdb: ['CMDB · 7 d', e => e.source === 'cmdb' && Date.now() - new Date(e.first_at) < 7 * 864e5], recent: ['Errors · 24 h', e => e.source !== 'cmdb' && Date.now() - new Date(e.last_at) < 864e5],
    fixed: ['Fixed · 7 d', e => e.fix_status === 'fixed' && Date.now() - new Date(e.first_at) < 7 * 864e5], skipped: ['Skipped', e => e.status === 'skipped'] };
  $('#ochips').innerHTML = Object.entries(F).map(([k, [l]]) => `<button class="chip" data-k="${k}" aria-pressed="${ofilter === k}">${l}</button>`).join('');
  $('#ochips').querySelectorAll('.chip').forEach(b => b.onclick = () => { ofilter = b.dataset.k; renderOverseer(); });
  const rows = ev.filter(F[ofilter][1]);
  $('#olist').innerHTML = rows.length ? rows.map(e => `<div class="item" data-id="${e.id}">${badge('overseer')}
      <div class="ttl">${incLink('INC-O-' + e.id)} ${esc(short(e.title, 160))}</div><div class="when">${ago(e.last_at)}</div>
      <div class="det"><span class="st" style="--c:var(${OST[e.status] || '--neutral'})">${esc(e.status)}${e.fix_status ? ' · ' + esc(e.fix_status) : ''}</span> ${esc(e.source)} · ${e.hits}× ${e.why ? '· ' + esc(e.why) : ''}${e.summary ? ' — ' + esc(short(e.summary, 200)) : ''}</div>
      ${e.exec_id && e.replay ? `<button class="thmini" data-th="${e.exec_id}" title="Open Replay Theater">▶ replay</button>` : ''}</div>`).join('')
    : `<div class="empty">${ev.length ? 'None match.' : 'Nothing yet. The first CMDB case starts at the next patrol.'}</div>`;
  $('#olist').querySelectorAll('.item').forEach(el => el.onclick = x => {
    if (x.target.closest('a')) return;
    const b = x.target.closest('[data-th]'); if (b) return openTheater('overseer', b.dataset.th);
    const e = ev.find(i => String(i.id) === el.dataset.id);
    openDrawer(esc(short(e.title, 80)), `<p class="small">${incLink('INC-O-' + e.id)} · ${esc(e.source)} · first ${clock(e.first_at)} · last ${clock(e.last_at)} · ${e.hits}×</p>
      ${e.summary ? md(e.summary) : `<p class="muted">${esc(e.why || 'no report yet')}</p>`}<h4>Detail</h4><pre class="term">${esc(JSON.stringify(e.detail, null, 2))}</pre>
`);
  });
}

// Scout log: each KPI filters the list with the same predicate the database counts with (lab_scout_view)
const SKIND = { changed: ['Changed', '--warning'], new: ['New', '--s6'], missing: ['Quiet', '--warning'], removal: ['Remove?', '--critical'], retired: ['Removed', '--neutral'], back: ['Back', '--good'], polished: ['Polished', '--s1'] };
const days = (f, n) => Date.now() - new Date(f.decided_at || f.created_at) < n * 864e5;
const SF = { all: ['All', () => true], new: ['New · 7 d', f => f.kind === 'new' && Date.now() - new Date(f.created_at) < 7 * 864e5],
  missing: ['Quiet now', f => ['missing', 'removal'].includes(f.kind) && f.status === 'open'],
  changed: ['Changed now', f => f.kind === 'changed' && f.status === 'open'],
  removed: ['Removed · 30 d', f => (f.kind === 'retired' || ['missing', 'removal'].includes(f.kind) && f.status === 'approved') && days(f, 30)],
  polished: ['Polished · 7 d', f => f.kind === 'polished' && Date.now() - new Date(f.created_at) < 7 * 864e5] };
function renderScout() {
  if (!sc || !$('#skpis')) return;
  const r = sc.last_run;
  $('#srun').innerHTML = `${!r ? 'The Scout has not run yet.' : r.status === 'running' ? `Running since ${clock(r.started_at)}.` : `Last run ${ago(r.started_at)}: ${r.status === 'error' ? 'failed' : `${r.swept ?? '?'} addresses answered`}.`}
    ${sc.next_run ? `Next run ${clock(sc.next_run)}.` : 'Nightly run is off.'} <a href="/agent-settings.html#f=scout">Settings</a>
    <button class="btn" id="srunnow" type="button" ${sc.running ? 'disabled' : ''}>${sc.running ? 'Running…' : 'Run now'}</button>`;
  $('#srunnow').onclick = async e => { e.target.disabled = true; try { await act({ action: 'scout_run' }); toast('Scout started; it takes a minute or two'); setTimeout(() => refresh(true), 5000); } catch (x) { toast('Failed: ' + x.message, { err: true }); e.target.disabled = false; } };
  $('#skpis').innerHTML = [
    ['New · 7 d', sc.new_7d, 'devices that answered for the first time', false, 'new'],
    ['Quiet now', sc.missing, 'silent for nights; waiting for you', sc.missing > 0, 'missing'],
    ['Changed now', sc.changed_open, 'known address with another MAC, new ports or OS', sc.changed_open > 0, 'changed'],
    ['Polished · 7 d', sc.polished_7d, 'names and descriptions written', false, 'polished'],
    ['Removed · 30 d', sc.removed_30d, 'soft-removed from the CMDB', false, 'removed'],
  ].map(([l, v, n, al, f]) => `<a class="kpi ${al ? 'alert' : ''}" href="#scout" data-sf="${f}"><div class="label">${l}</div><div class="value">${num(v)}</div><div class="note">${n}</div></a>`).join('');
  $('#skpis').querySelectorAll('[data-sf]').forEach(k => k.onclick = () => { sfilter = k.dataset.sf; renderScout(); });
  const inv = sc.inventory || {};   // lab_scout_device_kpis: same predicates as the Devices page filters (devices.js F)
  $('#sdev').innerHTML = [
    ['Devices', inv.devices, 'everything the Scout has seen', false, 'all'],
    ['Seen · 24 h', inv.active, 'answered or showed up in the router\'s tables', false, 'active'],
    ['New · 7 d', inv.new_devices, 'first seen this week', false, 'new'],
    ['Unidentified', inv.unidentified, 'no vendor, name, OS or CMDB entry', inv.unidentified > 0, 'unidentified'],
    ['Not scanned', inv.unscanned, 'waiting for a careful scan', false, 'unscanned'],
    ['Quiet', inv.quiet, 'not seen for the "missing" nights', false, 'quiet'],
  ].map(([l, v, n, al, f]) => `<a class="kpi ${al ? 'alert' : ''}" href="/devices.html#f=${f}"><div class="label">${l}</div><div class="value">${num(v)}</div><div class="note">${n}</div></a>`).join('');
  $('#schips').innerHTML = Object.entries(SF).map(([k, [l]]) => `<button class="chip" data-k="${k}" aria-pressed="${sfilter === k}">${l}</button>`).join('');
  $('#schips').querySelectorAll('.chip').forEach(b => b.onclick = () => { sfilter = b.dataset.k; renderScout(); });
  const fs = (sc.findings || []).filter(SF[sfilter][1]);
  $('#slist').innerHTML = fs.length ? fs.map(f => { const k = SKIND[f.kind] || [f.kind, '--neutral']; return `<div class="item" data-id="${f.id}">${badge('scout')}
      <div class="ttl">${esc(short(f.title, 160))}</div><div class="when">${ago(f.created_at)}</div>
      <div class="det"><span class="st" style="--c:var(${k[1]})">${k[0]}${f.status !== 'done' ? ' · ' + esc(f.status) : ''}</span> ${esc(short(f.detail.text || f.detail.why || f.note || '', 220))}</div></div>`; }).join('')
    : `<div class="empty">${(sc.findings || []).length ? 'None match.' : 'Nothing yet. Findings appear after the first router watch or nightly run.'}</div>`;
  $('#slist').querySelectorAll('.item').forEach(el => el.onclick = () => {
    const f = sc.findings.find(i => String(i.id) === el.dataset.id), key = f.detail.entity || (f.kind === 'polished' ? f.subject : 'server:' + f.subject);
    openDrawer(esc(short(f.title, 80)), `<p class="small">${esc((SKIND[f.kind] || [f.kind])[0])} · ${esc(f.status)} · ${clock(f.created_at)}${f.decided_by ? ` · decided by ${esc(f.decided_by)} ${clock(f.decided_at)}` : ''}</p>
      ${f.detail.text ? `<p>${esc(f.detail.text)}</p>` : ''}${f.note ? `<p class="muted">${esc(f.note)}</p>` : ''}
      ${f.detail.set ? `<h4>Written</h4><pre class="term">${esc(JSON.stringify(f.detail.set, null, 2))}</pre><h4>Before</h4><pre class="term">${esc(JSON.stringify(f.detail.before, null, 2))}</pre>` : ''}
      <p><a href="/cmdb.html#/cis?ci=${encodeURIComponent(key)}">Open ${esc(key)} in the CMDB</a> · <a href="/devices.html#${f.detail.device_id ? 'd=' + f.detail.device_id : 'q=' + encodeURIComponent(f.subject)}">Open the device</a></p>`);
  });
}

refresh();
setInterval(() => { if (!document.hidden && !$('#drawer').classList.contains('open') && !$('#theater')) refresh(); }, 20000);
