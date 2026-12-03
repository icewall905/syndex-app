/* Public status page: GET /api/status (sql/status.sql lab_status_view), refresh every 30 s. */
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const DISPLAY_LOCALE = 'da-DK';
const tz = { timeZone: 'Europe/Copenhagen' };
const timeOptions = { ...tz, hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZoneName: 'short' };
const when = ts => ts ? new Date(ts).toLocaleString(DISPLAY_LOCALE, { ...timeOptions, day: 'numeric', month: 'short' }) : '';
function ago(ts) {
  if (!ts) return '';
  const m = Math.max(0, Math.round((Date.now() - new Date(ts)) / 60000));
  return m < 1 ? 'just now' : m < 60 ? `${m} min` : m < 2880 ? `${Math.round(m / 60)} h` : `${Math.round(m / 1440)} days`;
}
const ICON = {
  ok: '<svg viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>',
  partial: '<svg viewBox="0 0 24 24"><path d="M12 8v5"/><path d="M12 16.5h.01"/><path d="M10.3 3.9 2.6 17.5A2 2 0 0 0 4.3 20.5h15.4a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/></svg>',
  major: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5"/><path d="M12 16.5h.01"/></svg>',
};
ICON.unknown = ICON.major;
const HERO = { ok: 'var(--ok)', partial: 'var(--warn)', major: 'var(--bad)', unknown: 'var(--muted)' };
let DATA = null;
let days = [];
let loading = false;
let refreshTimer;

function recentDays() {
  return Array.from({ length: 30 }, (_, index) => {
    const i = 29 - index;
    const day = new Date(Date.now() - i * 86400000);
    return { key: day.toLocaleDateString('en-CA', tz),
      label: day.toLocaleDateString(DISPLAY_LOCALE, { ...tz, day: 'numeric', month: 'short' }) };
  });
}
function strip(up) {
  const by = Object.fromEntries((up || []).map(u => [u.d, u.pct]));
  return days.map(({ key, label }) => {
    const p = by[key];
    return `<i class="${p == null ? '' : p >= 99.5 ? 'g' : p >= 95 ? 'w' : 'b'}" title="${label}: ${p == null ? 'no data' : fmtPct(Number(p))}"></i>`;
  }).join('');
}
function averageUptime(up) {
  const known = (up || []).filter(u => u.pct != null);
  return known.length ? known.reduce((s, u) => s + Number(u.pct), 0) / known.length : null;
}
const fmtPct = a => a == null ? '—' : (a >= 99.995 ? 1 : a / 100).toLocaleString(DISPLAY_LOCALE, {
  style: 'percent', minimumFractionDigits: a >= 99.995 ? 0 : 2, maximumFractionDigits: 2
});

function row(c) {
  const name = c.host ? `<a href="https://${esc(c.host)}" target="_blank" rel="noopener">${esc(c.name)}</a>` : esc(c.name);
  const right = c.status === 'up' ? fmtPct(averageUptime(c.uptime)) : c.status === 'down' ? 'Down' : 'Slow';
  return `<div class="row ${esc(c.status)}"><span class="dot ${esc(c.status)}"></span><span class="nm">${name}</span><span class="pct">${right}</span><div class="strip">${strip(c.uptime)}</div></div>`;
}
function chip(c) {
  return `<div class="chip ${esc(c.status)}"><span class="dot ${esc(c.status)}"></span><span class="nm">${esc(c.name)}</span><span class="st">${c.status === 'up' ? fmtPct(averageUptime(c.uptime)) : c.status === 'down' ? 'Down' : c.status === 'degraded' ? 'Slow' : 'Unknown'}</span></div>`;
}
function issue(c) {
  return `<div class="issue ${esc(c.status)}"><span class="dot ${esc(c.status)}"></span><div><div class="nm">${esc(c.name)}</div>
    <div class="sm">${c.group === 'Infrastructure' ? 'Core system' : esc(c.host || 'Service')}${c.since ? ' · since ' + when(c.since) : ''}</div></div>
    <span class="tag">${c.status === 'down' ? 'Down' : 'Slow'}${c.since ? ' · ' + ago(c.since) : ''}</span></div>`;
}
function dur(a, b) {
  const m = Math.max(1, Math.round(((b ? new Date(b) : new Date()) - new Date(a)) / 60000));
  return m < 60 ? `${m} min` : m < 1440 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${Math.floor(m / 1440)} d ${Math.floor(m % 1440 / 60)} h`;
}
function incidentText(update) {
  // Older recovery prose sometimes repeats the timeline in the wrong time zone.
  if (update.state === 'resolved' && /\b\d{1,2}:\d{2}\b/.test(update.text || '')) {
    return update.text.replace(/\s+(?:The (?:service|outage|interruption)|It)\b[^.!?]*?\b\d{1,2}:\d{2}\b[^.!?]*[.!?]?$/i, '')
      .replace(/\bfrom\s+\d{1,2}:\d{2}[^.!?]*$/i, '').trim() || 'This is working normally again.';
  }
  return update.text;
}
function sideIncident(i, open) {
  const steps = ['investigating', 'identified', 'resolved'], at = steps.indexOf(i.state);
  const live = i.state !== 'resolved';
  const pill = live ? `<span class="pill ${esc(i.impact)}">${i.impact === 'major' ? 'Major' : 'Partial'}</span>` : '<span class="pill resolved">Resolved</span>';
  return `<details class="inc ${live ? 'open' : ''}" ${open ? 'open' : ''}><summary>
      <div class="sum-top"><h3>${esc(i.title)}</h3>${pill}</div>
      <div class="meta">${when(i.started_at)}${i.resolved_at ? ' – ' + when(i.resolved_at) : ''} · <span class="dur">${live ? 'ongoing ' : 'lasted '}${dur(i.started_at, i.resolved_at)}</span></div></summary>
    <div class="body">
      <div class="meta" style="margin-top:12px">Affected: ${esc((i.components || []).join(', '))}</div>
      <div class="progress">${steps.map((s, k) => `<div class="${k <= at ? 'on' : ''}">${s[0].toUpperCase() + s.slice(1)}</div>`).join('')}</div>
      <div class="tl">${(i.updates || []).map(u => `<div><b>${esc(u.state)}</b><time datetime="${esc(u.at)}">${when(u.at)}</time><p>${esc(incidentText(u))}</p></div>`).join('')}</div>
    </div></details>`;
}
function incident(i) {
  const steps = ['investigating', 'identified', 'resolved'], at = steps.indexOf(i.state);
  const pill = i.state === 'resolved' ? '<span class="pill resolved">Resolved</span>'
    : `<span class="pill ${esc(i.impact)}">${i.impact === 'major' ? 'Major outage' : 'Partial outage'}</span>`;
  return `<article class="inc"><div class="inc-h"><h3>${esc(i.title)}</h3>${pill}</div>
    <div class="meta">${esc((i.components || []).join(', '))} · started ${when(i.started_at)}${i.resolved_at ? ` · resolved ${when(i.resolved_at)}` : ''}</div>
    ${i.state !== 'resolved' ? `<div class="progress">${steps.map((s, k) => `<div class="${k <= at ? 'on' : ''}">${s[0].toUpperCase() + s.slice(1)}</div>`).join('')}</div>` : ''}
    <div class="tl">${(i.updates || []).map(u => `<div><b>${esc(u.state)}</b><time datetime="${esc(u.at)}">${when(u.at)}</time><p>${esc(incidentText(u))}</p></div>`).join('')}</div></article>`;
}

function renderServices() {
  const q = $('#q').value.trim().toLowerCase();
  const svc = (DATA.components || []).filter(c => c.group !== 'Infrastructure');
  const list = q ? svc.filter(c => (c.name + ' ' + (c.host || '')).toLowerCase().includes(q)) : svc;
  $('#services').innerHTML = list.map(row).join('') || '<div class="empty">No service matches.</div>';
  $('#svccount').textContent = q ? `${list.length} of ${svc.length}` : svc.length;
}

function render(d) {
  DATA = d;
  days = recentDays();
  const generated = new Date(d.generated);
  const stale = Date.now() - generated.getTime() > 120000;
  const comps = d.components || [];
  const bad = comps.filter(c => c.status === 'down' || c.status === 'degraded');
  const head = { ok: 'All systems operational', partial: bad.length === 1 ? `${bad[0].name} is having trouble` : 'Some services are having trouble', major: 'Major outage in progress' }[d.overall] || 'Status unknown';
  document.documentElement.style.setProperty('--hero', HERO[d.overall] || HERO.unknown);
  $('#heroicon').innerHTML = ICON[d.overall] || ICON.unknown;
  $('#headline').textContent = head;
  $('#sub').textContent = stale ? 'Showing the last available status. Updates are delayed.'
    : d.overall === 'ok' ? 'Everything is up and answering normally.'
    : `${bad.length} of ${comps.length} ${bad.length === 1 ? 'is' : 'are'} affected right now. Everything else is working.`;
  const ups = comps.map(c => averageUptime(c.uptime)).filter(a => a != null);
  const avg = ups.length ? ups.reduce((a, b) => a + b, 0) / ups.length : null;
  $('#stats').innerHTML = `<div><b>${comps.length - bad.length}/${comps.length}</b><span>operational</span></div><div><b>${fmtPct(avg)}</b><span>30-day uptime</span></div>`;
  $('#issues').hidden = !bad.length; $('#issuelist').innerHTML = bad.map(issue).join('');
  $('#infra').innerHTML = comps.filter(c => c.group === 'Infrastructure').map(chip).join('');
  renderServices();
  // sidebar: open incidents first (expanded), then the last resolved ones; keep what the reader expanded
  const openSet = new Set([...document.querySelectorAll('#incidents details[open]')].map(x => x.dataset.id));
  const first = !document.querySelector('#incidents details');
  const inc = (d.incidents || []).slice().sort((a, b) => (a.state === 'resolved') - (b.state === 'resolved') || new Date(b.started_at) - new Date(a.started_at));
  $('#incidents').innerHTML = inc.length ? inc.map((i, k) => sideIncident(i, first ? (i.state !== 'resolved' || k === 0) : openSet.has(String(i.id)))
    .replace('<details ', `<details data-id="${i.id}" `)).join('') : '<div class="side-empty">No incidents yet. When something breaks, the Status agent posts it here.</div>';
  $('#upd span').textContent = (stale ? 'Last updated ' + when(d.generated)
    : 'Updated ' + generated.toLocaleTimeString(DISPLAY_LOCALE, timeOptions));
  document.title = (d.overall === 'ok' ? '' : '● ') + 'Status · example.net';
}

async function load() {
  if (loading) return;
  loading = true;
  clearTimeout(refreshTimer);
  try {
    const r = await fetch('/api/status', { cache: 'no-store' });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    render(await r.json());
  } catch (e) {
    document.documentElement.style.setProperty('--hero', HERO.unknown);
    $('#heroicon').innerHTML = ICON.unknown;
    $('#headline').textContent = 'Status is unavailable right now';
    $('#sub').textContent = `The status service did not answer (${e.message}). Retrying shortly.`;
  } finally {
    loading = false;
    refreshTimer = setTimeout(() => { if (!document.hidden) load(); }, DATA ? 30000 : 5000);
  }
}
$('#q').addEventListener('input', () => DATA && renderServices());
load();
document.addEventListener('visibilitychange', () => { if (!document.hidden) load(); });
