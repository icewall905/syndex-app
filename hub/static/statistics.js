shell('settings');
bootAgents();
bootAgents();

const period = $('#stats-period');
const statsContent = $('#stats-content');
const statsStatus = $('#stats-status');
const formats = {
  count: new Intl.NumberFormat(DISPLAY_LOCALE),
  rate: new Intl.NumberFormat(DISPLAY_LOCALE, { style: 'percent', maximumFractionDigits: 1 }),
  day: new Intl.DateTimeFormat(DISPLAY_LOCALE, { timeZone: 'UTC', day: 'numeric', month: 'short' }),
  date: new Intl.DateTimeFormat(DISPLAY_LOCALE, { timeZone: 'UTC', day: 'numeric', month: 'short', year: 'numeric' }),
};
const count = n => formats.count.format(n ?? 0);
const rate = (n, total) => total ? formats.rate.format(n / total) : '—';
const day = value => formats.day.format(new Date(value));
const date = value => formats.date.format(new Date(value));
const sources = { health: 'Health checks', wazuh: 'Wazuh', kuma: 'Uptime Kuma', overseer: 'Overseer', dispatch: 'Dispatcher' };

function elapsed(seconds) {
  if (seconds == null || seconds < 86400) return dur(seconds);
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  return `${count(days)}d ${hours}h`;
}

function kpi(label, value, note = '', accent = '') {
  return `<div class="card stats-kpi ${accent}"><dt>${label}</dt><dd>${value}</dd><small>${note}</small></div>`;
}

function panel(title, body, link = '') {
  return `<section class="card stats-panel"><div class="stats-panel-head"><h2>${title}</h2>${link}</div>${body}</section>`;
}

function table(label, columns, rows, empty) {
  if (!rows.length) return `<p class="stats-note">${empty}</p>`;
  return `<div class="stats-scroll"><table class="stats-table" aria-label="${label}">
    <thead><tr>${columns.map(c => `<th scope="col">${c}</th>`).join('')}</tr></thead>
    <tbody>${rows.map(([name, ...values]) => `<tr><th scope="row">${name}</th>
      ${values.map(v => `<td>${count(v)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
}

function mini(items) {
  return `<dl class="stats-mini">${items.map(([label, n]) => `<div><dt>${label}</dt><dd>${count(n)}</dd></div>`).join('')}</dl>`;
}

function trend(rows, series, color) {
  const max = Math.max(0, ...rows.flatMap(row => series.map(([key]) => row[key])));
  if (!max) return '<p class="stats-note">No activity recorded in this period.</p>';
  const chart = rows.map(row => {
    const title = day(row.day) + ' · ' + series.map(([key, label]) => `${label} ${count(row[key])}`).join(' · ');
    return `<div class="stats-day" title="${esc(title)}">${series.map(([key], i) =>
      `<span class="stats-bar${i ? ' alt' : ''}" style="--height:${row[key] / max * 100}%"></span>`).join('')}</div>`;
  }).join('');
  return `<div class="stats-trend" style="--stats-series:var(${color})">
    <div class="stats-bars" style="--days:${rows.length}" aria-hidden="true">${chart}</div>
    <div class="stats-axis" aria-hidden="true"><span>${day(rows[0].day)}</span><span>${day(rows.at(-1).day)}</span></div>
    <div class="stats-key">${series.map(([, label], i) => `<span><i class="${i ? 'alt' : ''}" aria-hidden="true"></i>${label}</span>`).join('')}</div>
  </div>`;
}

function renderStats(data) {
  const { incidents, activity, current, daily } = data;
  const checks = current.checks;
  statsContent.innerHTML = `<dl class="stats-kpis">
    ${kpi('Incidents resolved', count(incidents.resolved), 'Recorded resolutions', 'stats-incident')}
    ${kpi('Incidents opened', count(incidents.opened), 'New incident records')}
    ${kpi('Median time to resolve', elapsed(incidents.median_resolution_secs), 'From opening to recorded resolution')}
    ${kpi('Total tool calls', count(activity.tool_calls), `Tool errors ${count(activity.tool_errors)}`
      + (activity.tool_calls ? ` · ${rate(activity.tool_errors, activity.tool_calls)}` : ''))}
    ${kpi('Workflow runs', count(activity.runs), 'Recorded agent workflows')}
    ${kpi('Run failures', count(activity.failures), activity.runs ? `${rate(activity.failures, activity.runs)} of workflow runs` : 'No workflow runs', 'stats-risk')}
    ${kpi('Model calls', count(activity.model_calls), `Fallback runs ${count(activity.fallbacks)}`)}
    ${kpi('Reported tokens', count(activity.tokens_in + activity.tokens_out), `${count(activity.tokens_in)} in · ${count(activity.tokens_out)} out`)}
  </dl>
  <div class="stats-panels">
    ${panel('Incidents by day', trend(daily, [['opened', 'Opened'], ['resolved', 'Resolved']], '--good'),
      '<a href="/incidents.html">Incident register</a>')}
    ${panel('Workflow runs by day', trend(daily, [['runs', 'Total runs'], ['failures', 'Failures']], '--critical'),
      '<a href="/history.html">Run history</a>')}
    ${panel('Incidents by source', table('Incidents by source', ['Source', 'Opened', 'Resolved'],
      data.by_source.map(s => [esc(sources[s.source] ?? s.source), s.opened, s.resolved]), 'No incidents opened or resolved in this period.')
      + '<p class="stats-note">Resolutions use each ticket’s latest recorded closure or verified recovery. A ticket can resolve in a later period than it opened.</p>')}
    ${panel('Current workload', mini([['Pending approvals', current.approvals], ['Queued investigations and fixes', current.queued]])
      + '<p class="stats-note">Snapshot at refresh, independent of the selected period.</p>', '<a href="/#inbox">Inbox</a>')}
    ${panel('Agent activity', table('Agent activity', ['Agent', 'Runs', 'Failures', 'Tools', 'Tool errors', 'Tokens'],
      data.by_agent.map(a => [`<a href="/agent.html?slug=${encodeURIComponent(a.slug)}">${esc(a.name)}</a>`,
        a.runs, a.failures, a.tool_calls, a.tool_errors, a.tokens]), 'No agent runs recorded in this period.'))}
    ${panel('Most used tools', table('Most used tools', ['Tool', 'Calls', 'Errors'],
      data.top_tools.map(t => [esc(t.name), t.calls, t.errors]), 'No named tool calls recorded in this period.'))}
    ${panel('Current health checks', mini([['Up', checks.up], ['Down', checks.down], ['Degraded', checks.degraded],
      ['Probe errors', checks.error], ['Stale', checks.stale], ['Awaiting result', checks.pending], ['Asleep', checks.asleep]])
      + '<p class="stats-note">Enabled checks only. Muted and suspended checks are excluded.</p>', '<a href="/service-health.html">Service health</a>')}
  </div>
  <details class="card stats-panel stats-detail">
    <summary>Daily totals</summary>
    ${table('Daily totals', ['Day (UTC)', 'Opened', 'Resolved', 'Runs', 'Failures', 'Tool calls'],
      daily.slice().reverse().map(d => [date(d.day), d.opened, d.resolved, d.runs, d.failures, d.tool_calls]))}
  </details>`;
}

let statsRequest = 0;
async function loadStats(fresh = false) {
  const request = ++statsRequest;
  statsStatus.classList.remove('failed');
  statsStatus.textContent = 'Loading statistics…';
  statsContent.hidden = true;
  try {
    const data = await view('statistics', period.value, fresh);
    if (request !== statsRequest) return;
    if (!Array.isArray(data.daily) || !data.daily.length) throw new Error('Statistics data is unavailable.');
    renderStats(data);
    statsStatus.textContent = `${date(data.first_day)} – ${date(data.last_day)} (UTC) · Updated ${clock(data.generated_at)} UTC`
      + (data.activity.first_run && new Date(data.activity.first_run).toISOString().slice(0, 10) > data.first_day
        ? ` · Earliest retained workflow run ${date(data.activity.first_run)}` : '');
    statsContent.hidden = false;
  } catch (error) {
    if (request !== statsRequest) return;
    statsStatus.classList.add('failed');
    statsStatus.textContent = `Could not load statistics. ${error.message}`;
  }
}

const selectedPeriod = new URLSearchParams(location.search).get('days');
if (['7', '30', '90'].includes(selectedPeriod)) period.value = selectedPeriod;
period.onchange = () => {
  const url = new URL(location.href);
  url.searchParams.set('days', period.value);
  history.replaceState(null, '', url);
  loadStats();
};
$('#stats-refresh').onclick = () => loadStats(true);
loadStats();
