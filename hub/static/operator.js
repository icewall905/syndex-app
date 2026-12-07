'use strict';

const OP_LIMIT = 50;
const OP_STORAGE = 'syndex-operator-views';
const OP_STATES = {
  down: 'Down', degraded: 'Degraded', error: 'Probe error', up: 'Up', asleep: 'Asleep',
  ignored: 'Ignored', pending: 'Awaiting first result', disabled: 'Disabled',
  suspended: 'Suspended', stale: 'Overdue', probe_error: 'Probe error',
};
const opLabel = value => String(value || 'Unknown').replaceAll('_', ' ');
const opTime = value => Date.parse(value) || 0;
const opCount = (row, key) => Number(row[key]) || 0;
const opState = row => OP_STATES[row.freshness === 'fresh' ? row.status : row.freshness] || OP_STATES[row.status] || 'Unknown';
const opTicket = row => '/cmdb.html' + cmHref('incident', { t: row.ticket });
const opCI = (key, tab) => '/cmdb.html' + cmHref('cis', { ci: key, tab });
const opName = row => row.name || row.title || row.key || row.id;
const opAge = value => value ? clock(value) : 'Never';
const opLink = (href, label) => `<a href="${esc(href)}">${esc(label)}</a>`;
const opSub = label => `<small>${esc(label || '')}</small>`;
const opSort = {
  name: ['Name', (a, b) => opName(a).localeCompare(opName(b))],
  type: ['Type', (a, b) => (a.type || '').localeCompare(b.type || '')],
  gaps: ['Most relationship gaps', (a, b) => opCount(b, 'gaps') - opCount(a, 'gaps')],
  seen: ['Oldest topology evidence', (a, b) => opTime(a.last_seen) - opTime(b.last_seen)],
  checked: ['Oldest check result', (a, b) => opTime(a.checked_at) - opTime(b.checked_at)],
  success: ['Oldest successful result', (a, b) => opTime(a.last_observed_ok_at) - opTime(b.last_observed_ok_at)],
  latency: ['Highest latency', (a, b) => (b.latency_ms ?? -1) - (a.latency_ms ?? -1)],
  failures: ['Most consecutive failures', (a, b) => opCount(b, 'fails') - opCount(a, 'fails')],
  updated: ['Recently updated', (a, b) => opTime(b.updated_at) - opTime(a.updated_at)],
  opened: ['Oldest opened', (a, b) => opTime(a.opened_at) - opTime(b.opened_at)],
};
const opGroup = {
  none: ['No grouping', () => ''],
  type: ['CI type', row => opLabel(row.type)],
  kind: ['Check kind', row => opLabel(row.kind)],
  state: ['Probe state', opState],
  source: ['Incident source', row => opLabel(row.source)],
  host: ['Affected host', row => row.host || row.address || 'Unknown host'],
  entity: ['Configuration item', row => row.entity],
};
const opAll = ['All', () => true];
const opViews = {
  inventory: {
    title: 'Inventory coverage', source: 'Index', request: 'cmdb_cis', rows: data => data.items,
    key: 'key', kind: 'type', kindLabel: 'CI type',
    sort: ['name', 'type', 'gaps', 'seen'], group: ['none', 'type', 'host'],
    search: row => [row.name, row.key, row.address, row.host_name, row.node, ...(row.sources || [])],
    queues: {
      all: opAll,
      unmonitored: ['No monitoring', row => ['server', 'service', 'guest'].includes(row.type) && !row.checks && !row.port && !row.parked],
      legacy: ['Legacy TCP only', row => row.port && !row.checks],
      gaps: ['Relationship gaps', row => row.gaps > 0],
      unverified: ['Unverified relationships', row => row.unverified],
      isolated: ['Isolated items', row => !row.up && !row.down],
      aging: ['Aging or stale topology', row => ['ageing', 'aging', 'stale'].includes(row.freshness)],
      undocumented: ['No operator notes', row => !row.notes && ['server', 'service', 'guest'].includes(row.type)],
      parked: ['Parked items', row => row.parked],
      suspended: ['Monitoring suspended', row => row.monitoring_suspended],
      unchecked: ['Checks without a result', row => row.checks > 0 && !row.checked_at],
    },
    columns: ['Item', 'Type / host', 'Monitoring', 'Relationships', 'Topology seen'],
    cells: row => [
      opLink(opCI(row.key), opName(row)) + opSub(row.key),
      esc(opLabel(row.type)) + opSub(row.host_name || row.address),
      opLink(opCI(row.key, 'health'), row.checks ? `${row.checks} typed · ${row.health || 'no result'}` : row.port ? 'Legacy TCP' : 'No check')
        + opSub(row.parked ? 'Parked' : row.monitoring_suspended ? 'Suspended' : ''),
      opLink(opCI(row.key, 'relations'), `${row.up || 0} upstream · ${row.down || 0} downstream`)
        + opSub(row.gaps ? `${row.gaps} gaps` : row.unverified ? 'Unverified' : ''),
      esc(opAge(row.last_seen)),
    ],
    fields: ['key', 'name', 'type', 'address', 'checks', 'health', 'parked', 'monitoring_suspended', 'up', 'down', 'gaps', 'last_seen'],
    link: row => opCI(row.key),
    brief: row => `${opLabel(row.type)} · ${row.checks || 0} typed checks · ${row.gaps || 0} relationship gaps`,
  },
  health: {
    title: 'Probe triage', source: 'Health checks', request: 'health', rows: data => data.checks,
    key: 'id', kind: 'kind', kindLabel: 'Check kind',
    sort: ['name', 'checked', 'success', 'latency', 'failures'], group: ['none', 'kind', 'state', 'entity'],
    search: row => [row.name, row.id, row.entity, row.kind],
    queues: {
      all: opAll,
      overdue: ['Overdue checks', row => row.freshness === 'stale'],
      first: ['Awaiting first result', row => row.freshness === 'pending'],
      errors: ['Probe errors', row => row.real_status === 'error'],
      muted: ['Muted checks', row => row.muted],
      disabled: ['Disabled checks', row => row.freshness === 'disabled'],
      masked: ['Muted or suspended failures', row => ['down', 'degraded', 'error'].includes(row.real_status) && (row.muted || row.freshness === 'suspended')],
      near: ['One failure before alert', row => row.enabled && !row.muted && row.freshness === 'fresh' && row.fails > 0 && row.fails === row.fails_to_alert - 1],
      active: ['Active failures', row => ['down', 'degraded'].includes(row.status) && row.freshness === 'fresh'],
      never: ['Never observed up', row => row.enabled && row.checked_at && !row.last_observed_ok_at],
      slow: ['Checks with latency readings', row => row.latency_ms != null],
    },
    columns: ['Check', 'State', 'Consecutive failures', 'Latency', 'Checked / last success'],
    cells: row => [
      opLink(opCI(row.entity, 'health'), opName(row)) + opSub(`${row.entity} · ${row.kind}`),
      esc(opState(row)) + opSub(row.muted ? `Muted ${row.muted.until ? 'until ' + opAge(row.muted.until) : 'indefinitely'}` : ''),
      esc(`${row.fails ?? '—'} / ${row.fails_to_alert ?? '—'}`),
      row.latency_ms == null ? '—' : esc(`${row.latency_ms} ms`),
      esc(opAge(row.checked_at)) + opSub('Last up: ' + opAge(row.last_observed_ok_at)),
    ],
    fields: ['id', 'entity', 'name', 'kind', 'status', 'real_status', 'freshness', 'fails', 'fails_to_alert', 'latency_ms', 'checked_at', 'last_observed_ok_at'],
    link: row => opCI(row.entity, 'health'),
    brief: row => `${opState(row)} · last result ${opAge(row.checked_at)} · last up ${opAge(row.last_observed_ok_at)}`,
  },
  incidents: {
    title: 'Incident review', source: 'Incidents', request: 'incidents', rows: data => data.rows,
    key: 'ticket', kind: 'severity', kindLabel: 'Severity',
    sort: ['updated', 'opened', 'name'], group: ['none', 'source', 'host'],
    search: row => [row.title, row.ticket, row.service, row.host, row.server],
    queues: {
      all: opAll,
      critical: ['Critical and high', row => ['critical', 'high'].includes(row.severity)],
      new: ['Opened in the last day', row => opTime(row.opened_at) > Date.now() - 86400000],
      action: ['Needs action', row => row.status === 'needs_action'],
      uninvestigated: ['Not investigated', row => row.status === 'not_investigated'],
      error: ['Agent errors', row => row.status === 'agent_error'],
      snoozed: ['Snoozed incidents', row => opTime(row.snoozed_until) > Date.now()],
      queued: ['Recheck queued', row => row.recheck_requested_at],
      mitigated: ['Temporary mitigation', row => row.mitigation_applied_at && !['resolved', 'false_positive'].includes(row.status)],
      unresolved: ['Open over 7 days', row => ['needs_action', 'analyzing', 'not_investigated', 'agent_error'].includes(row.status) && opTime(row.opened_at) < Date.now() - 604800000],
    },
    columns: ['Incident', 'Severity / status', 'Affected host', 'Opened / updated', 'Context'],
    cells: row => [
      opLink(opTicket(row), row.title || row.ticket) + opSub(`${row.ticket} · ${row.source}`),
      esc(opLabel(row.severity)) + opSub(opLabel(row.status)),
      esc(row.server || row.host || '—'),
      esc(opAge(row.opened_at)) + opSub('Updated: ' + opAge(row.updated_at)),
      opLink('/cmdb.html' + cmHref('incidents', { around: row.ticket }), 'Nearby incidents')
        + (row.host ? opSubLink('/cmdb.html' + cmHref('impact', { root: 'server:' + row.host, at: row.opened_at, ticket: row.ticket }), 'Blast radius') : ''),
    ],
    fields: ['ticket', 'title', 'source', 'severity', 'status', 'host', 'server', 'opened_at', 'updated_at', 'snoozed_until'],
    link: opTicket,
    brief: row => `${opLabel(row.severity)} · ${opLabel(row.status)} · updated ${opAge(row.updated_at)}`,
  },
};
function opSubLink(href, label) {
  return `<small>${opLink(href, label)}</small>`;
}

const opData = new Map();
const opSelected = new Map();
const opForm = $('#op-filters');
let opTab, opFilters, opShown, opTake;
let opSaved = opReadSaved();
let opSaveId = '';

function opReadSaved() {
  try {
    const saved = JSON.parse(localStorage.getItem(OP_STORAGE) || '[]');
    return Array.isArray(saved) ? saved.filter(row => row?.id && typeof row.name === 'string').slice(0, 30) : [];
  } catch {
    return [];
  }
}

function opSaveViews(next) {
  try {
    localStorage.setItem(OP_STORAGE, JSON.stringify(next));
    opSaved = next;
    return true;
  } catch {
    toast('Browser storage is unavailable.', { err: true });
    return false;
  }
}

function opSavedOptions() {
  $('#op-saved').innerHTML = '<option value="">Choose a view</option>' +
    opSaved.map(row => `<option value="${esc(row.id)}">${esc(row.name)}</option>`).join('');
  $('#op-saved').value = opSaveId;
  $('#op-delete').disabled = !opSaveId;
}

function opParams(tab, filters = {}) {
  const params = new URLSearchParams({ tab });
  for (const key of ['queue', 'q', 'kind', 'sort', 'group']) {
    if (filters[key]) params.set(key, filters[key]);
  }
  return params;
}

function opRoute(params = new URLSearchParams(location.search)) {
  const name = params.get('tab');
  opTab = Object.hasOwn(opViews, name) ? name : 'inventory';
  const config = opViews[opTab];
  opFilters = {
    queue: Object.hasOwn(config.queues, params.get('queue')) ? params.get('queue') : 'all',
    q: (params.get('q') || '').slice(0, 160),
    kind: (params.get('kind') || '').slice(0, 64),
    sort: config.sort.includes(params.get('sort')) ? params.get('sort') : config.sort[0],
    group: config.group.includes(params.get('group')) ? params.get('group') : 'none',
  };
  opForm.elements.q.value = opFilters.q;
  opTake = OP_LIMIT;
  for (const link of document.querySelectorAll('[data-op-tab]')) {
    if (link.dataset.opTab === opTab) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  opRender();
  if (!opData.has(opTab)) void opRefresh(opTab);
}

function opSetFilters() {
  opTake = OP_LIMIT;
  history.replaceState(null, '', '?' + opParams(opTab, opFilters));
  opRender();
}

const opOpts = (values, active) => values.map(([key, label]) =>
  `<option value="${esc(key)}"${active === key ? ' selected' : ''}>${esc(label)}</option>`).join('');

function opQueues(config, rows) {
  const container = $('#op-queues');
  if (container.dataset.tab !== opTab) {
    container.dataset.tab = opTab;
    container.innerHTML = Object.entries(config.queues).map(([key, [label]]) =>
      `<button class="btn" type="button" data-queue="${key}"><span>${esc(label)}</span><b></b></button>`).join('');
  }
  for (const button of container.querySelectorAll('button')) {
    const key = button.dataset.queue;
    button.setAttribute('aria-pressed', String(opFilters.queue === key));
    button.querySelector('b').textContent = rows.filter(config.queues[key][1]).length;
  }
}

function opFeedStatus() {
  $('#op-feeds').innerHTML = [...opData].map(([tab, item]) => {
    const state = item.error ? (item.at ? 'Refresh failed · showing ' + opAge(item.at) : 'Unavailable') :
      item.loading ? 'Refreshing…' : 'Fetched ' + opAge(item.at);
    return `<span ${item.error ? 'data-error' : ''}>${esc(opViews[tab].source + ' · ' + state)}</span>`;
  }).join('') || 'Loading sources…';
}

function opSelections() {
  const all = opSelected.size;
  $('#op-clear').hidden = all === 0;
  $('#op-brief').disabled = all === 0;
  $('#op-brief').textContent = all ? `Prepare handoff (${all})` : 'Prepare handoff';
  const ids = opShown.slice(0, opTake).map(row => opTab + ':' + row[opViews[opTab].key]);
  const check = $('#op-select-page');
  if (check) {
    const selected = ids.filter(id => opSelected.has(id)).length;
    check.checked = selected === ids.length;
    check.indeterminate = selected > 0 && selected < ids.length;
  }
}

function opRender() {
  const config = opViews[opTab];
  const snapshot = opData.get(opTab);
  const rows = snapshot?.rows || [];
  const term = opFilters.q.trim().toLowerCase();
  const options = [...new Set(rows.map(row => row[config.kind]).filter(Boolean))].sort();
  $('#op-kind-label').textContent = config.kindLabel;
  opForm.elements.kind.innerHTML = opOpts([['', 'Any'], ...options.map(k => [k, opLabel(k)])], opFilters.kind);
  opForm.elements.sort.innerHTML = opOpts(config.sort.map(k => [k, opSort[k][0]]), opFilters.sort);
  opForm.elements.group.innerHTML = opOpts(config.group.map(k => [k, opGroup[k][0]]), opFilters.group);
  opQueues(config, rows);
  const [, bucket] = config.queues[opFilters.queue];
  opShown = rows.filter(row => bucket(row) && (!opFilters.kind || row[config.kind] === opFilters.kind) &&
    (!term || config.search(row).some(value => String(value ?? '').toLowerCase().includes(term))));
  const [, group] = opGroup[opFilters.group];
  const [, sort] = opSort[opFilters.sort];
  opShown.sort((a, b) => group(a).localeCompare(group(b)) || sort(a, b) ||
    String(a[config.key]).localeCompare(String(b[config.key])));
  $('#op-heading').textContent = config.title;
  const scope = opTab === 'incidents' && snapshot?.total > rows.length
    ? ` · latest ${rows.length} of ${snapshot.total} incidents` : '';
  const shown = opShown.slice(0, opTake);
  $('#op-count').textContent = `${shown.length} shown · ${opShown.length} matching${scope}`;
  if (scope) $('#op-count').insertAdjacentHTML('beforeend', ' · ' + opLink('/cmdb.html#/incidents', 'Full incident register'));
  $('#op-more').hidden = shown.length >= opShown.length;
  $('#op-csv').disabled = $('#op-json').disabled = shown.length === 0;
  opFeedStatus();
  const outlet = $('#op-results');
  if (!shown.length) {
    outlet.innerHTML = `<p class="operator-empty">${snapshot?.error && !snapshot.at ? 'Source unavailable. Use Refresh data to retry.' :
      !snapshot?.at ? 'Loading rows…' : 'No records match this view.'}</p>`;
    opSelections();
    return;
  }
  let previous = '';
  const body = shown.map(row => {
    const groupName = group(row);
    const heading = groupName !== previous
        ? `<tr class="operator-group"><th colspan="${config.columns.length + 1}">${esc(groupName)}</th></tr>` : '';
    previous = groupName;
    const id = row[config.key];
    return heading + `<tr><td><input type="checkbox" data-row="${esc(id)}" aria-label="Select ${esc(opName(row))}" ${opSelected.has(opTab + ':' + id) ? 'checked' : ''}></td>
      ${config.cells(row).map(cell => '<td>' + cell + '</td>').join('')}</tr>`;
  }).join('');
  outlet.innerHTML = `<div class="operator-table"><table aria-label="${esc(config.title)}"><thead><tr>
    <th scope="col"><input type="checkbox" id="op-select-page" aria-label="Select all displayed rows"></th>
    ${config.columns.map(label => '<th scope="col">' + esc(label) + '</th>').join('')}</tr></thead><tbody>${body}</tbody></table></div>`;
  opSelections();
}

async function opRefresh(tab) {
  const prior = opData.get(tab);
  if (prior?.loading) return;
  const config = opViews[tab];
  opData.set(tab, { ...prior, loading: true, error: false });
  opFeedStatus();
  try {
    const data = await view(config.request, '', true);
    const rows = config.rows(data);
    if (!Array.isArray(rows)) throw new Error('Unexpected response');
    opData.set(tab, { rows, at: new Date().toISOString(), total: data.total });
    for (const row of rows) {
      const key = tab + ':' + row[config.key];
      if (opSelected.has(key)) opSelected.set(key, { tab, row });
    }
  } catch {
    opData.set(tab, { ...prior, loading: false, error: true });
  }
  if (tab === opTab) opRender();
  else opFeedStatus();
}

function opSelect(row, checked) {
  const key = opTab + ':' + row[opViews[opTab].key];
  if (checked) opSelected.set(key, { tab: opTab, row });
  else opSelected.delete(key);
}

function opEscCSV(value) {
  let text = String(value ?? '');
  if (/^[\s\uFEFF]*[=+@-]|^[\t\r\n]/.test(text)) text = "'" + text;
  return '"' + text.replaceAll('"', '""') + '"';
}

function opDownload(name, contents, type) {
  const href = URL.createObjectURL(new Blob([contents], { type }));
  const link = document.createElement('a');
  link.href = href;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
}

function opExport(format) {
  const fields = opViews[opTab].fields;
  const rows = opShown.map(row => Object.fromEntries(fields.map(key => [key, row[key] ?? null])));
  const file = 'syndex-' + opTab + '-' + new Date().toISOString().slice(0, 10);
  if (format === 'json') {
    opDownload(file + '.json', JSON.stringify({ fetched_at: opData.get(opTab).at, filters: opFilters, rows }, null, 2), 'application/json');
  } else {
    const csv = [fields.map(opEscCSV).join(','), ...rows.map(row => fields.map(key => opEscCSV(row[key])).join(','))];
    opDownload(file + '.csv', csv.join('\r\n') + '\r\n', 'text/csv;charset=utf-8');
  }
}

async function opCopy(value, message) {
  try {
    await navigator.clipboard.writeText(value);
    toast(message);
  } catch {
    toast('Could not access the clipboard.', { err: true });
  }
}

function opMarkdown(value) {
  return String(value).replace(/[\r\n]+/g, ' ').replace(/[\\`*_{}\[\]<>#!|]/g, '\\$&');
}

function opHandoff() {
  const lines = ['# Syndex shift handoff', '', new Date().toISOString(), ''];
  for (const [tab, config] of Object.entries(opViews)) {
    const items = [...opSelected.values()].filter(item => item.tab === tab);
    if (!items.length) continue;
    const snapshot = opData.get(tab);
    lines.push('## ' + config.title, '', 'Fetched ' + opAge(snapshot?.at) + (snapshot?.error ? ' (refresh failed)' : ''), '');
    for (const { row } of items) {
      const url = new URL(config.link(row), location.origin).href;
      lines.push(`- [${opMarkdown(opName(row))}](<${url}>) · ${opMarkdown(config.brief(row))}`);
    }
    lines.push('');
  }
  lines.push('## Follow-up', '');
  $('#op-draft').value = lines.join('\n');
  $('#op-handoff').showModal();
}

shell('operator');
bootAgents();
opSavedOptions();
opRoute();
window.addEventListener('popstate', () => { opSaveId = ''; opSavedOptions(); opRoute(); });
$('.operator-tabs').addEventListener('click', event => {
  const link = event.target.closest('[data-op-tab]');
  if (!link || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  history.pushState(null, '', link.href);
  opSaveId = '';
  opSavedOptions();
  opRoute();
});
opForm.addEventListener('submit', event => event.preventDefault());
opForm.addEventListener('input', event => {
  const { name, value } = event.target;
  if (!Object.hasOwn(opFilters, name)) return;
  opFilters[name] = value;
  opSetFilters();
});
$('#op-reset').addEventListener('click', () => {
  history.replaceState(null, '', '?' + opParams(opTab));
  opRoute();
});
$('#op-queues').addEventListener('click', event => {
  const button = event.target.closest('[data-queue]');
  if (!button) return;
  opFilters.queue = button.dataset.queue;
  opSetFilters();
});
$('#op-results').addEventListener('change', event => {
  const check = event.target;
  if (check.id === 'op-select-page') {
    for (const row of opShown.slice(0, opTake)) opSelect(row, check.checked);
    $('#op-results').querySelectorAll('[data-row]').forEach(box => { box.checked = check.checked; });
  } else if (check.dataset.row) {
    const row = opShown.find(item => item[opViews[opTab].key] === check.dataset.row);
    if (row) opSelect(row, check.checked);
  }
  opSelections();
});
$('#op-more').addEventListener('click', () => { opTake += OP_LIMIT; opRender(); });
$('#op-refresh').addEventListener('click', () => opRefresh(opTab));
setInterval(() => { if ($('#op-auto').checked && !document.hidden) void opRefresh(opTab); }, 60000);
$('#op-link').addEventListener('click', () => {
  const url = new URL(location.pathname, location.origin);
  url.search = opParams(opTab, opFilters);
  void opCopy(url.href, 'View link copied.');
});
$('#op-saved').addEventListener('change', event => {
  opSaveId = event.target.value;
  opSavedOptions();
  const saved = opSaved.find(row => row.id === opSaveId);
  if (!saved) return;
  const params = opParams(saved.tab, saved.filters || {});
  history.pushState(null, '', '?' + params);
  opRoute(params);
});
$('#op-save').addEventListener('click', async () => {
  if (opSaved.length >= 30) { toast('Delete a saved view before adding another.', { err: true }); return; }
  const name = (await ask('Save operator view', 'Stored in this browser.', 'View name', 'Save'))?.trim().slice(0, 80);
  if (!name) return;
  const row = { name, id: crypto.randomUUID(), tab: opTab, filters: { ...opFilters } };
  if (opSaveViews([...opSaved, row])) { opSaveId = row.id; opSavedOptions(); }
});
$('#op-delete').addEventListener('click', () => {
  if (opSaveViews(opSaved.filter(row => row.id !== opSaveId))) { opSaveId = ''; opSavedOptions(); }
});
$('#op-csv').addEventListener('click', () => opExport('csv'));
$('#op-json').addEventListener('click', () => opExport('json'));
$('#op-clear').addEventListener('click', () => { opSelected.clear(); opRender(); });
$('#op-brief').addEventListener('click', opHandoff);
$('#op-copy').addEventListener('click', () => opCopy($('#op-draft').value, 'Handoff copied.'));
$('#op-download').addEventListener('click', () => opDownload('syndex-handoff.md', $('#op-draft').value, 'text/markdown;charset=utf-8'));
