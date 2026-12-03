shell('incidents');
bootAgents();

const query = new URLSearchParams(location.search);
const correlate = query.get('mode') === 'correlate';
const filters = $('#filters');
const criteria = ['q', 'service', 'server', 'server_type', 'severity', 'source', 'status', 'period'];

function incidentUrl(values) {
  return '/incidents.html?' + new URLSearchParams(values).toString();
}

if (correlate) {
  $('#heading').textContent = 'Correlate incidents';
  $('#correlation').hidden = false;
  $('#clear').href = incidentUrl({ mode: 'correlate' });
}
$(correlate ? '#correlate-link' : '#register-link').setAttribute('aria-current', 'page');

const request = {};
if (correlate && /^INC-[KWHOD]-[0-9]+$/i.test(query.get('around') || '')) {
  request.around = query.get('around').toUpperCase();
  $('#around').textContent = `Incidents on the same server within 30 minutes of ${request.around}`;
  $('#around').hidden = false;
}
for (const key of correlate ? criteria : ['q']) {
  filters.elements.namedItem(key).value = query.get(key) || '';
  const value = filters.elements.namedItem(key).value;
  if (value) request[key] = value;
}
request.page = query.get('page') || '1';

filters.addEventListener('submit', event => {
  event.preventDefault();
  const next = correlate ? { mode: 'correlate' } : {};
  if (request.around) next.around = request.around;
  for (const key of correlate ? criteria : ['q']) {
    const value = filters.elements.namedItem(key).value.trim();
    if (value) next[key] = value;
  }
  location.assign(incidentUrl(next));
});

function incidentHealth(health, key) {
  const item = health[key];
  if (!item) return '';
  const label = Date.now() - new Date(item.checked_at) > 15 * 60_000 ? 'stale' : item.status;
  return '<small>Health ' + esc(label) + '</small>';
}

function incidentRow(row, health) {
  const [source, link] = { kuma: ['Kuma', '/kuma.html#run'], wazuh: ['Wazuh', '/wazuh/#g'], overseer: ['Overseer', '/agents.html#overseer-'],
    dispatch: ['Dispatcher', '/agent.html?slug=dispatcher#d'] }[row.source] || ['Health check', '/cmdb.html#/incident?t=INC-H-'];
  const service = row.service ? '<a href="' + esc(incidentUrl({ mode: 'correlate', service: row.service })) + '">' + esc(row.service) + '</a>' : '—';
  const server = row.server ? '<a href="' + esc(incidentUrl({ mode: 'correlate', server: row.host })) + '">' + esc(row.server) + '</a>' : '—';
  const nearby = row.host ? '<small><a href="' + esc(incidentUrl({ mode: 'correlate', around: row.ticket })) + '">Nearby incidents</a></small>' : '';
  const topology = row.host ? '<small><a href="/topology.html?' + esc(new URLSearchParams({
    focus: 'server:' + row.host, mode: 'impact', ticket: row.ticket, at: row.opened_at || row.updated_at
  })) + '">Blast radius</a></small>' : '';
  const title = row.summary ? '<details><summary>' + esc(row.title) + '</summary><p>' + esc(row.summary) + '</p></details>' : esc(row.title);
  return `<tr>
    <td><a href="${esc(incidentUrl({q: row.ticket}))}"><code>${esc(row.ticket)}</code></a><small><a href="${link}${encodeURIComponent(row.source_id)}">${source} record</a></small></td>
    <td>${title}${nearby}${topology}</td><td>${service}${incidentHealth(health, 'service:' + row.host + ':' + row.service)}</td><td>${server}${incidentHealth(health, 'server:' + row.host)}${row.server_type === 'pve' ? '<small>Proxmox VE</small>' : ''}</td>
    <td>${esc(row.severity)}</td><td>${esc(row.status.replaceAll('_', ' '))}</td>
    <td><time datetime="${esc(row.updated_at)}">${esc(clock(row.updated_at))}</time></td>
  </tr>`;
}

async function loadIncidents() {
  const status = $('#result-status');
  try {
    const [data, operations] = await Promise.all([
      view('incidents', JSON.stringify(request), true),
      view('cmdb_operations', '', true).catch(() => ({health: {}}))
    ]);
    const last = Math.ceil(data.total / 50);
    status.textContent = data.total ? `${num(data.total)} matching incidents` : 'No incidents match these filters.';
    $('#incident-rows').innerHTML = data.rows.map(row => incidentRow(row, operations.health)).join('');
    $('#results-table').hidden = data.rows.length === 0;
    if (last > 1 || data.page > 1) {
      const params = { ...request };
      if (correlate) params.mode = 'correlate';
      $('#pages').hidden = false;
      $('#page-label').textContent = `Page ${data.page} of ${last || 1}`;
      $('#previous').hidden = data.page <= 1;
      $('#next').hidden = data.page >= last;
      $('#previous').href = incidentUrl({ ...params, page: data.page > last ? last || 1 : data.page - 1 });
      $('#next').href = incidentUrl({ ...params, page: data.page + 1 });
    }
  } catch (error) {
    status.textContent = 'Could not load incidents. Reload the page to retry. ' + error.message;
  }
}

loadIncidents();
