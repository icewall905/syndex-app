shell('inventory');
bootAgents();

const section = $('#inventory-section');
const search = $('#inventory-query');
const params = new URLSearchParams(location.search);
if (['all', 'servers', 'services', 'guests'].includes(params.get('show'))) section.value = params.get('show');
search.value = params.get('q') || '';

function correlation(values) {
  return '/incidents.html?' + new URLSearchParams({ mode: 'correlate', ...values }).toString();
}
function incidents(values) {
  return '<a href="' + esc(correlation(values)) + '">Incidents</a>';
}
function small(text) {
  return '<small class="inventory-meta">' + esc(text) + '</small>';
}
const columns = {
  all: ['Item', 'Host', 'Health', 'Actions'],
  servers: ['Server', 'Address', 'Groups and aliases', 'Evidence', 'Service probe', 'Incidents'],
  services: ['Service', 'Server', 'Evidence', 'Host observations', 'Incidents'],
  guests: ['Guest', 'Proxmox node', 'Type', 'State', 'Observed']
};
let snapshot, byHost, probes, operations = {entities: {}, health: {}}, visible = [], limit = 60;
const key = (category, row) => ({
  servers: 'server:' + row.host, services: 'service:' + row.host + ':' + row.service,
  guests: 'guest:' + row.host + ':' + row.vmid
})[category];
const titleOf = (row, category) =>
  operations.entities[key(category, row)]?.name || row.name || row.service || row.server;
function healthLabel(entity) {
  const h = operations.health[entity];
  if (!h) return operations.entities[entity]?.port ? 'Awaiting check' : 'Unmonitored';
  return Date.now() - new Date(h.checked_at) > 15 * 60_000 ? 'Stale' : h.status;
}
function actions(index) {
  return `<button class="btn" data-edit="${index}">Edit</button> <button class="btn" data-discover="${index}">Discovery agent</button>`;
}

function cells(category, row, index, all) {
  const state = small(healthLabel(key(category, row)));
  const controls = ' <a class="btn" href="/topology.html?' + esc(new URLSearchParams({focus: key(category, row)})) + '">Topology</a> ' + actions(index);
  if (all) return ['<strong>' + esc(titleOf(row, category)) + '</strong>' + small(category), esc(byHost.get(row.host)?.server || row.host) + small(row.host), state, (category === 'services' ? incidents({service: row.service, server: row.host}) : incidents({server: row.host})) + controls];
  const host = byHost.get(row.host);
  if (category === 'servers') {
    const probe = probes.get(row.host);
    return [
      '<strong>' + esc(titleOf(row, category)) + '</strong>' + state + (row.server_type === 'pve' ? small('Proxmox VE') : ''),
      esc(row.host),
      small([...new Set([...row.groups, ...row.aliases])].join(', ') || '—'),
      esc(row.sources.join(', ') || '—'),
      probe ? esc(probe.reached ? 'Reached' : 'Unavailable') + small(clock(probe.checked_at)) : '—',
      incidents({ server: row.host }) + controls
    ];
  }
  if (category === 'services') {
    return [
      '<strong>' + esc(titleOf(row, category)) + '</strong>' + state,
      esc(host?.server || row.host) + (host?.server !== row.host ? small(row.host) : ''),
      esc(row.sources.join(', ')) + (row.monitors.length ? small(row.monitors.join(', ')) : ''),
      row.observations.map(o => small([o.kind, o.state, o.metadata?.compose_project, o.metadata?.ports, clock(o.at)].filter(Boolean).join(' · '))).join('') || '—',
      incidents({ service: row.service, server: row.host }) + controls
    ];
  }
  return [
    '<strong>' + esc(titleOf(row, category)) + '</strong>' + state + small('VM ID ' + row.vmid),
    '<a href="' + esc(correlation({ server: row.host })) + '">' + esc(row.node) + '</a>',
    esc(row.kind === 'qemu' ? 'VM' : row.kind.toUpperCase()),
    esc(row.status), esc(clock(row.observed_at)) + controls
  ];
}
function draw() {
  if (!snapshot) return;
  const category = section.value;
  const query = search.value.trim().toLowerCase();
  const categories = category === 'all' ? ['services', 'servers', 'guests'] : [category];
  const rows = categories.flatMap(type => snapshot[type].map(row => ({type, row}))).filter(({type, row}) => {
    const host = byHost.get(row.host);
    return [titleOf(row, type), row.name, row.service, row.node, row.vmid, row.host, host?.server, host?.server_type,
      ...(row.groups || []), ...(host?.aliases || []), ...(row.monitors || [])
    ].some(value => String(value ?? '').toLowerCase().includes(query));
  });
  $('#inventory-count').textContent = rows.length ? `${num(rows.length)} matching records` : 'No matching records.';
  $('#inventory-table').hidden = rows.length === 0;
  $('#inventory-columns').innerHTML = '<tr>' + columns[category].map(name => `<th>${esc(name)}</th>`).join('') + '</tr>';
  visible = rows.slice(0, limit);
  $('#inventory-rows').innerHTML = visible.map(({type, row}, index) =>
    '<tr>' + cells(type, row, index, category === 'all').map(cell => `<td>${cell}</td>`).join('') + '</tr>'
  ).join('');
  $('#inventory-more').hidden = rows.length <= limit;
}
function filterChanged() {
  limit = 60;
  const next = new URLSearchParams({ show: section.value });
  if (search.value.trim()) next.set('q', search.value.trim());
  history.replaceState(null, '', '?' + next);
  draw();
}
section.addEventListener('change', filterChanged);
search.addEventListener('input', filterChanged);
$('#inventory-more').addEventListener('click', () => { limit += 60; draw(); });

Promise.all([view('inventory', '', true), view('cmdb_operations', '', true)]).then(([data, ops]) => {
  operations = ops;
  snapshot = data;
  byHost = new Map(data.servers.map(row => [row.host, row]));
  probes = new Map(data.probes.map(row => [row.host, row]));
  const reached = data.probes.filter(row => row.reached).length;
  $('#inventory-summary').textContent =
    `${num(data.servers.length)} server records · ${num(data.services.length)} service instances · ${num(data.guests.length)} Proxmox guests · ${reached} of ${data.probes.length} service probes reached`;
  draw();
}).catch(error => {
  $('#inventory-count').textContent = 'Could not load inventory. Reload the page to retry. ' + error.message;
});

$('#inventory-rows').addEventListener('click', async event => {
  const button = event.target.closest('[data-edit], [data-discover]');
  if (!button) return;
  const discovery = button.hasAttribute('data-discover');
  const {row, type} = visible[Number(discovery ? button.dataset.discover : button.dataset.edit)];
  const entity = key(type, row);
  const details = operations.entities[entity] || {};
  openDrawer((discovery ? 'Discovery agent · ' : 'Edit · ') + esc(titleOf(row, type)), `
    <form id="cmdb-form" class="card">
      ${discovery ? `<p>Inspect this host and record its services in the inventory.</p>
       <label>Target address <input class="search" name="target" required value="${esc(row.host)}"></label>
       <label>Message <textarea name="message" maxlength="1500" placeholder="Now lives in 192.0.2.23"></textarea></label>` :
       `<label>Display name <input class="search" name="name" maxlength="120" value="${esc(details.name || '')}"></label>
        <label>Description <textarea name="description" maxlength="1500">${esc(details.description)}</textarea></label>
        <label>Troubleshooting <textarea name="troubleshooting" maxlength="1500">${esc(details.troubleshooting)}</textarea></label>
        <label>Check address <input class="search" name="target" value="${esc(details.target || row.host)}"></label>
        <label>TCP port <input class="search" name="port" type="number" min="1" max="65535" value="${esc(details.port)}"></label>`}
      <button type="submit" class="btn primary">${discovery ? 'Queue discovery' : 'Save details'}</button>
      <p id="cmdb-status" role="status"></p>
    </form>
    <section id="cmdb-history" class="card"><h3>Recent history</h3><p>Loading…</p></section>`);
  const form = $('#cmdb-form');
  if (discovery) form.elements.message.addEventListener('input', () => {
    const address = form.elements.message.value.match(/\b(?:198\.51\.100|192\.0\.2)\.\d{1,3}\b/);
    if (address) form.elements.target.value = address[0];
  });
  async function refreshHistory() {
    const ops = await view('cmdb_operations', entity, true);
    if (!form.isConnected) return;
    const items = [
      ...ops.jobs.map(j => `Discovery #${j.job_id} · ${j.status} · ${j.target} · ${j.result?.note || j.message}`),
      ...ops.history.map(h => `${clock(h.at)} · ${h.kind} · ${h.evidence.note || h.evidence.status || h.evidence.name || ''}`)
    ];
    $('#cmdb-history').innerHTML = '<h3>Recent history</h3>' +
      (items.length ? '<ul>' + items.map(item => '<li>' + esc(item) + '</li>').join('') + '</ul>' : '<p>No history yet.</p>');
  }
  refreshHistory().catch(() => { if (form.isConnected) $('#cmdb-history').textContent = 'Could not load history.'; });
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const status = $('#cmdb-status');
    const save = form.querySelector('button');
    const fields = Object.fromEntries(new FormData(form));
    save.disabled = true;
    try {
      const result = await act(discovery ? {action: 'cmdb_discover', entity, subject: row.service || row.name || row.server,
        inspect_proxmox: type === 'guests' || row.server_type === 'pve', ...fields}
        : {action: 'cmdb_edit', entity, details: fields});
      if (result.ok !== true) throw new Error(result.error || 'Request failed');
      status.textContent = discovery ? `Discovery #${result.job_id} queued.` : 'Details saved.';
      if (!discovery) {
        operations = await view('cmdb_operations', '', true);
        draw();
      }
      await refreshHistory();
    } catch (error) {
      status.textContent = error.message;
    } finally {
      save.disabled = false;
    }
  });
});
