shell('topology');
bootAgents();

const query = new URLSearchParams(location.search);
const controls = $('#controls');
const output = $('#output');
const status = $('#status');
const defaultFocus = '';   // filled from SITE.default_focus in load()
const relations = {
  hosted_on: 'Hosted on', runs_on: 'Runs on', member_of: 'Member of',
  exposed_by: 'Exposed by', depends_on: 'Depends on', uses_storage: 'Uses storage',
  reachable_via: 'Reachable via', resolves_to: 'Same machine'
};
const severities = {
  confirmed_down: 'Confirmed down', expected_impact: 'Expected impact', degraded: 'Degraded or at risk',
  unknown: 'Unknown', not_running: 'Already stopped'
};
let mode = ['map', 'impact', 'gaps'].includes(query.get('mode')) ? query.get('mode') : 'map';
let focus = query.get('focus') || defaultFocus;
let activeGraph;
let chosen;
const trail = [focus];
let trailIndex = 0;
let request = 0;
let observer;
const entities = new Map();
const labels = key => entities.get(key)?.name || key;
const relation = kind => relations[kind] || kind;
const count = (n, noun) => num(n) + ' ' + noun + (n === 1 ? '' : 's');
const time = stamp => stamp && Number.isFinite(Date.parse(stamp)) ? clock(stamp) : 'Unknown';
const url = params => '/topology.html?' + new URLSearchParams(params);
const link = (key, name = labels(key)) => `<a href="${esc(url({focus: key}))}">${esc(name)}</a>`;
function navigate(key, existingIndex) {
  if (Number.isInteger(existingIndex)) trailIndex = existingIndex;
  else if (key !== focus) {
    trail.splice(trailIndex + 1, trail.length, key);
    trailIndex = trail.length - 1;
  }
  focus = key;
  chosen = key;
  $('#focus').value = focus;
}

function renderTrail() {
  const nav = $('#topology-trail');
  nav.hidden = mode === 'gaps' || trail.length < 2;
  nav.innerHTML = trail.map((key, index) => `<button type="button" class="btn" data-step="${index}"
    ${index === trailIndex ? 'aria-current="location" disabled' : ''}>${esc(labels(key))}</button>`).join('<span aria-hidden="true">›</span>');
  const current = nav.querySelector('[aria-current]');
  if (current && (current.offsetLeft < nav.scrollLeft || current.offsetLeft + current.offsetWidth > nav.scrollLeft + nav.clientWidth)) {
    nav.scrollLeft = current.offsetLeft;
  }
}

$('#topology-trail').addEventListener('click', e => {
  const step = e.target.closest('[data-step]');
  if (!step) return;
  const index = Number(step.dataset.step);
  navigate(trail[index], index);
  load();
});

const validKey = key => /^(?:server:[^:\s]+|guest:[^:\s]+:\d+|service:[^:\s]+:[^\s]+|group:[^\s]+)$/.test(key);
const ip = s => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(s);
function remember(rows) { for (const row of rows) if (row?.key) entities.set(row.key, {...entities.get(row.key), ...row}); }

for (const [value, label] of Object.entries(relations)) $('#relationship').add(new Option(label, value));
$('#focus').value = focus;
$('#depth').value = ['1','2','3'].includes(query.get('depth')) ? query.get('depth') : '1';
const sourceTime = query.get('at');
let originalTimeValue;
if (sourceTime && Number.isFinite(Date.parse(sourceTime))) {
  originalTimeValue = new Date(Date.parse(sourceTime) - new Date(sourceTime).getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
  $('#at').value = originalTimeValue;
}
if (query.get('ticket')) $('#context').innerHTML = 'Linked to incident ' + incLink(query.get('ticket')) + '.';

view('inventory').then(data => {
  remember([
    ...data.servers.map(r => ({key: 'server:' + r.host, name: r.server, address: r.host, aliases: r.aliases})),
    ...data.guests.map(r => ({key: 'guest:' + r.host + ':' + r.vmid, name: r.name, address: r.host})),
    ...data.services.map(r => ({key: 'service:' + r.host + ':' + r.service, name: r.service, address: r.host}))
  ]);
  const suggestions = $('#entities');
  for (const [key, item] of entities) {
    const option = document.createElement('option');
    option.value = key;
    option.label = [item.name, item.address, ...(item.aliases || [])].filter(Boolean).join(' · ');
    suggestions.append(option);
  }
}).catch(() => {});

function historicalTime() {
  const value = $('#at').value;
  return value ? (value === originalTimeValue ? sourceTime : new Date(value).toISOString()) : null;
}

function locationFor() {
  const params = new URLSearchParams({focus, mode, depth: $('#depth').value});
  if (query.get('ticket')) params.set('ticket', query.get('ticket'));
  if (mode === 'impact' && historicalTime()) params.set('at', historicalTime());
  history.replaceState(null, '', '/topology.html?' + params);
}
function chooseMode(next) {
  mode = next;
  for (const b of document.querySelectorAll('[data-mode]')) b.setAttribute('aria-pressed', String(b.dataset.mode === mode));
  for (const el of document.querySelectorAll('[data-map]')) el.hidden = mode !== 'map';
  for (const el of document.querySelectorAll('[data-impact]')) el.hidden = mode !== 'impact';
  controls.hidden = mode === 'gaps';
  $('#apply').textContent = mode === 'impact' ? 'Simulate failure' : 'Explore';
  load();
}

controls.addEventListener('submit', e => {
  e.preventDefault();
  const text = $('#focus').value.trim();
  const matches = [...entities.values()].filter(x => [x.name, ...(x.aliases || [])].some(y => y?.toLowerCase() === text.toLowerCase()));
  if (validKey(text) || ip(text)) navigate(ip(text) ? 'server:' + text : text);
  else if (matches.length === 1) navigate(matches[0].key);
  else {
    status.textContent = matches.length ? 'Several items have that name. Choose the matching address or item from the suggestions.'
      : 'Choose an inventory suggestion, enter a host address, or use an inventory item key.';
    return;
  }
  $('#focus').value = focus;
  load();
});
document.querySelector('.topology-modes').addEventListener('click', e => {
  const button = e.target.closest('[data-mode]');
  if (button) chooseMode(button.dataset.mode);
});

function health(item) {
  if (item.health?.checked_at && Date.now() - Date.parse(item.health.checked_at) <= 900_000) return item.health.status;
  if (item.health) return 'stale';
  return item.runtime_state || 'unchecked';
}
function inventory(item) {
  const params = new URLSearchParams({
    show: {server: 'servers', service: 'services', guest: 'guests'}[item.type] || 'all',
    q: item.type === 'guest' ? item.vmid : item.type === 'server' ? item.address : item.name
  });
  return '/inventory.html?' + params;
}
function details(key) {
  chosen = key;
  const n = activeGraph.nodes.find(row => row.key === key);
  if (!n) return;
  for (const b of output.querySelectorAll('[data-node]')) b.setAttribute('aria-pressed', String(b.dataset.node === key));
  const edges = activeGraph.edges.filter(e => e.child === key || e.parent === key);
  const contextLinks = ['server','service','guest'].includes(n.type) ? `
    <a class="btn" href="${esc(inventory(n))}">Inventory</a>
    <a class="btn" href="/service-health.html">Service health</a>
    ${n.address ? `<a class="btn" href="/incidents.html?mode=correlate&amp;server=${encodeURIComponent(n.address)}">Incidents</a>` : ''}` : '';
  $('#node-detail').innerHTML = `
    <h2>${esc(n.name || key)}</h2><p class="sub">${esc(n.subtitle || n.type)}</p>
    <dl class="kv"><dt>State</dt><dd>${esc(health(n))}</dd><dt>Last health check</dt><dd>${esc(time(n.health?.checked_at))}</dd>
    <dt>Relationship freshness</dt><dd>${esc(n.freshness || 'Unknown')}</dd>
    ${n.aliases?.length ? `<dt>Aliases</dt><dd>${esc(n.aliases.join(', '))}</dd>` : ''}</dl>
    <div class="topology-actions">
      ${key !== focus ? `<button class="btn" data-refocus="${esc(key)}">Focus here</button>` : ''}
      <button class="btn" data-simulate="${esc(key)}">Simulate failure</button>${contextLinks}
    </div>
    ${connectionGroup('Upstream', edges.filter(e => e.child === key), e => e.parent)}
    ${connectionGroup('Downstream', edges.filter(e => e.parent === key), e => e.child)}
    ${!edges.length ? '<p>No connections in the current map. Try more hops or clear the relationship filters.</p>' : ''}`;
}

function connectionGroup(title, edges, destination) {
  if (!edges.length) return '';
  return `<section class="topology-connection-group"><h3>${title} (${edges.length})</h3>
    ${edges.map(e => `<div class="topology-connection">
      <button type="button" data-refocus="${esc(destination(e))}">${esc(labels(destination(e)))}</button>
      <details class="topology-evidence"><summary>${esc(relation(e.kind))} · ${esc(e.confidence)}</summary>
        <p>${esc(labels(e.child))} → ${esc(labels(e.parent))}</p>
        <p>${esc([e.requirement, e.source].filter(Boolean).join(' · '))} · observed ${esc(time(e.last_seen))}</p>
        <pre>${esc(JSON.stringify(e.evidence || {}, null, 2))}</pre>
      </details>
    </div>`).join('')}</section>`;
}

function drawLines(graph) {
  const stage = $('.topology-map');
  if (!stage) return;
  const canvas = $('canvas', stage);
  const bounds = stage.getBoundingClientRect();
  const ratio = Math.min(devicePixelRatio || 1, 2);
  if (!bounds.width || !bounds.height || bounds.width * bounds.height * ratio ** 2 > 16_000_000) return;
  canvas.width = bounds.width * ratio;
  canvas.height = bounds.height * ratio;
  canvas.style.width = bounds.width + 'px';
  canvas.style.height = bounds.height + 'px';
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  ctx.scale(ratio, ratio);
  const boxes = new Map([...stage.querySelectorAll('[data-node]')].map(b => [b.dataset.node, b.getBoundingClientRect()]));
  for (const edge of graph.edges) {
    const child = boxes.get(edge.child), parent = boxes.get(edge.parent);
    if (!child || !parent || child.left === parent.left) continue;
    const right = child.left > parent.left;
    const x1 = (right ? parent.right : parent.left) - bounds.left, x2 = (right ? child.left : child.right) - bounds.left;
    const y1 = parent.top + parent.height / 2 - bounds.top, y2 = child.top + child.height / 2 - bounds.top;
    ctx.beginPath();
    ctx.setLineDash(edge.confidence === 'verified' ? [] : [4, 3]);
    ctx.strokeStyle = css(edge.propagation === 'none' ? '--ink-2' : '--accent') || '#7099bf';
    ctx.globalAlpha = .5;
    ctx.moveTo(x1, y1);
    ctx.bezierCurveTo((x1 + x2) / 2, y1, (x1 + x2) / 2, y2, x2, y2);
    ctx.stroke();
  }
}

function showGraph(graph) {
  activeGraph = graph;
  remember(graph.nodes);
  const lanes = new Map();
  for (const node of graph.nodes) {
    const col = node.dir === 'up' ? -node.dist : node.dist;
    if (!lanes.has(col)) lanes.set(col, []);
    lanes.get(col).push(node);
  }
  const nodeButton = n => `<button class="topology-node" type="button" data-node="${esc(n.key)}" aria-pressed="false">
    <strong>${esc(n.name || n.key)}</strong><small>${esc(n.subtitle || n.type)}</small>
    <small class="topology-state" data-state="${esc(health(n))}">${esc(health(n))}</small></button>`;
  output.innerHTML = `
    <div class="topology-layout">
      <div class="topology-canvas" tabindex="0" aria-label="Scrollable relationship map">
        <div class="topology-map"><canvas aria-hidden="true"></canvas>
          ${[...lanes.entries()].sort(([a],[b]) => a-b).map(([distance, nodes]) => `<section class="topology-lane">
            <h3>${distance === 0 ? 'Selected item' : (distance < 0 ? 'Upstream' : 'Downstream') + ' · ' + Math.abs(distance) + ' hop' + (Math.abs(distance) > 1 ? 's' : '')}</h3>
            ${nodes.slice(0, 60).map(nodeButton).join('')}
            ${nodes.length > 60 ? `<small>${nodes.length - 60} more in the relationship table</small>` : ''}
          </section>`).join('')}
        </div>
      </div>
      <aside id="node-detail" class="card topology-detail" aria-label="Selected item details"></aside>
    </div>
    <details class="card topology-table" ${graph.edges.length ? '' : 'open'}>
      <summary>Relationship table (${graph.edges.length})</summary>
      ${graph.edges.length ? `<div class="tablewrap"><table><thead><tr><th>Item</th><th>Relationship</th><th>Connected to</th><th>Evidence</th></tr></thead>
      <tbody>${graph.edges.map(e => `<tr><td>${link(e.child)}</td><td>${esc(relation(e.kind))}</td><td>${link(e.parent)}</td><td>${esc(e.confidence)}<small>${esc(e.source)} · ${esc(time(e.last_seen))}</small></td></tr>`).join('')}</tbody></table></div>`
      : '<p>No current relationships match this view. Try relaxing the filters or check discovery gaps.</p>'}
    </details>`;
  details(graph.nodes.some(n => n.key === chosen) ? chosen : focus);
  observer = new ResizeObserver(() => drawLines(graph));
  observer.observe($('.topology-map'));
}

function showImpact(result) {
  const s = result.summary;
  for (const item of result.items) remember(item.path || []);
  const title = s.root?.name || result.root_key;
  output.innerHTML = `<section class="card topology-impact topology-table">
    <h2>Failure preview · ${esc(title)}</h2>
    <p class="sub">${s.topology === 'as_of' ? 'Relationships as of ' + esc(time(s.at)) : 'Current recorded relationships'} · read-only simulation</p>
    <div class="topology-summary">${Object.entries(severities).map(([id,name]) => `<span><strong class="topology-severity" data-state="${id}">${num(s[id])}</strong> ${name}</span>`).join('')}</div>
    ${result.items.length ? `<div class="topology-impact-filters">
      <label>Find an affected item <input id="impact-search" type="search" class="search" placeholder="Name, address or dependency"></label>
      <label>Impact <select id="impact-severity"><option value="">All severities</option>
        ${Object.entries(severities).map(([id, label]) => `<option value="${id}">${label}</option>`).join('')}
      </select></label>
      <span id="impact-visible" role="status"></span>
    </div><div class="tablewrap"><table><thead><tr><th>Affected item</th><th>Impact</th><th>Why it is included</th></tr></thead><tbody>
      ${result.items.map((i, index) => `<tr data-impact-row="${index}"><td>${link(i.entity, i.label?.name || i.entity)}<small>${esc(i.label?.subtitle)}</small></td>
        <td class="topology-severity" data-state="${esc(i.severity)}">${esc(severities[i.severity] || i.severity)}</td>
        <td>${esc(i.reason)}<details><summary>Show dependency path</summary><ol class="topology-path">${(i.path || []).map(p =>
          `<li>${link(p.key, p.name || p.key)}${p.edge ? `<small>${esc(relation(p.via))} · ${esc(p.edge.confidence)} · ${esc(p.edge.source)}</small>` : ''}</li>`).join('')}</ol></details></td></tr>`).join('')}
    </tbody></table></div>` : '<p>No affected items returned. Missing relationships can hide impact.</p>'}
    ${Array.isArray(result.gaps) && result.gaps.length ? `<p>${num(result.gaps.length)} gaps on affected items.</p>` : ''}
  </section>`;
  if (!result.items.length) return;
  const search = $('#impact-search'), severity = $('#impact-severity');
  const rows = [...output.querySelectorAll('[data-impact-row]')];
  const haystack = result.items.map(i => [
    i.entity, i.label?.name, i.label?.subtitle, ...(i.path || []).flatMap(node => [node.name, node.key])
  ].filter(Boolean).join(' ').toLowerCase());
  const filter = () => {
    let visible = 0;
    const term = search.value.trim().toLowerCase();
    for (const [index, row] of rows.entries()) {
      const match = haystack[index].includes(term) &&
        (!severity.value || result.items[index].severity === severity.value);
      row.hidden = !match;
      if (match) visible++;
    }
    $('#impact-visible').textContent = `${count(visible, 'matching item')}`;
  };
  search.addEventListener('input', filter);
  severity.addEventListener('change', filter);
  filter();
}

function showGaps(data) {
  const gaps = Array.isArray(data.gaps) ? data.gaps : [];
  output.innerHTML = `<section class="card topology-table"><h2>Discovery gaps</h2>${gaps.length ?
    `<div class="tablewrap"><table><thead><tr><th>Inventory item</th><th>Missing evidence</th><th>Next action</th></tr></thead><tbody>
    ${gaps.map((g,i) => `<tr><td>${link(g.subject)}<small>${esc(g.kind)}</small></td><td>${esc(g.needed || g.detail || 'Review evidence')}</td>
    <td>${validKey(g.discovery?.entity || '') && ip(g.discovery?.target || '') ? `<button class="btn" data-gap="${i}">Discovery agent</button>` : 'Review target'}</td></tr>`).join('')}
    </tbody></table></div>` : '<p>No gaps are recorded. Check the refresh sources for discovery coverage.</p>'}</section>`;
  for (const b of output.querySelectorAll('[data-gap]')) b.addEventListener('click', () => {
    const g = gaps[Number(b.dataset.gap)];
    openDrawer('Discovery agent', `<form id="gap-job" class="card"><p>${esc(g.discovery.target)}</p>
      <label>Message <textarea name="message" maxlength="1500">${esc(g.discovery.message || '')}</textarea></label>
      <button class="btn primary" type="submit">Queue discovery</button><p role="status" id="gap-response"></p></form>`);
    const form = $('#gap-job');
    form.addEventListener('submit', async e => {
      e.preventDefault();
      const submit = form.querySelector('button');
      submit.disabled = true;
      try {
        const result = await act({...g.discovery, message: form.elements.message.value});
        if (!result.ok) throw new Error(result.error || 'Queue request failed');
        $('#gap-response').textContent = 'Queued discovery #' + result.job_id;
      } catch (error) {
        if (form.isConnected) $('#gap-response').textContent = error.message;
      } finally { submit.disabled = false; }
    });
  });
}

function showRefresh(meta = {}) {
  const panel = $('#refresh');
  panel.hidden = !meta.refresh?.refresh_id;
  if (panel.hidden) return;
  const refresh = meta.refresh;
  panel.innerHTML = `<details><summary>Relationship refresh · ${esc(refresh.status)} · ${esc(time(refresh.finished_at || refresh.started_at))}</summary>
    <ul class="topology-gap-list">${(meta.sources || []).map(s => `<li>${esc(s.source)} · ${esc(s.status)}${s.edges == null ? '' : ' · ' + num(s.edges) + ' relationships'}${s.detail ? ' · ' + esc(s.detail) : ''}</li>`).join('')}</ul></details>`;
}

async function load() {
  if (!focus) { await siteReady; focus = SITE.default_focus || ''; trail[0] = focus; $('#focus').value = focus; }
  const generation = ++request;
  locationFor();
  renderTrail();
  observer?.disconnect();
  output.replaceChildren();
  $('#refresh').hidden = true;
  status.textContent = 'Loading topology…';
  try {
    const depth = Number($('#depth').value);
    const graphQuery = {
      focus, depth, groups: $('#groups').checked,
      kinds: $('#relationship').value ? [$('#relationship').value] : [],
      types: $('#node-type').value ? [$('#node-type').value] : []
    };
    const simulation = {root: focus, mode: $('#failure').value, depth: Math.max(4, depth)};
    if (historicalTime()) simulation.at = historicalTime();
    const data = mode === 'gaps' ? await view('gaps', '', true)
      : await view(mode === 'impact' ? 'blast' : 'topology', JSON.stringify(mode === 'impact' ? simulation : graphQuery), true);
    if (generation !== request) return;
    if (mode === 'map') {
      if (!Array.isArray(data.nodes) || !Array.isArray(data.edges)) throw new Error('Topology API is unavailable');
      showGraph(data);
      status.textContent = `${count(data.nodes.length, 'item')} · ${count(data.edges.length, 'relationship')}`;
    } else if (mode === 'impact') {
      if (!data.summary || !Array.isArray(data.items)) throw new Error('Blast-radius data is unavailable');
      showImpact(data);
      status.textContent = `${count(data.items.length, 'item')} in the result`;
    } else {
      if (!Array.isArray(data.gaps)) throw new Error('Discovery gap data is unavailable');
      showGaps(data);
      status.textContent = count(data.gaps.length, 'discovery gap');
    }
    renderTrail();
    showRefresh(data.meta);
  } catch (error) {
    if (generation === request) status.textContent = 'Could not load this view. ' + error.message;
  }
}

output.addEventListener('click', e => {
  const b = e.target.closest('[data-node], [data-refocus], [data-simulate]');
  if (!b) return;
  if (b.dataset.node) return details(b.dataset.node);
  navigate(b.dataset.refocus || b.dataset.simulate);
  if (b.dataset.simulate) chooseMode('impact'); else load();
});
chooseMode(mode);
