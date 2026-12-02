/* Devices: the Scout's inventory (lab_scout_devices, sql/scout_inventory.sql).
   Filters use the flags the database computes; the KPI tiles here and on the Agents page count the same flags. */
shell('devices');
bootAgents();

const F = {
  all: ['All', () => true, 'everything the Scout has seen'],
  active: ['Seen · 24 h', d => d.flags.active, 'answered or showed up in the router\'s tables'],
  new: ['New · 7 d', d => d.flags.new, 'first seen this week'],
  changed: ['Changed', d => d.flags.changed, 'open "changed" case in the Inbox'],
  unidentified: ['Unidentified', d => d.flags.unidentified, 'no vendor, name, OS or CMDB entry'],
  unscanned: ['Not scanned', d => d.flags.unscanned, 'waiting for a careful scan'],
  quiet: ['Quiet', d => d.flags.quiet, 'not seen for the "missing" nights'],
};
let data = null, filter = 'all', query = '', limit = 150;

function readHash() {
  const h = new URLSearchParams(location.hash.slice(1));
  filter = F[h.get('f')] ? h.get('f') : 'all';
  query = h.get('q') || '';
  $('#q').value = query;
  return h.get('d');
}
function writeHash(d) {
  const h = new URLSearchParams();
  if (filter !== 'all') h.set('f', filter);
  if (query) h.set('q', query);
  if (d) h.set('d', d);
  history.replaceState(null, '', location.pathname + (String(h) ? '#' + h : ''));
}
const label = d => d.cmdb || d.name || d.hostname || d.vendor || d.addr || d.ident;
const hay = d => [d.name, d.hostname, d.cmdb, d.vendor, d.os, d.mac, d.ident, ...(d.addrs || [])].join(' ').toLowerCase();

function render() {
  const all = data.devices || [];
  $('#kpis').innerHTML = Object.entries(F).filter(([k]) => k !== 'changed' || all.some(F.changed[1])).map(([k, [l, fn, note]]) => {
    const n = all.filter(fn).length;
    return `<a class="kpi ${k === 'unidentified' && n ? 'alert' : ''}" href="#f=${k}" data-f="${k}"><div class="label">${l}</div><div class="value">${num(n)}</div><div class="note">${note}</div></a>`;
  }).join('');
  $('#chips').innerHTML = Object.entries(F).map(([k, [l]]) => `<button class="chip" data-f="${k}" aria-pressed="${filter === k}">${l}</button>`).join('');
  document.querySelectorAll('[data-f]').forEach(b => b.onclick = e => { e.preventDefault(); filter = b.dataset.f; limit = 150; writeHash(); render(); });
  const q = query.toLowerCase();
  const rows = all.filter(F[filter][1]).filter(d => !q || hay(d).includes(q));
  $('#count').textContent = `${num(rows.length)} of ${num(all.length)}${data.queue ? ` · ${data.queue} scan${data.queue > 1 ? 's' : ''} queued` : ''}`;
  $('#rows').innerHTML = rows.slice(0, limit).map(d => `<tr class="click" data-id="${d.id}">
      <td><b>${esc(label(d))}</b>${d.cmdb && d.hostname && d.hostname !== d.cmdb ? `<div class="small">${esc(d.hostname)}</div>` : ''}
        ${d.flags.new ? '<span class="tag">new</span>' : ''}${d.flags.changed ? '<span class="tag crit">changed</span>' : ''}${d.flags.quiet ? '<span class="tag">quiet</span>' : ''}${d.cmdb ? '' : '<span class="tag">not in CMDB</span>'}</td>
      <td class="mono">${esc(d.addr || '-')}${(d.addrs || []).length > 1 ? `<div class="small">+${d.addrs.length - 1} more</div>` : ''}</td>
      <td><span class="mono">${esc(d.mac || (d.ident.startsWith('wg:') ? 'WireGuard peer' : '-'))}</span>${d.vendor ? `<div class="small">${esc(short(d.vendor, 40))}</div>` : ''}</td>
      <td>${esc(short(d.os || '', 40)) || '<span class="small">-</span>'}</td>
      <td class="num">${d.scanned_at ? num(d.open_ports) : '<span class="small">-</span>'}</td>
      <td title="${esc(clock(d.first_seen))}">${ago(d.first_seen)}</td>
      <td title="${esc(clock(d.last_seen))}">${ago(d.last_seen)}<div class="small">${esc(d.source || '')}</div></td></tr>`).join('')
    || `<tr><td colspan="7" class="empty">${all.length ? 'No device matches.' : 'No devices yet. The router watch fills this list within minutes.'}</td></tr>`;
  $('#more').hidden = rows.length <= limit;
  $('#rows').querySelectorAll('tr[data-id]').forEach(tr => tr.onclick = () => openDevice(tr.dataset.id));
}

const SRC = { sweep: 'nightly sweep', arp: 'router ARP', dhcp: 'DHCP lease', wg: 'WireGuard', scan: 'scan' };
async function openDevice(id) {
  writeHash(id);
  openDrawer('Device', '<p class="small">Loading…</p>');
  let r;
  try { r = await view('scout_devices', id, true); } catch (e) { oops(e, 'device'); openDrawer('Device', `<p class="err">${esc(e.message)}</p>`); return; }
  const d = r.device;
  $('#dtitle').textContent = label({ ...d, cmdb: d.cmdb_name, addr: d.last_addr });
  const open = r.services.filter(s => !s.gone_at), gone = r.services.filter(s => s.gone_at);
  $('#dbody').innerHTML = `
    <dl class="kv">
      <dt>Address</dt><dd class="mono">${esc(d.last_addr || '-')}</dd>
      <dt>${d.wg_key ? 'WireGuard key' : 'MAC'}</dt><dd class="mono">${esc(d.mac || (d.wg_key ? d.wg_key + '…' : '-'))}</dd>
      <dt>Vendor</dt><dd>${esc(d.vendor || '-')}</dd>
      <dt>Name</dt><dd>${esc(d.name || '-')}${d.hostname ? ` · ${esc(d.hostname)}` : ''}</dd>
      <dt>OS</dt><dd>${d.os ? `${esc(d.os)} <span class="small">(${d.os_accuracy}%)</span>` : '-'}</dd>
      <dt>CMDB</dt><dd>${d.entity ? `<a href="/cmdb.html#/cis?ci=${encodeURIComponent(d.entity)}">${esc(d.cmdb_name || d.entity)}</a>` : 'not in the CMDB'}</dd>
      <dt>Seen</dt><dd>${clock(d.first_seen)} → ${clock(d.last_seen)} <span class="small">(${esc(SRC[d.last_source] || d.last_source || '')})</span></dd>
      <dt>Last scan</dt><dd>${d.scanned_at ? clock(d.scanned_at) : 'not scanned yet'}</dd>
    </dl>
    <h4>Open ports</h4>
    ${open.length ? `<div class="tablewrap"><table><thead><tr><th>Port</th><th>Service</th><th>Since</th></tr></thead><tbody>${open.map(s => `<tr><td class="mono">${s.proto}/${s.port}</td><td>${esc([s.service, s.product, s.version].filter(Boolean).join(' '))}${s.extra ? `<div class="small">${esc(s.extra)}</div>` : ''}</td><td>${ago(s.first_seen)}</td></tr>`).join('')}</tbody></table></div>`
      : `<p class="small">${d.scanned_at ? 'None among the ports the Scout checks.' : 'Not scanned yet.'}</p>`}
    ${gone.length ? `<p class="small">Closed since: ${gone.map(s => `${s.proto}/${s.port} ${esc(s.service || '')} (${ago(s.gone_at)})`).join(', ')}</p>` : ''}
    <h4>Addresses</h4>
    <p>${r.addrs.map(a => `<span class="mono">${esc(a.addr)}</span> <span class="small">${ago(a.first_seen)} → ${ago(a.last_seen)} · ${esc(SRC[a.source] || a.source || '')}</span>`).join('<br>')}</p>
    ${r.findings.length ? `<h4>Inbox cases</h4><p>${r.findings.map(f => `<span class="tag">${esc(f.kind)} · ${esc(f.status)}</span> ${esc(short(f.title, 90))} <span class="small">${ago(f.created_at)}</span>`).join('<br>')}</p>` : ''}
    <h4>History</h4>
    ${r.history.length ? `<div class="tablewrap"><table><tbody>${r.history.map(o => `<tr><td class="small" title="${esc(clock(o.at))}">${ago(o.at)}</td><td>${esc(o.field.replace(/_/g, ' '))}</td><td>${o.old ? `<s class="small">${esc(o.old)}</s> → ` : ''}${esc(o.new || '')}</td><td class="small">${esc(SRC[o.source] || o.source)}</td></tr>`).join('')}</tbody></table></div>` : '<p class="small">Nothing yet.</p>'}
    <h4>Scans</h4>
    ${r.scans.length ? `<p>${r.scans.map(s => `<span class="tag ${s.state === 'error' ? 'crit' : ''}">${esc(s.state)}</span> ${esc(s.reason)} · ${esc(s.mode)} <span class="small">${ago(s.finished_at || s.started_at || s.queued_at)}${s.error ? ' · ' + esc(short(s.error, 120)) : ''}</span>`).join('<br>')}</p>` : '<p class="small">None yet.</p>'}`;
}

async function load(fresh) {
  try { data = await view('scout_devices', null, fresh); $('#err').hidden = true; LAB.last = Date.now(); LAB.failed = false; render(); }
  catch (e) { oops(e, 'devices'); $('#err').hidden = false; $('#err').textContent = 'Could not load the devices: ' + e.message; LAB.failed = true; }
}
const wantDevice = readHash();
$('#q').oninput = () => { query = $('#q').value.trim(); limit = 150; writeHash(); render(); };
$('#morebtn').onclick = () => { limit += 300; render(); };
window.addEventListener('hashchange', () => { const d = readHash(); if (data) render(); if (d) openDevice(d); });
load(true).then(() => { if (wantDevice) openDevice(wantDevice); });
setInterval(() => { if (!document.hidden && !$('#drawer').classList.contains('open')) load(); }, 60000);
