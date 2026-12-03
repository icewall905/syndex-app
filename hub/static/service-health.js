shell('health');
bootAgents();

async function loadHealth() {
  const summary = $('#health-summary');
  try {
    const data = await view('cmdb_operations', '', true);
    const checks = Object.entries(data.entities).filter(([, details]) => details.port);
    $('#health-rows').innerHTML = checks.map(([entity, details]) => {
      const latest = data.health[entity];
      const stale = latest && Date.now() - new Date(latest.checked_at) > 15 * 60_000;
      const status = stale ? 'Stale' : latest?.status || 'Awaiting first check';
      const hint = entity.split(':').at(-1);
      const link = '/inventory.html?q=' + encodeURIComponent(details.name || hint);
      return `<tr><td><a href="${esc(link)}">${esc(details.name || entity)}</a></td>
        <td>${esc(details.target)}:${esc(details.port)}</td><td>${esc(status)}</td>
        <td>${esc(clock(latest?.checked_at))}</td></tr>`;
    }).join('');
    $('#health-table').hidden = checks.length === 0;
    summary.textContent = checks.length ? `${num(checks.length)} configured checks`
      : 'No checks configured. Edit a server or service in Inventory to add a TCP check.';
  } catch (error) {
    summary.textContent = 'Could not load health checks. ' + error.message;
  }
}
loadHealth();
setInterval(() => { if (!document.hidden) loadHealth(); }, 30_000);
