'use strict';

const CM_RESOURCE_CARDS = [
  { id: 'cpu', title: 'CPU', unit: '%' },
  { id: 'memory', title: 'Memory', unit: '%' },
  { id: 'filesystem', title: 'Disk usage', unit: '%', label: 'mount', preferred: '/' },
  { id: 'temperature', title: 'Temperatures', unit: ' °C', label: 'label' },
  { id: 'gpu-utilization', title: 'GPU utilization', unit: '%', label: 'device', optional: true },
  { id: 'gpu-vram', title: 'GPU memory used', unit: ' GiB', label: 'device', optional: true },
  { id: 'gpu-temperature', title: 'GPU temperature', unit: ' °C', label: 'device', optional: true },
  { id: 'gpu-power', title: 'GPU power', unit: ' W', label: 'device', optional: true },
  { id: 'pve-storage', title: 'Proxmox storage', unit: '%', label: 'storage', optional: true },
];

function cmMountResourceMetrics(body, data, agent) {
  const health = data.health_checks?.checks?.find(check => check.name === 'resource-metrics');
  body.innerHTML = `<section class="cm-metric-intro">
    <div><h3>Resource metrics</h3>${health ? cmState(health.state || health.status, CM_HEALTH_LABEL[health.state || health.status] || 'Pending') : ''}</div>
    <label>Time range <select class="cm-input" data-resource-window>
      <option value="1h">Last hour</option><option value="24h">Last day</option><option value="7d">Last week</option>
    </select></label>
    <a class="cm-link" href="/metrics.html?agent=${encodeURIComponent(agent)}">All metrics</a>
  </section><div class="cm-resource-grid"></div>`;
  const windowSelect = body.querySelector('[data-resource-window]');
  const grid = body.querySelector('.cm-resource-grid');
  const paint = new Map();
  let requests;
  const observer = new ResizeObserver(() => paint.forEach(draw => draw()));
  observer.observe(grid);
  const load = async () => {
    requests?.abort();
    requests = new AbortController();
    const { signal } = requests;
    const window = windowSelect.value;
    paint.clear();
    grid.innerHTML = CM_RESOURCE_CARDS.map(({ id, title }) => `<section class="cm-resource-card" data-metric="${id}">
      <h3>${title}</h3><div class="cm-muted" role="status">Loading…</div>
    </section>`).join('');
    await Promise.all(CM_RESOURCE_CARDS.map(async spec => {
      const card = grid.querySelector(`[data-metric="${spec.id}"]`);
      try {
        const rows = await fetchResourceMetrics({ agent, metric: spec.id, window }, { signal });
        if (signal.aborted || !body.isConnected) return;
        const series = rows.map(row => ({ labels: row.metric, points: resourcePoints(row) })).filter(row => row.points.length);
        if (!series.length) {
          if (spec.optional) card.remove();
          else card.querySelector('[role=status]').textContent = 'No readings in this range.';
          return;
        }
        card.innerHTML = `<div class="cm-resource-head"><h3>${spec.title}</h3><strong data-resource-value></strong></div>
          <label data-resource-picker hidden>Series <select class="cm-input" aria-label="${spec.title} series"></select></label>
          <canvas role="img"></canvas><div class="cm-muted" data-resource-at></div>`;
        const select = card.querySelector('select');
        const canvas = card.querySelector('canvas');
        const value = card.querySelector('[data-resource-value]');
        const latestAt = card.querySelector('[data-resource-at]');
        const seriesLabel = row => [row.labels.chip || row.labels.name, row.labels[spec.label]].filter(Boolean).join(' · ') || spec.title;
        select.replaceChildren(...series.map((row, i) => new Option(seriesLabel(row), i)));
        select.selectedIndex = Math.max(0, series.findIndex(row => row.labels[spec.label] === spec.preferred));
        card.querySelector('[data-resource-picker]').hidden = series.length < 2;
        const draw = () => {
          const row = series[select.selectedIndex];
          const [time, reading] = row.points[row.points.length - 1];
          value.textContent = reading.toLocaleString(undefined, { maximumFractionDigits: 1 }) + spec.unit;
          latestAt.textContent = [row.labels.vendor && seriesLabel(row), new Date(time * 1000).toLocaleString()].filter(Boolean).join(' · ');
          canvas.setAttribute('aria-label', seriesLabel(row) + ' history');
          drawResourceChart(canvas, row.points, RESOURCE_METRIC_WINDOWS[window], 140);
        };
        select.addEventListener('change', draw);
        paint.set(spec.id, draw);
        draw();
      } catch (error) {
        if (!signal.aborted && body.isConnected) {
          card.innerHTML = '';
          card.textContent = spec.title + ': ' + error.message;
        }
      }
    }));
  };
  windowSelect.addEventListener('change', load);
  load();
  return () => {
    requests?.abort();
    observer.disconnect();
    paint.clear();
  };
}
