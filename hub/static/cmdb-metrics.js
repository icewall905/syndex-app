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

function cmTabGraphs(body, _data, entity) {
  body.innerHTML = `<section class="cm-resource-card">
    <div class="cm-graph-controls">
      <label>Metric <select class="cm-input" data-graph-metric disabled></select></label>
      <label>Time range <select class="cm-input" data-graph-window>
        <option value="1h">Last hour</option><option value="24h">Last day</option><option value="7d">Last week</option>
      </select></label>
      <label data-graph-picker hidden>Series <select class="cm-input"></select></label>
    </div>
    <p role="status" class="cm-muted"></p>
    <div data-graph-plot hidden><strong data-graph-reading></strong><canvas role="img"></canvas></div>
  </section>`;
  const metric = body.querySelector('[data-graph-metric]');
  const windowSelect = body.querySelector('[data-graph-window]');
  const picker = body.querySelector('[data-graph-picker]');
  const seriesSelect = picker.querySelector('select');
  const status = body.querySelector('[role=status]');
  const plot = body.querySelector('[data-graph-plot]');
  const canvas = body.querySelector('canvas');
  const summary = body.querySelector('[data-graph-reading]');
  let request, choices, series, chartWindow;
  const begin = () => {
    request?.abort();
    request = new AbortController();
    picker.hidden = plot.hidden = true;
    return request.signal;
  };
  const paint = () => {
    if (plot.hidden) return;
    const { points, label } = series[seriesSelect.selectedIndex];
    const [time, value] = points.at(-1);
    const unit = choices[metric.selectedIndex].unit;
    summary.textContent = `${label} · ${value.toLocaleString(undefined, { maximumFractionDigits: 2 })}${unit ? ' ' + unit : ''} · ${new Date(time * 1000).toLocaleString()}`;
    canvas.setAttribute('aria-label', label + ' history');
    drawResourceChart(canvas, points, RESOURCE_METRIC_WINDOWS[chartWindow]);
  };
  const observer = new ResizeObserver(paint);
  observer.observe(plot);
  const loadSeries = async () => {
    const signal = begin();
    const window = windowSelect.value;
    status.textContent = 'Loading history…';
    try {
      const rows = await fetchResourceMetrics({ entity, metric: metric.value, window }, { signal });
      if (signal.aborted) return;
      const choice = choices[metric.selectedIndex];
      series = rows.map(row => ({
        points: resourcePoints(row),
        label: RESOURCE_SERIES_LABELS.map(field => row.metric[field]).filter(Boolean).join(' · ') || choice.label,
      })).filter(row => row.points.length);
      status.textContent = series.length ? '' : 'No readings in this range.';
      if (!series.length) return;
      chartWindow = window;
      seriesSelect.replaceChildren(...series.map(({ label }, index) => new Option(label, index)));
      picker.hidden = series.length < 2;
      plot.hidden = false;
      paint();
    } catch (error) {
      if (!signal.aborted) status.textContent = error.message;
    }
  };
  const loadCatalog = async () => {
    const signal = begin();
    const previous = metric.value;
    metric.disabled = true;
    status.textContent = 'Finding recorded metrics…';
    try {
      const result = await fetchResourceData({ entity, window: windowSelect.value }, { signal });
      if (signal.aborted) return;
      choices = result.metrics;
      metric.replaceChildren(...choices.map(choice => new Option(choice.label, choice.key)));
      if (!choices.length) {
        status.textContent = result.mapped ? 'No metrics recorded in this range.' : 'No resource probe is linked to this host.';
        return;
      }
      if (choices.some(choice => choice.key === previous)) metric.value = previous;
      metric.disabled = false;
      void loadSeries();
    } catch (error) {
      if (!signal.aborted) status.textContent = error.message;
    }
  };
  metric.onchange = loadSeries;
  seriesSelect.onchange = paint;
  windowSelect.onchange = loadCatalog;
  void loadCatalog();
  CM.insp.metricsCleanup = () => { request?.abort(); observer.disconnect(); };
}
