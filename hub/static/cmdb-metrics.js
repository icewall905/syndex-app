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

function cmTabGraphs(body, data, entity) {
  body.innerHTML = `<section class="cm-resource-card">
    <div class="cm-graph-controls">
      <label>Metric <select class="cm-input" data-graph-metric disabled></select></label>
      <label>Time range <select class="cm-input" data-graph-window>
        <option value="1h">Last hour</option><option value="24h">Last day</option><option value="7d">Last week</option>
        <option value="30d">Last 30 days</option><option value="custom">Custom range</option>
      </select></label>
    </div>
    <form class="cm-graph-controls" data-graph-custom hidden>
      <label>From <input class="cm-input" required type="datetime-local" name="start"></label>
      <label>To <input class="cm-input" required type="datetime-local" name="end"></label>
      <div class="cm-btns"><button class="btn sm" type="submit">Apply range</button></div>
    </form>
    <div class="cm-btns"><button class="btn sm" data-graph-zoom disabled>Zoom in</button>
      <button class="btn sm" data-graph-refresh>Refresh</button></div>
    <p role="status" class="cm-muted"></p><div data-graph-freshness class="cm-muted"></div>
  </section><div class="cm-resource-grid"></div><section data-graph-events hidden></section>`;
  const metric = body.querySelector('[data-graph-metric]');
  const windowSelect = body.querySelector('[data-graph-window]');
  const custom = body.querySelector('[data-graph-custom]');
  const zoom = body.querySelector('[data-graph-zoom]');
  const status = body.querySelector('[role=status]');
  const grid = body.querySelector('.cm-resource-grid');
  const freshness = body.querySelector('[data-graph-freshness]');
  const eventsBox = body.querySelector('[data-graph-events]');
  const stored = 'syndex-host-graph-pins:' + entity;
  let pins = [];
  try { pins = JSON.parse(localStorage.getItem(stored) || '[]'); } catch {}
  let requests, charts, choices = [], context, range, timeline = [];
  let applied = { window: '1h' };
  let anchor;
  const draws = new Map();
  const observer = new ResizeObserver(() => draws.forEach(draw => draw()));
  observer.observe(grid);
  const localTime = sec => {
    const date = new Date(sec * 1000);
    return new Date(date - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  };
  const setCustom = (start, end) => {
    windowSelect.value = 'custom';
    custom.hidden = false;
    custom.elements.start.value = localTime(start);
    custom.elements.end.value = localTime(end);
    applied = { start, end };
    void load();
  };
  const formatTime = time => new Date(time * 1000).toLocaleString();
  const eventTime = value => Date.parse(value) / 1000;
  const detailEvents = [
    ...(data.incidents || []).map(row => ({
      at: eventTime(row.opened_at), label: row.title || row.ticket, ticket: row.ticket,
    })),
    ...(data.history || []).filter(row => /deploy|restart|reboot|backup|alert|^health$/i.test(row.kind || '')).map(row => ({
      at: eventTime(row.at), label: row.evidence?.title || [row.evidence?.check || row.kind, row.evidence?.status].filter(Boolean).join(' · '),
    })),
  ];
  const drawEvents = () => {
    if (!range) return;
    timeline = [...detailEvents, ...(context?.events || [])].filter(event => event.at >= range.start && event.at <= range.end)
      .sort((a, b) => b.at - a.at);
    eventsBox.hidden = !timeline.length;
    eventsBox.replaceChildren();
    if (!timeline.length) return;
    const heading = document.createElement('h3');
    heading.textContent = 'Events in this range';
    eventsBox.append(heading);
    const list = document.createElement('ul');
    for (const event of timeline) {
      const row = document.createElement('li');
      const text = event.ticket ? document.createElement('a') : document.createElement('span');
      text.textContent = event.label;
      if (event.ticket) text.href = cmHref('incident', { t: event.ticket });
      const around = document.createElement('button');
      around.className = 'btn sm ghost';
      around.textContent = 'Zoom to event';
      around.onclick = () => {
        const end = Math.min(Math.floor(Date.now() / 1000), Math.floor(event.at) + 1800);
        setCustom(Math.max(Math.floor(Date.now() / 1000) - 30 * 86400, end - 3600), end);
      };
      row.append(formatTime(event.at) + ' · ', text, ' ', around);
      list.append(row);
    }
    eventsBox.append(list);
    draws.forEach(draw => draw());
  };
  const paintContext = () => {
    const sources = [...new Map((context?.sources || []).map(source => [source.name, source])).values()];
    freshness.textContent = sources.map(source => {
      const stale = Date.now() / 1000 - source.sampledAt > 180;
      return `${source.name} ${stale ? '(stale)' : ''} · last probe sample ${formatTime(source.sampledAt)}`;
    }).join(' | ') || 'Probe freshness is unavailable.';
    drawEvents();
  };
  const loadCharts = async () => {
    charts?.abort();
    charts = new AbortController();
    const { signal } = charts;
    draws.clear();
    grid.replaceChildren();
    if (!choices.length) return;
    const availablePins = pins.filter(pin => choices.some(choice => choice.key === pin.key));
    const defaults = choices.filter(choice => !availablePins.some(pin => pin.key === choice.key));
    const selection = metric.value ? [{ key: metric.value }] : [...availablePins, ...defaults.slice(0, Math.max(0, 4 - availablePins.length))];
    await Promise.all(selection.map(async (entry, index) => {
      const spec = choices.find(choice => choice.key === entry.key);
      if (!spec) return;
      const card = document.createElement('section');
      card.className = 'cm-resource-card';
      card.innerHTML = '<div class="cm-resource-head"><h3></h3><button type="button" class="btn sm ghost" data-pin hidden></button></div><p role="status" class="cm-muted">Loading history…</p><label data-series-picker hidden>Series <select class="cm-input"></select></label><div data-plot hidden><strong></strong><canvas role="img"></canvas><div class="cm-muted" data-span></div></div>';
      card.querySelector('h3').textContent = spec.label;
      grid.append(card);
      const msg = card.querySelector('[role=status]');
      try {
        const result = await fetchResourceData({ entity, ...applied, anchor, metric: spec.key }, { signal });
        if (signal.aborted) return;
        const bounds = result.range;
        const rows = result.data.result.map(row => ({
          key: JSON.stringify(Object.entries(row.metric).filter(([field]) => field !== '__name__' && !(row.metric.graph_stitched && field === 'agent')).sort()),
          label: ['agent', ...RESOURCE_SERIES_LABELS].map(field => row.metric[field]).filter(Boolean).join(' · ') || spec.label,
          points: resourcePoints(row),
          lows: resourcePoints({ values: row.min_values || [] }),
          highs: resourcePoints({ values: row.max_values || [] }),
        })).filter(row => row.points.length);
        msg.textContent = rows.length ? '' : 'No readings in this range.';
        if (!rows.length) return;
        const plot = card.querySelector('[data-plot]');
        const picker = card.querySelector('select');
        const pin = card.querySelector('[data-pin]');
        const canvas = card.querySelector('canvas');
        picker.replaceChildren(...rows.map((row, i) => new Option(row.label, i)));
        const pinnedIndex = rows.findIndex(row => row.key === entry.series);
        if (entry.series && pinnedIndex < 0) msg.textContent = 'The pinned series has no readings in this range.';
        picker.selectedIndex = Math.max(0, pinnedIndex);
        card.querySelector('[data-series-picker]').hidden = rows.length < 2;
        plot.hidden = pin.hidden = false;
        const pinIndex = row => pins.findIndex(p => p.key === spec.key && p.series === row.key);
        const draw = () => {
          const row = rows[picker.selectedIndex];
          const [time, value] = row.points.at(-1);
          pin.textContent = pinIndex(row) < 0 ? 'Pin series' : 'Unpin series';
          plot.querySelector('strong').textContent = `${row.label} · ${value.toLocaleString(undefined, { maximumFractionDigits: 2 })} ${spec.unit}`;
          plot.querySelector('[data-span]').textContent = 'Last plotted ' + formatTime(time) + (row.lows.length ? ' · Average with min/max' : '');
          canvas.setAttribute('aria-label', row.label + ' history');
          drawResourceChart(canvas, row.points, [bounds.end - bounds.start, bounds.step], 200, { end: bounds.end, lows: row.lows, highs: row.highs, events: timeline });
        };
        pin.onclick = () => {
          const row = rows[picker.selectedIndex];
          const i = pinIndex(row);
          if (i < 0 && pins.length >= 8) { msg.textContent = 'Unpin a series before adding another.'; return; }
          if (i < 0) pins.push({ key: spec.key, series: row.key });
          else pins.splice(i, 1);
          try { localStorage.setItem(stored, JSON.stringify(pins)); } catch {}
          if (!metric.value) void loadCharts();
          else draw();
        };
        picker.onchange = draw;
        draws.set(index, draw);
        draw();
      } catch (error) {
        if (!signal.aborted) msg.textContent = error.message;
      }
    }));
  };
  async function load() {
    requests?.abort();
    charts?.abort();
    requests = new AbortController();
    const { signal } = requests;
    const previous = metric.value;
    context = range = null;
    timeline = [];
    metric.disabled = zoom.disabled = true;
    eventsBox.hidden = true;
    freshness.textContent = '';
    draws.clear();
    grid.replaceChildren();
    status.textContent = 'Finding recorded metrics…';
    anchor = Math.floor(Date.now() / 1000);
    const params = { entity, ...applied, anchor };
    fetchResourceData({ ...params, metric: 'context' }, { signal }).then(result => {
      if (signal.aborted) return;
      context = result;
      range = context.range;
      zoom.disabled = range.end - range.start <= 600;
      paintContext();
    }).catch(error => { if (!signal.aborted) freshness.textContent = error.message; });
    try {
      const result = await fetchResourceData(params, { signal });
      if (signal.aborted) return;
      choices = result.metrics;
      metric.replaceChildren(new Option('Overview', ''), ...choices.map(choice => new Option(choice.label, choice.key)));
      if (choices.some(choice => choice.key === previous)) metric.value = previous;
      status.textContent = choices.length ? '' : result.mapped ? 'No metrics recorded in this range.' : 'No resource probe is linked to this host.';
      metric.disabled = !choices.length;
      void loadCharts();
    } catch (error) {
      if (!signal.aborted) status.textContent = error.message;
    }
  }
  metric.onchange = loadCharts;
  windowSelect.onchange = () => {
    custom.hidden = windowSelect.value !== 'custom';
    if (!custom.hidden) {
      if (range) {
        custom.elements.start.value = localTime(range.start);
        custom.elements.end.value = localTime(range.end);
      }
      return;
    }
    applied = { window: windowSelect.value };
    void load();
  };
  custom.onsubmit = event => {
    event.preventDefault();
    applied = { start: Math.floor(new Date(custom.elements.start.value).getTime() / 1000),
      end: Math.floor(new Date(custom.elements.end.value).getTime() / 1000) };
    void load();
  };
  zoom.onclick = () => {
    const quarter = Math.floor((range.end - range.start) / 4);
    setCustom(range.start + quarter, range.end - quarter);
  };
  body.querySelector('[data-graph-refresh]').onclick = load;
  void load();
  CM.insp.metricsCleanup = () => { requests?.abort(); charts?.abort(); observer.disconnect(); draws.clear(); };
}
