'use strict';

const agentSelect = document.getElementById('metric-agent');
const metricSelect = document.getElementById('metric-name');
const windowSelect = document.getElementById('metric-window');
const seriesSelect = document.getElementById('metric-series');
const statusText = document.getElementById('metric-status');
const plot = document.getElementById('metric-plot');
const canvas = document.getElementById('metric-canvas');
let series = [];
let requested = 0;
let plotWindow = '1h';

function seriesName(item) {
  const fields = ['mount', 'storage', 'label', 'device', 'interface', 'name', 'vmid', 'cluster', 'resource', 'state', 'job', 'target', 'pool', 'health'];
  const labels = fields.map(key => item.metric[key]).filter(Boolean);
  return labels.join(' · ') || metricSelect.selectedOptions[0].textContent;
}

function drawMetric() {
  const item = series[Number(seriesSelect.value)];
  if (plot.hidden || !item) return;
  const points = resourcePoints(item);
  const summary = document.getElementById('metric-latest');
  if (!points.length) {
    summary.textContent = 'No numeric samples.';
    canvas.hidden = true;
    return;
  }
  canvas.hidden = false;
  const label = seriesName(item);
  const last = points[points.length - 1];
  summary.textContent = `${label} · ${last[1].toLocaleString(undefined, { maximumFractionDigits: 2 })} · ${new Date(last[0] * 1000).toLocaleString()}`;
  canvas.setAttribute('aria-label', label + ' history');
  drawResourceChart(canvas, points, RESOURCE_METRIC_WINDOWS[plotWindow]);
}

async function refreshMetrics() {
  const run = ++requested;
  const agent = agentSelect.value;
  plot.hidden = true;
  if (!agent) return;
  statusText.textContent = 'Loading history…';
  try {
    const window = windowSelect.value;
    const result = await fetchResourceMetrics({ agent, metric: metricSelect.value, window });
    if (run !== requested) return;
    series = result;
    plotWindow = window;
    seriesSelect.replaceChildren(...series.map((item, index) => new Option(seriesName(item), index)));
    statusText.textContent = series.length ? '' : 'No samples in this range.';
    plot.hidden = !series.length;
    drawMetric();
  } catch (error) {
    if (run === requested) statusText.textContent = error.message;
  }
}

async function loadMetricAgents() {
  try {
    const agents = await fetchResourceMetrics({ metric: 'agents' });
    agents.sort((a, b) => a.metric.agent.localeCompare(b.metric.agent));
    const selected = agentSelect.value || new URLSearchParams(location.search).get('agent');
    agentSelect.replaceChildren(...agents.map(item => {
      const agent = item.metric.agent;
      return new Option(item.value[1] === '1' ? agent : agent + ' (stale)', agent, false, agent === selected);
    }));
    if (agents.length) await refreshMetrics();
    else statusText.textContent = 'No Reporting Clients enrolled.';
  } catch (error) {
    statusText.textContent = error.message;
  }
}

document.getElementById('metric-form').addEventListener('submit', event => {
  event.preventDefault();
  loadMetricAgents();
});
[agentSelect, metricSelect, windowSelect].forEach(select => select.addEventListener('change', refreshMetrics));
seriesSelect.addEventListener('change', drawMetric);
window.addEventListener('resize', drawMetric);
shell('metrics');
bootAgents();
loadMetricAgents();
