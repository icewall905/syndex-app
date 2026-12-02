'use strict';

const RESOURCE_METRIC_WINDOWS = { '1h': [3600, 60], '24h': [86400, 300], '7d': [604800, 1800] };

function resourcePoints(series) {
  return series.values.map(([time, value]) => [time, Number(value)])
    .filter(([, value]) => Number.isFinite(value));
}

async function fetchResourceMetrics(params, options) {
  const response = await fetch('/api/metrics?' + new URLSearchParams(params), options);
  const result = await response.json();
  if (!response.ok || result.status !== 'success') {
    throw new Error(result.error || 'Metrics are unavailable.');
  }
  return result.data.result;
}

function drawResourceChart(canvas, points, [seconds, step], height = 240) {
  const width = Math.max(100, canvas.clientWidth);
  const pixelRatio = window.devicePixelRatio || 1;
  canvas.width = width * pixelRatio;
  canvas.height = height * pixelRatio;
  canvas.style.height = height + 'px';
  const ctx = canvas.getContext('2d');
  ctx.scale(pixelRatio, pixelRatio);
  const end = Math.floor(Date.now() / 1000 / step) * step;
  const start = end - seconds;
  const low = Math.min(0, ...points.map(point => point[1]));
  const high = Math.max(low + 1, ...points.map(point => point[1]));
  const x = t => 55 + (t - start) / seconds * (width - 72);
  const y = v => 12 + (high - v) / (high - low) * (height - 43);
  ctx.strokeStyle = ctx.fillStyle = getComputedStyle(document.body).color;
  ctx.font = '12px system-ui';
  for (let i = 0; i <= 4; i++) {
    const value = low + (high - low) * i / 4;
    ctx.globalAlpha = 0.22;
    ctx.beginPath();
    ctx.moveTo(55, y(value));
    ctx.lineTo(width - 17, y(value));
    ctx.stroke();
    ctx.globalAlpha = 0.75;
    ctx.fillText(value.toLocaleString(undefined, { maximumFractionDigits: 1 }), 0, y(value) + 4, 50);
  }
  ctx.globalAlpha = 1;
  ctx.strokeStyle = ctx.fillStyle = '#527ee8';
  ctx.lineWidth = 2;
  let previous;
  ctx.beginPath();
  for (const [time, value] of points) {
    if (previous != null && time - previous <= step * 1.5) ctx.lineTo(x(time), y(value));
    else ctx.moveTo(x(time), y(value));
    previous = time;
  }
  ctx.stroke();
  for (const [time, value] of points) ctx.fillRect(x(time) - 1, y(value) - 1, 2, 2);
}
