package dk.tdgs.agents.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.QueryStats
import androidx.compose.material.icons.outlined.SensorsOff
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dk.tdgs.agents.data.METRIC_CHOICES
import dk.tdgs.agents.data.METRIC_WINDOWS
import dk.tdgs.agents.data.MetricChoice
import dk.tdgs.agents.data.MetricSeries
import dk.tdgs.agents.data.fmtMetric
import dk.tdgs.agents.data.niceTicks
import dk.tdgs.agents.data.parseHostMetricCatalog
import dk.tdgs.agents.data.parseMetricAgents
import dk.tdgs.agents.data.parseMetricSeries
import java.net.URLEncoder
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import kotlin.math.abs

// Resource metrics (hub/static/metrics.html, metrics.js, resource-chart.js): host picker, metric, window, one chart per series.

@Composable
fun MetricsScreen(vm: AppVm, modifier: Modifier = Modifier) {
    var rev by remember { mutableIntStateOf(0) }
    val agents = parLoad("metric-agents", rev) { parseMetricAgents(vm.api.metrics("metric=agents")) }
    var picked by rememberSaveable { mutableStateOf<String?>(null) }
    var metric by rememberSaveable { mutableStateOf("cpu") }
    var window by rememberSaveable { mutableStateOf("1h") }
    var shown by remember { mutableIntStateOf(12) }
    val list = agents.data
    val agent = picked?.takeIf { p -> list?.any { it.name == p } == true } ?: list?.firstOrNull { it.live }?.name ?: list?.firstOrNull()?.name
    val choice = METRIC_CHOICES.firstOrNull { it.key == metric } ?: METRIC_CHOICES.first()
    val series = parLoad(Triple(agent, metric, window), rev) {
        if (agent == null) emptyList() else {
            val q = "agent=${URLEncoder.encode(agent, "UTF-8")}&metric=${URLEncoder.encode(metric, "UTF-8")}&window=$window"
            parseMetricSeries(vm.api.metrics(q), choice.label)
        }
    }

    RefreshList(modifier, refreshing = agents.loading || series.loading, onRefresh = { rev++ }, empty = list == null, error = agents.error) {
        if (list == null) return@RefreshList
        if (list.isEmpty()) {
            item(key = "none") { EmptyState(Icons.Outlined.SensorsOff, "No resource probes enrolled", "Enrol a probe on a host to see its CPU, memory and disks here.") }
            return@RefreshList
        }
        item(key = "hosts") {
            Column {
                Overline("Host", modifier = Modifier.padding(bottom = Space.xs))
                ParChips(list.map { Triple(it.name, if (it.live) it.name else "${it.name} (stale)", null) }, agent ?: "") { picked = it; shown = 12 }
            }
        }
        item(key = "metric") {
            Column {
                Overline("Metric", modifier = Modifier.padding(bottom = Space.xs))
                ParChips(METRIC_CHOICES.map { Triple(it.key, it.label, null) }, metric) { metric = it; shown = 12 }
            }
        }
        item(key = "window") { MetricWindowPicker(window) { window = it } }
        if (series.loading && series.data.isNullOrEmpty()) item(key = "load") { LinearProgressIndicator(Modifier.fillMaxWidth()) }
        series.error?.let { e -> item(key = "err") { ErrorState(e) { rev++ } } }
        val s = series.data.orEmpty().filter { it.points.isNotEmpty() }
        if (!series.loading && series.error == null && s.isEmpty()) item(key = "empty") {
            EmptyState(Icons.Outlined.QueryStats, "No samples in this range", "${choice.label} has no data for $agent in the ${window} window.")
        }
        itemsIndexed(s.take(shown), key = { i, x -> "s$i:${x.name}" }) { i, x -> MetricCard(x, choice, window, LocalHub.current.series("--s${i % 8 + 1}")) }
        if (s.size > shown) item(key = "more") { OutlinedButton(onClick = { shown += 24 }, modifier = Modifier.fillMaxWidth()) { Text("Show ${s.size - shown} more series") } }
    }
}

@Composable
private fun MetricWindowPicker(window: String, onPick: (String) -> Unit) {
    SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
        val windows = listOf("1h" to "Last hour", "24h" to "Last day", "7d" to "Last week")
        windows.forEachIndexed { index, (key, label) ->
            SegmentedButton(selected = window == key, onClick = { onPick(key) },
                shape = SegmentedButtonDefaults.itemShape(index, windows.size), label = { Text(label) })
        }
    }
}

@Composable
internal fun hostGraphItems(vm: AppVm, entity: String, revision: Int, reload: () -> Unit): LazyListScope.() -> Unit {
    var window by rememberSaveable(entity) { mutableStateOf("1h") }
    var selected by rememberSaveable(entity) { mutableStateOf("") }
    val query = "entity=${URLEncoder.encode(entity, "UTF-8")}&window=$window"
    val catalog = parLoad(query, revision) { parseHostMetricCatalog(vm.api.metrics(query)) }
    val choices = catalog.data?.choices.orEmpty()
    val choice = choices.firstOrNull { it.key == selected } ?: choices.firstOrNull()
    val series = parLoad(query to choice?.key, revision) {
        if (choice == null) emptyList() else {
            val metric = URLEncoder.encode(choice.key, "UTF-8")
            parseMetricSeries(vm.api.metrics("$query&metric=$metric"), choice.label).filter { it.points.isNotEmpty() }
        }
    }
    var shown by remember(choice, window) { mutableIntStateOf(12) }
    return {
        item(key = "graph-window") { MetricWindowPicker(window) { window = it } }
        if (choice != null) item(key = "graph-metric") {
            var expanded by remember { mutableStateOf(false) }
            Box {
                OutlinedButton(onClick = { expanded = true }, modifier = Modifier.fillMaxWidth()) {
                    Text("Metric · ${choice.label}")
                }
                DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                    choices.forEach { option ->
                        DropdownMenuItem(text = { Text(option.label) }, onClick = {
                            selected = option.key
                            expanded = false
                        })
                    }
                }
            }
        }
        val error = catalog.error ?: series.error
        val rows = series.data.orEmpty()
        if (error != null) item(key = "graph-error") { ErrorState(error, onRetry = reload) }
        else if (catalog.loading || series.loading) item(key = "graph-load") {
            LinearProgressIndicator(Modifier.fillMaxWidth())
        }
        else if (rows.isEmpty()) item(key = "graph-empty") {
            val message = if (catalog.data?.mapped == false) "No resource probe is linked to this host."
                else "No readings in this range."
            EmptyState(Icons.Outlined.QueryStats, message)
        }
        if (choice != null) {
            itemsIndexed(rows.take(shown), key = { index, row -> "graph:${choice.key}:$index:${row.name}" }) { index, row ->
                MetricCard(row, choice, window, LocalHub.current.series("--s${index % 8 + 1}"))
            }
            if (rows.size > shown) item(key = "graph-more") {
                OutlinedButton(onClick = { shown += 24 }) { Text("Show ${rows.size - shown} more series") }
            }
        }
    }
}

private val timeFmt = DateTimeFormatter.ofPattern("HH:mm")
private val dayFmt = DateTimeFormatter.ofPattern("EEE HH:mm")
private fun axisTime(sec: Long, window: String): String =
    (if (window == "7d") dayFmt else timeFmt).format(Instant.ofEpochSecond(sec).atZone(ZoneId.systemDefault()))

private fun withUnit(v: Double, c: MetricChoice) = fmtMetric(v) + if (c.unit.isNotBlank() && '=' !in c.unit) " ${c.unit}" else ""

@Composable
private fun MetricCard(s: MetricSeries, c: MetricChoice, window: String, color: Color) {
    var sel by remember(s) { mutableStateOf<Pair<Long, Double>?>(null) }
    val shown = sel ?: s.latest
    SyndexCard {
        Row(verticalAlignment = Alignment.Top) {
            Column(Modifier.weight(1f)) {
                Text(s.name, style = MaterialTheme.typography.titleSmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
                Text(if (sel != null) "at ${axisTime(sel!!.first, window)}" else "latest · ${axisTime(s.latest!!.first, window)}",
                    style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Spacer(Modifier.width(Space.m))
            Text(shown?.let { withUnit(it.second, c) } ?: "–", style = MaterialTheme.typography.headlineSmall, color = color)
        }
        if (c.unit.contains('=')) Text(c.unit, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(Space.m))
        LineChart(s.points, METRIC_WINDOWS.getValue(window), window, color) { sel = it }
    }
}

/**
 * Smooth line + soft area over the whole window (like drawResourceChart: zero-based axis, gaps longer than 1.5 steps
 * break the line). Drag across it to read a value; [onPick] gets the nearest sample, or null when the finger lifts.
 */
@Composable
private fun LineChart(points: List<Pair<Long, Double>>, win: Pair<Long, Long>, window: String, color: Color, onPick: (Pair<Long, Double>?) -> Unit) {
    val measurer = rememberTextMeasurer()
    val label = MaterialTheme.typography.labelSmall.copy(color = MaterialTheme.colorScheme.onSurfaceVariant)
    val grid = MaterialTheme.colorScheme.outlineVariant
    val surface = MaterialTheme.colorScheme.surfaceContainerLow
    var touchX by remember(points) { mutableStateOf<Float?>(null) }
    val (seconds, step) = win
    val end = (points.lastOrNull()?.first ?: (System.currentTimeMillis() / 1000)).let { maxOf(it, System.currentTimeMillis() / 1000 / step * step) }
    val start = end - seconds
    val lo0 = minOf(0.0, points.minOf { it.second })
    val hi0 = maxOf(lo0 + 1, points.maxOf { it.second })
    val ticks = niceTicks(lo0, hi0, 4)
    val lo = ticks.first(); val hi = ticks.last()
    val tickLabels = ticks.map { measurer.measure(fmtMetric(it), label) }
    val left = (tickLabels.maxOf { it.size.width }).toFloat()

    fun nearest(x: Float, w: Float, pad: Float): Pair<Long, Double>? {
        val t = start + ((x - pad) / (w - pad)).coerceIn(0f, 1f) * seconds
        return points.minByOrNull { abs(it.first - t) }
    }

    Canvas(
        Modifier.fillMaxWidth().height(190.dp)
            .pointerInput(points) {
                detectHorizontalDragGestures(
                    onDragStart = { touchX = it.x; onPick(nearest(it.x, size.width.toFloat(), left + 8.dp.toPx())) },
                    onDragEnd = { touchX = null; onPick(null) }, onDragCancel = { touchX = null; onPick(null) },
                ) { ch, _ -> touchX = ch.position.x; onPick(nearest(ch.position.x, size.width.toFloat(), left + 8.dp.toPx())) }
            },
    ) {
        val pad = left + 8.dp.toPx()
        val bottom = size.height - 20.dp.toPx()
        val top = 6.dp.toPx()
        val x = { t: Long -> pad + (t - start).toFloat() / seconds * (size.width - pad) }
        val y = { v: Double -> (top + (hi - v) / (hi - lo) * (bottom - top)).toFloat() }
        // grid + value labels
        ticks.forEachIndexed { i, v ->
            val yy = y(v)
            drawLine(grid, Offset(pad, yy), Offset(size.width, yy), 1.dp.toPx(), pathEffect = if (v == lo) null else PathEffect.dashPathEffect(floatArrayOf(6f, 6f)))
            val l = tickLabels[i]
            drawText(l, topLeft = Offset(left - l.size.width, yy - l.size.height / 2f))
        }
        // time labels
        listOf(start, start + seconds / 2, end).forEachIndexed { i, t ->
            val l = measurer.measure(axisTime(t, window), label)
            val xx = when (i) { 0 -> pad; 2 -> size.width - l.size.width; else -> x(t) - l.size.width / 2f }
            drawText(l, topLeft = Offset(xx, bottom + 4.dp.toPx()))
        }
        // segments split at gaps
        val segs = mutableListOf<MutableList<Pair<Long, Double>>>()
        var prev: Long? = null
        points.forEach { p -> if (prev == null || p.first - prev!! > step * 1.5) segs.add(mutableListOf()); segs.last().add(p); prev = p.first }
        val base = y(maxOf(lo, minOf(0.0, hi)))
        segs.forEach { seg ->
            val line = Path()
            seg.forEachIndexed { i, p ->
                val px = x(p.first); val py = y(p.second)
                if (i == 0) line.moveTo(px, py) else {
                    val q = seg[i - 1]; val qx = x(q.first); val qy = y(q.second); val mx = (qx + px) / 2
                    line.cubicTo(mx, qy, mx, py, px, py)
                }
            }
            if (seg.size > 1) {
                val area = Path().apply { addPath(line); lineTo(x(seg.last().first), base); lineTo(x(seg.first().first), base); close() }
                drawPath(area, Brush.verticalGradient(listOf(color.copy(alpha = 0.28f), color.copy(alpha = 0.02f)), startY = top, endY = base))
                drawPath(line, color, style = Stroke(2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round))
            } else drawCircle(color, 2.dp.toPx(), Offset(x(seg[0].first), y(seg[0].second)))
        }
        // latest point, or the picked one
        val mark = touchX?.let { nearest(it, size.width, pad) } ?: points.last()
        val mx = x(mark.first); val my = y(mark.second)
        if (touchX != null) drawLine(grid, Offset(mx, top), Offset(mx, bottom), 1.dp.toPx())
        drawCircle(color.copy(alpha = 0.25f), 7.dp.toPx(), Offset(mx, my))
        drawCircle(surface, 4.dp.toPx(), Offset(mx, my))
        drawCircle(color, 3.dp.toPx(), Offset(mx, my))
    }
}
