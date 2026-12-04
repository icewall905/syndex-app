package dk.tdgs.agents.data

import org.json.JSONObject
import java.util.Locale
import kotlin.math.abs
import kotlin.math.ceil
import kotlin.math.floor
import kotlin.math.log10
import kotlin.math.pow

// Resource metrics: GET /api/metrics (a Prometheus query or query_range answer), as drawn by
// hub/static/metrics.js + resource-chart.js.

data class MetricChoice(val key: String, val label: String, val unit: String, val group: String)

/** The metric picker of metrics.html (METRIC_CHARTS in server.py). */
val METRIC_CHOICES = listOf(
    MetricChoice("cpu", "CPU", "%", "Host"), MetricChoice("memory", "Memory", "%", "Host"),
    MetricChoice("filesystem", "Filesystems", "%", "Host"), MetricChoice("temperature", "Temperature", "°C", "Host"),
    MetricChoice("disk-health", "SMART health", "1 = passed", "Host"), MetricChoice("network", "Network receive", "B/s", "Host"),
    MetricChoice("gpu-utilization", "GPU utilization", "%", "GPU"), MetricChoice("gpu-vram", "GPU memory", "GiB", "GPU"),
    MetricChoice("gpu-temperature", "GPU temperature", "°C", "GPU"), MetricChoice("gpu-power", "GPU power", "W", "GPU"),
    MetricChoice("pve-storage", "Datastores", "%", "Proxmox"), MetricChoice("pve-iowait", "I/O wait", "%", "Proxmox"),
    MetricChoice("pve-guest-cpu", "Guest CPU", "%", "Proxmox"), MetricChoice("pve-guest-memory", "Guest memory", "%", "Proxmox"),
    MetricChoice("pve-guest-disk", "Guest disk", "%", "Proxmox"), MetricChoice("pve-guest-filesystems", "Guest filesystems", "%", "Proxmox"),
    MetricChoice("pve-online", "Nodes online", "", "Proxmox"), MetricChoice("pve-ha", "HA state", "", "Proxmox"),
    MetricChoice("pve-replication", "Replication failures", "", "Proxmox"), MetricChoice("pve-backups", "Backups", "", "Proxmox"),
    MetricChoice("pve-backup-result", "Latest backup", "1 = OK", "Proxmox"), MetricChoice("pve-snapshots", "Snapshots", "", "Proxmox"),
    MetricChoice("pve-zfs", "ZFS pools", "%", "Proxmox"), MetricChoice("pve-ceph", "Ceph health", "1 = OK", "Proxmox"),
    MetricChoice("pve-updates", "Pending updates", "", "Proxmox"),
)

/** window -> (seconds, step) (RESOURCE_METRIC_WINDOWS). */
val METRIC_WINDOWS = linkedMapOf("1h" to (3600L to 60L), "24h" to (86400L to 300L), "7d" to (604800L to 1800L))

data class ProbeAgent(val name: String, val live: Boolean)

private fun promResult(o: JSONObject) = o.optJSONObject("data")?.optJSONArray("result").objs().also {
    if (o.optString("status", "success") != "success") throw IllegalStateException(o.str("error") ?: "Metrics are unavailable.")
}

/** /api/metrics?metric=agents: instant vector of syndex_probe_up, one per probe; value "1" = reporting. */
fun parseMetricAgents(o: JSONObject): List<ProbeAgent> = promResult(o)
    .map { ProbeAgent(it.optJSONObject("metric")?.optString("agent").orEmpty(), it.optJSONArray("value")?.optString(1) == "1") }
    .filter { it.name.isNotBlank() }.sortedBy { it.name }

data class GraphBounds(val start: Long, val end: Long, val step: Long)
data class GraphEvent(val at: Long, val label: String, val ticket: String? = null)
data class GraphSource(val name: String, val sampledAt: Long)
data class GraphContext(val events: List<GraphEvent>, val sources: List<GraphSource>, val bounds: GraphBounds?)

fun parseGraphBounds(o: JSONObject): GraphBounds? = o.optJSONObject("range")?.let {
    GraphBounds(it.getLong("start"), it.getLong("end"), it.getLong("step"))
}

fun parseGraphContext(o: JSONObject) = GraphContext(
    o.optJSONArray("events").objs().map { GraphEvent(it.getLong("at"), it.getString("label")) },
    o.optJSONArray("sources").objs().map { GraphSource(it.getString("name"), it.getLong("sampledAt")) },
    parseGraphBounds(o),
)

data class MetricSeries(
    val name: String,
    val points: List<Pair<Long, Double>>,
    val key: String = name,
    val lows: Map<Long, Double> = emptyMap(),
    val highs: Map<Long, Double> = emptyMap(),
) {
    val latest get() = points.lastOrNull()
}

private val LABEL_FIELDS = listOf("cpu", "period", "mount", "fstype", "storage", "chip", "label", "id",
    "device", "interface", "name", "vmid", "cluster", "resource", "state", "job", "target", "pool", "health",
    "unit", "section", "group", "type", "driver", "vendor", "version", "kernel", "subscription")

data class HostMetricCatalog(val mapped: Boolean, val choices: List<MetricChoice>)

fun parseHostMetricCatalog(o: JSONObject) = HostMetricCatalog(
    o.optBoolean("mapped"),
    o.optJSONArray("metrics").objs().map {
        MetricChoice(it.getString("key"), it.getString("label"), it.optString("unit"), "")
    },
)

private fun seriesPoints(s: JSONObject, field: String): List<Pair<Long, Double>> {
    val values = s.optJSONArray(field) ?: return emptyList()
    return (0 until values.length()).mapNotNull { i ->
        val point = values.optJSONArray(i) ?: return@mapNotNull null
        val value = point.optString(1).toDoubleOrNull()?.takeIf(Double::isFinite) ?: return@mapNotNull null
        point.getLong(0) to value
    }
}

/** query_range matrix with source labels and optional min/max buckets. */
fun parseMetricSeries(o: JSONObject, fallback: String, showSource: Boolean = false): List<MetricSeries> = promResult(o).map { s ->
    val labels = s.optJSONObject("metric") ?: JSONObject()
    val fields = if (showSource) listOf("agent") + LABEL_FIELDS else LABEL_FIELDS
    val name = fields.mapNotNull { labels.str(it) }.joinToString(" · ").ifBlank { fallback }
    val key = labels.keys().asSequence().filter { it != "__name__" && !(labels.has("graph_stitched") && it == "agent") }.sorted().joinToString("\n") { "$it=${labels.getString(it)}" }
    MetricSeries(name, seriesPoints(s, "values"), key, seriesPoints(s, "min_values").toMap(), seriesPoints(s, "max_values").toMap())
}

/** Round axis ticks covering [lo, hi] (about [n] of them). */
fun niceTicks(lo: Double, hi: Double, n: Int = 4): List<Double> {
    if (!lo.isFinite() || !hi.isFinite()) return emptyList()
    val span = (hi - lo).takeIf { it > 0 } ?: abs(hi).coerceAtLeast(1.0)
    val raw = span / n.coerceAtLeast(1)
    val mag = 10.0.pow(floor(log10(raw)))
    val step = listOf(1.0, 2.0, 2.5, 5.0, 10.0).first { it * mag >= raw } * mag
    val start = floor(lo / step) * step
    val end = ceil(hi / step) * step
    return generateSequence(start) { it + step }.takeWhile { it <= end + step / 2 }.map { if (abs(it) < step / 1e6) 0.0 else it }.toList()
}

/** Compact number for axis labels and the latest value (1.2k, 3.4M; 2 decimals under 10). */
fun fmtMetric(v: Double): String {
    val a = abs(v)
    return when {
        a >= 1e9 -> String.format(Locale.ROOT, "%.1fG", v / 1e9)
        a >= 1e6 -> String.format(Locale.ROOT, "%.1fM", v / 1e6)
        a >= 1e4 -> String.format(Locale.ROOT, "%.1fk", v / 1e3)
        a >= 100 || v == floor(v) -> String.format(Locale.ROOT, "%.0f", v)
        a >= 10 -> String.format(Locale.ROOT, "%.1f", v)
        else -> String.format(Locale.ROOT, "%.2f", v)
    }
}
