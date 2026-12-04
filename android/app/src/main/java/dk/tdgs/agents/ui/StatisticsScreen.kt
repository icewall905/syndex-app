package dk.tdgs.agents.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import dk.tdgs.agents.data.dur
import dk.tdgs.agents.data.long
import dk.tdgs.agents.data.objs
import dk.tdgs.agents.data.parseTime
import kotlinx.coroutines.CancellationException
import org.json.JSONObject
import java.text.NumberFormat
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import kotlin.math.roundToLong

private val periods = listOf(7, 30, 90)
private val sources = mapOf("health" to "Health checks", "wazuh" to "Wazuh", "kuma" to "Uptime Kuma",
    "overseer" to "Overseer", "dispatch" to "Dispatcher")
private val checks = listOf("Up" to "up", "Down" to "down", "Degraded" to "degraded", "Probe errors" to "error",
    "Stale" to "stale", "Awaiting result" to "pending", "Asleep" to "asleep")
private val dayFormat = DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM)
private val clockFormat = DateTimeFormatter.ofPattern("HH:mm").withZone(ZoneOffset.UTC)

private fun count(value: Long) = NumberFormat.getIntegerInstance().format(value)
private fun percent(value: Long, total: Long) = NumberFormat.getPercentInstance().apply {
    maximumFractionDigits = 1
}.format(value.toDouble() / total)

private fun statsDate(day: String) = LocalDate.parse(day).format(dayFormat)

private fun resolutionDuration(seconds: Double): String {
    if (!seconds.isFinite()) return "—"
    if (seconds < 86400) return dur(seconds.roundToLong())
    val hours = seconds.toLong() / 3600
    return "${count(hours / 24)}d ${hours % 24}h"
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun StatisticsScreen(vm: AppVm, modifier: Modifier = Modifier) {
    var period by rememberSaveable { mutableIntStateOf(30) }
    var refresh by remember { mutableIntStateOf(0) }
    var showDaily by rememberSaveable { mutableStateOf(false) }
    var data by remember(period) { mutableStateOf<JSONObject?>(null) }
    var error by remember(period) { mutableStateOf<String?>(null) }
    var loading by remember(period) { mutableStateOf(true) }
    val reload = { refresh++ }
    LaunchedEffect(period, refresh) {
        loading = true
        error = null
        try {
            val result = vm.api.lab("statistics", period.toString(), fresh = refresh > 0)
            require(result.optJSONArray("daily")?.length() == period) { "Statistics data is unavailable." }
            data = result
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            data = null
            error = e.localizedMessage ?: "Could not load statistics."
        } finally {
            loading = false
        }
    }

    RefreshList(modifier, refreshing = loading, onRefresh = { reload() }) {
        item("period") {
            SectionHeader("Period") { TextButton(onClick = { reload() }) { Text("Refresh") } }
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                periods.forEachIndexed { index, days ->
                    SegmentedButton(
                        selected = days == period,
                        onClick = { period = days },
                        shape = SegmentedButtonDefaults.itemShape(index, periods.size),
                        label = { Text("Last $days days") },
                    )
                }
            }
        }
        error?.let { message -> item("error") { ErrorState(message, onRetry = { reload() }) } }
        if (data == null && loading) item("loading") { SkeletonList() }
        val stats = data ?: return@RefreshList
        val incidents = stats.getJSONObject("incidents")
        val activity = stats.getJSONObject("activity")
        val current = stats.getJSONObject("current")
        val daily = stats.optJSONArray("daily").objs()
        val firstDay = stats.getString("first_day")
        val lastDay = stats.getString("last_day")
        val calls = activity.long("tool_calls")
        val toolErrors = activity.long("tool_errors")
        val runs = activity.long("runs")
        val failures = activity.long("failures")
        val toolErrorNote = "Tool errors ${count(toolErrors)}" + if (calls > 0) " · ${percent(toolErrors, calls)}" else ""

        item("dates") {
            val updated = parseTime(stats.optString("generated_at"))?.let { clockFormat.format(Instant.ofEpochMilli(it)) }
            val firstRunDay = parseTime(activity.optString("first_run"))?.let {
                Instant.ofEpochMilli(it).atOffset(ZoneOffset.UTC).toLocalDate().toString()
            }
            StatsNote("${statsDate(firstDay)} – ${statsDate(lastDay)} (UTC)" + (updated?.let { " · Updated $it UTC" } ?: ""))
            if (firstRunDay != null && firstRunDay > firstDay) StatsNote("Earliest retained workflow run ${statsDate(firstRunDay)}")
        }
        item("incidents-kpis") {
            StatsPair {
                StatTile("Incidents resolved", count(incidents.long("resolved")), Modifier.weight(1f), "Recorded resolutions")
                StatTile("Incidents opened", count(incidents.long("opened")), Modifier.weight(1f), "New incident records")
            }
        }
        item("resolution-and-tools") {
            StatsPair {
                StatTile("Median time to resolve", resolutionDuration(incidents.optDouble("median_resolution_secs")),
                    Modifier.weight(1f), "From opening to recorded resolution")
                StatTile("Total tool calls", count(calls), Modifier.weight(1f), toolErrorNote)
            }
        }
        item("workflow-kpis") {
            StatsPair {
                StatTile("Workflow runs", count(runs), Modifier.weight(1f), "Recorded agent workflows")
                StatTile("Run failures", count(failures), Modifier.weight(1f),
                    if (runs > 0) "${percent(failures, runs)} of workflow runs" else "No workflow runs")
            }
        }
        item("model-kpis") {
            StatsPair {
                StatTile("Model calls", count(activity.long("model_calls")), Modifier.weight(1f),
                    "Fallback runs ${count(activity.long("fallbacks"))}")
                StatTile("Reported tokens", count(activity.long("tokens_in") + activity.long("tokens_out")), Modifier.weight(1f),
                    "${count(activity.long("tokens_in"))} in · ${count(activity.long("tokens_out"))} out")
            }
        }
        item("incidents-trend") {
            SectionHeader("Incidents by day") { TextButton(onClick = { vm.home(Tab.Incidents) }) { Text("Incidents") } }
            StatisticsTrend(daily, "opened" to "Opened", "resolved" to "Resolved", LocalHub.current.good)
        }
        item("workflow-trend") {
            SectionHeader("Workflow runs by day") { TextButton(onClick = { vm.home(Tab.Activity) }) { Text("Run history") } }
            StatisticsTrend(daily, "runs" to "Total runs", "failures" to "Failures", LocalHub.current.crit)
        }
        item("sources") {
            SectionHeader("Incidents by source")
            StatisticsBreakdown(stats, "by_source", "No incidents opened or resolved in this period.") { row ->
                val source = row.getString("source")
                StatsRow(sources[source] ?: source, row, listOf("Opened" to "opened", "Resolved" to "resolved"))
            }
            StatsNote("Resolutions use each ticket’s latest recorded closure or verified recovery. A ticket can resolve in a later period than it opened.")
        }
        item("workload") {
            SectionHeader("Current workload") { TextButton(onClick = { vm.home(Tab.Needs) }) { Text("Inbox") } }
            SyndexCard {
                StatsValue("Pending approvals", current.long("approvals"))
                StatsValue("Queued investigations and fixes", current.long("queued"))
                StatsNote("Snapshot at refresh, independent of the selected period.")
            }
        }
        item("agents") {
            SectionHeader("Agent activity")
            StatisticsBreakdown(stats, "by_agent", "No agent runs recorded in this period.") { row ->
                TextButton(onClick = { vm.go(Screen.AgentS(row.getString("slug"))) }) { Text(row.getString("name")) }
                StatsColumns(row, listOf("Runs" to "runs", "Failures" to "failures", "Tools" to "tool_calls",
                    "Tool errors" to "tool_errors", "Tokens" to "tokens"))
            }
        }
        item("tools") {
            SectionHeader("Most used tools")
            StatisticsBreakdown(stats, "top_tools", "No named tool calls recorded in this period.") { row ->
                StatsRow(row.getString("name"), row, listOf("Calls" to "calls", "Errors" to "errors"))
            }
        }
        item("health") {
            SectionHeader("Current health checks") { TextButton(onClick = { vm.home(Tab.Health) }) { Text("Service health") } }
            SyndexCard {
                StatsColumns(current.getJSONObject("checks"), checks)
                StatsNote("Enabled checks only. Muted and suspended checks are excluded.")
            }
        }
        item("daily") {
            SectionHeader("Daily totals (UTC)") {
                TextButton(onClick = { showDaily = !showDaily }) { Text(if (showDaily) "Hide" else "Show") }
            }
        }
        if (showDaily) items(daily.asReversed(), key = { "day-" + it.getString("day") }) { row ->
            SyndexCard {
                StatsRow(statsDate(row.getString("day")), row, listOf("Opened" to "opened", "Resolved" to "resolved",
                    "Runs" to "runs", "Failures" to "failures", "Tool calls" to "tool_calls"))
            }
        }
    }
}

@Composable
private fun StatsPair(content: @Composable androidx.compose.foundation.layout.RowScope.() -> Unit) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(Space.s), content = content)
}

@Composable
private fun StatsNote(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun StatsValue(label: String, value: Long, modifier: Modifier = Modifier) {
    Column(modifier) {
        StatsNote(label)
        Text(count(value), style = MaterialTheme.typography.titleMedium)
    }
}

@Composable
private fun StatsColumns(row: JSONObject, fields: List<Pair<String, String>>) {
    fields.chunked(3).forEach { group ->
        StatsPair {
            group.forEach { (label, key) -> StatsValue(label, row.long(key), Modifier.weight(1f)) }
            repeat(3 - group.size) { Column(Modifier.weight(1f)) {} }
        }
    }
}

@Composable
private fun StatsRow(name: String, row: JSONObject, fields: List<Pair<String, String>>) {
    Text(name, style = MaterialTheme.typography.titleSmall)
    StatsColumns(row, fields)
}

@Composable
private fun StatisticsBreakdown(data: JSONObject, key: String, empty: String, row: @Composable (JSONObject) -> Unit) {
    val rows = data.optJSONArray(key).objs()
    SyndexCard {
        if (rows.isEmpty()) StatsNote(empty)
        rows.forEachIndexed { index, entry ->
            if (index > 0) HorizontalDivider()
            row(entry)
        }
    }
}

@Composable
private fun StatisticsTrend(rows: List<JSONObject>, first: Pair<String, String>, second: Pair<String, String>, secondColor: Color) {
    val max = rows.maxOfOrNull { maxOf(it.long(first.first), it.long(second.first)) } ?: 0L
    val firstColor = MaterialTheme.colorScheme.primary
    val lineColor = MaterialTheme.colorScheme.outlineVariant
    SyndexCard {
        if (max == 0L) {
            StatsNote("No activity recorded in this period.")
        } else {
            Canvas(Modifier.fillMaxWidth().height(104.dp)) {
                val slot = size.width / rows.size
                val bar = slot * 0.36f
                drawLine(lineColor, Offset(0f, size.height), Offset(size.width, size.height))
                rows.forEachIndexed { index, row ->
                    val highFirst = size.height * (row.long(first.first).toFloat() / max)
                    val highSecond = size.height * (row.long(second.first).toFloat() / max)
                    drawRect(firstColor, Offset(slot * index + slot * 0.1f, size.height - highFirst), Size(bar, highFirst))
                    drawRect(secondColor, Offset(slot * index + slot * 0.54f, size.height - highSecond), Size(bar, highSecond))
                }
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                StatsNote(statsDate(rows.first().getString("day")))
                StatsNote(statsDate(rows.last().getString("day")))
            }
            Row(horizontalArrangement = Arrangement.spacedBy(Space.m)) {
                Text(first.second, color = firstColor, style = MaterialTheme.typography.labelMedium)
                Text(second.second, color = secondColor, style = MaterialTheme.typography.labelMedium)
            }
        }
    }
}
