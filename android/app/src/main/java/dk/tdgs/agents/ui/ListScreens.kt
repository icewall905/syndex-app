package dk.tdgs.agents.ui

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Bolt
import androidx.compose.material.icons.outlined.Build
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.PlayCircle
import androidx.compose.material.icons.outlined.Schedule
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Webhook
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dk.tdgs.agents.data.Agent
import dk.tdgs.agents.data.AgentView
import dk.tdgs.agents.data.RecentRun
import dk.tdgs.agents.data.agentOutput
import dk.tdgs.agents.data.ago
import dk.tdgs.agents.data.dur
import dk.tdgs.agents.data.num
import dk.tdgs.agents.data.short
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

/** Date group of a run for History's sticky headers: "Today", "Yesterday", "Mon 30 Nov" (year added when not this year). */
internal fun dayLabel(ts: Long?, now: Long = System.currentTimeMillis(), zone: ZoneId = ZoneId.systemDefault()): String {
    if (ts == null) return "Earlier"
    val d = Instant.ofEpochMilli(ts).atZone(zone).toLocalDate()
    val today = Instant.ofEpochMilli(now).atZone(zone).toLocalDate()
    return when (d) {
        today -> "Today"
        today.minusDays(1) -> "Yesterday"
        else -> d.format(DateTimeFormatter.ofPattern(if (d.year == today.year) "EEE d MMM" else "EEE d MMM yyyy", Locale.ENGLISH))
    }
}

/** Runs grouped under consecutive day labels, keeping their order (newest first from the hub). */
internal fun groupByDay(runs: List<RecentRun>, now: Long = System.currentTimeMillis(), zone: ZoneId = ZoneId.systemDefault()): List<Pair<String, List<RecentRun>>> {
    val out = mutableListOf<Pair<String, MutableList<RecentRun>>>()
    runs.forEach { r ->
        val l = dayLabel(r.at, now, zone)
        if (out.lastOrNull()?.first == l) out.last().second += r else out += l to mutableListOf(r)
    }
    return out
}

@Composable
fun RunRow(r: RecentRun, agents: List<Agent>, showAgent: Boolean = true, onClick: () -> Unit) {
    val h = LocalHub.current
    SyndexCard(onClick = onClick, accent = if (r.failed && !r.ack) h.crit else null) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (showAgent) { AgentBadge(r.slug, agents); Spacer(Modifier.width(Space.s)) }
            StatusDot(r.status)
            if (r.fallback) { Spacer(Modifier.width(Space.s - Space.xxs)); Tag("fallback model", h.warn) }
            if (r.ack) { Spacer(Modifier.width(Space.s - Space.xxs)); Tag("ack") }
            Spacer(Modifier.weight(1f))
            Text(ago(r.at), maxLines = 1, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(short(r.trigger ?: (if (r.error != null) "Run failed in ${r.errorNode ?: "?"}" else "run #${r.id}"), 160),
            style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, modifier = Modifier.padding(top = Space.s), maxLines = 3, overflow = TextOverflow.Ellipsis)
        val out = agentOutput(r.output)
        if (out.isNotBlank()) Text(short(out, 180), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = Space.xs), maxLines = 3)
        Row(Modifier.padding(top = Space.s), verticalAlignment = Alignment.CenterVertically) {
            Text("${dur(r.secs)} · ${r.toolCount} tool calls" + (if (r.toolsUsed.isNotEmpty()) " (${r.toolsUsed.joinToString(", ")})" else ""),
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (r.toolCount > 0 || r.hasPath) Icon(Icons.Outlined.PlayCircle, "Replay", Modifier.size(18.dp), tint = MaterialTheme.colorScheme.primary)
        }
    }
}

/** Sticky day header of History: an opaque band so cards scroll under it. */
@Composable
private fun DayHeader(label: String, n: Int) {
    Row(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.background).padding(vertical = Space.s), verticalAlignment = Alignment.CenterVertically) {
        Overline(label, color = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.width(Space.s))
        HorizontalDivider(Modifier.weight(1f), color = MaterialTheme.colorScheme.outlineVariant)
        Spacer(Modifier.width(Space.s))
        Text("$n run${if (n == 1) "" else "s"}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun ActivityScreen(vm: AppVm, modifier: Modifier) {
    val ov by vm.overview.collectAsStateWithLifecycle()
    val loading by vm.loading.collectAsStateWithLifecycle()
    val err by vm.error.collectAsStateWithLifecycle()
    var filter by rememberSaveable { mutableStateOf("all") }
    var q by rememberSaveable { mutableStateOf("") }
    val o = ov
    RefreshList(modifier, refreshing = loading, onRefresh = { vm.refresh(true) }, empty = o == null, error = err) {
        if (o == null) return@RefreshList
        item(key = "filters") {
            Column(verticalArrangement = Arrangement.spacedBy(Space.s)) {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(Space.s - Space.xxs)) {
                    items(listOf("all" to "All agents", "failed" to "Failed") + o.agents.map { it.slug to it.name }) { (k, l) ->
                        FilterChip(selected = filter == k, onClick = { filter = k }, label = { Text(l) })
                    }
                }
                OutlinedTextField(q, { q = it }, leadingIcon = { Icon(Icons.Outlined.Search, null) }, placeholder = { Text("Search runs") },
                    singleLine = true, modifier = Modifier.fillMaxWidth())
            }
        }
        val rows = o.recent.filter { r ->
            (filter == "all" || (filter == "failed" && r.failed) || r.slug == filter) &&
                (q.isBlank() || listOfNotNull(r.trigger, r.output, r.error, r.status, r.id).any { it.contains(q, true) })
        }
        if (rows.isEmpty()) item(key = "none") {
            EmptyState(Icons.Outlined.History, "No runs match", if (q.isNotBlank() || filter != "all") "Try another filter or search." else "The agents have not run yet.")
        }
        groupByDay(rows).forEachIndexed { i, (day, runs) ->
            stickyHeader(key = "day:$i:$day") { DayHeader(day, runs.size) }
            items(runs, key = { it.slug + it.id }) { r -> RunRow(r, o.agents) { vm.go(Screen.RunS(r.slug, r.id)) } }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AgentsScreen(vm: AppVm, modifier: Modifier) {
    val ov by vm.overview.collectAsStateWithLifecycle()
    val loading by vm.loading.collectAsStateWithLifecycle()
    val err by vm.error.collectAsStateWithLifecycle()
    val o = ov
    RefreshList(modifier, refreshing = loading, onRefresh = { vm.refresh(true) }, empty = o == null, error = err) {
        if (o == null) return@RefreshList
        // what the agents are up to: whoever is working first, then the most recent run
        val working = o.agents.filter { it.running.isNotEmpty() }
        val agents = o.agents.sortedWith(compareByDescending<Agent> { it.running.isNotEmpty() }.thenByDescending { it.lastRun ?: 0L })
        item(key = "map") {
            SyndexCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Overline("The syndicate")
                        Text(if (working.isEmpty()) "${Syn.word(o.agents.count { it.active })} on duty, nobody working a case"
                            else "${Syn.list(working.map { Syn.short(it) })} ${if (working.size > 1) "are" else "is"} working",
                            style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = Space.xxs))
                    }
                    if (working.isNotEmpty()) HaloDot(LocalHub.current.series(working.first().color), 6.dp, live = true)
                }
                // stable ring order (by slug) so agents don't jump around as they start and finish work
                SyndicateMap(o.agents.sortedBy { it.slug }, Modifier.padding(top = Space.s)) { vm.go(Screen.AgentS(it.slug)) }
                FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(Space.l, Alignment.CenterHorizontally)) {
                    Legend(MaterialTheme.colorScheme.tertiary, "Working", live = true)
                    Legend(MaterialTheme.colorScheme.onSurfaceVariant, "On duty")
                    Legend(MaterialTheme.colorScheme.outline.copy(alpha = 0.5f), "Off duty")
                }
            }
        }
        val schedules = agents.flatMap { a -> a.schedules.map { a to it } }
        if (schedules.isNotEmpty()) item(key = "schedules") {
            SyndexCard(padding = Space.m) {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(start = Space.xs, bottom = Space.xs)) {
                    Icon(Icons.Outlined.Schedule, null, Modifier.size(16.dp), tint = MaterialTheme.colorScheme.primary)
                    Spacer(Modifier.width(Space.s)); Overline("Coming up")
                }
                schedules.take(8).forEach { (a, s) ->
                    Row(Modifier.fillMaxWidth().padding(horizontal = Space.xs, vertical = Space.xs + Space.xxs), verticalAlignment = Alignment.CenterVertically) {
                        HaloDot(LocalHub.current.series(a.color), 4.dp, live = false)
                        Spacer(Modifier.width(Space.s))
                        Text(Syn.short(a), style = MaterialTheme.typography.labelLarge, modifier = Modifier.width(88.dp), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(s.label.ifBlank { s.node }, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        if (s.label.isNotBlank() && s.node.isNotBlank()) Text(s.node, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(start = Space.s).width(96.dp))
                    }
                }
                if (schedules.size > 8) Text("+${schedules.size - 8} more on the agent pages", style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(start = Space.xs, top = Space.xs))
            }
        }
        item(key = "t") { SectionHeader("What they are doing", if (working.isEmpty()) "Nobody is working a case right now" else "${working.size} working now") }
        items(agents, key = { it.slug }) { a -> AgentCard(a, o.daily.takeLast(14).map { it.second[a.slug] ?: 0 }) { vm.go(Screen.AgentS(a.slug)) } }
    }
}

@Composable
private fun Legend(c: Color, label: String, live: Boolean = false) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        HaloDot(c, 4.dp, live = live); Spacer(Modifier.width(Space.xs))
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun AgentCard(a: Agent, series: List<Long>, onClick: () -> Unit) {
    val h = LocalHub.current
    val c = h.series(a.color)
    val working = a.running.isNotEmpty()
    SyndexCard(onClick = onClick, accent = if (working) c else null) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            HexAvatar(a, 44)
            Spacer(Modifier.width(Space.m))
            Column(Modifier.weight(1f)) {
                Text(a.name, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(Syn.role(a), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                HaloDot(if (working) c else if (a.active) h.good else h.neutral, 5.dp, live = working)
                Spacer(Modifier.width(Space.xs))
                Text(Syn.duty(a), style = MaterialTheme.typography.labelMedium, color = if (working) c else if (a.active) h.good else MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        if (a.headline.isNotEmpty()) Row(Modifier.fillMaxWidth().padding(top = Space.m), horizontalArrangement = Arrangement.spacedBy(Space.s)) {
            a.headline.take(3).forEach { (k, v) ->
                val alert = Regex("action|down now|failed", RegexOption.IGNORE_CASE).containsMatchIn(k) && v > 0
                Column(Modifier.weight(1f).background(MaterialTheme.colorScheme.surfaceContainer, RoundedCornerShape(Radius.s)).padding(horizontal = Space.m, vertical = Space.s)) {
                    Text(num(v), style = MaterialTheme.typography.titleMedium, color = if (alert) h.crit else MaterialTheme.colorScheme.onSurface)
                    Text(k, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
        }
        Bars(series.map { listOf(it to c) }, Modifier.padding(top = Space.m).height(32.dp))
        Row(Modifier.padding(top = Space.s), verticalAlignment = Alignment.CenterVertically) {
            Icon(if (working) Icons.Outlined.Bolt else Icons.Outlined.History, null, Modifier.size(14.dp), tint = if (working) c else MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.width(Space.xs))
            Text(a.running.firstOrNull()?.started?.let { "Working now · started ${ago(it)}" } ?: "Last run ${ago(a.lastRun)}",
                style = MaterialTheme.typography.labelSmall, color = if (working) c else MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(1f))
            Text("${a.runs24h} runs · 24 h", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Icon(Icons.Outlined.ChevronRight, null, Modifier.size(18.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/** Stacked bars: one column per entry, segments bottom-up. */
@Composable
fun Bars(cols: List<List<Pair<Long, Color>>>, modifier: Modifier = Modifier) {
    val max = (cols.maxOfOrNull { c -> c.sumOf { it.first } } ?: 0).coerceAtLeast(1)
    val empty = MaterialTheme.colorScheme.outlineVariant
    Canvas(modifier.fillMaxWidth()) {
        val n = cols.size.coerceAtLeast(1)
        val gap = 3.dp.toPx()
        val w = ((size.width - gap * (n - 1)) / n).coerceAtLeast(1f)
        cols.forEachIndexed { i, segs ->
            var y = size.height
            val x = i * (w + gap)
            if (segs.sumOf { it.first } == 0L) drawRoundRect(empty, Offset(x, size.height - 2.dp.toPx()), Size(w, 2.dp.toPx()), CornerRadius(2f))
            segs.forEach { (v, c) ->
                val hgt = size.height * v / max
                if (hgt > 0) { y -= hgt; drawRoundRect(c, Offset(x, y), Size(w, hgt), CornerRadius(3f)) }
            }
        }
    }
}

/** A row with a leading icon inside a detail card. */
@Composable
private fun InfoRow(icon: ImageVector, text: String, sub: String? = null) {
    Row(Modifier.fillMaxWidth().padding(vertical = Space.xs), verticalAlignment = Alignment.CenterVertically) {
        Icon(icon, null, Modifier.size(18.dp), tint = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.width(Space.m))
        Text(text, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f), maxLines = 2, overflow = TextOverflow.Ellipsis)
        if (sub != null) Text(sub, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AgentScreen(vm: AppVm, slug: String, modifier: Modifier) {
    val ov by vm.overview.collectAsStateWithLifecycle()
    var data by remember { mutableStateOf<AgentView?>(null) }
    var err by remember { mutableStateOf<String?>(null) }
    var loading by remember { mutableStateOf(false) }
    var filter by rememberSaveable { mutableStateOf("all") }
    var tick by remember { mutableIntStateOf(0) }
    LaunchedEffect(slug, tick) {
        loading = true
        try { data = vm.api.agent(slug, fresh = tick > 0); err = null } catch (e: Exception) { err = e.message }
        loading = false
    }
    val agents = ov?.agents ?: emptyList()
    val a = data?.agent ?: ov?.agent(slug)
    val h = LocalHub.current
    val d = data
    RefreshList(modifier, refreshing = loading, onRefresh = { tick++ }, empty = d == null && a == null && err == null,
        error = err?.let { if (d != null) "Could not refresh - showing the last data. $it" else it }) {
        if (a != null) item(key = "about") {
            val c = h.series(a.color)
            SyndexCard(accent = c) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    HexAvatar(a, 48)
                    Spacer(Modifier.width(Space.m))
                    Column(Modifier.weight(1f)) {
                        Text(a.name, style = MaterialTheme.typography.titleLarge)
                        Text(Syn.role(a), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Tag(Syn.duty(a), if (a.running.isNotEmpty()) c else if (a.active) h.good else h.crit)
                }
                Text(a.description, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = Space.m))
                if (a.models.isNotEmpty() || a.tools.isNotEmpty()) {
                    Overline("Models and tools", modifier = Modifier.padding(top = Space.m))
                    FlowRow(Modifier.padding(top = Space.xs), horizontalArrangement = Arrangement.spacedBy(Space.s - Space.xxs), verticalArrangement = Arrangement.spacedBy(Space.xs)) {
                        a.models.forEach { Tag("LLM $it", c) }
                        a.tools.forEach { Tag(it) }
                    }
                }
            }
        }
        if (a != null && (a.schedules.isNotEmpty() || a.webhooks > 0)) item(key = "triggers") {
            SyndexCard {
                Overline("What starts it")
                Column(Modifier.padding(top = Space.xs)) {
                    a.schedules.forEach { InfoRow(Icons.Outlined.Schedule, it.label.ifBlank { it.node }, it.node.takeIf { n -> n.isNotBlank() && it.label.isNotBlank() }) }
                    if (a.webhooks > 0) InfoRow(Icons.Outlined.Webhook, "Listening on ${a.webhooks} webhook${if (a.webhooks > 1) "s" else ""}", "${a.nodeCount} nodes")
                }
            }
        }
        if (d == null) { if (err == null) item(key = "loading") { SkeletonList(2) }; return@RefreshList }
        item(key = "kpi") {
            val k = d.kpi
            Column(verticalArrangement = Arrangement.spacedBy(Space.gap)) {
                Row(horizontalArrangement = Arrangement.spacedBy(Space.gap)) {
                    StatTile("Runs", num(k.optLong("runs")), Modifier.weight(1f), note = num(k.optLong("runs_24h")) + " in the last 24 h", icon = Icons.Outlined.History) { filter = "all" }
                    StatTile("Tool calls", num(k.optLong("tool_calls")), Modifier.weight(1f), note = num(k.optLong("tool_errors")) + " failed or blocked", icon = Icons.Outlined.Build) { filter = "tools" }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(Space.gap)) {
                    StatTile("Median run", dur(k.optLong("median_secs")), Modifier.weight(1f), note = "incl. tool calls", icon = Icons.Outlined.Schedule)
                    StatTile("Failed runs", num(k.optLong("failed")), Modifier.weight(1f), note = num(k.optLong("failed_open")) + " not acknowledged",
                        tone = if (k.optLong("failed_open") > 0) h.crit else null) { filter = "failed" }
                }
            }
        }
        item(key = "daily") {
            SyndexCard {
                Overline("Runs per day · 30 d")
                Bars(d.daily.map { listOf(it.ok to h.series(a?.color ?: "--s1"), it.failed to h.crit) }, Modifier.padding(top = Space.m).height(80.dp))
            }
        }
        if (d.tools.isNotEmpty()) item(key = "tools") {
            SyndexCard {
                Overline("Tools used")
                val max = d.tools.maxOf { it.n }.coerceAtLeast(1)
                val okC = h.series(a?.color ?: "--s1")
                val track = MaterialTheme.colorScheme.surfaceContainerHigh
                d.tools.take(10).forEach { t ->
                    Row(Modifier.padding(top = Space.s), verticalAlignment = Alignment.CenterVertically) {
                        Text(t.tool, style = MaterialTheme.typography.bodySmall, modifier = Modifier.width(130.dp), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Canvas(Modifier.weight(1f).height(8.dp)) {
                            val wOk = size.width * (t.n - t.err) / max
                            val wErr = size.width * t.err / max
                            drawRoundRect(track, Offset.Zero, size, CornerRadius(size.height / 2))
                            drawRoundRect(okC, Offset.Zero, Size(wOk, size.height), CornerRadius(size.height / 2))
                            if (wErr > 0) drawRoundRect(h.crit, Offset(wOk, 0f), Size(wErr, size.height), CornerRadius(size.height / 2))
                        }
                        Text(num(t.n), style = MaterialTheme.typography.labelSmall, modifier = Modifier.padding(start = Space.s).width(36.dp))
                    }
                }
            }
        }
        if (d.hosts.isNotEmpty()) item(key = "hosts") {
            SyndexCard(Modifier.animateContentSize()) {
                Overline("Shell commands per host")
                Column(Modifier.padding(top = Space.xs)) { d.hosts.forEach { (host, n) -> InfoRow(Icons.Outlined.Dns, host, num(n)) } }
            }
        }
        item(key = "every") { SectionHeader("Every run") }
        item(key = "chips") { Chips(listOf("all" to "All", "tools" to "Used tools", "failed" to "Failed", "fallback" to "Fallback model"), filter) { filter = it } }
        val rows = d.runs.filter { r -> filter == "all" || (filter == "tools" && r.toolCount > 0) || (filter == "failed" && r.status != "success") || (filter == "fallback" && r.fallback) }
        if (rows.isEmpty()) item(key = "none") { EmptyState(Icons.Outlined.History, "No runs", "Nothing matches this filter.") }
        items(rows, key = { it.id }) { r -> RunRow(r, agents, showAgent = false) { vm.go(Screen.RunS(slug, r.id)) } }
    }
}
