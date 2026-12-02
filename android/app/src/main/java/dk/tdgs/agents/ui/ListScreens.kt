package dk.tdgs.agents.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.PlayCircle
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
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

@Composable
fun RunRow(r: RecentRun, agents: List<Agent>, showAgent: Boolean = true, onClick: () -> Unit) {
    Panel(onClick = onClick, accent = if (r.failed && !r.ack) LocalHub.current.crit else null) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (showAgent) { AgentBadge(r.slug, agents); Spacer(Modifier.width(8.dp)) }
            StatusDot(r.status)
            if (r.fallback) { Spacer(Modifier.width(6.dp)); Tag("fallback model", LocalHub.current.warn) }
            if (r.ack) { Spacer(Modifier.width(6.dp)); Tag("ack") }
            Spacer(Modifier.weight(1f))
            Text(ago(r.at), maxLines = 1, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(short(r.trigger ?: (if (r.error != null) "Run failed in ${r.errorNode ?: "?"}" else "run #${r.id}"), 160),
            style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, modifier = Modifier.padding(top = 6.dp), maxLines = 3, overflow = TextOverflow.Ellipsis)
        val out = agentOutput(r.output)
        if (out.isNotBlank()) Text(short(out, 180), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 4.dp), maxLines = 3)
        Row(Modifier.padding(top = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("${dur(r.secs)} · ${r.toolCount} tool calls" + (if (r.toolsUsed.isNotEmpty()) " (${r.toolsUsed.joinToString(", ")})" else ""),
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (r.toolCount > 0 || r.hasPath) Icon(Icons.Outlined.PlayCircle, "Replay", Modifier.size(18.dp), tint = MaterialTheme.colorScheme.primary)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ActivityScreen(vm: AppVm, modifier: Modifier) {
    val ov by vm.overview.collectAsStateWithLifecycle()
    val loading by vm.loading.collectAsStateWithLifecycle()
    var filter by rememberSaveable { mutableStateOf("all") }
    var q by rememberSaveable { mutableStateOf("") }
    val o = ov
    PullToRefreshBox(isRefreshing = loading && o != null, onRefresh = { vm.refresh(true) }, modifier = modifier.fillMaxSize()) {
        LazyColumn(contentPadding = PaddingValues(16.dp, 4.dp, 16.dp, 24.dp), verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxSize()) {
            if (o == null) { item { Empty("Loading…") }; return@LazyColumn }
            item {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(listOf("all" to "All agents", "failed" to "Failed") + o.agents.map { it.slug to it.name }) { (k, l) ->
                        FilterChip(selected = filter == k, onClick = { filter = k }, label = { Text(l) })
                    }
                }
            }
            item {
                OutlinedTextField(q, { q = it }, leadingIcon = { Icon(Icons.Outlined.Search, null) }, placeholder = { Text("Search runs") },
                    singleLine = true, modifier = Modifier.fillMaxWidth())
            }
            val rows = o.recent.filter { r ->
                (filter == "all" || (filter == "failed" && r.failed) || r.slug == filter) &&
                    (q.isBlank() || listOfNotNull(r.trigger, r.output, r.error, r.status, r.id).any { it.contains(q, true) })
            }
            if (rows.isEmpty()) item { Empty("No runs match.") }
            items(rows, key = { it.slug + it.id }) { r -> RunRow(r, o.agents) { vm.go(Screen.RunS(r.slug, r.id)) } }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun AgentsScreen(vm: AppVm, modifier: Modifier) {
    val ov by vm.overview.collectAsStateWithLifecycle()
    val loading by vm.loading.collectAsStateWithLifecycle()
    val o = ov
    PullToRefreshBox(isRefreshing = loading && o != null, onRefresh = { vm.refresh(true) }, modifier = modifier.fillMaxSize()) {
        LazyColumn(contentPadding = PaddingValues(16.dp, 4.dp, 16.dp, 24.dp), verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxSize()) {
            if (o == null) { item { Empty("Loading…") }; return@LazyColumn }
            // what the agents are up to: whoever is working first, then the most recent run
            val busy = o.agents.count { it.running.isNotEmpty() }
            val agents = o.agents.sortedWith(compareByDescending<Agent> { it.running.isNotEmpty() }.thenByDescending { it.lastRun ?: 0L })
            item { SectionTitle("What they are doing", if (busy == 0) "Nobody is working a case right now" else "$busy working now") }
            items(agents, key = { it.slug }) { a ->
                val c = LocalHub.current.series(a.color)
                val series = o.daily.takeLast(14).map { it.second[a.slug] ?: 0 }
                Panel(onClick = { vm.go(Screen.AgentS(a.slug)) }) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        HexAvatar(a, 42)
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Text(a.name, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            Text(Syn.role(a), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    Text(a.description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(top = 8.dp))
                    if (a.headline.isNotEmpty()) FlowRow(Modifier.padding(top = 10.dp), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                        a.headline.take(4).forEach { (k, v) ->
                            val alert = Regex("action|down now|failed", RegexOption.IGNORE_CASE).containsMatchIn(k) && v > 0
                            Column {
                                Text(num(v), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, color = if (alert) LocalHub.current.crit else MaterialTheme.colorScheme.onSurface)
                                Text(k, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                    Bars(series.map { listOf(it to c) }, Modifier.padding(top = 10.dp).height(36.dp))
                    FlowRow(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp), itemVerticalAlignment = Alignment.CenterVertically) {
                        Tag(Syn.duty(a), if (a.running.isNotEmpty()) c else if (a.active) LocalHub.current.good else LocalHub.current.crit)
                        a.models.forEach { Tag("LLM $it") }
                        Tag("${a.tools.size} tools")
                        Text(a.running.firstOrNull()?.started?.let { "working now · started ${ago(it)}" } ?: "last run ${ago(a.lastRun)}",
                            style = MaterialTheme.typography.labelSmall, color = if (a.running.isNotEmpty()) c else MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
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

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AgentScreen(vm: AppVm, slug: String, modifier: Modifier) {
    val ov by vm.overview.collectAsStateWithLifecycle()
    var data by remember { mutableStateOf<AgentView?>(null) }
    var err by remember { mutableStateOf<String?>(null) }
    var loading by remember { mutableStateOf(false) }
    var filter by rememberSaveable { mutableStateOf("all") }
    var tick by remember { mutableStateOf(0) }
    LaunchedEffect(slug, tick) {
        loading = true
        try { data = vm.api.agent(slug, fresh = tick > 0); err = null } catch (e: Exception) { err = e.message }
        loading = false
    }
    val agents = ov?.agents ?: emptyList()
    val a = data?.agent ?: ov?.agent(slug)
    val h = LocalHub.current
    PullToRefreshBox(isRefreshing = loading && data != null, onRefresh = { tick++ }, modifier = modifier.fillMaxSize()) {
        LazyColumn(contentPadding = PaddingValues(16.dp, 4.dp, 16.dp, 24.dp), verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxSize()) {
            if (err != null) item { ErrorBanner(err!!, data != null) }
            if (a != null) item {
                Panel(accent = h.series(a.color)) {
                    Text(a.description, style = MaterialTheme.typography.bodyMedium)
                    @OptIn(ExperimentalLayoutApi::class)
                    FlowRow(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Tag(if (a.active) "active" else "inactive", if (a.active) h.good else h.crit)
                        if (a.running.isNotEmpty()) Tag("${a.running.size} running now", h.series("--s1"))
                        a.models.forEach { Tag("LLM $it") }
                        a.tools.forEach { Tag(it) }
                    }
                    a.schedules.forEach { Text("⏱ ${it.node} · ${it.label}", style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 6.dp)) }
                    if (a.webhooks > 0) Text("Listening on ${a.webhooks} webhook${if (a.webhooks > 1) "s" else ""} · ${a.nodeCount} nodes", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            val d = data
            if (d == null) { if (err == null) item { Empty("Loading…") }; return@LazyColumn }
            item {
                val k = d.kpi
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Kpi("Runs", num(k.optLong("runs")), num(k.optLong("runs_24h")) + " in the last 24 h", modifier = Modifier.weight(1f)) { filter = "all" }
                        Kpi("Tool calls", num(k.optLong("tool_calls")), num(k.optLong("tool_errors")) + " failed or blocked", modifier = Modifier.weight(1f)) { filter = "tools" }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Kpi("Median run", dur(k.optLong("median_secs")), "incl. tool calls", modifier = Modifier.weight(1f))
                        Kpi("Failed runs", num(k.optLong("failed")), num(k.optLong("failed_open")) + " not acknowledged", k.optLong("failed_open") > 0, Modifier.weight(1f)) { filter = "failed" }
                    }
                }
            }
            item {
                Panel {
                    Text("Runs per day · 30 d", style = MaterialTheme.typography.labelLarge)
                    Bars(d.daily.map { listOf(it.ok to h.series(a?.color ?: "--s1"), it.failed to h.crit) }, Modifier.padding(top = 10.dp).height(80.dp))
                }
            }
            if (d.tools.isNotEmpty()) item {
                Panel {
                    Text("Tools used", style = MaterialTheme.typography.labelLarge)
                    val max = d.tools.maxOf { it.n }.coerceAtLeast(1)
                    d.tools.take(10).forEach { t ->
                        Row(Modifier.padding(top = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                            Text(t.tool, style = MaterialTheme.typography.bodySmall, modifier = Modifier.width(130.dp), maxLines = 1, overflow = TextOverflow.Ellipsis)
                            val okC = h.series(a?.color ?: "--s1")
                            Canvas(Modifier.weight(1f).height(10.dp)) {
                                val wOk = size.width * (t.n - t.err) / max
                                val wErr = size.width * t.err / max
                                drawRoundRect(okC, Offset.Zero, Size(wOk, size.height), CornerRadius(3f))
                                if (wErr > 0) drawRoundRect(h.crit, Offset(wOk, 0f), Size(wErr, size.height), CornerRadius(3f))
                            }
                            Text(" ${t.n}", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }
            if (d.hosts.isNotEmpty()) item {
                Panel {
                    Text("Shell commands per host", style = MaterialTheme.typography.labelLarge)
                    d.hosts.forEach { (host, n) -> Text("$host · $n", style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 4.dp)) }
                }
            }
            item { SectionTitle("Every run") }
            item { Chips(listOf("all" to "All", "tools" to "Used tools", "failed" to "Failed", "fallback" to "Fallback model"), filter) { filter = it } }
            val rows = d.runs.filter { r -> filter == "all" || (filter == "tools" && r.toolCount > 0) || (filter == "failed" && r.status != "success") || (filter == "fallback" && r.fallback) }
            if (rows.isEmpty()) item { Empty("No runs.") }
            items(rows, key = { it.id }) { r -> RunRow(r, agents, showAgent = false) { vm.go(Screen.RunS(slug, r.id)) } }
        }
    }
}
