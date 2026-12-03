package dk.tdgs.agents.ui

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.outlined.List
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.SearchOff
import androidx.compose.material.icons.outlined.PlayCircle
import androidx.compose.material.icons.outlined.RadioButtonChecked
import androidx.compose.material.icons.outlined.SubdirectoryArrowRight
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Computer
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Layers
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.MonitorHeart
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.SmartToy
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material.icons.outlined.Backup
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material.icons.outlined.Widgets
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.IconButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dk.tdgs.agents.data.FRESH_LABEL
import dk.tdgs.agents.data.HEALTH_LABEL
import dk.tdgs.agents.data.SEV_LABEL
import dk.tdgs.agents.data.SEV_ORDER
import dk.tdgs.agents.data.ago
import dk.tdgs.agents.data.ciAddr
import dk.tdgs.agents.data.ciEditable
import dk.tdgs.agents.data.ciFallbackName
import dk.tdgs.agents.data.ciType
import dk.tdgs.agents.data.ciTypeInfo
import dk.tdgs.agents.data.confidencePct
import dk.tdgs.agents.data.describeHistory
import dk.tdgs.agents.data.findLabAddress
import dk.tdgs.agents.data.healthState
import dk.tdgs.agents.data.isLabAddress
import dk.tdgs.agents.data.needsReview
import dk.tdgs.agents.data.num
import dk.tdgs.agents.data.parseTime
import dk.tdgs.agents.data.CheckSchema
import dk.tdgs.agents.data.CheckField
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardType
import dk.tdgs.agents.data.relKind
import dk.tdgs.agents.data.relPending
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import org.json.JSONObject
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

// Syndex CMDB, the native counterpart of hub/static/cmdb.html: Overview, Configuration items, CI detail,
// Blast radius, Data quality, Incidents and Health. All data comes from /api/lab/view?view=cmdb_*.

// ---------------------------------------------------------------- json + time helpers
private fun JSONObject.rows(key: String): List<JSONObject> = optJSONArray(key)?.let { a -> (0 until a.length()).mapNotNull(a::optJSONObject) }.orEmpty()
private fun JSONObject.text(key: String): String = if (!has(key) || isNull(key)) "" else optString(key)
private fun JSONObject.strings(key: String): List<String> = optJSONArray(key)?.let { a -> (0 until a.length()).map { a.optString(it) } }.orEmpty()
private fun jsonOf(vararg f: Pair<String, Any?>) = JSONObject().apply { f.forEach { (k, v) -> if (v != null) put(k, v) } }
private fun since(stamp: String) = if (stamp.isBlank()) "never" else ago(parseTime(stamp))
private val clockFmt = DateTimeFormatter.ofPattern("d MMM HH:mm")
private fun clock(stamp: String): String = parseTime(stamp)?.let { clockFmt.format(Instant.ofEpochMilli(it).atZone(ZoneId.systemDefault())) } ?: stamp
private fun String.words() = replace('_', ' ').replaceFirstChar { it.uppercase() }
private fun ciHealth(x: JSONObject?): String {
    if (x?.optBoolean("monitoring_suspended") == true) return "suspended"
    val h = x?.optJSONObject("health")
    val stale = x?.optInt("stale_min", 15) ?: 15
    return if (h != null) healthState(h.text("status"), h.text("checked_at"), staleMin = stale) else healthState(x?.text("health"), x?.text("checked_at"), staleMin = stale)
}

/** CMDB writes carry who made them, so the CI history shows "android". */
private fun AppVm.cm(ok: (JSONObject) -> String, vararg body: Pair<String, Any?>, onFail: () -> Unit = {}) =
    act(okMsg = ok, onFail = onFail, body = arrayOf(*body, "actor" to "android"))

// ---------------------------------------------------------------- loading
private data class Load(val data: JSONObject? = null, val error: String? = null, val loading: Boolean = true)

@Composable
private fun remote(key: Any, revision: Int = 0, fetch: suspend () -> JSONObject): Load {
    var state by remember(key) { mutableStateOf(Load()) }
    LaunchedEffect(key, revision) {
        state = state.copy(error = null, loading = true)
        state = try { Load(fetch(), null, false) } catch (e: CancellationException) { throw e } catch (e: Exception) {
            state.copy(error = e.message ?: "Could not reach the hub", loading = false)
        }
    }
    return state
}

private suspend fun AppVm.view(v: String, slug: String = "", fresh: Boolean = true) = api.lab(v, slug, fresh).also {
    if (it.has("error") && !it.isNull("error")) throw IllegalStateException(it.optString("error"))
}

/**
 * The CMDB screens' list: [RefreshList] padding and gaps with pull-to-refresh. The spinner only shows for a pull
 * the user started (auto-refresh timers stay silent); first loads show a skeleton through [loadState].
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun CmList(modifier: Modifier, loading: Boolean = false, onRefresh: (() -> Unit)? = null, content: LazyListScope.() -> Unit) {
    var pulled by remember { mutableStateOf(false) }
    LaunchedEffect(loading) { if (!loading) pulled = false }
    val list: @Composable () -> Unit = {
        LazyColumn(Modifier.fillMaxSize(), contentPadding = ScreenPad, verticalArrangement = Arrangement.spacedBy(Space.gap), content = content)
    }
    if (onRefresh == null) Box(modifier.fillMaxSize()) { list() }
    else PullToRefreshBox(isRefreshing = pulled && loading, onRefresh = { pulled = true; onRefresh() }, modifier = modifier.fillMaxSize()) { list() }
}

/** Skeleton on the first load, a quiet progress line on reloads, an [ErrorState] with retry on failure. */
private fun LazyListScope.loadState(r: Load, skeleton: Int = 4, retry: () -> Unit) {
    if (r.loading && r.data == null && r.error == null) item(key = "__skeleton") { SkeletonList(skeleton) }
    r.error?.let { e -> item(key = "__error") { ErrorState(e, onRetry = retry) } }
}

// ---------------------------------------------------------------- building blocks
private fun typeIcon(t: String): ImageVector = when (t) {
    "server" -> Icons.Outlined.Dns
    "guest" -> Icons.Outlined.Computer
    "service" -> Icons.Outlined.Widgets
    "compose" -> Icons.Outlined.Layers
    "route" -> Icons.Outlined.Link
    "datastore" -> Icons.Outlined.Storage
    "backup" -> Icons.Outlined.Backup
    "cluster" -> Icons.Outlined.Hub
    "group" -> Icons.Outlined.Folder
    else -> Icons.Outlined.Info
}

@Composable
fun CiIcon(type: String, size: Dp = 36.dp) {
    IconTile(typeIcon(type), LocalHub.current.series(ciTypeInfo(type).series), size, ciTypeInfo(type).label)
}

@Composable
private fun stateColor(s: String): Color {
    val h = LocalHub.current
    return when (s) {
        "up", "fresh", "running", "done", "verified", "ok", "resolved" -> h.good
        "down", "failed", "critical", "high" -> h.crit
        "stale", "ageing", "queued", "medium", "proposed", "probable", "partial", "degraded", "error", "flagged", "checking" -> h.warn
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
}

@Composable
fun Pill(text: String, color: Color = MaterialTheme.colorScheme.onSurfaceVariant, dot: Boolean = false) {
    Row(Modifier.background(color.copy(alpha = 0.13f), RoundedCornerShape(50)).padding(horizontal = Space.s, vertical = Space.xxs),
        verticalAlignment = Alignment.CenterVertically) {
        if (dot) { Box(Modifier.size(7.dp).background(color, RoundedCornerShape(50))); Spacer(Modifier.width(Space.xs)) }
        Text(text, color = color, style = MaterialTheme.typography.labelMedium, maxLines = 1)
    }
}

@Composable private fun HealthPill(s: String) = Pill(HEALTH_LABEL[s] ?: s, stateColor(s), dot = true)
@Composable private fun FreshPill(f: String) = Pill(FRESH_LABEL[f.ifBlank { "missing" }] ?: f, stateColor(f.ifBlank { "missing" }), dot = true)
@Composable private fun ConfPill(e: JSONObject) = when {
    e.text("state") == "proposed" -> Pill("proposed", LocalHub.current.warn)
    e.text("confidence").let { it.isNotBlank() && it != "verified" } -> Pill(e.text("confidence"), LocalHub.current.warn)
    else -> Pill("verified", LocalHub.current.good)
}
@Composable private fun SevPill(s: String) = Pill(s.ifBlank { "unrated" }, stateColor(s))

@Composable
private fun sevColor(s: String): Color {
    val h = LocalHub.current
    return when (s) {
        "confirmed_down" -> h.crit; "expected_impact" -> h.serious; "degraded" -> h.warn
        "not_running" -> MaterialTheme.colorScheme.outline; else -> h.neutral
    }
}

/** [SyndexCard] without inner padding: CMDB rows lay out their own (clickable lines run edge to edge). */
@Composable
private fun Card(modifier: Modifier = Modifier, accent: Color? = null, onClick: (() -> Unit)? = null, content: @Composable () -> Unit) =
    SyndexCard(modifier, accent = accent, onClick = onClick, padding = 0.dp, content = content)

@Composable
private fun CiRow(key: String, name: String, sub: String = "", type: String = ciType(key), trailing: (@Composable RowScope.() -> Unit)? = null, onClick: (() -> Unit)?) {
    Card(onClick = onClick) {
        Row(Modifier.padding(horizontal = Space.m, vertical = Space.gap), verticalAlignment = Alignment.CenterVertically) {
            CiIcon(type)
            Spacer(Modifier.width(Space.m))
            Column(Modifier.weight(1f)) {
                Text(name.ifBlank { ciFallbackName(key) }, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
                if (sub.isNotBlank()) Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2, overflow = TextOverflow.Ellipsis)
            }
            if (trailing != null) Row(horizontalArrangement = Arrangement.spacedBy(Space.s), verticalAlignment = Alignment.CenterVertically, content = trailing)
        }
    }
}

@Composable
private fun Muted(text: String) = Text(text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)

@Composable
private fun KeyValue(k: String, v: @Composable () -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = Space.xs), verticalAlignment = Alignment.Top) {
        Text(k, Modifier.width(118.dp), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Box(Modifier.weight(1f)) { v() }
    }
}

@Composable
private fun Tile(icon: ImageVector, label: String, value: String, note: String, modifier: Modifier, tone: Color? = null, meter: Float? = null, onClick: () -> Unit) {
    if (meter == null) { StatTile(label, value, modifier.fillMaxHeight(), note = note, icon = icon, tone = tone, onClick = onClick); return }
    // StatTile plus a meter bar (data confidence)
    SyndexCard(modifier.fillMaxHeight(), accent = tone?.takeIf { it == LocalHub.current.crit }, onClick = onClick, padding = 14.dp) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(icon, null, Modifier.size(16.dp), tint = tone ?: MaterialTheme.colorScheme.primary)
            Spacer(Modifier.width(Space.s))
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Spacer(Modifier.height(Space.xs))
        Text(value, style = MaterialTheme.typography.headlineMedium, color = tone ?: MaterialTheme.colorScheme.onSurface, maxLines = 1)
        Text(note, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
        Spacer(Modifier.height(Space.s))
        LinearProgressIndicator(progress = { meter }, Modifier.fillMaxWidth().height(Space.xs + 1.dp), color = tone ?: MaterialTheme.colorScheme.primary,
            trackColor = MaterialTheme.colorScheme.surfaceContainerHigh, drawStopIndicator = {})
    }
}

@Composable
private fun TileRow(content: @Composable RowScope.() -> Unit) =
    Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(Space.gap), content = content)

@Composable
private fun SearchBox(value: String, change: (String) -> Unit, label: String) =
    OutlinedTextField(value, { change(it.take(160)) }, Modifier.fillMaxWidth(), placeholder = { Text(label) }, singleLine = true,
        leadingIcon = { Icon(Icons.Outlined.Search, null) },
        trailingIcon = if (value.isNotEmpty()) { { IconButton(onClick = { change("") }) { Icon(Icons.Outlined.Close, "Clear") } } } else null,
        shape = RoundedCornerShape(Radius.sheet))

@Composable
private fun ChipRow(options: List<Pair<String, String>>, selected: String, select: (String) -> Unit) {
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(Space.s)) {
        for ((k, l) in options) FilterChip(selected == k, { select(k) }, label = { Text(l) })
    }
}

@Composable
private fun Tabs(tabs: List<Pair<String, String>>, selected: String, select: (String) -> Unit) {
    val index = tabs.indexOfFirst { it.first == selected }.coerceAtLeast(0)
    PrimaryScrollableTabRow(selectedTabIndex = index, edgePadding = 0.dp, containerColor = Color.Transparent, divider = { HorizontalDivider() }) {
        tabs.forEachIndexed { i, (k, l) -> Tab(i == index, { select(k) }, text = { Text(l, maxLines = 1) }) }
    }
}

@Composable
private fun Mono(text: String) = Text(text, style = MonoStyle)

@Composable
private fun Evidence(json: JSONObject?) {
    if (json == null || json.length() == 0) return
    SelectionContainer {
        Text(json.toString(2), Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceContainerHigh, RoundedCornerShape(Radius.chip))
            .horizontalScroll(rememberScrollState()).padding(Space.s), style = MonoStyle)
    }
}

/** Stacked severity bar, like the web impact summary. */
@Composable
private fun SeverityBar(counts: Map<String, Int>) {
    val total = counts.values.sum().coerceAtLeast(1)
    val colors = SEV_ORDER.associateWith { sevColor(it) }
    val track = MaterialTheme.colorScheme.surfaceContainerHigh
    Canvas(Modifier.fillMaxWidth().height(10.dp)) {
        drawRoundRect(track, cornerRadius = CornerRadius(size.height / 2))
        var x = 0f
        for (s in SEV_ORDER) {
            val w = size.width * (counts[s] ?: 0) / total
            if (w > 0) drawRect(colors.getValue(s), Offset(x, 0f), Size(w, size.height))
            x += w
        }
    }
}

@Composable
private fun Spark(series: List<Int>) {
    val c = MaterialTheme.colorScheme.primary
    val max = (series.maxOrNull() ?: 0).coerceAtLeast(1)
    Canvas(Modifier.fillMaxWidth().height(56.dp)) {
        val gap = 4.dp.toPx(); val w = (size.width - gap * (series.size - 1)) / series.size.coerceAtLeast(1)
        series.forEachIndexed { i, n ->
            val h = (size.height - 2) * n / max + 2
            drawRoundRect(c.copy(alpha = if (i == series.lastIndex) 1f else 0.55f), Offset(i * (w + gap), size.height - h), Size(w, h), CornerRadius(3f))
        }
    }
}

// ---------------------------------------------------------------- overview
@Composable
fun CmdbScreen(vm: AppVm, modifier: Modifier) {
    var revision by remember { mutableIntStateOf(0) }
    var query by rememberSaveable { mutableStateOf("") }
    val r = remote("cmdb_summary", revision) { vm.view("cmdb_summary") }
    var hits by remember { mutableStateOf<List<JSONObject>>(emptyList()) }
    LaunchedEffect(query) {
        val q = query.trim()
        if (q.length < 2) { hits = emptyList(); return@LaunchedEffect }
        delay(220)
        hits = try { vm.view("cmdb_search", q, fresh = false).rows("results") } catch (e: CancellationException) { throw e } catch (e: Exception) { emptyList() }
    }
    val s = r.data
    CmList(modifier, r.loading, { revision++ }) {
        item { SearchBox(query, { query = it }, "Search name, address, VM ID…") }
        if (query.trim().length >= 2) {
            if (hits.isEmpty()) item { Muted("No matches yet.") }
            items(hits, key = { "hit:" + it.text("key") }) { x ->
                CiRow(x.text("key"), x.text("name"), listOf(ciTypeInfo(x.text("type")).label, x.text("subtitle")).filter(String::isNotBlank).joinToString(" · "),
                    type = x.text("type").ifBlank { ciType(x.text("key")) }) { vm.go(Screen.Ci(x.text("key"), x.text("name"))) }
            }
            return@CmList
        }
        loadState(r) { revision++ }
        if (s == null) return@CmList
        val e = s.optJSONObject("edges") ?: JSONObject(); val g = s.optJSONObject("gaps") ?: JSONObject()
        val h = s.optJSONObject("health") ?: JSONObject(); val inc = s.optJSONObject("incidents") ?: JSONObject()
        val cis = s.optJSONObject("cis") ?: JSONObject()
        val conf = confidencePct(e); val review = needsReview(s)
        item {
            val hub = LocalHub.current
            Column(verticalArrangement = Arrangement.spacedBy(Space.gap)) {
                TileRow {
                    Tile(Icons.AutoMirrored.Outlined.List, "Configuration items", num(s.optLong("ci_total")),
                        "${num(cis.optLong("server"))} servers · ${num(cis.optLong("guest"))} guests · ${num(cis.optLong("service"))} services",
                        Modifier.weight(1f)) { vm.go(Screen.Cis()) }
                    Tile(Icons.Outlined.Hub, "Relationships", num(e.optLong("total")), "${num(e.optLong("changed_7d"))} changes in 7 days",
                        Modifier.weight(1f)) { vm.go(Screen.Quality("stale")) }
                }
                TileRow {
                    Tile(Icons.Outlined.VerifiedUser, "Data confidence", "$conf%", "verified and seen in 26 h", Modifier.weight(1f),
                        tone = if (conf >= 90) hub.good else if (conf >= 70) hub.warn else hub.crit, meter = conf / 100f) { vm.go(Screen.Quality()) }
                    Tile(Icons.Outlined.SmartToy, "Needs review", num(review.toLong()),
                        "${num(g.optLong("open"))} gaps · ${num(e.optLong("proposed") + e.optLong("unverified"))} unconfirmed links",
                        Modifier.weight(1f), tone = if (review > 0) hub.warn else hub.good) { vm.go(Screen.Quality()) }
                }
                TileRow {
                    Tile(Icons.Outlined.WarningAmber, "Open incidents", num(inc.optLong("open")), "${num(inc.optLong("d1"))} updated in 24 h",
                        Modifier.weight(1f), tone = if (inc.optInt("open") > 0) hub.warn else null) { vm.go(Screen.Incidents(status = "needs_action")) }
                    val down = h.optInt("down")
                    Tile(Icons.Outlined.MonitorHeart, "Health checks", if (down > 0) "$down down" else num(h.optLong("up")) + " up",
                        "${num(h.optLong("configured"))} configured · ${num(h.optLong("stale"))} stale", Modifier.weight(1f),
                        tone = if (down > 0) hub.crit else hub.good) { vm.go(Screen.Health) }
                }
            }
        }
        item {
            Card {
                Column(Modifier.padding(vertical = Space.xs)) {
                    NavLine(Icons.AutoMirrored.Outlined.List, "Configuration items", "Servers, VMs, services, routes and more") { vm.go(Screen.Cis()) }
                    NavLine(Icons.Outlined.Radar, "Blast radius", "Pick an item and simulate its failure") { vm.go(Screen.Cis(pickBlast = true)) }
                    NavLine(Icons.Outlined.VerifiedUser, "Data quality", "Review links, close gaps, discovery jobs") { vm.go(Screen.Quality()) }
                    NavLine(Icons.Outlined.WarningAmber, "Incidents", "Search and correlate every agent ticket") { vm.go(Screen.Incidents()) }
                    NavLine(Icons.Outlined.MonitorHeart, "Service health", "Native TCP checks, grouped by host") { vm.go(Screen.Health) }
                }
            }
        }
        val downItems = h.rows("down_items")
        if (downItems.isNotEmpty()) {
            item { SectionHeader("Down now", "${downItems.size} failing health checks") }
            items(downItems, key = { "down:" + it.text("key") }) { x ->
                CiRow(x.text("key"), x.text("name"), x.text("detail").ifBlank { since(x.text("checked_at")) }, trailing = { HealthPill("down") }) {
                    vm.go(Screen.Ci(x.text("key"), x.text("name"), "health"))
                }
            }
        }
        val days = inc.rows("by_day")
        if (days.isNotEmpty()) item {
            Card {
                Column(Modifier.padding(Space.card)) {
                    Text("Incidents opened, 14 days", style = MaterialTheme.typography.labelLarge)
                    Text("${num(inc.optLong("d7"))} updated in 7 days", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(Space.gap))
                    Spark(days.map { it.optInt("n") })
                }
            }
        }
        val hot = s.rows("hotspots")
        if (hot.isNotEmpty()) {
            item { SectionHeader("Hosting hotspots", "Guests · services per Proxmox host") }
            items(hot, key = { "hot:" + it.text("key") }) { x ->
                CiRow(x.text("key"), x.text("name"), "${x.optInt("guests")} guests · ${x.optInt("services")} services", trailing = {
                    TextButton(onClick = { vm.go(Screen.Blast(x.text("key"))) }) { Text("Blast") }
                }) { vm.go(Screen.Ci(x.text("key"), x.text("name"))) }
            }
        }
        val hotHosts = inc.rows("hot_hosts")
        if (hotHosts.isNotEmpty()) {
            item { SectionHeader("Most incidents, 7 days") }
            items(hotHosts, key = { "inc:" + it.text("key") }) { x ->
                CiRow(x.text("key"), x.text("name"), "${x.optInt("n")} incidents", trailing = { Pill("${x.optInt("n")}", LocalHub.current.warn) }) {
                    vm.go(Screen.Ci(x.text("key"), x.text("name"), "incidents"))
                }
            }
        }
        item { SectionHeader("Workers") }
        item { Workers(s) }
        val changes = s.rows("changes")
        if (changes.isNotEmpty()) {
            item { SectionHeader("Recent changes") }
            items(changes.take(15)) { x ->
                CiRow(x.text("entity"), x.text("name"), "${describeHistory(x)} · ${since(x.text("at"))}", type = x.text("type"),
                    trailing = { if (x.text("actor").isNotBlank()) Pill(x.text("actor")) }) { vm.go(Screen.Ci(x.text("entity"), x.text("name"), "history")) }
            }
        }
    }
}

@Composable
private fun NavLine(icon: ImageVector, title: String, sub: String, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = Space.card, vertical = Space.m), verticalAlignment = Alignment.CenterVertically) {
        IconTile(icon, MaterialTheme.colorScheme.tertiary, size = 34.dp)
        Spacer(Modifier.width(Space.m))
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun Workers(s: JSONObject) {
    val now = System.currentTimeMillis()
    val ref = s.optJSONObject("refresh") ?: JSONObject()
    val jobs = s.optJSONObject("jobs") ?: JSONObject(); val by = jobs.optJSONObject("by_status") ?: JSONObject()
    val h = s.optJSONObject("health") ?: JSONObject()
    val refAge = parseTime(ref.text("finished_at"))?.let { now - it } ?: Long.MAX_VALUE
    val queued = by.optInt("queued"); val oldest = parseTime(jobs.text("oldest_queued"))?.let { now - it } ?: 0
    val hAge = parseTime(h.text("last_check"))?.let { now - it } ?: Long.MAX_VALUE
    Card {
        Column(Modifier.padding(Space.card), verticalArrangement = Arrangement.spacedBy(Space.s)) {
            WorkerLine(ref.text("status") == "ok" && refAge < 26 * 3600_000L, "Topology refresh",
                if (ref.text("refresh_id").isNotBlank()) "#${ref.text("refresh_id")} ${ref.text("status")} · ${since(ref.text("finished_at").ifBlank { ref.text("started_at") })}" else "never ran")
            WorkerLine(queued == 0 || oldest < 15 * 60_000L, "Discovery worker", "$queued queued · ${by.optInt("done")} done · ${by.optInt("failed")} failed")
            WorkerLine(hAge < 10 * 60_000L, "Health worker",
                if (h.text("last_check").isNotBlank()) "last check ${since(h.text("last_check"))} · ${h.optInt("configured")} checks" else "no checks yet")
        }
    }
}

@Composable
private fun WorkerLine(ok: Boolean, title: String, line: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        HaloDot(if (ok) LocalHub.current.good else LocalHub.current.warn, 8.dp, live = !ok)
        Spacer(Modifier.width(Space.gap))
        Column {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(line, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

// ---------------------------------------------------------------- configuration items
private val CI_FILTERS = listOf("" to "All", "review" to "Needs review", "gaps" to "Has gaps", "down" to "Down", "checked" to "Health check", "pve" to "Proxmox")

@Composable
fun CisScreen(vm: AppVm, route: Screen.Cis, modifier: Modifier) {
    var revision by remember { mutableIntStateOf(0) }
    var type by rememberSaveable { mutableStateOf(route.type) }
    var query by rememberSaveable { mutableStateOf(route.filter) }
    var filter by rememberSaveable { mutableStateOf("") }
    var showRemoved by rememberSaveable { mutableStateOf(false) }
    val r = remote("cmdb_cis", revision + vm.acted.intValue) { vm.view("cmdb_cis") }
    val all = remember(r.data) { r.data?.rows("items").orEmpty() }
    val counts = remember(all) { all.groupingBy { it.text("type") }.eachCount() }
    val q = query.trim()
    val shown = remember(all, type, q, filter) {
        all.filter { x ->
            (type == "all" || x.text("type") == type) &&
                (q.isEmpty() || listOf("name", "key", "address", "host_name", "target", "vmid").any { x.text(it).contains(q, true) }) &&
                when (filter) {
                    "review" -> x.optBoolean("unverified") || x.optInt("gaps") > 0
                    "gaps" -> x.optInt("gaps") > 0
                    "down" -> ciHealth(x) == "down"
                    "checked" -> x.has("port")
                    "pve" -> x.optBoolean("pve") || x.text("type") == "guest"
                    else -> true
                }
        }.sortedWith(compareBy({ if (ciHealth(it) == "down") 0 else 1 }, { it.text("name").lowercase() }))
    }
    CmList(modifier, r.loading, { revision++ }) {
        if (route.pickBlast) item {
            Panel(accent = MaterialTheme.colorScheme.tertiary) {
                Text("Pick the item to take down", style = MaterialTheme.typography.titleSmall)
                Muted("Blast radius shows everything that would be affected, read-only.")
            }
        }
        item { SearchBox(query, { query = it }, "Filter by name, address, key, VM ID") }
        if (vm.isAdmin && !route.pickBlast) item {
            OutlinedButton(onClick = { showRemoved = true }) { Text("Removed items") }
        }
        item {
            val types = listOf("all" to "All ${all.size}") + ciTypes(counts).map { (t, n) -> t to "${ciTypeInfo(t).plural} $n" }
            ChipRow(types, type) { type = it }
        }
        item { ChipRow(CI_FILTERS, filter) { filter = it } }
        loadState(r) { revision++ }
        if (r.data != null) item { Muted("${num(shown.size.toLong())} items") }
        items(shown.take(400), key = { it.text("key") }) { x ->
            val t = x.text("type")
            val sub = buildList {
                add(ciTypeInfo(t).label)
                if (t == "guest") add("${x.text("guest_kind").uppercase()} ${x.text("vmid")} · ${x.text("runtime_state")}")
                x.text("address").takeIf { it.isNotBlank() && t != "guest" }?.let(::add)
                x.text("host_name").takeIf(String::isNotBlank)?.let { add("on $it") }
                add("${x.optInt("up")} up · ${x.optInt("down")} down")
            }.joinToString(" · ")
            CiRow(x.text("key"), x.text("name"), sub, type = t, trailing = {
                if (x.optInt("gaps") > 0) Pill("${x.optInt("gaps")} gap", LocalHub.current.warn)
                val health = ciHealth(x)
                if (health == "suspended" || x.has("port") || x.optInt("checks") > 0) HealthPill(health)
                else if (x.optBoolean("unverified")) Pill("review", LocalHub.current.warn)
            }) { if (route.pickBlast) vm.go(Screen.Blast(x.text("key"))) else vm.go(Screen.Ci(x.text("key"), x.text("name"))) }
        }
        if (shown.size > 400) item { Muted("Showing 400 of ${shown.size}. Narrow the filter.") }
    }
    if (showRemoved && vm.isAdmin && !route.pickBlast) {
        RemovedItemsDialog(vm, onDismiss = { showRemoved = false })
    }
}

@Composable
private fun RemovedItemsDialog(vm: AppVm, onDismiss: () -> Unit) {
    var revision by remember { mutableIntStateOf(0) }
    val result = remote("health_removed_items", revision) {
        JSONObject().put("keys", vm.api.labList("health_removed_items"))
    }
    val keys = result.data?.strings("keys").orEmpty()
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Removed items") },
        text = {
            LazyColumn(Modifier.fillMaxWidth().heightIn(max = 360.dp)) {
                loadState(result, skeleton = 2) { revision++ }
                if (result.data != null && keys.isEmpty()) item { Muted("No manually removed items.") }
                items(keys, key = { it }) { key ->
                    CiRow(key, ciFallbackName(key), key) {
                        onDismiss()
                        vm.go(Screen.Ci(key))
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } },
    )
}

private fun ciTypes(counts: Map<String, Int>) = dk.tdgs.agents.data.CI_TYPES.keys.filter { (counts[it] ?: 0) > 0 }.map { it to counts.getValue(it) }

// ---------------------------------------------------------------- CI detail
private val CI_TABS = listOf("overview" to "Overview", "relations" to "Relationships", "health" to "Health",
    "incidents" to "Incidents", "history" to "History", "discovery" to "Discovery")

@Composable
fun CiScreen(vm: AppVm, route: Screen.Ci, modifier: Modifier) {
    var revision by remember { mutableIntStateOf(0) }
    var tab by rememberSaveable(route.key) { mutableStateOf(route.tab) }
    var dialog by rememberSaveable { mutableStateOf("") }
    val r = remote(route.key, revision) { vm.view("cmdb_ci", route.key) }
    val d = r.data
    val n = d?.optJSONObject("node") ?: JSONObject()
    val det = d?.optJSONObject("details") ?: JSONObject()
    val key = route.key
    val retired = d?.optJSONObject("retired") != null
    val monitoring = d?.optJSONObject("health_checks")
    val suspended = monitoring?.optBoolean("monitoring_suspended") == true
    val suspendedHere = monitoring?.optBoolean("monitoring_suspended_here") == true
    val type = n.text("type").ifBlank { ciType(key) }
    val reload: () -> Unit = { revision++ }
    CmList(modifier, r.loading, reload) {
        item {
            Card {
                Column(Modifier.padding(Space.card), verticalArrangement = Arrangement.spacedBy(Space.gap)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CiIcon(type, 48.dp)
                        Spacer(Modifier.width(Space.m))
                        Column(Modifier.weight(1f)) {
                            Text(n.text("name").ifBlank { route.name.ifBlank { ciFallbackName(key) } }, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                            Text(listOf(ciTypeInfo(type).label, n.text("subtitle")).filter(String::isNotBlank).joinToString(" · "),
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    if (d != null) FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.s), verticalArrangement = Arrangement.spacedBy(Space.s)) {
                        if (suspended) HealthPill("suspended")
                        else if (det.has("port") || n.has("health")) HealthPill(ciHealth(n))
                        FreshPill(n.text("freshness"))
                        if (d.rows("gaps").isNotEmpty()) Pill("${d.rows("gaps").size} gaps", LocalHub.current.warn)
                        if (d.optInt("incident_total") > 0) Pill("${d.optInt("incident_total")} incidents")
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                        FilledTonalButton(onClick = { vm.go(Screen.Blast(key)) }) { Icon(Icons.Outlined.Radar, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.s)); Text("Blast radius") }
                        if (ciEditable(key) && d != null && !retired) OutlinedButton(onClick = { dialog = "edit" }) { Icon(Icons.Outlined.Edit, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.s)); Text("Edit") }
                    }
                }
            }
        }
        if (retired || vm.isAdmin && monitoring?.has("monitoring_suspended") == true) item {
            CiMonitoringActions(vm, key, retired, suspended, suspendedHere, reload)
        }
        item {
            val tabs = CI_TABS.map { (k, l) ->
                k to when (k) {
                    "relations" -> if (d != null) "$l ${d.rows("upstream").size + d.optInt("downstream_total")}" else l
                    "incidents" -> if (d != null && d.optInt("incident_total") > 0) "$l ${d.optInt("incident_total")}" else l
                    else -> l
                }
            }
            Tabs(tabs, tab) { tab = it }
        }
        loadState(r, retry = reload)
        if (d == null) return@CmList
        when (tab) {
            "relations" -> ciRelations(vm, d, reload)
            "health" -> item { CiHealth(vm, d, key, reload) }
            "incidents" -> ciIncidents(vm, d, key)
            "history" -> ciHistory(d)
            "discovery" -> ciDiscovery(vm, d, key, reload)
            else -> ciOverview(vm, d, key, reload)
        }
    }
    if (dialog == "edit" && d != null) EditDialog(vm, key, det, close = { dialog = "" }, saved = reload)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CiMonitoringActions(vm: AppVm, key: String, retired: Boolean, suspended: Boolean, suspendedHere: Boolean, reload: () -> Unit) {
    var confirm by remember(key) { mutableStateOf(false) }
    var archive by remember(key) { mutableStateOf(false) }
    var busy by remember(key) { mutableStateOf(false) }

    fun apply(action: String, message: String, vararg fields: Pair<String, Any?>) {
        busy = true
        vm.cm({ busy = false; reload(); vm.refreshBadge(force = true); message },
            "action" to action, "entity" to key, *fields, onFail = { busy = false })
    }

    Card {
        Column(Modifier.padding(Space.card), verticalArrangement = Arrangement.spacedBy(Space.s)) {
            if (retired) {
                Text("Removed from the Index", style = MaterialTheme.typography.titleSmall)
                if (vm.isAdmin) OutlinedButton(enabled = !busy, onClick = {
                    apply("scout_restore", "Restored. Connections return with the next topology refresh.", "by" to vm.accountName)
                }) { Text("Restore") }
            } else {
                Text("Monitoring", style = MaterialTheme.typography.titleSmall)
                if (suspended && !suspendedHere) Muted("Monitoring was suspended on a parent item.")
                FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                    if (suspendedHere) OutlinedButton(enabled = !busy, onClick = {
                        apply("health_resume", "Monitoring resumed")
                    }) { Text("Resume monitoring") }
                    else if (!suspended) OutlinedButton(enabled = !busy, onClick = { archive = false; confirm = true }) {
                        Text("Suspend monitoring")
                    }
                    TextButton(enabled = !busy, onClick = { archive = true; confirm = true }) {
                        Text("Remove from Index", color = MaterialTheme.colorScheme.error)
                    }
                }
            }
        }
    }
    if (confirm) AlertDialog(
        onDismissRequest = { confirm = false },
        title = { Text(if (archive) "Remove from Index?" else "Suspend monitoring?") },
        text = {
            Text(if (archive) "Monitoring stops for this item, its hosted items and their dedicated routes. You can restore the item from Removed items."
                else "Monitoring stops for this item, its hosted items and their dedicated routes.")
        },
        confirmButton = {
            TextButton(onClick = {
                confirm = false
                if (archive) apply("health_archive_item", "Removed from the Index", "confirm_entity" to key)
                else apply("health_suspend", "Monitoring suspended")
            }) { Text(if (archive) "Remove" else "Suspend") }
        },
        dismissButton = { TextButton(onClick = { confirm = false }) { Text("Cancel") } },
    )
}

private fun LazyListScope.ciOverview(vm: AppVm, d: JSONObject, key: String, reload: () -> Unit) {
    val n = d.optJSONObject("node") ?: JSONObject(); val det = d.optJSONObject("details") ?: JSONObject()
    val type = n.text("type").ifBlank { ciType(key) }
    item {
        Card {
            Column(Modifier.padding(Space.card)) {
                if (n.text("address").isNotBlank()) KeyValue("Address") { Mono(n.text("address")) }
                val aliases = n.strings("aliases")
                if (aliases.isNotEmpty()) KeyValue("Aliases") { Text(aliases.joinToString(", "), style = MaterialTheme.typography.bodyMedium) }
                if (type == "guest") {
                    KeyValue("Guest") { Text("${n.text("guest_kind").uppercase()} ${n.text("vmid")} on ${n.text("node").ifBlank { "?" }}") }
                    KeyValue("State") { Text("${n.text("runtime_state").ifBlank { "unknown" }} · seen ${since(n.text("observed_at"))}") }
                    if (n.text("cluster").isNotBlank()) KeyValue("Cluster") { CiLink(vm, n.text("cluster")) }
                }
                if (type == "service") d.rows("upstream").firstOrNull { it.text("kind") == "runs_on" }?.let { h ->
                    KeyValue("Runs on") { CiLink(vm, h.text("parent"), h.optJSONObject("other")?.text("name")) }
                }
                if (det.has("port")) KeyValue("Health check") {
                    Row(verticalAlignment = Alignment.CenterVertically) { Mono("${det.text("target")}:${det.text("port")}"); Spacer(Modifier.width(Space.s)); HealthPill(ciHealth(n)) }
                }
                KeyValue("Evidence") { FreshPill(n.text("freshness")) }
                KeyValue("Relationships") { Text("${d.rows("upstream").size} upstream · ${d.optInt("downstream_total")} downstream") }
            }
        }
    }
    item { WikiRefs(vm, key) }
    item { SectionHeader("Notes") }
    item {
        Card {
            Column(Modifier.padding(Space.card), verticalArrangement = Arrangement.spacedBy(Space.s)) {
                val desc = det.text("description"); val ts = det.text("troubleshooting")
                if (desc.isBlank() && ts.isBlank()) Muted(if (ciEditable(key)) "No description yet. Use Edit to add what it is, who owns it and how to troubleshoot it." else "Groups carry no notes; edit the member items instead.")
                if (desc.isNotBlank()) SelectionContainer { Text(desc, style = MaterialTheme.typography.bodyMedium) }
                if (ts.isNotBlank()) {
                    Text("Troubleshooting", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    SelectionContainer { Text(ts, style = MaterialTheme.typography.bodyMedium) }
                }
            }
        }
    }
    val gaps = d.rows("gaps")
    if (gaps.isNotEmpty()) {
        item { SectionHeader("Discovery gaps", "Missing evidence; blast radius may be incomplete here") }
        items(gaps, key = { "gap:" + it.text("gap_id") }) { g -> GapCard(vm, g, showSubject = false, after = reload) }
    }
    val obs = d.rows("observations")
    if (obs.isNotEmpty()) {
        item { SectionHeader("Observed runtime") }
        items(obs) { o ->
            val meta = o.optJSONObject("metadata")
            val st = o.text("state")
            CiRow(key, "${o.text("kind")} · ${o.text("service")}",
                listOfNotNull(meta?.text("compose_project")?.takeIf(String::isNotBlank)?.let { "compose $it" }, meta?.text("ports")?.takeIf(String::isNotBlank))
                    .joinToString(" · ").ifBlank { o.text("host") } + " · " + since(o.text("observed_at")),
                trailing = { Pill(st, stateColor(if (st == "running") "running" else if (st == "failed") "down" else "stopped"), dot = true) }, onClick = null)
        }
    }
    d.optJSONObject("depends")?.let { dep ->
        item { SectionHeader("Maintenance preview", "What taking this down touches directly") }
        item {
            Card {
                Column(Modifier.padding(Space.card)) {
                    val wl = dep.rows("workloads")
                    KeyValue("Workloads") { Text(if (wl.isEmpty()) "—" else "${wl.count { it.text("state") == "running" }} running of ${wl.size}") }
                    val eps = dep.rows("endpoints")
                    KeyValue("Checked endpoints") {
                        if (eps.isEmpty()) Text("—") else Column(verticalArrangement = Arrangement.spacedBy(Space.xs)) {
                            eps.forEach { e -> Row(verticalAlignment = Alignment.CenterVertically) {
                                CiLink(vm, e.text("entity"), e.text("name")); Spacer(Modifier.width(Space.s))
                                if (e.text("health").isNotBlank()) HealthPill(e.text("health"))
                            } }
                        }
                    }
                    val ri = dep.rows("recent_incidents")
                    KeyValue("Recent incidents") { Text(if (ri.isEmpty()) "None in 30 days" else "${ri.size} in 30 days") }
                    val alt = dep.rows("alternatives")
                    KeyValue("Alternatives") {
                        if (alt.isEmpty()) Text("No failover recorded") else Column {
                            alt.forEach { a -> Row(verticalAlignment = Alignment.CenterVertically) {
                                CiLink(vm, a.text("provider"), a.optJSONObject("label")?.text("name"))
                                if (a.optBoolean("shares_proxmox_host")) { Spacer(Modifier.width(Space.s)); Pill("same PVE host", LocalHub.current.warn) }
                                if (a.optBoolean("shares_datastore")) { Spacer(Modifier.width(Space.s)); Pill("same datastore", LocalHub.current.warn) }
                            } }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun CiLink(vm: AppVm, key: String, name: String? = null) =
    Text(name?.ifBlank { null } ?: ciFallbackName(key), Modifier.clickable { vm.go(Screen.Ci(key, name.orEmpty())) },
        color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)

private fun LazyListScope.ciRelations(vm: AppVm, d: JSONObject, reload: () -> Unit) {
    val up = d.rows("upstream"); val down = d.rows("downstream")
    item { SectionHeader("Depends on (${up.size})") }
    if (up.isEmpty()) item { Muted("Nothing recorded upstream.") }
    relGroups(vm, up, upstream = true, reload)
    item { SectionHeader("Depended on by (${d.optInt("downstream_total")})") }
    if (down.isEmpty()) item { Muted("Nothing depends on this.") }
    relGroups(vm, down, upstream = false, reload)
    if (d.optInt("downstream_total") > down.size) item { Muted("Showing ${down.size}. Use the web map for the rest.") }
    val past = d.rows("past")
    if (past.isNotEmpty()) {
        item { SectionHeader("Past relationships (${past.size})") }
        items(past) { e ->
            CiRow(e.text("parent"), "${ciFallbackName(e.text("child"))} → ${ciFallbackName(e.text("parent"))}",
                "${relKind(e.text("kind")).label} · ${e.text("state")} ${since(e.text("retired_at").ifBlank { e.text("last_seen") })}", onClick = null)
        }
    }
}

private fun LazyListScope.relGroups(vm: AppVm, edges: List<JSONObject>, upstream: Boolean, reload: () -> Unit) {
    for ((kind, list) in edges.groupBy { it.text("kind") }) {
        item(key = "relh:$upstream:$kind") {
            val k = relKind(kind)
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = Space.xs)) {
                Box(Modifier.size(8.dp).background(LocalHub.current.series(k.series), RoundedCornerShape(50)))
                Spacer(Modifier.width(Space.s))
                Text("${if (upstream) k.label else k.down} · ${list.size}", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        items(list, key = { "rel:$upstream:${it.text("child")}|${it.text("parent")}|${it.text("kind")}" }) { e -> RelCard(vm, e, upstream, reload) }
    }
}

@Composable
private fun RelCard(vm: AppVm, e: JSONObject, upstream: Boolean, reload: () -> Unit) {
    var open by rememberSaveable { mutableStateOf(false) }
    var retire by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    val other = if (upstream) e.text("parent") else e.text("child")
    val o = e.optJSONObject("other") ?: JSONObject()
    Card(Modifier.animateContentSize(), onClick = { open = !open }) {
        Column(Modifier.padding(horizontal = Space.m, vertical = Space.gap), verticalArrangement = Arrangement.spacedBy(Space.s)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                CiIcon(o.text("type").ifBlank { ciType(other) }, 32.dp)
                Spacer(Modifier.width(Space.gap))
                Column(Modifier.weight(1f)) {
                    Text(o.text("name").ifBlank { ciFallbackName(other) }, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(o.text("subtitle"), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
                }
                Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(Space.xs)) { ConfPill(e); FreshPill(e.text("freshness")) }
            }
            if (open) {
                Text("${e.text("source")} · first seen ${clock(e.text("first_seen"))} · last seen ${since(e.text("last_seen"))}" +
                    if (e.text("requirement") == "optional") " · optional" else "", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Evidence(e.optJSONObject("evidence"))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                    TextButton(onClick = { vm.go(Screen.Ci(other, o.text("name"))) }) { Text("Open item") }
                    if (relPending(e)) {
                        Button(enabled = !busy, onClick = { busy = true; review(vm, e, true, { busy = false }, reload) }) { Icon(Icons.Outlined.Check, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.s)); Text("Approve") }
                        OutlinedButton(enabled = !busy, onClick = { busy = true; review(vm, e, false, { busy = false }, reload) }) { Icon(Icons.Outlined.Close, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.s)); Text("Reject") }
                    } else TextButton(onClick = { retire = true }) { Text("Retire") }
                }
            }
        }
    }
    if (retire) PromptDialog("Retire relationship",
        "${ciFallbackName(e.text("child"))} ${relKind(e.text("kind")).label.lowercase()} ${ciFallbackName(e.text("parent"))}\n\nIt moves to history and stops counting for blast radius. A refresh that still sees it adds it again.",
        "Why (optional)", "Retire") { note ->
        retire = false
        if (note != null) vm.cm({ reload(); "Relationship retired" }, "action" to "cmdb_rel_retire", "child" to e.text("child"),
            "parent" to e.text("parent"), "kind" to e.text("kind"), "notes" to note.ifBlank { "retired in Syndex Android" })
    }
}

private fun review(vm: AppVm, e: JSONObject, approve: Boolean, done: () -> Unit, reload: () -> Unit) =
    vm.cm({ done(); reload(); if (approve) "Relationship approved" else "Relationship rejected" },
        "action" to "cmdb_rel_review", "decision" to if (approve) "approve" else "reject",
        "child" to e.text("child"), "parent" to e.text("parent"), "kind" to e.text("kind"), onFail = done)

@Composable
private fun CiHealth(vm: AppVm, d: JSONObject, key: String, reload: () -> Unit) {
    val det = d.optJSONObject("details") ?: JSONObject(); val h = d.optJSONObject("health"); val n = d.optJSONObject("node") ?: JSONObject()
    val paused = d.optJSONObject("health_checks")?.optBoolean("monitoring_suspended") == true
    val s = if (paused) "suspended" else ciHealth(n)
    var target by rememberSaveable(key) { mutableStateOf(det.text("target").ifBlank { n.text("address") }) }
    var port by rememberSaveable(key) { mutableStateOf(det.text("port")) }
    var rev by remember(key) { mutableIntStateOf(0) }
    val typed = remote("hc:$key", rev) { vm.view("health_ci", key) }
    val checks = typed.data?.rows("checks").orEmpty()
    val again = { rev++; reload() }
    var editing by remember(key) { mutableStateOf<JSONObject?>(null) }
    var removing by remember(key) { mutableStateOf<JSONObject?>(null) }
    var sending by remember(key) { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(Space.gap)) {
        // Send agent: a degraded/down item gets the Dispatcher (its open INC-H, or the item itself; 'health_dispatch')
        val disp = typed.data?.optJSONObject("dispatch")
        val busy = disp != null && disp.text("status") in setOf("queued", "running")
        if (!paused && (busy || s == "degraded" || s == "down")) Card {
            Column(Modifier.padding(Space.card), verticalArrangement = Arrangement.spacedBy(Space.s)) {
                if (busy) {
                    Text("Dispatcher ${if (disp!!.text("status") == "queued") "queued" else "working on this"} since ${since(disp.text("at"))}",
                        style = MaterialTheme.typography.titleSmall)
                    Muted(if (disp.text("status") == "queued") "It starts when the running fix agent finishes." else "Any fix plan waits for your approval in Needs you.")
                } else {
                    Text(if (s == "down") "Down" else "Degraded", style = MaterialTheme.typography.titleSmall)
                    Muted("Send the Dispatcher: it checks the host read-only over SSH, finds the cause and proposes one fix plan for your approval.")
                    val fin = disp?.text("finished_at").orEmpty()
                    if (fin.isNotBlank() && (parseTime(fin) ?: 0L) > System.currentTimeMillis() - 7 * 86_400_000L)
                        Muted("Last agent ${since(fin)}: ${disp!!.text("fix_status").ifBlank { disp.text("status") }}" +
                            disp.text("summary").takeIf { it.isNotBlank() }?.let { " · ${it.take(220)}" }.orEmpty())
                    Button(onClick = { sending = true }) { Text("Send agent") }
                }
            }
        }
        if (sending) PromptDialog("Send agent", "The Dispatcher investigates $key and proposes one fix plan for your approval.",
            "Instructions (optional), e.g. check only, change nothing", "Send") { note ->
            sending = false
            if (note != null) vm.cm({ x -> again(); (x.text("ticket").takeIf { it.isNotBlank() && it != "INC-H-null" }?.let { "$it: " } ?: "") +
                    if (x.text("run") == "queued") "Queued as #${x.optString("position", "?")} - starts when the running fix agent finishes" else "Dispatcher sent - it reports in Agents in a few minutes" },
                "action" to "health_dispatch", "entity" to key, "instructions" to note.take(600))
        }
        if (checks.isNotEmpty()) {   // typed checks from site/health/checks (worst one sets the CI's health)
            Card {
                Column(Modifier.padding(Space.card), verticalArrangement = Arrangement.spacedBy(Space.gap)) {
                    Text("Health checks", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                    checks.forEach { c ->
                        val st = if (paused) "suspended" else healthState(c.text("status"), c.text("checked_at"), staleMin = (c.optInt("interval", 120) * 3 + 120) / 60)
                        Column(verticalArrangement = Arrangement.spacedBy(Space.xxs)) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                                Text(c.text("name"), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                                if (!c.optBoolean("enabled", true)) Pill("off")
                                if (c.text("edited").isNotBlank()) Pill("edited")
                                Pill(c.text("kind"))
                                HealthPill(st)
                            }
                            if (c.text("detail").isNotBlank()) Mono(c.text("detail"))
                            val up = listOf("uptime_24h", "uptime_7d").map { if (c.isNull(it) || !c.has(it)) "–" else "${c.optDouble(it)}%" }
                            Text("${if (c.text("checked_at").isNotBlank()) since(c.text("checked_at")) else "awaiting first run"} · uptime 24h ${up[0]} / 7d ${up[1]}" +
                                " · every ${c.optInt("interval", 120) / 60} min" +
                                (c.text("note").takeIf { it.isNotBlank() }?.let { "\n$it" } ?: "") +
                                (c.text("edited").takeIf { it.isNotBlank() }?.let { "\nEdited in the app ${since(it)}; differs from ${c.text("file").ifBlank { "its file" }} until tools/health.py edits --write" } ?: ""),
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Row(horizontalArrangement = Arrangement.spacedBy(Space.xs)) {
                                TextButton(onClick = { editing = c }) { Text("Edit") }
                                if (c.text("edited").isNotBlank()) TextButton(onClick = {
                                    vm.cm({ again(); "Back to the file version" }, "action" to "health_revert", "id" to c.text("id"))
                                }) { Text("Revert to file") }
                                TextButton(onClick = { removing = c }) { Text("Remove", color = MaterialTheme.colorScheme.error) }
                            }
                        }
                    }
                }
            }
        }
        editing?.let { c -> HealthCheckEditDialog(vm, c) { spec ->
            editing = null
            if (spec != null) vm.cm({ x -> again(); if (x.optInt("changed") == 0) "No change"
                    else "Saved - live now. Copy it into ${x.text("file").ifBlank { "its file" }} with tools/health.py edits --write" },
                "action" to "health_edit", "id" to c.text("id"), "spec" to spec)
        } }
        removing?.let { c -> AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text("Remove ${c.text("name")}?") },
            text = { Text("For a service that no longer exists: the check stops, its open incident closes, and later syncs leave it out " +
                "until it is deleted from ${c.text("file").ifBlank { "its file" }} (tools/health.py sync --only ${c.text("id")} brings it back).") },
            confirmButton = { TextButton(onClick = {
                removing = null
                vm.cm({ x -> again(); "Removed ${x.text("removed")}" + (x.text("file").takeIf { it.isNotBlank() }?.let { " - delete it from $it too" } ?: "") },
                    "action" to "health_remove", "id" to c.text("id"))
            }) { Text("Remove", color = MaterialTheme.colorScheme.error) } },
            dismissButton = { TextButton(onClick = { removing = null }) { Text("Cancel") } },
        ) }
        Card {
            Column(Modifier.padding(Space.card)) {
                if (paused || det.has("port")) KeyValue("Status") { HealthPill(s) }
                if (det.has("port")) {
                    KeyValue("Endpoint") { Mono("${det.text("target")}:${det.text("port")} (TCP)") }
                    KeyValue("Checked") { Text(if (h != null) since(h.text("checked_at")) else "awaiting first check") }
                    if (h?.text("detail")?.isNotBlank() == true) KeyValue("Detail") { Mono(h.text("detail")) }
                } else Muted(if (checks.isNotEmpty()) "Typed checks above own this CI's health; a TCP port here is only used for CIs without them."
                             else "No health check. Add a TCP port and the health worker checks it every 2 minutes.")
            }
        }
        if (!paused && (det.has("port") || checks.isNotEmpty())) {  // ignore: for services you only start now and then (lab_cmdb_health_ignore)
            val ign = d.optJSONObject("health_ignore")
            var ask by remember(key) { mutableStateOf(false) }
            Card {
                Column(Modifier.padding(Space.card), verticalArrangement = Arrangement.spacedBy(Space.s)) {
                    if (ign != null) {
                        Text("Ignored" + (ign.text("reason").takeIf { it.isNotBlank() }?.let { ": $it" } ?: ""), style = MaterialTheme.typography.titleSmall)
                        Muted("Still checked, but never counted or listed as down.")
                        OutlinedButton(onClick = { vm.cm({ again(); "Watching again" }, "action" to "cmdb_health_unignore", "entity" to key) }) { Text("Watch again") }
                    } else {
                        Muted("Only start this now and then? Ignore it: checks keep running, but it is never counted or listed as down.")
                        OutlinedButton(onClick = { ask = true }) { Text("Ignore health") }
                    }
                }
            }
            if (ask) PromptDialog("Ignore health", "Until you watch it again.", "Reason (optional)", "Ignore") { note ->
                ask = false
                if (note != null) vm.cm({ again(); "Ignored" }, "action" to "cmdb_health_ignore", "entity" to key, "reason" to note, "by" to "robin")
            }
        }
        if (ciEditable(key)) Card {
            Column(Modifier.padding(Space.card), verticalArrangement = Arrangement.spacedBy(Space.s)) {
                Text("Check configuration", style = MaterialTheme.typography.titleSmall)
                Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                    OutlinedTextField(target, { target = it.take(64) }, Modifier.weight(1.6f), label = { Text("Address") }, singleLine = true)
                    OutlinedTextField(port, { port = it.filter(Char::isDigit).take(5) }, Modifier.weight(1f), label = { Text("TCP port") }, singleLine = true)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                    Button(enabled = port.toIntOrNull() in 1..65535 && target.isNotBlank(), onClick = {
                        vm.cm({ reload(); "Health check saved" }, "action" to "cmdb_edit", "entity" to key,
                            "details" to jsonOf("target" to target.trim(), "port" to port.trim()))
                    }) { Text("Save check") }
                    if (det.has("port")) TextButton(onClick = {
                        port = ""
                        vm.cm({ reload(); "Health check removed" }, "action" to "cmdb_edit", "entity" to key, "details" to jsonOf("target" to "", "port" to ""))
                    }) { Text("Remove check") }
                }
            }
        }
        val hist = d.rows("history").filter { it.text("kind") == "health" }
        if (hist.isNotEmpty()) {
            SectionHeader("State changes")
            Card { Column(Modifier.padding(Space.card)) { hist.forEachIndexed { i, x -> TimelineLine(x.optJSONObject("evidence")?.text("status").orEmpty(), clock(x.text("at")), null,
                stateColor(x.optJSONObject("evidence")?.text("status").orEmpty()), first = i == 0, last = i == hist.lastIndex) } } }
        }
    }
}

/** Edit a typed health check field by field (types and help from the hub's health-fields.json, as on the web). */
@Composable
private fun HealthCheckEditDialog(vm: AppVm, c: JSONObject, onDone: (JSONObject?) -> Unit) {
    val kind = c.text("kind")
    val schema = remote("hfields") { vm.api.healthFields() }
    val sc = remember(schema.data) { schema.data?.let(::CheckSchema) }
    val fields = remember(c, sc) { mutableStateListOf<CheckField>().apply { if (sc != null) addAll(sc.fieldsOf(kind, c.optJSONObject("spec") ?: JSONObject())) } }
    var error by remember(c) { mutableStateOf<String?>(null) }
    var adding by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = { onDone(null) },
        title = { Text("Edit ${c.text("name")} ($kind)") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(Space.s)) {
                Text("Live as soon as you save; the worker validates it before the next run. Copy it into " +
                    "${c.text("file").ifBlank { "its file" }} with tools/health.py edits --write, or the file keeps the old version.",
                    style = MaterialTheme.typography.bodySmall)
                if (sc == null) { if (schema.error != null) Text(schema.error, color = MaterialTheme.colorScheme.error) else LinearProgressIndicator(Modifier.fillMaxWidth()) }
                else {
                    val required = sc.required(kind)
                    fields.forEachIndexed { i, x ->
                        val help = sc.help(kind, x.name)
                        val label = x.name + if (x.name in required) " *" else ""
                        val hint = help?.let { (d, t) -> (if (d.isNotBlank()) "default $d · " else "") + t }
                        Column {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(label, style = MaterialTheme.typography.labelLarge, modifier = Modifier.weight(1f))
                                if (x.name !in required) TextButton(onClick = { fields.removeAt(i) }) { Text("Remove") }
                            }
                            when (x.type) {
                                "bool" -> Chips(listOf("" to "default" + (help?.first?.takeIf { it.isNotBlank() }?.let { " ($it)" } ?: ""), "true" to "true", "false" to "false"), x.text) { v -> fields[i] = x.copy(text = v) }
                                "table" -> {
                                    x.entries.forEachIndexed { j, (k, v) ->
                                        Row(horizontalArrangement = Arrangement.spacedBy(Space.xs), verticalAlignment = Alignment.CenterVertically) {
                                            OutlinedTextField(k, { nk -> fields[i] = x.copy(entries = x.entries.toMutableList().also { it[j] = nk to v }) }, Modifier.weight(1f), singleLine = true, label = { Text("key") })
                                            OutlinedTextField(v, { nv -> fields[i] = x.copy(entries = x.entries.toMutableList().also { it[j] = k to nv }) }, Modifier.weight(1.3f), singleLine = true, label = { Text("value") })
                                            IconButton(onClick = { fields[i] = x.copy(entries = x.entries.filterIndexed { n, _ -> n != j }) }) { Icon(Icons.Outlined.Close, "Remove entry") }
                                        }
                                    }
                                    TextButton(onClick = { fields[i] = x.copy(entries = x.entries + ("" to "")) }) { Icon(Icons.Outlined.Add, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.s)); Text("Entry") }
                                }
                                else -> OutlinedTextField(x.text, { v -> fields[i] = x.copy(text = v) }, Modifier.fillMaxWidth(),
                                    singleLine = x.name != "note", minLines = if (x.name == "note") 2 else 1,
                                    placeholder = if (x.type == "list") ({ Text("comma separated") }) else null,
                                    textStyle = if (x.name == "note") MaterialTheme.typography.bodyMedium else MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                                    keyboardOptions = if (x.type == "number") KeyboardOptions(keyboardType = KeyboardType.Number) else KeyboardOptions.Default)
                            }
                            if (hint != null) Text(hint, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    val free = sc.types(kind).keys.filter { k -> fields.none { it.name == k } }
                    if (free.isNotEmpty()) Box {
                        OutlinedButton(onClick = { adding = true }) { Text("Add a field…") }
                        DropdownMenu(adding, { adding = false }) {
                            free.forEach { k -> DropdownMenuItem(text = { Text(k) }, onClick = { adding = false; fields += sc.field(k, sc.types(kind)[k] ?: "raw", null) }) }
                        }
                    }
                    error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                }
            }
        },
        confirmButton = { TextButton(enabled = sc != null, onClick = {
            try { onDone(sc!!.read(kind, fields)) } catch (e: IllegalArgumentException) { error = e.message }
        }) { Text("Save check") } },
        dismissButton = { TextButton(onClick = { onDone(null) }) { Text("Cancel") } },
    )
}
/** One entry of a vertical timeline: a halo dot on a rail that connects to the entries above and below. */
@Composable
private fun TimelineEntry(color: Color, first: Boolean, last: Boolean, modifier: Modifier = Modifier, live: Boolean = false,
                          content: @Composable ColumnScope.() -> Unit) {
    val rail = MaterialTheme.colorScheme.outlineVariant
    Row(modifier.fillMaxWidth().height(IntrinsicSize.Min)) {
        Column(Modifier.width(Space.xl).fillMaxHeight(), horizontalAlignment = Alignment.CenterHorizontally) {
            Box(Modifier.width(2.dp).height(Space.xs).background(if (first) Color.Transparent else rail))
            HaloDot(color, 6.dp, live = live)
            Box(Modifier.width(2.dp).weight(1f).background(if (last) Color.Transparent else rail))
        }
        Spacer(Modifier.width(Space.s))
        Column(Modifier.weight(1f).padding(top = Space.xxs, bottom = if (last) Space.xxs else Space.l),
            verticalArrangement = Arrangement.spacedBy(Space.xxs), content = content)
    }
}

@Composable
private fun TimelineLine(title: String, time: String, actor: String?, color: Color, first: Boolean, last: Boolean) {
    TimelineEntry(color, first, last) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(time, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (!actor.isNullOrBlank()) { Spacer(Modifier.width(Space.s)); Pill(actor, MaterialTheme.colorScheme.tertiary) }
        }
        Text(title, style = MaterialTheme.typography.bodyMedium)
    }
}

private fun LazyListScope.ciIncidents(vm: AppVm, d: JSONObject, key: String) {
    val rows = d.rows("incidents")
    if (rows.isEmpty()) item { EmptyState(Icons.Outlined.VerifiedUser, "No incidents", "Nothing has been recorded for this item.", tint = LocalHub.current.good) }
    items(rows, key = { "inc:" + it.text("ticket") }) { i -> IncidentCard(vm, i, key) }
    if (d.optInt("incident_total") > rows.size) item {
        TextButton(onClick = { vm.go(Screen.Incidents(server = d.optJSONObject("node")?.text("address")?.ifBlank { null } ?: ciAddr(key))) }) {
            Text("All ${d.optInt("incident_total")} incidents")
        }
    }
}

@Composable
private fun IncidentCard(vm: AppVm, i: JSONObject, root: String?) {
    Card(onClick = { vm.go(Screen.Incident(i.text("ticket"))) }) {
        Column(Modifier.padding(horizontal = Space.card, vertical = Space.gap), verticalArrangement = Arrangement.spacedBy(Space.xs)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(i.text("ticket"), style = MonoStyle, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.weight(1f)); SevPill(i.text("severity"))
            }
            Text(i.text("title"), style = MaterialTheme.typography.titleSmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text(listOf(i.text("status").words(), since(i.text("updated_at")), i.text("service"), i.text("server").ifBlank { i.text("host") },
                if (i.text("recheck_requested_at").isNotBlank()) "queued for re-investigation" else "",
                if (i.text("mitigation_applied_at").isNotBlank()) "mitigated, patch check weekly" else "")
                .filter(String::isNotBlank).joinToString(" · "), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            val host = i.text("host")
            val r = root ?: if (host.isNotBlank()) "server:$host" else null
            if (r != null) TextButton(onClick = { vm.go(Screen.Blast(r, i.text("opened_at").ifBlank { i.text("updated_at") }.ifBlank { null }, i.text("ticket"))) },
                contentPadding = PaddingValues(0.dp)) { Icon(Icons.Outlined.Radar, null, Modifier.size(16.dp)); Spacer(Modifier.width(Space.s)); Text("Blast at that time") }
        }
    }
}

private val HIST_COLOR = mapOf("edit" to "--s1", "health" to "--s6", "discovery" to "--s7", "relation" to "--s3", "gap" to "--s4")

private fun LazyListScope.ciHistory(d: JSONObject) {
    val h = d.rows("history")
    if (h.isEmpty()) { item { Muted("No changes recorded yet.") }; return }
    item {
        Card {
            Column(Modifier.padding(Space.card)) {
                h.forEachIndexed { i, x -> TimelineLine(describeHistory(x), "${clock(x.text("at"))} · ${x.text("kind")}", x.text("actor"),
                    LocalHub.current.series(HIST_COLOR[x.text("kind")] ?: "--neutral"), first = i == 0, last = i == h.lastIndex) }
            }
        }
    }
}

private fun LazyListScope.ciDiscovery(vm: AppVm, d: JSONObject, key: String, reload: () -> Unit) {
    val n = d.optJSONObject("node") ?: JSONObject()
    if (ciEditable(key)) item { DiscoveryForm(vm, key, n, reload) }
    else item { Muted("Discovery runs per server, service or guest. Open a member item to queue it.") }
    val jobs = d.rows("jobs")
    item { SectionHeader("Recent jobs") }
    if (jobs.isEmpty()) item { Muted("No discovery jobs yet.") }
    items(jobs, key = { "job:" + it.text("job_id") }) { j -> JobCard(vm, j, showItem = false) }
}

@Composable
private fun DiscoveryForm(vm: AppVm, key: String, n: JSONObject, reload: () -> Unit) {
    var target by rememberSaveable(key) { mutableStateOf(n.text("address")) }
    var message by rememberSaveable(key) { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val type = ciType(key)
    val pve = type == "guest" || n.strings("guests_hosted").isNotEmpty()
    Card {
        Column(Modifier.padding(Space.card), verticalArrangement = Arrangement.spacedBy(Space.s)) {
            Text("Ask the discovery agent", style = MaterialTheme.typography.titleSmall)
            Muted("The worker connects through the jumphost, lists containers and running or failed units${if (pve) " and Proxmox guests" else ""}, and records them here. Your message is context only, never shell input.")
            OutlinedTextField(target, { target = it.take(64) }, Modifier.fillMaxWidth(), label = { Text("Target address") }, singleLine = true,
                isError = target.isNotBlank() && !isLabAddress(target))
            OutlinedTextField(message, { message = it.take(1500); findLabAddress(message)?.let { a -> target = a } }, Modifier.fillMaxWidth(),
                label = { Text("Message") }, placeholder = { Text("e.g. moved to 192.0.2.23 last week; check the compose project") }, minLines = 2, maxLines = 5)
            Button(enabled = !busy && isLabAddress(target), onClick = {
                busy = true
                vm.cm({ busy = false; message = ""; reload(); "Discovery #${it.text("job_id")} queued" },
                    "action" to "cmdb_discover", "entity" to key, "target" to target.trim(), "message" to message,
                    "subject" to if (type == "service") ciFallbackName(key) else n.text("name"), "inspect_proxmox" to pve, onFail = { busy = false })
            }) { Icon(Icons.Outlined.SmartToy, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.s)); Text("Queue discovery") }
        }
    }
}

@Composable
private fun JobCard(vm: AppVm, j: JSONObject, showItem: Boolean) {
    val entity = j.text("entity")
    CiRow(entity, if (showItem) j.text("name").ifBlank { ciFallbackName(entity) } else "#${j.text("job_id")} · ${j.text("target")}",
        listOfNotNull(if (showItem) "#${j.text("job_id")} · ${j.text("target")}" else null,
            j.optJSONObject("result")?.text("note")?.ifBlank { null } ?: j.text("message").ifBlank { null }, since(j.text("created_at"))).joinToString(" · "),
        type = j.text("type").ifBlank { ciType(entity) }, trailing = { Pill(j.text("status"), stateColor(j.text("status"))) }
    ) { vm.go(Screen.Ci(entity, j.text("name"), "discovery")) }
}

@Composable
private fun EditDialog(vm: AppVm, key: String, det: JSONObject, close: () -> Unit, saved: () -> Unit) {
    var name by rememberSaveable { mutableStateOf(det.text("name")) }
    var desc by rememberSaveable { mutableStateOf(det.text("description")) }
    var ts by rememberSaveable { mutableStateOf(det.text("troubleshooting")) }
    var busy by remember { mutableStateOf(false) }
    AlertDialog(onDismissRequest = { if (!busy) close() }, title = { Text("Edit details") },
        text = {
            Column(Modifier.heightIn(max = 480.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(Space.s)) {
                OutlinedTextField(name, { name = it.take(120) }, label = { Text("Display name") }, singleLine = true)
                OutlinedTextField(desc, { desc = it.take(1500) }, label = { Text("Description") }, placeholder = { Text("What this is, who uses it") }, minLines = 2, maxLines = 5)
                OutlinedTextField(ts, { ts = it.take(1500) }, label = { Text("Troubleshooting") }, placeholder = { Text("Where logs live, restart steps, known issues") }, minLines = 2, maxLines = 6)
                if (busy) CircularProgressIndicator()
            }
        },
        dismissButton = { TextButton(close, enabled = !busy) { Text("Cancel") } },
        confirmButton = {
            TextButton(enabled = !busy, onClick = {
                busy = true
                vm.cm({ saved(); close(); "Saved" }, "action" to "cmdb_edit", "entity" to key,
                    "details" to jsonOf("name" to name, "description" to desc, "troubleshooting" to ts), onFail = { busy = false })
            }) { Text("Save") }
        })
}

// ---------------------------------------------------------------- gaps
@Composable
private fun GapCard(vm: AppVm, g: JSONObject, showSubject: Boolean, after: () -> Unit) {
    var ask by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val id = g.text("gap_id"); val subject = g.text("subject")
    Card(onClick = if (showSubject) ({ vm.go(Screen.Ci(subject)) }) else null) {
        Column(Modifier.padding(horizontal = Space.card, vertical = Space.gap), verticalArrangement = Arrangement.spacedBy(Space.s)) {
            if (showSubject) Row(verticalAlignment = Alignment.CenterVertically) {
                CiIcon(ciType(subject), 28.dp); Spacer(Modifier.width(Space.s))
                Text(ciFallbackName(subject), style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Text(g.text("reason"), style = if (showSubject) MaterialTheme.typography.bodyMedium else MaterialTheme.typography.titleSmall)
            if (g.text("needed").isNotBlank()) Text(g.text("needed"), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) { Pill(g.text("kind")); Pill("w${g.text("weight")}") }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                FilledTonalButton(enabled = !busy, onClick = {
                    busy = true
                    vm.cm({ busy = false; after(); "Discovery #${it.text("job_id")} queued" }, "action" to "cmdb_discover_gap", "gap_id" to id, onFail = { busy = false })
                }) { Icon(Icons.Outlined.SmartToy, null, Modifier.size(16.dp)); Spacer(Modifier.width(Space.s)); Text("Discovery agent") }
                TextButton(onClick = { ask = "resolve" }) { Text("Mark fixed") }
                TextButton(onClick = { ask = "dismiss" }) { Text("Dismiss") }
            }
        }
    }
    if (ask.isNotEmpty()) {
        val dismiss = ask == "dismiss"
        PromptDialog(if (dismiss) "Dismiss gap" else "Mark gap fixed",
            if (dismiss) "The gap stays closed even if discovery reports it again." else "The gap re-opens if discovery reports it again.",
            "Note (optional)", if (dismiss) "Dismiss" else "Mark fixed") { note ->
            ask = ""
            if (note != null) vm.cm({ after(); if (dismiss) "Gap dismissed" else "Gap closed" },
                "action" to if (dismiss) "cmdb_gap_dismiss" else "cmdb_gap_resolve", "gap_id" to id, "notes" to note)
        }
    }
}

// ---------------------------------------------------------------- blast radius
@Composable
fun BlastScreen(vm: AppVm, route: Screen.Blast, modifier: Modifier) {
    var historical by rememberSaveable { mutableStateOf(route.at != null) }
    var revision by remember { mutableIntStateOf(0) }
    val hidden = remember { mutableStateListOf<String>() }
    var query by rememberSaveable { mutableStateOf("") }
    var openItem by rememberSaveable { mutableStateOf<String?>(null) }
    val r = remote(route to historical, revision) {
        vm.view("blast", jsonOf("root" to route.root, "depth" to 6, "at" to route.at?.takeIf { historical }).toString())
    }
    val d = r.data
    val sum = d?.optJSONObject("summary")
    val items = d?.rows("items").orEmpty()
    val counts = SEV_ORDER.associateWith { s -> items.count { it.text("severity") == s } }
    CmList(modifier, r.loading, { revision++ }) {
        item {
            Card {
                Column(Modifier.padding(Space.card), verticalArrangement = Arrangement.spacedBy(Space.gap)) {
                    val root = sum?.optJSONObject("root")
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CiIcon(root?.text("type")?.ifBlank { null } ?: ciType(route.root), 44.dp)
                        Spacer(Modifier.width(Space.m))
                        Column(Modifier.weight(1f)) {
                            Text(root?.text("name")?.ifBlank { null } ?: ciFallbackName(route.root), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                            Text(listOfNotNull(route.ticket, if (historical) "At ${clock(route.at.orEmpty())}" else "Current topology", "read-only failure preview").joinToString(" · "),
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    if (d != null) {
                        Text("${items.size} affected", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
                        SeverityBar(counts)
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.s), verticalArrangement = Arrangement.spacedBy(Space.s)) {
                            for (s in SEV_ORDER) if ((counts[s] ?: 0) > 0) FilterChip(s !in hidden, { if (s in hidden) hidden.remove(s) else hidden.add(s) },
                                label = { Text("${counts[s]} ${SEV_LABEL[s]?.lowercase()}") },
                                leadingIcon = { Box(Modifier.size(9.dp).background(sevColor(s), RoundedCornerShape(50))) })
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                        OutlinedButton(onClick = { vm.go(Screen.Ci(route.root)) }) { Text("Open item") }
                        if (route.at != null) TextButton(onClick = { historical = !historical }) { Text(if (historical) "Use current topology" else "Use incident time") }
                    }
                }
            }
        }
        loadState(r) { revision++ }
        if (d == null) return@CmList
        if (items.isEmpty()) {
            item {
                EmptyState(Icons.Outlined.Radar, "No impact could be traced", "Check relationship coverage in Data quality.") {
                    FilledTonalButton(onClick = { vm.go(Screen.Quality("gaps")) }) { Text("Open discovery gaps") }
                }
            }
            return@CmList
        }
        if (items.size > 8) item { SearchBox(query, { query = it }, "Filter affected items") }
        val q = query.trim()
        for (s in SEV_ORDER) {
            if (s in hidden) continue
            val list = items.filter { it.text("severity") == s && (q.isEmpty() || it.optJSONObject("label")?.text("name").orEmpty().contains(q, true) || it.text("entity").contains(q, true)) }
            if (list.isEmpty()) continue
            item(key = "sev:$s") {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = Space.s)) {
                    Box(Modifier.size(width = 4.dp, height = 18.dp).background(sevColor(s), RoundedCornerShape(Radius.xs)))
                    Spacer(Modifier.width(Space.s))
                    Text("${SEV_LABEL[s]} · ${list.size}", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                }
            }
            items(list, key = { "it:" + it.text("entity") }) { it -> ImpactRow(vm, it, openItem == it.text("entity")) { openItem = if (openItem == it.text("entity")) null else it.text("entity") } }
        }
    }
}

@Composable
private fun ImpactRow(vm: AppVm, it: JSONObject, open: Boolean, toggle: () -> Unit) {
    val entity = it.text("entity"); val label = it.optJSONObject("label")
    val path = it.rows("path"); val sev = it.text("severity")
    val dist = it.optInt("dist", path.size - 1)
    Card(Modifier.animateContentSize(), onClick = toggle) {
        Row(Modifier.height(IntrinsicSize.Min)) {
            Box(Modifier.width(4.dp).fillMaxHeight().background(sevColor(sev)))
            Column(Modifier.padding(horizontal = Space.m, vertical = Space.gap), verticalArrangement = Arrangement.spacedBy(Space.s)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    CiIcon(label?.text("type")?.ifBlank { null } ?: ciType(entity), 30.dp)
                    Spacer(Modifier.width(Space.gap))
                    Column(Modifier.weight(1f)) {
                        Text(label?.text("name")?.ifBlank { null } ?: ciFallbackName(entity), style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text("${SEV_LABEL[sev]} · $dist hop${if (dist == 1) "" else "s"}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    path.lastOrNull()?.text("via")?.takeIf(String::isNotBlank)?.let { v -> Pill(relKind(v).down.lowercase()) }
                }
                if (it.text("reason").isNotBlank()) Text(it.text("reason"), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = if (open) Int.MAX_VALUE else 2, overflow = TextOverflow.Ellipsis)
                if (open) {
                    Text("Dependency path", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    path.forEachIndexed { i, p ->
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().clickable { vm.go(Screen.Ci(p.text("key"), p.text("name"))) }.padding(vertical = Space.xxs)) {
                            Icon(if (i == 0) Icons.Outlined.RadioButtonChecked else Icons.Outlined.SubdirectoryArrowRight, null,
                                Modifier.padding(start = (i.coerceAtMost(4) * 6).dp).size(16.dp), tint = MaterialTheme.colorScheme.primary)
                            Spacer(Modifier.width(Space.s))
                            Text(p.text("name").ifBlank { ciFallbackName(p.text("key")) }, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.primary, modifier = Modifier.weight(1f))
                            if (p.text("via").isNotBlank()) Text(relKind(p.text("via")).down.lowercase(), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                        TextButton(onClick = { vm.go(Screen.Ci(entity, label?.text("name").orEmpty())) }) { Text("Open item") }
                        TextButton(onClick = { vm.go(Screen.Blast(entity)) }) { Text("Its blast radius") }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------- data quality
private val Q_TABS = listOf("review" to "Review", "gaps" to "Gaps", "stale" to "Stale", "jobs" to "Jobs", "closed" to "Closed")

@Composable
fun QualityScreen(vm: AppVm, route: Screen.Quality, modifier: Modifier) {
    var tab by rememberSaveable { mutableStateOf(route.tab) }
    var revision by remember { mutableIntStateOf(0) }
    val sumR = remote("q_summary", revision) { vm.view("cmdb_summary") }
    val rev = remote("q_review", revision) { vm.view("cmdb_review") }
    val jobs = remote("q_jobs:$tab", revision) { if (tab == "jobs") vm.view("cmdb_jobs") else JSONObject() }
    val after: () -> Unit = { revision++ }
    val s = sumR.data; val rv = rev.data
    CmList(modifier, rev.loading || sumR.loading || jobs.loading, { revision++ }) {
        if (s != null) item {
            val e = s.optJSONObject("edges") ?: JSONObject(); val g = s.optJSONObject("gaps") ?: JSONObject()
            val conf = confidencePct(e); val hub = LocalHub.current
            val tone = if (conf >= 90) hub.good else if (conf >= 70) hub.warn else hub.crit
            Card {
                Column(Modifier.padding(Space.card), verticalArrangement = Arrangement.spacedBy(Space.m)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(contentAlignment = Alignment.Center) {
                            CircularProgressIndicator(progress = { conf / 100f }, Modifier.size(72.dp), color = tone, strokeWidth = 7.dp,
                                trackColor = MaterialTheme.colorScheme.surfaceContainerHigh)
                            Text("$conf%", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        }
                        Spacer(Modifier.width(Space.l))
                        Column(Modifier.weight(1f)) {
                            Text("${num(e.optLong("verified_fresh"))} of ${num(e.optLong("total"))} relationships are verified and seen in 26 h.",
                                style = MaterialTheme.typography.titleSmall)
                            val fr = e.optJSONObject("by_freshness")
                            Text("${num(g.optLong("open"))} open gaps on ${num(g.optLong("subjects"))} items · ${num(e.optLong("proposed"))} proposed, ${num(e.optLong("unverified"))} probable · " +
                                "${num((fr?.optLong("ageing") ?: 0) + (fr?.optLong("stale") ?: 0))} not seen recently",
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    HorizontalDivider()
                    Workers(s)
                }
            }
        }
        item {
            val c = mapOf("review" to rv?.rows("proposed")?.size, "gaps" to rv?.rows("gaps")?.size, "stale" to rv?.optInt("stale_total"), "closed" to rv?.rows("closed")?.size)
            Tabs(Q_TABS.map { (k, l) -> k to (c[k]?.takeIf { it > 0 }?.let { "$l $it" } ?: l) }, tab) { tab = it }
        }
        loadState(if (tab == "jobs") jobs else rev) { revision++ }
        when (tab) {
            "review" -> if (rv != null) {
                val list = rv.rows("proposed")
                item { Muted(if (list.isEmpty()) "Nothing to review. Every current relationship is verified." else "Links an agent or refresh proposed, or matched only probably. Approving makes them count in blast radius.") }
                items(list, key = { "p:${it.text("child")}|${it.text("parent")}|${it.text("kind")}" }) { x -> ReviewCard(vm, x, after) }
            }
            "gaps" -> if (rv != null) {
                val list = rv.rows("gaps")
                val withAddr = list.filter { isLabAddress(it.optJSONObject("discovery")?.text("target").orEmpty()) }
                item { Muted(if (list.isEmpty()) "No open gaps." else "Missing evidence, highest impact first. Blast radius can be incomplete here.") }
                if (withAddr.isNotEmpty()) item {
                    var busy by remember { mutableStateOf(false) }
                    Button(enabled = !busy, onClick = {
                        busy = true
                        withAddr.take(10).forEach { g -> vm.cm({ "Discovery #${it.text("job_id")} queued" }, "action" to "cmdb_discover_gap", "gap_id" to g.text("gap_id")) }
                        after()
                    }) { Icon(Icons.Outlined.SmartToy, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.s)); Text("Send top ${minOf(10, withAddr.size)} to discovery agent") }
                }
                items(list, key = { "g:" + it.text("gap_id") }) { g -> GapCard(vm, g, showSubject = true, after = after) }
            }
            "stale" -> if (rv != null) {
                val list = rv.rows("stale")
                item { Muted(if (list.isEmpty()) "Every current relationship was seen in the last 26 hours." else "${rv.optInt("stale_total")} relationships not seen by discovery in 26 hours. Open an item to re-run discovery.") }
                items(list, key = { "s:${it.text("child")}|${it.text("parent")}|${it.text("kind")}" }) { x ->
                    CiRow(x.text("child"), "${x.text("child_name").ifBlank { ciFallbackName(x.text("child")) }} → ${x.text("parent_name").ifBlank { ciFallbackName(x.text("parent")) }}",
                        "${relKind(x.text("kind")).label} · ${x.text("source")} · seen ${since(x.text("last_seen"))}", trailing = { FreshPill(x.text("freshness")) }) {
                        vm.go(Screen.Ci(x.text("child"), x.text("child_name"), "discovery"))
                    }
                }
            }
            "jobs" -> jobs.data?.let { j ->
                val c = j.optJSONObject("counts") ?: JSONObject()
                item { Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) { c.keys().asSequence().sorted().forEach { k -> Pill("${c.optInt(k)} $k", stateColor(k)) } } }
                val list = j.rows("jobs")
                if (list.isEmpty()) item { Muted("No discovery jobs yet.") }
                items(list, key = { "j:" + it.text("job_id") }) { x -> JobCard(vm, x, showItem = true) }
            }
            "closed" -> if (rv != null) {
                val list = rv.rows("closed")
                if (list.isEmpty()) item { Muted("No closed gaps.") }
                items(list, key = { "c:" + it.text("gap_id") }) { g ->
                    CiRow(g.text("subject"), g.text("reason"), listOf(g.text("status"), g.text("resolution"), since(g.text("resolved_at"))).filter(String::isNotBlank).joinToString(" · "),
                        trailing = {
                            TextButton(onClick = { vm.cm({ after(); "Gap reopened" }, "action" to "cmdb_gap_reopen", "gap_id" to g.text("gap_id")) }) { Text("Reopen") }
                        }) { vm.go(Screen.Ci(g.text("subject"))) }
                }
            }
        }
    }
}

@Composable
private fun ReviewCard(vm: AppVm, x: JSONObject, after: () -> Unit) {
    var busy by remember { mutableStateOf(false) }
    var open by rememberSaveable { mutableStateOf(false) }
    Card(Modifier.animateContentSize(), onClick = { open = !open }) {
        Column(Modifier.padding(horizontal = Space.card, vertical = Space.gap), verticalArrangement = Arrangement.spacedBy(Space.s)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                CiIcon(ciType(x.text("child")), 28.dp); Spacer(Modifier.width(Space.s))
                Text(x.text("child_name").ifBlank { ciFallbackName(x.text("child")) }, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                ConfPill(x)
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(relKind(x.text("kind")).label.lowercase(), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.width(110.dp))
                CiIcon(ciType(x.text("parent")), 22.dp); Spacer(Modifier.width(Space.s))
                Text(x.text("parent_name").ifBlank { ciFallbackName(x.text("parent")) }, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Text("${x.text("source")} · seen ${since(x.text("last_seen"))}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (open) {
                Evidence(x.optJSONObject("evidence"))
                Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                    TextButton(onClick = { vm.go(Screen.Ci(x.text("child"), x.text("child_name"), "relations")) }) { Text("Open child") }
                    TextButton(onClick = { vm.go(Screen.Ci(x.text("parent"), x.text("parent_name"), "relations")) }) { Text("Open parent") }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                Button(enabled = !busy, onClick = { busy = true; review(vm, x, true, { busy = false }, after) }) { Icon(Icons.Outlined.Check, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.s)); Text("Approve") }
                OutlinedButton(enabled = !busy, onClick = { busy = true; review(vm, x, false, { busy = false }, after) }) { Text("Reject") }
            }
        }
    }
}

// ---------------------------------------------------------------- health
private val H_SEG = listOf("" to "All", "down" to "Down", "degraded" to "Degraded", "error" to "Check broken", "asleep" to "Asleep",
    "ignored" to "Ignored", "suspended" to "Suspended", "stale" to "Check stale", "up" to "Up", "unchecked" to "No check")

@Composable
fun HealthScreen(vm: AppVm, modifier: Modifier) {
    var revision by remember { mutableIntStateOf(0) }
    var seg by rememberSaveable { mutableStateOf("") }
    var query by rememberSaveable { mutableStateOf("") }
    LaunchedEffect(Unit) { vm.healthSeg.value?.let { seg = it; vm.healthSeg.value = null } }   // top-bar badge tap: down / degraded
    val r = remote("health", revision) { vm.view("cmdb_cis") }
    LaunchedEffect(Unit) { while (true) { delay(30_000); revision++ } }
    val all = remember(r.data) { r.data?.rows("items").orEmpty() }
    val names = remember(all) { all.associate { it.text("key") to it.text("name") } }
    // same set as lab_health_cis(): typed checks (checks > 0) or a legacy TCP port
    val checks = remember(all) { all.filter { it.has("port") || it.optInt("checks") > 0 } }
    val counts = checks.groupingBy { ciHealth(it) }.eachCount()
    val q = query.trim()
    val shown = checks.filter { x -> (seg.isEmpty() || ciHealth(x) == seg) &&
        (q.isEmpty() || listOf("name", "key", "target", "host_name").any { x.text(it).contains(q, true) }) }
    // backup CIs (group:backup:<pbs>:<guest>) get one "Backups" card per PBS, like the web page
    val cardOf = { x: JSONObject -> when (x.text("type")) {
        "server" -> x.text("key"); "backup" -> "group:backup:" + x.text("address")
        else -> "server:" + x.text("address").ifBlank { x.text("target") } } }
    val rank = { l: List<JSONObject> -> l.count { ciHealth(it) == "down" } * 1000 + l.count { ciHealth(it) == "degraded" } }
    val byHost = shown.groupBy(cardOf).toList().sortedWith(compareBy({ -rank(it.second) }, { it.first }))
    CmList(modifier, r.loading, { revision++ }) {
        item { ChipRow(H_SEG.map { (k, l) -> k to "$l ${if (k.isEmpty()) checks.size else counts[k] ?: 0}" }, seg) { seg = it } }
        item { SearchBox(query, { query = it }, "Filter checks") }
        loadState(r) { revision++ }
        if (r.data != null && shown.isEmpty()) item {
            if (checks.isEmpty()) EmptyState(Icons.Outlined.MonitorHeart, "No health checks configured",
                "Typed checks are deployed from site/health/checks; a TCP port on a CI's Health tab is the quick fallback.")
            else EmptyState(Icons.Outlined.SearchOff, "No checks match", "Clear the filter or pick another state.", tint = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        items(byHost, key = { "h:" + it.first }) { (card, list) ->
            val backups = card.startsWith("group:backup:")
            val host = if (backups) "server:" + card.removePrefix("group:backup:") else card
            val down = list.count { ciHealth(it) == "down" }; val warn = list.count { ciHealth(it) == "degraded" }
            val hostName = names[host]?.ifBlank { null } ?: host.removePrefix("server:")
            val hub = LocalHub.current
            Card(accent = if (down > 0) hub.crit else if (warn > 0) hub.warn else null) {
                Column(Modifier.padding(vertical = Space.s)) {
                    Row(Modifier.fillMaxWidth().clickable { vm.go(Screen.Ci(host, names[host].orEmpty())) }.padding(horizontal = Space.card, vertical = Space.s),
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                        CiIcon(if (backups) "backup" else "server", 32.dp); Spacer(Modifier.width(Space.xs))
                        Text(if (backups) "Backups · $hostName" else hostName, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                        if (down > 0) Pill("$down down", LocalHub.current.crit)
                        if (warn > 0) Pill("$warn warning", LocalHub.current.warn)
                        val up = list.count { ciHealth(it) == "up" }
                        if (up > 0 && down == 0 && warn == 0) Pill("$up ok", LocalHub.current.good)
                    }
                    list.sortedBy { it.text("name").lowercase() }.forEach { x ->
                        val st = ciHealth(x)
                        Row(Modifier.fillMaxWidth().clickable { vm.go(Screen.Ci(x.text("key"), x.text("name"), "health")) }.padding(horizontal = Space.card, vertical = Space.s),
                            verticalAlignment = Alignment.CenterVertically) {
                            Box(Modifier.width(32.dp), contentAlignment = Alignment.Center) { HaloDot(stateColor(st), 6.dp, live = st == "down") }
                            Spacer(Modifier.width(Space.m))
                            Column(Modifier.weight(1f)) {
                                Text(x.text("name"), style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                val what = if (x.optInt("checks") > 0) "${x.optInt("checks")} check${if (x.optInt("checks") == 1) "" else "s"}" else "${x.text("target")}:${x.text("port")} TCP"
                                Text("$what · ${if (x.text("checked_at").isNotBlank()) since(x.text("checked_at")) else "never"}",
                                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                            Spacer(Modifier.width(Space.s))
                            Pill(HEALTH_LABEL[st] ?: st, stateColor(st))
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------- incidents
private val INC_STATUS = listOf("needs_action", "analyzing", "not_investigated", "agent_report", "agent_error", "resolved", "false_positive",
    "suppressed", "benign", "blip", "known", "external_outage")

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun IncidentsScreen(vm: AppVm, route: Screen.Incidents, modifier: Modifier) {
    var query by rememberSaveable { mutableStateOf(route.query) }
    var service by rememberSaveable { mutableStateOf("") }
    var server by rememberSaveable { mutableStateOf(route.server) }
    var severity by rememberSaveable { mutableStateOf("") }
    var source by rememberSaveable { mutableStateOf("") }
    var status by rememberSaveable { mutableStateOf(route.status) }
    var period by rememberSaveable { mutableStateOf("") }
    var pve by rememberSaveable { mutableStateOf(false) }
    var filters by rememberSaveable { mutableStateOf(route.server.isNotBlank() || route.status.isNotBlank()) }
    var page by rememberSaveable { mutableIntStateOf(1) }
    fun request() = jsonOf("q" to query.trim().ifBlank { null }, "service" to service.trim().ifBlank { null }, "server" to server.trim().ifBlank { null },
        "severity" to severity.ifBlank { null }, "source" to source.ifBlank { null }, "status" to status.ifBlank { null },
        "period" to period.ifBlank { null }, "server_type" to if (pve) "pve" else null, "around" to route.around).toString()
    var submitted by rememberSaveable { mutableStateOf(request()) }
    var revision by remember { mutableIntStateOf(0) }
    val r = remote(submitted to page, revision + vm.acted.intValue) { vm.view("incidents", JSONObject(submitted).put("page", page).toString()) }
    val rows = r.data?.rows("rows").orEmpty(); val total = r.data?.optInt("total") ?: 0
    var bulk by remember { mutableStateOf(false) }
    fun apply() { submitted = request(); page = 1; revision++ }
    CmList(modifier, r.loading, { revision++ }) {
        if (route.around != null) item { Muted("Incidents on the same server within 30 minutes of ${route.around}") }
        item { SearchBox(query, { query = it }, "Ticket, title, host or monitor") }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                Button(onClick = ::apply) { Text("Search") }
                TextButton(onClick = { filters = !filters }) { Text(if (filters) "Hide filters" else "Filters") }
            }
        }
        if (filters) item {
            Card {
                Column(Modifier.padding(Space.card), verticalArrangement = Arrangement.spacedBy(Space.s)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                        OutlinedTextField(service, { service = it.take(120) }, Modifier.weight(1f), label = { Text("Service") }, singleLine = true)
                        OutlinedTextField(server, { server = it.take(120) }, Modifier.weight(1f), label = { Text("Server or IP") }, singleLine = true)
                    }
                    Text("Severity", style = MaterialTheme.typography.labelMedium)
                    ChipRow(listOf("" to "Any") + listOf("critical", "high", "medium", "low", "info", "unrated").map { it to it.words() }, severity) { severity = it }
                    Text("Status", style = MaterialTheme.typography.labelMedium)
                    ChipRow(listOf("" to "Any") + INC_STATUS.map { it to it.words() }, status) { status = it }
                    Text("Source and period", style = MaterialTheme.typography.labelMedium)
                    ChipRow(listOf("" to "All", "health" to "Health", "kuma" to "Kuma", "wazuh" to "Wazuh", "overseer" to "Overseer", "dispatch" to "Dispatcher"), source) { source = it }
                    ChipRow(listOf("" to "All time", "24h" to "24 hours", "7d" to "7 days", "30d" to "30 days"), period) { period = it }
                    FilterChip(pve, { pve = !pve }, label = { Text("Proxmox VE hosts only") })
                    Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                        Button(onClick = ::apply) { Text("Apply") }
                        TextButton(onClick = { query = ""; service = ""; server = ""; severity = ""; source = ""; status = ""; period = ""; pve = false; apply() }) { Text("Clear") }
                    }
                }
            }
        }
        loadState(r) { revision++ }
        r.data?.let { d ->
            val recheckable = d.optInt("recheckable"); val queued = d.optInt("rechecks_queued"); val perHour = d.optInt("budget_per_hour", 12)
            item { Muted((if (total == 0) "No incidents match these filters." else "${num(total.toLong())} incidents") +
                (if (queued > 0) " · $queued queued for re-investigation, the Wazuh agent works through $perHour per hour" else "")) }
            if (recheckable > 0) item {
                OutlinedButton(onClick = { bulk = true }) {
                    Text(if (recheckable > 1) "Re-investigate all ${num(recheckable.toLong())} Wazuh findings" else "Re-investigate 1 Wazuh finding")
                }
            }
        }
        items(rows, key = { "i:" + it.text("ticket") }) { row -> IncidentCard(vm, row, null) }
        if (page > 1 || page * 50 < total) item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                TextButton(onClick = { page-- }, enabled = page > 1) { Text("Previous") }
                Text("Page $page of ${(total + 49) / 50}")
                TextButton(onClick = { page++ }, enabled = page * 50 < total) { Text("Next") }
            }
        }
    }
    val d0 = r.data
    if (bulk && d0 != null) {
        val recheckable = d0.optInt("recheckable"); val perHour = d0.optInt("budget_per_hour", 12)
        val take = minOf(recheckable, 100); val hrs = take.toDouble() / perHour.coerceAtLeast(1)
        PromptDialog("Re-investigate $take finding${if (take > 1) "s" else ""}?",
            "Every Wazuh finding matching these filters${if (recheckable > 100) " (the 100 most recent)" else ""} is queued for a fresh analysis: web search for new advisories and patches, read-only checks on the host.\n\n" +
                "The agent keeps its budget of $perHour per hour, so this takes about " +
                (if (hrs < 1) "${maxOf(5, (hrs * 60).toInt())} minutes" else "%.1f hours".format(hrs).replace(".0 ", " ")) +
                ". Kuma outages and findings with a check already scheduled (snoozed or mitigated) are skipped.",
            "Optional context for every analysis", "Queue them") { t ->
            bulk = false
            if (t != null) vm.act({ x -> "${x.optInt("queued")} queued" + (if (x.optInt("busy") > 0) " · ${x.optInt("busy")} already running" else "") +
                    (if (x.optInt("skipped_scheduled") > 0) " · ${x.optInt("skipped_scheduled")} already scheduled" else "") + " · done in about ${x.optString("eta_hours")} h" }, wazuh = true,
                undo = { x -> arrayOf("action" to "cancel_recheck", "ids" to x.optJSONArray("ids")) },
                body = arrayOf("action" to "queue_recheck", "filters" to JSONObject(submitted), "note" to t))
        }
    }
}

@Composable
fun IncidentScreen(vm: AppVm, route: Screen.Incident, modifier: Modifier) {
    var revision by remember { mutableIntStateOf(0) }
    // lab_incident_detail (sql/incidents.sql): row + timeline + related + source detail
    val r = remote(route.ticket, revision + vm.acted.intValue) { vm.view("incident", route.ticket) }
    val row = r.data?.optJSONObject("incident")
    var wazuhId by rememberSaveable { mutableStateOf<String?>(null) }
    var again by remember { mutableStateOf(false) }
    CmList(modifier, r.loading, { revision++ }) {
        loadState(r) { revision++ }
        if (row == null && r.data != null) item { Muted(if (r.data?.text("error") == "not found" || r.data?.text("error").isNullOrBlank()) "This ticket could not be found." else r.data!!.text("error")) }
        if (row == null) return@CmList
        item {
            Card {
                Column(Modifier.padding(Space.card), verticalArrangement = Arrangement.spacedBy(Space.s)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(route.ticket, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.weight(1f)); SevPill(row.text("severity"))
                    }
                    Text(row.text("title"), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                    Text(listOf("opened ${clock(row.text("opened_at"))}", "updated ${since(row.text("updated_at"))}")
                        .joinToString(" · "), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    IncidentStepper(row.text("status"))
                    if (row.text("summary").isNotBlank()) SelectionContainer { Text(row.text("summary"), style = MaterialTheme.typography.bodyMedium) }
                    if (row.text("mitigation_applied_at").isNotBlank()) Text("Temporary mitigation since ${clock(row.text("mitigation_applied_at"))}; the agent checks for a patch every 7 days.",
                        style = MaterialTheme.typography.bodySmall, color = LocalHub.current.warn)
                    val busy = row.text("status") in listOf("analyzing", "remediating"); val queued = row.text("recheck_requested_at").isNotBlank()
                    if (row.text("source") in listOf("kuma", "wazuh", "health") && row.text("source_id").isNotBlank())
                        Button(onClick = { again = true }, enabled = !busy && !queued) {
                            Text(when { busy -> "Agent working…"; queued -> "Queued for re-investigation"; else -> "Re-investigate" })
                        }
                }
            }
        }
        val host = row.text("host"); val service = row.text("service")
        if (host.isNotBlank()) {
            item { SectionHeader("Affected configuration items") }
            if (service.isNotBlank()) item { CiRow("service:$host:$service", service, "Service on ${row.text("server").ifBlank { host }}") { vm.go(Screen.Ci("service:$host:$service", service)) } }
            item { CiRow("server:$host", row.text("server").ifBlank { host }, host) { vm.go(Screen.Ci("server:$host", row.text("server"))) } }
            item {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                    FilledTonalButton(onClick = { vm.go(Screen.Blast("server:$host", row.text("opened_at").ifBlank { row.text("updated_at") }.ifBlank { null }, route.ticket)) }) {
                        Icon(Icons.Outlined.Radar, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.s)); Text("Blast at that time")
                    }
                    OutlinedButton(onClick = { vm.go(Screen.Incidents(around = route.ticket)) }) { Text("Nearby ±30 min") }
                }
            }
        }
        val d = r.data!!
        val timeline = d.rows("timeline")
        item { SectionHeader("Timeline", "${timeline.size} event${if (timeline.size == 1) "" else "s"}") }
        if (timeline.isEmpty()) item { EmptyState(Icons.Outlined.History, "No events recorded", tint = MaterialTheme.colorScheme.onSurfaceVariant) }
        else item(key = "timeline") {
            Card { Column(Modifier.padding(Space.card)) {
                timeline.forEachIndexed { n, e -> IncidentEvent(vm, e, first = n == 0, last = n == timeline.lastIndex) }
            } }
        }
        val rel = d.optJSONObject("related") ?: JSONObject()
        listOf("parent" to "Parent incident", "children" to "Carried incidents", "same_check" to "Same check before",
            "same_monitor" to "Same monitor before", "same_bundle" to "Same kind of finding", "same_case" to "Same error before",
            "same_target" to "Same item, other incidents", "nearby" to "Same host, ±30 minutes").forEach { (k, label) ->
            val list = rel.rows(k)
            if (list.isNotEmpty()) {
                item { SectionHeader(label, "${list.size}") }
                items(list, key = { "$k:" + it.text("ticket") }) { i -> IncidentCard(vm, i, null) }
            }
        }
        rel.rows("status_page").forEach { s -> item(key = "sp:" + s.text("id")) {
            Card { Column(Modifier.padding(horizontal = Space.card, vertical = Space.gap)) {
                Text("Status page: " + s.text("title"), style = MaterialTheme.typography.titleSmall)
                Text(listOf(s.text("state"), s.text("impact"), clock(s.text("started_at"))).filter(String::isNotBlank).joinToString(" · "),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } }
        } }
        val source = row.text("source"); val id = row.text("source_id")
        if (id.isNotBlank() && source in listOf("kuma", "wazuh")) item {
            CiRow("unknown", "Open ${source.words()} record", id, type = "unknown") {
                if (source == "wazuh") wazuhId = id else vm.go(Screen.RunS(source, id))
            }
        }
        val target = row.text("target")
        if (source == "health" && target.isNotBlank()) item {
            CiRow(target, "Open health check", target, type = ciType(target)) { vm.go(Screen.Ci(target, tab = "health")) }
        }
        if (source in listOf("overseer", "dispatch") && target.isNotBlank()) item {
            CiRow(target, "Open configuration item", target, type = ciType(target)) { vm.go(Screen.Ci(target)) }
        }
    }
    wazuhId?.let { WazuhFindingDialog(vm, it) { wazuhId = null } }
    if (again && row != null) {
        val wz = row.text("source") == "wazuh"; val id = row.text("source_id")
        PromptDialog("Re-investigate ${route.ticket}",
            if (wz) "The Wazuh agent analyses this finding again now: fresh web search (new advisories, patches) and read-only checks on the host. It asks for approval before any repair."
            else "The Dispatcher gets this outage with its earlier report and looks again over SSH. Dangerous commands still wait for your approval.",
            if (wz) "Optional context, e.g. \"check whether a fixed package is out yet\"" else "Optional instructions, e.g. \"check only, change nothing\"",
            if (wz) "Analyse again" else "Dispatch") { t ->
            again = false
            if (t != null) {
                if (wz) vm.act({ "Analysis started - the verdict lands on the finding in a few minutes" }, wazuh = true,
                    body = arrayOf("action" to "reanalyze", "group_id" to (id.toLongOrNull() ?: id), "note" to t))
                else vm.act({ x -> if (x.optString("run") == "queued") "Queued as #${x.optString("position", "?")} - starts when the running fix agent finishes" else "Dispatcher sent - it reports in a few minutes" },
                    body = arrayOf("action" to "dispatch", "slug" to (if (row.text("source") == "health") "health" else "kuma"), "ref" to id, "instructions" to t))
            }
        }
    }
}

/** One timeline entry of an incident (opened, analysis, note, dispatch, command, resolved...); a run opens its replay. */
@Composable
private fun IncidentEvent(vm: AppVm, e: JSONObject, first: Boolean, last: Boolean) {
    val hub = LocalHub.current
    val kind = e.text("kind")
    val dot = when (kind) { "opened", "escalated" -> hub.crit; "resolved" -> hub.good; "update", "command", "fix" -> hub.warn; else -> MaterialTheme.colorScheme.primary }
    val exec = e.text("exec_id"); val slug = e.text("slug").ifBlank { "dispatcher" }
    var open by rememberSaveable { mutableStateOf(false) }
    val txt = e.text("text"); val long = txt.length > 280 || kind == "command"
    TimelineEntry(dot, first, last, Modifier.clickable(enabled = long || exec.isNotBlank()) { if (long) open = !open else vm.go(Screen.RunS(slug, exec)) }
        .animateContentSize(), live = e.text("status") == "running") {
        Text(listOf(clock(e.text("at")), kind.words(), e.text("actor"), e.text("status").words(), e.text("fix_status").words())
            .filter(String::isNotBlank).joinToString(" · "), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (txt.isNotBlank()) SelectionContainer {
            Text(if (long && !open) txt.lineSequence().first().take(200) + " …" else txt,
                style = if (kind == "command") MonoStyle else MaterialTheme.typography.bodyMedium)
        }
        if (exec.isNotBlank()) TextButton(onClick = { vm.go(Screen.RunS(slug, exec)) }, contentPadding = PaddingValues(0.dp)) {
            Icon(Icons.Outlined.PlayCircle, null, Modifier.size(16.dp)); Spacer(Modifier.width(Space.s)); Text("Open run #$exec")
        }
    }
}

/** Where an incident stands: Opened -> Investigating -> Identified -> Resolved, mapped from its real status. */
private data class IncStage(val step: Int, val label: String, val tone: String)

private fun incStage(status: String): IncStage = when (status) {
    "not_investigated", "" -> IncStage(0, "Not investigated", "warn")
    "analyzing" -> IncStage(1, "Agent analysing", "live")
    "agent_error" -> IncStage(1, "Agent failed", "crit")
    "remediating" -> IncStage(2, "Fix running", "live")
    "agent_report", "needs_action" -> IncStage(2, status.words(), "warn")
    "known", "external_outage" -> IncStage(2, status.words(), "neutral")
    "resolved" -> IncStage(3, "Resolved", "good")
    else -> IncStage(3, status.words(), "good")   // false_positive, suppressed, benign, blip
}

private val INC_STEPS = listOf("Opened", "Investigating", "Identified", "Resolved")

@Composable
private fun IncidentStepper(status: String) {
    val hub = LocalHub.current
    val st = incStage(status)
    val tone = when (st.tone) { "crit" -> hub.crit; "warn" -> hub.warn; "good" -> hub.good; "neutral" -> hub.neutral; else -> MaterialTheme.colorScheme.primary }
    val done = MaterialTheme.colorScheme.primary
    val todo = MaterialTheme.colorScheme.outlineVariant
    Column(Modifier.fillMaxWidth().padding(top = Space.xs), verticalArrangement = Arrangement.spacedBy(Space.xs)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            INC_STEPS.forEachIndexed { i, _ ->
                val c = when { i < st.step -> done; i == st.step -> tone; else -> todo }
                Box(Modifier.size(22.dp).background(if (i <= st.step) c else Color.Transparent, CircleShape)
                    .border(2.dp, c, CircleShape), contentAlignment = Alignment.Center) {
                    when {
                        i < st.step || (i == st.step && st.step == INC_STEPS.lastIndex) ->
                            Icon(Icons.Outlined.Check, null, Modifier.size(14.dp), tint = onColor(c))
                        i == st.step && st.tone == "crit" -> Icon(Icons.Outlined.Close, null, Modifier.size(14.dp), tint = onColor(c))
                        i == st.step -> Box(Modifier.size(8.dp).background(onColor(c), CircleShape))
                    }
                }
                if (i < INC_STEPS.lastIndex) Box(Modifier.weight(1f).padding(horizontal = Space.xs).height(2.dp)
                    .background(if (i < st.step) done else todo, RoundedCornerShape(Radius.xs)))
            }
        }
        Row(Modifier.fillMaxWidth()) {
            INC_STEPS.forEachIndexed { i, l ->
                val here = i == st.step
                Text(if (here) st.label else l, Modifier.weight(1f),
                    style = MaterialTheme.typography.labelSmall, fontWeight = if (here) FontWeight.SemiBold else null,
                    color = if (here) tone else MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2,
                    textAlign = when (i) { 0 -> TextAlign.Start; INC_STEPS.lastIndex -> TextAlign.End; else -> TextAlign.Center })
            }
        }
    }
}
