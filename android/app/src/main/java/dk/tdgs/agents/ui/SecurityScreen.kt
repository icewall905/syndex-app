package dk.tdgs.agents.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.FilterAlt
import androidx.compose.material.icons.outlined.ManageSearch
import androidx.compose.material.icons.outlined.NotificationsActive
import androidx.compose.material.icons.outlined.Psychology
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.TaskAlt
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dk.tdgs.agents.data.WAZUH_DISP
import dk.tdgs.agents.data.WAZUH_SEV
import dk.tdgs.agents.data.WAZUH_STATUS
import dk.tdgs.agents.data.WazuhDetail
import dk.tdgs.agents.data.WazuhEvent
import dk.tdgs.agents.data.WazuhEventFilter
import dk.tdgs.agents.data.WazuhIssue
import dk.tdgs.agents.data.WazuhStats
import dk.tdgs.agents.data.ago
import dk.tdgs.agents.data.num
import dk.tdgs.agents.data.parseTime
import dk.tdgs.agents.data.parseWazuhDetail
import dk.tdgs.agents.data.parseWazuhEvents
import dk.tdgs.agents.data.parseWazuhStats
import dk.tdgs.agents.data.short
import dk.tdgs.agents.data.wazuhActions
import dk.tdgs.agents.data.wazuhStatusLabel
import kotlinx.coroutines.CancellationException
import org.json.JSONObject
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

// ================================================================ shared helpers (Security, Uptime, Devices, Metrics, Map)

/** A screen's own data: keeps the last good value while it reloads. */
internal data class ParLoad<T>(val data: T? = null, val error: String? = null, val loading: Boolean = true)

/** Loads [fetch] when [key] or [rev] changes (pass vm.acted so actions reload it). */
@Composable
internal fun <T> parLoad(key: Any?, rev: Int, fetch: suspend () -> T): ParLoad<T> {
    var s by remember(key) { mutableStateOf(ParLoad<T>()) }
    LaunchedEffect(key, rev) {
        s = s.copy(loading = true, error = null)
        s = try { ParLoad(fetch(), null, false) } catch (e: CancellationException) { throw e } catch (e: Exception) {
            s.copy(error = e.message ?: "Could not reach the hub", loading = false)
        }
    }
    return s
}

/** view=<v> through /api/lab/view; a view answering {error} throws. */
internal suspend fun AppVm.parView(v: String, slug: String = "", fresh: Boolean = true): JSONObject = api.lab(v, slug, fresh).also {
    if (it.has("error") && !it.isNull("error")) throw IllegalStateException(it.optString("error"))
}

/** The web colour tokens (--critical, --good, --sN, ...) in this theme. */
@Composable
internal fun parTone(token: String): Color {
    val h = LocalHub.current
    return when (token) {
        "--critical" -> h.crit; "--good" -> h.good; "--serious" -> h.serious; "--warning" -> h.warn; "--neutral", "--border" -> h.neutral
        else -> h.series(token)
    }
}

private val parClockFmt = DateTimeFormatter.ofPattern("d MMM HH:mm")
internal fun parClock(ms: Long?): String = ms?.let { parClockFmt.format(Instant.ofEpochMilli(it).atZone(ZoneId.systemDefault())) } ?: "–"

/** Label / value line inside a card. */
@Composable
internal fun ParKv(label: String, value: String, mono: Boolean = false) {
    Row(Modifier.fillMaxWidth().padding(vertical = Space.xxs)) {
        Text(label, Modifier.width(104.dp), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, Modifier.weight(1f), style = if (mono) MonoStyle else MaterialTheme.typography.bodyMedium)
    }
}

/** Search field used above lists. */
@Composable
internal fun ParSearch(value: String, onChange: (String) -> Unit, placeholder: String) {
    OutlinedTextField(value, onChange, Modifier.fillMaxWidth(), singleLine = true, placeholder = { Text(placeholder) },
        leadingIcon = { Icon(Icons.Outlined.Search, null) }, shape = RoundedCornerShape(Radius.s),
        trailingIcon = if (value.isNotEmpty()) ({ IconButton(onClick = { onChange("") }) { Icon(Icons.Outlined.Close, "Clear") } }) else null)
}

/** One horizontally scrolling row of filter chips; a count shows after the label. */
@Composable
internal fun ParChips(options: List<Triple<String, String, Long?>>, selected: String, onSelect: (String) -> Unit) {
    LazyRow(horizontalArrangement = Arrangement.spacedBy(Space.s), contentPadding = PaddingValues(vertical = Space.xxs)) {
        items(options, key = { it.first }) { (k, l, n) ->
            FilterChip(selected = selected == k, onClick = { onSelect(k) }, label = {
                Text(l)
                if (n != null) { Spacer(Modifier.width(Space.xs)); Text(num(n), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.labelSmall) }
            })
        }
    }
}

/** A number tile: label, value, note; [alert] turns it critical. */
internal data class ParTile(val label: String, val value: String, val note: String, val icon: ImageVector? = null, val alert: Boolean = false, val onClick: (() -> Unit)? = null)

/** Number tiles, two per row. */
@Composable
internal fun ParTiles(tiles: List<ParTile>) {
    val crit = LocalHub.current.crit
    Column(verticalArrangement = Arrangement.spacedBy(Space.gap)) {
        tiles.chunked(2).forEach { row ->
            Row(horizontalArrangement = Arrangement.spacedBy(Space.gap)) {
                row.forEach { t -> StatTile(t.label, t.value, Modifier.weight(1f), note = t.note, icon = t.icon, tone = if (t.alert) crit else null, onClick = t.onClick) }
                if (row.size == 1) Spacer(Modifier.weight(1f))
            }
        }
    }
}

/** Full-height bottom sheet with a padded list. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun ParSheet(onDismiss: () -> Unit, content: LazyListScope.() -> Unit) {
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        LazyColumn(contentPadding = PaddingValues(start = Space.l, end = Space.l, bottom = Space.xxl), verticalArrangement = Arrangement.spacedBy(Space.m), content = content)
    }
}

@Composable
internal fun ParConfirm(title: String, body: String, ok: String, onDone: (Boolean) -> Unit) = AlertDialog(
    onDismissRequest = { onDone(false) }, title = { Text(title) }, text = if (body.isNotBlank()) ({ Text(body) }) else null,
    confirmButton = { TextButton(onClick = { onDone(true) }) { Text(ok) } }, dismissButton = { TextButton(onClick = { onDone(false) }) { Text("Cancel") } },
)

/** Horizontal proportion bar with a legend (status and handling mixes). */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ParMix(parts: List<Triple<String, Long, Color>>) {
    val total = parts.sumOf { it.second }.coerceAtLeast(1)
    Row(Modifier.fillMaxWidth().height(10.dp).background(MaterialTheme.colorScheme.surfaceContainerHigh, RoundedCornerShape(50))) {
        parts.filter { it.second > 0 }.forEach { (_, n, c) ->
            Box(Modifier.weight(n.toFloat() / total).height(10.dp).padding(end = 1.dp).background(c, RoundedCornerShape(50)))
        }
    }
    Spacer(Modifier.height(Space.s))
    FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.m), verticalArrangement = Arrangement.spacedBy(Space.xs)) {
        parts.forEach { (l, n, c) ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(8.dp).background(c, RoundedCornerShape(50))); Spacer(Modifier.width(Space.xs))
                Text(l, style = MaterialTheme.typography.labelMedium); Spacer(Modifier.width(Space.xs))
                Text(num(n), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

// ================================================================ Security findings (hub/static/wazuh/index.html)

private enum class SecTab(val label: String) { Issues("Issues"), Alerts("Alerts"), Insights("Insights"), Rules("Rules") }

@Composable
fun SecurityScreen(vm: AppVm, modifier: Modifier = Modifier) {
    var rev by remember { mutableIntStateOf(0) }
    val acted = vm.acted.intValue
    val r = parLoad("wazuh-stats", rev + acted) { parseWazuhStats(vm.api.wazuhStats()) }
    var tab by rememberSaveable { mutableStateOf(SecTab.Issues) }
    var filter by rememberSaveable { mutableStateOf("all") }
    var query by rememberSaveable { mutableStateOf("") }
    var ev by remember { mutableStateOf(WazuhEventFilter()) }
    var open by rememberSaveable { mutableStateOf<Long?>(null) }
    var limit by remember { mutableIntStateOf(60) }
    val onAlerts = tab == SecTab.Alerts
    val evR = parLoad(if (onAlerts) ev else "idle", acted + rev) { if (onAlerts) parseWazuhEvents(vm.api.wazuh(*ev.body())) else emptyList() }
    val ov by vm.overview.collectAsStateWithLifecycle()
    val agent = ov?.agent("wazuh")
    val d = r.data
    fun alerts(f: WazuhEventFilter) { ev = f; tab = SecTab.Alerts; limit = 60 }
    fun issues(f: String) { filter = f; tab = SecTab.Issues }

    RefreshList(modifier, refreshing = r.loading, onRefresh = { rev++ }, empty = d == null, error = r.error) {
        if (d == null) return@RefreshList
        item(key = "hero") { SecHero(agent?.name ?: "Wazuh alert agent", agent?.active, agent?.running?.size ?: 0, d) }
        item(key = "kpis") {
            val k = d.kpi
            ParTiles(listOf(
                ParTile("Alerts · 24 h", num(k.events24h), "${num(k.eventsTotal)} kept in total", Icons.Outlined.NotificationsActive) { alerts(WazuhEventFilter()) },
                ParTile("Analysed · 24 h", num(k.analyzed24h), "one triage per new issue", Icons.Outlined.Psychology) { alerts(WazuhEventFilter(disposition = "analyzed")) },
                ParTile("Filtered by rules", num(k.fpEvents24h), "${num(k.fpRules)} not-an-issue rules", Icons.Outlined.FilterAlt) { alerts(WazuhEventFilter(disposition = "false_positive")) },
                ParTile("Needs action", num(k.needsAction), listOfNotNull(if (k.remediating > 0) "${k.remediating} fix running" else "open issues",
                    if (k.recheckQueued > 0) "${k.recheckQueued} re-check queued" else null).joinToString(" · "), Icons.Outlined.WarningAmber, alert = k.needsAction > 0) { issues("needs_action") },
                ParTile("Fixed · 7 d", num(k.fixes7d), "verified fixes", Icons.Outlined.TaskAlt) { issues("resolved") },
                ParTile("Issues", num(k.groupsTotal), "${num(k.falsePositiveGroups)} not an issue · ${num(k.known)} known", Icons.Outlined.Shield) { issues("all") },
            ))
        }
        if (d.triageErrors > 0) item(key = "errs") {
            val c = LocalHub.current.serious
            SyndexCard(accent = c, onClick = { issues("error") }) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Outlined.WarningAmber, null, tint = c); Spacer(Modifier.width(Space.m))
                    Text("${num(d.triageErrors)} triage ${if (d.triageErrors == 1L) "error" else "errors"}", Modifier.weight(1f), style = MaterialTheme.typography.titleSmall)
                    Text("Review", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
                }
            }
        }
        item(key = "tabs") {
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth().padding(top = Space.s)) {
                SecTab.entries.forEachIndexed { i, t ->
                    SegmentedButton(selected = tab == t, onClick = { tab = t }, shape = SegmentedButtonDefaults.itemShape(i, SecTab.entries.size), label = { Text(t.label, maxLines = 1) })
                }
            }
        }
        when (tab) {
            SecTab.Issues -> secIssues(d, filter, query, { filter = it }, { query = it }) { open = it }
            SecTab.Alerts -> secAlerts(ev, evR, limit, { limit += 100 }, { alerts(it) }) { open = it }
            SecTab.Insights -> secInsights(d, { issues(it) }) { alerts(it) }
            SecTab.Rules -> secRules(vm, d) { alerts(it) }
        }
    }
    open?.let { id -> IssueSheet(vm, id, onClose = { open = null }) { f -> open = null; alerts(f) } }
}

@Composable
private fun SecHero(name: String, active: Boolean?, running: Int, d: WazuhStats) {
    val c = LocalHub.current.series("--s1")
    SyndexCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconTile(Icons.Outlined.Shield, c, 44.dp)
            Spacer(Modifier.width(Space.m))
            Column(Modifier.weight(1f)) {
                Text(name, style = MaterialTheme.typography.titleMedium)
                Text("Groups related alerts, investigates the evidence and asks for approval when a supported repair exists.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Spacer(Modifier.height(Space.m))
        Row(horizontalArrangement = Arrangement.spacedBy(Space.s), verticalAlignment = Alignment.CenterVertically) {
            if (active != null) Pill(if (active) "active" else "inactive", if (active) LocalHub.current.good else LocalHub.current.neutral, dot = true)
            if (running > 0) Pill("$running running", c, dot = true)
            Pill("max ${d.maxPerHour}/h")
            Pill("notify ≥ ${d.notifyMin}")
        }
    }
}

@Composable
private fun SevPill(sev: String?) { if (!sev.isNullOrBlank()) Pill(sev, parTone(WAZUH_SEV[sev] ?: "--neutral")) }

@Composable
private fun StatusPill(s: String) = Pill(wazuhStatusLabel(s), parTone(WAZUH_STATUS[s]?.second ?: "--neutral"), dot = true)

private fun LazyListScope.secIssues(d: WazuhStats, filter: String, query: String, setFilter: (String) -> Unit, setQuery: (String) -> Unit, open: (Long) -> Unit) {
    val counts = d.issues.groupingBy { it.display }.eachCount()
    item(key = "iq") { ParSearch(query, setQuery, "host, rule, summary…") }
    item(key = "ichips") {
        ParChips(listOf(Triple("all", "All", d.issues.size.toLong())) +
            WAZUH_STATUS.filterKeys { (counts[it] ?: 0) > 0 || it == filter }.map { (k, v) -> Triple(k, v.first, (counts[k] ?: 0).toLong()) }, filter, setFilter)
    }
    val q = query.trim().lowercase()
    val rows = d.issues.filter { (filter == "all" || it.display == filter) && (q.isEmpty() || listOf(it.agent, it.ruleId, it.summary, it.description, it.srcip ?: "").any { s -> q in s.lowercase() }) }
    if (rows.isEmpty()) item(key = "inone") {
        EmptyState(Icons.Outlined.CheckCircle, if (filter == "needs_action") "All clear" else "Nothing here", "No issue matches this filter.", tint = LocalHub.current.good)
    }
    items(rows, key = { "i" + it.id }) { g -> IssueCard(g) { open(g.id) } }
}

@Composable
private fun IssueCard(g: WazuhIssue, onClick: () -> Unit) {
    SyndexCard(accent = if (g.display == "needs_action") LocalHub.current.crit else null, onClick = onClick) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s)) {
            StatusPill(g.display); SevPill(g.severity)
            Spacer(Modifier.weight(1f))
            Text(ago(g.lastSeen), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.height(Space.s))
        Text(short(g.summary, 180), style = MaterialTheme.typography.titleSmall, maxLines = 3, overflow = TextOverflow.Ellipsis)
        Spacer(Modifier.height(Space.xs))
        Text("${g.agent}${g.srcip?.let { " ← $it" } ?: ""} · rule ${g.ruleId} · level ${g.maxLevel} · ${num(g.count)} alert${if (g.count == 1L) "" else "s"}",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
    }
}

private val HOURS = listOf(1 to "1 h", 24 to "24 h", 168 to "7 days", 720 to "30 days")

@OptIn(ExperimentalLayoutApi::class)
private fun LazyListScope.secAlerts(
    f: WazuhEventFilter, r: ParLoad<List<WazuhEvent>>, limit: Int, more: () -> Unit, set: (WazuhEventFilter) -> Unit, open: (Long) -> Unit,
) {
    item(key = "ah") { ParChips(HOURS.map { Triple(it.first.toString(), it.second, null) }, f.hours.toString()) { set(f.copy(hours = it.toInt())) } }
    item(key = "ad") { ParChips(listOf(Triple("", "Any handling", null)) + WAZUH_DISP.map { (k, v) -> Triple(k, v.first, null) }, f.disposition) { set(f.copy(disposition = it)) } }
    val tags = listOfNotNull(
        f.agent.takeIf { it.isNotBlank() }?.let { "host $it" to f.copy(agent = "") },
        f.ruleId.takeIf { it.isNotBlank() }?.let { "rule $it" to f.copy(ruleId = "") },
        f.groupId?.let { "issue #$it" to f.copy(groupId = null) },
    )
    if (tags.isNotEmpty()) item(key = "atags") {
        FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
            tags.forEach { (l, without) ->
                FilterChip(selected = true, onClick = { set(without) }, label = { Text(l) }, trailingIcon = { Icon(Icons.Outlined.Close, "Remove filter", Modifier.size(16.dp)) })
            }
        }
    }
    if (r.loading) item(key = "aload") { LinearProgressIndicator(Modifier.fillMaxWidth()) }
    r.error?.let { e -> item(key = "aerr") { ErrorState(e) } }
    val evs = r.data ?: return
    item(key = "acount") {
        Text("${num(evs.size.toLong())} alert${if (evs.size == 1) "" else "s"}${if (evs.size >= 500) " (newest 500)" else ""} · raw Wazuh alerts (level ≥ 10) and what happened to each",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
    if (evs.isEmpty() && !r.loading) item(key = "anone") { EmptyState(Icons.Outlined.ManageSearch, "No alerts match", "Widen the time range or remove a filter.") }
    items(evs.take(limit)) { e -> AlertCard(e, open) }
    if (evs.size > limit) item(key = "amore") { OutlinedButton(onClick = more, modifier = Modifier.fillMaxWidth()) { Text("Show more (${evs.size - limit} left)") } }
}

@Composable
private fun AlertCard(e: WazuhEvent, open: (Long) -> Unit) {
    SyndexCard(onClick = e.groupId?.let { { open(it) } }, padding = Space.m) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s)) {
            Tag(e.ruleId)
            Text(e.agent, Modifier.weight(1f), style = MaterialTheme.typography.labelLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(parClock(e.at), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.height(Space.xs))
        Text(short(e.description, 120), style = MaterialTheme.typography.bodyMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
        Spacer(Modifier.height(Space.xs))
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s)) {
            val disp = WAZUH_DISP[e.disposition]
            Pill(disp?.first ?: e.disposition ?: "–", parTone(disp?.second ?: "--neutral"), dot = true)
            Text("level ${e.level}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (e.groupId != null) Text("issue #${e.groupId} · ${wazuhStatusLabel(e.groupStatus ?: "")}", style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        if (e.log.isNotBlank()) {
            Spacer(Modifier.height(Space.s))
            Text(short(e.log, 260), style = MonoStyle, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 3, overflow = TextOverflow.Ellipsis)
        }
    }
}

private fun LazyListScope.secInsights(d: WazuhStats, issues: (String) -> Unit, alerts: (WazuhEventFilter) -> Unit) {
    item(key = "daily") {
        SyndexCard {
            Overline("Alerts per day · by handling")
            Spacer(Modifier.height(Space.m))
            val colors = WAZUH_DISP.mapValues { parTone(it.value.second) }
            Bars(d.daily.map { (_, m) -> WAZUH_DISP.keys.map { k -> (m[k] ?: 0L) to colors.getValue(k) } }, Modifier.height(120.dp))
            if (d.daily.isNotEmpty()) Row(Modifier.padding(top = Space.xs)) {
                Text(d.daily.first().first, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.weight(1f))
                Text(d.daily.last().first, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Spacer(Modifier.height(Space.m))
            ParMix(WAZUH_DISP.map { (k, v) -> Triple(v.first, d.daily.sumOf { it.second[k] ?: 0L }, colors.getValue(k)) })
        }
    }
    item(key = "status") {
        SyndexCard {
            Overline("Issues by status")
            Spacer(Modifier.height(Space.m))
            val st = d.statusCounts.entries.sortedByDescending { it.value }
            ParMix(st.map { Triple(wazuhStatusLabel(it.key), it.value, parTone(WAZUH_STATUS[it.key]?.second ?: "--neutral")) })
            Spacer(Modifier.height(Space.s))
            ChipLinks(st.map { it.key to wazuhStatusLabel(it.key) }) { issues(it) }
        }
    }
    item(key = "hosts") { TopList("Top hosts · 24 h", d.topAgents.map { Triple(it.first, "", it.second) }) { alerts(WazuhEventFilter(agent = it)) } }
    item(key = "rules") { TopList("Top rules · 24 h", d.topRules) { alerts(WazuhEventFilter(ruleId = it)) } }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ChipLinks(opts: List<Pair<String, String>>, onClick: (String) -> Unit) {
    FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
        opts.forEach { (k, l) -> FilterChip(selected = false, onClick = { onClick(k) }, label = { Text(l) }) }
    }
}

@Composable
private fun TopList(title: String, rows: List<Triple<String, String, Long>>, onClick: (String) -> Unit) {
    SyndexCard(padding = Space.m) {
        Overline(title, modifier = Modifier.padding(start = Space.xs, bottom = Space.s))
        if (rows.isEmpty()) Text("No alerts.", Modifier.padding(Space.xs), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        val max = rows.maxOfOrNull { it.third }?.coerceAtLeast(1) ?: 1
        val bar = MaterialTheme.colorScheme.primary
        rows.forEach { (k, desc, n) ->
            Clickable({ onClick(k) }) {
                Column(Modifier.fillMaxWidth().padding(horizontal = Space.xs, vertical = Space.s)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(k, style = MaterialTheme.typography.labelLarge, maxLines = 1)
                        if (desc.isNotBlank()) {
                            Spacer(Modifier.width(Space.s))
                            Text(short(desc, 60), Modifier.weight(1f), style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        } else Spacer(Modifier.weight(1f))
                        Text(num(n), style = MaterialTheme.typography.labelLarge)
                    }
                    Spacer(Modifier.height(Space.xs))
                    Box(Modifier.fillMaxWidth(n.toFloat() / max).height(4.dp).background(bar.copy(alpha = 0.55f), RoundedCornerShape(50)))
                }
            }
        }
    }
}

private fun LazyListScope.secRules(vm: AppVm, d: WazuhStats, alerts: (WazuhEventFilter) -> Unit) {
    item(key = "rh") { SectionHeader("Not-an-issue rules", "Alerts matching a rule are recorded but never analysed or notified.") }
    if (d.fpRules.isEmpty()) item(key = "rnone") { EmptyState(Icons.Outlined.FilterAlt, "No rules yet", "“Not an issue” on an issue creates one.") }
    items(d.fpRules, key = { "fp" + it.id }) { r ->
        var ask by remember { mutableStateOf(false) }
        SyndexCard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Pill(if (r.active) "active" else "off", parTone(if (r.active) "--s3" else "--neutral"), dot = true)
                Spacer(Modifier.width(Space.s))
                Text("Rule ${r.ruleId} · ${r.agent ?: "all hosts"}", Modifier.weight(1f), style = MaterialTheme.typography.titleSmall)
            }
            if (!r.description.isNullOrBlank()) Text(r.description, Modifier.padding(top = Space.xs), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (!r.reason.isNullOrBlank()) Text("“${r.reason}”", Modifier.padding(top = Space.xs), style = MaterialTheme.typography.bodyMedium)
            Row(Modifier.padding(top = Space.s), verticalAlignment = Alignment.CenterVertically) {
                TextButton(onClick = { alerts(WazuhEventFilter(hours = 168, ruleId = r.ruleId, agent = r.agent ?: "", disposition = "false_positive")) }) {
                    Text("${num(r.hits)} alerts filtered")
                }
                Text("last ${ago(r.lastHit)}", Modifier.weight(1f), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (vm.isAdmin) OutlinedButton(onClick = { ask = true }) { Text("Remove") }
            }
        }
        if (ask) ParConfirm("Remove this rule?", "Matching alerts will be analysed by the agent again.", "Remove") { ok ->
            ask = false
            if (ok) vm.act({ "Rule removed" }, wazuh = true, body = arrayOf("action" to "unfp", "fp_id" to r.id))
        }
    }
}

// ---------------------------------------------------------------- issue sheet

private val QUICK = listOf("Is this still happening right now?", "Show me the relevant recent log lines.",
    "Which process or container is responsible?", "Is this a real security risk or expected behaviour?")

private val ACTION_LABEL = mapOf("snooze_day" to "Snooze 1 day", "snooze_week" to "Snooze 1 week", "prepare_repair" to "Send fix agent",
    "reanalyze" to "Run a new investigation", "mark_known" to "Known issue", "mark_fp" to "Not an issue", "resolve" to "Resolved", "reopen" to "Reopen")

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun IssueSheet(vm: AppVm, id: Long, onClose: () -> Unit, onAlerts: (WazuhEventFilter) -> Unit) {
    var rev by remember { mutableIntStateOf(0) }
    val r = parLoad(id, vm.acted.intValue + rev) { parseWazuhDetail(vm.api.wazuh("action" to "detail", "group_id" to id)) }
    var dlg by remember { mutableStateOf<String?>(null) }
    var delNote by remember { mutableStateOf<Long?>(null) }
    var evidence by remember { mutableStateOf(false) }
    val d = r.data
    val admin = vm.isAdmin
    ParSheet(onClose) {
        if (d == null) {
            item { if (r.error != null) ErrorState(r.error) { rev++ } else SkeletonList(3) }
            return@ParSheet
        }
        val g = d.issue
        item(key = "head") {
            Column {
                Row(horizontalArrangement = Arrangement.spacedBy(Space.s), verticalAlignment = Alignment.CenterVertically) {
                    StatusPill(g.display); SevPill(g.severity); Tag("INC-W-${g.id}")
                }
                Spacer(Modifier.height(Space.s))
                Text(short(g.summary, 200), style = MaterialTheme.typography.titleLarge)
            }
        }
        item(key = "kv") {
            SyndexCard {
                ParKv("Host", g.agent + (g.srcip?.let { " ← $it" } ?: ""))
                ParKv("Rule", "${g.ruleId} · level ${g.maxLevel} · ${d.ruleDescription}")
                ParKv("Alerts", "${num(g.count)} · first ${parClock(g.firstSeen)} · last ${ago(g.lastSeen)}")
                if (d.analyzedAt != null) ParKv("Triage", "analysed ${ago(d.analyzedAt)}" + (d.confidence?.let { " · ${Math.round(it * 100)}% confident" } ?: ""))
                if (g.snoozedUntil != null) ParKv(if (d.awaitingPatch) "Patch watch" else "Snoozed", "recheck ${parClock(g.snoozedUntil)}")
                TextButton(onClick = { onAlerts(WazuhEventFilter(hours = 720, groupId = g.id)) }) { Text("Show these ${num(g.count)} alerts") }
            }
        }
        if (admin) {
            val acts = wazuhActions(d)
            if (acts.isNotEmpty() || g.status == "queued") item(key = "acts") {
                Column(verticalArrangement = Arrangement.spacedBy(Space.s)) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.s), verticalArrangement = Arrangement.spacedBy(Space.s)) {
                        acts.forEachIndexed { i, a ->
                            val click = { issueAct(vm, d, a) { dlg = it } }
                            if (i == 0 || a == "prepare_repair") FilledTonalButton(onClick = click) { Text(ACTION_LABEL.getValue(a)) }
                            else OutlinedButton(onClick = click) { Text(ACTION_LABEL.getValue(a)) }
                        }
                    }
                    if (g.status == "queued") Text("Fix agent queued behind another fix - starts automatically.", style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        if (!d.rootCause.isNullOrBlank()) item(key = "rc") {
            SyndexCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconTile(Icons.Outlined.Psychology, LocalHub.current.series("--s1"), 28.dp); Spacer(Modifier.width(Space.s))
                    Text("What the agent found", style = MaterialTheme.typography.titleSmall)
                }
                Spacer(Modifier.height(Space.s))
                Markdown(d.rootCause)
                if (d.evidence.isNotEmpty()) {
                    TextButton(onClick = { evidence = !evidence }) { Text(if (evidence) "Hide evidence" else "Evidence - ${d.evidence.size} commands it ran") }
                    if (evidence) Terminal(AnnotatedString(d.evidence.joinToString("\n")))
                }
            }
        }
        if (d.recs.isNotEmpty()) item(key = "recs") {
            SyndexCard {
                Overline("Recommendations")
                d.recs.forEach { x ->
                    Spacer(Modifier.height(Space.s))
                    Text(x.action, style = MaterialTheme.typography.titleSmall)
                    val meta = listOfNotNull(x.risk?.let { "$it risk" }, x.host).joinToString(" · ")
                    if (meta.isNotBlank()) Text(meta, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (!x.command.isNullOrBlank()) { Spacer(Modifier.height(Space.xs)); Terminal(prompt(x.host, x.command)) }
                }
            }
        }
        d.fpRule?.let { fp ->
            item(key = "fp") {
                SyndexCard(accent = parTone("--s3")) {
                    Overline("Not-an-issue rule")
                    Text(listOfNotNull(fp.reason, fp.agent?.let { "on $it" } ?: "all hosts", "${num(fp.hits)} alerts filtered").joinToString(" · "),
                        style = MaterialTheme.typography.bodyMedium)
                    if (admin) TextButton(onClick = { dlg = "unfp" }) { Text("Remove rule") }
                }
            }
        }
        if (admin) item(key = "ask") { AskAgent(vm, g.id, d.checkRunning) }
        item(key = "tlh") { SectionHeader("Timeline", if (d.timeline.isEmpty()) "Nothing yet." else null) }
        items(d.timeline, key = { "t" + it.id + it.kind }) { t ->
            val c = parTone(t.tone)
            Row(Modifier.fillMaxWidth()) {
                Box(Modifier.width(3.dp).height(if (t.body.isBlank()) 28.dp else 44.dp).background(c, RoundedCornerShape(50)))
                Spacer(Modifier.width(Space.m))
                Column(Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(t.title, style = MaterialTheme.typography.labelLarge, color = c)
                        Spacer(Modifier.width(Space.s))
                        Text("${if (t.human) "you" else "agent"} · ${parClock(t.at)}", Modifier.weight(1f), style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (t.kind == "note" && admin) IconButton(onClick = { delNote = t.id }, Modifier.size(32.dp)) { Icon(Icons.Outlined.DeleteOutline, "Delete note", Modifier.size(18.dp)) }
                    }
                    if (t.body.isNotBlank()) Text(t.body, style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
        if (admin) item(key = "ctx") { ContextCard(vm, g, d) }
        if (d.events.isNotEmpty()) item(key = "evs") {
            SyndexCard {
                Overline("Latest alerts · ${d.events.size}")
                d.events.forEach { (at, disp, log) ->
                    Spacer(Modifier.height(Space.s))
                    Text("${parClock(at)} · ${WAZUH_DISP[disp]?.first ?: disp ?: ""}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(short(log, 300), style = MonoStyle, maxLines = 4, overflow = TextOverflow.Ellipsis)
                }
            }
        }
    }
    when (dlg) {
        "reanalyze" -> PromptDialog("Re-analyse this issue?", "The agent investigates with your notes and host context, then reports or asks to approve a supported repair.",
            "Optional: anything the analyst should know", "Re-analyse") { t ->
            dlg = null
            if (t != null) vm.act({ "Re-analysis started" }, wazuh = true, body = arrayOf("action" to "reanalyze", "group_id" to id, "note" to t))
        }
        "mark_known" -> PromptDialog("Mark as known issue?", "It stays visible and keeps counting alerts, but is no longer notified or re-analysed. Reopen undoes it.",
            "Why / what is the plan? (the agent sees this)", "Mark known") { t ->
            dlg = null
            if (t != null) vm.act({ "Marked as known issue" }, undo = { arrayOf("action" to "reopen", "group_id" to id) }, wazuh = true,
                body = arrayOf("action" to "mark_known", "group_id" to id, "note" to t))
        }
        "resolve" -> PromptDialog("Mark resolved?", "The issue closes; new alerts reopen it.", "Optional: what fixed it", "Resolved") { t ->
            dlg = null
            if (t != null) vm.act({ "Resolved" }, undo = { arrayOf("action" to "reopen", "group_id" to id) }, wazuh = true,
                body = arrayOf("action" to "resolve", "group_id" to id, "note" to t))
        }
        "mark_fp" -> FpDialog(d?.issue) { scope, reason ->
            dlg = null
            if (scope != null) vm.act({ "Rule created" }, wazuh = true, body = arrayOf("action" to "mark_fp", "group_id" to id, "scope" to scope, "reason" to reason))
        }
        "unfp" -> ParConfirm("Remove this rule?", "Matching alerts will be analysed again.", "Remove") { ok ->
            dlg = null
            val fp = d?.fpRule
            if (ok && fp != null) vm.act({ "Rule removed" }, wazuh = true, body = arrayOf("action" to "unfp", "fp_id" to fp.id))
        }
    }
    delNote?.let { nid ->
        ParConfirm("Delete this note?", "", "Delete") { ok ->
            delNote = null
            if (ok) vm.act({ "Note deleted" }, wazuh = true, body = arrayOf("action" to "delete_note", "group_id" to id, "activity_id" to nid))
        }
    }
}

/** Buttons that act at once; the rest open a dialog. */
private fun issueAct(vm: AppVm, d: WazuhDetail, a: String, dialog: (String) -> Unit) {
    val id = d.issue.id
    when (a) {
        "snooze_day", "snooze_week" -> vm.act({ r -> "Recheck scheduled for " + parClock(parseTime(r.optString("snoozed_until"))) }, wazuh = true,
            body = arrayOf("action" to "snooze", "group_id" to id, "days" to if (a == "snooze_day") 1 else 7))
        "prepare_repair" -> vm.act({ "Checking the repair preconditions. If they pass, the plan appears under Approvals." }, wazuh = true,
            body = arrayOf("action" to "prepare_repair", "group_id" to id))
        "reopen" -> vm.act({ "Reopened" }, wazuh = true, body = arrayOf("action" to "reopen", "group_id" to id))
        else -> dialog(a)
    }
}

@Composable
private fun FpDialog(g: WazuhIssue?, onDone: (String?, String) -> Unit) {
    var scope by remember { mutableStateOf("agent") }
    var reason by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = { onDone(null, "") },
        title = { Text("Not an issue?") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(Space.m)) {
                Text("Creates a rule: future alerts for rule ${g?.ruleId ?: "?"} are recorded but never analysed or notified.", style = MaterialTheme.typography.bodyMedium)
                Chips(listOf("agent" to "Only ${g?.agent ?: "this host"}", "any" to "All hosts"), scope) { scope = it }
                OutlinedTextField(reason, { reason = it }, Modifier.fillMaxWidth(), placeholder = { Text("Why is this not an issue?") }, minLines = 2)
            }
        },
        confirmButton = { TextButton(onClick = { onDone(scope, reason.trim()) }) { Text("Create rule") } },
        dismissButton = { TextButton(onClick = { onDone(null, "") }) { Text("Cancel") } },
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AskAgent(vm: AppVm, id: Long, running: Boolean) {
    var q by remember { mutableStateOf("") }
    SyndexCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Ask the agent", Modifier.weight(1f), style = MaterialTheme.typography.titleSmall)
            Tag("read-only")
        }
        Spacer(Modifier.height(Space.s))
        OutlinedTextField(q, { q = it }, Modifier.fillMaxWidth(), placeholder = { Text("e.g. Is it still happening?") }, minLines = 2)
        Spacer(Modifier.height(Space.s))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
            QUICK.forEach { s -> FilterChip(selected = q == s, onClick = { q = s }, label = { Text(s, maxLines = 1, overflow = TextOverflow.Ellipsis) }) }
        }
        Spacer(Modifier.height(Space.s))
        Row(verticalAlignment = Alignment.CenterVertically) {
            FilledTonalButton(enabled = !running && q.isNotBlank(), onClick = {
                vm.act({ "Check started - answer in 1–5 min" }, wazuh = true, body = arrayOf("action" to "investigate", "group_id" to id, "note" to q.trim())); q = ""
            }) { Text(if (running) "Checking…" else "Run check") }
            Spacer(Modifier.width(Space.m))
            Text("Read-only commands on the host; the answer lands in the timeline.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun ContextCard(vm: AppVm, g: WazuhIssue, d: WazuhDetail) {
    var host by remember(d.hostContext) { mutableStateOf(d.hostContext) }
    var note by remember { mutableStateOf("") }
    SyndexCard {
        Text("Context for the agent", style = MaterialTheme.typography.titleSmall)
        Text("Treated as facts by triage, checks and fixes. Host notes apply to every issue on ${g.agent}.", style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(Space.s))
        OutlinedTextField(host, { host = it }, Modifier.fillMaxWidth(), label = { Text("Host notes") }, placeholder = { Text("e.g. GPU box; 60 GB RAM use is normal") }, minLines = 2)
        TextButton(enabled = host != d.hostContext, onClick = {
            vm.act({ "Host notes saved" }, wazuh = true, body = arrayOf("action" to "set_host_context", "agent" to g.agent, "note" to host))
        }) { Text("Save host notes") }
        OutlinedTextField(note, { note = it }, Modifier.fillMaxWidth(), label = { Text("Note on this issue") }, placeholder = { Text("e.g. nightly backup, ignore before 06:00") }, minLines = 2)
        TextButton(enabled = note.isNotBlank(), onClick = {
            vm.act({ "Note added" }, wazuh = true, body = arrayOf("action" to "add_note", "group_id" to g.id, "note" to note.trim())); note = ""
        }) { Text("Add note") }
    }
}
