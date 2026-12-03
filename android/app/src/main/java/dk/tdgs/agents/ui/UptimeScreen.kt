package dk.tdgs.agents.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ArrowDownward
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.DoneAll
import androidx.compose.material.icons.outlined.Gavel
import androidx.compose.material.icons.outlined.MonitorHeart
import androidx.compose.material.icons.outlined.NotificationsActive
import androidx.compose.material.icons.outlined.NotificationsOff
import androidx.compose.material.icons.outlined.Psychology
import androidx.compose.material.icons.outlined.TaskAlt
import androidx.compose.material.icons.outlined.Bolt
import androidx.compose.material.icons.outlined.NoteAdd
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dk.tdgs.agents.data.Attention
import dk.tdgs.agents.data.Btn
import dk.tdgs.agents.data.KUMA_GROUP
import dk.tdgs.agents.data.KumaRun
import dk.tdgs.agents.data.KumaView
import dk.tdgs.agents.data.ago
import dk.tdgs.agents.data.dur
import dk.tdgs.agents.data.num
import dk.tdgs.agents.data.parseKumaMonitor
import dk.tdgs.agents.data.parseKumaView
import dk.tdgs.agents.data.short

// Uptime responder (hub/static/kuma.html): approval mode, KPIs, pending approvals, Inbox, down / muted monitors,
// every monitor with its drawer (history + notes), recent alerts.

private sealed interface UpDlg {
    data class Mute(val x: Attention) : UpDlg
    data class Dispatch(val x: Attention) : UpDlg
    data class Note(val monitor: String) : UpDlg
    data class DelNote(val id: String) : UpDlg
}

@Composable
fun UptimeScreen(vm: AppVm, modifier: Modifier = Modifier) {
    var rev by remember { mutableIntStateOf(0) }
    val r = parLoad("kuma", rev + vm.acted.intValue) { parseKumaView(vm.parView("kuma")) }
    val ov by vm.overview.collectAsStateWithLifecycle()
    var monitor by rememberSaveable { mutableStateOf<String?>(null) }
    var query by rememberSaveable { mutableStateOf("") }
    var runsShown by remember { mutableIntStateOf(25) }
    var dlg by remember { mutableStateOf<UpDlg?>(null) }
    val d = r.data
    val agent = ov?.agent("kuma")
    val inbox = ov?.inbox.orEmpty().filter { it.slug == "kuma" && !it.isBundle }

    RefreshList(modifier, refreshing = r.loading, onRefresh = { rev++; vm.refresh(true) }, empty = d == null, error = r.error) {
        if (d == null) return@RefreshList
        item(key = "hero") { UpHero(vm, agent?.name ?: "Uptime Kuma troubleshooter", agent?.active, agent?.running?.size ?: 0, d) }
        item(key = "kpis") {
            val k = d.kpi
            ParTiles(listOf(
                ParTile("Alerts handled", num(k.runs), "${num(k.runs24h)} in the last 24 h", Icons.Outlined.NotificationsActive),
                ParTile("Agent investigations", num(k.agentRuns), "median ${dur(k.medianAgentSecs)}", Icons.Outlined.Psychology),
                ParTile("Verified fixed", num(k.agentOk), "probe confirms service up", Icons.Outlined.TaskAlt),
                ParTile("Without the LLM", num(k.withoutAgent), "blips, reboots, external outages", Icons.Outlined.Bolt),
                ParTile("Needs attention", num(k.attention), "not acknowledged", Icons.Outlined.Gavel, alert = k.attention > 0),
                ParTile("Down now", num(k.downNow), "monitors", Icons.Outlined.ArrowDownward, alert = k.downNow > 0),
            ))
        }
        if (d.pending.isNotEmpty()) item(key = "pending") {
            SyndexCard(accent = LocalHub.current.warn) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconTile(Icons.Outlined.Gavel, LocalHub.current.warn, 32.dp); Spacer(Modifier.width(Space.m))
                    Column(Modifier.weight(1f)) {
                        Text("${d.pending.size} approval${if (d.pending.size == 1) "" else "s"} waiting", style = MaterialTheme.typography.titleSmall)
                        Text("Paused until you decide · timeout ${d.timeout} min", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                d.pending.take(3).forEach { a ->
                    Spacer(Modifier.height(Space.s))
                    Text("${a.host}${a.service?.let { " · $it" } ?: ""} · ${ago(a.requestedAt)}", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(short(a.planSummary ?: a.command, 140), style = MonoStyle, maxLines = 2, overflow = TextOverflow.Ellipsis)
                }
                TextButton(onClick = { vm.home(Tab.Needs, "appr:${d.pending.first().id}") }) { Text("Review in Needs you") }
            }
        }
        item(key = "inh") { SectionHeader("Inbox", if (inbox.isEmpty()) "Nothing from the uptime responder needs you." else "${inbox.size} item${if (inbox.size == 1) "" else "s"}") }
        items(inbox, key = { "in" + it.key }) { x ->
            InboxCard(x, ov?.agents.orEmpty(), focused = false, onWatch = {}, onButton = { b -> upButton(vm, x, b) { dlg = it } })
        }
        item(key = "downh") { SectionHeader("Down now", if (d.down.isEmpty()) "All monitors up." else null) }
        items(d.down, key = { "dn" + it.monitor }) { x ->
            SyndexCard(accent = LocalHub.current.crit, onClick = { monitor = x.monitor }, padding = Space.m) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    HaloDot(LocalHub.current.crit, 8.dp, live = true); Spacer(Modifier.width(Space.s))
                    Text(x.monitor, Modifier.weight(1f), style = MaterialTheme.typography.titleSmall)
                    Text("since ${ago(x.since)}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                if (x.outcome.isNotBlank()) Text(x.outcome, Modifier.padding(top = Space.xs), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        item(key = "muteh") { SectionHeader("Muted monitors", if (d.muted.isEmpty()) "None. Use Mute on an alert to silence a noisy monitor." else null) }
        items(d.muted, key = { "mu" + it.monitor }) { m ->
            SyndexCard(padding = Space.m) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Outlined.NotificationsOff, null, tint = LocalHub.current.neutral); Spacer(Modifier.width(Space.m))
                    Column(Modifier.weight(1f)) {
                        Text(m.monitor, style = MaterialTheme.typography.titleSmall)
                        Text((if (m.until != null) "until ${parClock(m.until)}" else "forever") + (m.reason?.let { " · $it" } ?: ""),
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    if (vm.isAdmin) OutlinedButton(onClick = {
                        vm.act({ res -> "Unmuted ${m.monitor}" + (res.optInt("changed").takeIf { it > 0 }?.let { " · $it item(s) reopened" } ?: "") },
                            body = arrayOf("action" to "kuma_unmute", "monitor" to m.monitor))
                    }) { Text("Unmute") }
                }
            }
        }
        if (d.outcomes.isNotEmpty()) item(key = "oc") {
            SyndexCard {
                Overline("Outcomes")
                Spacer(Modifier.height(Space.m))
                ParMix(d.outcomes.map { (g, n) -> Triple(g, n, parTone(KUMA_GROUP[g] ?: "--neutral")) })
            }
        }
        item(key = "monh") { SectionHeader("Monitors", "${d.monitors.size} tracked · tap one for its history and notes") }
        item(key = "monq") { ParSearch(query, { query = it }, "monitor name…") }
        val mons = d.monitors.filter { query.isBlank() || query.trim().lowercase() in it.monitor.lowercase() }
        items(mons, key = { "m" + it.monitor }) { m ->
            val down = m.state == "down"
            SyndexCard(onClick = { monitor = m.monitor }, padding = Space.m) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    HaloDot(if (down) LocalHub.current.crit else LocalHub.current.good, 6.dp)
                    Spacer(Modifier.width(Space.s))
                    Column(Modifier.weight(1f)) {
                        Text(m.monitor, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(listOfNotNull(m.type, "${num(m.down)} down alerts", "${num(m.agent)} investigated", "last ${ago(m.lastAt)}").joinToString(" · "),
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    if (m.attention > 0) Pill("${m.attention} open", LocalHub.current.crit)
                }
            }
        }
        item(key = "runh") { SectionHeader("Recent alerts", "What happened to each Kuma alert") }
        items(d.runs.take(runsShown), key = { "r" + it.id }) { x -> RunLine(x) { vm.go(Screen.RunS("kuma", x.id)) } }
        if (d.runs.size > runsShown) item(key = "runmore") { OutlinedButton(onClick = { runsShown += 50 }, modifier = Modifier.fillMaxWidth()) { Text("Show more") } }
    }

    monitor?.let { m -> MonitorSheet(vm, m, onClose = { monitor = null }, onRun = { id -> monitor = null; vm.go(Screen.RunS("kuma", id)) }) { dlg = it } }
    when (val x = dlg) {
        is UpDlg.Mute -> {
            val mon = x.x.monitor ?: x.x.host ?: "?"
            MuteDialog(mon) { m ->
                dlg = null
                if (m != null) vm.act({ res -> "Muted $mon " + (if (m.first > 0) "for ${m.first} day${if (m.first > 1) "s" else ""}" else "forever") + (res.optInt("changed").takeIf { it > 0 }?.let { " · $it item(s) cleared" } ?: "") },
                    undo = { res -> arrayOf("action" to "kuma_unmute", "monitor" to mon, "ids" to res.optJSONArray("ids")) },
                    body = arrayOf("action" to "kuma_mute", "monitor" to mon, "days" to m.first, "reason" to m.second))
            }
        }
        is UpDlg.Dispatch -> PromptDialog("Dispatch an agent", "The Dispatcher gets this item's full context and works it over SSH: diagnoses, fixes simple things, verifies and reports. Dangerous commands still wait for your approval.",
            "Optional instructions, e.g. \"check only, change nothing\"", "Dispatch") { t ->
            dlg = null
            if (t != null) vm.act({ res -> if (res.optString("run") == "queued") "Queued as #${res.optString("position", "?")}" else "Dispatcher sent - it reports in a few minutes" },
                body = arrayOf("action" to "dispatch", "slug" to x.x.slug, "ref" to x.x.ref, "instructions" to t))
        }
        is UpDlg.Note -> PromptDialog("Note on ${x.monitor}", "Shown on every alert for this monitor, and given to the Dispatcher.", "e.g. planned maintenance Fridays 02:00", "Save", needText = true) { t ->
            dlg = null
            if (!t.isNullOrBlank()) vm.act({ "Note saved" }, body = arrayOf("action" to "kuma_add_note", "monitor" to x.monitor, "body" to t))
        }
        is UpDlg.DelNote -> ParConfirm("Delete this note?", "", "Delete") { ok ->
            dlg = null
            if (ok) vm.act({ "Note deleted" }, body = arrayOf("action" to "kuma_delete_note", "note_id" to x.id))
        }
        null -> {}
    }
}

/** The Inbox buttons that make sense for a Kuma item; others fall back to opening the run. */
private fun upButton(vm: AppVm, x: Attention, b: Btn, dialog: (UpDlg) -> Unit) {
    when (b) {
        Btn.Ack -> vm.act({ "Acknowledged" }, undo = { arrayOf("action" to "kuma_unack", "id" to x.ref) }, body = arrayOf("action" to "kuma_ack", "id" to x.ref))
        Btn.Mute -> dialog(UpDlg.Mute(x))
        Btn.Dispatch, Btn.DispatchWith -> dialog(UpDlg.Dispatch(x))
        else -> vm.go(Screen.RunS("kuma", x.ref))
    }
}

@Composable
private fun UpHero(vm: AppVm, name: String, active: Boolean?, running: Int, d: KumaView) {
    val c = LocalHub.current.series("--s2")
    SyndexCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconTile(Icons.Outlined.MonitorHeart, c, 44.dp)
            Spacer(Modifier.width(Space.m))
            Column(Modifier.weight(1f)) {
                Text(name, style = MaterialTheme.typography.titleMedium)
                Text("Checks whether an outage is ongoing, investigates local evidence and asks for approval when a supported repair exists.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Spacer(Modifier.height(Space.m))
        Row(horizontalArrangement = Arrangement.spacedBy(Space.s), verticalAlignment = Alignment.CenterVertically) {
            if (active != null) Pill(if (active) "active" else "inactive", if (active) LocalHub.current.good else LocalHub.current.neutral, dot = true)
            if (running > 0) Pill("$running running", c, dot = true)
            if (d.kpi.first != null) Pill("since ${parClock(d.kpi.first)}")
        }
        Spacer(Modifier.height(Space.m))
        Box(Modifier.fillMaxWidth().height(1.dp).background(MaterialTheme.colorScheme.outlineVariant))
        Spacer(Modifier.height(Space.m))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(if (d.asks) "Ask me before risky commands" else "Block risky commands", style = MaterialTheme.typography.titleSmall)
                Text(if (d.asks) "The agent pauses and waits up to ${d.timeout} min for your approval." else "Commands that need approval are refused (old behaviour).",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Spacer(Modifier.width(Space.m))
            Switch(checked = d.asks, enabled = vm.isAdmin, onCheckedChange = { on ->
                vm.act({ "Mode changed" }, undo = { arrayOf("action" to "kuma_set_mode", "mode" to d.mode) },
                    body = arrayOf("action" to "kuma_set_mode", "mode" to if (on) "ask" else "block"))
            })
        }
    }
}

@Composable
private fun RunLine(x: KumaRun, onClick: () -> Unit) {
    val c = parTone(KUMA_GROUP[x.group] ?: "--neutral")
    SyndexCard(onClick = onClick, padding = Space.m, accent = if (x.needsYou) LocalHub.current.crit else null) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s)) {
            Pill(x.group, c, dot = true)
            if (x.needsYou) Pill("needs you", LocalHub.current.crit)
            Spacer(Modifier.weight(1f))
            Text(parClock(x.at), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.height(Space.xs))
        Text(x.monitor, style = MaterialTheme.typography.titleSmall)
        if (x.title.isNotBlank()) Text(short(x.title, 160), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
        if (x.secs != null) Text(dur(x.secs), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun MonitorSheet(vm: AppVm, monitor: String, onClose: () -> Unit, onRun: (String) -> Unit, dialog: (UpDlg) -> Unit) {
    var rev by remember { mutableIntStateOf(0) }
    // kuma_monitor is a read action on POST /api/lab/action (READ_ACTIONS in the hub)
    val r = parLoad(monitor, vm.acted.intValue + rev) { parseKumaMonitor(vm.api.act("action" to "kuma_monitor", "monitor" to monitor)) }
    val admin = vm.isAdmin
    ParSheet(onClose) {
        item(key = "t") {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconTile(Icons.Outlined.MonitorHeart, LocalHub.current.series("--s2"), 36.dp); Spacer(Modifier.width(Space.m))
                Text(monitor, Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
            }
        }
        if (admin) item(key = "a") {
            Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                FilledTonalButton(onClick = { dialog(UpDlg.Note(monitor)) }) {
                    Icon(Icons.Outlined.NoteAdd, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.xs)); Text("Add note")
                }
                OutlinedButton(onClick = {
                    vm.act({ res -> "Acknowledged ${res.optInt("changed")}" }, undo = { res -> arrayOf("action" to "kuma_unack_ids", "ids" to res.optJSONArray("ids")) },
                        body = arrayOf("action" to "kuma_ack_monitor", "monitor" to monitor))
                }) { Icon(Icons.Outlined.DoneAll, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.xs)); Text("Acknowledge all open") }
            }
        }
        if (r.loading && r.data == null) item(key = "l") { LinearProgressIndicator(Modifier.fillMaxWidth()) }
        r.error?.let { e -> item(key = "e") { ErrorState(e) { rev++ } } }
        val d = r.data ?: return@ParSheet
        if (d.notes.isNotEmpty()) {
            item(key = "nh") { Overline("Notes") }
            items(d.notes, key = { "n" + it.id }) { n ->
                SyndexCard(padding = Space.m) {
                    Row {
                        Column(Modifier.weight(1f)) {
                            Markdown(n.body)
                            Text(parClock(n.at), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        if (admin) IconButton(onClick = { dialog(UpDlg.DelNote(n.id)) }) { Icon(Icons.Outlined.DeleteOutline, "Delete note") }
                    }
                }
            }
        }
        item(key = "hh") { Overline("History · ${d.runs.size} alerts") }
        if (d.runs.isEmpty()) item(key = "hn") { Text("No alerts recorded.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        items(d.runs, key = { "h" + it.id }) { x ->
            Clickable({ onRun(x.id) }) {
                Row(Modifier.fillMaxWidth().padding(vertical = Space.xs), verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(8.dp).background(parTone(KUMA_GROUP[x.group] ?: "--neutral"), RoundedCornerShape(50)))
                    Spacer(Modifier.width(Space.m))
                    Column(Modifier.weight(1f)) {
                        Text(x.group, style = MaterialTheme.typography.labelLarge)
                        if (x.title.isNotBlank()) Text(short(x.title, 120), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2)
                    }
                    Text(ago(x.at), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}

