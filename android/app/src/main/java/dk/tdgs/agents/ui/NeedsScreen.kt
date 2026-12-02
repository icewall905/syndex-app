package dk.tdgs.agents.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dk.tdgs.agents.data.Agent
import dk.tdgs.agents.data.Approval
import dk.tdgs.agents.data.Attention
import dk.tdgs.agents.data.Btn
import dk.tdgs.agents.data.Tone
import dk.tdgs.agents.data.ago
import dk.tdgs.agents.data.describe
import dk.tdgs.agents.data.dispatchLine
import dk.tdgs.agents.data.dur
import dk.tdgs.agents.data.short
import dk.tdgs.agents.data.str
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import org.json.JSONObject

private sealed interface Dlg {
    data class Deny(val a: Approval) : Dlg
    data class WazuhFinding(val id: String) : Dlg
    data class DispatchD(val x: Attention, val primary: Boolean) : Dlg
    data class MuteD(val x: Attention) : Dlg
    data class WKnown(val x: Attention) : Dlg
    data class WFp(val x: Attention) : Dlg
    data class Bulk(val x: Attention, val b: Btn) : Dlg
    data class Reanalyze(val x: Attention) : Dlg
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NeedsScreen(vm: AppVm, modifier: Modifier) {
    val ov by vm.overview.collectAsStateWithLifecycle()
    val err by vm.error.collectAsStateWithLifecycle()
    val loading by vm.loading.collectAsStateWithLifecycle()
    var dlg by remember { mutableStateOf<Dlg?>(null) }
    val hidden = remember { mutableStateOf(setOf<String>()) } // optimistic removal after an action
    val list = rememberLazyListState()
    val o = ov
    LaunchedEffect(o) { hidden.value = emptySet() } // fresh data from the hub replaces optimistic hiding

    PullToRefreshBox(isRefreshing = loading && o != null, onRefresh = { vm.refresh(true) }, modifier = modifier.fillMaxSize()) {
        LazyColumn(state = list, contentPadding = PaddingValues(16.dp, 4.dp, 16.dp, 24.dp), verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxSize()) {
            if (err != null) item { ErrorBanner(err!!, stale = o != null) }
            if (o == null) { if (err == null) item { Empty("Loading…") }; return@LazyColumn }

            val pend = o.pending.filter { "appr:${it.id}" !in hidden.value }
            val all = o.inbox.filter { it.key !in hidden.value }
            val bundles = all.filter { it.isBundle }.associateBy { it.ref }
            val inbox = all.filter { it.isBundle || it.bundle == null || it.bundle !in bundles } // members fold under their bundle
            val findings = all.count { !it.isBundle }
            item { SectionTitle("Approvals", if (pend.isEmpty()) "Nothing waiting for approval." else "${pend.size} request${if (pend.size > 1) "s" else ""} paused until you decide") }
            items(pend, key = { "appr:" + it.id }) { a ->
                ApprovalCard(a, o.agents, o.approvalTimeout, focused = vm.focus.value == "appr:${a.id}",
                    onApprove = {
                        hidden.value += "appr:${a.id}"
                        vm.act({ if (a.saved) "Approved - the saved plan runs now" else "Approved - the agent runs it within 15 s" }, onFail = { hidden.value -= "appr:${a.id}" },
                            body = arrayOf("action" to "kuma_approve", "command_id" to a.id, "note" to ""))
                    },
                    onDeny = { dlg = Dlg.Deny(a) },
                    onContext = a.wazuhFindingId?.let { id -> { dlg = Dlg.WazuhFinding(id) } }
                        ?: a.execId?.let { { vm.go(Screen.RunS(a.agent, it)) } })
            }

            item { SectionTitle("Inbox", if (inbox.isEmpty()) "Nothing needs you. 🎉" else "$findings open · what is needed and what you can do") }
            val upKuma = inbox.count { it.slug == "kuma" && it.nowUp == true }
            if (upKuma > 0) item {
                OutlinedButton(onClick = {
                    vm.act({ r -> "Acknowledged ${r.optInt("changed")} item(s)" },
                        undo = { r -> arrayOf("action" to "kuma_unack_ids", "ids" to r.optJSONArray("ids")) },
                        body = arrayOf("action" to "kuma_ack_all_up"))
                }, modifier = Modifier.fillMaxWidth()) { Text("Acknowledge all $upKuma whose monitor is up again") }
            }
            fun onButton(x: Attention, b: Btn) {
                        when (b) {
                            Btn.Ack -> {
                                hidden.value += x.key
                                val body: Array<Pair<String, Any?>> = when (x.slug) {
                                    "kuma" -> arrayOf("action" to "kuma_ack", "id" to x.ref)
                                    "health" -> arrayOf("action" to "health_ack", "id" to x.ref)
                                    else -> arrayOf("action" to "ack", "slug" to x.slug, "id" to x.ref)
                                }
                                val undo: Array<Pair<String, Any?>> = if (x.slug == "kuma") arrayOf("action" to "kuma_unack", "id" to x.ref) else arrayOf("action" to "unack", "slug" to x.slug, "id" to x.ref)
                                vm.act({ "Acknowledged" }, undo = if (x.slug == "health") null else { _ -> undo },
                                    onFail = { hidden.value -= x.key }, body = body)
                            }
                            Btn.Dispatch, Btn.DispatchWith -> dlg = Dlg.DispatchD(x, b == Btn.DispatchWith)
                            Btn.Mute -> dlg = Dlg.MuteD(x)
                            Btn.Open -> vm.go(Screen.RunS(x.slug, x.ref))
                            Btn.PrepareRepair -> {
                                hidden.value += x.key
                                vm.act({ "Checking repair preconditions" }, wazuh = true,
                                    onFail = { hidden.value -= x.key },
                                    body = arrayOf("action" to "prepare_repair", "group_id" to x.ref))
                            }
                            Btn.SnoozeDay, Btn.SnoozeWeek -> {
                                val days = if (b == Btn.SnoozeDay) 1 else 7
                                hidden.value += x.key
                                vm.act({ if (days == 1) "Recheck scheduled in 1 day" else "Recheck scheduled in 1 week" },
                                    wazuh = true, onFail = { hidden.value -= x.key },
                                    body = arrayOf("action" to "snooze", "group_id" to x.ref, "days" to days))
                            }
                            Btn.WKnown -> dlg = Dlg.WKnown(x)
                            Btn.WFp -> dlg = Dlg.WFp(x)
                            Btn.Cmdb -> vm.go(Screen.Ci(x.raw.str("entity")
                                ?: x.raw.optJSONObject("scout")?.optString("entity")?.ifBlank { null }
                                ?: "server:${x.host}"))
                            Btn.WWatch -> {
                                hidden.value += x.key
                                vm.act({ "Watching for a patch - checked again in 1 week" }, wazuh = true, onFail = { hidden.value -= x.key },
                                    undo = { r -> arrayOf("action" to "bulk", "op" to "unsnooze", "group_ids" to org.json.JSONArray(listOf(x.ref.toLongOrNull() ?: 0L))) },
                                    body = arrayOf("action" to "snooze", "group_id" to x.ref, "days" to 7))
                            }
                            Btn.ApproveSaved -> {
                                hidden.value += x.key
                                vm.act({ "Approved - the plan runs within a minute; the result lands on the finding" }, wazuh = true, onFail = { hidden.value -= x.key },
                                    body = arrayOf("action" to "approve_saved_plan", "group_id" to (x.ref.toIntOrNull() ?: x.ref)))
                            }
                            Btn.BWatch, Btn.BSnooze -> bulk(vm, hidden, x, if (b == Btn.BWatch) "watch" else "snooze", null)
                            Btn.BReanalyze, Btn.BKnown, Btn.BFp -> dlg = Dlg.Bulk(x, b)
                            Btn.Reanalyze, Btn.TryFix -> dlg = Dlg.Reanalyze(x)
                            else -> b.scoutDecision?.let { dec ->
                                hidden.value += x.key
                                val msg = when (b) { Btn.ScoutRemove, Btn.ScoutRemoveNow -> "Removed from the CMDB"; Btn.ScoutIgnore -> "Device ignored"
                                    Btn.ScoutWatch, Btn.ScoutKeep -> "Kept; not asked again for 30 days"
                                    Btn.ScoutExpected -> "Marked expected"; Btn.ScoutQuiet -> "Not asked about this kind of change for 7 days"; else -> "Kept in the CMDB" }
                                vm.act({ msg }, onFail = { hidden.value -= x.key }, body = arrayOf("action" to "scout_decide", "id" to x.ref, "decision" to dec))
                            }
                        }
            }
            items(inbox, key = { it.key }) { x ->
                InboxCard(x, o.agents, focused = vm.focus.value == x.key,
                    members = if (x.isBundle) all.filter { it.bundle == x.ref && !it.isBundle } else emptyList(),
                    onMember = { m, b -> onButton(m, b) },
                    onButton = { b -> onButton(x, b) },
                    onWatch = { exec -> vm.go(Screen.RunS("dispatcher", exec)) })
            }

            val ds = o.dispatches
            if (ds.isNotEmpty()) {
                item { SectionTitle("Dispatcher runs", "Agents you sent at Inbox items") }
                items(ds, key = { "d" + it.id }) { d ->
                    Panel(onClick = d.execId?.let { { vm.go(Screen.RunS("dispatcher", it)) } }) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            AgentBadge(d.slug, o.agents); Spacer(Modifier.width(8.dp))
                            StatusDot(d.status + (d.fixStatus?.let { " · $it" } ?: ""))
                            Spacer(Modifier.weight(1f)); Text(ago(d.at), maxLines = 1, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Text(short(d.title, 140), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, modifier = Modifier.padding(top = 6.dp))
                        if (d.summary != null) Text(short(d.summary, 260), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 4.dp))
                    }
                }
            }
        }
    }

    // scroll to the item a notification pointed at
    LaunchedEffect(vm.focus.value, o) {
        val f = vm.focus.value ?: return@LaunchedEffect
        val oo = o ?: return@LaunchedEffect
        val keys = mutableListOf<Any>()
        if (vm.error.value != null) keys += "err"
        keys += "t1"; oo.pending.forEach { keys += "appr:" + it.id }
        keys += "t2"; if (oo.inbox.any { it.slug == "kuma" && it.nowUp == true }) keys += "bulk"
        val bundleRefs = oo.inbox.filter { it.isBundle }.map { it.ref }.toSet()
        oo.inbox.filter { it.isBundle || it.bundle == null || it.bundle !in bundleRefs }.forEach { keys += it.key }
        val idx = keys.indexOf(f)
        if (idx >= 0) list.animateScrollToItem(idx)
        delay(4000); vm.focus.value = null
    }

    when (val d = dlg) {
        is Dlg.Deny -> PromptDialog("Deny this request?", "Optional: tell the agent why or what to do instead - it reads this.",
            "e.g. restart only the app container, not the database", "Deny") { t ->
            dlg = null
            if (t != null) { hidden.value += "appr:${d.a.id}"; vm.act({ "Denied - the agent has been told" }, onFail = { hidden.value -= "appr:${d.a.id}" }, body = arrayOf("action" to "kuma_deny", "command_id" to d.a.id, "note" to t)) }
        }
        is Dlg.DispatchD -> PromptDialog("Dispatch an agent",
            "The Dispatcher gets this item's full context (alert, previous agent's report, tool calls, notes) and works it over SSH: it diagnoses, fixes simple things, verifies and reports back. Dangerous commands still wait for your approval.",
            "Optional instructions, e.g. \"check only, change nothing\"", "Dispatch") { t ->
            dlg = null
            if (t != null) vm.act({ r -> if (r.optString("run") == "queued") "Queued as #${r.optString("position", "?")} - starts when the running fix agent finishes" else "Dispatcher sent - it reports in a few minutes" },
                body = arrayOf("action" to "dispatch", "slug" to d.x.slug, "ref" to d.x.ref, "instructions" to t))
        }
        is Dlg.MuteD -> {
            val mon = d.x.monitor ?: d.x.host ?: "?"
            MuteDialog(mon) { m ->
                dlg = null
                if (m != null) vm.act({ r -> "Muted $mon " + (if (m.first > 0) "for ${m.first} day${if (m.first > 1) "s" else ""}" else "forever") + (r.optInt("changed").takeIf { it > 0 }?.let { " · $it item(s) cleared" } ?: "") },
                    undo = { r -> arrayOf("action" to "kuma_unmute", "monitor" to mon, "ids" to r.optJSONArray("ids")) },
                    body = arrayOf("action" to "kuma_mute", "monitor" to mon, "days" to m.first, "reason" to m.second))
            }
        }
        is Dlg.WazuhFinding -> WazuhFindingDialog(vm, d.id) { dlg = null }
        is Dlg.WKnown -> PromptDialog("Mark as a known issue?", "It stays visible but stops asking for attention.", "Optional note", "Known issue") { t ->
            dlg = null
            if (t != null) { hidden.value += d.x.key; vm.act({ "Marked as known issue" }, wazuh = true, onFail = { hidden.value -= d.x.key }, body = arrayOf("action" to "mark_known", "group_id" to (d.x.ref.toIntOrNull() ?: d.x.ref), "note" to t)) }
        }
        is Dlg.WFp -> PromptDialog("Not an issue?", "Creates a rule on this host: matching alerts are no longer analysed.", "Why is it harmless?", "Not an issue", needText = true) { t ->
            dlg = null
            if (t != null) { hidden.value += d.x.key; vm.act({ "Rule created" }, wazuh = true, onFail = { hidden.value -= d.x.key }, body = arrayOf("action" to "mark_fp", "group_id" to (d.x.ref.toIntOrNull() ?: d.x.ref), "scope" to "agent", "reason" to t)) }
        }
        is Dlg.Reanalyze -> PromptDialog("Re-investigate?", "The Wazuh agent analyses this finding again now: fresh web search and read-only checks on the host. It asks for approval if it can prepare a repair.", "Optional context for the agent", "Analyse again") { t ->
            dlg = null
            if (t != null) vm.act({ "Analysis started - the verdict lands on the finding in a few minutes" }, wazuh = true,
                body = arrayOf("action" to "reanalyze", "group_id" to (d.x.ref.toIntOrNull() ?: d.x.ref), "note" to t))
        }
        is Dlg.Bulk -> {
            val n = d.x.ids.size
            when (d.b) {
                Btn.BReanalyze -> PromptDialog("Re-investigate $n findings?", "They are queued and analysed one at a time within the hourly budget. The verdicts land on each finding.", "Optional context for the agent", "Queue all") { t ->
                    dlg = null; if (t != null) bulk(vm, hidden, d.x, "reanalyze", t)
                }
                Btn.BKnown -> PromptDialog("Mark $n findings as known issues?", "They stay visible but stop asking for attention.", "Optional note", "Known issue") { t ->
                    dlg = null; if (t != null) bulk(vm, hidden, d.x, "known", t)
                }
                else -> PromptDialog("Not an issue: $n findings?", "Creates a rule on each host: matching alerts are no longer analysed.", "Why is it harmless?", "Not an issue", needText = true) { t ->
                    dlg = null; if (t != null) bulk(vm, hidden, d.x, "fp", t)
                }
            }
        }
        null -> {}
    }
}

/** One decision for every finding in a Wazuh bundle (wazuh_bulk in the hub's sql/wazuh_agent.sql). */
private fun bulk(vm: AppVm, hidden: androidx.compose.runtime.MutableState<Set<String>>, x: Attention, op: String, note: String?) {
    hidden.value += x.key
    val undoOp = mapOf("watch" to "unsnooze", "snooze" to "unsnooze", "known" to "reopen")[op]
    val body = mutableListOf<Pair<String, Any?>>("action" to "bulk", "op" to op, "group_ids" to org.json.JSONArray(x.ids))
    if (op == "snooze") body += "days" to 1
    if (note != null) body += (if (op == "fp") "reason" else "note") to note
    vm.act({ r ->
        val n = r.optInt("changed")
        when (op) { "watch" -> "Watching $n for a patch - checked weekly"; "snooze" -> "Snoozed $n for 1 day"; "reanalyze" -> "Queued $n (${r.optInt("queue_total")} in the queue)"; "known" -> "Marked $n as known"; else -> "Rules created for $n" } +
            (r.optInt("skipped").takeIf { it > 0 }?.let { " · $it skipped" } ?: "")
    }, wazuh = true, onFail = { hidden.value -= x.key },
        undo = undoOp?.let { u -> { r -> arrayOf("action" to "bulk", "op" to u, "group_ids" to r.optJSONArray("ids")) } },
        body = body.toTypedArray())
}

@Composable
fun ErrorBanner(msg: String, stale: Boolean) {
    Panel(accent = LocalHub.current.crit) {
        Text(if (stale) "Hub unreachable - showing the last data" else "Could not load", color = LocalHub.current.crit, fontWeight = FontWeight.SemiBold)
        Text(msg, style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun focusColor(focused: Boolean): Color? {
    val c by animateColorAsState(if (focused) MaterialTheme.colorScheme.primary else Color.Transparent, label = "focus")
    return if (focused) c else null
}

@Composable
internal fun WazuhFindingDialog(vm: AppVm, id: String, close: () -> Unit) {
    var group by remember(id) { mutableStateOf<JSONObject?>(null) }
    var error by remember(id) { mutableStateOf<String?>(null) }
    LaunchedEffect(id) {
        try {
            group = vm.api.wazuh("action" to "detail", "group_id" to id).getJSONObject("group")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            error = e.message ?: "Could not load the finding."
        }
    }
    val finding = group
    AlertDialog(
        onDismissRequest = close,
        title = { Text(finding?.optString("description")?.takeIf { it.isNotBlank() } ?: "Wazuh finding #$id") },
        text = {
            LazyColumn(Modifier.heightIn(max = 320.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (finding == null) {
                    item { Text(error ?: "Loading finding…") }
                } else {
                    item { Text(finding.optString("summary")) }
                    val evidence = finding.optJSONObject("analysis")?.optJSONArray("evidence")
                    if (evidence != null && evidence.length() > 0) {
                        item { Text("Evidence", fontWeight = FontWeight.SemiBold) }
                        items(evidence.length()) { i -> Text(evidence.optString(i)) }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = close) { Text("Back to approval") } },
    )
}

@Composable
fun ApprovalCard(a: Approval, agents: List<Agent>, timeoutMin: Int, focused: Boolean, onApprove: () -> Unit, onDeny: () -> Unit, onContext: (() -> Unit)?) {
    val h = LocalHub.current
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(a.id) { while (true) { now = System.currentTimeMillis(); delay(1000) } }
    val left = a.expiresAt(timeoutMin)?.let { (it - now) / 1000 }
    Panel(accent = focusColor(focused) ?: h.warn) {
        AgentBadge(a.agent, agents)
        Text(if (a.planSummary != null) "Repair plan for ${a.host}" else "Command for ${a.host}", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 6.dp))
        Row(Modifier.padding(top = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            if (a.service != null) { Tag(a.service); Spacer(Modifier.width(6.dp)) }
            if (left != null) Text(if (left > 0) "expires in ${dur(left)}" else "expiring…", style = MaterialTheme.typography.labelMedium,
                color = if (left < 180) h.crit else MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.height(8.dp))
        a.planSummary?.let { summary ->
            Text(summary, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(bottom = 8.dp))
        }
        Terminal(prompt(a.host, a.command))
        Text(if (a.planSummary != null) "Requested ${ago(a.requestedAt)}" else
            "Flagged by the safety filter: ${a.reason ?: "dangerous pattern"} · requested ${ago(a.requestedAt)}",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 8.dp))
        Spacer(Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = onApprove, enabled = left == null || left > 0, colors = ButtonDefaults.buttonColors(containerColor = h.good, contentColor = Color.White), modifier = Modifier.weight(1f).height(52.dp)) {
                Icon(Icons.Default.Check, null); Spacer(Modifier.width(6.dp)); Text("Approve & run")
            }
            Button(onClick = onDeny, colors = ButtonDefaults.buttonColors(containerColor = h.crit, contentColor = Color.White), modifier = Modifier.weight(1f).height(52.dp)) {
                Icon(Icons.Default.Close, null); Spacer(Modifier.width(6.dp)); Text("Deny")
            }
        }
        if (onContext != null) TextButton(onClick = onContext) { Text(if (a.wazuhFindingId != null) "Open finding" else "Open run") }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun InboxCard(x: Attention, agents: List<Agent>, focused: Boolean, onButton: (Btn) -> Unit, onWatch: (String) -> Unit,
              members: List<Attention> = emptyList(), onMember: (Attention, Btn) -> Unit = { _, _ -> }) {
    val h = LocalHub.current
    val d = describe(x)
    val tone = when (d.tone) { Tone.Ok -> h.good; Tone.Warn -> h.warn; Tone.Crit -> h.crit }
    var open by rememberSaveable(x.key) { mutableStateOf(false) }
    val busy = x.dispatch?.busy == true
    Panel(accent = focusColor(focused) ?: tone) {
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp), itemVerticalAlignment = Alignment.CenterVertically) {
            AgentBadge(x.slug, agents)
            if (x.severity != null) Tag(x.severity, if (Regex("high|critical").containsMatchIn(x.severity)) h.crit else MaterialTheme.colorScheme.onSurfaceVariant)
            if (x.count > 1 && !x.isBundle) Tag("${x.count} alerts")
            when (x.nowUp) { true -> Tag("up again", h.good); false -> Tag("still down", h.crit); null -> {} }
            Text(ago(x.at), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(short(x.title, 160), style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 8.dp))
        Text("WHAT'S NEEDED", style = MaterialTheme.typography.labelSmall, color = tone, modifier = Modifier.padding(top = 8.dp))
        Text(d.need, style = MaterialTheme.typography.bodyMedium)
        if (d.suggestion != null) {
            Text("Suggested: ${d.suggestion}", style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 6.dp))
            if (d.suggestCommand != null) Terminal(androidx.compose.ui.text.AnnotatedString(d.suggestCommand), Modifier.padding(top = 4.dp), maxLines = 4)
        }
        if (d.hint != null) Text(d.hint, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 6.dp))
        x.dispatch?.let { ds ->
            Panel(Modifier.padding(top = 8.dp)) {
                Text(dispatchLine(ds), style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
                if (ds.summary != null) Text(short(ds.summary, 240), style = MaterialTheme.typography.bodySmall)
                if (ds.execId != null) TextButton(onClick = { onWatch(ds.execId) }, contentPadding = PaddingValues(0.dp)) { Text(if (ds.status == "running") "Watch run ▶" else "Open run ▶") }
            }
        }
        val ev = listOfNotNull(
            x.detail?.takeIf { x.slug != "wazuh" }?.let { "Alert: " + short(it, 600) },
            x.rootCause?.let { "Root cause (agent): $it" },
            x.error,
            x.nextSteps?.let { "Agent's next steps: $it" },
        )
        if (ev.isNotEmpty()) {
            TextButton(onClick = { open = !open }, contentPadding = PaddingValues(0.dp)) {
                Text("Evidence"); Icon(if (open) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore, null)
            }
            if (open) Column(verticalArrangement = Arrangement.spacedBy(6.dp)) { ev.forEach { Text(it, style = MaterialTheme.typography.bodySmall) } }
        }
        Spacer(Modifier.height(8.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            d.buttons.forEachIndexed { i, b ->
                val enabled = !((b == Btn.Dispatch || b == Btn.DispatchWith) && busy)
                if (i == 0) FilledTonalButton(onClick = { onButton(b) }, enabled = enabled) { Text(b.label) }
                else OutlinedButton(onClick = { onButton(b) }, enabled = enabled) { Text(b.label) }
            }
        }
        if (members.isNotEmpty()) {
            var showAll by rememberSaveable(x.key + ":m") { mutableStateOf(false) }
            TextButton(onClick = { showAll = !showAll }, contentPadding = PaddingValues(0.dp)) {
                Text(if (showAll) "Hide the ${members.size} findings" else "Show the ${members.size} findings")
                Icon(if (showAll) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore, null)
            }
            if (showAll) Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                members.forEach { m -> InboxCard(m, agents, focused = false, onButton = { b -> onMember(m, b) }, onWatch = onWatch) }
            }
        }
    }
}
