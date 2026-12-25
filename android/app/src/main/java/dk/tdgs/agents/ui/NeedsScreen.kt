package dk.tdgs.agents.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.DoneAll
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.Inbox
import androidx.compose.material.icons.outlined.MoreHoriz
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.Schedule
import androidx.compose.material.icons.outlined.Snooze
import androidx.compose.material.icons.outlined.TaskAlt
import androidx.compose.material.icons.outlined.Bolt
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dk.tdgs.agents.data.Agent
import dk.tdgs.agents.data.Approval
import dk.tdgs.agents.data.AutoRepair
import dk.tdgs.agents.data.Attention
import dk.tdgs.agents.data.Btn
import dk.tdgs.agents.data.Overview
import dk.tdgs.agents.data.Tone
import dk.tdgs.agents.data.ago
import dk.tdgs.agents.data.describe
import dk.tdgs.agents.data.dispatchLine
import dk.tdgs.agents.data.dur
import dk.tdgs.agents.data.planText
import dk.tdgs.agents.data.parseTime
import dk.tdgs.agents.data.short
import dk.tdgs.agents.data.str
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.text.DateFormat
import java.util.Date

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

/** Toast text after a health incident snooze (0 days = ignore until it recovers). Same wording as the web Inbox. */
internal fun healthSnoozeMsg(days: Int) = if (days == 0) "Ignored until it recovers" else "Snoozed for $days day${if (days > 1) "s" else ""}"

/** The hub answers some refusals with 200 {ok:false, error}: say so instead of claiming success. */
internal fun okOr(r: JSONObject, msg: String) = if (r.optBoolean("ok", true)) msg else "Not done: " + (r.str("error") ?: "the hub refused")

/** Approval countdown: fraction of the time left (1 = just requested, 0 = expired). */
internal fun countdownFraction(leftSecs: Long, timeoutMin: Int): Float =
    if (timeoutMin <= 0) 0f else (leftSecs.toFloat() / (timeoutMin * 60f)).coerceIn(0f, 1f)

/** Inbox rows after optimistic hiding; bundle members fold under their bundle. */
private fun inboxRows(o: Overview, hidden: Set<String>): Pair<List<Attention>, List<Attention>> {
    val all = o.inbox.filter { it.key !in hidden }
    val bundles = all.filter { it.isBundle }.map { it.ref }.toSet()
    return all to all.filter { it.isBundle || it.bundle == null || it.bundle !in bundles }
}

/** Keys of the list in display order (for scrolling to a notification's item or a hero tile's section). */
private fun needsKeys(o: Overview, hidden: Set<String>, err: Boolean): List<String> {
    val keys = mutableListOf<String>()
    if (err) keys += "__error"
    keys += "hero"; keys += "t1"; keys += "approval-batch"
    (o.late + o.pending).distinctBy { it.id }.filter { "appr:${it.id}" !in hidden }.forEach { keys += "appr:" + it.id }
    val (_, inbox) = inboxRows(o, hidden)
    keys += "t2"; if (inbox.any { it.slug == "kuma" && it.nowUp == true }) keys += "bulk"
    inbox.forEach { keys += it.key }
    return keys
}

@Composable
fun NeedsScreen(vm: AppVm, modifier: Modifier) {
    val ov by vm.overview.collectAsStateWithLifecycle()
    val err by vm.error.collectAsStateWithLifecycle()
    val loading by vm.loading.collectAsStateWithLifecycle()
    var dlg by remember { mutableStateOf<Dlg?>(null) }
    val hidden = remember { mutableStateOf(setOf<String>()) } // optimistic removal after an action
    val list = rememberLazyListState()
    val scope = rememberCoroutineScope()
    var batchBusy by remember { mutableStateOf(false) }
    var batchToApprove by remember { mutableStateOf<List<Approval>>(emptyList()) }
    fun runApprovalBatch(requests: List<Approval>, approve: Boolean) {
        if (batchBusy || requests.isEmpty()) return
        batchBusy = true
        scope.launch {
            var accepted = 0
            val failed = mutableListOf<String>()
            try {
                for (request in requests) {
                    try {
                        vm.api.act("action" to (if (approve) "kuma_approve" else "kuma_revalidate"),
                            "command_id" to request.id)
                        accepted++
                        if (approve) {
                            for (attempt in 0 until 62) {
                                delay(5000)
                                val status = vm.api.act("action" to "native_repair_status", "id" to request.id).str("status")
                                if (status != "approved" && status != "running") break
                            }
                        }
                    } catch (e: kotlinx.coroutines.CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        failed += request.id
                    }
                }
                val detail = if (failed.isEmpty()) "" else " · Check requests " + failed.joinToString { "#$it" }
                vm.snack("$accepted " + (if (approve) "approved" else "revalidated") + detail, failed.isNotEmpty())
            } finally {
                batchBusy = false
                vm.refresh(true)
            }
        }
    }
    if (batchToApprove.isNotEmpty()) AlertDialog(
        onDismissRequest = { batchToApprove = emptyList() },
        title = { Text("Approve all current native repairs?") },
        text = { Text("Run ${batchToApprove.size} listed repairs in order? Each can change its target host.") },
        confirmButton = { TextButton(onClick = {
            val requests = batchToApprove
            batchToApprove = emptyList()
            runApprovalBatch(requests, approve = true)
        }) { Text("Approve All") } },
        dismissButton = { TextButton(onClick = { batchToApprove = emptyList() }) { Text("Cancel") } },
    )
    val o = ov
    LaunchedEffect(o) { hidden.value = emptySet() } // fresh data from the hub replaces optimistic hiding
    fun scrollTo(key: String) {
        val oo = o ?: return
        val i = needsKeys(oo, hidden.value, err != null).indexOf(key)
        if (i >= 0) scope.launch { list.animateScrollToItem(i) }
    }

    RefreshList(modifier, refreshing = loading, onRefresh = { vm.refresh(true) }, empty = o == null,
        error = err?.let { if (o != null) "Hub unreachable - showing the last data. $it" else it }, state = list) {
        if (o == null) return@RefreshList
        val pend = (o.late + o.pending).distinctBy { it.id }.filter { "appr:${it.id}" !in hidden.value }
        val (all, inbox) = inboxRows(o, hidden.value)
        val findings = inbox.sumOf { if (it.isBundle) all.count { m -> m.bundle == it.ref && !m.isBundle } else 1 }
        val working = o.agents.filter { it.running.isNotEmpty() }
        item(key = "hero") {
            NeedsHero(pend.size, findings, working, o.agents,
                onApprovals = { scrollTo("t1") }, onInbox = { scrollTo("t2") }, onAgents = { vm.home(Tab.Agents) })
        }
        item(key = "t1") { SectionHeader("Approvals", if (pend.isEmpty()) "Nothing waiting for approval." else "${pend.size} request${if (pend.size > 1) "s" else ""} paused until you decide") }
        val expiredNative = pend.filter { it.nativeRepair && it.reviewExpired }
        val currentNative = pend.filter {
            it.nativeRepair && it.draftSha == null && !it.reviewExpired &&
                (it.expiresAt(o.approvalTimeout) ?: 0L) > System.currentTimeMillis()
        }
        item(key = "approval-batch") {
            if (expiredNative.isNotEmpty() || currentNative.isNotEmpty()) Row {
                if (expiredNative.isNotEmpty()) TextButton(
                    enabled = !batchBusy, onClick = { runApprovalBatch(expiredNative, approve = false) }
                ) { Text("Revalidate all") }
                if (currentNative.isNotEmpty()) TextButton(
                    enabled = !batchBusy, onClick = { batchToApprove = currentNative }
                ) { Text("Approve All") }
            }
        }
        items(pend, key = { "appr:" + it.id }) { a ->
            val hide = { hidden.value += "appr:${a.id}" }
            val unhide = { hidden.value -= "appr:${a.id}" }
            ApprovalCard(a, o.agents, o.approvalTimeout, focused = vm.focus.value == "appr:${a.id}",
                onApprove = {
                    hide()
                    if (a.saved) vm.act({ r -> okOr(r, "Running the saved plan - the result shows here in a few minutes") }, onFail = unhide,
                        body = arrayOf("action" to "kuma_run_late", "command_id" to a.id))
                    else vm.act({ r -> okOr(r, when {
                        a.dryRun -> "Dry run confirmed"
                        a.nativeRepair -> "Native repair approved"
                        else -> "Approved - the agent runs it within 15 s"
                    }) }, onFail = unhide,
                        body = arrayOf("action" to "kuma_approve", "command_id" to a.id, "note" to "", "reviewed" to a.draftSha))
                },
                onRevalidate = {
                    vm.act({ "Repair ready for approval" },
                        body = arrayOf("action" to "kuma_revalidate", "command_id" to a.id))
                },
                onDeny = {
                    if (a.saved && !a.nativeRepair) { hide(); vm.act({ r -> okOr(r, "Dismissed") }, onFail = unhide, body = arrayOf("action" to "kuma_dismiss_late", "command_id" to a.id)) }
                    else dlg = Dlg.Deny(a)
                },
                onSnooze = { days ->
                    hide()
                    vm.act({ r ->
                        val until = parseTime(r.str("until"))?.let { DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(it)) }
                        okOr(r, "Snoozed ${r.str("label") ?: "it"}" + (until?.let { " until $it" } ?: "") + " - plan declined")
                    }, onFail = unhide, body = arrayOf("action" to "kuma_snooze", "command_id" to a.id, "days" to days))
                },
                onContext = a.wazuhFindingId?.let { id -> { dlg = Dlg.WazuhFinding(id) } }
                    ?: a.execId?.let { { vm.go(Screen.RunS(a.agent, it)) } })
        }

        item(key = "t2") { SectionHeader("Inbox", if (inbox.isEmpty()) "Nothing needs you." else "$findings open · what is needed and what you can do") }
        val upKuma = inbox.count { it.slug == "kuma" && it.nowUp == true }
        if (upKuma > 0) item(key = "bulk") {
            OutlinedButton(onClick = {
                vm.act({ r -> "Acknowledged ${r.optInt("changed")} item(s)" },
                    undo = { r -> arrayOf("action" to "kuma_unack_ids", "ids" to r.optJSONArray("ids")) },
                    body = arrayOf("action" to "kuma_ack_all_up"))
            }, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Outlined.DoneAll, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.s))
                Text("Acknowledge all $upKuma whose monitor is up again")
            }
        }
        fun onButton(x: Attention, b: Btn) {
            val hide = { hidden.value += x.key }
            val unhide = { hidden.value -= x.key }
            b.healthDays?.let { days ->
                hide()
                vm.act({ healthSnoozeMsg(days) }, onFail = unhide,
                    undo = { _ -> arrayOf("action" to "health_unsnooze", "id" to x.ref) },
                    body = if (days == 0) arrayOf("action" to "health_ignore", "id" to x.ref) else arrayOf("action" to "health_snooze", "id" to x.ref, "days" to days))
                return
            }
            when (b) {
                Btn.Ack -> {
                    hide()
                    val body: Array<Pair<String, Any?>> = when (x.slug) {
                        "kuma" -> arrayOf("action" to "kuma_ack", "id" to x.ref)
                        "health" -> arrayOf("action" to "health_ack", "id" to x.ref)
                        else -> arrayOf("action" to "ack", "slug" to x.slug, "id" to x.ref)
                    }
                    val undo: Array<Pair<String, Any?>> = if (x.slug == "kuma") arrayOf("action" to "kuma_unack", "id" to x.ref) else arrayOf("action" to "unack", "slug" to x.slug, "id" to x.ref)
                    vm.act({ "Acknowledged" }, undo = if (x.slug == "health") null else { _ -> undo }, onFail = unhide, body = body)
                }
                Btn.Dispatch, Btn.DispatchWith -> dlg = Dlg.DispatchD(x, b == Btn.DispatchWith)
                Btn.Mute -> dlg = Dlg.MuteD(x)
                Btn.Open -> vm.go(Screen.RunS(x.slug, x.ref))
                Btn.PrepareRepair -> {
                    hide()
                    vm.act({ "Checking repair preconditions" }, wazuh = true, onFail = unhide,
                        body = arrayOf("action" to "prepare_repair", "group_id" to x.ref))
                }
                Btn.SnoozeDay, Btn.SnoozeWeek -> {
                    val days = if (b == Btn.SnoozeDay) 1 else 7
                    hide()
                    vm.act({ if (days == 1) "Recheck scheduled in 1 day" else "Recheck scheduled in 1 week" },
                        wazuh = true, onFail = unhide, body = arrayOf("action" to "snooze", "group_id" to x.ref, "days" to days))
                }
                Btn.WKnown -> dlg = Dlg.WKnown(x)
                Btn.WFp -> dlg = Dlg.WFp(x)
                Btn.Cmdb -> vm.go(Screen.Ci(x.raw.str("entity")
                    ?: x.raw.optJSONObject("scout")?.optString("entity")?.ifBlank { null }
                    ?: "server:${x.host}"))
                Btn.WWatch -> {
                    hide()
                    vm.act({ "Watching for a patch - checked again in 1 week" }, wazuh = true, onFail = unhide,
                        undo = { _ -> arrayOf("action" to "bulk", "op" to "unsnooze", "group_ids" to org.json.JSONArray(listOf(x.ref.toLongOrNull() ?: 0L))) },
                        body = arrayOf("action" to "snooze", "group_id" to x.ref, "days" to 7))
                }
                Btn.ApproveSaved -> {
                    hide()
                    val cmd = x.raw.optJSONObject("saved_plan")?.str("command_id")
                    // a Kuma / Dispatcher saved plan runs through kuma_run_late; a Wazuh one is rebuilt from its verdict
                    if (x.slug != "wazuh" && cmd != null) vm.act({ r -> okOr(r, "Running the saved plan - the result shows here in a few minutes") }, onFail = unhide,
                        body = arrayOf("action" to "kuma_run_late", "command_id" to cmd))
                    else vm.act({ "Approved - the plan runs within a minute; the result lands on the finding" }, wazuh = true, onFail = unhide,
                        body = arrayOf("action" to "approve_saved_plan", "group_id" to (x.ref.toIntOrNull() ?: x.ref)))
                }
                Btn.DismissSaved -> {
                    val cmd = x.raw.optJSONObject("saved_plan")?.str("command_id") ?: return
                    hide()
                    vm.act({ r -> okOr(r, "Dismissed") }, onFail = unhide, body = arrayOf("action" to "kuma_dismiss_late", "command_id" to cmd))
                }
                Btn.BWatch, Btn.BSnooze -> bulk(vm, hidden, x, if (b == Btn.BWatch) "watch" else "snooze", null)
                Btn.BKnown, Btn.BFp -> dlg = Dlg.Bulk(x, b)
                Btn.Reanalyze, Btn.TryFix -> dlg = Dlg.Reanalyze(x)
                else -> b.scoutDecision?.let { dec ->
                    hide()
                    val msg = when (b) { Btn.ScoutRemove, Btn.ScoutRemoveNow -> "Removed from the CMDB"; Btn.ScoutIgnore -> "Device ignored"
                        Btn.ScoutWatch, Btn.ScoutKeep -> "Kept; not asked again for 30 days"
                        Btn.ScoutExpected -> "Marked expected"; Btn.ScoutQuiet -> "Not asked about this kind of change for 7 days"; else -> "Kept in the CMDB" }
                    vm.act({ msg }, onFail = unhide, body = arrayOf("action" to "scout_decide", "id" to x.ref, "decision" to dec))
                }
            }
        }
        items(inbox, key = { it.key }) { x ->
            InboxCard(x, o.agents, focused = vm.focus.value == x.key,
                members = if (x.isBundle) all.filter { it.bundle == x.ref && !it.isBundle } else emptyList(),
                onMember = { m, b -> onButton(m, b) },
                onButton = { b -> onButton(x, b) },
                onAnswer = { id, answer ->
                    vm.act({ r -> okOr(r, "Sent. The Dispatcher continues with your answer.") },
                        body = arrayOf("action" to "dispatch_answer", "id" to id, "answer" to answer))
                },
                onWatch = { exec -> vm.go(Screen.RunS("dispatcher", exec)) })
        }

        val auto = o.autoRepairs.filter { "auto:${it.id}" !in hidden.value }
        if (auto.isNotEmpty()) {
            val unseen = auto.filter { !it.seen }
            item(key = "t4") {
                SectionHeader("Handled automatically", (if (unseen.isNotEmpty()) "${unseen.size} new · " else "") + "${auto.size} repair${if (auto.size > 1) "s" else ""} in the last 7 days, no one asked") {
                    if (unseen.isNotEmpty()) TextButton(onClick = { vm.act({ "Marked all seen" }, body = arrayOf("action" to "command_seen")) }) { Text("All seen") }
                }
            }
            items(auto, key = { "auto:" + it.id }) { r ->
                AutoRepairCard(r, o.agents,
                    onTicket = { t -> vm.go(Screen.Incident(t)) },
                    onRun = r.execId?.let { e -> { vm.go(Screen.RunS(r.agent, e)) } },
                    onSeen = { vm.act({ "Marked seen" }, body = arrayOf("action" to "command_seen", "id" to r.id)) },
                    onRule = { never ->
                        hidden.value += "auto:${r.id}"
                        vm.act({ res -> okOr(res, if (never) "The judge will leave this command to you" else "Allowed - rules are in Settings › Repair approvals") },
                            onFail = { hidden.value -= "auto:${r.id}" },
                            body = arrayOf("action" to "command_allow", "id" to r.id, "kind" to (if (never) "never" else null), "by" to vm.accountName))
                        vm.act({ "Marked seen" }, body = arrayOf("action" to "command_seen", "id" to r.id))
                    })
            }
        }

        val ds = o.dispatches
        if (ds.isNotEmpty()) {
            item(key = "t3") { SectionHeader("Dispatcher runs", "Agents you sent at Inbox items") }
            items(ds, key = { "d" + it.id }) { d ->
                SyndexCard(onClick = d.execId?.let { { vm.go(Screen.RunS("dispatcher", it)) } }) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        AgentBadge(d.slug, o.agents); Spacer(Modifier.width(Space.s))
                        StatusDot(d.status + (d.fixStatus?.let { " · $it" } ?: ""))
                        Spacer(Modifier.weight(1f))
                        Text(ago(d.at), maxLines = 1, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Text(short(d.title, 140), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, modifier = Modifier.padding(top = Space.s))
                    if (d.summary != null) Text(short(d.summary, 260), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = Space.xs))
                }
            }
        }
    }

    // scroll to the item a notification pointed at
    LaunchedEffect(vm.focus.value, o) {
        val f = vm.focus.value ?: return@LaunchedEffect
        val oo = o ?: return@LaunchedEffect
        val idx = needsKeys(oo, hidden.value, vm.error.value != null).indexOf(f)
        if (idx >= 0) list.animateScrollToItem(idx)
        delay(4000); vm.focus.value = null
    }

    when (val d = dlg) {
        is Dlg.Deny -> PromptDialog("Deny this request?", "Optional: tell the agent why or what to do instead - it reads this.",
            "e.g. restart only the app container, not the database", "Deny") { t ->
            dlg = null
            if (t != null) {
                val key = "appr:${d.a.id}"
                hidden.value += key
                vm.act({ r ->
                    check(!d.a.nativeRepair || r.str("status") == "canceled") { "The hub did not confirm the repair was rejected" }
                    "Denied - the agent has been told"
                }, onFail = { hidden.value -= key },
                    body = arrayOf("action" to "kuma_deny", "command_id" to d.a.id, "note" to t))
            }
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
        when (op) { "watch" -> "Watching $n for a patch - checked weekly"; "snooze" -> "Snoozed $n for 1 day"; "known" -> "Marked $n as known"; else -> "Rules created for $n" } +
            (r.optInt("skipped").takeIf { it > 0 }?.let { " · $it skipped" } ?: "")
    }, wazuh = true, onFail = { hidden.value -= x.key },
        undo = undoOp?.let { u -> { r -> arrayOf("action" to "bulk", "op" to u, "group_ids" to r.optJSONArray("ids")) } },
        body = body.toTypedArray())
}

@Composable
fun ErrorBanner(msg: String, stale: Boolean) =
    ErrorState(if (stale) "Hub unreachable - showing the last data. $msg" else "Could not load. $msg")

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
            LazyColumn(Modifier.heightIn(max = 320.dp), verticalArrangement = Arrangement.spacedBy(Space.gap)) {
                if (finding == null) {
                    item { Text(error ?: "Loading finding…") }
                } else {
                    item { Text(finding.optString("summary")) }
                    val evidence = finding.optJSONObject("analysis")?.optJSONArray("evidence")
                    if (evidence != null && evidence.length() > 0) {
                        item { Overline("Evidence") }
                        items(evidence.length()) { i -> Text(evidence.optString(i), style = MaterialTheme.typography.bodySmall) }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = close) { Text("Back to approval") } },
    )
}

/** Top of Needs you: what is waiting, or an "All clear" when nothing is. */
@Composable
private fun NeedsHero(approvals: Int, inbox: Int, working: List<Agent>, agents: List<Agent>, onApprovals: () -> Unit, onInbox: () -> Unit, onAgents: () -> Unit) {
    val h = LocalHub.current
    val clear = approvals == 0 && inbox == 0
    SyndexCard(accent = if (approvals > 0) h.warn else if (clear) h.good else null) {
        if (clear) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(52.dp).background(h.good.copy(alpha = 0.14f), RoundedCornerShape(Radius.card)), contentAlignment = Alignment.Center) {
                    Icon(Icons.Outlined.TaskAlt, null, Modifier.size(28.dp), tint = h.good)
                }
                Spacer(Modifier.width(Space.l))
                Column(Modifier.weight(1f)) {
                    Text("All clear", style = MaterialTheme.typography.headlineSmall)
                    Text(if (working.isEmpty()) "Nothing needs you. The agents are keeping watch."
                        else "Nothing needs you. ${Syn.list(working.map { Syn.short(it) })} ${if (working.size > 1) "are" else "is"} working a case.",
                        style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        } else {
            Overline("Needs you")
            Text(listOfNotNull(
                approvals.takeIf { it > 0 }?.let { "$it approval${if (it > 1) "s" else ""}" },
                inbox.takeIf { it > 0 }?.let { "$it inbox item${if (it > 1) "s" else ""}" },
            ).joinToString(" and ") + " waiting", style = MaterialTheme.typography.titleLarge, modifier = Modifier.padding(top = Space.xxs))
        }
        Row(Modifier.fillMaxWidth().padding(top = Space.m), horizontalArrangement = Arrangement.spacedBy(Space.s)) {
            HeroStat(Icons.Outlined.Schedule, "$approvals", "Approvals", if (approvals > 0) h.warn else h.neutral, Modifier.weight(1f), onApprovals)
            HeroStat(Icons.Outlined.Inbox, "$inbox", "Inbox", if (inbox > 0) h.crit else h.neutral, Modifier.weight(1f), onInbox)
            HeroStat(Icons.Outlined.Bolt, "${working.size}", "Working", if (working.isNotEmpty()) h.series(working.first().color) else h.neutral, Modifier.weight(1f), onAgents)
        }
    }
}

@Composable
private fun HeroStat(icon: ImageVector, value: String, label: String, tone: Color, modifier: Modifier, onClick: () -> Unit) {
    Surface(onClick = onClick, modifier = modifier, shape = RoundedCornerShape(Radius.s), color = MaterialTheme.colorScheme.surfaceContainer) {
        Column(Modifier.padding(horizontal = Space.m, vertical = Space.s)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, null, Modifier.size(14.dp), tint = tone); Spacer(Modifier.width(Space.xs))
                Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
            }
            Text(value, style = MaterialTheme.typography.headlineSmall, color = if (tone == LocalHub.current.neutral) MaterialTheme.colorScheme.onSurface else tone)
        }
    }
}

/** Small ring that empties as the approval deadline nears, with the time left. */
@Composable
private fun Countdown(left: Long, timeoutMin: Int) {
    val h = LocalHub.current
    val tone = if (left < 180) h.crit else h.warn
    Row(verticalAlignment = Alignment.CenterVertically) {
        CircularProgressIndicator(progress = { countdownFraction(left, timeoutMin) }, modifier = Modifier.size(16.dp), color = tone,
            strokeWidth = 2.5.dp, trackColor = tone.copy(alpha = 0.18f))
        Spacer(Modifier.width(Space.xs + Space.xxs))
        Text(if (left > 0) dur(left) else "expiring…", style = MaterialTheme.typography.labelMedium,
            color = if (left < 180) h.crit else MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
fun ApprovalCard(a: Approval, agents: List<Agent>, timeoutMin: Int, focused: Boolean, onApprove: () -> Unit, onDeny: () -> Unit,
                 onRevalidate: () -> Unit, onSnooze: ((Int) -> Unit)? = null, onContext: (() -> Unit)?) {
    val h = LocalHub.current
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(a.id) { while (true) { now = System.currentTimeMillis(); delay(1000) } }
    val left = a.expiresAt(timeoutMin)?.let { (it - now) / 1000 }
    // Kuma / Dispatcher plans can be snoozed (kuma_snooze_target); Wazuh has its own snooze, Overseer plans are one-offs
    val canSnooze = onSnooze != null && (a.snoozeLabel != null || (a.lateStatus == null && a.agent in setOf("kuma", "dispatcher")))
    val lateBusy = a.lateStatus == "running" || a.lateStatus == "failed"
    SyndexCard(accent = focusColor(focused) ?: h.warn) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            AgentBadge(a.agent, agents)
            Spacer(Modifier.weight(1f))
            when {
                a.reviewExpired -> Tag("Approval expired", h.crit)
                left != null -> Countdown(left, timeoutMin)
                a.lateStatus == "failed" -> Tag("ran late · failed", h.crit)
                a.lateStatus == "running" -> Tag("running…", h.series("--s1"))
                a.saved -> Tag("saved plan · no deadline", h.series("--s4"))
                a.noDeadline -> Tag("no deadline")
            }
        }
        val hosts = a.command.lines().count { it.isNotBlank() }
        Text(when {
            a.patchBatch -> "Patch batch: $hosts hosts"
            a.dryRun -> "Repair dry run for ${a.host}"
            a.saved -> "Saved plan for ${a.host}"
            a.cmdbChange -> "CMDB change set"
            !a.flagged || a.planSummary != null -> "Repair plan for ${a.host}"
            else -> "Command for ${a.host}"
        }, style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = Space.s))
        if (a.service != null) Row(Modifier.padding(top = Space.xs)) { Tag(a.service) }
        // the plan in a few words that fit the phone; the agent's full text and the exact command are one tap away
        var full by rememberSaveable(a.id) { mutableStateOf(false) }
        val text = planText(a)
        (if (full) text.all else text.why)?.takeIf { it.isNotBlank() }?.let {
            Text(it, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = Space.s),
                maxLines = if (full) Int.MAX_VALUE else 3, overflow = TextOverflow.Ellipsis)
        }
        // a CMDB review shows every decision; a short flagged command or host list is already complete
        val more = when {
            text.command -> text.does.length > 300 || text.does.lines().size > 8
            a.patchBatch -> hosts > 8
            else -> true
        }
        Terminal(if (full) (if (a.patchBatch || a.cmdbChange) AnnotatedString(a.command) else prompt(a.host, a.command))
                 else if (text.command) prompt(a.host, text.does) else AnnotatedString(text.does),
            Modifier.padding(top = Space.s), maxLines = if (full) Int.MAX_VALUE else if (a.cmdbChange) 12 else 8, wrap = !full)
        if (more) TextButton(
            onClick = { full = !full }, contentPadding = PaddingValues(horizontal = Space.xs, vertical = 0.dp)) {
            Icon(if (full) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore, null, Modifier.size(18.dp))
            Spacer(Modifier.width(Space.xs))
            Text((if (full) "Hide the full " else "Show the full ") + (if (text.command) "command" else "plan"))
        }
        if (full && a.draftSha != null) Text("Script SHA-256 ${a.draftSha}", style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = Space.xs))
        if (a.lateStatus == "failed" && !a.lateOutput.isNullOrBlank()) Terminal(androidx.compose.ui.text.AnnotatedString(a.lateOutput), Modifier.padding(top = Space.s), maxLines = 12)
        Text(when {
            a.reviewExpired -> "Revalidate the plan to reopen its approval window."
            a.lateStatus == "failed" -> "The late run did not pass its own verification. Requested ${ago(a.requestedAt)}."
            a.saved -> "The agent stopped waiting, but the plan checks its preconditions before making changes and stops if they changed. Requested ${ago(a.requestedAt)}."
            a.cmdbChange -> "The review stops if the evidence changed. Requested ${ago(a.requestedAt)}."
            !a.flagged || a.planSummary != null || a.patchBatch -> "Requested ${ago(a.requestedAt)}"
            else -> "Flagged by the safety filter: ${a.reason ?: "dangerous pattern"} · requested ${ago(a.requestedAt)}"
        }, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = Space.s))
        Spacer(Modifier.height(Space.m))
        Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
            if (a.reviewExpired) OutlinedButton(onClick = onRevalidate) { Text("Revalidate") }
            if (!lateBusy && !a.reviewExpired) Button(onClick = { if (a.draftSha != null && !full) full = true else onApprove() }, enabled = left == null || left > 0, colors = ButtonDefaults.buttonColors(containerColor = h.good, contentColor = onColor(h.good)),
                modifier = Modifier.weight(1f).height(52.dp)) {
                Icon(if (a.draftSha != null && !full) Icons.Outlined.ExpandMore else Icons.Default.Check, null); Spacer(Modifier.width(Space.s - Space.xxs)); Text(when {
                    a.dryRun -> "Confirm dry run"
                    a.draftSha != null -> if (full) "Approve this script" else "Show the script"
                    a.nativeRepair -> "Approve native repair"
                    a.patchBatch -> "Approve for the next window"
                    else -> "Approve & run"
                })
            }
            Button(onClick = onDeny, colors = ButtonDefaults.buttonColors(containerColor = h.crit, contentColor = onColor(h.crit)),
                modifier = Modifier.weight(1f).height(52.dp)) {
                Icon(Icons.Default.Close, null); Spacer(Modifier.width(Space.s - Space.xxs)); Text(if (a.saved || a.reviewExpired) "Dismiss" else "Deny")
            }
        }
        if (canSnooze || onContext != null) Row(Modifier.padding(top = Space.xs), verticalAlignment = Alignment.CenterVertically) {
            if (canSnooze) Box {
                var menu by remember { mutableStateOf(false) }
                TextButton(onClick = { menu = true }) {
                    Icon(Icons.Outlined.Snooze, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.xs)); Text("Snooze")
                }
                DropdownMenu(menu, { menu = false }) {
                    listOf(1, 7).forEach { n ->
                        DropdownMenuItem(text = { Text("Decline and snooze ${if (n == 1) "1 day" else "7 days"}") },
                            leadingIcon = { Icon(Icons.Outlined.Snooze, null) }, onClick = { menu = false; onSnooze?.invoke(n) })
                    }
                }
            }
            Spacer(Modifier.weight(1f))
            if (onContext != null) TextButton(onClick = onContext) { Text(if (a.wazuhFindingId != null) "Open finding" else "Open run") }
        }
    }
}

internal val AUTO_RESULT = mapOf("ok" to "Solved", "warn" to "Not run", "bad" to "Not solved", "running" to "Running", "unknown" to "Unknown")

/** Same card as the web Inbox "Handled automatically": What was wrong / What I did / The result. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AutoRepairCard(r: AutoRepair, agents: List<Agent>, onTicket: (String) -> Unit, onRun: (() -> Unit)?, onSeen: () -> Unit,
                   onRule: (never: Boolean) -> Unit = {}) {
    val h = LocalHub.current
    val state = if (r.state in AUTO_RESULT) r.state else "unknown"
    val tone = when (state) { "ok" -> h.good; "bad" -> h.crit; "unknown" -> MaterialTheme.colorScheme.onSurfaceVariant; else -> h.warn }
    val shape = RoundedCornerShape(Radius.card)
    fun cap(s: String?) = s?.trim()?.takeIf { it.isNotEmpty() }?.let { it[0].uppercase() + it.substring(1) } ?: "—"
    SyndexCard(Modifier.clip(shape).drawWithContent {
        drawContent()
        drawRect(tone, size = Size(4.dp.toPx(), size.height))
    }, accent = if (r.seen) null else MaterialTheme.colorScheme.primary) {
        FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.s - Space.xxs), verticalArrangement = Arrangement.spacedBy(Space.xs), itemVerticalAlignment = Alignment.CenterVertically) {
            AgentBadge(r.agent, agents)
            Tag(AUTO_RESULT.getValue(state), tone)
            r.ticket?.let { t -> Box(Modifier.clip(RoundedCornerShape(Radius.s)).clickable { onTicket(t) }) { Tag(t, MaterialTheme.colorScheme.primary) } }
            if (!r.seen) Tag("new", MaterialTheme.colorScheme.primary)
            Text(ago(r.at) + (r.host?.let { " · $it" } ?: ""), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(short(r.title, 160), style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = Space.s))
        listOf("What was wrong" to r.wrong, "What I did" to r.did, "The result" to r.result).forEach { (label, v) ->
            Overline(label, color = if (label == "The result") tone else MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = Space.m))
            Text(cap(v), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = Space.xxs))
        }
        FlowRow(Modifier.padding(top = Space.s), horizontalArrangement = Arrangement.spacedBy(Space.s), itemVerticalAlignment = Alignment.CenterVertically) {
            if (onRun != null) OutlinedButton(onClick = onRun) { Icon(Icons.Outlined.PlayArrow, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.xs)); Text("Open run") }
            if (r.judged) {
                OutlinedButton(onClick = { onRule(false) }) { Text("Always allow") }
                OutlinedButton(onClick = { onRule(true) }) { Text("Never automatic") }
            }
            if (!r.seen) OutlinedButton(onClick = onSeen) { Text("Seen") }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun InboxCard(x: Attention, agents: List<Agent>, focused: Boolean, onButton: (Btn) -> Unit, onWatch: (String) -> Unit,
              members: List<Attention> = emptyList(), onMember: (Attention, Btn) -> Unit = { _, _ -> }, onAnswer: (String, String) -> Unit = { _, _ -> }) {
    val h = LocalHub.current
    val d = describe(x)
    val tone = when (d.tone) { Tone.Ok -> h.good; Tone.Warn -> h.warn; Tone.Crit -> h.crit }
    var open by rememberSaveable(x.key) { mutableStateOf(false) }
    val busy = x.dispatch?.busy == true
    val shape = RoundedCornerShape(Radius.card)
    SyndexCard(Modifier.clip(shape).drawWithContent {
        drawContent()
        drawRect(tone, size = Size(4.dp.toPx(), size.height)) // tone accent on the left edge
    }.animateContentSize(), accent = focusColor(focused)) {
        FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.s - Space.xxs), verticalArrangement = Arrangement.spacedBy(Space.xs), itemVerticalAlignment = Alignment.CenterVertically) {
            AgentBadge(x.slug, agents)
            if (x.severity != null) Tag(x.severity, if (Regex("high|critical").containsMatchIn(x.severity)) h.crit else MaterialTheme.colorScheme.onSurfaceVariant)
            if (x.count > 1 && !x.isBundle) Tag("${x.count} alerts")
            when (x.nowUp) { true -> Tag("up again", h.good); false -> Tag("still down", h.crit); null -> {} }
            x.ticket?.let { Tag(it) }
            Text(ago(x.at), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(short(x.title, 160), style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = Space.s))
        Overline("What's needed", color = tone, modifier = Modifier.padding(top = Space.m))
        Text(d.need, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = Space.xxs))
        if (d.suggestion != null) {
            Overline("Suggested", modifier = Modifier.padding(top = Space.m))
            Text(d.suggestion, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = Space.xxs))
            if (d.suggestCommand != null) Terminal(AnnotatedString(d.suggestCommand), Modifier.padding(top = Space.xs), maxLines = 4, wrap = true)
        }
        if (d.hint != null) Text(d.hint, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = Space.s))
        x.dispatch?.let { ds ->
            Surface(Modifier.fillMaxWidth().padding(top = Space.m), shape = RoundedCornerShape(Radius.s), color = MaterialTheme.colorScheme.surfaceContainer) {
                Column(Modifier.padding(Space.m)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        HaloDot(if (ds.status == "failed") h.crit else if (ds.busy) h.series("--s1") else h.good, 5.dp, live = ds.status == "running")
                        Spacer(Modifier.width(Space.s))
                        Text(dispatchLine(ds), style = MaterialTheme.typography.labelLarge, modifier = Modifier.weight(1f))
                    }
                    if (ds.summary != null) Text(short(ds.summary, 240), style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = Space.xs))
                    if (ds.id != null && ds.answers.isNotEmpty()) {
                        Text(ds.question ?: "", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = Space.s))
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                            ds.answers.forEach { answer -> OutlinedButton(onClick = { onAnswer(ds.id, answer) }) { Text(answer) } }
                        }
                    }
                    if (ds.execId != null) TextButton(onClick = { onWatch(ds.execId) }, contentPadding = PaddingValues(0.dp)) {
                        Icon(Icons.Outlined.PlayArrow, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.xs))
                        Text(if (ds.status == "running") "Watch run" else "Open run")
                    }
                }
            }
        }
        val ev = listOfNotNull(
            x.detail?.takeIf { x.slug != "wazuh" }?.let { "Alert: " + short(it, 600) },
            x.rootCause?.let { "Root cause (agent): $it" },
            x.error,
            x.nextSteps?.let { "Agent's next steps: $it" },
        )
        if (ev.isNotEmpty()) {
            TextButton(onClick = { open = !open }, contentPadding = PaddingValues(0.dp), modifier = Modifier.padding(top = Space.xs)) {
                Text("Evidence"); Icon(if (open) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore, null)
            }
            if (open) Column(verticalArrangement = Arrangement.spacedBy(Space.s - Space.xxs)) { ev.forEach { Text(it, style = MaterialTheme.typography.bodySmall) } }
        }
        Spacer(Modifier.height(Space.s))
        val enabled = { b: Btn -> !((b == Btn.Dispatch || b == Btn.DispatchWith) && busy) }
        val shown = if (d.buttons.size > 3) d.buttons.take(2) else d.buttons
        val more = d.buttons.drop(shown.size)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.s), verticalArrangement = Arrangement.spacedBy(Space.xs), itemVerticalAlignment = Alignment.CenterVertically) {
            shown.forEachIndexed { i, b ->
                if (i == 0) FilledTonalButton(onClick = { onButton(b) }, enabled = enabled(b)) { Text(b.label) }
                else OutlinedButton(onClick = { onButton(b) }, enabled = enabled(b)) { Text(b.label) }
            }
            if (more.isNotEmpty()) Box {
                var menu by remember { mutableStateOf(false) }
                OutlinedButton(onClick = { menu = true }, contentPadding = PaddingValues(horizontal = Space.m)) {
                    Icon(Icons.Outlined.MoreHoriz, "More actions", Modifier.size(18.dp)); Spacer(Modifier.width(Space.xs)); Text("More")
                }
                DropdownMenu(menu, { menu = false }) {
                    more.forEach { b ->
                        DropdownMenuItem(text = { Text(b.label) }, enabled = enabled(b), onClick = { menu = false; onButton(b) },
                            leadingIcon = if (b.healthDays != null) ({ Icon(if (b.healthDays == 0) Icons.Outlined.CheckCircle else Icons.Outlined.Snooze, null) }) else null)
                    }
                }
            }
        }
        if (members.isNotEmpty()) {
            var showAll by rememberSaveable(x.key + ":m") { mutableStateOf(false) }
            TextButton(onClick = { showAll = !showAll }, contentPadding = PaddingValues(0.dp)) {
                Text(if (showAll) "Hide the ${members.size} findings" else "Show the ${members.size} findings")
                Icon(if (showAll) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore, null)
            }
            if (showAll) Column(verticalArrangement = Arrangement.spacedBy(Space.s)) {
                members.forEach { m -> InboxCard(m, agents, focused = false, onButton = { b -> onMember(m, b) }, onWatch = onWatch) }
            }
        }
    }
}
