package dk.tdgs.agents.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.SmartToy
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.Alignment
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dk.tdgs.agents.data.Overview
import dk.tdgs.agents.data.ago

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun WorkingAgentsAction(vm: AppVm, overview: Overview?) {
    var ended by remember { mutableStateOf(emptySet<String>()) }
    val active = remember(overview, ended) { overview?.activeAgentRuns().orEmpty().filter { it.execId !in ended } }
    val queued = overview?.fixQueue.orEmpty()
    val approvals = overview?.pending.orEmpty()
    val error by vm.error.collectAsStateWithLifecycle()
    var open by rememberSaveable { mutableStateOf(false) }
    val count = active.size + queued.size + approvals.size
    val status = when {
        overview == null -> if (error == null) "Loading" else "Status unavailable"
        count == 0 -> "All idle"
        else -> listOfNotNull(
            active.takeIf { it.isNotEmpty() }?.let { "${it.size} running" },
            queued.takeIf { it.isNotEmpty() }?.let { "${it.size} queued" },
            approvals.takeIf { it.isNotEmpty() }?.let { "${it.size} awaiting approval" },
        ).joinToString(", ")
    }

    IconButton(onClick = { open = true }) {
        BadgedBox(badge = {
            if (count > 0) {
                val color = if (approvals.isNotEmpty()) LocalHub.current.warn else MaterialTheme.colorScheme.primary
                Badge(containerColor = color, contentColor = onColor(color)) {
                    Text(if (count > 99) "99+" else count.toString(), Modifier.clearAndSetSemantics {})
                }
            }
        }) {
            Icon(Icons.Outlined.SmartToy, "Working agents. $status")
        }
    }
    if (!open) return

    val openIncident: (String, String) -> Unit = { source, ref ->
        open = false
        val prefix = when (source) {
            "health" -> "INC-H-"
            "wazuh" -> "INC-W-"
            "kuma" -> "INC-K-"
            "overseer" -> "INC-O-"
            else -> null
        }
        if (prefix != null && ref.isNotBlank()) vm.go(Screen.Incident(prefix + ref))
        else vm.home(Tab.Needs)
    }
    ModalBottomSheet(
        onDismissRequest = { open = false },
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
    ) {
        LazyColumn(Modifier.fillMaxWidth(), contentPadding = ScreenPad) {
            item {
                Text("Working agents", style = MaterialTheme.typography.titleLarge, modifier = Modifier.padding(bottom = Space.s))
                if (error != null) {
                    Text(if (overview == null) "Could not load agent status." else "Couldn't refresh. Showing the last update.",
                        color = MaterialTheme.colorScheme.error)
                }
                if (count == 0 && (overview != null || error == null)) Text(status)
            }
            if (active.isNotEmpty()) item { ActivityHeading("Running") }
            items(active, key = { "run:${it.slug}:${it.execId ?: it.dispatch?.id}" }) { run ->
                val dispatch = run.dispatch
                val name = overview?.agent(run.slug)?.name ?: run.slug.replaceFirstChar { it.uppercase() }
                val cancel: (@Composable () -> Unit)? = if (run.execId != null && vm.isAdmin) {
                    { CancelRunButton(vm, run.slug, run.execId, name) { ended = ended + run.execId } }
                } else null
                ActivityRow(name,
                    dispatch?.title?.takeIf { it.isNotBlank() } ?: run.execId?.let { "Execution #$it" } ?: "Starting",
                    run.at, cancel) {
                    if (run.execId != null) {
                        open = false
                        vm.go(Screen.RunS(run.slug, run.execId, live = true))
                    } else if (dispatch != null) {
                        openIncident(dispatch.slug, dispatch.ref)
                    }
                }
            }
            if (queued.isNotEmpty()) item { ActivityHeading("Queued") }
            items(queued) { job ->
                ActivityRow(overview?.agent(job.slug)?.name ?: job.slug.replaceFirstChar { it.uppercase() },
                    "#${job.position} · ${job.title}", job.at) { openIncident(job.source, job.ref) }
            }
            if (approvals.isNotEmpty()) item { ActivityHeading("Awaiting approval") }
            items(approvals) { approval ->
                ActivityRow(overview?.agent(approval.agent)?.name ?: approval.agent.replaceFirstChar { it.uppercase() },
                    approval.service ?: approval.target ?: approval.host, approval.requestedAt) {
                    open = false
                    vm.home(Tab.Needs, "appr:${approval.id}")
                }
            }
        }
    }
}

@Composable
private fun ActivityHeading(label: String) {
    Text(label, style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = Space.l))
}

@Composable
private fun ActivityRow(name: String, detail: String, at: Long?, action: (@Composable () -> Unit)? = null, onClick: () -> Unit) {
    ListItem(
        headlineContent = { Text(name) },
        supportingContent = { Text(detail, maxLines = 2, overflow = TextOverflow.Ellipsis) },
        trailingContent = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (at != null) Text(ago(at), style = MaterialTheme.typography.labelSmall)
                action?.invoke()
            }
        },
        modifier = Modifier.clickable(onClick = onClick),
    )
}

@Composable
internal fun CancelRunButton(vm: AppVm, slug: String, id: String, name: String, onStopped: () -> Unit) {
    var confirm by remember(slug, id) { mutableStateOf(false) }
    var busy by remember(slug, id) { mutableStateOf(false) }
    TextButton(onClick = { confirm = true }, enabled = !busy) {
        Text(if (busy) "Canceling…" else "Cancel run", color = MaterialTheme.colorScheme.error)
    }
    if (confirm) AlertDialog(
        onDismissRequest = { confirm = false },
        title = { Text("Cancel run #$id?") },
        text = { Text("Stop this $name execution in n8n?") },
        dismissButton = { TextButton(onClick = { confirm = false }) { Text("Keep running") } },
        confirmButton = {
            TextButton(onClick = {
                confirm = false
                busy = true
                vm.act(okMsg = { result ->
                    val status = result.optString("status")
                    check(status == "canceled" || status == "finished") { "Syndex could not confirm the cancellation" }
                    busy = false
                    onStopped()
                    result.optString("warning").ifBlank {
                        if (status == "canceled") "Run #$id canceled in n8n" else "Run #$id had already ended"
                    }
                }, onFail = { busy = false }, body = arrayOf("action" to "cancel_run", "slug" to slug, "id" to id))
            }) { Text("Cancel run", color = MaterialTheme.colorScheme.error) }
        },
    )
}
