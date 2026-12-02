package dk.tdgs.agents.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dk.tdgs.agents.data.RunDetail
import dk.tdgs.agents.data.ToolCall
import dk.tdgs.agents.data.agentOutput
import dk.tdgs.agents.data.dur
import dk.tdgs.agents.data.num
import dk.tdgs.agents.data.toolLabel
import dk.tdgs.agents.data.toolOutput
import kotlinx.coroutines.delay
import java.text.DateFormat
import java.util.Date

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RunScreen(vm: AppVm, slug: String, id: String, modifier: Modifier) {
    val ov by vm.overview.collectAsStateWithLifecycle()
    var run by remember { mutableStateOf<RunDetail?>(null) }
    var err by remember { mutableStateOf<String?>(null) }
    var loading by remember { mutableStateOf(false) }
    var tick by remember { mutableIntStateOf(0) }
    var acked by remember { mutableStateOf(false) }
    val ctx = LocalContext.current
    LaunchedEffect(slug, id, tick) {
        loading = true
        try { run = vm.api.run(slug, id); err = null } catch (e: Exception) { err = e.message }
        loading = false
    }
    // a run still going (e.g. a dispatcher you just sent): follow it
    val running = ov?.agent(slug)?.running?.any { it.id == id } == true
    LaunchedEffect(running, tick) { if (running) { delay(8000); tick++ } }

    val agents = ov?.agents ?: emptyList()
    val h = LocalHub.current
    PullToRefreshBox(isRefreshing = loading && run != null, onRefresh = { tick++ }, modifier = modifier.fillMaxSize()) {
        LazyColumn(contentPadding = PaddingValues(16.dp, 4.dp, 16.dp, 24.dp), verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxSize()) {
            if (err != null) item { ErrorBanner(err!!, run != null) }
            val d = run
            if (d == null) { if (err == null) item { Empty("Loading…") }; return@LazyColumn }
            val r = d.run
            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    AgentBadge(slug, agents); Spacer(Modifier.width(8.dp)); StatusDot(if (running) "running" else r.status)
                }
                Text(
                    (r.at?.let { DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(it)) } ?: "") +
                        " · ${dur(r.secs)} · ${r.toolCount} tool calls · ${d.llmCalls} model calls" +
                        (if (d.tokensIn + d.tokensOut > 0) " · ${num(d.tokensIn)} in / ${num(d.tokensOut)} out tokens" else "") +
                        (if (r.fallback) " · fallback model used" else ""),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 6.dp),
                )
            }
            if (r.trigger != null) item { Panel { Text("Trigger", style = MaterialTheme.typography.labelLarge); Markdown(r.trigger, Modifier.padding(top = 6.dp)) } }
            if (r.error != null) item {
                Panel(accent = h.crit) {
                    Text("Failed in ${r.errorNode ?: "?"}", color = h.crit, fontWeight = FontWeight.SemiBold)
                    Terminal(buildAnnotatedString { withStyle(SpanStyle(color = h.crit)) { append(r.error) } }, Modifier.padding(top = 6.dp))
                    if (!r.ack && !acked) FilledTonalButton(onClick = {
                        acked = true
                        vm.act({ "Acknowledged" }, undo = { arrayOf("action" to "unack", "slug" to slug, "id" to id) }, onFail = { acked = false },
                            body = arrayOf("action" to "ack", "slug" to slug, "id" to id))
                    }, modifier = Modifier.padding(top = 8.dp)) { Text("Acknowledge") }
                }
            }
            val out = agentOutput(r.output)
            if (out.isNotBlank()) item { Panel(accent = h.series(ov?.agent(slug)?.color ?: "--s1")) { Text("Agent's answer", style = MaterialTheme.typography.labelLarge); Markdown(out, Modifier.padding(top = 6.dp)) } }
            if (d.tools.isNotEmpty()) {
                item { SectionTitle("Tool calls", "Every tool call the agent made, in order, with what came back") }
                val t0 = r.at ?: d.tools.firstOrNull()?.at
                itemsIndexed(d.tools) { i, t -> Step(i, t, t0) }
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) {
                    OutlinedButton(onClick = {
                        ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("${vm.prefs.baseUrl}/history.html#replay=${Uri.encode(slug)}:$id")))
                    }) { Text("Replay Theater (web)") }
                    val wf = ov?.agent(slug)?.workflowId
                    if (!wf.isNullOrBlank()) OutlinedButton(onClick = {
                        ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://n8n.example.net/workflow/$wf/executions/$id")))
                    }) { Text("n8n #$id") }
                }
            }
        }
    }
}

@Composable
private fun Step(i: Int, t: ToolCall, t0: Long?) {
    val h = LocalHub.current
    val l = toolLabel(t.input)
    var open by rememberSaveable("step$i") { mutableStateOf(i < 3 || !t.ok) }
    Panel(accent = if (!t.ok) h.crit else null, onClick = { open = !open }) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("${i + 1}", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.width(8.dp))
            Text(t.tool, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
            if (l.host != null) { Tag(l.host); Spacer(Modifier.width(6.dp)) }
            if (!t.ok) { Tag("failed / blocked", h.crit); Spacer(Modifier.width(6.dp)) }
            Text(listOfNotNull(if (t.at != null && t0 != null) "+" + dur((t.at - t0) / 1000) else null, t.ms?.let { "%.1f s".format(it / 1000.0) }).joinToString(" · "),
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        val text = buildAnnotatedString {
            withStyle(SpanStyle(color = h.series("--s3"))) { append(when (l.kind) { "ssh" -> "root@${l.host ?: "?"}$ "; "query" -> "? "; else -> "› " }) }
            append(l.cmd)
            if (open) {
                append("\n")
                withStyle(SpanStyle(color = if (t.ok) h.termDim else h.crit)) { append(toolOutput(t.output)) }
            }
        }
        Terminal(text, Modifier.padding(top = 8.dp), maxLines = if (open) Int.MAX_VALUE else 3)
    }
}
