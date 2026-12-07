package dk.tdgs.agents.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Bolt
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.OpenInBrowser
import androidx.compose.material.icons.outlined.Schedule
import androidx.compose.material.icons.outlined.SmartToy
import androidx.compose.material.icons.outlined.Token
import androidx.compose.material.icons.outlined.Build
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.TextButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import dk.tdgs.agents.data.RunWithStory
import dk.tdgs.agents.data.stepDelay
import dk.tdgs.agents.data.stepTime
import dk.tdgs.agents.data.ToolCall
import dk.tdgs.agents.data.agentOutput
import dk.tdgs.agents.data.dur
import dk.tdgs.agents.data.num
import dk.tdgs.agents.data.toolLabel
import dk.tdgs.agents.data.toolOutput
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun RunScreen(vm: AppVm, slug: String, id: String, modifier: Modifier, followLive: Boolean = false) {
    val ov by vm.overview.collectAsStateWithLifecycle()
    var data by remember(slug, id) { mutableStateOf<RunWithStory?>(null) }
    var err by remember { mutableStateOf<String?>(null) }
    var loading by remember { mutableStateOf(false) }
    var tick by remember { mutableIntStateOf(0) }
    var acked by remember { mutableStateOf(false) }
    var live by remember(slug, id, followLive) { mutableStateOf(followLive) }
    // theater state: current step, how far a replay has revealed, playback, and the hub clock for running steps
    var cur by remember(slug, id) { mutableIntStateOf(-1) }
    var revealed by remember(slug, id) { mutableIntStateOf(0) }
    var playing by remember(slug, id) { mutableStateOf(false) }
    var speed by rememberSaveable { mutableFloatStateOf(1f) }
    var stage by rememberSaveable { mutableStateOf(true) }
    var skew by remember { mutableLongStateOf(0L) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    val listState = rememberLazyListState()
    val ctx = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(slug, id, tick, followLive) {
        loading = true
        try {
            val r = vm.api.runStory(slug, id, live)
            val story = r.story
            val follow = story != null && (cur < 0 || cur >= (data?.story?.steps?.lastIndex ?: 0))
            data = r
            if (r.live) live = true else if (live) live = false
            story?.now?.let { skew = System.currentTimeMillis() - it }
            now = System.currentTimeMillis() - skew
            if (story != null && (cur < 0 || (live || r.live) && follow && !playing)) cur = if (r.live || followLive) story.steps.lastIndex else 0
            err = null
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            err = e.message
        }
        loading = false
    }
    val story = data?.story
    val running = data?.live == true || (if (followLive) live else ov?.agent(slug)?.running?.any { it.id == id } == true)
    LaunchedEffect(lifecycle, running, loading, tick) {
        if (running && !loading) lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            delay(if (story != null) 3_000 else 8_000)
            tick++
        }
    }
    // a running step counts its seconds between polls
    LaunchedEffect(lifecycle, running) {
        if (running) lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) { now = System.currentTimeMillis() - skew; delay(500) }
        }
    }
    LaunchedEffect(playing, cur, speed, story) {
        val s = story?.steps?.getOrNull(cur) ?: return@LaunchedEffect
        if (!playing) return@LaunchedEffect
        delay((stepDelay(s) / speed).toLong())
        if (cur < story.steps.lastIndex) cur++ else playing = false
    }
    val showLive = running && story != null
    LaunchedEffect(cur) {
        if (cur < 0 || story == null) return@LaunchedEffect
        if (!showLive) revealed = maxOf(revealed, cur)
        listState.animateScrollToItem(1 + cur)
    }
    val seek = { i: Int -> playing = false; if (story != null) cur = i.coerceIn(0, story.steps.lastIndex) }

    val agents = ov?.agents ?: emptyList()
    val h = LocalHub.current
    val d = data?.detail
    val keyboardOpen = WindowInsets.ime.getBottom(LocalDensity.current) > 0
    Column(modifier.imePadding()) {
        if (story != null && cur >= 0 && !keyboardOpen) Column(Modifier.background(MaterialTheme.colorScheme.surfaceContainerLowest)
            .padding(horizontal = Space.l, vertical = Space.s), verticalArrangement = Arrangement.spacedBy(Space.xs)) {
            TheaterPhases(story, cur)
            if (stage) TheaterStage(story, cur, now, h.series(ov?.agent(slug)?.color ?: "--s1"), height = 180.dp)
            TheaterCaption(story, cur)
            TheaterControls(playing, speed, cur, story.steps.size, stage, onSeek = seek,
                onPlay = { if (playing) playing = false else { if (cur >= story.steps.lastIndex) { revealed = 0; cur = 0 }; playing = true } },
                onSpeed = { speed = when (speed) { 0.5f -> 1f; 1f -> 2f; 2f -> 4f; 4f -> 8f; else -> 0.5f } },
                onStage = { stage = !stage })
            TheaterTimeline(story, cur, now, onSeek = seek)
        }
        RefreshList(Modifier.weight(1f), refreshing = loading, onRefresh = { tick++ }, empty = d == null && err == null, state = listState,
            error = err?.let { if (d != null) "Could not refresh - showing the last data. $it" else it }) {
            if (d == null) return@RefreshList
            val r = d.run
            item(key = "head") {
                SyndexCard {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        AgentBadge(slug, agents); Spacer(Modifier.weight(1f)); StatusDot(if (running) "running" else r.status)
                    }
                    r.at?.let {
                        Text(DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(it)),
                            style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = Space.s))
                    }
                    val totals = story?.totals(story.steps.lastIndex, now)
                    FlowRow(Modifier.padding(top = Space.s), horizontalArrangement = Arrangement.spacedBy(Space.l), verticalArrangement = Arrangement.spacedBy(Space.xs)) {
                        Fact(Icons.Outlined.Schedule, totals?.let { stepTime(it.elapsedMs) } ?: dur(r.secs))
                        Fact(Icons.Outlined.Build, "${r.toolCount} tool calls")
                        Fact(Icons.Outlined.SmartToy, "${d.llmCalls} model calls" + (totals?.takeIf { it.elapsedMs > 0 && it.modelMs > 0 }
                            ?.let { " · ${minOf(100, it.modelMs * 100 / it.elapsedMs)}% of the time" } ?: ""))
                        if (d.tokensIn + d.tokensOut > 0) Fact(Icons.Outlined.Token, "${num(d.tokensIn)} in / ${num(d.tokensOut)} out")
                        if (r.fallback) Fact(Icons.Outlined.Bolt, "fallback model", h.warn)
                    }
                }
            }
            if (story != null) {
                val upto = if (showLive) story.steps.lastIndex else maxOf(revealed, cur)
                itemsIndexed(story.steps.take(upto + 1), key = { i, _ -> "story$i" }) { i, s ->
                    StoryCard(story, s, current = i == cur, now = now, onClick = { seek(i) })
                }
                if (showLive && story.steps.lastOrNull()?.running != true) item(key = "waiting") { WaitingCard() }
                if (!showLive && upto < story.steps.lastIndex) item(key = "more") {
                    TextButton(onClick = { playing = false; revealed = story.steps.lastIndex }) { Text("Show all ${story.steps.size} steps") }
                }
            } else {
                if (r.trigger != null) item(key = "trigger") { SyndexCard { Overline("Trigger"); Markdown(r.trigger, Modifier.padding(top = Space.s)) } }
                val out = agentOutput(r.output)
                if (out.isNotBlank()) item(key = "answer") {
                    SyndexCard(accent = h.series(ov?.agent(slug)?.color ?: "--s1")) { Overline("Agent's answer"); Markdown(out, Modifier.padding(top = Space.s)) }
                }
                if (d.tools.isNotEmpty()) {
                    item(key = "tt") { SectionHeader("Tool calls", "Every tool call the agent made, in order, with what came back") }
                    val t0 = r.at ?: d.tools.firstOrNull()?.at
                    itemsIndexed(d.tools, key = { i, _ -> "step$i" }) { i, t -> Step(i, t, t0, last = i == d.tools.lastIndex) }
                }
            }
            if (r.error != null && !r.ack && !acked) item(key = "error") {
                SyndexCard(accent = MaterialTheme.colorScheme.error) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Outlined.ErrorOutline, null, tint = MaterialTheme.colorScheme.error)
                        Spacer(Modifier.width(Space.m))
                        Column(Modifier.weight(1f)) {
                            Overline("Run failed", color = MaterialTheme.colorScheme.error)
                            Text("in ${r.errorNode ?: "an unknown step"}", style = MaterialTheme.typography.titleSmall)
                        }
                    }
                    if (story == null) Terminal(buildAnnotatedString { withStyle(SpanStyle(color = h.crit)) { append(r.error) } }, Modifier.padding(top = Space.m))
                    FilledTonalButton(onClick = {
                        acked = true
                        vm.act({ "Acknowledged" }, undo = { arrayOf("action" to "unack", "slug" to slug, "id" to id) }, onFail = { acked = false },
                            body = arrayOf("action" to "ack", "slug" to slug, "id" to id))
                    }, modifier = Modifier.padding(top = Space.m)) { Text("Acknowledge") }
                }
            }
            item(key = "links") {
                OutlinedButton(onClick = {
                    ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("${vm.prefs.baseUrl}/history.html#${if (running) "live" else "replay"}=${Uri.encode(slug)}:$id")))
                }, modifier = Modifier.padding(top = Space.s)) {
                    Icon(Icons.Outlined.OpenInBrowser, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.s)); Text("Open in the web theater")
                }
            }
        }
        key(slug, id) {
            TheaterSteering(active = data?.let { it.live && it.canSteer } == true && err == null) { note ->
                vm.api.steerRun(slug, id, note)
            }
        }
    }
}

@Composable
private fun TheaterSteering(active: Boolean, submit: suspend (String) -> Unit) {
    var note by rememberSaveable { mutableStateOf("") }
    var status by rememberSaveable { mutableStateOf("") }
    var failed by rememberSaveable { mutableStateOf(false) }
    var sending by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val focus = LocalFocusManager.current
    if (!active && note.isEmpty() && status.isEmpty() && !sending) return

    Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceContainerLowest)
        .padding(horizontal = Space.l, vertical = Space.s), verticalArrangement = Arrangement.spacedBy(Space.xs)) {
        OutlinedTextField(
            value = note,
            onValueChange = { if (it.length <= 1000) { note = it; status = ""; failed = false } },
            modifier = Modifier.fillMaxWidth(),
            readOnly = !active || sending,
            label = { Text("Steering note") },
            placeholder = { Text("Guide this investigation…") },
            maxLines = 3,
        )
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s)) {
            Text(
                if (sending) "Sending…" else status,
                Modifier.weight(1f).semantics { liveRegion = LiveRegionMode.Polite },
                style = MaterialTheme.typography.bodySmall,
                color = if (failed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
            )
            FilledTonalButton(
                enabled = active && !sending && note.isNotBlank(),
                onClick = {
                    if (sending) return@FilledTonalButton
                    sending = true
                    failed = false
                    val draft = note.trim()
                    scope.launch {
                        try {
                            submit(draft)
                            note = ""
                            status = "Queued for the next model turn, if the run has one."
                            focus.clearFocus()
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            failed = true
                            status = e.message ?: "Could not send the note."
                        } finally {
                            sending = false
                        }
                    }
                },
            ) { Text("Send note") }
        }
    }
}

@Composable
private fun Fact(icon: ImageVector, text: String, tint: androidx.compose.ui.graphics.Color? = null) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(icon, null, Modifier.size(14.dp), tint = tint ?: MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.width(Space.xs))
        Text(text, style = MaterialTheme.typography.labelMedium, color = tint ?: MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** One tool call on the timeline: numbered dot, connector line down to the next step, header and terminal block. */
@Composable
private fun Step(i: Int, t: ToolCall, t0: Long?, last: Boolean) {
    val h = LocalHub.current
    val l = toolLabel(t.input)
    var open by rememberSaveable("step$i") { mutableStateOf(i < 3 || !t.ok) }
    val dot = if (t.ok) MaterialTheme.colorScheme.primary else h.crit
    val line = MaterialTheme.colorScheme.outlineVariant
    Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min)) {
        Column(Modifier.width(28.dp).fillMaxHeight(), horizontalAlignment = Alignment.CenterHorizontally) {
            Box(Modifier.size(24.dp).background(dot.copy(alpha = 0.15f), CircleShape), contentAlignment = Alignment.Center) {
                Text("${i + 1}", style = MaterialTheme.typography.labelSmall, color = dot, fontWeight = FontWeight.Bold)
            }
            // connector down towards the next step
            if (!last) Box(Modifier.width(2.dp).weight(1f).background(line, RoundedCornerShape(1.dp)))
        }
        Spacer(Modifier.width(Space.m))
        Column(Modifier.weight(1f).padding(bottom = if (last) 0.dp else Space.xs).animateContentSize()) {
            Row(Modifier.fillMaxWidth().clickable { open = !open }.padding(top = Space.xxs), verticalAlignment = Alignment.CenterVertically) {
                Text(t.tool, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                if (l.host != null) { Tag(l.host); Spacer(Modifier.width(Space.s - Space.xxs)) }
                if (!t.ok) { Tag("failed / blocked", h.crit); Spacer(Modifier.width(Space.s - Space.xxs)) }
                Icon(if (open) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore, if (open) "Collapse" else "Expand",
                    Modifier.size(18.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            val timing = listOfNotNull(if (t.at != null && t0 != null) "+" + dur((t.at - t0) / 1000) else null, t.ms?.let { "%.1f s".format(it / 1000.0) }).joinToString(" · ")
            if (timing.isNotEmpty()) Text(timing, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            val text = buildAnnotatedString {
                withStyle(SpanStyle(color = h.series("--s3"))) { append(when (l.kind) { "ssh" -> "root@${l.host ?: "?"}$ "; "query" -> "? "; else -> "› " }) }
                append(l.cmd)
                if (open) {
                    append("\n")
                    withStyle(SpanStyle(color = if (t.ok) h.termDim else h.crit)) { append(toolOutput(t.output)) }
                }
            }
            Terminal(text, Modifier.padding(top = Space.s), maxLines = if (open) Int.MAX_VALUE else 3)
        }
    }
}
