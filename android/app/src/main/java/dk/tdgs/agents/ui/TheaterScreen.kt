package dk.tdgs.agents.ui

import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Pause
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.SkipNext
import androidx.compose.material.icons.outlined.SkipPrevious
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dk.tdgs.agents.data.Story
import dk.tdgs.agents.data.StoryActor
import dk.tdgs.agents.data.StoryStep
import dk.tdgs.agents.data.num
import dk.tdgs.agents.data.stepTime
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

/*
 * Native Replay / Live theater: renders the hub's run story (hub/run_story.py), the same one the web theater shows.
 * Stage: the agent in the middle, what it talks to around it, the active connection lit. Timeline: one lane per
 * actor, where the time went. Story cards: each step in plain words with reasoning, command and output.
 */

private val ACTOR_ICON = mapOf("agent" to "🤖", "model" to "🧠", "host" to "🖥", "web" to "🌐", "syndex" to "📚", "notify" to "🔔")
private val KIND_ICON = mapOf("start" to "⚡", "prepare" to "📥", "research" to "🔎", "think" to "🧠", "command" to "›_",
    "search" to "🌐", "read" to "📖", "write" to "✎", "propose" to "🛠", "store" to "💾", "deliver" to "📨", "step" to "◆",
    "answer" to "✔", "error" to "✕", "canceled" to "■")

@Composable
fun kindColor(kind: String): Color {
    val h = LocalHub.current
    return when (kind) {
        "start" -> h.series("--s1"); "think" -> h.series("--s3"); "command" -> h.series("--s2")
        "search", "research" -> h.series("--s5"); "read", "prepare", "store" -> h.series("--s4"); "write" -> h.series("--s6")
        "deliver" -> h.series("--s8"); "propose" -> h.warn; "answer" -> h.good; "error" -> h.crit
        else -> h.neutral
    }
}

/** Satellite positions as fractions of the stage: model on top, everything else on a lower arc. */
fun stageLayout(actors: List<StoryActor>): Map<String, Offset> {
    val pos = mutableMapOf("agent" to Offset(0.5f, 0.5f), "model" to Offset(0.5f, 0.14f))
    val others = actors.filter { it.id != "agent" && it.id != "model" }
    others.forEachIndexed { k, a ->
        val f = if (others.size == 1) 0.5 else k.toDouble() / (others.size - 1)
        val ang = PI * (-0.05 + 1.1 * f)
        pos[a.id] = Offset((0.5 + 0.4 * cos(PI - ang)).toFloat(), (0.52 + 0.34 * sin(ang)).toFloat())
    }
    return pos
}

@Composable
fun TheaterStage(story: Story, cur: Int, now: Long, agentColor: Color, modifier: Modifier = Modifier, height: Dp = 210.dp) {
    val cs = MaterialTheme.colorScheme
    val h = LocalHub.current
    val step = story.steps.getOrNull(cur)
    val used = story.steps.take(cur + 1).groupingBy { it.actor }.eachCount()
    val pos = stageLayout(story.actors)
    val tr = rememberInfiniteTransition(label = "stage")
    val pulse by tr.animateFloat(0f, 1f, infiniteRepeatable(tween(1200, easing = LinearEasing), RepeatMode.Restart), label = "pulse")
    val flow by tr.animateFloat(0f, 1f, infiniteRepeatable(tween(if (step?.running == true) 700 else 1100, easing = LinearEasing), RepeatMode.Restart), label = "flow")
    val node = 40.dp
    BoxWithConstraints(modifier.fillMaxWidth().height(height)) {
        val w = maxWidth; val hh = maxHeight
        Canvas(Modifier.fillMaxSize().semantics { contentDescription = "Replay stage: ${step?.title ?: ""}" }) {
            val c = Offset(size.width * 0.5f, size.height * 0.5f)
            story.actors.filter { it.id != "agent" }.forEach { a ->
                val p = pos[a.id] ?: return@forEach
                val q = Offset(size.width * p.x, size.height * p.y)
                val on = step?.actor == a.id
                val col = when { on && step?.failed == true -> h.crit; on -> kindColor0(h, step!!.kind); used.containsKey(a.id) -> cs.outline; else -> cs.outlineVariant }
                if (on) {
                    drawLine(col, c, q, 3.dp.toPx(), pathEffect = PathEffect.dashPathEffect(floatArrayOf(14f, 10f), -flow * 24f))
                    val f = Offset(c.x + (q.x - c.x) * flow, c.y + (q.y - c.y) * flow)
                    drawCircle(col, 4.dp.toPx(), f)
                    if (step?.running == true) drawCircle(col.copy(alpha = 0.4f * (1 - pulse)), node.toPx() / 2 + 14.dp.toPx() * pulse, q)
                } else drawLine(col.copy(alpha = if (used.containsKey(a.id)) 0.8f else 0.4f), c, q, 1.5.dp.toPx())
                drawCircle(if (on) col.copy(alpha = 0.22f) else if (used.containsKey(a.id)) cs.surfaceContainerHigh else cs.surfaceContainerLow, node.toPx() / 2, q)
                drawCircle(col, node.toPx() / 2, q, style = Stroke((if (on) 3.dp else 1.5.dp).toPx()))
            }
            val hubR = 30.dp.toPx()
            val done = step?.kind in setOf("answer", "error", "canceled")
            drawCircle(agentColor.copy(alpha = 0.18f), hubR, c)
            drawCircle(agentColor, hubR, c, style = Stroke(3.dp.toPx()))
            drawCircle(agentColor.copy(alpha = 0.5f), hubR + 7.dp.toPx(), c,
                style = Stroke(1.5.dp.toPx(), pathEffect = if (done) null else PathEffect.dashPathEffect(floatArrayOf(6f, 10f), flow * 32f)))
        }
        Text(ACTOR_ICON["agent"]!!, Modifier.offset(w / 2 - 14.dp, hh / 2 - 14.dp).width(28.dp), textAlign = TextAlign.Center,
            style = MaterialTheme.typography.titleLarge)
        story.actors.filter { it.id != "agent" }.forEach { a ->
            val p = pos[a.id] ?: return@forEach
            val x = w * p.x; val y = hh * p.y
            val on = step?.actor == a.id
            Text(ACTOR_ICON[a.kind] ?: "•", Modifier.offset(x - 12.dp, y - 12.dp).width(24.dp), textAlign = TextAlign.Center,
                style = MaterialTheme.typography.titleMedium)
            Column(Modifier.offset(x - 52.dp, y + node / 2).width(104.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Text(a.name, style = MaterialTheme.typography.labelSmall, fontWeight = if (on) FontWeight.Bold else FontWeight.Medium,
                    maxLines = 1, overflow = TextOverflow.Ellipsis, color = if (on) cs.onSurface else cs.onSurfaceVariant)
                a.sub?.let { Text(it, style = MonoStyle.copy(fontSize = MaterialTheme.typography.labelSmall.fontSize), maxLines = 1, color = cs.onSurfaceVariant) }
            }
            used[a.id]?.let { n ->
                Box(Modifier.offset(x + 10.dp, y - node / 2 - 4.dp).size(18.dp).background(cs.onSurface, CircleShape), contentAlignment = Alignment.Center) {
                    Text("$n", style = MaterialTheme.typography.labelSmall, color = cs.surface, fontWeight = FontWeight.Bold)
                }
            }
            if (on && step?.running == true) Text((if (step.kind == "think") "thinking " else "running ") + stepTime(step.elapsed(now)),
                Modifier.offset(x - 60.dp, y - node / 2 - 18.dp).width(120.dp), textAlign = TextAlign.Center,
                style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold, color = kindColor(step.kind))
        }
    }
}

private fun kindColor0(h: HubColors, kind: String): Color = when (kind) {
    "think" -> h.series("--s3"); "command" -> h.series("--s2"); "search", "research" -> h.series("--s5")
    "read", "prepare", "store" -> h.series("--s4"); "write" -> h.series("--s6"); "propose" -> h.warn; else -> h.series("--s1")
}

/** The caption under the stage: step n of N, what is happening, and the model's thought or the command. */
@Composable
fun TheaterCaption(story: Story, cur: Int) {
    val s = story.steps.getOrNull(cur) ?: return
    val col = kindColor(s.kind)
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(Radius.s)).background(MaterialTheme.colorScheme.surfaceContainerHigh)) {
        Box(Modifier.width(4.dp).height(64.dp).background(col))
        Column(Modifier.padding(horizontal = Space.m, vertical = Space.s)) {
            Overline("Step ${cur + 1} of ${story.steps.size}" + if (s.running) " · in progress" else "",
                color = if (s.running) col else MaterialTheme.colorScheme.onSurfaceVariant)
            Text("${KIND_ICON[s.kind] ?: "•"} ${s.title}", style = MaterialTheme.typography.titleSmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
            val sub = s.thought?.let { "“$it”" } ?: s.command?.lineSequence()?.firstOrNull() ?: s.why
            if (sub.isNotBlank()) Text(sub, style = MaterialTheme.typography.bodySmall, maxLines = 2, overflow = TextOverflow.Ellipsis,
                fontStyle = if (s.thought != null) FontStyle.Italic else FontStyle.Normal, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun TheaterPhases(story: Story, cur: Int) {
    if (story.phases.isEmpty()) return
    val h = LocalHub.current
    Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(Space.xs),
        verticalAlignment = Alignment.CenterVertically) {
        story.phaseStates(cur).forEachIndexed { k, (p, st) ->
            if (k > 0) Text("→", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            val dot = when (st) { "done" -> h.good; "now" -> h.series("--s3"); "error" -> h.crit; else -> MaterialTheme.colorScheme.outlineVariant }
            Row(Modifier.border(1.dp, if (st == "now") dot else MaterialTheme.colorScheme.outlineVariant, CircleShape)
                .padding(horizontal = Space.s, vertical = Space.xxs), verticalAlignment = Alignment.CenterVertically) {
                HaloDot(dot, 7.dp, live = st == "now")
                Spacer(Modifier.width(Space.xs))
                Text(p.label, style = MaterialTheme.typography.labelSmall, maxLines = 1,
                    color = if (st == "todo" || st == "skipped") MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurface,
                    fontWeight = if (st == "now") FontWeight.Bold else FontWeight.Normal)
            }
        }
    }
}

@Composable
fun TheaterControls(playing: Boolean, speed: Float, cur: Int, count: Int, stage: Boolean, onSeek: (Int) -> Unit, onPlay: () -> Unit,
                    onSpeed: () -> Unit, onStage: () -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        IconButton(onClick = { onSeek(cur - 1) }, enabled = cur > 0) { Icon(Icons.Outlined.SkipPrevious, "Step back") }
        FilledIconButton(onClick = onPlay) { Icon(if (playing) Icons.Outlined.Pause else Icons.Outlined.PlayArrow, if (playing) "Pause" else "Play") }
        IconButton(onClick = { onSeek(cur + 1) }, enabled = cur < count - 1) { Icon(Icons.Outlined.SkipNext, "Step forward") }
        TextButton(onClick = onSpeed) { Text(if (speed < 1) "½×" else "${speed.toInt()}×", style = MonoStyle) }
        Spacer(Modifier.weight(1f))
        Text("${cur + 1} / $count", style = MonoStyle, color = MaterialTheme.colorScheme.onSurfaceVariant)
        TextButton(onClick = { onSeek(count - 1) }) { Text("Latest") }
        TextButton(onClick = onStage) { Text(if (stage) "Hide map" else "Map") }
    }
}

/** One lane per actor; bars sit where each step ran and are as long as it took. Tap to jump. */
@Composable
fun TheaterTimeline(story: Story, cur: Int, now: Long, onSeek: (Int) -> Unit) {
    val cs = MaterialTheme.colorScheme
    val h = LocalHub.current
    val lanes = story.actors.filter { it.id != "agent" }
    val span = story.span(now).toFloat()
    val laneH = 12.dp
    val colors = story.steps.associate { it.i to if (it.failed) h.crit else kindColor0(h, it.kind) }
    Row(Modifier.fillMaxWidth()) {
        Column(Modifier.width(74.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text("Run", style = MaterialTheme.typography.labelSmall, color = cs.onSurfaceVariant, modifier = Modifier.height(laneH))
            lanes.forEach { a -> Text("${ACTOR_ICON[a.kind] ?: ""} ${a.name}", style = MaterialTheme.typography.labelSmall, maxLines = 1,
                overflow = TextOverflow.Ellipsis, color = cs.onSurfaceVariant, modifier = Modifier.height(laneH)) }
        }
        val rows = lanes.size + 1
        Canvas(Modifier.weight(1f).height(laneH * rows + 3.dp * (rows - 1)).pointerInput(story, now) {
            detectTapGestures { o ->
                val t = story.t0 + (o.x / size.width) * span
                val lane = (o.y / (size.height / rows)).toInt()
                val pool = if (lane == 0) story.steps.filter { it.actor == "agent" } else story.steps.filter { it.actor == lanes.getOrNull(lane - 1)?.id }
                (pool.lastOrNull { (it.t ?: 0) <= t } ?: pool.firstOrNull() ?: story.steps.lastOrNull { (it.t ?: 0) <= t })?.let { onSeek(it.i) }
            }
        }) {
            val rowH = laneH.toPx(); val gap = 3.dp.toPx()
            fun x(t: Long?) = ((((t ?: story.t0) - story.t0) / span).coerceIn(0f, 1f)) * size.width
            for (r in 0 until rows) drawRoundRect(cs.surfaceContainerHigh, Offset(0f, r * (rowH + gap)), Size(size.width, rowH), CornerRadius(3.dp.toPx()))
            story.steps.forEach { s ->
                val lane = if (s.actor == "agent") 0 else lanes.indexOfFirst { it.id == s.actor } + 1
                if (lane < 0) return@forEach
                val y = lane * (rowH + gap)
                val col = colors[s.i] ?: cs.outline
                val alpha = if (s.i > cur && !story.live) 0.3f else 1f
                if (lane == 0) {
                    val cx = x(s.t); val m = 4.dp.toPx()
                    drawPath(Path().apply { moveTo(cx, y + 1); lineTo(cx + m, y + rowH / 2); lineTo(cx, y + rowH - 1); lineTo(cx - m, y + rowH / 2); close() },
                        col.copy(alpha = alpha))
                } else {
                    val w = ((s.elapsed(now) ?: 0) / span * size.width).coerceAtLeast(3.dp.toPx())
                    drawRoundRect(col.copy(alpha = if (s.running) 0.6f else alpha * 0.9f), Offset(x(s.t), y + 2), Size(w, rowH - 4), CornerRadius(2.dp.toPx()))
                }
                if (s.i == cur && lane > 0) drawRoundRect(cs.onSurface, Offset(x(s.t) - 1, y), Size(((s.elapsed(now) ?: 0) / span * size.width).coerceAtLeast(3.dp.toPx()) + 2, rowH),
                    CornerRadius(3.dp.toPx()), style = Stroke(1.5.dp.toPx()))
            }
            val c = story.steps.getOrNull(cur)
            val head = x((c?.t ?: story.t0) + (if (c?.kind == "answer") 0 else c?.elapsed(now) ?: 0))
            drawLine(cs.onSurface.copy(alpha = 0.6f), Offset(head, 0f), Offset(head, size.height), 1.5.dp.toPx())
        }
    }
}

/** One step of the story. The current one is expanded and outlined; a running one counts its seconds. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun StoryCard(story: Story, s: StoryStep, current: Boolean, now: Long, onClick: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    val h = LocalHub.current
    val col = if (s.failed) h.crit else kindColor(s.kind)
    val actor = story.actor(s.actor)
    SyndexCard(accent = if (current) col else null, onClick = onClick, padding = if (current) Space.card else Space.m,
        modifier = Modifier.animateContentSize()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(28.dp).background(col.copy(alpha = 0.18f), RoundedCornerShape(8.dp)), contentAlignment = Alignment.Center) {
                Text(KIND_ICON[s.kind] ?: "•", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
            }
            Spacer(Modifier.width(Space.m))
            Column(Modifier.weight(1f)) {
                Text(s.title, style = if (current) MaterialTheme.typography.titleSmall else MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold, maxLines = if (current) 4 else 2, overflow = TextOverflow.Ellipsis)
                val off = s.t?.let { "+" + stepTime(it - story.t0) } ?: ""
                Text(listOfNotNull(actor.label.takeIf { actor.id != "agent" }, off.takeIf { it.isNotEmpty() }).joinToString(" · "),
                    style = MaterialTheme.typography.labelSmall, color = cs.onSurfaceVariant)
            }
            val d = s.elapsed(now)
            if (d != null && (d > 0 || s.running)) Text(stepTime(d), style = MonoStyle, color = if (s.running) col else cs.onSurfaceVariant)
        }
        if (s.running) {
            val expect = story.expectMs[s.kind]
            Column(Modifier.padding(top = Space.s)) {
                Text((if (s.kind == "think") "Thinking for " else "Running for ") + stepTime(s.elapsed(now)) +
                    (expect?.let { " · usually about ${stepTime(it)} in this run" } ?: ""),
                    style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant)
                if (expect != null) LinearProgressIndicator(progress = { ((s.elapsed(now) ?: 0).toFloat() / expect).coerceIn(0f, 0.96f) },
                    modifier = Modifier.fillMaxWidth().padding(top = Space.xs), color = col)
                else LinearProgressIndicator(Modifier.fillMaxWidth().padding(top = Space.xs), color = col)
            }
        }
        val lines = if (current) Int.MAX_VALUE else 3
        when (s.kind) {
            "start" -> s.text?.let { if (current) Markdown(it, Modifier.padding(top = Space.s)) else Body(it, 2) }
            "think" -> {
                s.thought?.let {
                    Text("“$it”", Modifier.padding(top = Space.s).fillMaxWidth().background(h.series("--s3").copy(alpha = 0.1f), RoundedCornerShape(4.dp, 12.dp, 12.dp, 12.dp))
                        .padding(Space.s), style = MaterialTheme.typography.bodySmall, fontStyle = FontStyle.Italic, maxLines = lines, overflow = TextOverflow.Ellipsis)
                }
                if (s.calls.isNotEmpty()) FlowRow(Modifier.padding(top = Space.xs), horizontalArrangement = Arrangement.spacedBy(Space.xs)) { s.calls.forEach { Tag("→ $it") } }
                val stats = listOfNotNull(s.tokensIn?.let { "${num(it)} tokens read" }, s.tokensOut?.let { "${num(it)} written" },
                    s.model?.takeIf { current })
                if (stats.isNotEmpty() && !s.running) Text(stats.joinToString(" · "), Modifier.padding(top = Space.xs),
                    style = MaterialTheme.typography.labelSmall, color = cs.onSurfaceVariant)
            }
            "command" -> {
                val text = buildAnnotatedString {
                    withStyle(SpanStyle(color = h.series("--s3"))) { append("${s.host ?: "?"}$ ") }
                    append(if (current) s.command ?: "" else s.command?.lineSequence()?.firstOrNull() ?: "")
                    if (current && s.output != null) { append("\n"); withStyle(SpanStyle(color = if (s.failed) h.crit else h.termDim)) { append(s.output) } }
                }
                Terminal(text, Modifier.padding(top = Space.s), maxLines = lines)
                if (s.blocked) Tag("blocked by the read-only guard", h.crit)
            }
            "search", "read", "write", "research", "propose" -> {
                s.query?.takeIf { q -> !s.title.contains(q.take(30)) }?.let { Text(it, Modifier.padding(top = Space.xs), style = MonoStyle, maxLines = 2) }
                if (current) s.output?.let { Terminal(buildAnnotatedString { withStyle(SpanStyle(color = if (s.failed) h.crit else h.termDim)) { append(it) } },
                    Modifier.padding(top = Space.s), maxLines = 30) }
            }
            "answer" -> s.text?.let { if (current) Markdown(it, Modifier.padding(top = Space.s)) else Body(it, 4) }
            "error" -> s.text?.let { Terminal(buildAnnotatedString { withStyle(SpanStyle(color = h.crit)) { append(it) } }, Modifier.padding(top = Space.s)) }
            "step" -> if (s.nodes.isNotEmpty()) Body(s.nodes.joinToString(" → "), 2)
            else -> s.text?.let { Body(it, 3) }
        }
        if (current && s.why.isNotBlank() && s.kind != "start") Text(s.why, Modifier.padding(top = Space.s),
            style = MaterialTheme.typography.labelSmall, color = cs.onSurfaceVariant)
    }
}

@Composable
private fun Body(text: String, lines: Int) = Text(text, Modifier.padding(top = Space.xs), style = MaterialTheme.typography.bodySmall,
    maxLines = lines, overflow = TextOverflow.Ellipsis, color = MaterialTheme.colorScheme.onSurfaceVariant)

@Composable
fun WaitingCard() = SyndexCard(padding = Space.m) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text("⏳"); Spacer(Modifier.width(Space.m))
        Column { Text("Waiting for the next step", style = MaterialTheme.typography.bodyMedium)
            Text("The agent is between steps", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
    }
}
