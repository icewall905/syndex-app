package dk.tdgs.agents.ui

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.Dp
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dk.tdgs.agents.data.Agent
import dk.tdgs.agents.data.Overview
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

// The Syndicate look (web: hub/static/syndicate.js + syndicate.css): the agents on a ring around the Syndex hub,
// hex avatars and duty states. Colours come from the theme (agent series colours, Material roles).
object Syn {
    val short = mapOf("wazuh" to "Wazuh", "kuma" to "Kuma", "matrix" to "Matrix", "dispatcher" to "Dispatcher", "overseer" to "Overseer", "scout" to "Scout")
    val role = mapOf("wazuh" to "Security triage", "kuma" to "Uptime responder", "matrix" to "Chat assistant",
        "dispatcher" to "Fixer you send", "overseer" to "CMDB steward", "scout" to "Night scout")
    fun short(a: Agent) = short[a.slug] ?: a.name.replace(Regex(" agent$| troubleshooter$", RegexOption.IGNORE_CASE), "")
    fun role(a: Agent) = role[a.slug] ?: a.description
    /** "Working" / "On duty" / "Off duty" and whether it is working. */
    fun duty(a: Agent) = when { a.running.isNotEmpty() -> "Working"; a.active -> "On duty"; else -> "Off duty" }
    private val words = listOf("No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten")
    fun word(n: Int) = words.getOrNull(n) ?: n.toString()
    fun list(xs: List<String>) = if (xs.size < 2) xs.joinToString("") else xs.dropLast(1).joinToString(", ") + " and " + xs.last()
}

fun hexPath(c: Offset, r: Float) = Path().apply {
    for (i in 0..5) {
        val t = PI / 180 * (60 * i - 90)
        val p = Offset(c.x + r * cos(t).toFloat(), c.y + r * sin(t).toFloat())
        if (i == 0) moveTo(p.x, p.y) else lineTo(p.x, p.y)
    }
    close()
}

/** Hexagon avatar with the agent's icon (replaces the rounded square). */
@Composable
fun HexAvatar(a: Agent, size: Int = 40) {
    val c = LocalHub.current.series(a.color)
    val bg = MaterialTheme.colorScheme.surfaceContainerLow
    Box(Modifier.size(size.dp), contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val p = hexPath(center, this.size.minDimension / 2f)
            drawPath(p, c.copy(alpha = 0.18f).compositeOver(bg))
        }
        Icon(agentIcon(a.icon), null, tint = c, modifier = Modifier.size((size * 0.5f).dp))
    }
}

private fun Color.compositeOver(bg: Color) = Color(
    red = red * alpha + bg.red * (1 - alpha), green = green * alpha + bg.green * (1 - alpha),
    blue = blue * alpha + bg.blue * (1 - alpha), alpha = 1f)

/** Where agent [i] of [n] sits on the ring: angle in radians, the first one at the top, clockwise. */
internal fun ringAngle(i: Int, n: Int): Double = -PI / 2 + 2 * PI * i / n.coerceAtLeast(1)

/**
 * The live syndicate map: Syndex in the centre, the agents on a ring in their series colours. An agent with running
 * work is lit, pulses and has a live connector to the hub; an agent off duty is dimmed.
 */
@Composable
fun SyndicateMap(agents: List<Agent>, modifier: Modifier = Modifier, height: Dp = 232.dp, onAgent: (Agent) -> Unit = {}) {
    val hub = LocalHub.current
    val cs = MaterialTheme.colorScheme
    val t = rememberInfiniteTransition(label = "syn")
    val pulse by t.animateFloat(0f, 1f, infiniteRepeatable(tween(1400, easing = LinearEasing), RepeatMode.Restart), label = "pulse")
    val flow by t.animateFloat(0f, 1f, infiniteRepeatable(tween(1100, easing = LinearEasing), RepeatMode.Restart), label = "flow")
    val node = 34.dp
    val hubSize = 58.dp
    BoxWithConstraints(modifier.fillMaxWidth().height(height)) {
        val w = maxWidth; val hgt = maxHeight
        val ringR = (minOf(w, hgt) / 2) - node / 2 - 18.dp
        Canvas(Modifier.fillMaxSize().semantics { contentDescription = "Syndicate map: " + agents.joinToString { Syn.short(it) + " " + Syn.duty(it).lowercase() } }) {
            val c = center
            val r = ringR.toPx()
            drawCircle(cs.outlineVariant, r, c, style = Stroke(1.dp.toPx(), pathEffect = PathEffect.dashPathEffect(floatArrayOf(6f, 8f))))
            agents.forEachIndexed { i, a ->
                val ang = ringAngle(i, agents.size)
                val p = Offset(c.x + r * cos(ang).toFloat(), c.y + r * sin(ang).toFloat())
                val col = hub.series(a.color)
                val working = a.running.isNotEmpty()
                when {
                    working -> {
                        drawLine(col.copy(alpha = 0.55f), c, p, 2.dp.toPx())
                        val f = Offset(c.x + (p.x - c.x) * flow, c.y + (p.y - c.y) * flow)
                        drawCircle(col, 3.dp.toPx(), f)
                        drawCircle(col.copy(alpha = 0.35f * (1 - pulse)), node.toPx() / 2 + 12.dp.toPx() * pulse, p)
                    }
                    a.active -> drawLine(cs.outlineVariant, c, p, 1.dp.toPx())
                }
                drawCircle(if (a.active || working) col else col.copy(alpha = 0.28f), node.toPx() / 2, p)
                if (!a.active && !working) drawCircle(cs.outline, node.toPx() / 2, p, style = Stroke(1.dp.toPx()))
            }
            drawPath(hexPath(c, hubSize.toPx() / 2 + 6.dp.toPx()), cs.tertiary.copy(alpha = 0.14f))
            drawPath(hexPath(c, hubSize.toPx() / 2), cs.tertiary)
        }
        Icon(Icons.Outlined.Hub, "Syndex", Modifier.align(Alignment.Center).size(26.dp), tint = onColor(cs.tertiary))
        agents.forEachIndexed { i, a ->
            val ang = ringAngle(i, agents.size)
            val x = w / 2 + ringR * cos(ang).toFloat(); val y = hgt / 2 + ringR * sin(ang).toFloat()
            val col = hub.series(a.color)
            val lit = a.active || a.running.isNotEmpty()
            Box(Modifier.offset(x - node / 2, y - node / 2).size(node).clip(CircleShape).clickable { onAgent(a) }, contentAlignment = Alignment.Center) {
                Icon(agentIcon(a.icon), Syn.short(a), Modifier.size(18.dp), tint = if (lit) onColor(col) else cs.onSurfaceVariant)
            }
            val below = sin(ang) > -0.3
            Text(Syn.short(a), Modifier.width(84.dp).offset(x - 42.dp, if (below) y + node / 2 + 2.dp else y - node / 2 - 18.dp),
                style = MaterialTheme.typography.labelSmall, textAlign = TextAlign.Center, maxLines = 1,
                color = if (a.running.isNotEmpty()) col else if (lit) cs.onSurface else cs.onSurfaceVariant)
        }
    }
}
