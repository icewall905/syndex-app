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

// The Syndicate look (web: hub/static/syndicate.js + syndicate.css): a dark control-room panel with the
// agents on a ring around the Syndex hub, hex avatars, and duty states.
object Syn {
    val ops = Color(0xFF0B1B26); val ops2 = Color(0xFF10283A); val ink = Color(0xFFD9EEF2); val dim = Color(0xFF8FB1BA)
    val wire = Color(0xFF2A4A58); val amber = Color(0xFFFFD27A)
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
