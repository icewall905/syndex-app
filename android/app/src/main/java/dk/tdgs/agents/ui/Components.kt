package dk.tdgs.agents.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Chat
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.MonitorHeart
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.SmartToy
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dk.tdgs.agents.data.Agent

fun agentIcon(icon: String): ImageVector = when (icon) {
    "shield" -> Icons.Outlined.Shield
    "pulse" -> Icons.Outlined.MonitorHeart
    "chat" -> Icons.AutoMirrored.Outlined.Chat
    "hub" -> Icons.Outlined.Hub
    "radar" -> Icons.Outlined.Radar
    else -> Icons.Outlined.SmartToy
}

@Composable
fun AgentBadge(slug: String, agents: List<Agent>) {
    val a = agents.firstOrNull { it.slug == slug }
    val c = LocalHub.current.series(a?.color ?: "--neutral")
    Row(
        Modifier.background(c.copy(alpha = 0.14f), RoundedCornerShape(50)).padding(horizontal = 8.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(agentIcon(a?.icon ?: "bot"), null, tint = c, modifier = Modifier.size(14.dp))
        Spacer(Modifier.width(4.dp))
        Text(a?.name ?: slug, color = c, style = MaterialTheme.typography.labelMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
fun Tag(text: String, color: Color = MaterialTheme.colorScheme.onSurfaceVariant) {
    Text(
        text, color = color, style = MaterialTheme.typography.labelSmall, maxLines = 1,
        modifier = Modifier.border(1.dp, color.copy(alpha = 0.4f), RoundedCornerShape(Radius.xs)).padding(horizontal = 7.dp, vertical = 2.dp),
    )
}

@Composable
fun StatusDot(status: String) {
    val h = LocalHub.current
    val c = when (status) {
        "success", "done", "fixed" -> h.good
        "error", "crashed", "failed" -> h.crit
        "running" -> h.series("--s1")
        "waiting", "queued" -> h.series("--s4")
        else -> h.neutral
    }
    Row(verticalAlignment = Alignment.CenterVertically) {
        HaloDot(c, 7.dp, live = status == "running")
        Spacer(Modifier.width(4.dp))
        Text(status, style = MaterialTheme.typography.labelMedium, color = c)
    }
}

/** A terminal box. wrap: text that has to fit a phone card (a plan in plain words) wraps instead of scrolling sideways. */
@Composable
fun Terminal(text: AnnotatedString, modifier: Modifier = Modifier, maxLines: Int = Int.MAX_VALUE, wrap: Boolean = false) {
    val h = LocalHub.current
    SelectionContainer {
        Box(modifier.fillMaxWidth().background(h.term, RoundedCornerShape(Radius.s))
            .then(if (wrap) Modifier else Modifier.horizontalScroll(rememberScrollState()))
            .padding(horizontal = Space.m, vertical = Space.gap)) {
            Text(text, color = h.termInk, style = MonoStyle, maxLines = maxLines, overflow = TextOverflow.Ellipsis)
        }
    }
}

@Composable
fun prompt(host: String?, cmd: String): AnnotatedString = buildAnnotatedString {
    withStyle(SpanStyle(color = LocalHub.current.series("--s3"))) { append("root@${host ?: "?"}$ ") }
    append(cmd)
}

@Composable
fun SectionTitle(title: String, sub: String? = null, modifier: Modifier = Modifier) = SectionHeader(title, sub, modifier)

@Composable
fun Panel(modifier: Modifier = Modifier, accent: Color? = null, onClick: (() -> Unit)? = null, content: @Composable () -> Unit) =
    SyndexCard(modifier, accent = accent, onClick = onClick, content = content)

@Composable
fun Kpi(label: String, value: String, note: String, alert: Boolean = false, modifier: Modifier = Modifier, onClick: (() -> Unit)? = null) {
    val h = LocalHub.current
    Panel(modifier, accent = if (alert) h.crit else null, onClick = onClick) {
        Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
        Text(value, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold, color = if (alert) h.crit else MaterialTheme.colorScheme.onSurface)
        Text(note, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
fun Empty(text: String) {
    Text(text, Modifier.fillMaxWidth().padding(vertical = Space.xl), style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = androidx.compose.ui.text.style.TextAlign.Center)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun Chips(options: List<Pair<String, String>>, selected: String, onSelect: (String) -> Unit) {
    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        options.forEach { (k, l) -> FilterChip(selected = selected == k, onClick = { onSelect(k) }, label = { Text(l) }) }
    }
}

/** Minimal markdown like the hub's md(): ``` blocks, `code`, **bold**, "- " bullets, # headings (bold). */
@Composable
fun Markdown(src: String, modifier: Modifier = Modifier) {
    val h = LocalHub.current
    val codeBg = MaterialTheme.colorScheme.surfaceContainerHigh
    Column(modifier, verticalArrangement = Arrangement.spacedBy(6.dp)) {
        src.split("```").forEachIndexed { i, part ->
            if (i % 2 == 1) Terminal(AnnotatedString(part.removePrefix("json").removePrefix("bash").removePrefix("sh").trim('\n')))
            else part.trim('\n').split(Regex("\n{2,}")).filter { it.isNotBlank() }.forEach { para ->
                SelectionContainer {
                    Text(inline(para.lines().joinToString("\n") { if (it.startsWith("- ") || it.startsWith("* ")) "•  " + it.drop(2) else if (Regex("^#{1,4} ").containsMatchIn(it)) "**" + it.trimStart('#').trim().replace("**", "") + "**" else it }, codeBg, h.dark),
                        style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
    }
}

private fun inline(s: String, codeBg: Color, dark: Boolean): AnnotatedString = buildAnnotatedString {
    var i = 0
    val re = Regex("`([^`\n]+)`|\\*\\*([^*\n]+)\\*\\*")
    for (m in re.findAll(s)) {
        append(s.substring(i, m.range.first))
        if (m.groupValues[1].isNotEmpty()) withStyle(SpanStyle(fontFamily = FontFamily.Monospace, background = codeBg, fontSize = 13.sp)) { append(m.groupValues[1]) }
        else withStyle(SpanStyle(fontWeight = FontWeight.SemiBold)) { append(m.groupValues[2]) }
        i = m.range.last + 1
    }
    append(s.substring(i))
}

/** Text prompt like the hub's ask(): returns the text (possibly empty), or null on cancel. */
@Composable
fun PromptDialog(title: String, body: String, placeholder: String, ok: String, needText: Boolean = false, onDone: (String?) -> Unit) {
    var t by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = { onDone(null) },
        title = { Text(title) },
        text = {
            Column {
                Text(body, style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(12.dp))
                OutlinedTextField(t, { t = it }, placeholder = { Text(placeholder) }, modifier = Modifier.fillMaxWidth(), minLines = 2)
            }
        },
        confirmButton = { TextButton(onClick = { onDone(t.trim()) }, enabled = !needText || t.isNotBlank()) { Text(ok) } },
        dismissButton = { TextButton(onClick = { onDone(null) }) { Text("Cancel") } },
    )
}

@Composable
fun MuteDialog(monitor: String, onDone: (Pair<Int, String>?) -> Unit) {
    var days by remember { mutableIntStateOf(1) }
    var reason by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = { onDone(null) },
        title = { Text("Mute $monitor") },
        text = {
            Column {
                Text("Its alerts are acknowledged automatically and no agent runs for it.", style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(10.dp))
                Chips(listOf("1" to "1 day", "7" to "7 days", "0" to "Forever"), days.toString()) { days = it.toInt() }
                OutlinedTextField(reason, { reason = it }, placeholder = { Text("Reason (optional)") }, modifier = Modifier.fillMaxWidth())
            }
        },
        confirmButton = { TextButton(onClick = { onDone(days to reason.trim()) }) { Text("Mute") } },
        dismissButton = { TextButton(onClick = { onDone(null) }) { Text("Cancel") } },
    )
}

@Composable
fun Clickable(onClick: () -> Unit, content: @Composable () -> Unit) = Box(Modifier.clickable(onClick = onClick)) { content() }
