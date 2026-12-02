package dk.tdgs.status

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.delay
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter

private val zone = ZoneId.of("UTC")
private val fmt = DateTimeFormatter.ofPattern("d MMM, HH:mm")
private fun clock(ts: Long?) = ts?.let { fmt.format(Instant.ofEpochMilli(it).atZone(zone)) } ?: ""

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun StatusScreen(vm: StatusVm = viewModel()) {
    val st by vm.status.collectAsStateWithLifecycle()
    val err by vm.error.collectAsStateWithLifecycle()
    val busy by vm.busy.collectAsStateWithLifecycle()
    var q by rememberSaveable { mutableStateOf("") }
    var settings by remember { mutableStateOf(false) }
    val life = LocalLifecycleOwner.current
    LaunchedEffect(Unit) { life.repeatOnLifecycle(Lifecycle.State.RESUMED) { while (true) { vm.refresh().join(); delay(30_000) } } }
    if (settings) SettingsDialog(vm.prefs) { settings = false; vm.refresh() }

    Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background).statusBarsPadding()) {
        Row(Modifier.fillMaxWidth().padding(start = 18.dp, end = 6.dp, top = 8.dp, bottom = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            Image(painterResource(R.drawable.ic_brand), null, Modifier.size(26.dp))
            Spacer(Modifier.width(10.dp))
            Text("tdgs", fontWeight = FontWeight.Bold, fontSize = 17.sp)
            Text(".org", fontWeight = FontWeight.SemiBold, fontSize = 17.sp, color = LocalPal.current.muted)
            Spacer(Modifier.width(8.dp))
            Text("Status", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = LocalPal.current.brand,
                modifier = Modifier.clip(RoundedCornerShape(50)).background(LocalPal.current.brand.copy(alpha = .12f)).padding(horizontal = 9.dp, vertical = 2.dp))
            Spacer(Modifier.weight(1f))
            Text(if (err != null) "offline" else st?.generated?.let { "Updated " + DateTimeFormatter.ofPattern("HH:mm").format(Instant.ofEpochMilli(it).atZone(zone)) } ?: "",
                fontSize = 12.sp, color = if (err != null) LocalPal.current.bad else LocalPal.current.muted)
            IconButton({ settings = true }) { Icon(Icons.Outlined.Settings, "Settings", tint = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
        PullToRefreshBox(isRefreshing = busy && st != null, onRefresh = { vm.refresh() }, modifier = Modifier.fillMaxSize()) {
            val s = st
            LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp, 8.dp, 16.dp, 32.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                if (err != null) item { Banner("Can't reach ${vm.prefs.baseUrl}", "$err. status.example.net only answers on your home network or VPN.${if (s != null) " Showing the last snapshot." else ""}") }
                if (s == null) { if (err == null) item { Text("Loading…", color = LocalPal.current.muted, modifier = Modifier.padding(20.dp)) }; return@LazyColumn }
                item { Hero(s) }
                if (s.bad.isNotEmpty()) {
                    item { Section("Needs attention") }
                    items(s.bad, key = { "bad-" + it.key }) { Issue(it) }
                }
                if (s.incidents.isNotEmpty()) {
                    item { Section("Recent incidents") }
                    val inc = s.incidents.sortedWith(compareBy<Incident> { !it.open }.thenByDescending { it.startedAt ?: 0 })
                    items(inc, key = { "inc-" + it.id }) { IncidentCard(it, startOpen = it.open || it == inc.first()) }
                }
                item { Section("Core systems") }
                item { Chips(s.components.filter { it.infra }) }
                item {
                    val n = s.components.count { !it.infra }
                    Section("Services · $n")
                    OutlinedTextField(q, { q = it }, Modifier.fillMaxWidth(), singleLine = true, placeholder = { Text("Find a service") },
                        leadingIcon = { Icon(Icons.Outlined.Search, null) }, shape = RoundedCornerShape(12.dp))
                }
                val svc = s.components.filter { !it.infra && (q.isBlank() || (it.name + " " + (it.host ?: "")).contains(q.trim(), ignoreCase = true)) }
                item { ServicePanel(svc) }
                item { Text("Bars: last 30 days, one per day. Checked every 2 minutes; incidents written by the Syndex Status agent.",
                    fontSize = 12.sp, color = LocalPal.current.muted, modifier = Modifier.padding(horizontal = 4.dp)) }
            }
        }
    }
}

@Composable
private fun Section(t: String) = Text(t, fontWeight = FontWeight.SemiBold, fontSize = 15.sp, modifier = Modifier.padding(top = 6.dp, start = 2.dp, bottom = 2.dp))

@Composable
private fun Card(modifier: Modifier = Modifier, accent: Color? = null, content: @Composable () -> Unit) {
    val shape = RoundedCornerShape(18.dp)
    Box(modifier.fillMaxWidth().clip(shape).background(MaterialTheme.colorScheme.surfaceContainerLow)
        .border(1.dp, accent?.copy(alpha = .35f) ?: MaterialTheme.colorScheme.outlineVariant, shape)) { content() }
}

private fun overallColor(o: String, p: Pal) = when (o) { "ok" -> p.ok; "partial" -> p.warn; "major" -> p.bad; else -> p.muted }
private fun statusColor(s: String, p: Pal) = when (s) { "down" -> p.bad; "degraded" -> p.warn; else -> p.ok }

@Composable
private fun Hero(s: Status) {
    val p = LocalPal.current
    val c = overallColor(s.overall, p)
    val icon: ImageVector = when (s.overall) { "ok" -> Icons.Outlined.Check; "partial" -> Icons.Outlined.WarningAmber; else -> Icons.Outlined.ErrorOutline }
    Card(accent = c) {
        Row(Modifier.fillMaxWidth()) {
            Box(Modifier.width(5.dp).height(118.dp).background(c))
            Column(Modifier.padding(18.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(46.dp).clip(RoundedCornerShape(14.dp)).background(c.copy(alpha = .15f)), contentAlignment = Alignment.Center) {
                        Icon(icon, null, tint = c, modifier = Modifier.size(26.dp))
                    }
                    Spacer(Modifier.width(14.dp))
                    Column {
                        Text(s.headline, fontWeight = FontWeight.Bold, fontSize = 19.sp, lineHeight = 23.sp)
                        Text(s.summary, fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    }
                }
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(26.dp)) {
                    Stat("${s.components.size - s.bad.size}/${s.components.size}", "operational")
                    Stat(pct(s.components.mapNotNull { it.avg }.takeIf { it.isNotEmpty() }?.average()), "30-day uptime")
                }
            }
        }
    }
}

@Composable
private fun Stat(v: String, l: String) = Column {
    Text(v, fontWeight = FontWeight.Bold, fontSize = 18.sp)
    Text(l, fontSize = 11.sp, color = LocalPal.current.muted)
}

@Composable
private fun Banner(t: String, sub: String) {
    val p = LocalPal.current
    Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.bad.copy(alpha = .12f)).padding(14.dp)) {
        Column { Text(t, fontWeight = FontWeight.SemiBold); Text(sub, fontSize = 12.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant) }
    }
}

@Composable
private fun Dot(c: Color, halo: Boolean = false) = Box(Modifier.size(if (halo) 17.dp else 9.dp).clip(CircleShape)
    .background(if (halo) c.copy(alpha = .2f) else c), contentAlignment = Alignment.Center) { if (halo) Box(Modifier.size(9.dp).clip(CircleShape).background(c)) }

@Composable
private fun Issue(c: Component) {
    val p = LocalPal.current
    val col = statusColor(c.status, p)
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(col.copy(alpha = .12f)).padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
        Dot(col, halo = true); Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(c.name, fontWeight = FontWeight.SemiBold)
            Text((if (c.infra) "Core system" else c.host ?: "Service") + (c.since?.let { " · since " + clock(it) } ?: ""), fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text((if (c.status == "down") "Down" else "Slow") + (c.since?.let { " · " + ago(it) } ?: ""), color = col, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
    }
}

@Composable
private fun IncidentCard(i: Incident, startOpen: Boolean) {
    val p = LocalPal.current
    var open by rememberSaveable(i.id) { mutableStateOf(startOpen) }
    val col = if (!i.open) p.ok else if (i.impact == "major") p.bad else p.warn
    Card(Modifier.animateContentSize(), accent = if (i.open) col else null) {
        Column {
            Column(Modifier.fillMaxWidth().clickable { open = !open }.padding(16.dp)) {
                Row(verticalAlignment = Alignment.Top) {
                    Text(i.title, fontWeight = FontWeight.SemiBold, fontSize = 15.sp, modifier = Modifier.weight(1f))
                    Spacer(Modifier.width(8.dp))
                    Text(if (!i.open) "Resolved" else if (i.impact == "major") "Major" else "Partial", color = col, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.clip(RoundedCornerShape(50)).background(col.copy(alpha = .14f)).padding(horizontal = 9.dp, vertical = 2.dp))
                    Icon(if (open) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore, null, tint = p.muted)
                }
                Text("${clock(i.startedAt)} · ${if (i.open) "ongoing " else "lasted "}${lasted(i.startedAt, i.resolvedAt)}", fontSize = 12.sp, color = p.muted)
            }
            if (open) Column(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp)) {
                Text("Affected: " + i.components.joinToString(", "), fontSize = 12.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(12.dp))
                val steps = listOf("investigating", "identified", "resolved"); val at = steps.indexOf(i.state)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    steps.forEachIndexed { k, s ->
                        Column(Modifier.weight(1f)) {
                            Box(Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(4.dp)).background(if (k <= at) p.brand else p.none))
                            Text(s.replaceFirstChar { it.uppercase() }, fontSize = 11.sp, color = if (k <= at) MaterialTheme.colorScheme.onSurfaceVariant else p.muted,
                                modifier = Modifier.padding(top = 4.dp))
                        }
                    }
                }
                Spacer(Modifier.height(14.dp))
                i.updates.forEachIndexed { k, u ->
                    Row {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Box(Modifier.padding(top = 5.dp).size(10.dp).clip(CircleShape).background(if (k == 0) p.brand else p.muted))
                            if (k < i.updates.lastIndex) Box(Modifier.width(2.dp).height(44.dp).background(MaterialTheme.colorScheme.outlineVariant))
                        }
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.padding(bottom = 10.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(u.state.replaceFirstChar { it.uppercase() }, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                                Spacer(Modifier.width(6.dp)); Text(clock(u.at), fontSize = 11.5.sp, color = p.muted)
                            }
                            Text(u.text, fontSize = 13.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun Chips(list: List<Component>) {
    val p = LocalPal.current
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        list.chunked(2).forEach { pair ->
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                pair.forEach { c ->
                    Row(Modifier.weight(1f).clip(RoundedCornerShape(13.dp)).background(MaterialTheme.colorScheme.surfaceContainerLow)
                        .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(13.dp)).padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                        Dot(statusColor(c.status, p)); Spacer(Modifier.width(9.dp))
                        Text(c.name, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                        Text(if (c.bad) (if (c.status == "down") "Down" else "Slow") else pct(c.avg), fontSize = 11.5.sp,
                            color = if (c.bad) statusColor(c.status, p) else p.muted)
                    }
                }
                if (pair.size == 1) Spacer(Modifier.weight(1f))
            }
        }
    }
}

@Composable
private fun ServicePanel(list: List<Component>) {
    Card {
        Column {
            if (list.isEmpty()) Text("No service matches.", color = LocalPal.current.muted, modifier = Modifier.padding(20.dp))
            list.forEachIndexed { k, c ->
                ServiceRow(c)
                if (k < list.lastIndex) Box(Modifier.fillMaxWidth().height(1.dp).background(MaterialTheme.colorScheme.outlineVariant))
            }
        }
    }
}

@Composable
private fun ServiceRow(c: Component) {
    val p = LocalPal.current
    val uri = LocalUriHandler.current
    Column(Modifier.fillMaxWidth().clickable(enabled = c.host != null) { c.host?.let { uri.openUri("https://$it") } }.padding(horizontal = 16.dp, vertical = 11.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Dot(statusColor(c.status, p)); Spacer(Modifier.width(10.dp))
            Text(c.name, fontWeight = FontWeight.Medium, fontSize = 14.sp, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(if (c.bad) (if (c.status == "down") "Down" else "Slow") else pct(c.avg), fontSize = 12.sp,
                color = if (c.bad) statusColor(c.status, p) else p.muted, fontWeight = if (c.bad) FontWeight.SemiBold else FontWeight.Normal)
        }
        Spacer(Modifier.height(7.dp))
        Strip(c.uptime)
    }
}

@Composable
private fun Strip(days: List<Day>) {
    val p = LocalPal.current
    val by = days.associate { it.date to it.pct }
    val today = LocalDate.now(zone)
    val cells = (29 downTo 0).map { by[today.minusDays(it.toLong()).toString()] }
    Canvas(Modifier.fillMaxWidth().padding(start = 19.dp).height(6.dp)) {
        val gap = 2.dp.toPx(); val w = (size.width - gap * 29) / 30
        cells.forEachIndexed { k, v ->
            val col = when { v == null -> p.none; v >= 99.5 -> p.ok.copy(alpha = .8f); v >= 95 -> p.warn; else -> p.bad }
            drawRoundRect(col, Offset(k * (w + gap), 0f), Size(w, size.height), CornerRadius(2.dp.toPx()))
        }
    }
}

@Composable
private fun SettingsDialog(p: Prefs, onDone: () -> Unit) {
    var url by remember { mutableStateOf(p.baseUrl) }
    var notify by remember { mutableStateOf(p.notify) }
    AlertDialog(onDismissRequest = onDone, title = { Text("Settings") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                OutlinedTextField(url, { url = it }, label = { Text("Status page address") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Incident notifications")
                        Text("When an incident opens, its cause is found, or it is resolved (checked every 15 min)", fontSize = 12.sp, color = LocalPal.current.muted)
                    }
                    Switch(notify, { notify = it })
                }
            }
        },
        confirmButton = { TextButton({ p.baseUrl = url; p.notify = notify; onDone() }) { Text("Save") } },
        dismissButton = { TextButton(onDone) { Text("Cancel") } })
}
