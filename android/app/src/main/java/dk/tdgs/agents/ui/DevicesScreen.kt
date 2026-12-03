package dk.tdgs.agents.ui

import androidx.compose.foundation.background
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.DevicesOther
import androidx.compose.material.icons.outlined.SettingsEthernet
import androidx.compose.material.icons.outlined.OpenInNew
import androidx.compose.material.icons.outlined.Router
import androidx.compose.material.icons.outlined.SearchOff
import androidx.compose.material.icons.outlined.VpnKey
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dk.tdgs.agents.data.DEVICE_FILTERS
import dk.tdgs.agents.data.DEVICE_SOURCE
import dk.tdgs.agents.data.ScoutDevice
import dk.tdgs.agents.data.ago
import dk.tdgs.agents.data.num
import dk.tdgs.agents.data.parseDeviceDetail
import dk.tdgs.agents.data.parseScoutDevices
import dk.tdgs.agents.data.short

// Devices (hub/static/devices.js): the Scout's inventory with the database-computed filters, search and a detail sheet.

@Composable
fun DevicesScreen(vm: AppVm, modifier: Modifier = Modifier) {
    var rev by remember { mutableIntStateOf(0) }
    val r = parLoad("scout_devices", rev + vm.acted.intValue) { parseScoutDevices(vm.parView("scout_devices")) }
    var filter by rememberSaveable { mutableStateOf("all") }
    var query by rememberSaveable { mutableStateOf("") }
    var limit by remember { mutableIntStateOf(150) }
    var open by rememberSaveable { mutableStateOf<String?>(null) }
    val d = r.data

    RefreshList(modifier, refreshing = r.loading, onRefresh = { rev++ }, empty = d == null, error = r.error) {
        if (d == null) return@RefreshList
        item(key = "tiles") {
            ParTiles(DEVICE_FILTERS.filterKeys { it != "all" && (it != "changed" || d.count("changed") > 0) }.map { (k, v) ->
                val n = d.count(k).toLong()
                ParTile(v.first, num(n), v.second, alert = k == "unidentified" && n > 0) { filter = k; limit = 150 }
            })
        }
        item(key = "q") { ParSearch(query, { query = it; limit = 150 }, "name, address, MAC, vendor, OS…") }
        item(key = "chips") { ParChips(DEVICE_FILTERS.map { (k, v) -> Triple(k, v.first, d.count(k).toLong()) }, filter) { filter = it; limit = 150 } }
        val rows = d.devices.filter { it.matches(filter, query) }
        item(key = "count") {
            Text("${num(rows.size.toLong())} of ${num(d.devices.size.toLong())}" + if (d.queue > 0) " · ${d.queue} scan${if (d.queue > 1) "s" else ""} queued" else "",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (rows.isEmpty()) item(key = "none") {
            EmptyState(Icons.Outlined.SearchOff, if (d.devices.isEmpty()) "No devices yet" else "No device matches",
                if (d.devices.isEmpty()) "The router watch fills this list within minutes." else "Try another filter or search.")
        }
        items(rows.take(limit), key = { "d" + it.id }) { x -> DeviceCard(x) { open = x.id } }
        if (rows.size > limit) item(key = "more") { OutlinedButton(onClick = { limit += 300 }, modifier = Modifier.fillMaxWidth()) { Text("Show more (${rows.size - limit} left)") } }
    }
    open?.let { id -> DeviceSheet(vm, id, onClose = { open = null }) }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DeviceCard(x: ScoutDevice, onClick: () -> Unit) {
    val h = LocalHub.current
    val tint = when {
        "changed" in x.flags -> h.crit
        "new" in x.flags -> h.series("--s1")
        x.cmdb != null -> h.series("--s3")
        else -> h.neutral
    }
    SyndexCard(onClick = onClick, padding = Space.m, accent = if ("changed" in x.flags) h.crit else null) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconTile(if (x.wireguard) Icons.Outlined.VpnKey else if (x.cmdb != null) Icons.Outlined.SettingsEthernet else Icons.Outlined.DevicesOther, tint, 36.dp)
            Spacer(Modifier.width(Space.m))
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(x.label, Modifier.weight(1f, fill = false), style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    if ("active" in x.flags) { Spacer(Modifier.width(Space.s)); HaloDot(h.good, 5.dp) }
                }
                Text(listOfNotNull(x.addr ?: "-", if (x.addrs.size > 1) "+${x.addrs.size - 1}" else null, x.mac ?: if (x.wireguard) "WireGuard peer" else null).joinToString(" · "),
                    style = MonoStyle, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Spacer(Modifier.width(Space.s))
            Column(horizontalAlignment = Alignment.End) {
                Text(ago(x.lastSeen), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (x.openPorts != null) Text("${num(x.openPorts)} port${if (x.openPorts == 1L) "" else "s"}", style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        val sub = listOfNotNull(x.vendor?.let { short(it, 40) }, x.os?.let { short(it, 40) }, x.hostname?.takeIf { x.cmdb != null && it != x.cmdb }).joinToString(" · ")
        if (sub.isNotBlank()) Text(sub, Modifier.padding(top = Space.s), style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
        val tags = listOfNotNull("new".takeIf { it in x.flags }, "changed".takeIf { it in x.flags }, "quiet".takeIf { it in x.flags },
            "not scanned".takeIf { "unscanned" in x.flags }, "not in CMDB".takeIf { x.cmdb == null })
        if (tags.isNotEmpty()) FlowRow(Modifier.padding(top = Space.s), horizontalArrangement = Arrangement.spacedBy(Space.xs)) {
            tags.forEach { t -> Pill(t, if (t == "changed") h.crit else if (t == "new") h.series("--s1") else MaterialTheme.colorScheme.onSurfaceVariant) }
        }
    }
}

@Composable
private fun DeviceSheet(vm: AppVm, id: String, onClose: () -> Unit) {
    var rev by remember { mutableIntStateOf(0) }
    val r = parLoad(id, rev) { parseDeviceDetail(vm.parView("scout_devices", id)) }
    ParSheet(onClose) {
        val d = r.data
        if (d == null) {
            item { if (r.error != null) ErrorState(r.error) { rev++ } else SkeletonList(3) }
            return@ParSheet
        }
        item(key = "t") {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconTile(if (d.wgKey != null) Icons.Outlined.VpnKey else Icons.Outlined.Router, LocalHub.current.series("--s1"), 40.dp)
                Spacer(Modifier.width(Space.m))
                Column(Modifier.weight(1f)) {
                    Text(d.title, style = MaterialTheme.typography.titleLarge)
                    Text(d.addr ?: "-", style = MonoStyle, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        item(key = "kv") {
            SyndexCard {
                ParKv(if (d.wgKey != null) "WireGuard key" else "MAC", d.mac ?: d.wgKey?.let { "$it…" } ?: "-", mono = true)
                ParKv("Vendor", d.vendor ?: "-")
                ParKv("Name", listOfNotNull(d.name, d.hostname).joinToString(" · ").ifBlank { "-" })
                ParKv("OS", d.os?.let { it + (d.osAccuracy?.let { a -> " ($a%)" } ?: "") } ?: "-")
                ParKv("Seen", "${parClock(d.firstSeen)} → ${parClock(d.lastSeen)}" + (d.lastSource?.let { " · ${DEVICE_SOURCE[it] ?: it}" } ?: ""))
                ParKv("Last scan", d.scannedAt?.let(::parClock) ?: "not scanned yet")
                if (d.entity != null) TextButton(onClick = { onClose(); vm.go(Screen.Ci(d.entity, d.cmdbName ?: "")) }) {
                    Icon(Icons.Outlined.OpenInNew, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.xs)); Text("Open ${d.cmdbName ?: d.entity} in the CMDB")
                } else ParKv("CMDB", "not in the CMDB")
            }
        }
        item(key = "ports") {
            SyndexCard {
                Overline("Open ports · ${d.open.size}")
                if (d.open.isEmpty()) Text(if (d.scannedAt != null) "None among the ports the Scout checks." else "Not scanned yet.",
                    Modifier.padding(top = Space.s), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                d.open.forEach { p ->
                    Row(Modifier.fillMaxWidth().padding(top = Space.s), verticalAlignment = Alignment.CenterVertically) {
                        Text("${p.proto}/${p.port}", Modifier.width(84.dp), style = MonoStyle)
                        Column(Modifier.weight(1f)) {
                            Text(p.what.ifBlank { "unknown" }, style = MaterialTheme.typography.bodyMedium)
                            if (!p.extra.isNullOrBlank()) Text(p.extra, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Text(ago(p.since), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                if (d.gone.isNotEmpty()) Text("Closed since: " + d.gone.joinToString(", ") { "${it.proto}/${it.port} ${it.what} (${ago(it.goneAt)})" },
                    Modifier.padding(top = Space.s), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        if (d.addrs.isNotEmpty()) item(key = "addrs") {
            SyndexCard {
                Overline("Addresses")
                d.addrs.forEach { a ->
                    Row(Modifier.fillMaxWidth().padding(top = Space.s), verticalAlignment = Alignment.CenterVertically) {
                        Text(a.addr, Modifier.weight(1f), style = MonoStyle)
                        Text("${ago(a.first)} → ${ago(a.last)}" + (a.source?.let { " · ${DEVICE_SOURCE[it] ?: it}" } ?: ""),
                            style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
        if (d.findings.isNotEmpty()) item(key = "find") {
            SyndexCard {
                Overline("Inbox cases")
                d.findings.forEach { f ->
                    Row(Modifier.padding(top = Space.s), verticalAlignment = Alignment.CenterVertically) {
                        Tag("${f.kind} · ${f.status}"); Spacer(Modifier.width(Space.s))
                        Text(short(f.title, 90), Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
                        Text(ago(f.at), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
        item(key = "hist") {
            SyndexCard {
                Overline("History")
                if (d.history.isEmpty()) Text("Nothing yet.", Modifier.padding(top = Space.s), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                d.history.forEach { o ->
                    Row(Modifier.fillMaxWidth().padding(top = Space.s)) {
                        Box(Modifier.padding(top = 6.dp).size(6.dp).background(MaterialTheme.colorScheme.primary, RoundedCornerShape(50)))
                        Spacer(Modifier.width(Space.m))
                        Column(Modifier.weight(1f)) {
                            Text(o.field.replaceFirstChar { it.uppercase() }, style = MaterialTheme.typography.labelLarge)
                            Text((o.old?.let { "$it → " } ?: "") + (o.new ?: ""), style = MaterialTheme.typography.bodySmall)
                        }
                        Text("${ago(o.at)}\n${o.source?.let { DEVICE_SOURCE[it] ?: it } ?: ""}", style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
        item(key = "scans") {
            SyndexCard {
                Overline("Scans")
                if (d.scans.isEmpty()) Text("None yet.", Modifier.padding(top = Space.s), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                d.scans.forEach { s ->
                    Row(Modifier.fillMaxWidth().padding(top = Space.s), verticalAlignment = Alignment.CenterVertically) {
                        Pill(s.state, if (s.state == "error") LocalHub.current.crit else if (s.state == "done") LocalHub.current.good else MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.width(Space.s))
                        Text("${s.reason} · ${s.mode}", Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
                        Text(ago(s.at), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    if (!s.error.isNullOrBlank()) Text(short(s.error, 160), style = MaterialTheme.typography.bodySmall, color = LocalHub.current.crit)
                }
            }
        }
    }
}
