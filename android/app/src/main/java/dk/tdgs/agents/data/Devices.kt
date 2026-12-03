package dk.tdgs.agents.data

import org.json.JSONObject

// Devices: the Scout's inventory (view=scout_devices, slug=<id> for one), as rendered by hub/static/devices.js.

/** Filter key -> label + note; the predicate is the database-computed flag of the same name ("all" = everything). */
val DEVICE_FILTERS = linkedMapOf(
    "all" to ("All" to "everything the Scout has seen"),
    "active" to ("Seen · 24 h" to "answered or showed up in the router's tables"),
    "new" to ("New · 7 d" to "first seen this week"),
    "changed" to ("Changed" to "open \"changed\" case in the Inbox"),
    "unidentified" to ("Unidentified" to "no vendor, name, OS or CMDB entry"),
    "unscanned" to ("Not scanned" to "waiting for a careful scan"),
    "quiet" to ("Quiet" to "not seen for the \"missing\" nights"),
)

val DEVICE_SOURCE = mapOf("sweep" to "nightly sweep", "arp" to "router ARP", "dhcp" to "DHCP lease", "wg" to "WireGuard", "scan" to "scan")

data class ScoutDevice(
    val id: String, val label: String, val hostname: String?, val cmdb: String?, val addr: String?, val addrs: List<String>,
    val mac: String?, val ident: String, val vendor: String?, val os: String?, val openPorts: Long?, val firstSeen: Long?,
    val lastSeen: Long?, val source: String?, val flags: Set<String>,
) {
    val wireguard get() = ident.startsWith("wg:")
    private val hay = listOfNotNull(label, hostname, cmdb, vendor, os, mac, ident, *addrs.toTypedArray()).joinToString(" ").lowercase()
    fun matches(filter: String, q: String) = (filter == "all" || filter in flags) && (q.isBlank() || q.trim().lowercase() in hay)
}

data class ScoutDevices(val devices: List<ScoutDevice>, val queue: Int) {
    fun count(filter: String) = devices.count { filter == "all" || filter in it.flags }
}

fun parseScoutDevices(o: JSONObject) = ScoutDevices(
    o.optJSONArray("devices").objs().map { d ->
        val f = d.optJSONObject("flags") ?: JSONObject()
        val cmdb = d.str("cmdb")
        ScoutDevice(
            d.optString("id"), cmdb ?: d.str("name") ?: d.str("hostname") ?: d.str("vendor") ?: d.str("addr") ?: d.optString("ident"),
            d.str("hostname"), cmdb, d.str("addr"), d.optJSONArray("addrs").strs(), d.str("mac"), d.optString("ident"), d.str("vendor"),
            d.str("os"), if (d.str("scanned_at") != null) d.long("open_ports") else null, parseTime(d.str("first_seen")),
            parseTime(d.str("last_seen")), d.str("source"), f.keys().asSequence().filter { f.optBoolean(it) }.toSet(),
        )
    },
    o.optInt("queue"),
)

data class DevicePort(val proto: String, val port: Int, val what: String, val extra: String?, val since: Long?, val goneAt: Long?)
data class DeviceAddr(val addr: String, val first: Long?, val last: Long?, val source: String?)
data class DeviceChange(val at: Long?, val field: String, val old: String?, val new: String?, val source: String?)
data class DeviceScan(val state: String, val reason: String, val mode: String, val at: Long?, val error: String?)
data class DeviceFinding(val kind: String, val status: String, val title: String, val at: Long?)

data class DeviceDetail(
    val title: String, val addr: String?, val mac: String?, val wgKey: String?, val vendor: String?, val name: String?, val hostname: String?,
    val os: String?, val osAccuracy: Int?, val entity: String?, val cmdbName: String?, val firstSeen: Long?, val lastSeen: Long?,
    val lastSource: String?, val scannedAt: Long?, val ports: List<DevicePort>, val addrs: List<DeviceAddr>,
    val findings: List<DeviceFinding>, val history: List<DeviceChange>, val scans: List<DeviceScan>,
) {
    val open get() = ports.filter { it.goneAt == null }
    val gone get() = ports.filter { it.goneAt != null }
}

fun parseDeviceDetail(o: JSONObject): DeviceDetail {
    val d = o.optJSONObject("device") ?: JSONObject()
    return DeviceDetail(
        title = d.str("cmdb_name") ?: d.str("name") ?: d.str("hostname") ?: d.str("vendor") ?: d.str("last_addr") ?: d.optString("ident", "Device"),
        addr = d.str("last_addr"), mac = d.str("mac"), wgKey = d.str("wg_key"), vendor = d.str("vendor"), name = d.str("name"),
        hostname = d.str("hostname"), os = d.str("os"), osAccuracy = if (d.has("os_accuracy") && !d.isNull("os_accuracy")) d.optInt("os_accuracy") else null,
        entity = d.str("entity"), cmdbName = d.str("cmdb_name"), firstSeen = parseTime(d.str("first_seen")), lastSeen = parseTime(d.str("last_seen")),
        lastSource = d.str("last_source"), scannedAt = parseTime(d.str("scanned_at")),
        ports = o.optJSONArray("services").objs().map { s ->
            DevicePort(s.optString("proto"), s.optInt("port"), listOfNotNull(s.str("service"), s.str("product"), s.str("version")).joinToString(" "),
                s.str("extra"), parseTime(s.str("first_seen")), parseTime(s.str("gone_at")))
        },
        addrs = o.optJSONArray("addrs").objs().map { DeviceAddr(it.optString("addr"), parseTime(it.str("first_seen")), parseTime(it.str("last_seen")), it.str("source")) },
        findings = o.optJSONArray("findings").objs().map { DeviceFinding(it.optString("kind"), it.optString("status"), it.optString("title"), parseTime(it.str("created_at"))) },
        history = o.optJSONArray("history").objs().map { DeviceChange(parseTime(it.str("at")), it.optString("field").replace('_', ' '), it.str("old"), it.str("new"), it.str("source")) },
        scans = o.optJSONArray("scans").objs().map {
            DeviceScan(it.optString("state"), it.optString("reason"), it.optString("mode"),
                parseTime(it.str("finished_at") ?: it.str("started_at") ?: it.str("queued_at")), it.str("error"))
        },
    )
}
