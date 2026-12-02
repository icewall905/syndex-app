package dk.tdgs.agents.data

import org.json.JSONObject

// Ports of the Syndex CMDB web app vocabulary (hub/static/cmdb.js), so the app and the page agree.

data class CiTypeInfo(val label: String, val plural: String, val series: String)

val CI_TYPES = linkedMapOf(
    "server" to CiTypeInfo("Server", "Servers", "--s1"),
    "guest" to CiTypeInfo("VM / LXC", "VMs & LXCs", "--s7"),
    "service" to CiTypeInfo("Service", "Services", "--s3"),
    "compose" to CiTypeInfo("Compose project", "Compose", "--s5"),
    "route" to CiTypeInfo("Proxy route", "Routes", "--s2"),
    "datastore" to CiTypeInfo("Datastore", "Datastores", "--s4"),
    "backup" to CiTypeInfo("Backup", "Backups", "--s4"),
    "cluster" to CiTypeInfo("Cluster", "Clusters", "--neutral"),
    "group" to CiTypeInfo("Group", "Groups", "--neutral"),
)
private val UNKNOWN_TYPE = CiTypeInfo("Unknown", "Unknown", "--neutral")
fun ciTypeInfo(t: String) = CI_TYPES[t] ?: UNKNOWN_TYPE

data class RelKind(val label: String, val down: String, val series: String)

val REL_KINDS = linkedMapOf(
    "hosted_on" to RelKind("Hosted on", "Hosts", "--s1"),
    "runs_on" to RelKind("Runs on", "Runs", "--s3"),
    "resolves_to" to RelKind("Same machine as", "Same machine as", "--s7"),
    "uses_storage" to RelKind("Uses storage", "Stores", "--s4"),
    "exposed_by" to RelKind("Exposed by", "Exposes", "--s2"),
    "member_of" to RelKind("Member of", "Contains", "--neutral"),
    "depends_on" to RelKind("Depends on", "Needed by", "--s8"),
    "reachable_via" to RelKind("Reachable via", "Gateway for", "--s5"),
)
fun relKind(k: String) = REL_KINDS[k] ?: k.ifBlank { "relation" }.let { RelKind(it, it, "--neutral") }

val SEV_ORDER = listOf("confirmed_down", "expected_impact", "degraded", "unknown", "not_running")
val SEV_LABEL = mapOf(
    "confirmed_down" to "Confirmed down", "expected_impact" to "Expected impact", "degraded" to "Degraded / at risk",
    "unknown" to "Unknown", "not_running" to "Already stopped",
)

fun ciType(k: String): String = when {
    k.startsWith("server:") -> "server"
    k.startsWith("service:") -> "service"
    k.startsWith("guest:") -> "guest"
    k.startsWith("group:compose:") -> "compose"
    k.startsWith("group:cluster:") -> "cluster"
    k.startsWith("group:route:") -> "route"
    k.startsWith("group:datastore:") -> "datastore"
    k.startsWith("group:backup:") -> "backup"
    k.startsWith("group:") -> "group"
    else -> "unknown"
}

/** Items the hub can edit, run health checks on and send the discovery agent to. */
fun ciEditable(k: String) = Regex("^(server|service|guest):").containsMatchIn(k)

fun ciAddr(k: String): String = when (ciType(k)) {
    "server" -> k.removePrefix("server:")
    "service", "guest" -> k.split(':').getOrElse(1) { "" }
    else -> ""
}

fun ciFallbackName(k: String): String {
    val p = k.split(':')
    return when (ciType(k)) {
        "server" -> k.removePrefix("server:")
        "service" -> p.drop(2).joinToString(":")
        "guest" -> "guest " + p.getOrElse(2) { "" }
        "compose", "route", "datastore", "backup" -> p.drop(3).joinToString(":")
        "cluster" -> p.drop(2).joinToString(":")
        else -> k
    }
}

/** up | down | stale (check older than 15 min) | unchecked — like cmHealth(). */
fun healthState(status: String?, checkedAt: String?, now: Long = System.currentTimeMillis(), staleMin: Int = 15): String {
    if (status.isNullOrBlank()) return "unchecked"
    val at = parseTime(checkedAt)
    return if (at != null && now - at > staleMin.coerceAtLeast(15) * 60_000L) "stale" else status   // stale_min: typed checks with a long interval
}
val HEALTH_LABEL = mapOf("up" to "Up", "down" to "Down", "degraded" to "Degraded", "error" to "Check broken", "asleep" to "Asleep (Sablier)", "ignored" to "Ignored", "suspended" to "Monitoring suspended", "stale" to "Check stale", "unchecked" to "No check")
val FRESH_LABEL = mapOf("fresh" to "Fresh", "ageing" to "Ageing", "stale" to "Stale", "missing" to "No evidence")

/** Verified and seen within 26 h, as a share of current relationships (overview KPI). */
fun confidencePct(edges: JSONObject?): Int {
    val total = edges?.optInt("total") ?: 0
    return if (total == 0) 0 else Math.round(100.0 * edges!!.optInt("verified_fresh") / total).toInt()
}

fun needsReview(summary: JSONObject?): Int {
    val e = summary?.optJSONObject("edges"); val g = summary?.optJSONObject("gaps")
    return (g?.optInt("open") ?: 0) + (e?.optInt("proposed") ?: 0) + (e?.optInt("unverified") ?: 0)
}

/** Proposed or not yet verified: the relationship can be approved or rejected. */
fun relPending(e: JSONObject) = e.optString("state") == "proposed" || e.optString("confidence", "verified") != "verified"

private fun JSONObject.s(k: String) = if (isNull(k)) "" else optString(k)

/** One line for a CI history entry, like cmDescribe(). */
fun describeHistory(x: JSONObject): String {
    val ev = x.optJSONObject("evidence") ?: JSONObject()
    return when (val kind = x.s("kind")) {
        "edit" -> "Details edited" + if (ev.length() > 0) ": " + ev.keys().asSequence().joinToString(", ") else ""
        "health" -> "Health changed to " + ev.s("status").ifBlank { "?" }
        "gap" -> "Gap ${ev.s("change")}: ${ev.s("reason")}" + ev.s("note").takeIf { it.isNotBlank() }?.let { " — $it" }.orEmpty()
        "discovery" -> ev.s("note").ifBlank {
            if (x.has("count") && !x.isNull("count")) "${x.optInt("count")} observations from ${ev.s("target").ifBlank { "?" }}" else "Discovery ran"
        }
        "relation" -> when {
            ev.s("child").isNotBlank() -> "${ev.s("change")}: ${ciFallbackName(ev.s("child"))} ${relKind(ev.s("relation")).label.lowercase()} this"
            ev.s("from").isNotBlank() -> listOfNotNull("Moved", ev.s("kind").takeIf(String::isNotBlank)?.let { relKind(it).label.lowercase() },
                "${ciFallbackName(ev.s("from"))} → ${ciFallbackName(ev.s("to"))}").joinToString(" ")
            else -> "${ev.s("change").ifBlank { "changed" }}: ${relKind(ev.s("kind")).label.lowercase()} ${ciFallbackName(ev.s("parent"))}" +
                ev.s("source").takeIf { it.isNotBlank() }?.let { " ($it)" }.orEmpty()
        }
        else -> kind
    }
}

private val LAB_ADDRESS = Regex("""\b(?:198\.51\.100|192\.0\.2)\.\d{1,3}\b""")
fun isLabAddress(s: String) = LAB_ADDRESS.matches(s.trim())
fun findLabAddress(s: String) = LAB_ADDRESS.find(s)?.value
