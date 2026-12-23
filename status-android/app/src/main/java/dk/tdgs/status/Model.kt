package dk.tdgs.status

import org.json.JSONArray
import org.json.JSONObject
import java.time.OffsetDateTime

/* The public status API (GET <base>/api/status, sql/status.sql lab_status_view in the agents repo). Parsed by hand. */

data class Day(val date: String, val pct: Double?)
data class Component(val group: String, val key: String, val name: String, val host: String?, val status: String, val since: Long?, val uptime: List<Day>) {
    val bad get() = status == "down" || status == "degraded"
    val infra get() = group == "Infrastructure"
    val avg: Double? get() = uptime.mapNotNull { it.pct }.takeIf { it.isNotEmpty() }?.average()
}
data class Update(val at: Long?, val state: String, val text: String)
data class Incident(val id: Long, val title: String, val impact: String, val state: String, val components: List<String>,
                    val startedAt: Long?, val resolvedAt: Long?, val updates: List<Update>) {
    val open get() = state != "resolved"
}
data class Status(val generated: Long?, val overall: String, val components: List<Component>, val incidents: List<Incident>) {
    val bad get() = components.filter { it.bad }
    val headline get() = when (overall) {
        "ok" -> "All systems operational"
        "partial" -> if (bad.size == 1) "${bad[0].name} is having trouble" else "Some services are having trouble"
        "major" -> "Major outage in progress"
        else -> "Status unknown"
    }
    val summary get() = if (overall == "ok") "Everything is up and answering normally."
        else "${bad.size} of ${components.size} affected: ${bad.take(4).joinToString(", ") { it.name }}${if (bad.size > 4) " and ${bad.size - 4} more" else ""}"

    companion object {
        fun parse(o: JSONObject) = Status(
            generated = time(o.optString("generated")),
            overall = o.optString("overall", "unknown"),
            components = o.optJSONArray("components").objs().map { c ->
                Component(c.optString("group"), c.optString("key"), c.optString("name"), c.str("host"), c.optString("status"), time(c.str("since")),
                    c.optJSONArray("uptime").objs().map { Day(it.optString("d"), if (it.isNull("pct")) null else it.optDouble("pct")) })
            },
            incidents = o.optJSONArray("incidents").objs().map { i ->
                Incident(i.optLong("id"), i.optString("title"), i.optString("impact"), i.optString("state"),
                    i.optJSONArray("components").strings(), time(i.str("started_at")), time(i.str("resolved_at")),
                    i.optJSONArray("updates").objs().map { Update(time(it.str("at")), it.optString("state"), it.optString("text")) })
            },
        )
    }
}

fun time(s: String?): Long? = try { s?.takeIf { it.isNotBlank() }?.let { OffsetDateTime.parse(it).toInstant().toEpochMilli() } } catch (e: Exception) { null }
private fun JSONObject.str(k: String): String? = if (isNull(k)) null else optString(k).takeIf { it.isNotBlank() }
private fun JSONArray?.objs(): List<JSONObject> = if (this == null) emptyList() else (0 until length()).mapNotNull { optJSONObject(it) }
private fun JSONArray?.strings(): List<String> = if (this == null) emptyList() else (0 until length()).map { optString(it) }

/** A notification-worthy change in the posted incidents. */
data class Change(val incident: Incident, val kind: String)   // opened | identified | resolved

/** Compare incident states with the last poll (id -> state). Null [before] = first run: remember, notify nothing. Pure, unit-tested. */
fun changes(now: Status, before: Map<Long, String>?): List<Change> {
    if (before == null) return emptyList()
    return now.incidents.mapNotNull { i ->
        val was = before[i.id]
        when {
            was == null && i.open -> Change(i, "opened")
            was == null -> null                               // resolved before we ever saw it open
            was != i.state && i.state == "identified" -> Change(i, "identified")
            was != i.state && i.state == "resolved" -> Change(i, "resolved")
            else -> null
        }
    }
}

fun ago(ts: Long?, now: Long = System.currentTimeMillis()): String {
    if (ts == null) return ""
    val m = ((now - ts) / 60000).coerceAtLeast(0)
    return when { m < 1 -> "just now"; m < 60 -> "$m min"; m < 2880 -> "${(m + 30) / 60} h"; else -> "${m / 1440} days" }
}

fun lasted(from: Long?, to: Long?, now: Long = System.currentTimeMillis()): String {
    if (from == null) return ""
    val m = (((to ?: now) - from) / 60000).coerceAtLeast(1)
    return when { m < 60 -> "$m min"; m < 1440 -> "${m / 60} h ${m % 60} min"; else -> "${m / 1440} d ${m % 1440 / 60} h" }
}

fun pct(a: Double?) = when { a == null -> "—"; a >= 99.995 -> "100%"; else -> String.format(java.util.Locale.ROOT, "%.2f%%", a) }

/** The title of an incident notification: what happened to which service. */
fun changeTitle(c: Change): String = when (c.kind) {
    "opened" -> c.incident.title
    "identified" -> "Cause found: ${c.incident.title}"
    else -> when (c.incident.components.size) {
        0 -> "Resolved: ${c.incident.title}"
        1 -> "${c.incident.components[0]} is back"
        2 -> c.incident.components.joinToString(" and ") + " are back"
        else -> "${c.incident.components[0]} and ${c.incident.components.size - 1} more are back"
    }
}
