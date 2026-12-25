package dk.tdgs.agents.notify

import dk.tdgs.agents.data.Approval
import dk.tdgs.agents.data.Attention
import dk.tdgs.agents.data.HealthClosed
import dk.tdgs.agents.data.Notice
import dk.tdgs.agents.data.cmdbDecisions
import dk.tdgs.agents.data.describe
import dk.tdgs.agents.data.planText
import dk.tdgs.agents.data.short

// What a notification says and when it may sound. Pure, so it is unit-tested; Notifier.kt draws it.

/** With a hub that does not say when to announce an outage (Notice.hold): no sound until it has lasted this long. */
const val HOLD_MS = 10 * 60_000L

/** What the phone knows about an open health incident it has announced. */
data class HealthNote(val alerted: Boolean, val escalatedAt: Long?, val text: Int)

/** update = redraw it only if it is still in the shade: a dismissed notification stays dismissed. */
data class HealthPost(val item: Attention, val sound: Boolean, val update: Boolean)
data class HealthPlan(val posts: List<HealthPost>, val recovered: List<HealthClosed>, val notes: Map<String, HealthNote>)

fun healthPlan(inbox: List<Attention>, closed: List<HealthClosed>, notes: Map<String, HealthNote>, seen: List<String>?, now: Long): HealthPlan {
    val posts = mutableListOf<HealthPost>()
    val next = LinkedHashMap<String, HealthNote>()
    val open = inbox.filter { it.slug == "health" }
    for (x in open) {
        val text = noticeOf(x, "Health").let { it.title + "\n" + it.full }.hashCode()
        val old = notes[x.ref]
        // first poll after sign-in, or announced by an older app version: remember it, say nothing
        if (old == null && (seen == null || x.key in seen)) { next[x.ref] = HealthNote(true, x.escalatedAt, text); continue }
        // most outages recover before the hub lifts its hold; when it does, one notification tells the result too
        if (old == null && x.notice?.hold == true) continue
        val escalated = x.escalatedAt != null && x.escalatedAt != old?.escalatedAt
        val due = x.notice?.critical == true || x.notice?.hold == false || now - (x.at ?: 0) >= HOLD_MS
        val sound = escalated || (due && old?.alerted != true)
        if (old == null || sound || old.text != text) posts += HealthPost(x, sound, update = old != null && !sound)
        next[x.ref] = HealthNote(sound || old?.alerted == true, x.escalatedAt, text)
    }
    val openRefs = open.map { it.ref }.toSet()
    return HealthPlan(posts, closed.filter { it.recovered && it.ref in notes && it.ref !in openRefs }, next)
}

fun encodeNotes(notes: Map<String, HealthNote>) = notes.entries.joinToString("\n") { (ref, n) -> "$ref ${n.alerted} ${n.escalatedAt ?: "-"} ${n.text}" }
fun decodeNotes(s: String): Map<String, HealthNote> = s.lines().mapNotNull { line ->
    val f = line.split(' ')
    if (f.size == 4) f[0] to HealthNote(f[1] == "true", f[2].toLongOrNull(), f[3].toIntOrNull() ?: 0) else null
}.toMap()

/** The hub's words, or the app's own when the hub is older or the item has none (a failed run). */
fun noticeOf(x: Attention, agentName: String): Notice = x.notice ?: describe(x).let { d ->
    Notice(if (x.slug == "health") short(x.title, 60) else "$agentName: ${short(x.title, 60)}", short(d.need, 300), next = d.suggestion?.let { short(it, 200) })
}

/** "photos: app not answering (502)" closed after 8 minutes -> "photos recovered" / "App not answering (502) · lasted 8 min". */
fun recoveredNotice(c: HealthClosed): Notice {
    val title = c.notice?.title ?: "Health check"
    val lasted = "lasted " + when { c.minutes < 60 -> "${c.minutes} min"; c.minutes < 1440 -> "${c.minutes / 60} h ${c.minutes % 60} min"; else -> "${c.minutes / 1440} d ${c.minutes % 1440 / 60} h" }
    val what = title.substringAfter(": ", "")
    return if (what.isEmpty()) Notice("Recovered: $title", lasted.replaceFirstChar(Char::uppercase), cause = c.notice?.cause)
        else Notice("${title.substringBefore(": ")} recovered", what.replaceFirstChar(Char::uppercase) + " · $lasted", cause = c.notice?.cause)
}

/** Several new items in one poll are one notification. */
fun digestNotice(items: List<Notice>, slugs: Set<String>, kinds: Set<String?>, findings: Int): Notice = Notice(
    when {
        kinds == setOf("scout_missing") -> "$findings devices went quiet"
        slugs == setOf("scout") -> "$findings network changes"
        slugs == setOf("wazuh") -> "$findings security findings"
        else -> "$findings new Inbox items"
    }, items.take(3).joinToString(" · ") { short(it.title, 40) })

private val RELATION = Regex("^(Approve|Reject)(?: \\(keep\\))? (\\w+) (\\S+) → (\\S+)$")
private val GAP = Regex("^Re-discover gap \\d+ \\((\\w+)\\)$")
private val VERBS = mapOf("runs_on" to "runs on", "hosted_on" to "is hosted on", "depends_on" to "depends on", "exposed_by" to "is exposed by",
    "resolves_to" to "is", "backed_up_by" to "is backed up by")

/** A CMDB key as people read it: service:192.0.2.5:web -> web, guest:192.0.2.7:101 -> guest 101 on 192.0.2.7. */
private fun ciName(key: String): String {
    val p = key.split(":")
    return if (p[0] == "guest" && p.size == 3) "guest ${p[2]} on ${p[1]}" else p.last()
}

private fun decision(label: String): String {
    RELATION.find(label)?.destructured?.let { (act, kind, child, parent) ->
        return (if (act == "Reject") "Not true: " else "") + "${ciName(child)} ${VERBS[kind] ?: kind.replace('_', ' ')} ${ciName(parent)}"
    }
    GAP.find(label)?.let { return "Scan again for a missing “${VERBS[it.groupValues[1]] ?: it.groupValues[1].replace('_', ' ')}” link" }
    return label
}

/** An approval says what saying yes does. */
fun approvalNotice(a: Approval, agentName: String): Notice {
    val t = planText(a)
    if (a.dryRun) return Notice("Confirm repair dry run", short(t.does, 300))
    if (a.patchBatch) return Notice("Patch ${a.command.lines().count { it.isNotBlank() }} hosts?", a.command.lines().filter { it.isNotBlank() }.joinToString(", ") { it.trim() })
    if (a.cmdbChange) {
        val all = cmdbDecisions(a.command).split("\n\n").filter { it.isNotBlank() }.map { it.lines() }
        val one = all.singleOrNull()
        return when {
            all.isEmpty() -> Notice("Review CMDB changes", short(t.why, 200), ticket = a.service)
            one != null -> Notice(when { GAP.matches(one[0]) -> "Rescan the CMDB?"; one[0].startsWith("Reject") -> "Remove CMDB link?"; one[0].startsWith("Approve") -> "Approve CMDB link?"; else -> "Approve CMDB change?" },
                decision(one[0]), cause = one.getOrNull(1)?.takeIf { it.isNotBlank() }, ticket = a.service)
            else -> Notice("Approve ${all.size} CMDB changes?", all.joinToString("\n") { decision(it[0]) }, ticket = a.service)
        }
    }
    if (a.flagged && a.planSummary == null) return Notice("Run a command on ${a.host}?", "$ ${a.command}\nAsked by $agentName, flagged as: ${a.reason ?: "dangerous pattern"}")
    if (t.command) return Notice("Repair ${a.host}?", "Open Syndex to review the plan", ticket = a.service)
    return Notice("Repair ${a.service?.let { short(it, 30) + " on " } ?: ""}${a.host}?", short(t.does, 300), cause = t.why?.let { short(it, 300) })
}
