package dk.tdgs.agents.data

import org.json.JSONObject
import kotlin.math.abs
import kotlin.math.roundToLong

// Ports of the web hub's common.js helpers, so the app says the same things the pages do.

fun ago(ts: Long?, now: Long = System.currentTimeMillis()): String {
    if (ts == null) return "–"
    val s = (now - ts) / 1000
    if (s < 0) return "in " + dur(-s)
    return when {
        s < 60 -> "${s}s ago"
        s < 3600 -> "${(s / 60.0).roundToLong()}m ago"
        s < 86400 -> "${(s / 3600.0).roundToLong()}h ago"
        else -> "${(s / 86400.0).roundToLong()}d ago"
    }
}

fun dur(secs: Long?): String {
    if (secs == null) return "–"
    val s = abs(secs)
    return when {
        s < 60 -> "${s}s"
        s < 3600 -> "${s / 60}m ${s % 60}s"
        s < 86400 -> "${s / 3600}h ${(s % 3600) / 60}m"
        else -> "${s / 86400}d ${(s % 86400) / 3600}h"
    }
}

fun short(s: String?, n: Int): String {
    val t = (s ?: "").replace(Regex("\\s+"), " ").trim()
    return if (t.length > n) t.take(n - 1) + "…" else t
}

fun num(n: Long): String = "%,d".format(n)

/** Agents reply as {"reply": "..."} or a verdict JSON; show the readable part. */
fun agentOutput(o: String?): String {
    val t = (o ?: "").trim().removePrefix("```json").removePrefix("```").removeSuffix("```").trim()
    if (t.startsWith("{")) try {
        val j = JSONObject(t)
        for (k in listOf("reply", "summary", "message")) j.str(k)?.let { return it }
        return j.toString(2)
    } catch (_: Exception) {}
    return o ?: ""
}

data class ToolLabel(val kind: String, val head: String, val cmd: String, val host: String?)

/** Langchain tools wrap their args as {query: "<json>"}: unwrap to show the command. */
fun toolLabel(input: Any?): ToolLabel {
    var i = input as? JSONObject ?: JSONObject()
    val q0 = i.opt("query")
    if (q0 is String) try { val qj = JSONObject(q0); if (qj.has("command")) i = qj } catch (_: Exception) {}
    i.str("command")?.let { return ToolLabel("ssh", "ssh ${i.str("host") ?: ""}".trim(), it, i.str("host")) }
    val q = listOf("query", "input", "Query", "question").firstNotNullOfOrNull { k -> i.opt(k)?.takeIf { it != JSONObject.NULL } }
    if (q != null) {
        val text = if (q is String) (try { JSONObject(q).str("input") } catch (_: Exception) { null } ?: q) else q.toString()
        return ToolLabel("query", "query", text, null)
    }
    return ToolLabel("call", "call", if (i.length() > 0) i.toString() else "", null)
}

/** Vector-store hits come back as JSON envelopes: show the documents. Strip ANSI colours. */
fun toolOutput(out: String): String {
    var o = out
    if (o.contains("\"pageContent\"")) {
        val docs = Regex("\"pageContent\":\"((?:[^\"\\\\]|\\\\.)*)").findAll(o).map { m ->
            try { JSONObject("{\"v\":\"${m.groupValues[1]}\"}").getString("v") } catch (_: Exception) { m.groupValues[1] }
        }.toList()
        if (docs.isNotEmpty()) o = docs.mapIndexed { k, d -> "[doc ${k + 1}] " + d.replace(Regex("\\s+"), " ").take(300) }.joinToString("\n")
    }
    o = o.replace(Regex("\u001b\\[[0-9;]*m"), "")
    return if (o.length > 4000) o.take(4000) + "…" else o
}

enum class Tone { Ok, Warn, Crit }
enum class Btn(val label: String) {
    Ack("Acknowledge"), Dispatch("Dispatch agent"), DispatchWith("Dispatch with instructions"), Mute("Mute"),
    Open("Open run"), PrepareRepair("Send fix agent"), SnoozeDay("Snooze 1 day"), SnoozeWeek("Snooze 1 week"), WKnown("Known issue"), WFp("Not an issue"),
    // Scout findings: approve = keep/add (new) or remove (quiet); dismiss = ignore (new) or keep (quiet)
    ScoutKeepNew("Keep it"), ScoutAdd("Add to CMDB"), ScoutIgnore("Ignore device"), ScoutRemove("Remove"), ScoutRemoveNow("Remove now"),
    ScoutKeep("Keep it"), ScoutWatch("Keep watching"), ScoutExpected("Expected"), ScoutQuiet("Quiet 7 days"), Cmdb("Open in CMDB"),
    Reanalyze("Re-investigate"), TryFix("Try another fix"), WWatch("Watch for a patch"), ApproveSaved("Approve and run"), DismissSaved("Dismiss plan"),
    // Wazuh bundle: one decision for every member (wazuh_bulk in the hub's sql/wazuh_agent.sql)
    BWatch("Watch all for a patch"), BSnooze("Snooze all 1 day"), BKnown("Known issue (all)"), BFp("Not an issue (all)"),
    // Health incident: hide it from the Inbox for a while, or until it recovers (lab_health_action in the hub's sql/health.sql)
    HSnoozeDay("Snooze 1 day"), HSnoozeWeek("Snooze 7 days"), HIgnore("Ignore");
    /** Days a health snooze button hides the incident for; 0 = ignore until it recovers; null = not a health snooze. */
    val healthDays get() = when (this) { HSnoozeDay -> 1; HSnoozeWeek -> 7; HIgnore -> 0; else -> null }
    val scoutDecision get() = when (this) { ScoutKeepNew, ScoutAdd, ScoutRemove, ScoutRemoveNow, ScoutExpected -> "approve"; ScoutIgnore, ScoutKeep, ScoutWatch, ScoutQuiet -> "dismiss"; else -> null }
}
data class Described(val tone: Tone, val need: String, val suggestion: String?, val suggestCommand: String?, val buttons: List<Btn>, val hint: String? = null)

/** The newest repair/mitigation plan of a Wazuh finding (last_plan): declined or failed, and the line that says why. Mirrors planOutcome() in common.js. */
data class PlanOutcome(val at: Long?, val change: String?, val declined: Boolean, val reason: String)
fun planOutcome(x: Attention): PlanOutcome {
    val p = x.raw.optJSONObject("last_plan")
    val t = (p?.str("text") ?: "").replace(Regex("^(Second plan: )?Repair did not complete or could not be verified\\.\\s*"), "")
    val lines = t.lines().map { it.trim() }.filter { it.isNotEmpty() && !Regex("^\\[(exit code \\d+|stderr)]$").matches(it) }
    val hit = lines.firstOrNull { Regex("^(REJECTED|DENIED)\\b|^[A-Z][A-Z_]{3,}(FAILED|STALE|SMALL|MISSING|ERROR)\\b").containsMatchIn(it) }
    val reason = hit?.let { h -> Regex("^([A-Z_]+):\\s*").find(h)?.let { m -> (if (m.groupValues[1] == "PLAN_STALE") "the host changed since the plan was written: " else "") + h.substring(m.range.last + 1) } ?: h }
        ?: lines.firstOrNull() ?: ""
    return PlanOutcome(parseTime(p?.str("at")), p?.str("change"), Regex("^REJECTED:|DENIED", RegexOption.MULTILINE).containsMatchIn(t), reason)
}

/** What is needed and which buttons apply - mirrors describeAttention() in common.js. */
fun describe(x: Attention): Described {
    if (x.slug == "health") {
        // plain sentence first (summary + hint from lab_attention), then which check and the ticket
        val r = x.raw
        val what = (r.str("summary") ?: x.detail)?.takeIf { it.isNotBlank() }?.let { short(it, 300).replaceFirstChar(Char::uppercase) + "." }
            ?: "The check reported a problem."
        val hint = r.str("hint")?.let { " $it" } ?: ""
        val check = x.check?.let { " Check “$it”" + (x.checkKind?.let { k -> " ($k)" } ?: "") + (x.host?.let { h -> " on $h" } ?: "") + "." } ?: ""
        val ticket = x.ticket?.let { " $it." } ?: ""
        return Described(Tone.Crit, "$what$hint$check$ticket", null, null,
            listOf(Btn.Dispatch, Btn.Ack, Btn.Cmdb, Btn.HSnoozeDay, Btn.HSnoozeWeek, Btn.HIgnore))
    }
    if (x.slug == "scout" && x.kind?.startsWith("scout_") == true) { // a failed Scout run falls through to the generic run failure
        val d = x.raw.optJSONObject("scout")
        val txt = d?.optString("text").orEmpty().ifBlank { x.detail.orEmpty() }
        return when (x.kind) {
            "scout_new" -> if (d?.optBoolean("added") == true)
                Described(Tone.Ok, txt + if (d.has("identified")) "" else " The Scout added it to the CMDB. Keep it, or ignore the device from now on.", null, null, listOf(Btn.ScoutKeepNew, Btn.ScoutIgnore, Btn.Cmdb))
                else Described(Tone.Warn, "$txt Add it to the CMDB, or ignore the device from now on.", null, null, listOf(Btn.ScoutAdd, Btn.ScoutIgnore))
            "scout_changed" -> Described(Tone.Warn, "$txt Expected? If not, look at the device or send the Dispatcher.", null, null, listOf(Btn.ScoutExpected, Btn.ScoutQuiet, Btn.Dispatch, Btn.Cmdb))
            "scout_removal" -> Described(Tone.Crit, "$txt Remove it from the CMDB? Removal is soft: Restore brings it back, and it returns on its own if it answers again.", null, null, listOf(Btn.ScoutRemove, Btn.ScoutKeep, Btn.Cmdb))
            else -> Described(Tone.Warn, "$txt The Scout keeps watching; it proposes removal if the device stays quiet.", null, null, listOf(Btn.ScoutWatch, Btn.ScoutRemoveNow, Btn.Cmdb))
        }
    }
    if (x.isBundle) {
        val n = x.count.toInt(); val r = x.raw
        val noPatch = r.optInt("no_patch"); val unreach = r.optInt("unreachable"); val errs = r.optInt("errors")
        val where = if (x.host != null) "this host" else "these hosts"
        val hosts = r.optJSONArray("hosts")?.let { a -> (0 until a.length()).joinToString(", ") { a.optString(it) } } ?: ""
        val bits = listOfNotNull(
            if (noPatch > 0) (if (noPatch == n) "None" else "$noPatch of $n") + (if (noPatch == 1) " has" else " have") + " a fixed package for $where yet." else null,
            if (unreach > 0) (if (unreach == n) "All" else "$unreach of $n") + " could not be checked: ${x.host ?: "the host"} did not answer SSH. Fix access, then re-investigate." else null,
            if (errs > 0) "$errs investigation${if (errs > 1) "s" else ""} failed twice." else null,
        ).joinToString(" ")
        val tone = if (Regex("high|critical").containsMatchIn(x.severity ?: "")) Tone.Crit else Tone.Warn
        return Described(tone, "$n findings for ${r.str("package") ?: "the same rule"} on $hosts. $bits".trim(), x.detail?.let { short(it, 300) }, null,
            listOf(Btn.BWatch, Btn.BSnooze, Btn.BKnown, Btn.BFp))
    }
    if (x.slug == "wazuh") x.raw.optJSONObject("saved_plan")?.let { p ->
        return Described(Tone.Crit, "A repair plan was ready ${ago(parseTime(p.str("at")))} on ${p.str("host") ?: x.host ?: "?"}, but nobody approved it within the time limit. Approve and run starts this exact script now; it re-checks its preconditions first and stops if anything changed.",
            p.str("plan")?.let { short(it, 600) }, p.str("command"), listOf(Btn.ApproveSaved, Btn.Reanalyze, Btn.SnoozeWeek, Btn.Open))
    }
    if (x.slug == "wazuh" && x.raw.optBoolean("plan_decided") && x.kind != "error") {
        val o = planOutcome(x)
        val noun = when (o.change) { "mitigate" -> "temporary mitigation"; "patch" -> "patch"; else -> "repair plan" }
        val what = if (o.declined) "You declined the $noun ${ago(o.at)}."
            else "The $noun you approved ran ${ago(o.at)} on ${x.host ?: "?"} and did not work" + (if (o.reason.isNotBlank()) ": ${short(o.reason, 200)}." else ".")
        val open = if (x.raw.bool("patch_available") == false) " The finding is still open, and there is no patched package for this host yet." else " The finding is still open."
        val tone = if (Regex("high|critical").containsMatchIn(x.severity ?: "")) Tone.Crit else Tone.Warn
        return Described(tone, what + open, null, null, listOf(Btn.TryFix, Btn.WWatch, Btn.WKnown, Btn.WFp),
            hint = "Try another fix: the agent looks again, knowing why this attempt failed, and sends you a new plan to approve if it finds one. " +
                "Watch for a patch: nothing is changed on the host; the finding stays open and is re-checked for a patched package every week.")
    }
    if (x.slug == "wazuh" && x.kind == "error")
        return Described(Tone.Warn, "The investigation failed twice (${short(x.detail, 160)}). Nothing was decided about this finding.", null, null, listOf(Btn.Reanalyze, Btn.WFp))
    if (x.slug == "wazuh") {
        val tone = if (Regex("high|critical").containsMatchIn(x.severity ?: "")) Tone.Crit else Tone.Warn
        val repair = x.raw.optBoolean("can_prepare_repair")
        return Described(tone, (if (x.fixing) "A fix agent is working on it now. " else "") + short(x.detail, 400),
            x.recAction?.let { short(it, 300) }, x.recCommand,
            if (x.raw.bool("patch_available") == false && !repair) listOf(Btn.WWatch, Btn.Reanalyze, Btn.WKnown, Btn.WFp)
            else listOf(if (repair) Btn.PrepareRepair else Btn.Reanalyze, Btn.SnoozeDay, Btn.SnoozeWeek, Btn.WKnown, Btn.WFp),
            hint = if (x.raw.bool("patch_available") == false && !repair) "Watch for a patch: no fix is attempted; the finding stays open and is re-checked for a patched package every week. " +
                "Re-investigate: the agent looks again and may propose a mitigation you can approve." else null)
    }
    if (x.slug == "kuma") {
    x.raw.optJSONObject("saved_plan")?.let { p ->
        return Described(Tone.Crit, "A repair plan was ready ${ago(parseTime(p.str("at")))} on ${p.str("host") ?: x.host ?: "?"}, but nobody approved it within the time limit. Approve and run starts this exact script now; it re-checks its preconditions first and stops if anything changed.",
            p.str("plan")?.let { short(it, 600) }, p.str("command"), listOf(Btn.ApproveSaved, Btn.DismissSaved, Btn.Open))
    }
        val up = x.nowUp == true
        val mon = x.monitor ?: x.host ?: "the monitor"
        val crashed = Regex("agent_error|no_outcome").containsMatchIn(x.kind ?: "") || (x.kind == null && x.error != null)
        val err = x.error?.let { " (${short(it.replace(Regex("^.*?: "), ""), 90)})" } ?: ""
        if (crashed && up) return Described(Tone.Ok, "The troubleshooter crashed before reporting$err. $mon has recovered on its own, so nothing is left to do.", null, null, listOf(Btn.Ack, Btn.Open, Btn.Mute))
        if (crashed) return Described(Tone.Crit, "$mon is still down and the troubleshooter crashed$err, so nobody has looked at it.", null, null, listOf(Btn.Dispatch, Btn.Mute, Btn.Ack, Btn.Open))
        if (x.kind == "agent_report") {
            val ver = x.verified
            val what = if (Regex("invalid report|parsing failed", RegexOption.IGNORE_CASE).containsMatchIn(x.reportTitle ?: x.title))
                "The agent ran, but its report came back in the wrong format, so its result is unknown${ver?.let { " (the independent probe said $it)" } ?: ""}."
            else "The agent finished with “${x.agentStatus ?: "unknown"}”${ver?.let { ", and the independent probe said $it" } ?: ""}."
            if (up) return Described(Tone.Ok, "$what $mon is up now." + (x.nextSteps?.let { " It left these steps for you: " + short(it, 200) } ?: " Nothing is open."), null, null, listOf(Btn.Ack, Btn.Dispatch, Btn.Open, Btn.Mute))
            return Described(Tone.Crit, "$what $mon is still down." + (x.nextSteps?.let { " It could not finish: " + short(it, 220) } ?: ""), null, null, listOf(Btn.DispatchWith, Btn.Mute, Btn.Ack, Btn.Open))
        }
        if (x.kind == "not_investigated") return if (up)
            Described(Tone.Ok, "$mon went down again during the agent's cooldown, so no agent looked. It is up again now.", null, null, listOf(Btn.Ack, Btn.Mute, Btn.Dispatch))
        else Described(Tone.Crit, "$mon is down again, and no agent looked (cooldown, or all agents busy).", null, null, listOf(Btn.Dispatch, Btn.Mute, Btn.Ack))
        return Described(if (up) Tone.Ok else Tone.Warn, short(x.title, 160) + if (up) " $mon is up again." else " $mon is still down.", null, null,
            if (up) listOf(Btn.Ack, Btn.Dispatch, Btn.Mute, Btn.Open) else listOf(Btn.Dispatch, Btn.Ack, Btn.Mute, Btn.Open))
    }
    // A crashed execution can lack a failing node and error text.
    val err = x.error?.takeIf { it.isNotBlank() }
    val how = when {
        x.errorNode != null -> "failed in “${x.errorNode}”" + (err?.let { ": " + short(it, 180) } ?: "") + "."
        x.raw.optString("run_status") == "crashed" -> "The run stopped without an error report."
        else -> "stopped without an error" + (err?.let { ": " + short(it, 180) } ?: "") + "."
    }
    val what = x.raw.optString("working_on").takeIf { it.isNotBlank() && it != "null" }?.let { " It was working on “${short(it, 120)}”." } ?: ""
    if (x.raw.optBoolean("later_ok")) return Described(Tone.Ok, "The run $how$what Later runs succeeded, so nothing is left to do.", null, null, listOf(Btn.Ack, Btn.Open))
    return Described(Tone.Crit, "The run $how$what", null, null, listOf(Btn.Ack, Btn.Open, Btn.Dispatch))
}

fun dispatchLine(d: DispatchState): String = when (d.status) {
    "queued" -> "Queued" + (if (d.position > 0) " · #${d.position} in line" else "") + " - starts when the running fix agent finishes"
    "running" -> "Dispatcher working…"
    "done" -> if (d.fixStatus == "fixed") "Dispatcher fixed it" else "Dispatcher reported"
    "failed" -> "Dispatcher failed"
    "skipped" -> "Investigation skipped"
    else -> d.status
}

fun dispatchHealthLine(d: Dispatch): String? = when (d.healthState) {
    "recovered" -> "Health check recovered"
    "check removed" -> "Health check removed"
    "open" -> "Health incident is open"
    null -> null
    else -> "Health check closed"
}

/** An approval in a few words: why it exists (above the box) and what approving does (in the box). `all` is everything the agent wrote. `command`: the box shows a shell command. */
data class PlanText(val why: String?, val does: String, val command: Boolean, val all: String = "")

private val PLAN_TITLE = Regex("^Repair plan( \\([^\\n)]*\\))?[ \\t]*(\\n|$)")
private val PLAN_FIELD = Regex("^([A-Z][A-Za-z0-9' /-]{1,40}):\\s+(.+)$")

/** The plan in the agent's own words, short enough for a phone; the exact command stays one tap away. */
internal fun planText(a: Approval): PlanText {
    val command = a.command.trim()
    if (a.patchBatch) return PlanText(a.reason?.trim(), command, false)
    val written = a.reason.orEmpty().trim().replace(PLAN_TITLE, "").trim()
    if (a.cmdbChange) return PlanText(written.ifBlank { null }, cmdbDecisions(command), false, written)
    if (a.flagged || written.isBlank()) return PlanText(null, command, true)
    // only a plan with a Change line is read as "Key: value" lines (Issue, Verification, …); any other is prose
    if (!Regex("(?m)^Change:").containsMatchIn(written)) return PlanText(null, sentence(written), false, written)
    val fields = LinkedHashMap<String, String>()
    val lead = StringBuilder()
    for (line in written.lines()) {
        val m = PLAN_FIELD.find(line.trim())
        when {
            m != null -> fields[m.groupValues[1]] = m.groupValues[2]
            fields.isEmpty() -> if (line.isNotBlank()) lead.append(line.trim()).append('\n')
            // a key's value that continues on the next line
            else -> fields[fields.keys.last()] = fields.values.last() + " " + line.trim()
        }
    }
    val why = lead.toString().trim().ifBlank { fields["Issue"]?.trim().orEmpty() }.ifBlank { null }
    val change = fields["Change"]?.trim().orEmpty()
    // a Change line with no text of its own leaves nothing better than the exact command
    return if (change.isBlank()) PlanText(why, command, true, written) else PlanText(why?.let(::sentence), sentence(change), false, written)
}

private fun sentence(text: String) = text.replaceFirstChar(Char::uppercase)

/** Decisions of a CMDB review: the guard line, then one paragraph per decision (its label and the Overseer's reason). */
internal fun cmdbDecisions(command: String): String = command.lines().dropWhile { it.isBlank() || it.startsWith("PLAN_STALE") }
    .joinToString("\n").split(Regex("\\n\\s*\\n")).mapNotNull { para ->
        val lines = para.trim().lines().map { it.trim() }.filter { it.isNotEmpty() }
        val label = lines.firstOrNull() ?: return@mapNotNull null
        // the reason often repeats the label in front of its evidence
        val reason = lines.drop(1).joinToString(" ").trim().removePrefix("$label:").trim()
        val brief = if (reason.isEmpty() || reason == label) "" else firstSentence(sentence(reason), 120)
        label + if (brief.isEmpty()) "" else "\n$brief"
    }.joinToString("\n\n")

/** The first sentence; a longer one is cut at its last clause before `max`, and an omission ends with an ellipsis. */
internal fun firstSentence(text: String, max: Int): String {
    val end = Regex("\\.\\s").find(text)?.range?.first?.plus(1) ?: text.length
    if (end <= max) return text.substring(0, end)
    val room = text.substring(0, max)
    // the last comma or semicolon unless it sits too far back, else the last word
    val clause = listOf(", ", "; ").maxOf { room.lastIndexOf(it) }.takeIf { it >= max / 2 } ?: room.lastIndexOf(' ')
    val cut = clause.takeIf { it >= max / 2 } ?: max
    return text.substring(0, cut).trimEnd().trimEnd(',', ';') + "…"
}
