package dk.tdgs.agents.data

import org.json.JSONObject

// Security findings (Wazuh alert agent): shapes from GET /wazuh/api/stats and POST /wazuh/api/action
// (events, detail), as rendered by hub/static/wazuh/index.html.

/** Issue status -> label + colour token (STATUS in the web page). Tokens: --sN, --good, --critical, --serious, --neutral. */
val WAZUH_STATUS = linkedMapOf(
    "needs_action" to ("Needs action" to "--critical"), "snoozed" to ("Snoozed" to "--s4"), "recheck" to ("Re-check queued" to "--s1"),
    "remediating" to ("Fix running" to "--s5"), "queued" to ("Fix queued" to "--s4"), "analyzing" to ("Analysing" to "--s1"),
    "known" to ("Known issue" to "--s4"), "benign" to ("Benign" to "--good"), "false_positive" to ("Not an issue" to "--s3"),
    "resolved" to ("Resolved" to "--s7"), "suppressed" to ("Suppressed" to "--neutral"), "error" to ("Error" to "--serious"),
    "new" to ("New" to "--neutral"),
)

/** What happened to a raw alert (DISP in the web page). */
val WAZUH_DISP = linkedMapOf(
    "analyzed" to ("Analysed by agent" to "--s1"), "deduped" to ("Added to known issue" to "--s2"),
    "false_positive" to ("Filtered by rule" to "--s3"), "suppressed" to ("Suppressed (budget)" to "--s4"),
)

val WAZUH_SEV = mapOf("critical" to "--critical", "high" to "--serious", "medium" to "--warning", "low" to "--s1", "info" to "--neutral")

fun wazuhStatusLabel(s: String) = WAZUH_STATUS[s]?.first ?: s.ifBlank { "-" }

/** Snoozed / re-check queued override the stored status (displayStatus in the web page). */
fun wazuhDisplayStatus(status: String, snoozedUntil: String?, recheckAt: String?): String = when {
    !snoozedUntil.isNullOrBlank() -> "snoozed"
    !recheckAt.isNullOrBlank() && status in setOf("needs_action", "error") -> "recheck"
    else -> status
}

data class WazuhIssue(
    val id: Long, val lastSeen: Long?, val firstSeen: Long?, val agent: String, val srcip: String?, val summary: String,
    val description: String, val ruleId: String, val maxLevel: Int, val count: Long, val severity: String?,
    val status: String, val display: String, val snoozedUntil: Long?, val execId: String?,
) {
    companion object {
        fun parse(g: JSONObject): WazuhIssue {
            val desc = g.str("display_description") ?: g.str("description") ?: ""
            val status = g.optString("status")
            return WazuhIssue(
                g.optLong("id"), parseTime(g.str("last_seen")), parseTime(g.str("first_seen")), g.optString("agent"), g.str("srcip"),
                g.str("summary") ?: desc, desc, g.optString("rule_id"), g.optInt("max_level"), g.long("count"), g.str("severity"),
                status, wazuhDisplayStatus(status, g.str("snoozed_until"), g.str("recheck_requested_at")),
                parseTime(g.str("snoozed_until")), g.str("exec_id"),
            )
        }
    }
}

data class WazuhFpRule(val id: Long, val active: Boolean, val ruleId: String, val agent: String?, val description: String?, val hits: Long, val lastHit: Long?, val reason: String?)

data class WazuhKpi(
    val events24h: Long, val eventsTotal: Long, val analyzed24h: Long, val fpEvents24h: Long, val fpRules: Long,
    val needsAction: Long, val remediating: Long, val recheckQueued: Long, val fixes7d: Long, val groupsTotal: Long,
    val falsePositiveGroups: Long, val known: Long,
)

data class WazuhStats(
    val kpi: WazuhKpi, val issues: List<WazuhIssue>, val fpRules: List<WazuhFpRule>, val statusCounts: Map<String, Long>,
    val topAgents: List<Pair<String, Long>>, val topRules: List<Triple<String, String, Long>>,
    /** day -> disposition -> count, oldest first. */
    val daily: List<Pair<String, Map<String, Long>>>, val maxPerHour: String, val notifyMin: String,
) {
    val triageErrors get() = statusCounts["error"] ?: 0
}

fun parseWazuhStats(o: JSONObject): WazuhStats {
    val k = o.optJSONObject("kpi") ?: JSONObject()
    val st = o.optJSONObject("status") ?: JSONObject()
    val set = o.optJSONObject("settings") ?: JSONObject()
    return WazuhStats(
        kpi = WazuhKpi(k.long("events_24h"), k.long("events_total"), k.long("analyzed_24h"), k.long("fp_events_24h"), k.long("fp_rules"),
            k.long("needs_action"), k.long("remediating"), k.long("recheck_queued"), k.long("fixes_7d"), k.long("groups_total"),
            k.long("false_positive_groups"), k.long("known")),
        issues = o.optJSONArray("groups").objs().map(WazuhIssue::parse),
        fpRules = o.optJSONArray("fp_rules").objs().map {
            WazuhFpRule(it.optLong("id"), it.optBoolean("active"), it.optString("rule_id"), it.str("agent"), it.str("rule_description"),
                it.long("hits"), parseTime(it.str("last_hit")), it.str("reason"))
        },
        statusCounts = st.keys().asSequence().associateWith { st.long(it) },
        topAgents = o.optJSONArray("top_agents").objs().map { it.optString("agent") to it.long("n") },
        topRules = o.optJSONArray("top_rules").objs().map { Triple(it.optString("rule_id"), it.optString("description"), it.long("n")) },
        daily = o.optJSONArray("daily").objs().map { d -> d.optString("day") to WAZUH_DISP.keys.associateWith { d.long(it) } },
        maxPerHour = set.optString("max_analyses_per_hour", "?"), notifyMin = set.optString("notify_min_severity", "?"),
    )
}

/** Filter for the alerts list (wazuh action `events`). */
data class WazuhEventFilter(val hours: Int = 24, val agent: String = "", val ruleId: String = "", val disposition: String = "", val groupId: Long? = null) {
    fun body(): Array<Pair<String, Any?>> = arrayOf("action" to "events", "hours" to hours, "agent" to agent, "rule_id" to ruleId,
        "disposition" to disposition, "group_id" to groupId)
}

data class WazuhEvent(
    val at: Long?, val agent: String, val srcip: String?, val ruleId: String, val description: String, val level: Int,
    val disposition: String?, val groupId: Long?, val groupStatus: String?, val log: String,
)

fun parseWazuhEvents(o: JSONObject): List<WazuhEvent> = o.optJSONArray("events").objs().map { e ->
    WazuhEvent(parseTime(e.str("at")), e.optString("agent"), e.str("srcip"), e.optString("rule_id"), e.optString("description"),
        e.optInt("level"), e.str("disposition"), if (e.has("group_id") && !e.isNull("group_id")) e.optLong("group_id") else null,
        e.str("group_status"), e.str("full_log") ?: "")
}

data class WazuhRec(val action: String, val risk: String?, val host: String?, val command: String?)

data class WazuhTimeline(val id: Long, val kind: String, val human: Boolean, val at: Long?, val title: String, val tone: String, val status: String?, val body: String)

data class WazuhDetail(
    val issue: WazuhIssue, val ruleDescription: String, val rootCause: String?, val evidence: List<String>, val recs: List<WazuhRec>,
    val canPrepareRepair: Boolean, val analyzedAt: Long?, val confidence: Double?, val awaitingPatch: Boolean,
    val timeline: List<WazuhTimeline>, val hostContext: String, val fpRule: WazuhFpRule?,
    val events: List<Triple<Long?, String?, String>>,
) {
    val closed get() = issue.status in setOf("resolved", "false_positive", "benign")
    val settled get() = issue.status !in setOf("analyzing", "remediating", "queued")
    val checkRunning get() = timeline.any { it.kind == "investigation" && it.status == "running" }
}

private val FIX_OUT = mapOf("fixed" to "Fixed", "not_needed" to "Already OK", "partially_fixed" to "Partly fixed", "not_fixed" to "Not fixed",
    "failed" to "Failed", "done" to "done", "running" to "running…", "queued" to "queued")

/** One timeline entry, flattened to a title, colour token and body (timeline() in the web page). */
fun parseWazuhTimeline(t: JSONObject): WazuhTimeline {
    val kind = t.optString("kind")
    val d = t.optJSONObject("data") ?: JSONObject()
    val text = t.str("text") ?: ""
    val status = t.str("status")
    val (title, tone, body) = when (kind) {
        "note" -> Triple("Note", "--neutral", text)
        "investigation" -> Triple("Check" + when (status) { "running" -> " · running…"; "failed" -> " · failed"; else -> "" }, "--s1",
            listOfNotNull(text.takeIf { it.isNotBlank() }, d.str("answer")).joinToString("\n\n"))
        "fix" -> {
            val r = d.optJSONObject("result") ?: JSONObject()
            val acts = r.optJSONArray("actions_taken").objs().joinToString("\n") { a ->
                (a.str("host")?.let { "$it $ " } ?: "$ ") + (a.str("command") ?: a.toString()) + (a.str("result")?.let { "\n→ $it" } ?: "")
            }
            Triple("Fix agent" + (status?.let { " · " + (FIX_OUT[it] ?: it) } ?: ""), "--s5",
                listOfNotNull(d.str("note")?.let { "Your instructions: $it" }, text.takeIf { it.isNotBlank() && status != "running" },
                    acts.takeIf { it.isNotBlank() }, r.str("verification")?.let { "Verified: $it" }).joinToString("\n\n"))
        }
        "snooze_recheck" -> Triple("Scheduled recheck", "--s1", text)
        "analysis" -> Triple("Analysis" + listOfNotNull(d.str("verdict")?.let(::wazuhStatusLabel), d.str("severity")).joinToString(" · ").let { if (it.isBlank()) "" else " · $it" },
            "--s1", text)
        else -> {
            val to = d.str("to")
            Triple(when (to) {
                "resolved" -> "Marked resolved"; "needs_action" -> "Reopened"; "known" -> "Marked known issue"; "false_positive" -> "Marked not an issue"
                else -> if (d.str("snoozed_until") != null) "Snoozed" else if (d.has("repair_plan")) "Repair plan outcome" else "Status changed"
            }, "--neutral", text)
        }
    }
    return WazuhTimeline(t.optLong("id"), kind, t.optString("actor") == "human", parseTime(t.str("ts")), title, tone, status, body)
}

fun parseWazuhDetail(o: JSONObject): WazuhDetail {
    val g = o.optJSONObject("group") ?: JSONObject()
    val fp = o.optJSONObject("fp_rule")
    return WazuhDetail(
        issue = WazuhIssue.parse(g), ruleDescription = g.optString("description"),
        rootCause = g.str("root_cause"),
        evidence = g.optJSONArray("evidence")?.let { a -> (0 until a.length()).map { a.opt(it).let { x -> if (x is String) x else x.toString() } } }.orEmpty(),
        recs = g.optJSONArray("recommendations").objs().map { WazuhRec(it.optString("action"), it.str("risk"), it.str("host"), it.str("command")) },
        canPrepareRepair = g.optBoolean("can_prepare_repair"), analyzedAt = parseTime(g.str("analyzed_at")),
        confidence = if (g.has("confidence") && !g.isNull("confidence")) g.optDouble("confidence") else null,
        awaitingPatch = g.optJSONObject("analysis")?.optBoolean("awaiting_patch") == true,
        timeline = o.optJSONArray("timeline").objs().map(::parseWazuhTimeline),
        hostContext = o.str("host_context") ?: "",
        fpRule = fp?.let { WazuhFpRule(it.optLong("id"), true, it.optString("rule_id"), it.str("agent"), null, it.long("hits"), null, it.str("reason")) },
        events = o.optJSONArray("events").objs().take(15).map { e -> Triple(parseTime(e.str("received_at")), e.str("disposition"), e.str("full_log") ?: e.str("location") ?: "") },
    )
}

/** The action buttons the web drawer shows for an issue, in order (renderDetail). */
fun wazuhActions(d: WazuhDetail): List<String> = buildList {
    val s = d.issue.status
    if (s in setOf("needs_action", "error")) { add("snooze_day"); add("snooze_week") }
    if (d.canPrepareRepair) add("prepare_repair") else if (d.settled) add("reanalyze")
    if (s != "known" && d.settled) add("mark_known")
    if (s != "false_positive" && d.settled) add("mark_fp")
    if (!d.closed && d.settled) add("resolve")
    if (d.closed || s == "known") add("reopen")
}
