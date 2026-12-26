package dk.tdgs.agents.data

import org.json.JSONArray
import org.json.JSONObject
import java.time.OffsetDateTime

// Shapes of the hub's /api/lab/view and /api/lab/action responses (see sql/lab_agent.sql in the
// agents repo). Parsed by hand and leniently: ids arrive as numbers or strings, fields come and go.

internal fun JSONObject.str(k: String): String? = if (has(k) && !isNull(k)) optString(k).takeIf { it.isNotEmpty() } else null
internal fun JSONObject.long(k: String): Long = if (has(k) && !isNull(k)) optLong(k, optString(k).toDoubleOrNull()?.toLong() ?: 0) else 0
internal fun JSONObject.bool(k: String): Boolean? = if (has(k) && !isNull(k)) optBoolean(k) else null
internal fun JSONArray?.objs(): List<JSONObject> = if (this == null) emptyList() else (0 until length()).mapNotNull { optJSONObject(it) }
internal fun JSONArray?.strs(): List<String> = if (this == null) emptyList() else (0 until length()).map { optString(it) }

fun parseTime(s: String?): Long? = try { s?.let { OffsetDateTime.parse(it).toInstant().toEpochMilli() } } catch (e: Exception) { null }

data class Running(val id: String, val started: Long?)
data class Schedule(val node: String, val label: String)

data class Agent(
    val slug: String, val name: String, val kind: String, val color: String, val icon: String,
    val description: String, val active: Boolean, val running: List<Running>, val models: List<String>,
    val tools: List<String>, val headline: List<Pair<String, Long>>, val runs24h: Long, val runs7d: Long,
    val errors7d: Long, val fallback7d: Long, val lastRun: Long?, val workflowId: String,
    val schedules: List<Schedule>,
) {
    companion object {
        fun parse(o: JSONObject): Agent {
            val m = o.optJSONObject("meta") ?: JSONObject()
            val h = o.optJSONObject("headline")
            return Agent(
                slug = o.optString("slug"), name = o.str("name") ?: o.optString("slug"), kind = o.optString("kind", "generic"),
                color = o.optString("color", "--neutral"), icon = o.optString("icon", "bot"), description = o.optString("description"),
                active = m.optBoolean("active"),
                running = m.optJSONArray("running").objs().map { Running(it.optString("id"), parseTime(it.str("started"))) },
                models = m.optJSONArray("models").strs(), tools = m.optJSONArray("tools").strs(),
                headline = h?.keys()?.asSequence()?.map { it to h.long(it) }?.toList() ?: emptyList(),
                runs24h = o.long("runs_24h"), runs7d = o.long("runs_7d"), errors7d = o.long("errors_7d"),
                fallback7d = o.long("fallback_7d"), lastRun = parseTime(o.str("last_run")), workflowId = o.optString("workflow_id"),
                schedules = m.optJSONArray("schedules").objs().map { Schedule(it.optString("node"), it.optString("label")) },
            )
        }
    }
}

data class Approval(
    val id: String, val agent: String, val host: String, val service: String?, val command: String,
    val reason: String?, val requestedAt: Long?, val execId: String?, val target: String? = null,
    /** The agent stopped waiting but the plan stays approvable (hub kuma_pending_plans). */
    val saved: Boolean = false,
    /** What a snooze would leave alone (hub kuma_snooze_target label); null = this plan cannot be snoozed. */
    val snoozeLabel: String? = null,
    /** Late run of a saved plan (hub late_plans): "running" | "failed" | null, and the failed run's output. */
    val lateStatus: String? = null, val lateOutput: String? = null,
    val dryRun: Boolean = false, val nativeRepair: Boolean = false,
    val reviewExpired: Boolean = false, val linkedWazuhFindingId: String? = null,
    /** One approval for a patch run's hosts (hub patch_batch): no deadline, runs in the next maintenance window. */
    val patchBatch: Boolean = false,
    /** A CMDB change review proposed by the Overseer (hub class cmdb_change): the command is a list of decisions, not a shell script. */
    val cmdbChange: Boolean = false,
    /** The safety filter stopped this command (hub class dangerous, or a class the app does not know): the card shows the exact command. */
    val flagged: Boolean = true,
    /** A script an agent wrote for this case (hub draft_sha256): approved on its own card, with the hash of the script shown. */
    val draftSha: String? = null,
) {
    val planSummary get() = reason?.takeIf { it.startsWith("Repair plan\n") }?.removePrefix("Repair plan\n")

    val wazuhFindingId get() = linkedWazuhFindingId ?: service?.let { WazuhGroup.find(it)?.groupValues?.get(1) }.takeIf { agent == "wazuh" }

    /** Repair plans that re-check their own preconditions have no deadline (same rule as the web page). */
    val noDeadline get() = patchBatch || !dryRun && !nativeRepair && (saved || (planSummary != null && (agent == "wazuh" || "PLAN_STALE" in command)))

    fun expiresAt(timeoutMin: Int) = if (noDeadline || reviewExpired) null else requestedAt?.let { it + timeoutMin * 60_000L }
    companion object {
        private val WazuhGroup = Regex("""\bWazuh group #([0-9]+)$""")

        fun parse(o: JSONObject) = Approval(
            o.optString("id"), o.str("agent") ?: "kuma", o.str("host") ?: "?", o.str("service"), o.optString("command"),
            o.str("reason"), parseTime(o.str("requested_at")), o.str("exec_id"), o.str("target"), o.optBoolean("saved"),
            o.optJSONObject("snooze")?.let { it.str("label") ?: "target" }, o.str("late_status"), o.str("late_output"),
            o.optString("class") == "repair_shadow",
            o.optString("class") == "repair_native",
            o.optBoolean("review_expired"), o.str("wazuh_finding_id"),
            o.optString("class") == "patch_batch",
            o.optString("class") == "cmdb_change",
            o.optString("class") !in setOf("repair_plan", "repair_native", "repair_shadow", "patch_batch", "cmdb_change"),
            o.str("draft_sha256"),
        )
    }
}

data class DispatchState(val status: String, val position: Long, val fixStatus: String?, val summary: String?, val execId: String?, val at: Long?,
                         val id: String? = null, val question: String? = null, val answers: List<String> = emptyList()) {
    val busy get() = status == "queued" || status == "running"
}

/** The words of a phone notification, written by the hub (lab_attention_notice): what and where, then one line. */
data class Notice(
    val title: String, val body: String, val routine: Boolean = false, val critical: Boolean = false,
    val ticket: String? = null, val cause: String? = null, val next: String? = null,
    /** Too early to announce this outage (hub lab_health_notice_hold). Null from an older hub. */
    val hold: Boolean? = null,
) {
    /** The collapsed line: what to do beats why, and why beats the plain symptom. */
    val line get() = next ?: cause ?: body
    val full get() = listOfNotNull(body.takeIf { it.isNotBlank() && it != next && it != cause }, cause?.let { "Cause: $it" }, next?.let { "Next: $it" }, ticket)
        .joinToString("\n")
    companion object {
        fun parse(o: JSONObject?): Notice? = o?.str("title")?.let { t ->
            Notice(t, o.str("body") ?: "", o.str("level") == "routine", o.optBoolean("critical"), o.str("ticket"), o.str("cause"), o.str("next"),
                if (o.has("hold")) o.optBoolean("hold") else null)
        }
    }
}

/** A health incident that closed in the last two hours (hub health_closed). */
data class HealthClosed(val ref: String, val resolution: String?, val minutes: Long, val notice: Notice?) {
    val recovered get() = resolution == "recovered" || resolution == "all checks recovered"
    companion object {
        fun parse(o: JSONObject) = HealthClosed(o.optString("ref"), o.str("resolution"), o.long("minutes"), Notice.parse(o.optJSONObject("notice")))
    }
}

/** An Inbox item (lab_attention). The fields differ per agent, so the raw object stays available. */
data class Attention(val raw: JSONObject) {
    val slug = raw.optString("slug")
    val ref = raw.optString("ref")
    val kind = raw.str("kind")
    val title = raw.optString("title")
    val detail = raw.str("detail")
    val host = raw.str("host")
    val monitor = raw.str("monitor")
    val severity = raw.str("severity")
    val count = raw.long("count")
    val at = parseTime(raw.str("at"))
    val nowUp = raw.bool("now_up")
    val fixing = raw.optBoolean("fixing")
    val error = raw.str("error")
    val errorNode = raw.str("error_node")
    val rootCause = raw.str("root_cause")
    val nextSteps = raw.str("next_steps")
    val verified = raw.str("verified")
    val reportTitle = raw.str("report_title")
    val check = raw.str("check")
    val checkKind = raw.str("check_kind")
    val ticket = raw.str("ticket")
    val agentStatus = raw.str("agent_status")
    val recAction = raw.optJSONObject("recommendation")?.str("action")
    val recCommand = raw.optJSONObject("recommendation")?.str("command")
    val dispatch = raw.optJSONObject("dispatch")?.let {
        DispatchState(it.optString("status"), it.long("position"), it.str("fix_status"), it.str("summary"), it.str("exec_id"), parseTime(it.str("at")),
            it.str("id"), it.optJSONObject("question")?.str("text"),
            it.optJSONObject("question")?.optJSONArray("answers")?.let { a -> List(a.length()) { i -> a.optString(i) } } ?: emptyList())
    }
    val execId = raw.str("exec_id")
    val notice = Notice.parse(raw.optJSONObject("notice"))
    /** Listed in the Inbox, but too early to announce. */
    val held get() = notice?.hold == true
    val escalatedAt = parseTime(raw.str("escalated_at"))
    /** Wazuh: the bundle row (kind wazuh_bundle) this finding folds under; bundle rows carry the member ids. */
    val bundle = raw.str("bundle")
    val isBundle get() = kind == "wazuh_bundle"
    val ids: List<Long> = raw.optJSONArray("ids")?.let { a -> (0 until a.length()).map { a.optLong(it) } } ?: emptyList()
    // a plan that expired unanswered is news ("Approve and run" ready), so it gets its own key and notification
    val key get() = if (slug == "wazuh" && execId != null) "att:$slug:$ref:$execId" + (raw.optJSONObject("saved_plan")?.let { ":plan" + it.optString("command_id") } ?: "")
        else "att:$slug:${kind ?: ""}:$ref"
}

data class RecentRun(
    val slug: String, val id: String, val at: Long?, val status: String, val secs: Long, val trigger: String?,
    val error: String?, val errorNode: String?, val output: String?, val toolCount: Long, val toolsUsed: List<String>,
    val fallback: Boolean, val ack: Boolean, val hasPath: Boolean,
) {
    val failed get() = status == "error" || status == "crashed"
    companion object {
        fun parse(o: JSONObject) = RecentRun(
            o.optString("slug"), o.optString("id"), parseTime(o.str("at")), o.optString("status"), o.long("secs"),
            o.str("trigger"), o.str("error"), o.str("error_node"), o.str("output"), o.long("tool_count"),
            o.optJSONArray("tools_used").strs(), o.optBoolean("fallback"), o.optBoolean("ack"), o.optBoolean("has_path"),
        )
    }
}

data class Dispatch(
    val id: String, val ref: String, val slug: String, val title: String, val status: String, val execId: String?,
    val summary: String?, val fixStatus: String?, val at: Long?, val healthState: String? = null,
    /** Robin already answered this dispatch's fix plan: show the result, don't notify again. */
    val planDecided: Boolean = false,
    val notice: Notice? = null,
) {
    companion object {
        fun parse(o: JSONObject) = Dispatch(
            o.optString("id"), o.optString("ref"), o.optString("slug"), o.optString("title"), o.optString("status"),
            o.str("exec_id"), o.str("summary"), o.str("fix_status"), parseTime(o.str("at")), o.str("health_state"),
            o.optBoolean("plan_decided"), Notice.parse(o.optJSONObject("notice")),
        )
    }
}

data class ActiveAgentRun(val slug: String, val execId: String?, val at: Long?, val dispatch: Dispatch? = null)

data class QueuedAgentJob(val slug: String, val source: String, val ref: String, val title: String, val position: Int, val at: Long?) {
    companion object {
        fun parse(o: JSONObject) = QueuedAgentJob(
            o.optString("slug"), o.optString("source"), o.optString("ref"), o.optString("title"),
            o.optInt("position"), parseTime(o.str("at")),
        )
    }
}

/** Inbox "Handled automatically" (hub kuma_auto_actions): a repair an agent ran without asking, as three plain answers. */
data class AutoRepair(
    val id: Long, val agent: String, val host: String?, val ticket: String?, val title: String,
    val wrong: String?, val did: String?, val result: String?, val state: String, val execId: String?, val at: Long?, val seen: Boolean,
    /** The safety judge let it run (web: Always allow / Never automatic apply). */
    val judged: Boolean = false,
    /** The hub's words for the phone; null while it runs or when nothing was changed. */
    val notice: Notice? = null,
) {
    companion object {
        fun parse(o: JSONObject) = AutoRepair(
            o.long("id"), o.str("agent") ?: "kuma", o.str("host"), o.str("ticket"),
            o.str("title") ?: o.str("service") ?: "Repair", o.str("wrong"), o.str("did"), o.str("result"),
            o.str("result_state") ?: "unknown", o.str("exec_id"), parseTime(o.str("requested_at")), o.optBoolean("seen"),
            (o.str("note") ?: "").let { it.startsWith("judge:") || it.startsWith("auto: judge") },
            Notice.parse(o.optJSONObject("notice")),
        )
        /** What agents changed: repairs, and commands with a notice. Read-only checks the judge allowed are not listed. */
        fun list(a: JSONObject?) = a?.optJSONArray("rows").objs()
            .filter { it.str("class") in setOf("repair_plan", "repair_native") || it.optJSONObject("notice") != null }.map(::parse)
    }
}

data class Overview(
    val agents: List<Agent>, val pending: List<Approval>, val attention: List<Attention>, val recent: List<RecentRun>,
    val dispatches: List<Dispatch>, val status: Map<String, Long>, val tokensIn: Long, val tokensOut: Long,
    val toolsByAgent: Map<String, Long>, val approvalTimeout: Int, val daily: List<Pair<String, Map<String, Long>>>,
    /** Newest health check result (epoch ms); the watchdog alerts when it stops moving. */
    val healthLastCheck: Long? = null,
    /** Saved plans that expired unapproved (hub late_plans): still runnable, running late, or failed late. */
    val late: List<Approval> = emptyList(),
    val fixQueue: List<QueuedAgentJob> = emptyList(),
    val autoRepairs: List<AutoRepair> = emptyList(),
    val healthClosed: List<HealthClosed> = emptyList(),
    /** When the hub read this data, on the phone's clock. The hub may answer with an older snapshot. */
    val readAt: Long = 0,
) {
    /** Inbox = attention minus approvals (those are listed from [pending]). Same predicate as the web page. */
    val inbox get() = attention.filter { it.kind != "approval" }
    /** Findings, not bundle rows: a bundle is a view of its members. */
    val needsYou get() = needsYou(emptySet())
    fun needsYou(hidden: Set<String>) = visibleInbox(hidden).count { !it.isBundle } + pending.count { "appr:${it.id}" !in hidden }

    /** Inbox without the [hidden] keys; a hidden bundle takes its members with it. */
    fun visibleInbox(hidden: Set<String>): List<Attention> {
        val bundles = inbox.filter { it.isBundle && it.key in hidden }.map { it.ref }.toSet()
        return inbox.filter { it.key !in hidden && (it.bundle == null || it.bundle !in bundles) }
    }

    /** Keys the user [cleared] (key -> when the hub confirmed it) that this data is too old to know about. */
    fun hiddenKeys(cleared: Map<String, Long>): Set<String> {
        val running = late.filter { it.lateStatus == "running" }.map { "appr:${it.id}" }.toSet() // just approved: back only if it fails
        return cleared.filter { (key, at) -> at == CLEARING || readAt <= at + READ_MARGIN_MS || key in running }.keys
    }
    fun agent(slug: String) = agents.firstOrNull { it.slug == slug }

    fun activeAgentRuns(): List<ActiveAgentRun> {
        val running = dispatches.filter { it.status == "running" }
        val runningById = running.mapNotNull { d -> d.execId?.let { it to d } }.toMap()
        val finished = dispatches.filter { it.status in setOf("done", "failed", "skipped") }.mapNotNull { it.execId }.toSet()
        val collected = agents.flatMap { agent ->
            agent.running.filter { it.id.isNotBlank() && (agent.slug != "dispatcher" || it.id !in finished) }.map { run ->
                ActiveAgentRun(agent.slug, run.id, run.started, runningById[run.id].takeIf { agent.slug == "dispatcher" })
            }
        }.distinctBy { it.slug to it.execId }
        val knownDispatches = collected.filter { it.slug == "dispatcher" }.mapNotNull { it.execId }.toSet()
        return collected + running.filter { it.execId !in knownDispatches }.map { ActiveAgentRun("dispatcher", it.execId, it.at, it) }
    }

    companion object {
        /** The action is still on its way to the hub. */
        const val CLEARING = Long.MAX_VALUE
        /** A snapshot is stamped when its read ends; the read (5 s at most) may have started before the action. */
        const val READ_MARGIN_MS = 8_000L

        fun parse(o: JSONObject): Overview {
            fun map(k: String) = o.optJSONObject(k)?.let { m -> m.keys().asSequence().associateWith { m.long(it) } } ?: emptyMap()
            val tk = o.optJSONObject("tokens") ?: JSONObject()
            return Overview(
                agents = o.optJSONArray("agents").objs().map(Agent::parse),
                pending = o.optJSONArray("pending").objs().map(Approval::parse),
                late = o.optJSONArray("late_plans").objs().map { Approval.parse(it).copy(saved = true) },
                attention = o.optJSONArray("attention").objs().map(::Attention),
                recent = o.optJSONArray("recent").objs().map(RecentRun::parse),
                dispatches = o.optJSONArray("dispatches").objs().map(Dispatch::parse),
                fixQueue = o.optJSONArray("fix_queue").objs().map(QueuedAgentJob::parse),
                healthClosed = o.optJSONArray("health_closed").objs().map(HealthClosed::parse),
                autoRepairs = AutoRepair.list(o.optJSONObject("auto_actions")),
                status = map("status"), tokensIn = tk.long("in"), tokensOut = tk.long("out"),
                toolsByAgent = map("tools_by_agent"),
                approvalTimeout = o.optString("approval_timeout").toIntOrNull() ?: 15,
                daily = o.optJSONArray("daily").objs().map { d ->
                    val a = d.optJSONObject("agents")
                    d.optString("day") to (a?.keys()?.asSequence()?.associateWith { a.long(it) } ?: emptyMap())
                },
                healthLastCheck = parseTime(o.optString("health_last_check").takeIf { it.isNotBlank() && it != "null" }),
            )
        }
    }
}

data class ToolStat(val tool: String, val n: Long, val err: Long)
data class DayStat(val day: String, val ok: Long, val failed: Long)

data class AgentView(
    val agent: Agent?, val kpi: JSONObject, val runs: List<RecentRun>, val tools: List<ToolStat>,
    val hosts: List<Pair<String, Long>>, val daily: List<DayStat>,
) {
    companion object {
        fun parse(o: JSONObject) = AgentView(
            agent = o.optJSONObject("agent")?.let(Agent::parse),
            kpi = o.optJSONObject("kpi") ?: JSONObject(),
            runs = o.optJSONArray("runs").objs().map(RecentRun::parse),
            tools = o.optJSONArray("tools").objs().map { ToolStat(it.optString("tool"), it.long("n"), it.long("err")) },
            hosts = o.optJSONArray("hosts").objs().map { it.optString("host") to it.long("n") },
            daily = o.optJSONArray("daily").objs().map { DayStat(it.optString("day"), it.long("ok"), it.long("failed")) },
        )
    }
}

data class ToolCall(val tool: String, val input: Any?, val output: String, val ok: Boolean, val ms: Long?, val at: Long?)

data class RunDetail(
    val run: RecentRun, val llmCalls: Long, val tokensIn: Long, val tokensOut: Long, val stopped: Long?, val tools: List<ToolCall>,
) {
    companion object {
        fun parse(o: JSONObject) = RunDetail(
            run = RecentRun.parse(o), llmCalls = o.long("llm_calls"), tokensIn = o.long("tokens_in"), tokensOut = o.long("tokens_out"),
            stopped = parseTime(o.str("stopped")),
            tools = o.optJSONArray("tools").objs().map {
                ToolCall(it.optString("tool"), it.opt("input"), it.opt("output")?.let { v -> if (v == JSONObject.NULL) "" else v.toString() } ?: "",
                    it.optBoolean("ok", true), if (it.has("ms") && !it.isNull("ms")) it.long("ms") else null, it.long("at").takeIf { t -> t > 0 })
            },
        )
    }
}
