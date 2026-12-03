package dk.tdgs.agents.data

import org.json.JSONObject

// Uptime responder (Uptime Kuma troubleshooter): view=kuma (kuma_stats) and the kuma_monitor action,
// as rendered by hub/static/kuma.html.

/** Outcome group -> colour token (GROUP_C in the web page). */
val KUMA_GROUP = linkedMapOf(
    "Agent investigated" to "--s2", "Agent failed" to "--critical", "Not investigated" to "--s4", "Short blip" to "--s1",
    "Host reboot" to "--s7", "External outage" to "--s5", "Back up" to "--good", "In progress" to "--s3", "Other" to "--neutral",
)

data class KumaKpi(
    val runs: Long, val runs24h: Long, val agentRuns: Long, val medianAgentSecs: Long, val agentOk: Long,
    val withoutAgent: Long, val attention: Long, val downNow: Long, val first: Long?,
)
data class KumaMuted(val monitor: String, val until: Long?, val reason: String?)
data class KumaDown(val monitor: String, val since: Long?, val outcome: String)
data class KumaMonitorRow(val monitor: String, val type: String?, val state: String?, val down: Long, val agent: Long, val attention: Long, val lastAt: Long?)
data class KumaRun(val id: String, val at: Long?, val monitor: String, val group: String, val needsYou: Boolean, val title: String, val secs: Long?)

data class KumaView(
    val kpi: KumaKpi, val mode: String, val timeout: Int, val pending: List<Approval>, val muted: List<KumaMuted>,
    val down: List<KumaDown>, val monitors: List<KumaMonitorRow>, val runs: List<KumaRun>, val outcomes: List<Pair<String, Long>>,
) {
    val asks get() = mode == "ask"
}

fun parseKumaView(o: JSONObject): KumaView {
    val k = o.optJSONObject("kpi") ?: JSONObject()
    val oc = o.optJSONObject("outcomes") ?: JSONObject()
    return KumaView(
        kpi = KumaKpi(k.long("runs"), k.long("runs_24h"), k.long("agent_runs"), k.long("median_agent_secs"), k.long("agent_ok"),
            k.long("handled_without_agent"), k.long("attention"), k.long("down_now"), parseTime(k.str("first"))),
        mode = o.str("approval_mode") ?: "ask", timeout = o.optString("approval_timeout").toIntOrNull() ?: 15,
        pending = o.optJSONArray("pending").objs().map(Approval::parse),
        muted = o.optJSONArray("muted").objs().map { KumaMuted(it.optString("monitor"), parseTime(it.str("until")), it.str("reason")) },
        down = o.optJSONArray("down_now").objs().map { KumaDown(it.optString("monitor"), parseTime(it.str("since")), it.optString("outcome")) },
        monitors = o.optJSONArray("monitors").objs().map {
            KumaMonitorRow(it.optString("monitor"), it.str("type"), it.str("state"), it.long("down"), it.long("agent"), it.long("attention"), parseTime(it.str("last_at")))
        },
        runs = o.optJSONArray("runs").objs().map(::parseKumaRun),
        outcomes = oc.keys().asSequence().map { it to oc.long(it) }.sortedByDescending { it.second }.toList(),
    )
}

fun parseKumaRun(r: JSONObject) = KumaRun(
    r.optString("id"), parseTime(r.str("at")), r.str("monitor") ?: "?", r.str("group") ?: "Other",
    r.optBoolean("attention") && !r.optBoolean("ack") && r.str("ack_at") == null, r.str("title") ?: r.str("msg") ?: "",
    if (r.has("secs") && !r.isNull("secs")) r.long("secs") else null,
)

data class KumaNote(val id: String, val body: String, val at: Long?)
data class KumaMonitorDetail(val notes: List<KumaNote>, val runs: List<KumaRun>)

/** POST /api/lab/action {action: kuma_monitor, monitor}. */
fun parseKumaMonitor(o: JSONObject) = KumaMonitorDetail(
    notes = o.optJSONArray("notes").objs().map { KumaNote(it.optString("id"), it.optString("body"), parseTime(it.str("at"))) },
    runs = o.optJSONArray("runs").objs().map(::parseKumaRun),
)
