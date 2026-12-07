package dk.tdgs.agents.data

import org.json.JSONObject

/**
 * Replay story of one agent run, as the hub builds it (hub/run_story.py) for the web theater and this app.
 * Steps say what happened in plain words; actors are what the agent talked to (the model, a host, the web, Syndex);
 * a step in state "running" is still in progress (live runs only).
 */
data class StoryActor(val id: String, val kind: String, val label: String) {
    /** "vaultwarden (192.0.2.5)" -> "vaultwarden" and "192.0.2.5". */
    val name: String get() = Regex("^(.*) \\((.*)\\)$").find(label)?.groupValues?.get(1) ?: label
    val sub: String? get() = Regex("^(.*) \\((.*)\\)$").find(label)?.groupValues?.get(2)
}

data class StoryPhase(val name: String, val label: String, val state: String)

data class StoryStep(
    val i: Int, val kind: String, val actor: String, val title: String, val why: String, val state: String,
    val t: Long?, val ms: Long?, val phase: String?, val node: String?,
    val text: String? = null, val thought: String? = null, val calls: List<String> = emptyList(),
    val model: String? = null, val tokensIn: Long? = null, val tokensOut: Long? = null,
    val host: String? = null, val command: String? = null, val query: String? = null, val output: String? = null,
    val blocked: Boolean = false, val nodes: List<String> = emptyList(),
) {
    val running get() = state == "running"
    val failed get() = state == "error"
    val isTool get() = kind in TOOL_KINDS

    /** Duration so far: a running step counts from its start to [now] (hub clock). */
    fun elapsed(now: Long): Long? = if (running) t?.let { (now - it).coerceAtLeast(0) } else ms

    companion object {
        val TOOL_KINDS = setOf("command", "search", "read", "write", "propose", "research")
        fun parse(o: JSONObject) = StoryStep(
            i = o.optInt("i"), kind = o.optString("kind"), actor = o.optString("actor", "agent"), title = o.optString("title"),
            why = o.optString("why"), state = o.optString("state", "ok"),
            t = o.long("t").takeIf { it > 0 }, ms = if (o.has("ms") && !o.isNull("ms")) o.long("ms") else null,
            phase = o.str("phase"), node = o.str("node"), text = o.str("text"), thought = o.str("thought"),
            calls = o.optJSONArray("calls")?.let { a -> (0 until a.length()).map { a.optString(it) } } ?: emptyList(),
            model = o.str("model"), tokensIn = if (o.has("tokens_in")) o.long("tokens_in") else null,
            tokensOut = if (o.has("tokens_out")) o.long("tokens_out") else null,
            host = o.str("host"), command = o.str("command"), query = o.str("query"), output = o.str("output"),
            blocked = o.optBoolean("blocked"),
            nodes = o.optJSONArray("nodes")?.let { a -> (0 until a.length()).map { a.optString(it) } } ?: emptyList(),
        )
    }
}

data class Story(
    val slug: String, val status: String, val live: Boolean, val now: Long?, val t0: Long, val end: Long?,
    val actors: List<StoryActor>, val phases: List<StoryPhase>, val steps: List<StoryStep>, val expectMs: Map<String, Long>,
) {
    fun actor(id: String) = actors.firstOrNull { it.id == id } ?: StoryActor(id, "agent", id)

    /** Total span of the timeline: the run's end, or now while it runs. */
    fun span(now: Long): Long {
        val last = steps.lastOrNull()
        val stop = end ?: if (live) now else (last?.t ?: t0) + (last?.ms ?: 0)
        return (stop - t0).coerceAtLeast(1000)
    }

    /** Phase states as of step [upto]: done / now / error / todo, or skipped once a finished run is fully shown. */
    fun phaseStates(upto: Int): List<Pair<StoryPhase, String>> {
        val seen = mutableSetOf<String>(); val bad = mutableSetOf<String>()
        steps.take(upto + 1).forEach { s -> s.phase?.let { seen += it; if (s.failed && s.node == it) bad += it } }
        val cur = steps.getOrNull(upto)
        val atEnd = upto >= steps.lastIndex && !live
        return phases.map { p ->
            p to when {
                p.name in bad -> "error"
                !atEnd && cur != null && p.name == cur.phase && cur.kind !in setOf("answer", "error", "canceled") -> "now"
                p.name in seen -> "done"
                atEnd -> "skipped"
                else -> "todo"
            }
        }
    }

    /** Totals as of step [upto]: model time, tool time, model calls, tool calls, tokens, hosts. */
    fun totals(upto: Int, now: Long): StoryTotals {
        var model = 0L; var tools = 0L; var mc = 0; var tc = 0; var tok = 0L; val hosts = mutableSetOf<String>()
        steps.take(upto + 1).forEach { s ->
            val ms = s.elapsed(now) ?: 0
            if (s.kind == "think") { mc++; model += ms; tok += (s.tokensIn ?: 0) + (s.tokensOut ?: 0) }
            else if (s.isTool) { if (s.kind != "research") tc++; tools += ms; s.host?.let { hosts += it } }
        }
        val cur = steps.getOrNull(upto)
        val elapsed = cur?.t?.let { it - t0 + (cur.elapsed(now) ?: 0) } ?: 0
        return StoryTotals(elapsed.coerceAtLeast(0), model, tools, mc, tc, tok, hosts.size)
    }

    companion object {
        fun parse(o: JSONObject): Story {
            val expect = o.optJSONObject("expect_ms")
            return Story(
                slug = o.optString("slug"), status = o.optString("status"), live = o.optBoolean("live"),
                now = o.long("now").takeIf { it > 0 }, t0 = o.long("t0"), end = o.long("end").takeIf { it > 0 },
                actors = o.optJSONArray("actors").objs().map { StoryActor(it.optString("id"), it.optString("kind"), it.optString("label")) },
                phases = o.optJSONArray("phases").objs().map { StoryPhase(it.optString("name"), it.optString("label"), it.optString("state")) },
                steps = o.optJSONArray("steps").objs().map { StoryStep.parse(it) },
                expectMs = expect?.keys()?.asSequence()?.associateWith { expect.long(it) } ?: emptyMap(),
            )
        }
    }
}

data class RunWithStory(val detail: RunDetail, val story: Story?, val live: Boolean, val canSteer: Boolean)

data class StoryTotals(val elapsedMs: Long, val modelMs: Long, val toolMs: Long, val modelCalls: Int, val toolCalls: Int,
                       val tokens: Long, val hosts: Int)

/** 850 ms, 4.2 s, 38 s, 2m 05s. */
fun stepTime(ms: Long?): String = when {
    ms == null -> ""
    ms < 1000 -> "$ms ms"
    ms < 10_000 -> "%.1f s".format(ms / 1000.0)
    ms < 60_000 -> "${ms / 1000} s"
    else -> dur(ms / 1000)
}

/** Playback pace of one step at 1x, in ms: long enough to read it, short enough to keep moving. */
fun stepDelay(s: StoryStep): Long = when (s.kind) {
    "start" -> 1800
    "think" -> 1400 + minOf(2600, (s.ms ?: 0) / 12) + minOf(1800L, (s.thought?.length ?: 0) * 4L)
    "command" -> 1300 + minOf(1500L, (s.command?.length ?: 0) * 6L)
    "research", "search" -> 1400
    "read", "write" -> 1100
    "propose" -> 1800
    "prepare", "store" -> 800
    else -> 700
}
