package dk.tdgs.agents.data

import org.json.JSONArray
import org.json.JSONObject
import kotlin.math.PI
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.sin

// Topology map: view=topology with slug = JSON {focus, depth, groups, kinds, types} (lab_cmdb_graph),
// as drawn by hub/static/cmdb-graph.js.

data class TopoNode(val key: String, val name: String, val type: String, val sub: String, val health: String, val dist: Int, val stopped: Boolean)
data class TopoEdge(val child: String, val parent: String, val kind: String, val verified: Boolean)
data class Topology(val focus: String, val nodes: List<TopoNode>, val edges: List<TopoEdge>, val gaps: Set<String>)

/** The slug the web map sends (cmdb-graph.js load()). */
fun topologySlug(focus: String, depth: Int): String = JSONObject().put("focus", focus).put("depth", depth.coerceIn(1, 4))
    .put("groups", true).put("kinds", JSONArray()).put("types", JSONArray()).toString()

fun parseTopology(o: JSONObject, now: Long = System.currentTimeMillis()): Topology {
    o.str("error")?.let { throw IllegalStateException(it) }
    val nodes = o.optJSONArray("nodes").objs().map { n ->
        val key = n.optString("key")
        val h = n.optJSONObject("health")
        val health = when {
            n.optBoolean("monitoring_suspended") -> "suspended"
            h != null -> healthState(h.str("status"), h.str("checked_at"), now, n.optInt("stale_min", 15))
            else -> healthState(n.str("health"), n.str("checked_at"), now, n.optInt("stale_min", 15))
        }
        TopoNode(key, n.str("name") ?: ciFallbackName(key), n.str("type") ?: ciType(key), n.str("subtitle") ?: "", health,
            n.optInt("dist", 9), n.str("runtime_state")?.let { it != "running" } ?: false)
    }
    val edges = o.optJSONArray("edges").objs().map {
        TopoEdge(it.optString("child"), it.optString("parent"), it.optString("kind"),
            it.optString("state") != "proposed" && it.optString("confidence", "verified") == "verified")
    }
    return Topology(o.str("focus") ?: nodes.firstOrNull { it.dist == 0 }?.key.orEmpty(), nodes, edges,
        o.optJSONArray("gaps").objs().mapNotNull { it.str("subject") }.toSet())
}

/**
 * Deterministic radial layout: the focus in the middle, ring d holds the items d hops away, ordered by the angle of
 * their neighbours one ring in (so children sit next to their parent), then by type and name. A ring grows when it
 * holds more items than fit at [spacing] apart. Units are dp at zoom 1.
 */
fun radialLayout(t: Topology, ringGap: Float = 120f, spacing: Float = 64f): Map<String, Pair<Float, Float>> {
    val pos = HashMap<String, Pair<Float, Float>>()
    val angle = HashMap<String, Double>()
    val nbr = HashMap<String, MutableList<String>>()
    t.edges.forEach { e -> nbr.getOrPut(e.child) { mutableListOf() }.add(e.parent); nbr.getOrPut(e.parent) { mutableListOf() }.add(e.child) }
    val rings = t.nodes.groupBy { if (it.key == t.focus) 0 else it.dist.coerceAtLeast(1) }.toSortedMap()
    var r = 0f
    for ((d, ring) in rings) {
        if (d == 0) {
            ring.forEachIndexed { i, n -> pos[n.key] = (i * spacing) to 0f; angle[n.key] = 0.0 }
            continue
        }
        fun parentAngle(n: TopoNode): Double {
            val a = nbr[n.key].orEmpty().mapNotNull { k -> angle[k] }
            if (a.isEmpty()) return 2 * PI
            val m = atan2(a.sumOf { sin(it) }, a.sumOf { cos(it) })
            return if (m < 0) m + 2 * PI else m
        }
        val sorted = ring.map { it to parentAngle(it) }.sortedWith(compareBy({ it.second }, { it.first.type }, { it.first.name }))
        r = max(r + ringGap, (sorted.size * spacing / (2 * PI)).toFloat())
        val start = sorted.first().second.takeIf { it < 2 * PI } ?: -PI / 2
        sorted.forEachIndexed { i, (n, _) ->
            val a = start + 2 * PI * i / sorted.size
            angle[n.key] = ((a % (2 * PI)) + 2 * PI) % (2 * PI)
            pos[n.key] = (r * cos(a)).toFloat() to (r * sin(a)).toFloat()
        }
    }
    return pos
}
