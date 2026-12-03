package dk.tdgs.agents.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Backup
import androidx.compose.material.icons.outlined.CenterFocusStrong
import androidx.compose.material.icons.outlined.Computer
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Layers
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material.icons.outlined.Widgets
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.rememberVectorPainter
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import dk.tdgs.agents.data.CI_TYPES
import dk.tdgs.agents.data.Topology
import dk.tdgs.agents.data.ciFallbackName
import dk.tdgs.agents.data.ciTypeInfo
import dk.tdgs.agents.data.num
import dk.tdgs.agents.data.parseTopology
import dk.tdgs.agents.data.radialLayout
import dk.tdgs.agents.data.relKind
import dk.tdgs.agents.data.topologySlug
import kotlin.math.hypot
import kotlin.math.min

// Topology map (hub/static/cmdb-graph.js): the CMDB around one item, radial by hops. Pinch / drag to move,
// tap an item to open it, long-press to centre the map on it.

private fun mapIcon(t: String): ImageVector = when (t) {
    "server" -> Icons.Outlined.Dns; "guest" -> Icons.Outlined.Computer; "service" -> Icons.Outlined.Widgets
    "compose" -> Icons.Outlined.Layers; "route" -> Icons.Outlined.Link; "datastore" -> Icons.Outlined.Storage
    "backup" -> Icons.Outlined.Backup; "cluster" -> Icons.Outlined.Hub; "group" -> Icons.Outlined.Folder
    else -> Icons.Outlined.Info
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun MapScreen(vm: AppVm, modifier: Modifier = Modifier) {
    var rev by remember { mutableIntStateOf(0) }
    val summary = parLoad("map-summary", rev) { vm.parView("cmdb_summary") }
    val hot = summary.data?.optJSONArray("hotspots")?.let { a -> (0 until a.length()).mapNotNull(a::optJSONObject) }.orEmpty()
        .map { it.optString("key") to (it.optString("name").ifBlank { ciFallbackName(it.optString("key")) }) }.filter { it.first.isNotBlank() }
    var picked by rememberSaveable { mutableStateOf<String?>(null) }
    var depth by rememberSaveable { mutableIntStateOf(2) }
    val focus = picked ?: hot.firstOrNull()?.first
    val r = parLoad(focus to depth, rev) { focus?.let { parseTopology(vm.parView("topology", topologySlug(it, depth))) } }
    val t = r.data

    Column(modifier.fillMaxSize()) {
        Column(Modifier.fillMaxWidth().padding(start = Space.l, end = Space.l, top = Space.m), verticalArrangement = Arrangement.spacedBy(Space.s)) {
            val opts = (listOfNotNull(focus?.takeIf { f -> hot.none { it.first == f } }?.let { f -> f to (t?.nodes?.firstOrNull { it.key == f }?.name ?: ciFallbackName(f)) }) + hot)
            if (opts.isNotEmpty()) ParChips(opts.map { Triple(it.first, it.second, null) }, focus ?: "") { picked = it }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Hops", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.width(Space.m))
                SingleChoiceSegmentedButtonRow(Modifier.weight(1f)) {
                    (1..4).forEach { d -> SegmentedButton(selected = depth == d, onClick = { depth = d }, shape = SegmentedButtonDefaults.itemShape(d - 1, 4), label = { Text("$d") }) }
                }
            }
            if (r.loading || summary.loading) LinearProgressIndicator(Modifier.fillMaxWidth())
        }
        val err = r.error ?: summary.error
        when {
            err != null -> Box(Modifier.padding(Space.l)) { ErrorState(err) { rev++ } }
            focus == null && !summary.loading -> EmptyState(Icons.Outlined.Hub, "Nothing to centre on", "The CMDB has no hosts yet. Open the CMDB to add one.")
            t != null -> Graph(vm, t, Modifier.weight(1f)) { picked = it }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun Graph(vm: AppVm, t: Topology, modifier: Modifier, refocus: (String) -> Unit) {
    val h = LocalHub.current
    val density = LocalDensity.current
    val measurer = rememberTextMeasurer()
    val labelStyle = MaterialTheme.typography.labelSmall.copy(color = MaterialTheme.colorScheme.onSurface)
    val chip = MaterialTheme.colorScheme.surfaceContainerLow.copy(alpha = 0.85f)
    val surface = MaterialTheme.colorScheme.surface
    val pos = remember(t) { radialLayout(t) }
    val byKey = remember(t) { t.nodes.associateBy { it.key } }
    val painters = (CI_TYPES.keys + "unknown").associateWith { rememberVectorPainter(mapIcon(it)) }
    var scale by remember(t) { mutableFloatStateOf(1f) }
    var offset by remember(t) { mutableStateOf(Offset.Zero) }
    var box by remember { mutableStateOf(IntSize.Zero) }
    val dp = density.density

    fun fit() {
        if (box == IntSize.Zero || pos.isEmpty()) return
        val xs = pos.values.map { it.first }; val ys = pos.values.map { it.second }
        val w = (xs.max() - xs.min() + 120f) * dp; val hh = (ys.max() - ys.min() + 120f) * dp
        scale = min(box.width / w, box.height / hh).coerceIn(0.25f, 1.6f)
        offset = Offset(-(xs.max() + xs.min()) / 2f * dp * scale, -(ys.max() + ys.min()) / 2f * dp * scale)
    }
    LaunchedEffect(t, box) { fit() }

    fun toScreen(k: String): Offset? = pos[k]?.let { (x, y) -> Offset(box.width / 2f + offset.x + x * dp * scale, box.height / 2f + offset.y + y * dp * scale) }
    fun hit(p: Offset): String? = t.nodes.mapNotNull { n -> toScreen(n.key)?.let { n.key to hypot(it.x - p.x, it.y - p.y) } }
        .filter { it.second < 26f * dp * scale.coerceIn(0.6f, 1.4f) }.minByOrNull { it.second }?.first

    Box(modifier.fillMaxWidth()) {
        Canvas(
            Modifier.fillMaxSize().onSizeChanged { box = it }
                .pointerInput(t) {
                    detectTransformGestures { c, pan, zoom, _ ->
                        val ns = (scale * zoom).coerceIn(0.2f, 4f)
                        val z = ns / scale
                        val center = Offset(size.width / 2f, size.height / 2f)
                        offset = (c - center) - (c - center - offset) * z + pan
                        scale = ns
                    }
                }
                .pointerInput(t) {
                    detectTapGestures(
                        onTap = { p -> hit(p)?.let { k -> vm.go(Screen.Ci(k, byKey[k]?.name ?: "")) } },
                        onLongPress = { p -> hit(p)?.let(refocus) },
                        onDoubleTap = { p ->
                            val center = Offset(size.width / 2f, size.height / 2f)
                            val ns = (scale * 1.6f).coerceAtMost(4f); val z = ns / scale
                            offset = (p - center) - (p - center - offset) * z; scale = ns
                        },
                    )
                },
        ) {
            val nodeScale = scale.coerceIn(0.6f, 1.4f)
            // links
            t.edges.forEach { e ->
                val a = toScreen(e.parent) ?: return@forEach
                val b = toScreen(e.child) ?: return@forEach
                drawLine(h.series(relKind(e.kind).series).copy(alpha = 0.55f), a, b, (1.5f * dp * nodeScale),
                    pathEffect = if (e.verified) null else PathEffect.dashPathEffect(floatArrayOf(8f * dp, 6f * dp)))
            }
            // items
            t.nodes.forEach { n ->
                val c = toScreen(n.key) ?: return@forEach
                if (c.x < -80 * dp || c.y < -80 * dp || c.x > size.width + 80 * dp || c.y > size.height + 80 * dp) return@forEach
                val focus = n.key == t.focus
                val r = (if (focus) 22f else 16f) * dp * nodeScale
                val fill = h.series(ciTypeInfo(n.type).series)
                val ring = when (n.health) { "up" -> h.good; "down" -> h.crit; "stale", "degraded", "error" -> h.warn; else -> null }
                val alpha = if (n.stopped) 0.45f else 1f
                if (focus) drawCircle(fill.copy(alpha = 0.18f), r * 1.7f, c)
                drawCircle(surface, r + 3f * dp, c)
                drawCircle(fill.copy(alpha = alpha), r, c)
                if (ring != null) drawCircle(ring, r + 2f * dp, c, style = Stroke(2.5f * dp))
                if (n.key in t.gaps) drawCircle(h.warn, r + 6f * dp, c, style = Stroke(1.5f * dp, pathEffect = PathEffect.dashPathEffect(floatArrayOf(4f * dp, 4f * dp))))
                val p = painters[n.type] ?: painters.getValue("unknown")
                val s = r * 1.1f
                translate(c.x - s / 2, c.y - s / 2) { with(p) { draw(Size(s, s), alpha = alpha, colorFilter = ColorFilter.tint(onColor(fill))) } }
                if (focus || scale > 0.55f || n.dist <= 1) {
                    val l = measurer.measure(n.name, labelStyle, maxLines = 1, overflow = TextOverflow.Ellipsis, constraints = androidx.compose.ui.unit.Constraints(maxWidth = (140 * dp).toInt()))
                    val tl = Offset(c.x - l.size.width / 2f, c.y + r + 5f * dp)
                    drawRoundRect(chip, tl - Offset(4f * dp, 1f * dp), Size(l.size.width + 8f * dp, l.size.height + 2f * dp), CornerRadius(6f * dp))
                    drawText(l, topLeft = tl)
                }
            }
        }
        // legend + stats
        Column(Modifier.align(Alignment.BottomStart).padding(Space.m)
            .background(MaterialTheme.colorScheme.surfaceContainerLow.copy(alpha = 0.92f), RoundedCornerShape(Radius.s)).padding(horizontal = Space.m, vertical = Space.s)) {
            Text("${num(t.nodes.size.toLong())} items · ${num(t.edges.size.toLong())} links" + if (t.gaps.isNotEmpty()) " · ${t.gaps.size} gaps" else "",
                style = MaterialTheme.typography.labelMedium)
            val types = t.nodes.groupingBy { it.type }.eachCount()
            FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                types.forEach { (ty, n) ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.size(8.dp).background(h.series(ciTypeInfo(ty).series), RoundedCornerShape(50)))
                        Spacer(Modifier.width(Space.xs))
                        Text("${ciTypeInfo(ty).plural} $n", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            Text("Tap opens · long-press centres · pinch to zoom", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        FilledTonalIconButton(onClick = { fit() }, modifier = Modifier.align(Alignment.TopEnd).padding(Space.m)) {
            Icon(Icons.Outlined.CenterFocusStrong, "Fit to screen")
        }
    }
}

