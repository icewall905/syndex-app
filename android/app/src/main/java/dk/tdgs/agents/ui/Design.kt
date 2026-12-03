package dk.tdgs.agents.ui

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CloudOff
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.Typography
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// ---------------------------------------------------------------- tokens
// One spacing scale, one radius scale. Every screen uses these instead of ad-hoc dp literals.

object Space {
    val xxs = 2.dp; val xs = 4.dp; val s = 8.dp; val m = 12.dp; val l = 16.dp; val xl = 24.dp; val xxl = 32.dp
    /** Gap between cards in a list. */
    val gap = 10.dp
    /** Inner padding of a card. */
    val card = 16.dp
}

object Radius {
    val xs = 6.dp; val chip = 8.dp; val s = 12.dp; val card = 18.dp; val sheet = 28.dp
}

/** Standard padding of every scrolling screen. */
val ScreenPad = PaddingValues(start = Space.l, top = Space.m, end = Space.l, bottom = Space.xxl)

// ---------------------------------------------------------------- type + shapes

private val tnum = "tnum"
private val base = Typography()

/** Material 3 scale, tightened: semibold titles, slightly negative tracking on large text, tabular numbers on labels. */
val SyndexTypography = Typography(
    displaySmall = base.displaySmall.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.5).sp, fontFeatureSettings = tnum),
    headlineLarge = base.headlineLarge.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.5).sp, fontFeatureSettings = tnum),
    headlineMedium = base.headlineMedium.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.4).sp, fontFeatureSettings = tnum),
    headlineSmall = base.headlineSmall.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.3).sp, fontFeatureSettings = tnum),
    titleLarge = base.titleLarge.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.2).sp),
    titleMedium = base.titleMedium.copy(fontWeight = FontWeight.SemiBold, letterSpacing = 0.sp),
    titleSmall = base.titleSmall.copy(fontWeight = FontWeight.SemiBold, letterSpacing = 0.sp),
    bodyLarge = base.bodyLarge.copy(lineHeight = 24.sp),
    bodyMedium = base.bodyMedium.copy(lineHeight = 21.sp),
    bodySmall = base.bodySmall.copy(lineHeight = 17.sp),
    labelLarge = base.labelLarge.copy(fontWeight = FontWeight.SemiBold, fontFeatureSettings = tnum),
    labelMedium = base.labelMedium.copy(fontFeatureSettings = tnum),
    labelSmall = base.labelSmall.copy(fontFeatureSettings = tnum, letterSpacing = 0.4.sp),
)

val SyndexShapes = Shapes(
    extraSmall = RoundedCornerShape(Radius.xs), small = RoundedCornerShape(Radius.chip), medium = RoundedCornerShape(Radius.s),
    large = RoundedCornerShape(Radius.card), extraLarge = RoundedCornerShape(Radius.sheet),
)

/** Monospace style for commands and terminal output. */
val MonoStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.5.sp, lineHeight = 18.sp)

/** Small caps-like overline used above sections inside cards ("WHAT'S NEEDED"). */
@Composable
fun Overline(text: String, color: Color = MaterialTheme.colorScheme.onSurfaceVariant, modifier: Modifier = Modifier) =
    Text(text.uppercase(), modifier, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold, color = color)

// ---------------------------------------------------------------- colour helpers

/** Readable text colour on [bg] (WCAG relative luminance; picks near-black or white, whichever contrasts more). */
fun onColor(bg: Color): Color = if (contrast(bg, Color(0xFF101114)) >= contrast(bg, Color.White)) Color(0xFF101114) else Color.White

/** WCAG contrast ratio between two opaque colours. */
fun contrast(a: Color, b: Color): Float {
    val la = a.luminance() + 0.05f; val lb = b.luminance() + 0.05f
    return if (la > lb) la / lb else lb / la
}

// ---------------------------------------------------------------- surfaces

/** The one card of the app: tonal surface, hairline border, 18 dp corners. [accent] tints the border for alerts. */
@Composable
fun SyndexCard(
    modifier: Modifier = Modifier, accent: Color? = null, onClick: (() -> Unit)? = null, padding: Dp = Space.card,
    content: @Composable () -> Unit,
) {
    val shape = RoundedCornerShape(Radius.card)
    val border = BorderStroke(1.dp, accent?.copy(alpha = 0.6f) ?: MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f))
    val color = if (accent != null) androidx.compose.ui.graphics.lerp(MaterialTheme.colorScheme.surfaceContainerLow, accent, 0.05f)
        else MaterialTheme.colorScheme.surfaceContainerLow
    val inner: @Composable () -> Unit = { Column(Modifier.padding(padding)) { content() } }
    if (onClick != null) Surface(onClick = onClick, modifier = modifier.fillMaxWidth(), shape = shape, color = color, border = border, content = inner)
    else Surface(modifier = modifier.fillMaxWidth(), shape = shape, color = color, border = border, content = inner)
}

/** Section title above a group of cards, with an optional trailing action. */
@Composable
fun SectionHeader(title: String, sub: String? = null, modifier: Modifier = Modifier, action: (@Composable RowScope.() -> Unit)? = null) {
    Row(modifier.fillMaxWidth().padding(top = Space.l, bottom = Space.xs), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            if (!sub.isNullOrBlank()) Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (action != null) Row(verticalAlignment = Alignment.CenterVertically, content = action)
    }
}

/** Rounded square with a tinted icon (agents, CI types, list leading icons). */
@Composable
fun IconTile(icon: ImageVector, tint: Color, size: Dp = 36.dp, contentDescription: String? = null) {
    Box(Modifier.size(size).background(tint.copy(alpha = 0.15f), RoundedCornerShape(size / 3.2f)), contentAlignment = Alignment.Center) {
        Icon(icon, contentDescription, tint = tint, modifier = Modifier.size(size * 0.55f))
    }
}

/** Status dot with a soft halo; pulses when [live]. */
@Composable
fun HaloDot(color: Color, size: Dp = 10.dp, live: Boolean = false) {
    val a = if (live) {
        val t = rememberInfiniteTransition(label = "halo")
        t.animateFloat(0.15f, 0.45f, infiniteRepeatable(tween(900, easing = LinearEasing), RepeatMode.Reverse), label = "a").value
    } else 0.22f
    Box(Modifier.size(size * 2f).background(color.copy(alpha = a), CircleShape), contentAlignment = Alignment.Center) {
        Box(Modifier.size(size).background(color, CircleShape))
    }
}

/** A number tile: label, big value, note. Value turns [tone] when given. */
@Composable
fun StatTile(
    label: String, value: String, modifier: Modifier = Modifier, note: String? = null, icon: ImageVector? = null,
    tone: Color? = null, onClick: (() -> Unit)? = null,
) {
    SyndexCard(modifier, accent = tone?.takeIf { it == LocalHub.current.crit }, onClick = onClick, padding = 14.dp) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (icon != null) { Icon(icon, null, Modifier.size(16.dp), tint = tone ?: MaterialTheme.colorScheme.primary); Spacer(Modifier.width(6.dp)) }
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Spacer(Modifier.height(Space.xs))
        Text(value, style = MaterialTheme.typography.headlineMedium, color = tone ?: MaterialTheme.colorScheme.onSurface, maxLines = 1)
        if (!note.isNullOrBlank()) Text(note, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
    }
}

// ---------------------------------------------------------------- states

/** Friendly empty state: icon in a soft circle, title, body, optional action. */
@Composable
fun EmptyState(icon: ImageVector, title: String, body: String? = null, modifier: Modifier = Modifier, tint: Color = MaterialTheme.colorScheme.primary, action: (@Composable () -> Unit)? = null) {
    Column(modifier.fillMaxWidth().padding(vertical = Space.xxl, horizontal = Space.l), horizontalAlignment = Alignment.CenterHorizontally) {
        Box(Modifier.size(72.dp).background(tint.copy(alpha = 0.12f), CircleShape), contentAlignment = Alignment.Center) {
            Icon(icon, null, Modifier.size(34.dp), tint = tint)
        }
        Spacer(Modifier.height(Space.l))
        Text(title, style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center)
        if (!body.isNullOrBlank()) {
            Spacer(Modifier.height(Space.xs))
            Text(body, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        }
        if (action != null) { Spacer(Modifier.height(Space.l)); action() }
    }
}

/** Error card with a retry button. */
@Composable
fun ErrorState(message: String, modifier: Modifier = Modifier, onRetry: (() -> Unit)? = null) {
    SyndexCard(modifier, accent = MaterialTheme.colorScheme.error) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Outlined.CloudOff, null, tint = MaterialTheme.colorScheme.error)
            Spacer(Modifier.width(Space.m))
            Text(message, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
            if (onRetry != null) FilledTonalButton(onClick = onRetry) {
                Icon(Icons.Outlined.Refresh, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.xs)); Text("Retry")
            }
        }
    }
}

/** Shimmering placeholder cards while a screen loads for the first time. */
@Composable
fun SkeletonList(count: Int = 4, modifier: Modifier = Modifier) {
    val t = rememberInfiniteTransition(label = "skeleton")
    val a by t.animateFloat(0.35f, 0.8f, infiniteRepeatable(tween(850, easing = LinearEasing), RepeatMode.Reverse), label = "a")
    val c = MaterialTheme.colorScheme.surfaceContainerHigh
    Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(Space.gap)) {
        repeat(count) { i ->
            SyndexCard {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.alpha(a)) {
                    Box(Modifier.size(36.dp).background(c, RoundedCornerShape(Radius.s)))
                    Spacer(Modifier.width(Space.m))
                    Column(Modifier.weight(1f)) {
                        Box(Modifier.fillMaxWidth(if (i % 2 == 0) 0.62f else 0.48f).height(14.dp).background(c, RoundedCornerShape(Radius.xs)))
                        Spacer(Modifier.height(Space.s))
                        Box(Modifier.fillMaxWidth(0.86f).height(10.dp).background(c, RoundedCornerShape(Radius.xs)))
                    }
                }
            }
        }
    }
}

/**
 * The standard scrolling screen: pull-to-refresh, standard padding and gaps. Shows [SkeletonList] while
 * [loading] with nothing loaded yet ([empty] = no data), an [ErrorState] when [error] is set.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RefreshList(
    modifier: Modifier = Modifier, refreshing: Boolean, onRefresh: () -> Unit, empty: Boolean = false, error: String? = null,
    state: LazyListState = rememberLazyListState(), content: LazyListScope.() -> Unit,
) {
    PullToRefreshBox(isRefreshing = refreshing && !empty, onRefresh = onRefresh, modifier = modifier.fillMaxSize()) {
        LazyColumn(Modifier.fillMaxSize(), state = state, contentPadding = ScreenPad, verticalArrangement = Arrangement.spacedBy(Space.gap)) {
            if (error != null) item(key = "__error") { ErrorState(error, onRetry = onRefresh) }
            if (empty) { if (error == null) item(key = "__skeleton") { SkeletonList() }; return@LazyColumn }
            content()
        }
    }
}
