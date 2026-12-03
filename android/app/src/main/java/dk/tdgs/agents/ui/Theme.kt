package dk.tdgs.agents.ui

import android.app.Activity
import dk.tdgs.agents.data.Prefs
import androidx.compose.material3.ColorScheme
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

// Syndex palette (hub/static/common.css): series colours per agent, status colours, navy surfaces.
private val seriesLight = mapOf("--s1" to 0xFF1D61A1, "--s2" to 0xFFEB6834, "--s3" to 0xFF1BAF7A, "--s4" to 0xFFEDA100,
    "--s5" to 0xFFE87BA4, "--s6" to 0xFF008300, "--s7" to 0xFF6250D6, "--s8" to 0xFFE34948, "--neutral" to 0xFFA8A69F)
private val seriesDark = mapOf("--s1" to 0xFF80BAFF, "--s2" to 0xFFD95926, "--s3" to 0xFF199E70, "--s4" to 0xFFC98500,
    "--s5" to 0xFFD55181, "--s6" to 0xFF0CA30C, "--s7" to 0xFF9085E9, "--s8" to 0xFFE66767, "--neutral" to 0xFF5D5C57)

/** Syndex brand teal (logo). */
val SyndexTeal = Color(0xFF3EE0DC)

data class HubColors(val dark: Boolean, val good: Color, val warn: Color, val crit: Color, val neutral: Color, val term: Color, val termInk: Color, val termDim: Color,
                     val serious: Color = Color(0xFFEC835A), val palette: Map<String, Long>? = null) {
    fun series(v: String): Color { val m = palette ?: if (dark) seriesDark else seriesLight; return Color(m[v] ?: m.getValue("--neutral")) }
}

val LocalHub = staticCompositionLocalOf { HubColors(false, Color(0xFF0CA30C), Color(0xFFC98500), Color(0xFFD03B3B), Color(0xFFA8A69F), Color(0xFF101113), Color(0xFFD7DAE0), Color(0xFF8B919C)) }

private val light = lightColorScheme(
    primary = Color(0xFF1D61A1), onPrimary = Color.White, primaryContainer = Color(0xFFD5E5F5), onPrimaryContainer = Color(0xFF0B2A47),
    secondary = Color(0xFF395368), onSecondary = Color.White, secondaryContainer = Color(0xFFE1EAF0), onSecondaryContainer = Color(0xFF152C3E),
    tertiary = Color(0xFF0E8A93), onTertiary = Color.White, tertiaryContainer = Color(0xFFCDF3F5), onTertiaryContainer = Color(0xFF033B40),
    background = Color(0xFFEEF3F6), onBackground = Color(0xFF152C3E), surface = Color(0xFFEEF3F6), surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFFFFFFF), surfaceContainer = Color(0xFFF0F5F8), surfaceContainerHigh = Color(0xFFE1EAF0),
    surfaceContainerHighest = Color(0xFFD5E0E8), surfaceVariant = Color(0xFFE1EAF0),
    onSurface = Color(0xFF152C3E), onSurfaceVariant = Color(0xFF566D7E), outline = Color(0xFF8FA3B2), outlineVariant = Color(0xFFDCE6ED),
    error = Color(0xFFD03B3B), errorContainer = Color(0xFFFBE3E3), onErrorContainer = Color(0xFF5A1010),
)
private val dark = darkColorScheme(
    primary = Color(0xFF80BAFF), onPrimary = Color(0xFF00305F), primaryContainer = Color(0xFF1B3D63), onPrimaryContainer = Color(0xFFD5E5F5),
    secondary = Color(0xFFC3D4E0), onSecondary = Color(0xFF152C3E), secondaryContainer = Color(0xFF263A4A), onSecondaryContainer = Color(0xFFEDF5FA),
    tertiary = SyndexTeal, onTertiary = Color(0xFF00363A), tertiaryContainer = Color(0xFF0F4A50), onTertiaryContainer = Color(0xFFCDF3F5),
    background = Color(0xFF0C1722), onBackground = Color(0xFFEDF5FA), surface = Color(0xFF0C1722), surfaceContainerLowest = Color(0xFF08111A),
    surfaceContainerLow = Color(0xFF142332), surfaceContainer = Color(0xFF1B2D3C), surfaceContainerHigh = Color(0xFF263A4A),
    surfaceContainerHighest = Color(0xFF2F4556), surfaceVariant = Color(0xFF263A4A),
    onSurface = Color(0xFFEDF5FA), onSurfaceVariant = Color(0xFFA1B7C8), outline = Color(0xFF425C70), outlineVariant = Color(0xFF294052),
    error = Color(0xFFE66767), errorContainer = Color(0xFF4A1515), onErrorContainer = Color(0xFFFBE3E3),
)

/** Theme choice (Prefs): mode "system" | "light" | "dark" and one palette per mode (Palettes.kt, same ids as the web). */
@Composable
fun SyndexTheme(prefs: Prefs, content: @Composable () -> Unit) {
    val ver by prefs.version.collectAsState()
    val sysDark = isSystemInDarkTheme()
    val isDark = remember(ver, sysDark) { when (prefs.themeMode) { "light" -> false; "dark" -> true; else -> sysDark } }
    val pal = remember(ver, isDark) { palette(if (isDark) prefs.paletteDark else prefs.paletteLight, isDark) }
    val view = LocalView.current
    if (!view.isInEditMode) SideEffect {
        (view.context as? Activity)?.window?.let { w ->
            WindowCompat.getInsetsController(w, view).apply { isAppearanceLightStatusBars = !isDark; isAppearanceLightNavigationBars = !isDark }
        }
    }
    val scheme = when (pal.id) { "syndex-night" -> dark; "syndex-day" -> light; else -> schemeOf(pal) }
    val hub = when (pal.id) {
        "syndex-night" -> HubColors(true, Color(0xFF2FBF2F), Color(0xFFFAB219), Color(0xFFE66767), Color(0xFF5D5C57), Color(0xFF0A0B0C), Color(0xFFD7DAE0), Color(0xFF8B919C), Color(0xFFEC835A))
        "syndex-day" -> HubColors(false, Color(0xFF0CA30C), Color(0xFFC98500), Color(0xFFD03B3B), Color(0xFFA8A69F), Color(0xFF101113), Color(0xFFD7DAE0), Color(0xFF8B919C), Color(0xFFD9692F))
        // terminal: a shade below the palette's page in dark mode (keeps the palette's hue), deep ink in light mode
        else -> HubColors(isDark, Color(pal.good), Color(pal.warn), Color(pal.crit), Color(pal.neutral),
            if (isDark) lerp(Color(pal.page), Color.Black, 0.45f) else lerp(Color(pal.ink), Color.Black, 0.55f),
            if (isDark) Color(pal.ink) else Color(0xFFE3E6EB), if (isDark) Color(pal.muted) else Color(0xFF9AA1AC), Color(pal.serious),
            palette = (1..8).associate { "--s$it" to pal.series[it - 1] } + ("--neutral" to pal.neutral))
    }
    androidx.compose.runtime.CompositionLocalProvider(LocalHub provides hub) {
        MaterialTheme(colorScheme = scheme, typography = SyndexTypography, shapes = SyndexShapes, content = content)
    }
}

private fun on(c: Color) = if (c.luminance() > 0.45f) Color(0xFF101114) else Color.White

/** Material roles from a web palette: accent -> primary, syn -> tertiary, page/surface steps -> containers. */
fun schemeOf(p: Palette): ColorScheme {
    val page = Color(p.page); val surf = Color(p.surface); val s2 = Color(p.surface2); val s3 = Color(p.surface3)
    val ink = Color(p.ink); val acc = Color(p.accent); val syn = Color(p.syn); val crit = Color(p.crit)
    val accC = lerp(surf, acc, 0.28f); val synC = lerp(surf, syn, 0.28f); val critC = lerp(surf, crit, 0.25f)
    val common = { b: ColorScheme ->
        b.copy(
            primary = acc, onPrimary = on(acc), primaryContainer = accC, onPrimaryContainer = ink, inversePrimary = acc,
            secondary = Color(p.ink2), onSecondary = page, secondaryContainer = s3, onSecondaryContainer = ink,
            tertiary = syn, onTertiary = on(syn), tertiaryContainer = synC, onTertiaryContainer = ink,
            background = page, onBackground = ink, surface = page, onSurface = ink, surfaceVariant = s3, onSurfaceVariant = Color(p.muted),
            surfaceContainerLowest = if (p.dark) lerp(page, Color.Black, 0.25f) else surf, surfaceContainerLow = surf, surfaceContainer = s2,
            surfaceContainerHigh = s3, surfaceContainerHighest = lerp(s3, ink, 0.08f), surfaceTint = acc, surfaceBright = s3, surfaceDim = page,
            inverseSurface = ink, inverseOnSurface = page, outline = Color(p.axis), outlineVariant = Color(p.grid),
            error = crit, onError = on(crit), errorContainer = critC, onErrorContainer = ink,
        )
    }
    return common(if (p.dark) darkColorScheme() else lightColorScheme())
}
