package dk.tdgs.agents

import androidx.compose.ui.graphics.Color
import dk.tdgs.agents.notify.WidgetState
import dk.tdgs.agents.notify.widgetLine
import dk.tdgs.agents.ui.PALETTES
import dk.tdgs.agents.ui.contrast
import dk.tdgs.agents.ui.onColor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DesignTest {
    /** Text on a status-coloured button or badge stays readable in every palette (WCAG AA large text / UI: 3:1; we ask 4.5 where possible). */
    @Test fun onColorReadableOnEveryStatusColour() {
        PALETTES.forEach { p ->
            listOf("good" to p.good, "warn" to p.warn, "crit" to p.crit, "accent" to p.accent, "syn" to p.syn).forEach { (n, v) ->
                val bg = Color(v)
                val c = contrast(bg, onColor(bg))
                assertTrue("${p.id} $n: contrast $c", c >= 3.0f)
            }
        }
    }

    @Test fun onColorPicksDarkOnPaleGreen() {
        assertEquals(Color(0xFF101114), onColor(Color(0xFF50FA7B))) // Dracula green
        assertEquals(Color.White, onColor(Color(0xFF1D61A1)))
    }

    @Test fun widgetLines() {
        val now = 10_000_000L
        assertEquals("stale", widgetLine(null, now).third)
        assertEquals("stale", widgetLine(WidgetState(0, 0, 0, 0, 0, now - 3_600_000), now).third)
        assertEquals(Triple("2 down", "1 need you · updated 0s ago", "crit"), widgetLine(WidgetState(1, 0, 2, 0, 0, now), now))
        assertEquals("1 to approve", widgetLine(WidgetState(3, 1, 0, 0, 0, now), now).first)
        assertEquals("warn", widgetLine(WidgetState(0, 0, 0, 4, 0, now), now).third)
        assertEquals(Triple("All clear", "2 agents working · updated 0s ago", "ok"), widgetLine(WidgetState(0, 0, 0, 0, 2, now), now))
    }
}
