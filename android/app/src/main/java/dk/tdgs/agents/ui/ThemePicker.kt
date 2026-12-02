package dk.tdgs.agents.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dk.tdgs.agents.data.Prefs

/** Settings > Appearance: mode chips and one grid of palette cards per mode. Same choices as the web Settings page. */
@Composable
fun ThemePicker(p: Prefs) {
    var mode by remember { mutableStateOf(p.themeMode) }
    var dark by remember { mutableStateOf(p.paletteDark) }
    var light by remember { mutableStateOf(p.paletteLight) }
    SectionTitle("Appearance", "Pick a light and a dark theme. Match system follows the phone's dark mode.")
    Chips(listOf("system" to "Match system", "light" to "Light", "dark" to "Dark"), mode) { mode = it; p.themeMode = it; p.changed() }
    fun pick(pal: Palette) {
        if (pal.dark) { dark = pal.id; p.paletteDark = pal.id } else { light = pal.id; p.paletteLight = pal.id }
        if (mode != "system") { mode = if (pal.dark) "dark" else "light"; p.themeMode = mode }   // show what was picked
        p.changed()
    }
    Text("Dark theme", style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(top = 6.dp))
    PaletteGrid(DARK_PALETTES, dark, ::pick)
    Text("Light theme", style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(top = 6.dp))
    PaletteGrid(LIGHT_PALETTES, light, ::pick)
}

@Composable
private fun PaletteGrid(list: List<Palette>, selected: String, onPick: (Palette) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        list.chunked(2).forEach { row ->
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                row.forEach { PaletteCard(it, it.id == selected, Modifier.weight(1f)) { onPick(it) } }
                if (row.size == 1) Spacer(Modifier.weight(1f))
            }
        }
    }
}

@Composable
private fun PaletteCard(pal: Palette, on: Boolean, modifier: Modifier, onClick: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    val shape = RoundedCornerShape(12.dp)
    Column(
        modifier.clip(shape)
            .border(if (on) BorderStroke(2.dp, cs.primary) else BorderStroke(1.dp, cs.outlineVariant), shape)
            .background(cs.surfaceContainerLow)
            .clickable(role = Role.RadioButton, onClick = onClick)
            .semantics { selected = on; contentDescription = "${pal.name} theme, ${pal.from}" }
            .padding(6.dp),
    ) {
        // preview in the palette's own colours: top bar with accent, a pane of text lines, series dots
        Column(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).background(Color(pal.page)).border(1.dp, Color(pal.grid), RoundedCornerShape(8.dp)).padding(6.dp),
            verticalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            Row(Modifier.fillMaxWidth().height(9.dp).clip(RoundedCornerShape(3.dp)).background(Color(pal.surface))) {
                Box(Modifier.width(20.dp).height(9.dp).background(Color(pal.accent)))
            }
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(4.dp)).background(Color(pal.surface)).padding(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Box(Modifier.fillMaxWidth().height(4.dp).clip(CircleShape).background(Color(pal.ink)))
                Box(Modifier.fillMaxWidth(0.7f).height(4.dp).clip(CircleShape).background(Color(pal.muted)))
                Box(Modifier.fillMaxWidth(0.45f).height(4.dp).clip(CircleShape).background(Color(pal.syn)))
            }
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                pal.series.take(6).forEach { Box(Modifier.size(9.dp).clip(CircleShape).background(Color(it))) }
            }
        }
        Text(pal.name + if (on) "  ✓" else "", fontWeight = FontWeight.SemiBold, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis,
            color = if (on) cs.primary else cs.onSurface, modifier = Modifier.padding(start = 3.dp, top = 5.dp))
        Text(pal.from, fontSize = 11.5.sp, color = cs.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(start = 3.dp))
    }
}
