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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.outlined.DarkMode
import androidx.compose.material.icons.outlined.LightMode
import androidx.compose.material3.Icon
import androidx.compose.ui.Alignment
import androidx.compose.ui.graphics.vector.ImageVector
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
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
    SyndexCard {
        Column(verticalArrangement = Arrangement.spacedBy(Space.m)) {
            ModeTitle(Icons.Outlined.DarkMode, "Dark theme")
            PaletteGrid(DARK_PALETTES, dark, ::pick)
            ModeTitle(Icons.Outlined.LightMode, "Light theme", Modifier.padding(top = Space.s))
            PaletteGrid(LIGHT_PALETTES, light, ::pick)
        }
    }
}

@Composable
private fun ModeTitle(icon: ImageVector, text: String, modifier: Modifier = Modifier) {
    Row(modifier, verticalAlignment = Alignment.CenterVertically) {
        Icon(icon, null, Modifier.size(16.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.width(Space.s))
        Overline(text)
    }
}

@Composable
private fun PaletteGrid(list: List<Palette>, selected: String, onPick: (Palette) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(Space.s)) {
        list.chunked(2).forEach { row ->
            Row(horizontalArrangement = Arrangement.spacedBy(Space.s), modifier = Modifier.fillMaxWidth()) {
                row.forEach { PaletteCard(it, it.id == selected, Modifier.weight(1f)) { onPick(it) } }
                if (row.size == 1) Spacer(Modifier.weight(1f))
            }
        }
    }
}

@Composable
private fun PaletteCard(pal: Palette, on: Boolean, modifier: Modifier, onClick: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    val shape = RoundedCornerShape(Radius.s)
    Column(
        modifier.clip(shape)
            .border(if (on) BorderStroke(2.dp, cs.primary) else BorderStroke(1.dp, cs.outlineVariant), shape)
            .background(cs.surfaceContainerLow)
            .clickable(role = Role.RadioButton, onClick = onClick)
            .semantics { selected = on; contentDescription = "${pal.name} theme, ${pal.from}" }
            .padding(Space.s),
    ) {
        // preview in the palette's own colours: top bar with accent, a pane of text lines, series dots
        Column(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(Radius.chip)).background(Color(pal.page)).border(1.dp, Color(pal.grid), RoundedCornerShape(Radius.chip)).padding(Space.s),
            verticalArrangement = Arrangement.spacedBy(Space.xs),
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
        Row(Modifier.padding(start = Space.xxs, top = Space.s), verticalAlignment = Alignment.CenterVertically) {
            Text(pal.name, Modifier.weight(1f), style = MaterialTheme.typography.labelLarge, maxLines = 1, overflow = TextOverflow.Ellipsis,
                color = if (on) cs.primary else cs.onSurface)
            if (on) Icon(Icons.Filled.CheckCircle, "Selected", Modifier.size(16.dp), tint = cs.primary)
        }
        Text(pal.from, style = MaterialTheme.typography.labelSmall, color = cs.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(start = Space.xxs))
    }
}
