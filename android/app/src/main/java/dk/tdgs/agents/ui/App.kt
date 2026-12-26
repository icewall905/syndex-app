package dk.tdgs.agents.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.outlined.Groups
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.automirrored.outlined.MenuBook
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Inbox
import androidx.compose.material.icons.outlined.MonitorHeart
import androidx.compose.material.icons.outlined.MoreHoriz
import androidx.compose.material.icons.outlined.SmartToy
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Speed
import androidx.compose.material.icons.outlined.Router
import androidx.compose.material.icons.outlined.Insights
import androidx.compose.material.icons.outlined.AccountTree
import androidx.compose.foundation.layout.height
import androidx.compose.ui.draw.clip
import androidx.compose.foundation.clickable
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ListItem
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.size
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import dk.tdgs.agents.R
import dk.tdgs.agents.data.ciFallbackName
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AgentsApp(vm: AppVm, onConfigured: () -> Unit) {
    val version by vm.prefs.version.collectAsStateWithLifecycle()
    androidx.compose.runtime.key(version) {}
    if (!vm.prefs.configured) {
        SettingsScreen(vm, firstRun = true, onSaved = { onConfigured(); vm.refresh(true) }, onBack = null)
        return
    }
    val ov by vm.overview.collectAsStateWithLifecycle()
    val loading by vm.loading.collectAsStateWithLifecycle()
    val snack = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    LaunchedEffect(Unit) {
        vm.snacks.collect { s ->
            scope.launch {
                val r = snack.showSnackbar(s.text, actionLabel = if (s.undo != null) "Undo" else null,
                    duration = if (s.undo != null || s.error) SnackbarDuration.Long else SnackbarDuration.Short)
                if (r == SnackbarResult.ActionPerformed) try { s.undo?.invoke(); vm.snack("Undone") } catch (e: Exception) { vm.snack("Undo failed: ${e.message}", true) }
            }
        }
    }
    val screen = vm.stack.last()
    var more by rememberSaveable { mutableStateOf(false) }
    var search by rememberSaveable { mutableStateOf(false) }
    val openSearch = { search = true }
    LaunchedEffect(version) { vm.refreshRole() }
    if (search) GlobalSearchSheet(vm, onDismiss = { search = false })
    val screenState = rememberSaveableStateHolder()
    BackHandler(enabled = vm.stack.size > 1) { vm.back() }

    val screenKey = "${vm.stack.size}:$screen:${vm.tab.value}"
    if (screen is Screen.Settings || screen is Screen.HubSettings || screen is Screen.WikiEdit) {
        screenState.SaveableStateProvider(screenKey) {
            when (screen) {
                Screen.Settings -> SettingsScreen(vm, firstRun = false,
                    onSaved = { onConfigured(); vm.back(); vm.refresh(true) }, onBack = { vm.back() }, onSearch = openSearch)
                is Screen.HubSettings -> HubSettingsScreen(vm, screen.section, onBack = { vm.back() }, onSearch = openSearch)
                is Screen.WikiEdit -> WikiEditScreen(vm, screen, onBack = {
                    screenState.removeState(screenKey)
                    vm.back()
                }, onSearch = openSearch)
            }
        }
        return
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snack) },
        topBar = {
            Column {
                TopAppBar(
                    title = {
                        Text(when (screen) {
                            is Screen.AgentS -> ov?.agent(screen.slug)?.name ?: screen.slug
                            is Screen.RunS -> "Run #${screen.id}"
                            is Screen.Cis -> if (screen.pickBlast) "Blast radius" else "Configuration items"
                            is Screen.Ci -> screen.name.ifBlank { ciFallbackName(screen.key) }
                            is Screen.Blast -> "Blast radius"
                            is Screen.Quality -> "Data quality"
                            is Screen.Incidents -> "Incidents"
                            is Screen.Incident -> screen.ticket
                            Screen.Health -> "Service health"
                            is Screen.WikiPage -> screen.title.ifBlank { "Wiki" }
                            Screen.Statistics -> "Statistics"
                            else -> vm.tab.value.label
                        }, fontWeight = FontWeight.SemiBold, maxLines = 1)
                    },
                    navigationIcon = {
                        if (vm.stack.size > 1) IconButton(onClick = { vm.back() }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") }
                        else Image(painterResource(R.drawable.ic_brand), "Syndex", Modifier.padding(start = 16.dp, end = 4.dp).size(26.dp))
                    },
                    actions = {
                        WorkingAgentsAction(vm, ov)
                        SearchAction(openSearch)
                        if (screen is Screen.Home) IconButton(onClick = { vm.go(Screen.Settings) }) { Icon(Icons.Outlined.Settings, "Settings") }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
                )
                if (loading && ov == null) LinearProgressIndicator(Modifier.fillMaxWidth())
            }
        },
        bottomBar = {
            // Four main screens one tap away; Agents, Assistant, History, Wiki and Settings sit in the More sheet (no sideways-scrolling tabs)
            if (screen is Screen.Home) NavigationBar {
                val n = ov?.let { it.needsYou(it.hiddenKeys(vm.cleared.value)) } ?: 0
                val (down, warn) = vm.healthBadge.value
                Tab.entries.filter { it.main }.forEach { t ->
                    NavigationBarItem(vm.tab.value == t, {
                        if (t == Tab.Health && (down > 0 || warn > 0) && vm.tab.value != t) vm.healthSeg.value = if (down > 0) "down" else "degraded"
                        vm.selectTab(t)
                    }, icon = {
                        when {
                            t == Tab.Needs && n > 0 -> BadgedBox(badge = { Badge { Text("$n") } }) { Icon(tabIcon(t), null) }
                            t == Tab.Health && (down > 0 || warn > 0) -> BadgedBox(badge = { HealthBadge(down, warn) }) { Icon(tabIcon(t), null) }
                            else -> Icon(tabIcon(t), null)
                        }
                    }, label = { Text(t.short, maxLines = 1) })
                }
                NavigationBarItem(!vm.tab.value.main || more, { more = true },
                    icon = { Icon(Icons.Outlined.MoreHoriz, null) }, label = { Text(if (vm.tab.value.main) "More" else vm.tab.value.short, maxLines = 1) })
            }
        },
    ) { pad ->
        val m = Modifier.padding(pad)
        screenState.SaveableStateProvider(screenKey) {
            when (screen) {
                is Screen.AgentS -> AgentScreen(vm, screen.slug, m)
                is Screen.RunS -> RunScreen(vm, screen.slug, screen.id, m, followLive = screen.live)
                is Screen.Cis -> CisScreen(vm, screen, m)
                is Screen.Ci -> CiScreen(vm, screen, m)
                is Screen.Blast -> BlastScreen(vm, screen, m)
                is Screen.Quality -> QualityScreen(vm, screen, m)
                is Screen.Incidents -> IncidentsScreen(vm, screen, m)
                is Screen.Incident -> IncidentScreen(vm, screen, m)
                Screen.Health -> HealthScreen(vm, m)
                is Screen.WikiPage -> WikiPageScreen(vm, screen, m)
                Screen.Statistics -> StatisticsScreen(vm, m)
                else -> when (vm.tab.value) {
                    Tab.Needs -> NeedsScreen(vm, m)
                    Tab.Activity -> ActivityScreen(vm, m)
                    Tab.Agents -> AgentsScreen(vm, m)
                    Tab.Assistant -> AssistantScreen(vm, m)
                    Tab.Lab -> CmdbScreen(vm, m)
                    Tab.Incidents -> IncidentsScreen(vm, Screen.Incidents(), m)
                    Tab.Health -> HealthScreen(vm, m)
                    Tab.Wiki -> WikiHomeScreen(vm, m)
                    Tab.Security -> SecurityScreen(vm, m)
                    Tab.Uptime -> UptimeScreen(vm, m)
                    Tab.Devices -> DevicesScreen(vm, m)
                    Tab.Metrics -> MetricsScreen(vm, m)
                    Tab.Map -> MapScreen(vm, m)
                }
            }
        }
    }
    if (more) MoreSheet(vm) { more = false }
}


/** The More sheet: every home screen not on the bottom bar, as a grid of tiles, plus Settings. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MoreSheet(vm: AppVm, onDismiss: () -> Unit) {
    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(Modifier.padding(start = Space.l, end = Space.l, bottom = Space.xl)) {
            Text("Everything else", style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(start = Space.xs, bottom = Space.m))
            val items = Tab.entries.filter { !it.main }
            items.chunked(3).forEach { row ->
                androidx.compose.foundation.layout.Row(Modifier.fillMaxWidth().padding(bottom = Space.s),
                    horizontalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(Space.s)) {
                    row.forEach { t -> MoreTile(t.short, tabIcon(t), vm.tab.value == t, Modifier.weight(1f)) { vm.selectTab(t); onDismiss() } }
                    repeat(3 - row.size) { androidx.compose.foundation.layout.Spacer(Modifier.weight(1f)) }
                }
            }
            HorizontalDivider(Modifier.padding(vertical = Space.s))
            ListItem(headlineContent = { Text("Settings") }, leadingContent = { Icon(Icons.Outlined.Settings, null) },
                colors = androidx.compose.material3.ListItemDefaults.colors(containerColor = androidx.compose.ui.graphics.Color.Transparent),
                modifier = Modifier.clip(androidx.compose.foundation.shape.RoundedCornerShape(Radius.s)).clickable { onDismiss(); vm.go(Screen.Settings) })
        }
    }
}

@Composable
private fun MoreTile(label: String, icon: ImageVector, selected: Boolean, modifier: Modifier, onClick: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    androidx.compose.material3.Surface(onClick = onClick, modifier = modifier.height(88.dp), shape = androidx.compose.foundation.shape.RoundedCornerShape(Radius.card),
        color = if (selected) cs.primaryContainer else cs.surfaceContainerHigh) {
        Column(Modifier.fillMaxWidth().padding(Space.s), horizontalAlignment = androidx.compose.ui.Alignment.CenterHorizontally,
            verticalArrangement = androidx.compose.foundation.layout.Arrangement.Center) {
            Icon(icon, null, tint = if (selected) cs.onPrimaryContainer else cs.primary)
            androidx.compose.foundation.layout.Spacer(Modifier.height(Space.s))
            Text(label, style = MaterialTheme.typography.labelLarge, maxLines = 1, color = if (selected) cs.onPrimaryContainer else cs.onSurface)
        }
    }
}

private fun tabIcon(t: Tab): ImageVector = when (t) {
    Tab.Needs -> Icons.Outlined.Inbox
    Tab.Health -> Icons.Outlined.MonitorHeart
    Tab.Incidents -> Icons.Outlined.WarningAmber
    Tab.Lab -> Icons.Outlined.Hub
    Tab.Agents -> Icons.Outlined.Groups
    Tab.Assistant -> Icons.Outlined.SmartToy
    Tab.Activity -> Icons.Outlined.History
    Tab.Wiki -> Icons.AutoMirrored.Outlined.MenuBook
    Tab.Security -> Icons.Outlined.Shield
    Tab.Uptime -> Icons.Outlined.Speed
    Tab.Devices -> Icons.Outlined.Router
    Tab.Metrics -> Icons.Outlined.Insights
    Tab.Map -> Icons.Outlined.AccountTree
}

/** Red count when CIs are down, amber when only degraded (stale backups...), like the web top bar. */
@Composable
fun HealthBadge(down: Int, warn: Int) {
    val h = LocalHub.current
    if (down > 0) Badge(containerColor = h.crit, contentColor = onColor(h.crit)) { Text("$down") }
    else Badge(containerColor = h.warn, contentColor = onColor(h.warn)) { Text("$warn") }
}
