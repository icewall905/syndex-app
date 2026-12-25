package dk.tdgs.agents.ui

import android.annotation.SuppressLint
import android.content.Intent
import android.net.Uri
import android.os.PowerManager
import android.provider.Settings as AndroidSettings
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.outlined.Logout
import androidx.compose.material.icons.automirrored.outlined.OpenInNew
import androidx.compose.material.icons.outlined.BatteryAlert
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Build
import androidx.compose.material.icons.outlined.Gavel
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Inbox
import androidx.compose.material.icons.outlined.Insights
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.NotificationsOff
import androidx.compose.material.icons.outlined.Person
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.SmartToy
import androidx.compose.material.icons.outlined.Sync
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.TextButton
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import dk.tdgs.agents.BuildConfig
import dk.tdgs.agents.data.Api
import dk.tdgs.agents.data.Prefs
import dk.tdgs.agents.data.ago
import dk.tdgs.agents.notify.AlertService
import dk.tdgs.agents.notify.Notifier
import kotlinx.coroutines.launch

@SuppressLint("BatteryLife")
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(vm: AppVm, firstRun: Boolean, onSaved: () -> Unit, onBack: (() -> Unit)?, onSearch: (() -> Unit)? = null) {
    val p = vm.prefs
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var url by remember { mutableStateOf(p.baseUrl) }
    var user by remember { mutableStateOf(p.user) }
    var pass by remember { mutableStateOf(p.password) }
    var testing by remember { mutableStateOf(false) }
    var msg by remember { mutableStateOf<Pair<Boolean, String>?>(null) }   // ok, text
    var live by remember { mutableStateOf(p.liveAlerts) }
    var poll by remember { mutableStateOf(p.pollSeconds) }
    var nA by remember { mutableStateOf(p.notifyApprovals) }
    var nI by remember { mutableStateOf(p.notifyInbox) }
    var nD by remember { mutableStateOf(p.notifyDispatch) }
    var nF by remember { mutableStateOf(p.notifyFailures) }
    var nR by remember { mutableStateOf(p.notifyRepairs) }
    if (onBack != null) BackHandler { onBack() }

    fun saveToggles() {
        p.liveAlerts = live; p.pollSeconds = poll
        p.notifyApprovals = nA; p.notifyInbox = nI; p.notifyDispatch = nD; p.notifyFailures = nF; p.notifyRepairs = nR
        AlertService.sync(ctx)
    }

    val connection: @Composable () -> Unit = {
        if (firstRun) Text("Sign in with the same username and password as the Syndex web page. They stay on this phone.", style = MaterialTheme.typography.bodyMedium)
        OutlinedTextField(url, { url = it }, label = { Text("Hub URL") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            leadingIcon = { Icon(Icons.Outlined.Link, null) }, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri))
        OutlinedTextField(user, { user = it }, label = { Text("Username") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            leadingIcon = { Icon(Icons.Outlined.Person, null) })
        OutlinedTextField(pass, { pass = it }, label = { Text("Password") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            leadingIcon = { Icon(Icons.Outlined.Key, null) },
            visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
        RowStatus(msg)
        Button(enabled = !testing && url.isNotBlank() && user.isNotBlank() && pass.isNotBlank(), modifier = Modifier.fillMaxWidth().height(50.dp), onClick = {
            testing = true; msg = null
            scope.launch {
                val old = Triple(p.baseUrl, p.user, p.password)
                p.baseUrl = url.ifBlank { Prefs.DEFAULT_URL }; p.user = user.trim(); p.password = pass
                try {
                    val ov = Api(p).overview()
                    msg = true to "Connected · ${ov.agents.size} agents"
                    saveToggles(); p.changed(); onSaved()
                } catch (e: Exception) {
                    p.baseUrl = old.first; p.user = old.second; p.password = old.third
                    msg = false to (e.message ?: "Could not connect")
                }
                testing = false
            }
        }) {
            if (testing) { CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary); Spacer(Modifier.width(Space.s)) }
            Text(if (testing) "Checking…" else if (firstRun) "Connect" else "Test & save")
        }
    }

    Scaffold(topBar = {
        TopAppBar(title = { Text(if (firstRun) "Connect to your hub" else "Settings", fontWeight = FontWeight.SemiBold) },
            navigationIcon = { if (onBack != null) IconButton(onClick = { saveToggles(); onBack() }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
            actions = { onSearch?.let { SearchAction(it, enabled = !testing) } })
    }) { pad ->
        Column(Modifier.padding(pad).fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(ScreenPad),
            verticalArrangement = Arrangement.spacedBy(Space.gap)) {
            if (firstRun) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconTile(Icons.Outlined.Hub, MaterialTheme.colorScheme.tertiary, size = 48.dp); Spacer(Modifier.width(Space.m))
                    Text("Syndex", style = MaterialTheme.typography.headlineSmall)
                }
                SyndexCard { Column(verticalArrangement = Arrangement.spacedBy(Space.m)) { connection() } }
            } else {
                ThemePicker(p)

                SectionHeader("Hub settings", "The same settings as the Syndex web page. Agent settings apply from the next run.")
                SyndexCard(padding = 0.dp) {
                    NavRow(Icons.Outlined.Insights, MaterialTheme.colorScheme.primary, "Statistics", "Incidents, agent activity and health checks") {
                        saveToggles(); vm.go(Screen.Statistics)
                    }
                    HUB_SECTIONS.filter { !it.admin || vm.isAdmin }.forEach { sec ->
                        HorizontalDivider(Modifier.padding(start = 64.dp), color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f))
                        NavRow(hubSectionIcon(sec.key), hubSectionTint(sec.key), sec.title, sec.short) { saveToggles(); vm.go(Screen.HubSettings(sec.key)) }
                    }
                }

                SectionHeader("Notifications", "Tapping one opens the item here")
                if (!Notifier.allowed(ctx)) SyndexCard(accent = LocalHub.current.warn, onClick = {
                    ctx.startActivity(Intent(AndroidSettings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(AndroidSettings.EXTRA_APP_PACKAGE, ctx.packageName))
                }) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        IconTile(Icons.Outlined.NotificationsOff, LocalHub.current.warn); Spacer(Modifier.width(Space.m))
                        Column(Modifier.weight(1f)) {
                            Text("Notifications are off", style = MaterialTheme.typography.titleSmall)
                            Text("Tap to turn them on in Android settings", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Icon(Icons.AutoMirrored.Outlined.OpenInNew, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                SyndexCard {
                    Column(verticalArrangement = Arrangement.spacedBy(Space.m)) {
                        val h = LocalHub.current
                        Toggle(Icons.Outlined.Gavel, h.warn, "Approvals", "Commands, repairs and CMDB changes. Commands can be approved from the notification.", nA) { nA = it; saveToggles() }
                        Toggle(Icons.Outlined.Inbox, MaterialTheme.colorScheme.primary, "Outages and Inbox items", "An outage sounds after 10 minutes, at once if critical. Routine findings are silent.", nI) { nI = it; saveToggles() }
                        Toggle(Icons.Outlined.Build, h.good, "Automatic repairs", "What agents fixed without asking. Silent when it worked.", nR) { nR = it; saveToggles() }
                        Toggle(Icons.Outlined.SmartToy, h.series("--s7"), "Agent reports", "An agent you sent has finished", nD) { nD = it; saveToggles() }
                        Toggle(Icons.Outlined.ErrorOutline, h.crit, "Failed runs", "Any agent run that errored", nF) { nF = it; saveToggles() }
                    }
                }

                SectionHeader("Delivery", "Without a push service the phone asks the hub. The watcher keeps a silent notification while it runs.")
                SyndexCard {
                    Column(verticalArrangement = Arrangement.spacedBy(Space.m)) {
                        Toggle(Icons.Outlined.Sync, MaterialTheme.colorScheme.tertiary, "Live watcher",
                            "Check every ${pollLabel(poll)}. Off: every 15 min (Android's minimum), too slow for approvals.", live) { live = it; saveToggles() }
                        AnimatedVisibility(live) {
                            Chips(listOf(30, 60, 120, 300).map { it.toString() to pollLabel(it) }, poll.toString()) { poll = it.toInt(); saveToggles() }
                        }
                        val pm = ctx.getSystemService(PowerManager::class.java)
                        if (live && !pm.isIgnoringBatteryOptimizations(ctx.packageName)) OutlinedButton(onClick = {
                            ctx.startActivity(Intent(AndroidSettings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:${ctx.packageName}")))
                        }) { Icon(Icons.Outlined.BatteryAlert, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.s)); Text("Let the watcher run in the background") }
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            val failed = p.lastPollError.isNotBlank()
                            HaloDot(if (failed) LocalHub.current.crit else if (p.lastPollOk > 0) LocalHub.current.good else LocalHub.current.neutral, 5.dp)
                            Spacer(Modifier.width(Space.s))
                            Text(if (failed) "Last check failed: ${p.lastPollError}" else "Last check ${ago(p.lastPollOk.takeIf { it > 0 })}", Modifier.weight(1f),
                                style = MaterialTheme.typography.bodySmall, color = if (failed) LocalHub.current.crit else MaterialTheme.colorScheme.onSurfaceVariant)
                            TextButton(onClick = { vm.snack("Checking now…"); vm.refresh(true) }) {
                                Icon(Icons.Outlined.Refresh, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.s)); Text("Check now")
                            }
                        }
                    }
                }

                SectionHeader("Connection", "Hub address and the account this phone signs in with")
                SyndexCard { Column(verticalArrangement = Arrangement.spacedBy(Space.m)) { connection() } }

                SectionHeader("About")
                SyndexCard {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        IconTile(Icons.Outlined.Info, MaterialTheme.colorScheme.tertiary); Spacer(Modifier.width(Space.m))
                        Column(Modifier.weight(1f)) {
                            Text("Syndex ${BuildConfig.VERSION_NAME}", style = MaterialTheme.typography.titleSmall)
                            Text("Build ${BuildConfig.VERSION_CODE}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        OutlinedButton(onClick = {
                            p.password = ""; p.seen = null; p.changed(); AlertService.sync(ctx)
                            onBack?.invoke()
                        }) {
                            Icon(Icons.AutoMirrored.Outlined.Logout, null, Modifier.size(18.dp), tint = MaterialTheme.colorScheme.error); Spacer(Modifier.width(Space.s))
                            Text("Sign out", color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        }
    }
}

private fun pollLabel(s: Int) = if (s < 60) "${s}s" else "${s / 60} min"

@Composable
private fun Toggle(icon: ImageVector, tint: Color, title: String, sub: String, on: Boolean, set: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
        IconTile(icon, if (on) tint else MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.width(Space.m))
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.width(Space.s))
        Switch(on, set)
    }
}

/** One line of a grouped settings card: tinted icon tile, title, one-line summary, chevron. */
@Composable
private fun NavRow(icon: ImageVector, tint: Color, title: String, sub: String, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = Space.card, vertical = Space.m), verticalAlignment = Alignment.CenterVertically) {
        IconTile(icon, tint)
        Spacer(Modifier.width(Space.m))
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
