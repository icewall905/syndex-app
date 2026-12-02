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
    var msg by remember { mutableStateOf<String?>(null) }
    var live by remember { mutableStateOf(p.liveAlerts) }
    var poll by remember { mutableStateOf(p.pollSeconds) }
    var nA by remember { mutableStateOf(p.notifyApprovals) }
    var nI by remember { mutableStateOf(p.notifyInbox) }
    var nD by remember { mutableStateOf(p.notifyDispatch) }
    var nF by remember { mutableStateOf(p.notifyFailures) }
    if (onBack != null) BackHandler { onBack() }

    fun saveToggles() {
        p.liveAlerts = live; p.pollSeconds = poll
        p.notifyApprovals = nA; p.notifyInbox = nI; p.notifyDispatch = nD; p.notifyFailures = nF
        AlertService.sync(ctx)
    }

    val connection: @Composable () -> Unit = {
        if (firstRun) Text("Sign in with the same username and password as the Syndex web page. They stay on this phone.", style = MaterialTheme.typography.bodyMedium)
        OutlinedTextField(url, { url = it }, label = { Text("Hub URL") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri))
        OutlinedTextField(user, { user = it }, label = { Text("Username") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(pass, { pass = it }, label = { Text("Password") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
        msg?.let { Text(it, color = if (it.startsWith("✓")) LocalHub.current.good else LocalHub.current.crit, style = MaterialTheme.typography.bodySmall) }
        Button(enabled = !testing && url.isNotBlank() && user.isNotBlank() && pass.isNotBlank(), modifier = Modifier.fillMaxWidth().height(50.dp), onClick = {
            testing = true; msg = null
            scope.launch {
                val old = Triple(p.baseUrl, p.user, p.password)
                p.baseUrl = url.ifBlank { Prefs.DEFAULT_URL }; p.user = user.trim(); p.password = pass
                try {
                    val ov = Api(p).overview()
                    msg = "✓ Connected · ${ov.agents.size} agents"
                    saveToggles(); p.changed(); onSaved()
                } catch (e: Exception) {
                    p.baseUrl = old.first; p.user = old.second; p.password = old.third
                    msg = "✕ ${e.message}"
                }
                testing = false
            }
        }) { Text(if (testing) "Checking…" else if (firstRun) "Connect" else "Test & save") }
    }

    Scaffold(topBar = {
        TopAppBar(title = { Text(if (firstRun) "Connect to your hub" else "Settings", fontWeight = FontWeight.SemiBold) },
            navigationIcon = { if (onBack != null) IconButton(onClick = { saveToggles(); onBack() }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
            actions = { onSearch?.let { SearchAction(it, enabled = !testing) } })
    }) { pad ->
        Column(Modifier.padding(pad).fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            if (firstRun) {
                connection()
            } else {
                ThemePicker(p)

                SectionTitle("Hub settings", "The same settings as the Syndex web page. Agent settings apply from the next run.")
                HUB_SECTIONS.forEach { sec ->
                    Panel(onClick = { saveToggles(); vm.go(Screen.HubSettings(sec.key)) }) {
                        Text(sec.title, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
                        Text(sec.short, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }


                SectionTitle("Notifications", "Tapping one opens the item here")
                if (!Notifier.allowed(ctx)) OutlinedButton(onClick = {
                    ctx.startActivity(Intent(AndroidSettings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(AndroidSettings.EXTRA_APP_PACKAGE, ctx.packageName))
                }) { Text("Notifications are off - turn them on") }
                Toggle("Command approvals", "Approve or deny from the notification (unlock needed)", nA) { nA = it; saveToggles() }
                Toggle("New Inbox items", "Down monitors, Wazuh issues, failed agents", nI) { nI = it; saveToggles() }
                Toggle("Dispatcher reports", "A dispatched agent finished", nD) { nD = it; saveToggles() }
                Toggle("Failed runs", "Any agent run that errored", nF) { nF = it; saveToggles() }

                SectionTitle("Delivery", "Without a push service the phone asks the hub. The watcher keeps a silent notification while it runs.")
                Toggle("Live watcher", "Check every ${pollLabel(poll)}. Off: every 15 min (Android's minimum), too slow for approvals.", live) { live = it; saveToggles() }
                if (live) Chips(listOf(30, 60, 120, 300).map { it.toString() to pollLabel(it) }, poll.toString()) { poll = it.toInt(); saveToggles() }
                val pm = ctx.getSystemService(PowerManager::class.java)
                if (live && !pm.isIgnoringBatteryOptimizations(ctx.packageName)) OutlinedButton(onClick = {
                    ctx.startActivity(Intent(AndroidSettings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:${ctx.packageName}")))
                }) { Text("Let the watcher run in the background") }
                Text(
                    if (p.lastPollError.isNotBlank()) "Last check failed: ${p.lastPollError}" else "Last check ${ago(p.lastPollOk.takeIf { it > 0 })}",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedButton(onClick = {
                    vm.snack("Checking now…"); vm.refresh(true)
                }) { Text("Check now") }

                SectionTitle("Connection", "Hub address and the account this phone signs in with")
                connection()

                SectionTitle("About")
                Text("Syndex ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})", style = MaterialTheme.typography.bodySmall)
                OutlinedButton(onClick = {
                    p.password = ""; p.seen = null; p.changed(); AlertService.sync(ctx)
                    onBack?.invoke()
                }) { Text("Sign out") }
                Spacer(Modifier.height(24.dp))
            }
        }
    }
}

private fun pollLabel(s: Int) = if (s < 60) "${s}s" else "${s / 60} min"

@Composable
private fun Toggle(title: String, sub: String, on: Boolean, set: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(on, set)
    }
}
