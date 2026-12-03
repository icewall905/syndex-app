package dk.tdgs.agents.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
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
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.automirrored.outlined.MenuBook
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material.icons.outlined.AdminPanelSettings
import androidx.compose.material.icons.outlined.Build
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Group
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Memory
import androidx.compose.material.icons.outlined.MonitorHeart
import androidx.compose.material.icons.outlined.NotificationsActive
import androidx.compose.material.icons.outlined.Person
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.Save
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Tag
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.foundation.layout.size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextOverflow
import kotlinx.coroutines.CancellationException
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import dk.tdgs.agents.data.ago
import dk.tdgs.agents.data.parseTime
import kotlinx.coroutines.launch
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom

/** The sections of the web Settings page (hub/static/settings.js SECTIONS), same keys and words. */
data class HubSection(val key: String, val title: String, val short: String, val lede: String, val admin: Boolean = false)

val HUB_SECTIONS = listOf(
    HubSection("scout", "Scout", "Inventory watch, nightly sweep, removals",
        "Keeps the device inventory: watches the router's ARP, DHCP and WireGuard tables every 5 minutes, identifies new and changed devices with one careful scan each, sweeps the LAN every night, flags devices that went quiet and fills in missing names. It only looks at hosts; it never changes them."),
    HubSection("overseer", "Overseer", "CMDB patrol", "Checks one CMDB item at a time against the real hosts and proposes a change set you approve on your phone."),
    HubSection("kuma", "Uptime responder", "Kuma DOWN alerts, approvals",
        "Investigates Uptime Kuma DOWN alerts. These also apply to the Dispatcher and Overseer plans, which share the approval gate."),
    HubSection("wazuh", "Security triage", "Wazuh alerts", "Triages Wazuh alerts of level 10 and up."),
    HubSection("wiki", "Wiki agent", "Checks wiki pages against the lab",
        "Checks wiki pages against the CMDB and the live lab (read-only lookups) and corrects what is wrong; every change is a revision you can revert, and locked pages are only flagged. Its model is the Wiki agent role under AI models, which by default waits for the other agents and runs one call at a time."),
    HubSection("llm", "AI models", "Model per agent, concurrency",
        "Which model each agent uses, and how many calls a role may run at once. Low priority roles wait while any other role has a call running, so a background agent never takes the endpoint from the ones that matter.", admin = true),
    HubSection("maintenance", "Maintenance window", "Pause automatic runs",
        "Pause automatic agent runs during backups and updates. Enter times in 24-hour format (HH:MM), using Copenhagen local time. The window can cross midnight."),
    HubSection("ntfy", "ntfy notifications", "Push a summary to an ntfy topic",
        "Get a summary when new approvals or Inbox items need your attention.", admin = true),
    HubSection("accounts", "Accounts", "Who can sign in",
        "Who can sign in to Syndex and this app. Admins can do everything; view-only accounts can look but not approve, change or run anything.", admin = true),
    HubSection("tokens", "API tokens", "For scripts and MCP",
        "For shell agents and scripts: send Authorization: Bearer <token> to the /api/... endpoints, or add Syndex as an MCP server at /mcp. Read tokens see everything but change nothing; write tokens can also dispatch, acknowledge, add notes and close findings. No token can approve a repair plan or change settings or accounts.", admin = true),
    HubSection("me", "My account", "Role, password", ""),
)

/** Leading icon and tint of a settings section (the web uses the agent's icon and colour). */
fun hubSectionIcon(key: String): ImageVector = when (key) {
    "scout" -> Icons.Outlined.Radar
    "overseer" -> Icons.Outlined.Hub
    "kuma" -> Icons.Outlined.MonitorHeart
    "wazuh" -> Icons.Outlined.Shield
    "wiki" -> Icons.AutoMirrored.Outlined.MenuBook
    "llm" -> Icons.Outlined.Memory
    "maintenance" -> Icons.Outlined.Build
    "ntfy" -> Icons.Outlined.NotificationsActive
    "accounts" -> Icons.Outlined.Group
    "tokens" -> Icons.Outlined.Key
    else -> Icons.Outlined.Person
}

@Composable
fun hubSectionTint(key: String): Color {
    val h = LocalHub.current
    return when (key) {
        "scout" -> h.series("--s7"); "overseer" -> h.series("--s1"); "kuma" -> h.series("--s3"); "wazuh" -> h.series("--s2")
        "wiki" -> h.series("--s6"); "llm" -> h.series("--s5"); "maintenance" -> h.series("--s4"); "ntfy" -> h.series("--s8")
        else -> MaterialTheme.colorScheme.tertiary
    }
}

private val ROLES = listOf("admin" to "Admin", "viewer" to "View only")
private val TIME_RE = Regex("^([01][0-9]|2[0-3]):[0-5][0-9]$")
private val NAME_RE = Regex("^[a-z0-9][a-z0-9._\\-]{1,31}$")

private fun newPassword(): String {   // readable: three groups of four, no look-alike letters (settings.js newPassword)
    val a = "abcdefghjkmnpqrstuvwxyz23456789"; val r = SecureRandom()
    return (0 until 3).joinToString("-") { (0 until 4).map { a[r.nextInt(a.length)] }.joinToString("") }
}
private fun JSONArray?.objs(): List<JSONObject> = if (this == null) emptyList() else (0 until length()).map { getJSONObject(it) }
private fun JSONObject.str(k: String) = if (isNull(k)) "" else optString(k)
private fun copy(ctx: Context, text: String) =
    (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("Syndex", text))

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HubSettingsScreen(vm: AppVm, section: String, onBack: () -> Unit, onSearch: () -> Unit) {
    val sec = HUB_SECTIONS.firstOrNull { it.key == section } ?: HUB_SECTIONS.first()
    var reload by remember { mutableIntStateOf(0) }
    var me by remember { mutableStateOf<JSONObject?>(null) }
    var data by remember { mutableStateOf<JSONObject?>(null) }
    var err by remember { mutableStateOf<String?>(null) }
    var loading by remember { mutableStateOf(true) }
    BackHandler { onBack() }
    LaunchedEffect(reload) {
        loading = true
        try {
            val m = vm.api.me(); me = m
            val admin = m.optString("role") == "admin"
            data = when (sec.key) {
                "accounts" -> if (admin) vm.api.users() else null
                "llm" -> if (admin) vm.api.llm() else null
                "tokens" -> if (admin) vm.api.tokens() else null
                "ntfy" -> if (admin) vm.api.ntfy() else null
                "me" -> null
                else -> vm.api.settings()
            }
            err = null
        } catch (e: Exception) { err = e.message ?: "Could not load" }
        loading = false
    }
    Scaffold(topBar = {
        TopAppBar(title = { Text(sec.title, fontWeight = FontWeight.SemiBold) },
            navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
            actions = { SearchAction(onSearch); IconButton(onClick = { reload++ }) { Icon(Icons.Filled.Refresh, "Reload") } })
    }) { pad ->
        Column(Modifier.padding(pad).fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(ScreenPad),
            verticalArrangement = Arrangement.spacedBy(Space.gap)) {
            if (loading && me != null) LinearProgressIndicator(Modifier.fillMaxWidth())
            if (sec.lede.isNotBlank()) Row(verticalAlignment = Alignment.Top) {
                IconTile(hubSectionIcon(sec.key), hubSectionTint(sec.key), size = 40.dp)
                Spacer(Modifier.width(Space.m))
                Text(sec.lede, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            err?.let { ErrorState("Could not load: $it") { reload++ } }
            if (me == null && loading) SkeletonList(3)
            val m = me ?: return@Column
            val ro = m.optString("role") != "admin" || m.optString("user").startsWith("token:")
            if (ro && sec.admin) {
                EmptyState(Icons.Outlined.Lock, "Admins only", "Ask an admin if you need to change this.", tint = MaterialTheme.colorScheme.onSurfaceVariant)
                return@Column
            }
            if (ro && sec.key != "me") SyndexCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Outlined.Visibility, null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant); Spacer(Modifier.width(Space.m))
                    Text("This is a view-only account: you can see every setting, but only an admin can change them.", style = MaterialTheme.typography.bodyMedium)
                }
            }
            when (sec.key) {
                "me" -> MyAccount(vm, m)
                "accounts" -> if (!ro) data?.let { Accounts(vm, m, it.optJSONArray("users").objs()) { j -> data = j } }
                "tokens" -> if (!ro) data?.let { Tokens(vm, it.optJSONArray("tokens").objs()) { reload++ } }
                "llm" -> if (!ro) data?.let { AiModels(vm, it) { j -> data = j } }
                "ntfy" -> if (!ro) data?.let { Ntfy(vm, it) { j -> data = j } }
                else -> data?.let { d ->
                    if (sec.key == "scout") ScoutBar(vm, d.optJSONObject("scout"), ro) { reload++ }
                    val rows = d.optJSONArray("settings").objs().filter { it.optString("section") == sec.key }
                    if (rows.isEmpty() && !loading) EmptyState(Icons.Outlined.Tune, "No settings here")
                    rows.forEach { SettingRow(vm, it, ro) { reload++ } }
                }
            }
        }
    }
}

/* ---------------------------------------------------------------- agent settings (lab_syndex_setting) */

@Composable
internal fun RowStatus(status: Pair<Boolean, String>?) {
    val (ok, t) = status ?: return
    val busy = ok && t.endsWith("…")
    val tone = when { busy -> MaterialTheme.colorScheme.onSurfaceVariant; ok -> LocalHub.current.good; else -> LocalHub.current.crit }
    Row(verticalAlignment = Alignment.CenterVertically) {
        if (busy) CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp, color = tone)
        else Icon(if (ok) Icons.Outlined.CheckCircle else Icons.Outlined.ErrorOutline, null, Modifier.size(16.dp), tint = tone)
        Spacer(Modifier.width(Space.s))
        Text(t, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold, color = tone)
    }
}

private fun valueText(kind: String, v: Any?, opts: JSONObject?): String = when {
    v == null || v == JSONObject.NULL -> "–"
    kind == "bool" -> if (v == true) "on" else "off"
    kind == "enum" -> opts?.optJSONArray("choices")?.let { c -> (0 until c.length()).map { c.getJSONArray(it) }.firstOrNull { it.optString(0) == v.toString() }?.optString(1) } ?: v.toString()
    v is JSONArray -> (0 until v.length()).joinToString(", ") { v.optString(it) }.ifBlank { "none" }
    else -> v.toString()
}

@Composable
private fun SettingRow(vm: AppVm, s: JSONObject, ro: Boolean, saved: () -> Unit) {
    val key = s.optString("key"); val kind = s.optString("kind"); val opts = s.optJSONObject("opts")
    val scope = rememberCoroutineScope()
    var value by remember(s) { mutableStateOf<Any?>(s.opt("value")) }
    fun listText(v: Any?) = (v as? JSONArray)?.let { a -> (0 until a.length()).joinToString("\n") { a.optString(it) } } ?: ""
    var text by remember(s) { mutableStateOf(if (kind == "list" || kind == "cidrs") listText(value) else value?.takeIf { it != JSONObject.NULL }?.toString() ?: "") }
    var status by remember(s) { mutableStateOf<Pair<Boolean, String>?>(null) }
    var busy by remember { mutableStateOf(false) }
    val dirty = when (kind) { "list", "cidrs" -> text != listText(value); "int", "time" -> text != value?.toString(); else -> false }

    fun save(v: Any?) {
        if (kind == "time" && !TIME_RE.matches(v.toString())) { status = false to "Use 24-hour time in HH:MM format, such as 23:00."; return }
        busy = true; status = true to "Saving…"
        scope.launch {
            try {
                val r = vm.api.act("action" to "settings_set", "key" to key, "value" to v, "by" to vm.prefs.user)
                value = r.opt("value")
                if (kind == "list" || kind == "cidrs") text = listText(value) else if (kind == "int" || kind == "time") text = value.toString()
                status = true to "Saved"
                if (key.startsWith("scout.enabled") || key == "scout.run_at") saved()
            } catch (e: Exception) { status = false to (e.message ?: "Failed") }
            busy = false
        }
    }

    Panel {
        Column(verticalArrangement = Arrangement.spacedBy(Space.s)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(s.optString("label"), style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
                }
                if (kind == "bool") Switch(value == true, { on -> value = on; save(on) }, enabled = !ro && !busy)
            }
            Text(s.optString("help"), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            when (kind) {
                "enum" -> {
                    val choices = opts?.optJSONArray("choices")?.let { c -> (0 until c.length()).map { c.getJSONArray(it).let { p -> p.optString(0) to p.optString(1) } } } ?: emptyList()
                    if (ro) Text(valueText(kind, value, opts), fontWeight = FontWeight.SemiBold)
                    else Chips(choices, value?.toString() ?: "") { c -> if (c != value?.toString()) { value = c; save(c) } }
                }
                "int" -> Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                    OutlinedTextField(text, { text = it.filter { c -> c.isDigit() || c == '-' } }, singleLine = true, enabled = !ro, modifier = Modifier.weight(1f),
                        supportingText = opts?.let { o -> if (o.has("min") && o.has("max")) ({ Text("${o.optInt("min")}–${o.optInt("max")}") }) else null },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number, imeAction = ImeAction.Done),
                        keyboardActions = KeyboardActions(onDone = { if (dirty) save(text.toIntOrNull() ?: text) }))
                    if (!ro) Button(onClick = { save(text.toIntOrNull() ?: text) }, enabled = dirty && !busy) { Text("Save") }
                }
                "time" -> Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                    OutlinedTextField(text, { text = it.take(5) }, singleLine = true, enabled = !ro, modifier = Modifier.weight(1f), placeholder = { Text("HH:MM") },
                        isError = text.isNotEmpty() && !TIME_RE.matches(text),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number, imeAction = ImeAction.Done),
                        keyboardActions = KeyboardActions(onDone = { if (dirty) save(text) }))
                    if (!ro) Button(onClick = { save(text) }, enabled = dirty && !busy) { Text("Save") }
                }
                "list", "cidrs" -> {
                    OutlinedTextField(text, { text = it; if (status?.second == "Saved") status = null }, enabled = !ro, modifier = Modifier.fillMaxWidth(), minLines = 2, maxLines = 8,
                        placeholder = { Text(if (kind == "cidrs") "198.51.100.0/24" else "one per line") },
                        textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace))
                    if (!ro) Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                        Button(onClick = { save(JSONArray(text.split(Regex("[\\n,]+")).map { it.trim() }.filter { it.isNotEmpty() })) }, enabled = dirty && !busy) { Text("Save list") }
                        if (dirty) Text("Not saved yet", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            val meta = buildList {
                val dflt = s.opt("default")
                if (kind != "list" && dflt != null && dflt.toString() != value.toString()) add("Default: ${valueText(kind, dflt, opts)}")
                if (s.str("updated_by").isNotBlank()) add("Changed ${ago(parseTime(s.str("updated_at")))} by ${s.str("updated_by")}")
            }
            if (meta.isNotEmpty()) Text(meta.joinToString(" · "), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            RowStatus(status)
        }
    }
}

@Composable
private fun ScoutBar(vm: AppVm, b: JSONObject?, ro: Boolean, refresh: () -> Unit) {
    b ?: return
    val scope = rememberCoroutineScope()
    var status by remember { mutableStateOf<Pair<Boolean, String>?>(null) }
    val r = b.optJSONObject("last_run")
    val last = when {
        r == null -> "The Scout has not run yet."
        r.optString("status") == "running" -> "Running since ${ago(parseTime(r.str("started_at")))}."
        else -> {
            val sum = r.optJSONObject("summary")?.let { s -> s.keys().asSequence().joinToString(", ") { k -> "${s.opt(k)} $k" } } ?: ""
            "Last run ${ago(parseTime(r.str("started_at")))}${if (r.optBoolean("manual")) " (manual)" else ""}: " +
                (if (r.optString("status") == "error") "failed" else "${r.opt("swept")?.takeIf { it != JSONObject.NULL } ?: "?"} addresses answered") +
                (if (sum.isNotBlank()) "; $sum" else "") + "."
        }
    }
    val running = b.optBoolean("running")
    Panel {
        Text(last, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodyMedium)
        Text(if (b.str("next_run").isNotBlank()) "Next nightly run ${ago(parseTime(b.str("next_run")))}." else "Nightly run is off.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (!ro) Button(enabled = !running && status?.second != "Starting…", modifier = Modifier.padding(top = Space.s), onClick = {
            status = true to "Starting…"
            scope.launch {
                status = try { vm.api.act("action" to "scout_run"); true to "Scout started. It takes a minute or two; findings appear in Needs you." }
                catch (e: Exception) { false to "Failed: ${e.message}" }
                refresh()
            }
        }) { Text(if (running) "Running…" else "Run now") }
        RowStatus(status)
    }
}

/* ---------------------------------------------------------------- accounts (/api/users) */

@Composable
private fun Accounts(vm: AppVm, me: JSONObject, users: List<JSONObject>, update: (JSONObject) -> Unit) {
    val scope = rememberCoroutineScope()
    val ctx = LocalContext.current
    var confirm by remember { mutableStateOf<String?>(null) }
    var reset by remember { mutableStateOf<String?>(null) }
    var status by remember { mutableStateOf<Pair<String, Pair<Boolean, String>>?>(null) }   // user -> (ok, text)
    fun op(name: String, okText: String, vararg kv: Pair<String, Any?>) {
        status = name to (true to "Saving…")
        scope.launch {
            try {
                val r = vm.api.userOp(*kv)
                if ((r.optJSONArray("users")?.length() ?: 0) > 0) update(r)
                status = name to (true to okText)
            } catch (e: Exception) { status = name to (false to (e.message ?: "Failed")) }
        }
    }
    users.forEach { u ->
        val name = u.optString("name"); val self = name == me.optString("user"); val owner = u.optBoolean("owner"); val lock = owner || self
        Panel {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                IconTile(if (u.optString("role") == "admin") Icons.Outlined.AdminPanelSettings else Icons.Outlined.Person,
                    if (u.optString("role") == "admin") MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant, size = 32.dp)
                Text(name, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f, fill = false))
                if (owner) Pill("owner", MaterialTheme.colorScheme.tertiary)
                if (self) Pill("you", MaterialTheme.colorScheme.primary)
            }
            Text(if (owner) "Signs in with the password in the hub's .env. Always an admin."
                else "${if (u.str("last_login").isNotBlank()) "Last signed in " + ago(parseTime(u.str("last_login"))) else "Has not signed in yet"} · added ${ago(parseTime(u.str("created_at")))}" +
                    (if (u.str("created_by").isNotBlank()) " by ${u.str("created_by")}" else ""),
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(Space.s))
            if (lock) Text(ROLES.toMap()[u.optString("role")] ?: u.optString("role"), fontWeight = FontWeight.SemiBold)
            else {
                Chips(ROLES, u.optString("role")) { r -> if (r != u.optString("role")) op(name, "$name is now ${ROLES.toMap()[r]?.lowercase()}. They need to sign in again.", "op" to "role", "name" to name, "role" to r) }
                Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                    OutlinedButton(onClick = { reset = name }) { Text("Reset password") }
                    OutlinedButton(onClick = { confirm = name }) { Text("Remove", color = LocalHub.current.crit) }
                }
            }
            status?.takeIf { it.first == name }?.let { RowStatus(it.second) }
        }
    }
    // add an account
    var nName by remember { mutableStateOf("") }
    var nRole by remember { mutableStateOf("viewer") }
    var nPw by remember { mutableStateOf("") }
    Panel {
        Text("Add an account", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
        Text("Give them the username and password. They sign in on the web or in this app, and can change the password under My account.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Column(verticalArrangement = Arrangement.spacedBy(Space.s), modifier = Modifier.padding(top = Space.s)) {
            OutlinedTextField(nName, { nName = it.lowercase().trim() }, label = { Text("Username") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                isError = nName.isNotEmpty() && !NAME_RE.matches(nName), supportingText = { Text("2-32 lowercase letters, digits, dot, dash or underscore") })
            Chips(ROLES, nRole) { nRole = it }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                OutlinedTextField(nPw, { nPw = it }, label = { Text("Password") }, singleLine = true, modifier = Modifier.weight(1f),
                    textStyle = MaterialTheme.typography.bodyLarge.copy(fontFamily = FontFamily.Monospace))
                OutlinedButton(onClick = { nPw = newPassword() }) { Text("Generate") }
            }
            Button(enabled = NAME_RE.matches(nName) && nPw.length >= 8, onClick = {
                val name = nName; val pw = nPw
                status = "+new" to (true to "Saving…")
                scope.launch {
                    try {
                        update(vm.api.userOp("op" to "create", "name" to name, "role" to nRole, "password" to pw))
                        copy(ctx, pw)
                        status = name to (true to "Added. Password (copied): $pw")
                        nName = ""; nPw = ""
                    } catch (e: Exception) { status = "+new" to (false to (e.message ?: "Failed")) }
                }
            }) { Text("Add account") }
            status?.takeIf { it.first == "+new" }?.let { RowStatus(it.second) }
        }
    }
    confirm?.let { name ->
        AlertDialog(onDismissRequest = { confirm = null }, title = { Text("Remove $name?") },
            text = { Text("$name is signed out and can no longer sign in. You can add them again later.") },
            confirmButton = { TextButton(onClick = { confirm = null; op(name, "$name removed", "op" to "delete", "name" to name) }) { Text("Remove", color = LocalHub.current.crit) } },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Cancel") } })
    }
    reset?.let { name ->
        var pw by remember(name) { mutableStateOf(newPassword()) }
        AlertDialog(onDismissRequest = { reset = null }, title = { Text("New password for $name") },
            text = {
                Column {
                    Text("At least 8 characters. They are signed out everywhere and use this one from now on.", style = MaterialTheme.typography.bodyMedium)
                    Spacer(Modifier.height(Space.gap))
                    OutlinedTextField(pw, { pw = it }, singleLine = true, modifier = Modifier.fillMaxWidth(), textStyle = MaterialTheme.typography.bodyLarge.copy(fontFamily = FontFamily.Monospace))
                }
            },
            confirmButton = { TextButton(enabled = pw.trim().length >= 8, onClick = {
                val p = pw.trim(); reset = null; copy(ctx, p)
                op(name, "New password (copied): $p", "op" to "password", "name" to name, "password" to p)
            }) { Text("Set password") } },
            dismissButton = { TextButton(onClick = { reset = null }) { Text("Cancel") } })
    }
}

/* ---------------------------------------------------------------- API tokens (/api/tokens) */

@Composable
private fun Tokens(vm: AppVm, toks: List<JSONObject>, refresh: () -> Unit) {
    val scope = rememberCoroutineScope()
    val ctx = LocalContext.current
    var confirm by remember { mutableStateOf<String?>(null) }
    var shown by remember { mutableStateOf<JSONObject?>(null) }
    var status by remember { mutableStateOf<Pair<Boolean, String>?>(null) }
    val scopes = listOf("read" to "Read", "write" to "Read + write")
    shown?.let { t ->
        val cmd = "claude mcp add --scope user --transport http syndex ${vm.prefs.baseUrl}/mcp --header \"Authorization: Bearer ${t.optString("token")}\""
        Panel(accent = LocalHub.current.good) {
            Text("Token ${t.optString("name")}: copy it now, it is not shown again", fontWeight = FontWeight.SemiBold)
            Text(t.optString("token"), style = MonoStyle, modifier = Modifier.padding(vertical = Space.s))
            Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                OutlinedButton(onClick = { copy(ctx, t.optString("token")); status = true to "Token copied" }) { Text("Copy token") }
                OutlinedButton(onClick = { copy(ctx, cmd); status = true to "Command copied" }) { Text("Copy MCP command") }
            }
        }
    }
    if (toks.isEmpty()) EmptyState(Icons.Outlined.Key, "No tokens yet", "Make one below for scripts or an MCP client.")
    toks.forEach { t ->
        val name = t.optString("name")
        Panel {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                IconTile(Icons.Outlined.Key, if (t.optString("scope") == "write") LocalHub.current.warn else MaterialTheme.colorScheme.primary, size = 32.dp)
                Text(name, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f, fill = false), fontFamily = FontFamily.Monospace)
                Pill(scopes.toMap()[t.optString("scope")] ?: t.optString("scope"), if (t.optString("scope") == "write") LocalHub.current.warn else MaterialTheme.colorScheme.primary)
            }
            Text("${if (t.str("last_used").isNotBlank()) "Last used " + ago(parseTime(t.str("last_used"))) else "Not used yet"} · made ${ago(parseTime(t.str("created_at")))}" +
                (if (t.str("created_by").isNotBlank()) " by ${t.str("created_by")}" else ""),
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            OutlinedButton(onClick = { confirm = name }, modifier = Modifier.padding(top = Space.s)) { Text("Revoke", color = LocalHub.current.crit) }
        }
    }
    var nName by remember { mutableStateOf("") }
    var nScope by remember { mutableStateOf("read") }
    Panel {
        Text("New token", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
        Text("The token is shown once.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Column(verticalArrangement = Arrangement.spacedBy(Space.s), modifier = Modifier.padding(top = Space.s)) {
            OutlinedTextField(nName, { nName = it.lowercase().trim() }, label = { Text("Name, e.g. claude-laptop") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                isError = nName.isNotEmpty() && !NAME_RE.matches(nName))
            Chips(scopes, nScope) { nScope = it }
            Button(enabled = NAME_RE.matches(nName), onClick = {
                status = true to "Saving…"
                scope.launch {
                    try { shown = vm.api.tokenOp("op" to "create", "name" to nName, "scope" to nScope); nName = ""; status = null; refresh() }
                    catch (e: Exception) { status = false to (e.message ?: "Failed") }
                }
            }) { Text("Make token") }
        }
    }
    RowStatus(status)
    confirm?.let { name ->
        AlertDialog(onDismissRequest = { confirm = null }, title = { Text("Revoke $name?") }, text = { Text("Anything using this token stops working at once.") },
            confirmButton = { TextButton(onClick = {
                confirm = null
                scope.launch {
                    status = try { vm.api.tokenOp("op" to "revoke", "name" to name); refresh(); true to "$name revoked" } catch (e: Exception) { false to (e.message ?: "Failed") }
                }
            }) { Text("Revoke", color = LocalHub.current.crit) } },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Cancel") } })
    }
}

/* ---------------------------------------------------------------- my account */

@Composable
private fun MyAccount(vm: AppVm, me: JSONObject) {
    val scope = rememberCoroutineScope()
    val user = me.optString("user"); val role = me.optString("role")
    Panel {
        Text("Signed in as $user", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
        Text((ROLES.toMap()[role] ?: role) + if (role == "viewer") ": you can look at everything, but not approve, change or run anything. Ask an admin if you need more."
            else ": you can change anything, including who can sign in.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
    if (me.optBoolean("owner")) {
        Panel { Text("The owner password is DASHBOARD_PASSWORD in the hub's .env. Changing it there signs everyone out.", style = MaterialTheme.typography.bodyMedium) }
        return
    }
    var cur by remember { mutableStateOf("") }
    var pw by remember { mutableStateOf("") }
    var status by remember { mutableStateOf<Pair<Boolean, String>?>(null) }
    Panel {
        Text("Change password", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
        Text("At least 8 characters. Your other sign-ins (the web, another phone) need the new one.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Column(verticalArrangement = Arrangement.spacedBy(Space.s), modifier = Modifier.padding(top = Space.s)) {
            OutlinedTextField(cur, { cur = it }, label = { Text("Current password") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
            OutlinedTextField(pw, { pw = it }, label = { Text("New password") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
            Button(enabled = cur.isNotEmpty() && pw.length >= 8, onClick = {
                status = true to "Saving…"
                scope.launch {
                    status = try {
                        vm.api.userOp("op" to "password", "name" to user, "current" to cur, "password" to pw)
                        vm.prefs.password = pw   // the app signs in with it on every call
                        cur = ""; pw = ""; true to "Changed"
                    } catch (e: Exception) { false to (e.message ?: "Failed") }
                }
            }) { Text("Change password") }
            RowStatus(status)
        }
    }
}

/** Settings > AI models (hub /api/llm): primary / fallback model per role, and its concurrency limits (set_limits). */
@Composable
private fun AiModels(vm: AppVm, d: JSONObject, update: (JSONObject) -> Unit) {
    val models = d.optJSONArray("models").objs()
    val names = models.associate { it.str("id") to it.str("name").ifBlank { it.str("id") } }
    val scope = rememberCoroutineScope()
    d.optJSONArray("roles").objs().forEach { r ->
        val slug = r.str("slug")
        var status by remember(r) { mutableStateOf("") }
        var maxc by remember(r) { mutableStateOf(r.optInt("max_concurrent").toString()) }
        var wait by remember(r) { mutableStateOf(r.optInt("queue_seconds", 600).toString()) }
        var low by remember(r) { mutableStateOf(r.optBoolean("low_priority")) }
        fun run(vararg kv: Pair<String, Any?>) = scope.launch {
            status = "Saving…"
            status = try { update(vm.api.llmOp(*kv)); "Saved" } catch (e: Exception) { e.message ?: "Failed" }
        }
        fun limits() = run("op" to "set_limits", "role" to slug, "max_concurrent" to (maxc.toIntOrNull() ?: 0), "low_priority" to low, "queue_seconds" to (wait.toIntOrNull() ?: 600))
        Panel {
            Column(verticalArrangement = Arrangement.spacedBy(Space.s)) {
                Text(r.str("label"), style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                Text("syndex-$slug · ${r.str("help")}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                ModelPick("Primary", r.str("primary"), names, allowNone = false) { run("op" to "set_role", "role" to slug, "primary" to it, "fallback" to r.str("fallback").ifBlank { null }) }
                ModelPick("Fallback", r.str("fallback"), names, allowNone = true) { run("op" to "set_role", "role" to slug, "primary" to r.str("primary"), "fallback" to it) }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                    OutlinedTextField(maxc, { maxc = it.filter(Char::isDigit).take(2) }, Modifier.width(96.dp), label = { Text("At once") }, singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
                    OutlinedTextField(wait, { wait = it.filter(Char::isDigit).take(4) }, Modifier.width(110.dp), label = { Text("Wait (s)") }, singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
                    Row(verticalAlignment = Alignment.CenterVertically) { Switch(low, { low = it; limits() }); Spacer(Modifier.width(Space.s)); Text("Low priority", style = MaterialTheme.typography.bodySmall) }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    TextButton(onClick = { limits() }) { Text("Save limits") }
                    TextButton(onClick = { scope.launch {
                        status = "Asking the model…"
                        status = try { val t = vm.api.llmOp("op" to "test", "role" to slug); if (t.optBoolean("ok")) "Answered in ${t.optInt("ms") / 1000.0} s" else t.optString("error") } catch (e: Exception) { e.message ?: "Failed" }
                    } }) { Text("Test") }
                    Spacer(Modifier.width(Space.s))
                    Text(listOfNotNull(status.ifBlank { null }, r.optInt("in_flight").takeIf { it > 0 }?.let { "$it running" }).joinToString(" · "),
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Text(llmUsage(r.optJSONObject("stats"), fallbacks = true), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
    SectionHeader("Models", "Endpoints the roles above call")
    models.forEach { m ->
        var status by remember(m) { mutableStateOf("") }
        var maxc by remember(m) { mutableStateOf(m.optInt("max_concurrent").toString()) }
        Panel {
            Column(verticalArrangement = Arrangement.spacedBy(Space.s)) {
                Text(m.str("name").ifBlank { m.str("id") }, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                Text("${m.str("model")} · ${m.str("endpoint").ifBlank { m.str("base_url") }}", style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                val cap = m.optInt("endpoint_cap")
                Text("Endpoint: ${if (cap > 0) "$cap at once" else "no limit"} · ${m.optInt("endpoint_in_flight")} running now",
                    style = MaterialTheme.typography.bodySmall)
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                    OutlinedTextField(maxc, { maxc = it.filter(Char::isDigit).take(2) }, Modifier.width(96.dp), label = { Text("At once") }, singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
                    TextButton(enabled = (maxc.toIntOrNull() ?: -1) in 0..32 && maxc != m.optInt("max_concurrent").toString(), onClick = { scope.launch {
                        status = "Saving…"
                        val body = JSONObject().put("id", m.str("id")).put("name", m.str("name")).put("base_url", m.str("base_url"))
                            .put("model", m.str("model")).put("timeout", m.optInt("timeout", 600)).put("big", m.optBoolean("big"))
                            .put("max_concurrent", maxc.toIntOrNull() ?: 0)
                        status = try { update(vm.api.llmOp("op" to "save_model", "new" to false, "model" to body)); "Saved" } catch (e: Exception) { e.message ?: "Failed" }
                    } }) { Text("Save") }
                    Text(status, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Text("Calls at once to this endpoint (host:port), across every role and every model on it. 0 = no limit.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(llmUsage(m.optJSONObject("stats"), fallbacks = false), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
    Text("Add models or change base URL and key on the web Settings page.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

/** One line of gateway stats (hub data/llm_stats.json, kept across restarts), as on the web. */
private fun llmUsage(st: JSONObject?, fallbacks: Boolean): String {
    if (st == null || st.optInt("calls") == 0) return "Not used yet."
    val parts = mutableListOf("${st.optInt("calls")} calls")
    if (st.optInt("errors") > 0) parts += "${st.optInt("errors")} errors"
    if (fallbacks && st.optInt("fallbacks") > 0) parts += "${st.optInt("fallbacks")} fell back"
    val at = st.optString("last_at").takeIf { !st.isNull("last_at") && it.isNotBlank() }
    if (at != null) parts += "last ${parseTime(at)?.let { ago(it) } ?: at}" + (if (!st.isNull("last_ms")) " (${st.optInt("last_ms") / 1000.0} s)" else "")
    val err = st.optString("last_error").takeIf { !st.isNull("last_error") && it.isNotBlank() }
    return parts.joinToString(" · ") + (err?.let { "\nLast error: ${it.take(160)}" } ?: "")
}

@Composable
private fun ModelPick(label: String, current: String, names: Map<String, String>, allowNone: Boolean, pick: (String?) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box {
        OutlinedButton(onClick = { open = true }, modifier = Modifier.fillMaxWidth()) {
            Text("$label: ${names[current] ?: if (current.isBlank()) "none" else current}", maxLines = 1)
        }
        DropdownMenu(open, { open = false }) {
            if (allowNone) DropdownMenuItem(text = { Text("none") }, onClick = { open = false; pick(null) })
            names.forEach { (id, n) -> DropdownMenuItem(text = { Text(n) }, onClick = { open = false; pick(id) }) }
        }
    }
}

/* ---------------------------------------------------------------- ntfy notifications (/api/ntfy, admins) */

/** Same form as the web Settings page: server URL, topic, on/off, optional access token (blank keeps it), save, then test. */
@Composable
private fun Ntfy(vm: AppVm, cfg: JSONObject, update: (JSONObject) -> Unit) {
    val scope = rememberCoroutineScope()
    var server by remember(cfg) { mutableStateOf(cfg.str("server")) }
    var topic by remember(cfg) { mutableStateOf(cfg.str("topic")) }
    var enabled by remember(cfg) { mutableStateOf(cfg.optBoolean("enabled")) }
    var token by remember(cfg) { mutableStateOf("") }
    var removeToken by remember(cfg) { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf<Pair<Boolean, String>?>(null) }
    val topicOk = topic.isBlank() && !enabled || Regex("^[A-Za-z0-9_-]{1,64}$").matches(topic.trim())
    val serverOk = Regex("^https?://[^/\\s]+/?$").matches(server.trim())
    val saved = cfg.str("server").isNotBlank() && cfg.str("topic").isNotBlank()
    val hub = LocalHub.current

    SyndexCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            HaloDot(if (cfg.optBoolean("enabled") && saved) hub.good else hub.neutral, 6.dp)
            Spacer(Modifier.width(Space.s))
            Column(Modifier.weight(1f)) {
                Text(if (cfg.optBoolean("enabled") && saved) "Sending notifications" else "Automatic notifications are off", style = MaterialTheme.typography.titleSmall)
                Text(if (saved) "${cfg.str("server")}/${cfg.str("topic")}" else "No server and topic saved yet",
                    style = MonoStyle, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Pill(if (cfg.optBoolean("has_token")) "token saved" else "no token",
                if (cfg.optBoolean("has_token")) hub.good else MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
    SyndexCard {
        Column(verticalArrangement = Arrangement.spacedBy(Space.m)) {
            OutlinedTextField(server, { server = it.take(300) }, Modifier.fillMaxWidth(), enabled = !busy, singleLine = true,
                label = { Text("Server URL") }, placeholder = { Text("https://ntfy.example.net") },
                leadingIcon = { Icon(Icons.Outlined.Dns, null) }, isError = server.isNotBlank() && !serverOk,
                supportingText = { Text("Base URL of your ntfy server, with the port if needed.") },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri))
            OutlinedTextField(topic, { topic = it.take(64) }, Modifier.fillMaxWidth(), enabled = !busy, singleLine = true,
                label = { Text("Topic") }, leadingIcon = { Icon(Icons.Outlined.Tag, null) }, isError = topic.isNotBlank() && !topicOk,
                supportingText = { Text("1-64 letters, digits, underscores or hyphens.") })
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Automatic notifications", style = MaterialTheme.typography.bodyLarge)
                    Text("Check for new approvals and Inbox items once a minute.", style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Switch(enabled, { enabled = it }, enabled = !busy)
            }
            OutlinedTextField(token, { token = it.take(512) }, Modifier.fillMaxWidth(), enabled = !busy && !removeToken, singleLine = true,
                label = { Text("Access token (optional)") }, placeholder = { Text("Unchanged unless entered") },
                leadingIcon = { Icon(Icons.Outlined.Key, null) },
                visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                supportingText = { Text((if (cfg.optBoolean("has_token")) "A token is saved. " else "No token is saved. ") +
                    "Leave blank to keep it. Changing the server clears it unless you enter a replacement.") })
            if (cfg.optBoolean("has_token")) Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(removeToken, { removeToken = it; if (it) token = "" }, enabled = !busy)
                Text("Remove saved token", style = MaterialTheme.typography.bodyMedium)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(Space.s), verticalAlignment = Alignment.CenterVertically) {
                Button(enabled = !busy && serverOk && topicOk, onClick = {
                    busy = true; status = true to "Saving…"
                    val body = mutableListOf<Pair<String, Any?>>("op" to "save", "server" to server.trim(), "topic" to topic.trim(), "enabled" to enabled)
                    if (removeToken) body += "token" to "" else if (token.isNotBlank()) body += "token" to token.trim()
                    scope.launch {
                        status = try {
                            val r = vm.api.ntfyOp(*body.toTypedArray()); update(r)
                            true to "Saved. Effective target: ${r.str("server")}/${r.str("topic")}"
                        } catch (e: CancellationException) { throw e } catch (e: Exception) { false to (e.message ?: "Failed") }
                        busy = false
                    }
                }) { Icon(Icons.Outlined.Save, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.s)); Text("Save") }
                OutlinedButton(enabled = !busy && saved, onClick = {
                    busy = true; status = true to "Sending test…"
                    scope.launch {
                        status = try {
                            val r = vm.api.ntfyOp("op" to "test")
                            r.optBoolean("ok") to ((if (r.optBoolean("ok")) "Test sent" else "Test failed") +
                                (if (r.str("server").isNotBlank() && r.str("topic").isNotBlank()) ". Destination: ${r.str("server")}/${r.str("topic")}" else ""))
                        } catch (e: CancellationException) { throw e } catch (e: Exception) { false to "Test failed: ${e.message}" }
                        busy = false
                    }
                }) { Icon(Icons.AutoMirrored.Outlined.Send, null, Modifier.size(18.dp)); Spacer(Modifier.width(Space.s)); Text("Send test") }
            }
            Text("Save first; the test uses the saved server, topic and token. Automatic notifications may stay off while testing.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            RowStatus(status)
        }
    }
}
