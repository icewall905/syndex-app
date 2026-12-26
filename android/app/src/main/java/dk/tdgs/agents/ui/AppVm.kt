package dk.tdgs.agents.ui

import android.app.Application
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dk.tdgs.agents.data.Api
import dk.tdgs.agents.data.Overview
import dk.tdgs.agents.data.Prefs
import dk.tdgs.agents.notify.Poller
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject

sealed interface Screen {
    data object Home : Screen
    data class AgentS(val slug: String) : Screen
    data class RunS(val slug: String, val id: String, val live: Boolean = false) : Screen
    /** CMDB (Syndex). Keys are CI keys like server:192.0.2.7, service:192.0.2.7:nginx, guest:192.0.2.5:101. */
    data class Cis(val type: String = "all", val filter: String = "", val pickBlast: Boolean = false) : Screen
    data class Ci(val key: String, val name: String = "", val tab: String = "overview") : Screen
    data class Blast(val root: String, val at: String? = null, val ticket: String? = null) : Screen
    data class Quality(val tab: String = "review") : Screen
    data class Incidents(val server: String = "", val status: String = "", val around: String? = null, val query: String = "") : Screen
    data class Incident(val ticket: String) : Screen
    data object Health : Screen
    /** Wiki (sql/wiki.sql): a page, an old revision of it, or the editor (slug "" = new page). */
    data class WikiPage(val slug: String, val title: String = "", val rev: Int? = null) : Screen
    data class WikiEdit(val slug: String, val title: String = "", val link: String = "", val parent: String = "") : Screen
    data object Settings : Screen
    data object Statistics : Screen
    /** One section of the hub's Settings page (scout, overseer, kuma, wazuh, maintenance, accounts, tokens, me). */
    data class HubSettings(val section: String) : Screen
}

/** Home screens. main = one of the four bottom-bar tabs; the rest open from the bottom bar's More sheet. */
enum class Tab(val label: String, val short: String, val main: Boolean) {
    Needs("Needs you", "Needs you", true), Health("Service health", "Health", true), Incidents("Incidents", "Incidents", true),
    Lab("CMDB", "CMDB", true),
    Agents("Agents", "Agents", false), Assistant("Assistant", "Assistant", false), Activity("History", "History", false), Wiki("Wiki", "Wiki", false),
    Security("Security findings", "Security", false), Uptime("Uptime responder", "Uptime", false), Devices("Devices", "Devices", false),
    Metrics("Resources", "Metrics", false), Map("Topology map", "Map", false),
}

data class Snack(val text: String, val undo: (suspend () -> Unit)? = null, val error: Boolean = false)

class AppVm(app: Application) : AndroidViewModel(app) {
    val prefs = Prefs.get(app)
    val api = Api(prefs)
    private val account = mutableStateOf<JSONObject?>(null)
    val isAdmin get() = account.value?.optString("role") == "admin"
    val accountName get() = account.value?.optString("user").orEmpty()

    suspend fun refreshRole() {
        account.value = null
        try {
            account.value = api.me()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            // Keep privileged actions hidden when the hub cannot verify the account.
        }
    }

    private val _ov = MutableStateFlow<Overview?>(null)
    val overview = _ov.asStateFlow()
    private val _err = MutableStateFlow<String?>(null)
    val error = _err.asStateFlow()
    private val _loading = MutableStateFlow(false)
    val loading = _loading.asStateFlow()
    private val _snacks = MutableSharedFlow<Snack>(extraBufferCapacity = 4)
    val snacks = _snacks.asSharedFlow()

    /** Items the user acted on, hidden until the hub's data is newer than the action (Overview.hiddenKeys). */
    val cleared = mutableStateOf(mapOf<String, Long>())
    fun clear(keys: Collection<String>) { cleared.value += keys.associateWith { Overview.CLEARING } }
    fun confirmClear(keys: Collection<String>) { cleared.value += keys.associateWith { System.currentTimeMillis() } }
    fun restore(keys: Collection<String>) { cleared.value -= keys.toSet() }

    val stack = mutableStateListOf<Screen>(Screen.Home)
    val tab = mutableStateOf(Tab.Needs)
    /** Bumped after every action (and Undo) so screens with their own data (Incidents) reload. */
    val acted = mutableIntStateOf(0)
    fun selectTab(t: Tab) { tab.value = t }
    /** Attention key / approval key to scroll to and highlight (from a notification tap). */
    val focus = mutableStateOf<String?>(null)

    /** Top-bar Service health count (view health_badge, same predicate as the list): down, degraded. */
    val healthBadge = mutableStateOf(0 to 0)
    /** Filter the Service health tab opens with (badge tap). */
    val healthSeg = mutableStateOf<String?>(null)
    private var badgeAt = 0L
    fun refreshBadge(force: Boolean = false) = viewModelScope.launch {
        if (!prefs.configured || (!force && System.currentTimeMillis() - badgeAt < 55_000)) return@launch
        badgeAt = System.currentTimeMillis()
        try { val h = api.lab("health_badge"); healthBadge.value = h.optInt("down") to h.optInt("degraded") } catch (e: Exception) { }
    }

    private var auto: Job? = null

    fun go(s: Screen) { stack.add(s) }
    fun back(): Boolean = if (stack.size > 1) { stack.removeAt(stack.lastIndex); true } else false
    fun home(t: Tab, focusKey: String? = null) {
        while (stack.size > 1) stack.removeAt(stack.lastIndex)
        selectTab(t); focus.value = focusKey
    }

    /** Refresh through the Poller so what the user sees in the app is not notified again. */
    fun refresh(fresh: Boolean = false) = viewModelScope.launch {
        if (!prefs.configured) return@launch
        _loading.value = true
        val ov = Poller.poll(getApplication(), fresh)
        if (ov != null) { _ov.value = ov; _err.value = null } else _err.value = prefs.lastPollError.ifBlank { "Could not reach the hub" }
        _loading.value = false
    }

    /** Poll every 10 s while the app is in front (same cadence as the web overview). */
    fun startAuto() {
        auto?.cancel()
        auto = viewModelScope.launch { while (isActive) { refresh().join(); refreshBadge(); delay(10_000) } }
    }
    fun stopAuto() { auto?.cancel(); auto = null }

    fun snack(text: String, error: Boolean = false) { _snacks.tryEmit(Snack(text, error = error)) }

    /** Run an action, report the outcome (with Undo when given), refresh. Never fails silently.
     *  [clears]: keys of the items this settles; they disappear at once and return only on failure or Undo. */
    fun act(
        okMsg: (JSONObject) -> String, undo: ((JSONObject) -> Array<Pair<String, Any?>>)? = null,
        wazuh: Boolean = false, clears: List<String> = emptyList(), onFail: () -> Unit = {}, body: Array<Pair<String, Any?>>,
    ) = viewModelScope.launch {
        clear(clears)
        try {
            val r = if (wazuh) api.wazuh(*body) else api.act(*body)
            val msg = okMsg(r)
            confirmClear(clears)
            _snacks.tryEmit(Snack(msg, undo?.let { u -> suspend { if (wazuh) api.wazuh(*u(r)) else api.act(*u(r)); restore(clears); acted.intValue++; refresh(true).join() } }))
        } catch (e: Exception) {
            restore(clears); onFail()
            _snacks.tryEmit(Snack("Failed: ${e.message}", error = true))
        }
        acted.intValue++
        refresh(true)
    }
}
