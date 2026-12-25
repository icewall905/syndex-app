package dk.tdgs.agents.data

import android.content.Context
import dk.tdgs.agents.BuildConfig
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** App settings in private SharedPreferences (app sandbox; allowBackup=false keeps them off backups). */
class Prefs private constructor(ctx: Context) {
    private val sp: SharedPreferences = ctx.getSharedPreferences("agents", Context.MODE_PRIVATE)

    var baseUrl: String
        get() = sp.getString("base_url", DEFAULT_URL)!!.trimEnd('/')
        set(v) = sp.edit().putString("base_url", v.trim().trimEnd('/')).apply()
    var user: String
        get() = sp.getString("user", "")!!
        set(v) = sp.edit().putString("user", v).apply()
    var password: String
        get() = sp.getString("password", "")!!
        set(v) = sp.edit().putString("password", v).apply()
    val configured get() = user.isNotBlank() && password.isNotBlank()

    /** Foreground watcher: polls every [pollSeconds] so approvals arrive within a minute. */
    /** Last Assistant chat opened (hub chat id). */
    var assistantChat: String
        get() = sp.getString("assistant_chat", "")!!
        set(v) = sp.edit().putString("assistant_chat", v).apply()
    /** Look: "system" | "light" | "dark", plus the palette used in each mode (ui/Palettes.kt ids, same as the web). */
    var themeMode: String
        get() = sp.getString("theme_mode", "system")!!
        set(v) = sp.edit().putString("theme_mode", v).apply()
    var paletteDark: String
        get() = sp.getString("palette_dark", "syndex-night")!!
        set(v) = sp.edit().putString("palette_dark", v).apply()
    var paletteLight: String
        get() = sp.getString("palette_light", "syndex-day")!!
        set(v) = sp.edit().putString("palette_light", v).apply()
    var liveAlerts: Boolean
        get() = sp.getBoolean("live_alerts", true)
        set(v) = sp.edit().putBoolean("live_alerts", v).apply()
    var pollSeconds: Int
        get() = sp.getInt("poll_seconds", 60)
        set(v) = sp.edit().putInt("poll_seconds", v.coerceIn(20, 900)).apply()

    var notifyApprovals: Boolean
        get() = sp.getBoolean("n_approvals", true)
        set(v) = sp.edit().putBoolean("n_approvals", v).apply()
    var notifyInbox: Boolean
        get() = sp.getBoolean("n_inbox", true)
        set(v) = sp.edit().putBoolean("n_inbox", v).apply()
    var notifyDispatch: Boolean
        get() = sp.getBoolean("n_dispatch", true)
        set(v) = sp.edit().putBoolean("n_dispatch", v).apply()
    var notifyFailures: Boolean
        get() = sp.getBoolean("n_failures", true)
        set(v) = sp.edit().putBoolean("n_failures", v).apply()

    var notifyRepairs: Boolean
        get() = sp.getBoolean("n_repairs", true)
        set(v) = sp.edit().putBoolean("n_repairs", v).apply()
    /** First poll that knew about automatic repairs: older ones are not news after an update or sign-in. */
    var repairsSince: Long
        get() = sp.getLong("repairs_since", 0)
        set(v) = sp.edit().putLong("repairs_since", v).apply()

    /** Event keys already notified (bounded, oldest dropped). null = never polled: seed silently. */
    var seen: List<String>?
        get() = sp.getString("seen", null)?.let { s -> if (s.isEmpty()) emptyList() else s.split('\n') }
        set(v) = sp.edit().putString("seen", v?.takeLast(600)?.joinToString("\n")).apply()

    /** Health incidents already announced: ref, alerted, escalated at, text hash (notify/Plan.kt). */
    var healthNotes: String
        get() = sp.getString("health_notes", "")!!
        set(v) = sp.edit().putString("health_notes", v).apply()

    var lastPollOk: Long
        get() = sp.getLong("last_poll_ok", 0)
        set(v) = sp.edit().putLong("last_poll_ok", v).apply()
    /** Watchdog notification is showing (so it is posted once per outage, cancelled on recovery). */
    var watchdogAlerted: Boolean
        get() = sp.getBoolean("watchdog_alerted", false)
        set(v) = sp.edit().putBoolean("watchdog_alerted", v).apply()
    var lastPollError: String
        get() = sp.getString("last_poll_error", "")!!
        set(v) = sp.edit().putString("last_poll_error", v).apply()

    /** Bumped on save so the UI and the watcher pick up new settings. */
    private val _version = MutableStateFlow(0)
    val version: StateFlow<Int> = _version
    fun changed() { _version.value++ }

    companion object {
        val DEFAULT_URL: String = BuildConfig.DEFAULT_URL
        @Volatile private var inst: Prefs? = null
        fun get(ctx: Context): Prefs = inst ?: synchronized(this) { inst ?: Prefs(ctx.applicationContext).also { inst = it } }
    }
}
