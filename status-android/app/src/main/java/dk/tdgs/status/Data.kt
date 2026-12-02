package dk.tdgs.status

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/** Settings and the last snapshot (for notifications and the widget). */
class Prefs private constructor(ctx: Context) {
    private val sp = ctx.getSharedPreferences("status", Context.MODE_PRIVATE)

    var baseUrl: String
        get() = sp.getString("base_url", DEFAULT_URL)!!.trimEnd('/')
        set(v) = sp.edit().putString("base_url", v.trim().trimEnd('/').ifBlank { DEFAULT_URL }).apply()
    var notify: Boolean
        get() = sp.getBoolean("notify", true)
        set(v) = sp.edit().putBoolean("notify", v).apply()
    /** Raw JSON of the last good response: the widget and a cold start show it at once. */
    var lastJson: String?
        get() = sp.getString("last_json", null)
        set(v) = sp.edit().putString("last_json", v).apply()
    var lastOk: Long
        get() = sp.getLong("last_ok", 0)
        set(v) = sp.edit().putLong("last_ok", v).apply()
    /** incident id -> state at the last poll; null until the first poll. */
    var seen: Map<Long, String>?
        get() = sp.getString("seen", null)?.let { s -> s.split(',').filter { ':' in it }.associate { it.substringBefore(':').toLong() to it.substringAfter(':') } }
        set(v) = sp.edit().putString("seen", v?.entries?.joinToString(",") { "${it.key}:${it.value}" }).apply()

    val last: Status? get() = lastJson?.let { try { Status.parse(JSONObject(it)) } catch (e: Exception) { null } }

    companion object {
        val DEFAULT_URL: String = BuildConfig.DEFAULT_URL
        @Volatile private var inst: Prefs? = null
        fun get(ctx: Context) = inst ?: synchronized(this) { inst ?: Prefs(ctx.applicationContext).also { inst = it } }
    }
}

object Api {
    suspend fun fetch(base: String): Pair<Status, String> = withContext(Dispatchers.IO) {
        val c = URL("$base/api/status").openConnection() as HttpURLConnection
        try {
            c.connectTimeout = 10_000; c.readTimeout = 20_000
            c.setRequestProperty("Accept", "application/json")
            val code = c.responseCode
            val text = (if (code < 400) c.inputStream else c.errorStream)?.bufferedReader()?.use { it.readText() } ?: ""
            if (code != 200) throw java.io.IOException("HTTP $code")
            Status.parse(JSONObject(text)) to text
        } finally { c.disconnect() }
    }
}

/** One poll: fetch, notify about incident changes, store the snapshot, refresh the widget. Used by the app and the worker. */
object Poll {
    suspend fun run(ctx: Context): Status {
        val p = Prefs.get(ctx)
        val (st, raw) = Api.fetch(p.baseUrl)
        if (p.notify) changes(st, p.seen).forEach { Notifier.incident(ctx, it) }
        p.seen = st.incidents.associate { it.id to it.state }
        p.lastJson = raw; p.lastOk = System.currentTimeMillis()
        StatusWidget.refresh(ctx)
        return st
    }
}
