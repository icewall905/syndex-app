package dk.tdgs.agents.data

import android.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

class ApiException(val code: Int, message: String) : IOException(message)

/**
 * Client for the agents hub (hub/server.py). Uses HTTP basic auth, which the hub accepts next to
 * its session cookie. The phone authenticates to the Syndex hub.
 */
class Api(private val prefs: Prefs) {

    private fun auth() = "Basic " + Base64.encodeToString("${prefs.user}:${prefs.password}".toByteArray(), Base64.NO_WRAP)

    private suspend fun call(path: String, body: JSONObject? = null): JSONObject =
        callAny(path, body) as? JSONObject ?: throw ApiException(200, "Expected an object from the hub")

    /** Like call(), but a view may also answer with a JSON array (wiki_search, wiki_titles, wiki_ci). */
    private suspend fun callAny(path: String, body: JSONObject? = null): Any = withContext(Dispatchers.IO) {
        val c = URL(prefs.baseUrl + path).openConnection() as HttpURLConnection
        try {
            c.connectTimeout = 15_000
            c.readTimeout = 45_000 // allow time for hub requests
            c.instanceFollowRedirects = false
            c.setRequestProperty("Authorization", auth())
            c.setRequestProperty("Accept", "application/json")
            if (body != null) {
                c.requestMethod = "POST"
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/json")
                c.outputStream.use { it.write(body.toString().toByteArray()) }
            }
            val code = c.responseCode
            val text = (if (code < 400) c.inputStream else c.errorStream)?.bufferedReader()?.use { it.readText() } ?: ""
            if (code == 401) throw ApiException(401, "Wrong username or password")
            if (code in 300..399) throw ApiException(code, "Redirected to ${c.getHeaderField("Location")} - check the hub URL")
            if (code < 400 && text.trimStart().startsWith("[")) return@withContext try { JSONArray(text) } catch (e: Exception) {
                throw ApiException(code, "Not a hub response (is the URL right?)")
            }
            val j = try { JSONObject(text) } catch (e: Exception) {
                throw ApiException(code, if (code >= 400) "HTTP $code" else "Not a hub response (is the URL right?)")
            }
            val err = j.optString("error").takeIf { j.has("error") && !j.isNull("error") && it.isNotBlank() }
            if (code >= 400 || err != null) throw ApiException(code, err ?: "HTTP $code")
            if (j.has("ok") && !j.optBoolean("ok", true)) throw ApiException(code, j.optString("error", "failed"))
            j
        } finally {
            c.disconnect()
        }
    }

    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8")

    suspend fun lab(view: String, filter: String = "", fresh: Boolean = false): JSONObject =
        call("/api/lab/view?view=${enc(view)}&slug=${enc(filter)}" + if (fresh) "&fresh=1" else "")

    /** A view that answers with a list (wiki_search, wiki_titles, wiki_ci). */
    suspend fun labList(view: String, filter: String = ""): JSONArray =
        when (val r = callAny("/api/lab/view?view=${enc(view)}&slug=${enc(filter)}&fresh=1")) {
            is JSONArray -> r
            is JSONObject -> if (r.has("error") && !r.isNull("error")) throw ApiException(200, r.optString("error")) else JSONArray()
            else -> JSONArray()
        }

    /** Field types and help for the health check editor (hub static health-fields.json, tools/health_fields.py). */
    suspend fun healthFields(): JSONObject = call("/health-fields.json")

    /** Settings > AI models: GET roles + models, POST op set_role | set_limits | test (admins). */
    suspend fun llm(): JSONObject = call("/api/llm")
    suspend fun llmOp(vararg kv: Pair<String, Any?>): JSONObject = call("/api/llm", obj(*kv))

    suspend fun overview(fresh: Boolean = false): Overview {
        val asked = System.currentTimeMillis()
        val j = call("/api/lab/view?view=overview" + if (fresh) "&fresh=1" else "")
        return Overview.parse(j).copy(readAt = asked - j.optLong("snapshot_age_seconds") * 1000)
    }

    suspend fun agent(slug: String, fresh: Boolean = false) =
        AgentView.parse(call("/api/lab/view?view=agent&slug=${enc(slug)}" + if (fresh) "&fresh=1" else ""))

    suspend fun run(slug: String, id: String) =
        RunDetail.parse(call("/api/lab/action", JSONObject().put("action", "run").put("slug", slug).put("id", id)).getJSONObject("run"))

    suspend fun liveRun(slug: String, id: String): Pair<RunDetail, Boolean> {
        val result = call("/api/lab/live?slug=${enc(slug)}&id=${enc(id)}")
        return RunDetail.parse(result.getJSONObject("run")) to result.optBoolean("live")
    }

    /** A run with its Replay story (hub/run_story.py). [live] reads /api/lab/live; the reply says whether it still runs. */
    suspend fun runStory(slug: String, id: String, live: Boolean): RunWithStory {
        val result = if (live) call("/api/lab/live?slug=${enc(slug)}&id=${enc(id)}")
            else call("/api/lab/action", JSONObject().put("action", "run").put("slug", slug).put("id", id))
        if (result.has("error") && !result.has("run")) throw ApiException(200, result.optString("error"))
        return RunWithStory(RunDetail.parse(result.getJSONObject("run")), result.optJSONObject("story")?.let { Story.parse(it) },
            result.optBoolean("live"), result.optBoolean("can_steer"))
    }

    suspend fun steerRun(slug: String, id: String, note: String) {
        act("action" to "steer_run", "slug" to slug, "id" to id, "note" to note)
    }

    /** POST /api/lab/action: approvals, ack, dispatch, mute. */
    suspend fun act(vararg kv: Pair<String, Any?>): JSONObject = call("/api/lab/action", obj(*kv))

    /** POST /wazuh/api/action: mark_known, mark_fp. */
    suspend fun wazuh(vararg kv: Pair<String, Any?>): JSONObject = call("/wazuh/api/action", obj(*kv))

    /** GET /api/assistant: chat list (no query), a chat (id=), or a job (job=). */
    suspend fun assistant(query: String = ""): JSONObject = call("/api/assistant" + if (query.isNotEmpty()) "?$query" else "")

    /** POST /api/assistant: op start | say | refresh | rename | delete. */
    suspend fun assistantOp(vararg kv: Pair<String, Any?>): JSONObject = call("/api/assistant", obj(*kv))

    /** Hub settings page: who am I, agent settings (lab_settings_view), accounts and API tokens (admins only). */
    suspend fun me(): JSONObject = call("/api/me")
    suspend fun settings(): JSONObject = call("/api/lab/view?view=settings&fresh=1")
    suspend fun users(): JSONObject = call("/api/users")
    suspend fun userOp(vararg kv: Pair<String, Any?>): JSONObject = call("/api/users", obj(*kv))
    suspend fun tokens(): JSONObject = call("/api/tokens")
    suspend fun tokenOp(vararg kv: Pair<String, Any?>): JSONObject = call("/api/tokens", obj(*kv))

    /** Settings > ntfy: GET config, POST op (admins). */
    suspend fun ntfy(): JSONObject = call("/api/ntfy")
    suspend fun ntfyOp(vararg kv: Pair<String, Any?>): JSONObject = call("/api/ntfy", obj(*kv))

    /** Security page header numbers (GET /wazuh/api/stats). */
    suspend fun wazuhStats(): JSONObject = call("/wazuh/api/stats")

    /** GET /api/metrics?<query>, e.g. "metric=agents" or "agent=x&window=24h". */
    suspend fun metrics(query: String): JSONObject = call("/api/metrics" + if (query.isNotEmpty()) "?$query" else "")

    private fun obj(vararg kv: Pair<String, Any?>) = JSONObject().apply { kv.forEach { (k, v) -> put(k, v ?: JSONObject.NULL) } }
}
