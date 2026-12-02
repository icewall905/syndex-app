package dk.tdgs.agents.ui

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.ArrowDropDown
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dk.tdgs.agents.data.ago
import dk.tdgs.agents.data.dur
import dk.tdgs.agents.data.parseTime
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject

/* Assistant tab: same chats as hub/static/assistant.html (GET/POST /api/assistant). A new chat loads a ~64k-token
   snapshot of the lab into the agent ("Loading expert..."); turns run as hub jobs the screen polls. */

data class AsChatRow(val id: String, val title: String, val updated: Long?, val messages: Int)
data class AsStep(val tool: String, val input: String, val output: String, val ok: Boolean)
data class AsMsg(val role: String, val text: String, val at: Long?, val ms: Long, val greeting: Boolean, val steps: List<AsStep>)
data class AsJob(val id: String, val status: String, val stage: String, val started: Long)
data class AsChat(val id: String, val title: String, val tokens: Int, val taken: String, val messages: List<AsMsg>, val job: AsJob?) {
    val busy get() = job != null && job.status !in setOf("done", "error", "gone")
}

private fun JSONArray?.objs(): List<JSONObject> = if (this == null) emptyList() else (0 until length()).mapNotNull { optJSONObject(it) }
private fun JSONObject.str(k: String) = if (isNull(k)) "" else optString(k)

fun parseAsJob(j: JSONObject?): AsJob? = j?.let { AsJob(it.str("id"), it.str("status"), it.str("stage"), (it.optDouble("started", 0.0) * 1000).toLong()) }
fun parseAsChat(j: JSONObject): AsChat {
    val meta = j.optJSONObject("meta") ?: JSONObject()
    return AsChat(j.str("id"), j.str("title").ifBlank { "New chat" }, meta.optInt("tokens"), meta.str("taken"),
        j.optJSONArray("messages").objs().filter { !it.optBoolean("hidden") }.map { m ->
            AsMsg(m.str("role"), m.str("text"), parseTime(m.str("at")), m.optLong("ms"), m.optBoolean("greeting"),
                m.optJSONArray("steps").objs().map { s ->
                    val inp = s.opt("input"); AsStep(s.str("tool"), if (inp is JSONObject) inp.toString() else inp?.toString() ?: "", s.str("output"), s.optBoolean("ok", true))
                })
        }, parseAsJob(j.optJSONObject("job")))
}

@Composable
fun AssistantScreen(vm: AppVm, modifier: Modifier) {
    var chats by remember { mutableStateOf<List<AsChatRow>>(emptyList()) }
    var chat by remember { mutableStateOf<AsChat?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var text by remember { mutableStateOf("") }
    var sending by remember { mutableStateOf(false) }
    var menu by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf(false) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    val scope = rememberCoroutineScope()
    val list = rememberLazyListState()

    suspend fun loadList() {
        chats = vm.api.assistant().optJSONArray("chats").objs().map { AsChatRow(it.str("id"), it.str("title").ifBlank { "New chat" }, parseTime(it.str("updated")), it.optInt("messages")) }
    }
    suspend fun open(id: String) { chat = parseAsChat(vm.api.assistant("id=$id")); vm.prefs.assistantChat = id }
    fun start() = scope.launch {
        try { chat = parseAsChat(vm.api.assistantOp("op" to "start")); vm.prefs.assistantChat = chat?.id ?: ""; loadList() }
        catch (e: Exception) { vm.snack("Could not start a chat: ${e.message}", true) }
    }

    LaunchedEffect(Unit) {
        try {
            loadList()
            val last = vm.prefs.assistantChat.takeIf { id -> chats.any { it.id == id } } ?: chats.firstOrNull()?.id
            if (last != null) open(last) else start()
        } catch (e: Exception) { error = e.message }
    }
    // poll the running job; reload the chat when it finishes
    val jobId = chat?.job?.takeIf { chat?.busy == true }?.id
    LaunchedEffect(jobId) {
        val c = chat ?: return@LaunchedEffect
        if (jobId == null) return@LaunchedEffect
        while (true) {
            delay(1500); now = System.currentTimeMillis()
            val j = try { parseAsJob(vm.api.assistant("job=$jobId")) } catch (e: Exception) { continue } ?: break
            if (j.status in setOf("done", "error", "gone")) { try { open(c.id); loadList() } catch (_: Exception) {}; break }
            chat = chat?.copy(job = j)
        }
    }
    LaunchedEffect(chat?.messages?.size, chat?.busy) {
        val n = (chat?.messages?.size ?: 0) + if (chat?.busy == true) 1 else 0
        if (n > 0) list.animateScrollToItem(n - 1)
    }

    if (confirmDelete) PromptDialog("Delete this chat?", "\"${chat?.title}\" and its messages are removed from the hub.", "", "Delete") { r ->
        confirmDelete = false
        if (r != null) scope.launch {
            try { vm.api.assistantOp("op" to "delete", "id" to chat?.id); chat = null; loadList(); chats.firstOrNull()?.let { open(it.id) } }
            catch (e: Exception) { vm.snack("Failed: ${e.message}", true) }
        }
    }

    Column(modifier.fillMaxSize().imePadding()) {
        // chat picker + actions
        Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.weight(1f)) {
                TextButton({ menu = true }) {
                    Text(chat?.title ?: "Assistant", maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, false))
                    Icon(Icons.Outlined.ArrowDropDown, null)
                }
                DropdownMenu(menu, { menu = false }) {
                    chats.forEach { c ->
                        DropdownMenuItem(text = { Column { Text(c.title, maxLines = 1, overflow = TextOverflow.Ellipsis); Text("${ago(c.updated)} · ${c.messages} msg", style = MaterialTheme.typography.labelSmall) } },
                            onClick = { menu = false; scope.launch { try { open(c.id) } catch (e: Exception) { vm.snack("${e.message}", true) } } })
                    }
                }
            }
            IconButton({ start() }) { Icon(Icons.Outlined.Add, "New chat") }
            IconButton({
                val c = chat ?: return@IconButton
                scope.launch { try { chat = parseAsChat(vm.api.assistantOp("op" to "refresh", "id" to c.id)) } catch (e: Exception) { vm.snack("${e.message}", true) } }
            }, enabled = chat != null && chat?.busy != true) { Icon(Icons.Outlined.Refresh, "Refresh snapshot") }
            IconButton({ confirmDelete = true }, enabled = chat != null) { Icon(Icons.Outlined.Delete, "Delete chat") }
        }
        chat?.takeIf { it.tokens > 0 }?.let {
            Text("Expert · ~${it.tokens / 1000}k tokens · snapshot ${it.taken.drop(11).take(5)}", Modifier.padding(horizontal = 16.dp),
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        error?.let { Text(it, Modifier.padding(16.dp), color = LocalHub.current.crit) }

        val c = chat
        val loading = c?.busy == true && c.job?.status in setOf("loading", "warming")
        if (c == null || (loading && c.messages.isEmpty())) {
            Box(Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                if (c == null) Text("Starting…", color = MaterialTheme.colorScheme.onSurfaceVariant)
                else LoadingExpert(c.job?.stage ?: "", c.job?.started ?: now, now)
            }
        } else {
            LazyColumn(Modifier.weight(1f).fillMaxWidth(), state = list, contentPadding = androidx.compose.foundation.layout.PaddingValues(12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)) {
                items(c.messages) { m -> AsBubble(m) }
                if (c.busy) item {
                    if (loading) LoadingExpert(c.job?.stage ?: "", c.job?.started ?: now, now)
                    else Thinking((now - (c.job?.started ?: now)) / 1000)
                }
            }
        }
        Row(Modifier.fillMaxWidth().padding(8.dp), verticalAlignment = Alignment.Bottom) {
            OutlinedTextField(text, { text = it }, Modifier.weight(1f), placeholder = { Text("Ask about the lab, or ask it to fix something…") },
                maxLines = 6, enabled = c != null && !c.busy && c.tokens > 0)
            FilledIconButton({
                val t = text.trim(); val cc = chat ?: return@FilledIconButton
                if (t.isEmpty()) return@FilledIconButton
                sending = true
                scope.launch {
                    try { chat = parseAsChat(vm.api.assistantOp("op" to "say", "id" to cc.id, "text" to t)); text = "" }
                    catch (e: Exception) { vm.snack("${e.message}", true) }
                    sending = false
                }
            }, Modifier.padding(start = 6.dp, bottom = 4.dp), enabled = !sending && c != null && !c.busy && c.tokens > 0 && text.isNotBlank()) {
                Icon(Icons.AutoMirrored.Filled.Send, "Send")
            }
        }
    }
}

@Composable
private fun LoadingExpert(stage: String, started: Long, now: Long) {
    Column(Modifier.fillMaxWidth().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(10.dp)) {
        CircularProgressIndicator(color = LocalHub.current.series("--s4"))
        Text("Loading expert...", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        Text(stage.ifBlank { "Reading the lab" } + " · " + dur((now - started) / 1000), style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        Text("Live state, CMDB, health checks, incidents and the homelab docs go into its context. The first answer takes a while; later ones are quicker.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
    }
}

@Composable
private fun Thinking(secs: Long) {
    val a by rememberInfiniteTransition(label = "t").animateFloat(0.3f, 1f, infiniteRepeatable(tween(700), RepeatMode.Reverse), label = "a")
    Column {
        Box(Modifier.background(MaterialTheme.colorScheme.surfaceContainerHigh, RoundedCornerShape(14.dp)).padding(horizontal = 14.dp, vertical = 10.dp)) {
            Text("thinking · ${dur(secs)}", Modifier.alpha(a), style = MaterialTheme.typography.bodyMedium)
        }
        if (secs > 45) Text("Working through tools. If it asked to change something, approve it in Needs you.",
            Modifier.padding(top = 4.dp), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun AsBubble(m: AsMsg) {
    val h = LocalHub.current
    val meta = listOfNotNull(m.at?.let { ago(it) }, m.ms.takeIf { it > 0 }?.let { "%.1f s".format(it / 1000.0) }).joinToString(" · ")
    when (m.role) {
        "user" -> Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.End) {
            SelectionContainer {
                Text(m.text, Modifier.widthIn(max = 520.dp).background(h.series("--s4").copy(alpha = 0.16f), RoundedCornerShape(14.dp, 14.dp, 4.dp, 14.dp))
                    .padding(horizontal = 13.dp, vertical = 9.dp), style = MaterialTheme.typography.bodyMedium)
            }
            Text(meta, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        "event" -> Text("— ${m.text} —", Modifier.fillMaxWidth(), textAlign = TextAlign.Center, style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
        else -> Column(Modifier.fillMaxWidth()) {
            if (m.greeting) Text("EXPERT READY", style = MaterialTheme.typography.labelSmall, color = h.series("--s4"), fontWeight = FontWeight.Bold)
            Box(Modifier.background(if (m.role == "error") h.crit.copy(alpha = 0.12f) else MaterialTheme.colorScheme.surfaceContainerHigh,
                RoundedCornerShape(14.dp, 14.dp, 14.dp, 4.dp)).padding(horizontal = 14.dp, vertical = 10.dp)) {
                if (m.role == "error") Text("Something went wrong. ${m.text}", style = MaterialTheme.typography.bodyMedium) else Markdown(m.text)
            }
            if (m.steps.isNotEmpty()) Steps(m.steps)
            Text(meta, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun Steps(steps: List<AsStep>) {
    var open by remember { mutableStateOf(false) }
    val h = LocalHub.current
    Column(Modifier.padding(top = 4.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("${if (open) "▾" else "▸"} ${steps.size} tool call${if (steps.size > 1) "s" else ""}: ${steps.map { it.tool }.distinct().take(4).joinToString(", ")}",
            Modifier.clickable { open = !open }.padding(vertical = 2.dp), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (open) steps.forEachIndexed { i, s ->
            val inp = try { JSONObject(s.input) } catch (e: Exception) { null }
            val cmd = inp?.optString("command")?.takeIf { it.isNotBlank() }
            Text("${i + 1}. ${s.tool}${inp?.optString("host")?.takeIf { it.isNotBlank() }?.let { " · $it" } ?: ""}${if (s.ok) "" else "  (failed / blocked)"}",
                style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, color = if (s.ok) MaterialTheme.colorScheme.onSurface else h.crit)
            Terminal(AnnotatedString("› " + (cmd ?: s.input.take(400)) + "\n" + s.output.take(1400)), maxLines = 24)
        }
    }
}
