package dk.tdgs.agents.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.MenuBook
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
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
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.LinkAnnotation
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextLinkStyles
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withLink
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dk.tdgs.agents.data.ago
import dk.tdgs.agents.data.ciFallbackName
import dk.tdgs.agents.data.ciType
import dk.tdgs.agents.data.parseTime
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject

// Wiki (sql/wiki.sql, web: hub/static/wiki.js). Views wiki_list / wiki_search / wiki_page / wiki_rev / wiki_titles / wiki_ci,
// actions wiki_save / wiki_delete / wiki_revert / wiki_lock. [[Page]] and [[ci:<key>]] links, like md(s, {wiki:true}).

private fun JSONArray?.objs(): List<JSONObject> = if (this == null) emptyList() else (0 until length()).mapNotNull(::optJSONObject)
private fun JSONObject.t(k: String) = if (!has(k) || isNull(k)) "" else optString(k)
private fun JSONObject.strs(k: String) = optJSONArray(k)?.let { a -> (0 until a.length()).map(a::optString) }.orEmpty()
private fun whenBy(at: String, by: String) = (if (at.isBlank()) "" else ago(parseTime(at))) + if (by.isNotBlank()) " by $by" else ""
fun wikiSlug(t: String) = t.lowercase().replace(Regex("[^a-z0-9]+"), "-").trim('-').take(80)

/** Page titles for red links and the [[ picker; cached for 30 s. */
private object WikiCache { var titles: List<Pair<String, String>> = emptyList(); var at = 0L }
private suspend fun AppVm.wikiTitles(force: Boolean = false): List<Pair<String, String>> {
    if (!force && System.currentTimeMillis() - WikiCache.at < 30_000) return WikiCache.titles
    WikiCache.titles = api.labList("wiki_titles").objs().map { it.t("slug") to it.t("title") }; WikiCache.at = System.currentTimeMillis()
    return WikiCache.titles
}

@Composable
private fun ReviewPill(p: JSONObject) {
    val h = LocalHub.current
    when (p.t("review_status")) {
        "ok" -> Pill("verified · ${ago(parseTime(p.t("reviewed_at")))}", h.good)
        "updated" -> Pill("agent updated · ${ago(parseTime(p.t("reviewed_at")))}", h.good)
        "flagged" -> Pill("flagged", h.warn)
        "checking" -> Pill("checking…", h.warn)
        else -> {}
    }
}

// ---------------------------------------------------------------- home: search + list
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun WikiHomeScreen(vm: AppVm, modifier: Modifier) {
    var query by rememberSaveable { mutableStateOf("") }
    var filter by rememberSaveable { mutableStateOf("") }   // "" | flagged | deleted | tag:<t>
    var list by remember { mutableStateOf<JSONObject?>(null) }
    var hits by remember { mutableStateOf<List<JSONObject>?>(null) }
    var err by remember { mutableStateOf<String?>(null) }
    var revision by remember { mutableIntStateOf(0) }
    LaunchedEffect(filter, revision, vm.acted.intValue) {
        try { list = vm.api.lab("wiki_list", filter, fresh = true); err = null } catch (e: CancellationException) { throw e } catch (e: Exception) { err = e.message }
    }
    LaunchedEffect(query) {
        if (query.isBlank()) { hits = null; return@LaunchedEffect }
        delay(200)
        try { hits = vm.api.labList("wiki_search", query.trim()).objs(); err = null } catch (e: CancellationException) { throw e } catch (e: Exception) { err = e.message }
    }
    Box(modifier.fillMaxSize()) {
        LazyColumn(contentPadding = PaddingValues(16.dp, 12.dp, 16.dp, 96.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            item {
                OutlinedTextField(query, { query = it.take(200) }, Modifier.fillMaxWidth(), placeholder = { Text("Search the wiki") }, singleLine = true,
                    leadingIcon = { Icon(Icons.Outlined.Search, null) },
                    trailingIcon = if (query.isNotEmpty()) { { TextButton(onClick = { query = "" }) { Text("Clear") } } } else null,
                    shape = RoundedCornerShape(28.dp))
            }
            val c = list?.optJSONObject("counts")
            if (hits == null) item {
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(filter == "", { filter = "" }, label = { Text("All ${c?.optInt("pages") ?: ""}") })
                    if ((c?.optInt("flagged") ?: 0) > 0) FilterChip(filter == "flagged", { filter = "flagged" }, label = { Text("Flagged ${c?.optInt("flagged")}") })
                    if ((c?.optInt("deleted") ?: 0) > 0) FilterChip(filter == "deleted", { filter = "deleted" }, label = { Text("Deleted ${c?.optInt("deleted")}") })
                    list?.optJSONArray("tags").objs().take(12).forEach { tg ->
                        val k = "tag:" + tg.t("tag")
                        FilterChip(filter == k, { filter = if (filter == k) "" else k }, label = { Text("#" + tg.t("tag")) })
                    }
                }
            }
            if (list == null && err == null) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
            err?.let { e -> item { Text(e, color = MaterialTheme.colorScheme.error) } }
            if (hits == null && filter == "") list?.optJSONObject("agent")?.let { ag ->
                item {
                    Text(if (ag.optBoolean("enabled")) "Wiki agent: ${ag.optInt("d1")} pages checked today" else "Wiki agent is off (Settings → Wiki agent)",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            val rows = hits ?: list?.optJSONArray("pages").objs().orEmpty()
            if (hits != null && rows.isEmpty()) item {
                Panel(onClick = { vm.go(Screen.WikiEdit("", title = query.trim())) }) {
                    Text("No page matches “${query.trim()}”. Tap to create it.", style = MaterialTheme.typography.bodyMedium)
                }
            }
            items(rows, key = { "w:" + it.t("slug") }) { p ->
                Panel(onClick = { vm.go(Screen.WikiPage(p.t("slug"), p.t("title"))) }) {
                    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Text(p.t("title"), style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        if (p.t("snippet").isNotBlank()) Text(snippet(p.t("snippet")), style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 3, overflow = TextOverflow.Ellipsis)
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(whenBy(p.t("updated_at"), p.t("updated_by")), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            p.strs("tags").take(4).forEach { Text("#$it", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary) }
                            ReviewPill(p)
                        }
                    }
                }
            }
        }
        ExtendedFloatingActionButton(onClick = { vm.go(Screen.WikiEdit("", title = query.trim())) },
            icon = { Icon(Icons.Outlined.Add, null) }, text = { Text("New page") },
            modifier = Modifier.align(Alignment.BottomEnd).padding(16.dp))
    }
}

@Composable
private fun snippet(s: String): AnnotatedString = buildAnnotatedString {
    var rest = s.replace("[[", "").replace("]]", "")
    val hl = SpanStyle(fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurface)
    while (true) {
        val a = rest.indexOf("<<"); val b = rest.indexOf(">>", a + 2)
        if (a < 0 || b < 0) { append(rest); break }
        append(rest.substring(0, a)); withStyle(hl) { append(rest.substring(a + 2, b)) }; rest = rest.substring(b + 2)
    }
}

// ---------------------------------------------------------------- page
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun WikiPageScreen(vm: AppVm, route: Screen.WikiPage, modifier: Modifier) {
    var revision by remember { mutableIntStateOf(0) }
    var page by remember(route) { mutableStateOf<JSONObject?>(null) }
    var old by remember(route) { mutableStateOf<JSONObject?>(null) }
    var err by remember(route) { mutableStateOf<String?>(null) }
    var have by remember { mutableStateOf<Set<String>?>(null) }
    var confirm by remember { mutableStateOf(false) }
    LaunchedEffect(route, revision, vm.acted.intValue) {
        try {
            page = vm.api.lab("wiki_page", route.slug, fresh = true)
            old = route.rev?.let { r -> if (r != page?.optInt("rev")) vm.api.lab("wiki_rev", "${route.slug}@$r", fresh = true) else null }
            err = null
            have = vm.wikiTitles().map { it.first }.toSet()
        } catch (e: CancellationException) { throw e } catch (e: Exception) { err = e.message }
    }
    val p = page
    LazyColumn(modifier, contentPadding = PaddingValues(16.dp, 12.dp, 16.dp, 32.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (p == null) {
            if (err == null) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
            err?.let { e ->
                item {
                    if (e.contains("No such page")) Panel(onClick = { vm.go(Screen.WikiEdit("", title = route.title.ifBlank { route.slug.replace('-', ' ').replaceFirstChar { it.uppercase() } })) }) {
                        Text("This page does not exist yet. Tap to create it.", style = MaterialTheme.typography.bodyMedium)
                    } else Text(e, color = MaterialTheme.colorScheme.error)
                }
            }
            return@LazyColumn
        }
        val shown = old ?: p
        val crumbs = p.optJSONArray("breadcrumbs").objs()
        if (crumbs.isNotEmpty()) item {
            Row(Modifier.horizontalScroll(rememberScrollState()), verticalAlignment = Alignment.CenterVertically) {
                crumbs.forEach { c ->
                    Text(c.t("title"), Modifier.clickable { vm.go(Screen.WikiPage(c.t("slug"), c.t("title"))) }.padding(vertical = 4.dp),
                        style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
                    Text("  /  ", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        item {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(shown.t("title"), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    shown.strs("tags").forEach { Pill("#$it") }
                    Text("rev ${shown.optInt("rev")} · " + if (old != null) whenBy(old!!.t("at"), old!!.t("by")) else whenBy(p.t("updated_at"), p.t("updated_by")),
                        style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (old == null) ReviewPill(p)
                    if (p.optBoolean("agent_locked")) Pill("agent locked")
                    if (p.optBoolean("deleted")) Pill("deleted", LocalHub.current.crit)
                }
                if (old == null) Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { vm.go(Screen.WikiEdit(p.t("slug"), p.t("title"))) }) { Icon(Icons.Outlined.Edit, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Edit") }
                    OutlinedButton(onClick = {
                        vm.act(okMsg = { if (p.optBoolean("agent_locked")) "Wiki agent may edit it again" else "Locked from the wiki agent" },
                            body = arrayOf("action" to "wiki_lock", "slug" to p.t("slug"), "locked" to !p.optBoolean("agent_locked")))
                    }) { Text(if (p.optBoolean("agent_locked")) "Unlock" else "Lock from agent") }
                    TextButton(onClick = { vm.go(Screen.WikiEdit("", parent = p.t("slug"))) }) { Text("Add child") }
                    if (!p.optBoolean("deleted")) TextButton(onClick = { confirm = true }) { Text("Delete") }
                }
            }
        }
        if (old != null) item {
            Panel(accent = LocalHub.current.warn) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Revision ${old!!.optInt("rev")}${old!!.t("note").takeIf { it.isNotBlank() }?.let { " — $it" } ?: ""}", style = MaterialTheme.typography.bodyMedium)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { vm.back(); vm.go(Screen.WikiPage(p.t("slug"), p.t("title"))) }) { Text("Current") }
                        Button(onClick = {
                            vm.act(okMsg = { "Reverted to revision ${old!!.optInt("rev")}" },
                                body = arrayOf("action" to "wiki_revert", "slug" to p.t("slug"), "rev" to old!!.optInt("rev"), "by" to ""))
                            vm.back(); vm.go(Screen.WikiPage(p.t("slug"), p.t("title")))
                        }) { Text("Revert to this") }
                    }
                }
            }
        }
        if (old == null && p.t("review_status") == "flagged" && p.t("review_note").isNotBlank()) item {
            Panel(accent = LocalHub.current.warn) { Text("Wiki agent: " + p.t("review_note"), style = MaterialTheme.typography.bodyMedium) }
        }
        item {
            WikiMarkdown(shown.t("body"), have,
                onPage = { slug, title -> vm.go(Screen.WikiPage(slug, title)) },
                onCi = { key -> vm.go(Screen.Ci(key)) })
        }
        val kids = p.optJSONArray("children").objs()
        if (kids.isNotEmpty()) {
            item { Text("Child pages", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold) }
            items(kids, key = { "c:" + it.t("slug") }) { c ->
                Panel(onClick = { vm.go(Screen.WikiPage(c.t("slug"), c.t("title"))) }) {
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(c.t("title"), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                        if (c.t("excerpt").isNotBlank()) Text(c.t("excerpt").trim(), style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    }
                }
            }
        }
        item { HorizontalDivider() }
        val links = p.optJSONArray("links").objs()
        val cis = links.filter { it.t("key").isNotBlank() }
        val pages = links.filter { it.t("slug").isNotBlank() }
        if (cis.isNotEmpty()) item {
            WikiChips("CMDB items", cis.map { (it.t("name").ifBlank { ciFallbackName(it.t("key")) }) to it.optBoolean("exists") }) { i -> vm.go(Screen.Ci(cis[i].t("key"), cis[i].t("name"))) }
        }
        if (pages.isNotEmpty()) item {
            WikiChips("Links to", pages.map { it.t("title").ifBlank { it.t("slug") } to it.t("title").isNotBlank() }) { i -> vm.go(Screen.WikiPage(pages[i].t("slug"), pages[i].t("title"))) }
        }
        val back = p.optJSONArray("backlinks").objs()
        if (back.isNotEmpty()) item { WikiChips("Linked from", back.map { it.t("title") to true }) { i -> vm.go(Screen.WikiPage(back[i].t("slug"), back[i].t("title"))) } }
        item { Text("History", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold) }
        items(p.optJSONArray("revisions").objs().take(30), key = { "r" + it.optInt("rev") }) { r ->
            val cur = (route.rev ?: p.optInt("rev")) == r.optInt("rev")
            Row(Modifier.fillMaxWidth().clickable(enabled = !cur) {
                vm.back(); vm.go(Screen.WikiPage(p.t("slug"), p.t("title"), if (r.optInt("rev") == p.optInt("rev")) null else r.optInt("rev")))
            }.padding(vertical = 4.dp), verticalAlignment = Alignment.Top) {
                Text("rev ${r.optInt("rev")}", Modifier.width(64.dp), fontWeight = if (cur) FontWeight.Bold else FontWeight.Normal, style = MaterialTheme.typography.bodySmall)
                Column(Modifier.weight(1f)) {
                    Text(whenBy(r.t("at"), r.t("by")), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (r.t("note").isNotBlank()) Text(r.t("note"), style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        val reviews = p.optJSONArray("reviews").objs()
        if (reviews.isNotEmpty()) {
            item { Text("Wiki agent checks", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold) }
            items(reviews, key = { "v" + it.t("at") }) { r ->
                Text("${r.t("status")} · ${ago(parseTime(r.t("at")))}${r.t("note").takeIf { it.isNotBlank() }?.let { " — $it" } ?: ""}",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
    if (confirm && page != null) AlertDialog(onDismissRequest = { confirm = false },
        title = { Text("Delete “${page!!.t("title")}”?") }, text = { Text("It stays restorable under Deleted in the wiki.") },
        confirmButton = { TextButton(onClick = {
            confirm = false
            vm.act(okMsg = { "Deleted" }, body = arrayOf("action" to "wiki_delete", "slug" to page!!.t("slug"), "by" to ""))
            vm.back()
        }) { Text("Delete") } },
        dismissButton = { TextButton(onClick = { confirm = false }) { Text("Cancel") } })
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun WikiChips(title: String, items: List<Pair<String, Boolean>>, open: (Int) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(title, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items.forEachIndexed { i, (label, ok) ->
                Surface(onClick = { open(i) }, shape = RoundedCornerShape(50), border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    color = MaterialTheme.colorScheme.surfaceContainerLow) {
                    Text(label, Modifier.padding(horizontal = 12.dp, vertical = 5.dp), style = MaterialTheme.typography.labelLarge,
                        color = if (ok) MaterialTheme.colorScheme.onSurface else LocalHub.current.crit)
                }
            }
        }
    }
}

/** CI inspector: wiki pages that link this CI (view wiki_ci). */
@Composable
fun WikiRefs(vm: AppVm, key: String) {
    var pages by remember(key) { mutableStateOf<List<JSONObject>?>(null) }
    LaunchedEffect(key) { pages = try { vm.api.labList("wiki_ci", key).objs() } catch (e: CancellationException) { throw e } catch (e: Exception) { emptyList() } }
    val list = pages ?: return
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Outlined.MenuBook, null, Modifier.size(18.dp), tint = MaterialTheme.colorScheme.primary); Spacer(Modifier.width(8.dp))
            Text("Wiki", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
            TextButton(onClick = { vm.go(Screen.WikiEdit("", link = key)) }) { Text("New page") }
        }
        if (list.isEmpty()) Text("No wiki page links here yet.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        list.forEach { p ->
            Panel(onClick = { vm.go(Screen.WikiPage(p.t("slug"), p.t("title"))) }) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(p.t("title"), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                    Text(ago(parseTime(p.t("updated_at"))), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}

// ---------------------------------------------------------------- editor
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WikiEditScreen(vm: AppVm, route: Screen.WikiEdit, onBack: () -> Unit, onSearch: () -> Unit) {
    val isNew = route.slug.isBlank()
    var loaded by rememberSaveable(route) { mutableStateOf(isNew) }
    var baseRev by rememberSaveable(route) { mutableStateOf<Int?>(null) }
    var title by rememberSaveable(route) { mutableStateOf(route.title) }
    var tags by rememberSaveable(route) { mutableStateOf("") }
    var note by rememberSaveable(route) { mutableStateOf("") }
    var body by rememberSaveable(route, stateSaver = TextFieldValue.Saver) { mutableStateOf(TextFieldValue(if (isNew && route.link.isNotBlank()) "Notes for [[ci:${route.link}]].\n\n" else "")) }
    var preview by rememberSaveable { mutableStateOf(false) }
    var err by remember { mutableStateOf<String?>(null) }
    var saving by remember { mutableStateOf(false) }
    var picker by remember { mutableStateOf("") }   // "" | page | ci | parent
    var parent by rememberSaveable(route) { mutableStateOf(route.parent) }
    var parentTitle by rememberSaveable(route) { mutableStateOf("") }
    var leave by remember { mutableStateOf(false) }
    var orig by rememberSaveable(route) { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    LaunchedEffect(route) {
        if (!isNew && !loaded) try {
            val p = vm.api.lab("wiki_page", route.slug, fresh = true)
            title = p.t("title"); tags = p.strs("tags").joinToString(", "); baseRev = p.optInt("rev"); parent = p.t("parent")
            parentTitle = p.optJSONArray("breadcrumbs").objs().lastOrNull()?.t("title").orEmpty()
            body = TextFieldValue(p.t("body")); orig = p.t("body"); loaded = true
        } catch (e: CancellationException) { throw e } catch (e: Exception) { err = e.message }
    }
    val dirty = body.text != orig || (isNew && title.isNotBlank())
    BackHandler { if (dirty) leave = true else onBack() }
    fun insert(text: String, back: Int = 0) {
        val s = body.selection
        val t = body.text.replaceRange(s.min, s.max, text)
        body = TextFieldValue(t, TextRange(s.min + text.length - back))
    }
    fun save() {
        saving = true; err = null
        scope.launch {
            try {
                val r = vm.api.act("action" to "wiki_save", "slug" to route.slug, "title" to title, "body" to body.text,
                    "tags" to JSONArray(tags.split(Regex("[,\\s]+")).map(::wikiSlug).filter(String::isNotBlank).distinct()),
                    "base_rev" to baseRev, "note" to note, "parent" to parent, "by" to "", "actor" to "android")
                val pg = r.optJSONObject("page")
                vm.snack(if (r.optBoolean("unchanged")) "No changes" else "Saved")
                vm.acted.intValue++
                WikiCache.at = 0
                onBack()
                if (pg != null && (isNew || vm.stack.lastOrNull() !is Screen.WikiPage)) vm.go(Screen.WikiPage(pg.t("slug"), pg.t("title")))
            } catch (e: CancellationException) { throw e } catch (e: Exception) { err = e.message; saving = false }
        }
    }
    Scaffold(topBar = {
        TopAppBar(title = { Text(if (isNew) "New page" else "Edit", fontWeight = FontWeight.SemiBold) },
            navigationIcon = { IconButton(onClick = { if (dirty) leave = true else onBack() }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
            actions = {
                SearchAction(onSearch, enabled = !saving)
                TextButton(onClick = { preview = !preview }) { Text(if (preview) "Write" else "Preview") }
                TextButton(enabled = !saving && loaded && title.isNotBlank(), onClick = { save() }) { Text("Save") }
            })
    }) { pad ->
        Column(Modifier.padding(pad).fillMaxSize().imePadding().padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (!loaded || saving) LinearProgressIndicator(Modifier.fillMaxWidth())
            err?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            OutlinedTextField(title, { title = it.take(160) }, Modifier.fillMaxWidth(), label = { Text("Title") }, singleLine = true)
            if (preview) {
                Column(Modifier.weight(1f).verticalScroll(rememberScrollState())) {
                    WikiMarkdown(body.text, null, onPage = { _, _ -> }, onCi = { })
                }
            } else {
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    listOf("B" to ("**" to "**"), "I" to ("*" to "*"), "</>" to ("`" to "`"), "H" to ("## " to ""), "•" to ("- " to ""), "☐" to ("- [ ] " to ""))
                        .forEach { (label, w) ->
                            OutlinedButton(onClick = {
                                val s = body.selection; val sel = body.text.substring(s.min, s.max)
                                insert(w.first + sel + w.second, if (sel.isEmpty()) w.second.length else 0)
                            }, contentPadding = PaddingValues(horizontal = 10.dp)) { Text(label, fontFamily = FontFamily.Monospace) }
                        }
                    OutlinedButton(onClick = { picker = "page" }, contentPadding = PaddingValues(horizontal = 10.dp)) { Text("[[Page]]") }
                    OutlinedButton(onClick = { picker = "ci" }, contentPadding = PaddingValues(horizontal = 10.dp)) { Text("[[CI]]") }
                }
                OutlinedTextField(body, { body = it }, Modifier.fillMaxWidth().weight(1f).heightIn(min = 240.dp),
                    textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace, fontSize = 13.sp),
                    placeholder = { Text("Markdown. [[Page]] links a page, [[ci:<key>]] a CMDB item.") })
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Parent: " + if (parent.isBlank()) "top level" else parentTitle.ifBlank { parent }, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                TextButton(onClick = { picker = "parent" }) { Text("Change") }
                if (parent.isNotBlank()) TextButton(onClick = { parent = ""; parentTitle = "" }) { Text("Top level") }
            }
            OutlinedTextField(tags, { tags = it.take(200) }, Modifier.fillMaxWidth(), label = { Text("Labels (comma separated)") }, singleLine = true)
            OutlinedTextField(note, { note = it.take(300) }, Modifier.fillMaxWidth().padding(bottom = 8.dp), label = { Text("What changed? (optional)") }, singleLine = true)
        }
    }
    if (picker == "parent") LinkPicker(vm, "page", close = { picker = "" }, existingOnly = true, exclude = route.slug) { ins ->
        parentTitle = ins; parent = wikiSlug(ins); picker = "" }
    else if (picker.isNotEmpty()) LinkPicker(vm, picker, close = { picker = "" }) { ins -> insert("[[$ins]]"); picker = "" }
    if (leave) AlertDialog(onDismissRequest = { leave = false }, title = { Text("Discard changes?") },
        confirmButton = { TextButton(onClick = { leave = false; onBack() }) { Text("Discard") } },
        dismissButton = { TextButton(onClick = { leave = false }) { Text("Keep editing") } })
}

/** [[ picker: wiki pages (wiki_titles) or CMDB items (cmdb_search). */
@Composable
private fun LinkPicker(vm: AppVm, kind: String, close: () -> Unit, existingOnly: Boolean = false, exclude: String = "", pick: (String) -> Unit) {
    var q by remember { mutableStateOf("") }
    var rows by remember { mutableStateOf<List<Pair<String, String>>>(emptyList()) }   // insert text, label
    LaunchedEffect(q) {
        delay(150)
        rows = try {
            if (kind == "page") vm.wikiTitles().filter { it.first != exclude && (q.isBlank() || it.second.contains(q, true)) }.take(30).map { it.second to it.second }
                .let { if (!existingOnly && q.isNotBlank() && it.none { r -> r.second.equals(q, true) }) it + (q to "New page “$q”") else it }
            else if (q.length < 2) emptyList()
            else vm.api.lab("cmdb_search", q).optJSONArray("results").objs().take(30).map { "ci:" + it.t("key") + "|" + it.t("name") to "${it.t("name")}  ·  ${it.t("key")}" }
        } catch (e: CancellationException) { throw e } catch (e: Exception) { emptyList() }
    }
    AlertDialog(onDismissRequest = close, title = { Text(if (kind == "page") "Link a page" else "Link a CMDB item") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(q, { q = it.take(80) }, Modifier.fillMaxWidth(), singleLine = true, placeholder = { Text(if (kind == "page") "Page title" else "Name, address or key") })
                Column(Modifier.heightIn(max = 320.dp).verticalScroll(rememberScrollState())) {
                    rows.forEach { (ins, label) ->
                        Text(label, Modifier.fillMaxWidth().clickable { pick(ins) }.padding(vertical = 9.dp), style = MaterialTheme.typography.bodyMedium,
                            maxLines = 2, overflow = TextOverflow.Ellipsis)
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = close) { Text("Cancel") } })
}

// ---------------------------------------------------------------- markdown (wiki flavour of common.js md())
private sealed interface Block
private data class Para(val text: String) : Block
private data class Heading(val level: Int, val text: String) : Block
private data class Code(val text: String) : Block
private data class Quote(val text: String) : Block
private data class Callout(val kind: String, val text: String) : Block
private data class Items(val ordered: Boolean, val items: List<String>) : Block
private data class Table(val rows: List<List<String>>) : Block
private data object Rule : Block

private fun parseBlocks(src: String): List<Block> {
    val out = mutableListOf<Block>(); val para = mutableListOf<String>(); var list: Items? = null
    fun flushP() { if (para.isNotEmpty()) out += Para(para.joinToString("\n")); para.clear() }
    fun flushL() { list?.let { out += it }; list = null }
    val lines = src.replace("\r", "").split("\n")
    var i = 0
    while (i < lines.size) {
        val l = lines[i]
        when {
            l.trimStart().startsWith("```") -> {
                flushP(); flushL(); val buf = mutableListOf<String>(); i++
                while (i < lines.size && !lines[i].trimStart().startsWith("```")) { buf += lines[i]; i++ }
                out += Code(buf.joinToString("\n"))
            }
            l.isBlank() -> { flushP(); flushL() }
            Regex("^(#{1,4})\\s+(.*)").matches(l) -> { flushP(); flushL(); val m = Regex("^(#{1,4})\\s+(.*)").find(l)!!; out += Heading(m.groupValues[1].length, m.groupValues[2]) }
            Regex("^\\s*(-{3,}|\\*{3,})\\s*$").matches(l) -> { flushP(); flushL(); out += Rule }
            l.trimStart().startsWith(">") -> {
                flushP(); flushL(); val q = mutableListOf(l.trimStart().removePrefix(">").trimStart())
                while (i + 1 < lines.size && lines[i + 1].trimStart().startsWith(">")) { i++; q += lines[i].trimStart().removePrefix(">").trimStart() }
                val c = Regex("^\\[!(NOTE|TIP|INFO|WARNING|CAUTION|DANGER|IMPORTANT)\\]\\s*(.*)$", RegexOption.IGNORE_CASE).find(q[0])
                    ?: Regex("^\\*\\*(note|tip|info|warning|caution|danger|important)\\b[:.]?\\*\\*[:.]?\\s*(.*)$", RegexOption.IGNORE_CASE).find(q[0])
                out += if (c != null) Callout(c.groupValues[1].lowercase().let { mapOf("caution" to "warning", "important" to "info")[it] ?: it },
                    (listOf(c.groupValues[2]).filter(String::isNotBlank) + q.drop(1)).joinToString("\n"))
                else Quote(q.joinToString("\n"))
            }
            Regex("^\\s*\\|.*\\|\\s*$").matches(l) -> {
                flushP(); flushL(); val rows = mutableListOf<List<String>>()
                while (i < lines.size && Regex("^\\s*\\|.*\\|\\s*$").matches(lines[i])) {
                    if (!Regex("^\\s*\\|[\\s:|-]+\\|\\s*$").matches(lines[i])) rows += lines[i].trim().trim('|').split("|").map { it.trim() }
                    i++
                }
                i--; out += Table(rows)
            }
            Regex("^\\s*([-*•]|\\d+[.)])\\s+(.*)").matches(l) -> {
                flushP(); val m = Regex("^\\s*([-*•]|\\d+[.)])\\s+(.*)").find(l)!!
                val ordered = m.groupValues[1][0].isDigit()
                if (list != null && list!!.ordered != ordered) flushL()
                list = Items(ordered, (list?.items ?: emptyList()) + m.groupValues[2])
            }
            list != null && Regex("^\\s{2,}\\S").containsMatchIn(l) -> list = list!!.copy(items = list!!.items.dropLast(1) + (list!!.items.last() + " " + l.trim()))
            else -> { flushL(); para += l }
        }
        i++
    }
    flushP(); flushL()
    return out
}

@Composable
fun WikiMarkdown(src: String, have: Set<String>?, onPage: (String, String) -> Unit, onCi: (String) -> Unit) {
    val blocks = remember(src) { parseBlocks(src) }
    val uri = LocalUriHandler.current
    val link = MaterialTheme.colorScheme.primary; val missing = LocalHub.current.crit
    val codeBg = MaterialTheme.colorScheme.surfaceContainerHigh
    val inl: (String) -> AnnotatedString = { s -> wikiInline(s, have, link, missing, codeBg, onPage, onCi) { u -> runCatching { uri.openUri(u) } } }
    SelectionContainer {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            blocks.forEach { b ->
                when (b) {
                    is Heading -> Text(inl(b.text), style = when (b.level) { 1 -> MaterialTheme.typography.titleLarge; 2 -> MaterialTheme.typography.titleMedium; else -> MaterialTheme.typography.titleSmall },
                        fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 6.dp))
                    is Para -> Text(inl(b.text), style = MaterialTheme.typography.bodyMedium)
                    is Code -> Terminal(AnnotatedString(b.text))
                    is Rule -> HorizontalDivider()
                    is Callout -> {
                        val hub = LocalHub.current
                        val col = when (b.kind) { "tip" -> hub.good; "warning" -> hub.warn; "danger" -> hub.crit; else -> MaterialTheme.colorScheme.primary }
                        Column(Modifier.fillMaxWidth().background(col.copy(alpha = 0.10f), RoundedCornerShape(8.dp))
                            .border(1.dp, col.copy(alpha = 0.45f), RoundedCornerShape(8.dp)).padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(b.kind.replaceFirstChar { it.uppercase() }, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold, color = col)
                            Text(inl(b.text), style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                    is Quote -> Row {
                        Box(Modifier.width(3.dp).heightIn(min = 18.dp).background(MaterialTheme.colorScheme.outlineVariant))
                        Spacer(Modifier.width(10.dp))
                        Text(inl(b.text), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    is Items -> Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        b.items.forEachIndexed { n, it ->
                            val task = Regex("^\\[([ xX])\\]\\s+(.*)").find(it)
                            Row {
                                Text(when { task != null -> if (task.groupValues[1] == " ") "☐ " else "☑ "; b.ordered -> "${n + 1}. "; else -> "•  " },
                                    style = MaterialTheme.typography.bodyMedium)
                                Text(inl(task?.groupValues?.get(2) ?: it), style = MaterialTheme.typography.bodyMedium,
                                    color = if (task != null && task.groupValues[1] != " ") MaterialTheme.colorScheme.onSurfaceVariant else Color.Unspecified)
                            }
                        }
                    }
                    is Table -> Column(Modifier.horizontalScroll(rememberScrollState())
                        .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(8.dp))) {
                        val cols = b.rows.maxOfOrNull { it.size } ?: 0
                        b.rows.forEachIndexed { r, row ->
                            Row {
                                (0 until cols).forEach { c ->
                                    Text(inl(row.getOrElse(c) { "" }), Modifier.width(150.dp).padding(horizontal = 8.dp, vertical = 5.dp),
                                        style = MaterialTheme.typography.bodySmall, fontWeight = if (r == 0) FontWeight.SemiBold else FontWeight.Normal)
                                }
                            }
                            if (r == 0) HorizontalDivider()
                        }
                    }
                }
            }
        }
    }
}

private val INLINE = Regex("`([^`\\n]+)`|\\[\\[([^\\[\\]\\n|]{1,250})(?:\\|([^\\[\\]\\n]{1,200}))?\\]\\]|\\*\\*([^*\\n]+)\\*\\*|~~([^~\\n]+)~~|\\[([^\\]\\n]+)\\]\\(([^\\s)]+)\\)|(?<![*\\w])\\*([^*\\n]+)\\*(?!\\w)")

private fun wikiInline(s: String, have: Set<String>?, link: Color, missing: Color, codeBg: Color,
                       onPage: (String, String) -> Unit, onCi: (String) -> Unit, onUrl: (String) -> Unit): AnnotatedString = buildAnnotatedString {
    var i = 0
    for (m in INLINE.findAll(s)) {
        append(s.substring(i, m.range.first))
        val g = m.groupValues
        when {
            g[1].isNotEmpty() -> withStyle(SpanStyle(fontFamily = FontFamily.Monospace, background = codeBg, fontSize = 13.sp)) { append(g[1]) }
            g[2].isNotEmpty() -> {
                val target = g[2].trim(); val label = g[3].ifBlank { null }
                if (target.startsWith("ci:", true)) {
                    val key = target.substring(3)
                    withLink(LinkAnnotation.Clickable("ci", TextLinkStyles(SpanStyle(color = link))) { onCi(key) }) { append(label ?: ciFallbackName(key).ifBlank { key }) }
                } else {
                    val slug = wikiSlug(target); val ok = have == null || slug in have
                    withLink(LinkAnnotation.Clickable("page", TextLinkStyles(SpanStyle(color = if (ok) link else missing,
                        textDecoration = if (ok) null else TextDecoration.Underline))) { onPage(slug, target) }) { append(label ?: target) }
                }
            }
            g[4].isNotEmpty() -> withStyle(SpanStyle(fontWeight = FontWeight.SemiBold)) { append(g[4]) }
            g[5].isNotEmpty() -> withStyle(SpanStyle(textDecoration = TextDecoration.LineThrough)) { append(g[5]) }
            g[6].isNotEmpty() -> {
                val url = g[7]
                val wiki = Regex("[#?&]p=([a-z0-9-]+)").find(url)?.groupValues?.get(1)
                withLink(LinkAnnotation.Clickable("url", TextLinkStyles(SpanStyle(color = link))) {
                    when {
                        wiki != null && url.contains("wiki") -> onPage(wiki, g[6])
                        url.startsWith("http") -> onUrl(url)
                        else -> {}
                    }
                }) { append(g[6]) }
            }
            g[8].isNotEmpty() -> withStyle(SpanStyle(fontStyle = FontStyle.Italic)) { append(g[8]) }
        }
        i = m.range.last + 1
    }
    append(s.substring(i))
}
