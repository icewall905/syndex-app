package dk.tdgs.agents.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Search
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.CloudOff
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.ManageSearch
import androidx.compose.material.icons.outlined.SearchOff
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.ListItemDefaults
import androidx.compose.ui.Alignment
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextOverflow
import dk.tdgs.agents.data.ciType
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.unit.dp
import dk.tdgs.agents.data.objs
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import org.json.JSONObject

@Composable
internal fun SearchAction(onClick: () -> Unit, enabled: Boolean = true) {
    IconButton(onClick = onClick, enabled = enabled) { Icon(Icons.Outlined.Search, contentDescription = "Search Syndex") }
}

/** [ciType] set = a configuration item (its type icon); otherwise [kind] picks the leading icon: incident, wiki, more. */
private data class SearchHit(val title: String, val detail: String, val destination: Screen, val kind: String = "", val ciType: String? = null)
private data class SearchGroup(val label: String, val hits: List<SearchHit> = emptyList(), val unavailable: Boolean = false)

private suspend fun searchGroup(label: String, load: suspend () -> List<SearchHit>): SearchGroup =
    try {
        SearchGroup(label, load())
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        SearchGroup(label, unavailable = true)
    }

private fun JSONObject.searchText(key: String) = if (isNull(key)) "" else optString(key)

private suspend fun AppVm.searchEverywhere(query: String): List<SearchGroup> = coroutineScope {
    val cis = async {
        searchGroup("Configuration items") {
            api.lab("cmdb_search", query).optJSONArray("results").objs().take(6).map { ci ->
                val key = ci.searchText("key")
                val title = ci.searchText("name").ifBlank { key }
                SearchHit(title, ci.searchText("subtitle").ifBlank { key }, Screen.Ci(key, title), "ci", ci.searchText("type").ifBlank { ciType(key) })
            }
        }
    }
    val incidents = async {
        searchGroup("Incidents") {
            val result = api.lab("incidents", JSONObject().put("q", query).toString())
            buildList {
                result.optJSONArray("rows").objs().take(5).forEach { incident ->
                    val ticket = incident.searchText("ticket")
                    val detail = listOf(ticket, incident.searchText("host")).filter(String::isNotBlank).joinToString(" · ")
                    add(SearchHit(incident.searchText("title").ifBlank { ticket }, detail, Screen.Incident(ticket), "incident"))
                }
                if (result.optInt("total") > 5) add(SearchHit("See all ${result.optInt("total")} matching incidents", "", Screen.Incidents(query = query), "more"))
            }
        }
    }
    val wiki = async {
        searchGroup("Wiki") {
            api.labList("wiki_search", query).objs().take(5).map { page ->
                val title = page.searchText("title")
                val detail = page.searchText("snippet").replace("<<", "").replace(">>", "")
                SearchHit(title, detail, Screen.WikiPage(page.searchText("slug"), title), "wiki")
            }
        }
    }
    listOf(cis.await(), incidents.await(), wiki.await())
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun GlobalSearchSheet(vm: AppVm, onDismiss: () -> Unit) {
    var input by rememberSaveable { mutableStateOf("") }
    val query = input.trim()
    var groups by remember(query) { mutableStateOf<List<SearchGroup>?>(null) }
    val focus = remember { FocusRequester() }
    val resultsHeight = (LocalConfiguration.current.screenHeightDp * 0.48f).dp

    LaunchedEffect(query) {
        if (query.length >= 2) {
            delay(180)
            groups = vm.searchEverywhere(query)
        }
    }

    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(Modifier.fillMaxWidth()) {
            OutlinedTextField(
                value = input,
                onValueChange = { input = it.take(120) },
                label = { Text("Search Syndex") },
                placeholder = { Text("Configuration items, incidents, and wiki") },
                leadingIcon = { Icon(Icons.Outlined.Search, contentDescription = null) },
                trailingIcon = if (input.isNotEmpty()) { { IconButton(onClick = { input = "" }) { Icon(Icons.Outlined.Close, "Clear") } } } else null,
                singleLine = true,
                shape = RoundedCornerShape(Radius.sheet),
                modifier = Modifier.fillMaxWidth().padding(horizontal = Space.l).focusRequester(focus),
            )
            LaunchedEffect(Unit) { focus.requestFocus() }

            val results = groups
            LazyColumn(
                Modifier.fillMaxWidth().heightIn(max = resultsHeight),
                contentPadding = PaddingValues(top = Space.m, bottom = Space.xl),
            ) {
                when {
                    query.length < 2 -> item { EmptyState(Icons.Outlined.ManageSearch, "Search everything", "Configuration items, incidents and wiki pages. Type at least two characters.") }
                    results == null -> item { LinearProgressIndicator(Modifier.fillMaxWidth().padding(horizontal = Space.l)) }
                    else -> {
                        if (results.any { it.unavailable }) item { SearchStatus("Some search results are unavailable.") }
                        else if (results.all { it.hits.isEmpty() }) item { EmptyState(Icons.Outlined.SearchOff, "No matching records", "Try a name, an address or a ticket number.") }
                        for (group in results.filter { it.hits.isNotEmpty() }) {
                            item(key = "g:" + group.label) {
                                Overline("${group.label} · ${group.hits.count { it.kind != "more" }}",
                                    modifier = Modifier.padding(start = Space.l, end = Space.l, top = Space.m, bottom = Space.xs))
                            }
                            items(group.hits) { hit ->
                                ListItem(
                                    headlineContent = { Text(hit.title, maxLines = 1, overflow = TextOverflow.Ellipsis,
                                        color = if (hit.kind == "more") MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface) },
                                    supportingContent = if (hit.detail.isBlank()) null else ({
                                        Text(hit.detail, maxLines = 2, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodySmall)
                                    }),
                                    leadingContent = { HitIcon(hit) },
                                    trailingContent = { Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, null, tint = MaterialTheme.colorScheme.onSurfaceVariant) },
                                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                                    modifier = Modifier.clickable { onDismiss(); vm.go(hit.destination) },
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun HitIcon(hit: SearchHit) {
    if (hit.ciType != null) { CiIcon(hit.ciType); return }
    when (hit.kind) {
        "incident" -> IconTile(Icons.Outlined.WarningAmber, LocalHub.current.warn)
        "wiki" -> IconTile(Icons.Outlined.Description, LocalHub.current.series("--s6"))
        else -> IconTile(Icons.Outlined.ManageSearch, MaterialTheme.colorScheme.primary)
    }
}

@Composable
private fun SearchStatus(message: String) {
    Row(Modifier.padding(horizontal = Space.l, vertical = Space.s), verticalAlignment = Alignment.CenterVertically) {
        Icon(Icons.Outlined.CloudOff, null, Modifier.size(18.dp), tint = LocalHub.current.warn)
        Spacer(Modifier.width(Space.s))
        Text(message, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
