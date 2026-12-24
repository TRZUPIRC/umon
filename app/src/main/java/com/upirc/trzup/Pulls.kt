package com.upirc.trzup

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

private const val ACCEPT = "application/vnd.github+json"

data class Pull(val number: Int, val title: String, val author: String, val head: String, val base: String, val draft: Boolean, val url: String)

private fun pull(o: JSONObject) = Pull(
    o.getInt("number"), o.getString("title"), o.optJSONObject("user")?.optString("login").orEmpty(),
    o.getJSONObject("head").getString("label"), o.getJSONObject("base").getString("ref"),
    o.optBoolean("draft"), o.getString("html_url")
)

/** Pull request terbuka, terbaru di atas, 30 per halaman. */
fun listPulls(repo: Repo, token: String, page: Int): List<Pull> {
    val array = JSONArray(request("${repo.name}/pulls?state=open&per_page=30&page=$page", ACCEPT, token))
    return List(array.length()) { pull(array.getJSONObject(it)) }
}

fun createPull(repo: Repo, token: String, title: String, text: String, base: String): Pull {
    val body = JSONObject().put("title", title).put("body", text).put("head", repo.branch).put("base", base)
    return pull(JSONObject(request("${repo.name}/pulls", ACCEPT, token, "POST", body)))
}

fun defaultBranch(repo: Repo, token: String): String =
    JSONObject(request(repo.name, ACCEPT, token)).getString("default_branch")

@Composable
fun PullButton(repo: Repo, token: String, enabled: Boolean, onMerged: () -> Unit) {
    var open by remember(repo) { mutableStateOf(false) }
    OutlinedButton(enabled = enabled && token.isNotEmpty(), onClick = { open = true }) {
        Text(stringResource(R.string.pulls))
    }
    var merged by remember(repo) { mutableStateOf(false) }
    if (open) PullDialog(repo, token, onMerged = { merged = true }, onClose = {
        open = false
        // Daftar file dimuat ulang setelah dialog ditutup.
        if (merged) onMerged()
        merged = false
    })
}

@Composable
private fun PullDialog(repo: Repo, token: String, onMerged: () -> Unit, onClose: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var pulls by remember { mutableStateOf(emptyList<Pull>()) }
    var page by remember { mutableIntStateOf(0) }
    var more by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf<String?>(null) }
    var creating by remember { mutableStateOf(false) }
    var title by remember { mutableStateOf("") }
    var text by remember { mutableStateOf("") }
    var base by remember { mutableStateOf(repo.target) }

    var viewing by remember { mutableStateOf<Pull?>(null) }
    viewing?.let { shown ->
        PullDetailDialog(
            repo, token, shown,
            onMerged = {
                pulls = pulls.filterNot { it.number == shown.number }
                onMerged()
            },
            onClose = { viewing = null }
        )
    }

    fun load() {
        busy = true
        note = null
        scope.launch {
            val next = page + 1
            withContext(Dispatchers.IO) { runCatching { listPulls(repo, token, next) } }
                .onSuccess { found ->
                    pulls = (pulls + found).distinctBy { it.number }
                    page = next
                    more = found.size == 30
                }
                .onFailure { note = withHint(it.message) }
            busy = false
        }
    }
    LaunchedEffect(Unit) {
        load()
        if (base.isEmpty()) withContext(Dispatchers.IO) { runCatching { defaultBranch(repo, token) } }
            .onSuccess { if (base.isEmpty()) base = it }
    }

    fun create() {
        val name = title.trim()
        val target = base.trim()
        val saved = savedSecrets(context)
        if (findSecrets(name + "\n" + text, saved).isNotEmpty()) {
            note = context.getString(R.string.pull_secret)
            return
        }
        busy = true
        note = null
        scope.launch {
            withContext(Dispatchers.IO) { runCatching { createPull(repo, token, name, text.trim(), target) } }
                .onSuccess {
                    pulls = listOf(it) + pulls
                    creating = false
                    title = ""
                    text = ""
                    note = context.getString(R.string.pull_created, it.number)
                }
                .onFailure {
                    note = if (it.message == "HTTP 422") context.getString(R.string.pull_rejected) else withHint(it.message)
                }
            busy = false
        }
    }

    TrzDialog(
        onDismissRequest = { if (!busy) onClose() },
        title = { Text(stringResource(if (creating) R.string.pull_new else R.string.pulls)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                note?.let { Text(it) }
                if (creating) {
                    Text(stringResource(R.string.pull_from, repo.branch), style = MaterialTheme.typography.bodySmall)
                    CompactInput(stringResource(R.string.pull_base), base) { base = it }
                    CompactInput(stringResource(R.string.pull_title), title) { title = it }
                    CompactInput(stringResource(R.string.pull_body), text, lines = 4) { text = it }
                    if (base.trim() == repo.branch) Text(stringResource(R.string.pull_same), color = MaterialTheme.colorScheme.error)
                } else {
                    if (pulls.isEmpty() && !busy && note == null) Text(stringResource(R.string.pull_none))
                    pulls.forEach {
                        OutlinedCard(onClick = { viewing = it }, modifier = Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(10.dp)) {
                                Text("#${it.number} ${it.title}", style = MaterialTheme.typography.titleSmall)
                                Text("${it.head} → ${it.base} · ${it.author}", style = MaterialTheme.typography.bodySmall)
                                if (it.draft) Text(stringResource(R.string.pull_draft), style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                    if (more) TextButton(enabled = !busy, onClick = { load() }) { Text(stringResource(R.string.pull_more)) }
                }
            }
        },
        confirmButton = {
            if (creating) TextButton(
                enabled = !busy && title.isNotBlank() && base.isNotBlank() && base.trim() != repo.branch,
                onClick = { create() }
            ) { Text(stringResource(R.string.pull_send)) }
            else TextButton(enabled = !busy, onClick = { creating = true; note = null }) { Text(stringResource(R.string.pull_new)) }
        },
        dismissButton = {
            TextButton(enabled = !busy, onClick = { if (creating) { creating = false; note = null } else onClose() }) {
                Text(stringResource(if (creating) R.string.cancel else R.string.close))
            }
        }
    )
}
