package com.upirc.trzup

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

private const val ACCEPT = "application/vnd.github+json"
private const val FILE_PAGES = 3

private class Note(val id: Long, val author: String, val path: String, val body: String)

/** [mergeable] null selama GitHub masih menghitung. */
private class Detail(
    val body: String, val sha: String, val open: Boolean, val mergeable: Boolean?,
    val files: List<LogFile>, val changed: Int, val notes: List<Note>
)

private fun JSONObject.field(key: String) = if (isNull(key)) "" else optString(key)

private fun note(o: JSONObject) = Note(
    o.getLong("id"), o.optJSONObject("user")?.optString("login").orEmpty(), o.field("path"), o.field("body")
)

private fun notes(repo: Repo, token: String, path: String): List<Note> {
    val array = JSONArray(request("${repo.name}/$path?per_page=100", ACCEPT, token))
    return List(array.length()) { note(array.getJSONObject(it)) }
}

private fun fetchDetail(repo: Repo, token: String, number: Int): Detail {
    val o = JSONObject(request("${repo.name}/pulls/$number", ACCEPT, token))
    val files = mutableListOf<LogFile>()
    for (page in 1..FILE_PAGES) {
        val array = JSONArray(request("${repo.name}/pulls/$number/files?per_page=100&page=$page", ACCEPT, token))
        repeat(array.length()) {
            val f = array.getJSONObject(it)
            files.add(
                LogFile(
                    f.getString("filename"), f.optString("previous_filename"), f.optString("status"),
                    f.optInt("additions"), f.optInt("deletions"), f.optString("patch")
                )
            )
        }
        if (array.length() < 100) break
    }
    return Detail(
        o.field("body"), o.getJSONObject("head").getString("sha"), o.getString("state") == "open",
        if (o.isNull("mergeable")) null else o.getBoolean("mergeable"),
        files, o.optInt("changed_files"),
        // Komentar umum, lalu komentar pada baris kode.
        notes(repo, token, "issues/$number/comments") + notes(repo, token, "pulls/$number/comments")
    )
}

/** [sha] memastikan yang digabung persis yang sudah dilihat. */
private fun mergePull(repo: Repo, token: String, number: Int, sha: String) {
    request("${repo.name}/pulls/$number/merge", ACCEPT, token, "PUT", JSONObject().put("sha", sha).put("merge_method", "merge"))
}

@Composable
fun PullDetailDialog(repo: Repo, token: String, pull: Pull, onMerged: () -> Unit, onClose: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val browser = LocalUriHandler.current
    val scope = rememberCoroutineScope()
    var detail by remember { mutableStateOf<Detail?>(null) }
    var busy by remember { mutableStateOf(true) }
    var message by remember { mutableStateOf<String?>(null) }
    var comment by remember { mutableStateOf("") }
    var confirming by remember { mutableStateOf(false) }
    val opened = remember { mutableStateListOf<String>() }

    suspend fun reload() {
        withContext(Dispatchers.IO) { runCatching { fetchDetail(repo, token, pull.number) } }
            .onSuccess { detail = it }
            // Data lama dibuang agar tidak bisa digabung berdasarkan tampilan usang.
            .onFailure { detail = null; message = withHint(it.message) }
    }
    fun run(work: suspend () -> Unit) {
        busy = true
        message = null
        scope.launch {
            work()
            busy = false
        }
    }
    LaunchedEffect(Unit) {
        reload()
        busy = false
    }

    fun send() {
        val text = comment.trim()
        if (findSecrets(text, savedSecrets(context)).isNotEmpty()) {
            message = context.getString(R.string.pull_secret)
            return
        }
        run {
            withContext(Dispatchers.IO) {
                runCatching {
                    request("${repo.name}/issues/${pull.number}/comments", ACCEPT, token, "POST", JSONObject().put("body", text))
                }
            }.onSuccess {
                comment = ""
                reload()
            }.onFailure { message = withHint(it.message) }
        }
    }

    fun merge(sha: String) = run {
        withContext(Dispatchers.IO) { runCatching { mergePull(repo, token, pull.number, sha) } }
            .onSuccess {
                onMerged()
                reload()
                message = context.getString(R.string.pull_merged)
            }
            .onFailure {
                reload()
                message = when (it.message) {
                    "HTTP 405" -> context.getString(R.string.pull_blocked)
                    "HTTP 409" -> context.getString(R.string.pull_moved)
                    else -> withHint(it.message)
                }
            }
    }

    val current = detail
    if (confirming && current != null) ConfirmDialog(
        stringResource(R.string.pull_merge_confirm, pull.number, pull.base), stringResource(R.string.pull_merge),
        onConfirm = { merge(current.sha) }, onClose = { confirming = false }
    )

    TrzDialog(
        onDismissRequest = { if (!busy) onClose() },
        title = { Text("#${pull.number} ${pull.title}", style = MaterialTheme.typography.titleMedium) },
        text = {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                item { Text("${pull.head} → ${pull.base} · ${pull.author}", style = MaterialTheme.typography.bodySmall) }
                if (busy) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
                message?.let { item { Text(it) } }
                if (current != null) {
                    if (current.body.isNotBlank()) item { Text(current.body, style = MaterialTheme.typography.bodySmall) }
                    item { Text(stringResource(R.string.pull_files, current.changed), style = MaterialTheme.typography.titleSmall) }
                    items(current.files, key = { it.path }) { file ->
                        LogFileRow(file, file.path in opened) {
                            if (file.path in opened) opened.remove(file.path) else opened.add(file.path)
                        }
                    }
                    if (current.changed > current.files.size) item { Text(stringResource(R.string.pull_files_cut, current.files.size)) }
                    item { Text(stringResource(R.string.pull_comments, current.notes.size), style = MaterialTheme.typography.titleSmall) }
                    items(current.notes) {
                        Column {
                            Text(
                                if (it.path.isEmpty()) it.author else "${it.author} · ${it.path}",
                                style = MaterialTheme.typography.labelMedium
                            )
                            Text(it.body, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    item { CompactInput(stringResource(R.string.pull_comment), comment, lines = 3) { comment = it } }
                    item {
                        TextButton(enabled = !busy && comment.isNotBlank(), onClick = { send() }) {
                            Text(stringResource(R.string.pull_send))
                        }
                    }
                    if (current.open) item {
                        if (pull.draft) Text(stringResource(R.string.pull_is_draft))
                        else if (current.mergeable == false) Text(stringResource(R.string.pull_blocked), color = MaterialTheme.colorScheme.error)
                        Button(
                            enabled = !busy && !pull.draft && current.mergeable != false,
                            modifier = Modifier.fillMaxWidth(), onClick = { confirming = true }
                        ) { Text(stringResource(R.string.pull_merge)) }
                    }
                }
                item {
                    TextButton(onClick = { runCatching { browser.openUri(pull.url) } }) { Text(stringResource(R.string.pull_browser)) }
                }
            }
        },
        confirmButton = {
            TextButton(enabled = !busy, onClick = { run { reload() } }) { Text(stringResource(R.string.build_refresh)) }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onClose) { Text(stringResource(R.string.close)) } }
    )
}
