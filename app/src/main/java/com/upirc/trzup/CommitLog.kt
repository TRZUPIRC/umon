package com.upirc.trzup

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import java.net.URLEncoder
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

private const val PAGE = 30
private const val PATCH_LINES = 400
private const val ACCEPT = "application/vnd.github+json"

private class LogEntry(val sha: String, val message: String, val info: String)
internal class LogFile(val path: String, val from: String, val status: String, val added: Int, val removed: Int, val patch: String)

private fun localTime(iso: String): String = runCatching {
    val parser = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
    SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(parser.parse(iso)!!)
}.getOrDefault(iso)

private fun fetchLog(repo: Repo, token: String, page: Int): List<LogEntry> {
    val branch = URLEncoder.encode(repo.branch, "UTF-8")
    val array = JSONArray(request("${repo.name}/commits?sha=$branch&per_page=$PAGE&page=$page", ACCEPT, token))
    return List(array.length()) {
        val o = array.getJSONObject(it)
        val commit = o.getJSONObject("commit")
        val author = commit.getJSONObject("author")
        val sha = o.getString("sha")
        LogEntry(sha, commit.getString("message"), "${sha.take(7)} · ${author.optString("name")} · ${localTime(author.optString("date"))}")
    }
}

/** File yang diubah satu commit (merge: dibanding induk pertama). */
private fun fetchFiles(repo: Repo, token: String, sha: String): List<LogFile> {
    val array = JSONObject(request("${repo.name}/commits/$sha", ACCEPT, token)).optJSONArray("files") ?: JSONArray()
    return List(array.length()) {
        val o = array.getJSONObject(it)
        LogFile(
            o.getString("filename"), o.optString("previous_filename"), o.optString("status"),
            o.optInt("additions"), o.optInt("deletions"), o.optString("patch")
        )
    }
}

@Composable
fun CommitLogButton(repo: Repo, token: String, enabled: Boolean, onReverted: () -> Unit) {
    var open by remember(repo) { mutableStateOf(false) }
    OutlinedButton(enabled = enabled, onClick = { open = true }) { Text(stringResource(R.string.commit_log)) }
    if (open) CommitLogDialog(repo, token) { reverted ->
        open = false
        // Daftar file dimuat ulang setelah dialog ditutup.
        if (reverted) onReverted()
    }
}

@Composable
private fun CommitLogDialog(repo: Repo, token: String, onClose: (Boolean) -> Unit) {
    val scope = rememberCoroutineScope()
    var commits by remember { mutableStateOf(emptyList<LogEntry>()) }
    var page by remember { mutableIntStateOf(0) }
    var more by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf<String?>(null) }
    var selected by remember { mutableStateOf<LogEntry?>(null) }
    var files by remember { mutableStateOf<List<LogFile>?>(null) }
    var fileNote by remember { mutableStateOf<String?>(null) }
    val opened = remember { mutableStateListOf<String>() }
    var reverted by remember { mutableStateOf(false) }
    var reverting by remember { mutableStateOf(false) }
    var confirming by remember { mutableStateOf<LogEntry?>(null) }
    var result by remember { mutableStateOf<String?>(null) }
    val doneText = stringResource(R.string.revert_done)
    fun back() {
        if (reverting) return
        if (selected != null) {
            selected = null
            result = null
        } else onClose(reverted)
    }

    fun loadPage() {
        if (busy) return
        busy = true
        note = null
        scope.launch {
            withContext(Dispatchers.IO) { runCatching { fetchLog(repo, token, page + 1) } }
                .onSuccess {
                    // Commit baru yang masuk di antara dua halaman bisa menggeser isinya.
                    commits = (commits + it).distinctBy { c -> c.sha }
                    page++
                    more = it.size == PAGE
                }
                .onFailure { note = withHint(it.message) }
            busy = false
        }
    }
    LaunchedEffect(Unit) { loadPage() }
    LaunchedEffect(selected) {
        files = null
        fileNote = null
        opened.clear()
        val commit = selected ?: return@LaunchedEffect
        withContext(Dispatchers.IO) { runCatching { fetchFiles(repo, token, commit.sha) } }
            .onSuccess { files = it }
            .onFailure { fileNote = withHint(it.message) }
    }

    fun revert(entry: LogEntry) {
        reverting = true
        result = null
        scope.launch {
            withContext(Dispatchers.IO) { runCatching { revertCommit(repo, token, entry.sha) } }
                .onSuccess {
                    reverted = true
                    result = doneText
                    selected = null
                    commits = emptyList()
                    page = 0
                    loadPage()
                }
                .onFailure { result = withHint(it.message) }
            reverting = false
        }
    }
    confirming?.let { entry ->
        ConfirmDialog(
            stringResource(R.string.revert_confirm, entry.message.substringBefore('\n'), repo.branch),
            stringResource(R.string.revert), onConfirm = { revert(entry) }, onClose = { confirming = null }
        )
    }

    Dialog(
        onDismissRequest = { back() },
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(Modifier.fillMaxSize(0.94f), shape = MaterialTheme.shapes.medium) {
            Column(Modifier.padding(12.dp)) {
                Row(Modifier.fillMaxWidth(), Arrangement.SpaceBetween) {
                    TextButton(enabled = !reverting, onClick = { back() }) {
                        Text(stringResource(if (selected != null) R.string.back else R.string.close))
                    }
                    Text(repo.branch, style = MaterialTheme.typography.labelMedium)
                }
                if (reverting) LinearProgressIndicator(Modifier.fillMaxWidth())
                result?.let { Text(it) }
                val commit = selected
                if (commit == null) LazyColumn(Modifier.fillMaxSize()) {
                    items(commits, key = { it.sha }) { entry ->
                        Column(Modifier.fillMaxWidth().clickable { selected = entry }.padding(vertical = 6.dp)) {
                            Text(entry.message.substringBefore('\n'), maxLines = 2, overflow = TextOverflow.Ellipsis)
                            Text(entry.info, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        HorizontalDivider()
                    }
                    if (busy) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
                    note?.let { item { Text(it) } }
                    if (!busy && (more || note != null)) item {
                        TextButton(onClick = { loadPage() }) {
                            Text(stringResource(if (note != null) R.string.retry else R.string.log_more))
                        }
                    }
                } else LazyColumn(Modifier.fillMaxSize()) {
                    item {
                        Text(commit.message)
                        Text(commit.info, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        OutlinedButton(enabled = !reverting && !busy && token.isNotEmpty(), onClick = { confirming = commit }) {
                            Text(stringResource(R.string.revert))
                        }
                    }
                    val list = files
                    if (list == null) item {
                        val failed = fileNote
                        if (failed == null) LinearProgressIndicator(Modifier.fillMaxWidth()) else Text(failed)
                    } else {
                        // GitHub membatasi daftar file per halaman.
                        if (list.size >= 300) item { Text(stringResource(R.string.log_files_cut, list.size)) }
                        items(list, key = { it.path }) { file -> LogFileRow(file, file.path in opened) {
                            if (file.path in opened) opened.remove(file.path) else opened.add(file.path)
                        } }
                    }
                }
            }
        }
    }
}

@Composable
internal fun LogFileRow(file: LogFile, opened: Boolean, onToggle: () -> Unit) {
    Column(Modifier.fillMaxWidth()) {
        Column(Modifier.fillMaxWidth().clickable(onClick = onToggle).padding(vertical = 4.dp)) {
            Text(
                if (file.from.isEmpty()) file.path else "${file.from} → ${file.path}",
                fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall
            )
            Text("${file.status}  +${file.added}  −${file.removed}", style = MaterialTheme.typography.labelSmall)
        }
        if (opened) {
            if (file.patch.isEmpty()) Text(stringResource(R.string.log_no_diff), style = MaterialTheme.typography.bodySmall)
            else {
                val lines = file.patch.split('\n')
                lines.take(PATCH_LINES).forEach {
                    DiffLine(
                        it,
                        when {
                            it.startsWith("+") -> Color(0x4030A46C)
                            it.startsWith("-") -> Color(0x40E5484D)
                            else -> Color.Transparent
                        }
                    )
                }
                if (lines.size > PATCH_LINES) DiffLine("… ${lines.size - PATCH_LINES} baris lagi", Color.Transparent)
            }
        }
        HorizontalDivider()
    }
}
