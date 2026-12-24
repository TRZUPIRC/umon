package com.upirc.trzup

import android.content.Context
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.zip.ZipInputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val SEARCH_BYTES = 100_000
private const val MATCH_FILES = 300
private const val EXTRA_FETCH = 50
private const val SAMPLES = 3

/** [draft] draf saat pratinjau dibuat; bila berubah sebelum diterapkan, file itu dilewati. */
private class Hit(val path: String, val draft: Doc?, val doc: Doc, val result: String, val count: Int, val samples: List<String>)
private class Found(val hits: List<Hit>, val unsearched: Int)

private fun countOf(text: String, query: String, exact: Boolean): Int {
    var count = 0
    var at = text.indexOf(query, 0, !exact)
    while (at >= 0) {
        count++
        at = text.indexOf(query, at + query.length, !exact)
    }
    return count
}

/** Isi file teks dari arsip cabang aktif; satu unduhan untuk seluruh repo. */
private fun archive(repo: Repo, token: String, wanted: Set<String>): Map<String, ByteArray> {
    val branch = URLEncoder.encode(repo.branch, "UTF-8")
    val connection = URL("https://api.github.com/repos/${repo.name}/zipball/$branch").openConnection() as HttpURLConnection
    try {
        connection.connectTimeout = 15000
        connection.readTimeout = 60000
        if (token.isNotEmpty()) connection.setRequestProperty("Authorization", "Bearer $token")
        val code = connection.responseCode
        check(code == 200) { "HTTP $code" }
        val files = HashMap<String, ByteArray>()
        ZipInputStream(connection.inputStream).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                val path = entry.name.substringAfter('/')
                if (!entry.isDirectory && path in wanted) files[path] = zip.readBytes()
            }
        }
        return files
    } finally {
        connection.disconnect()
    }
}

private fun search(context: Context, repo: Repo, token: String, tree: Tree, query: String, replacement: String, exact: Boolean): Found {
    check(!tree.truncated) { "Daftar file repo terpotong, pencarian tidak bisa lengkap" }
    val drafts = Drafts(context).list(repo).toMap()
    val moved = drafts.values.map { it.from }.toSet()
    val files = tree.nodes.filter { !it.isDir }
    var unsearched = 0
    val remote = files.filter { it.path !in drafts && it.path !in moved }
    val small = remote.filter { it.size <= SEARCH_BYTES }
    unsearched += remote.size - small.size
    val content = archive(repo, token, small.map { it.path }.toSet())
    val hits = mutableListOf<Hit>()
    var fetched = 0

    fun look(path: String, draft: Doc?, doc: Doc) {
        val count = countOf(doc.text, query, exact)
        if (count == 0) return
        val result = doc.text.replace(query, replacement, !exact)
        if (result == doc.text) return
        check(hits.size < MATCH_FILES) { "Lebih dari $MATCH_FILES file cocok, persempit kata yang dicari" }
        val samples = doc.text.lineSequence().withIndex().filter { it.value.contains(query, !exact) }.take(SAMPLES)
            .map { (index, line) ->
                val old = line.trim()
                "${index + 1}\n- ${old.take(160)}\n+ ${old.replace(query, replacement, !exact).take(160)}"
            }.toList()
        hits += Hit(path, draft, doc, result, count, samples)
    }

    small.forEach { node ->
        var bytes = content[node.path]
        // Arsip bisa tidak memuat file (export-ignore) atau mengubah akhir baris: ambil blob aslinya.
        if (bytes == null || gitSha(bytes) != node.sha) {
            check(++fetched <= EXTRA_FETCH) { "Isi arsip berbeda dari daftar file. Muat ulang repo lalu coba lagi." }
            val text = fetchBlob(repo, node.sha, token)
            bytes = text.toByteArray()
            if (gitSha(bytes) != node.sha) bytes = null // biner
        }
        val text = bytes?.let { asText(it) }
        if (text != null) look(node.path, null, Doc(node.sha, text, text))
    }
    drafts.forEach { (path, doc) ->
        if (!doc.opaque) {
            if (doc.text.length <= SEARCH_BYTES) look(path, doc, doc) else unsearched++
        }
    }
    return Found(hits.sortedBy { it.path }, unsearched)
}

/** Mengembalikan jumlah file yang ditulis; file yang drafnya berubah sejak pratinjau dilewati. */
private fun applyReplace(context: Context, repo: Repo, hits: List<Hit>): Int {
    val drafts = Drafts(context)
    var written = 0
    hits.forEach { hit ->
        if (drafts.load(repo, hit.path) != hit.draft) return@forEach
        hit.draft?.let { if (it.text != it.base) History(context, repo, hit.path).add(it.text) }
        drafts.save(repo, hit.path, hit.doc.copy(text = hit.result))
        written++
    }
    return written
}

@Composable
fun ReplaceButton(repo: Repo, token: String, tree: Tree, blocked: Boolean, onSaved: () -> Unit) {
    var open by remember(repo) { mutableStateOf(false) }
    OutlinedButton(enabled = !blocked, onClick = { open = true }) {
        Text(stringResource(R.string.replace_title))
    }
    if (open) ReplaceDialog(repo, token, tree, onSaved) { open = false }
}

@Composable
private fun ReplaceDialog(repo: Repo, token: String, tree: Tree, onSaved: () -> Unit, onClose: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var query by remember { mutableStateOf("") }
    var replacement by remember { mutableStateOf("") }
    var exact by remember { mutableStateOf(true) }
    var busy by remember { mutableStateOf(false) }
    var found by remember { mutableStateOf<Found?>(null) }
    var note by remember { mutableStateOf<String?>(null) }
    val skipped = remember { mutableStateListOf<String>() }
    fun reset() {
        found = null
        note = null
        skipped.clear()
    }

    Dialog(onDismissRequest = { if (!busy) onClose() }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(Modifier.fillMaxSize(0.94f), shape = MaterialTheme.shapes.medium) {
            LazyColumn(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                item {
                    TextButton(enabled = !busy, onClick = onClose) { Text(stringResource(R.string.close)) }
                    CompactInput(stringResource(R.string.replace_find), query) { if (!busy) { query = it.replace("\n", ""); reset() } }
                    CompactInput(stringResource(R.string.replace_with), replacement) { if (!busy) { replacement = it.replace("\n", ""); reset() } }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(exact, enabled = !busy, onCheckedChange = { exact = it; reset() })
                        Text(stringResource(R.string.replace_case))
                    }
                    Button(
                        enabled = !busy && query.isNotEmpty(),
                        onClick = {
                            reset()
                            busy = true
                            scope.launch {
                                withContext(Dispatchers.IO) {
                                    runCatching { search(context, repo, token, tree, query, replacement, exact) }
                                }.onSuccess { found = it }.onFailure { note = withHint(it.message) }
                                busy = false
                            }
                        }
                    ) { Text(stringResource(R.string.preview)) }
                    if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                    note?.let { Text(it) }
                }
                found?.let { result ->
                    val chosen = result.hits.filter { it.path !in skipped }
                    item {
                        Text(stringResource(R.string.replace_summary, result.hits.sumOf { it.count }, result.hits.size))
                        if (result.unsearched > 0) Text(
                            stringResource(R.string.replace_unsearched, result.unsearched), style = MaterialTheme.typography.bodySmall
                        )
                        if (chosen.isNotEmpty()) Button(
                            enabled = !busy,
                            onClick = {
                                busy = true
                                scope.launch {
                                    withContext(Dispatchers.IO) { runCatching { applyReplace(context, repo, chosen) } }
                                        .onSuccess {
                                            found = null
                                            note = context.getString(R.string.replace_done, it, chosen.size - it)
                                        }
                                        .onFailure { note = withHint(it.message) }
                                    busy = false
                                    onSaved()
                                }
                            }
                        ) { Text(stringResource(R.string.replace_apply, chosen.size)) }
                    }
                    items(result.hits, key = { it.path }) { hit ->
                        Column(Modifier.fillMaxWidth()) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(hit.path !in skipped, enabled = !busy, onCheckedChange = {
                                    if (it) skipped.remove(hit.path) else skipped.add(hit.path)
                                })
                                Text("${hit.path} (${hit.count})", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                            }
                            hit.samples.forEach {
                                Text(it, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                            }
                            HorizontalDivider()
                        }
                    }
                }
            }
        }
    }
}
