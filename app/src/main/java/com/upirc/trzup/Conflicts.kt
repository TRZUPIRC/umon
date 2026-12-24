package com.upirc.trzup

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class Choice { MERGE, MINE, THEIRS }

/** Selesaikan satu bentrok. Versi yang diganti masuk cadangan. Melempar pesan bila tidak bisa. */
private fun resolve(context: Context, repo: Repo, token: String, path: String, choice: Choice) {
    val drafts = Drafts(context)
    val doc = drafts.load(repo, path) ?: return
    val history = History(context, repo, path)
    val tree = fetchTree(repo, token)
    fun remote(name: String): String {
        val sha = tree.nodes.find { it.path == name && !it.isDir }?.sha
        // Daftar terpotong: tidak ketemu belum berarti sudah dihapus.
        check(sha != null || !tree.truncated) { context.getString(R.string.conflict_truncated) }
        return sha.orEmpty()
    }
    val sha = remote(path)
    val theirs = if (sha.isEmpty() || doc.blob.isNotEmpty()) "" else fetchBlob(repo, sha, token)
    val readable = '\u0000' !in theirs && '\uFFFD' !in theirs
    val mineText = !doc.opaque && doc.from.isEmpty()

    when (choice) {
        Choice.MERGE -> {
            check(mineText && sha.isNotEmpty() && readable) { context.getString(R.string.merge_impossible) }
            val merged = checkNotNull(merge3(doc.base, doc.text, theirs)) { context.getString(R.string.merge_overlap) }
            val problem = checkSyntax(path, merged)
            check(problem == null || checkSyntax(path, doc.text) != null) { context.getString(R.string.merge_overlap) }
            history.add(doc.text)
            drafts.save(repo, path, Doc(sha, theirs, merged))
        }
        Choice.THEIRS -> {
            if (!doc.opaque && doc.text != doc.base) history.add(doc.text)
            drafts.remove(repo, path)
        }
        Choice.MINE -> {
            if (sha.isNotEmpty() && readable && doc.blob.isEmpty()) history.add(theirs)
            if (doc.from.isNotEmpty()) {
                val fromSha = remote(doc.from)
                if (fromSha.isNotEmpty()) drafts.save(repo, path, doc.copy(sha = sha, fromSha = fromSha))
                else {
                    // File asal sudah hilang di GitHub: kirim sebagai file biasa, bila isinya ada.
                    check(!doc.opaque || doc.blob.isNotEmpty()) { context.getString(R.string.merge_impossible) }
                    drafts.save(repo, path, doc.copy(sha = sha, base = "", from = "", fromSha = ""))
                }
            } else if (doc.deleted && sha.isEmpty()) drafts.remove(repo, path)
            else drafts.save(repo, path, doc.copy(sha = sha, base = if (readable) theirs else ""))
        }
    }
}

/** Daftar file yang berubah di GitHub, dengan pilihan penyelesaian per file. */
@Composable
fun ConflictPanel(repo: Repo, token: String, paths: List<String>, onResolved: (String) -> Unit) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf<String?>(null) }
    var asking by remember { mutableStateOf<Pair<String, Choice>?>(null) }

    fun run(path: String, choice: Choice) {
        busy = true
        note = null
        scope.launch {
            withContext(Dispatchers.IO) { runCatching { resolve(context, repo, token, path, choice) } }
                .onSuccess { onResolved(path) }
                .onFailure { note = "$path: ${withHint(it.message)}" }
            busy = false
        }
    }
    asking?.let { (path, choice) ->
        ConfirmDialog(
            stringResource(if (choice == Choice.MINE) R.string.mine_confirm else R.string.theirs_confirm, path),
            stringResource(if (choice == Choice.MINE) R.string.use_mine else R.string.use_theirs),
            onConfirm = { run(path, choice) }, onClose = { asking = null }
        )
    }
    Column(Modifier.fillMaxWidth(), Arrangement.spacedBy(4.dp)) {
        Text(stringResource(R.string.conflict_title, paths.size), style = MaterialTheme.typography.titleSmall)
        paths.forEach { path ->
            Surface(color = MaterialTheme.colorScheme.surfaceContainer, shape = MaterialTheme.shapes.small) {
                Column(Modifier.fillMaxWidth().padding(10.dp), Arrangement.spacedBy(4.dp)) {
                    Text(path, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    if (!busy) Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Pill(stringResource(R.string.merge), Tone.KEEP) { run(path, Choice.MERGE) }
                        Pill(stringResource(R.string.use_mine), Tone.PREVIEW) { asking = path to Choice.MINE }
                        Pill(stringResource(R.string.use_theirs), Tone.VIEW) { asking = path to Choice.THEIRS }
                    }
                }
            }
        }
        if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        note?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    }
}
