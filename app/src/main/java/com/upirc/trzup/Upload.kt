package com.upirc.trzup

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import android.util.Base64
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import java.io.ByteArrayOutputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val FILE_LIMIT = 5 * 1024 * 1024
private const val TOTAL_LIMIT = 20 * 1024 * 1024

private class Picked(val path: String, val base64: String, val sha: String, val exists: Boolean)
private class Batch(val files: List<Picked>, val skipped: List<String>)

private fun displayName(context: Context, uri: Uri): String = context.contentResolver
    .query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
    ?.use { if (it.moveToFirst()) it.getString(0) else null }
    .orEmpty()

/** null bila isinya lebih dari [limit] byte. */
private fun readLimited(context: Context, uri: Uri, limit: Int): ByteArray? {
    val input = context.contentResolver.openInputStream(uri) ?: error("tidak bisa dibaca")
    return input.use {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(16 * 1024)
        var length = 0
        while (length <= limit) {
            val count = it.read(buffer)
            if (count < 0) break
            out.write(buffer, 0, count)
            length += count
        }
        if (length > limit) null else out.toByteArray()
    }
}

private fun readBatch(context: Context, repo: Repo, dir: String, nodes: List<Node>, uris: List<Uri>): Batch {
    val drafts = Drafts(context)
    val files = LinkedHashMap<String, Picked>()
    val skipped = mutableListOf<String>()
    var total = 0
    for (uri in uris) {
        var name = uri.lastPathSegment.orEmpty()
        val problem = runCatching {
            name = displayName(context, uri)
            val path = if (dir.isEmpty()) name else "$dir/$name"
            val node = nodes.find { it.path == path }
            if (name.isBlank() || '/' in name || name in listOf(".", "..", ".git")) R.string.upload_bad_name
            else if (node?.isDir == true) R.string.upload_is_folder
            else if (path in files) R.string.upload_duplicate
            else {
                val bytes = readLimited(context, uri, minOf(FILE_LIMIT, TOTAL_LIMIT - total))
                if (bytes == null) R.string.upload_too_big
                else if (bytes.isEmpty()) R.string.upload_empty
                else {
                    total += bytes.size
                    val draft = drafts.load(repo, path)
                    files[path] = Picked(path, Base64.encodeToString(bytes, Base64.NO_WRAP), node?.sha.orEmpty(), draft?.deleted != true && (draft != null || node != null && !drafts.movedAway(repo, path)))
                    null
                }
            }
        }.getOrDefault(R.string.upload_unreadable)
        if (problem != null) skipped.add("$name: ${context.getString(problem)}")
    }
    return Batch(files.values.toList(), skipped)
}

private fun saveBatch(context: Context, repo: Repo, files: List<Picked>) {
    val drafts = Drafts(context)
    files.forEach {
        // Suntingan teks yang tertimpa tetap bisa dipulihkan dari Riwayat cadangan.
        val old = drafts.load(repo, it.path)
        if (old != null && !old.opaque && old.text != old.base) History(context, repo, it.path).add(old.text)
        drafts.putBinary(repo, it.path, it.sha, it.base64)
    }
}

/** Upload ke folder [dir]; hasilnya menjadi draf sampai di-commit. */
@Composable
fun UploadBar(repo: Repo, dir: String, tree: Tree?, onSaved: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var target by rememberSaveable { mutableStateOf("") }
    var picked by rememberSaveable { mutableStateOf(emptyList<String>()) }
    var busy by remember { mutableStateOf(false) }
    var pending by remember { mutableStateOf<Batch?>(null) }
    var note by remember(dir) { mutableStateOf<String?>(null) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        picked = uris.map { it.toString() }
    }

    fun report(saved: Int, skipped: List<String>) {
        note = (listOf(context.getString(R.string.upload_done, saved)) + skipped).joinToString("\n")
    }
    fun store(batch: Batch) {
        busy = true
        scope.launch {
            withContext(Dispatchers.IO) { runCatching { saveBatch(context, repo, batch.files) } }
                .onSuccess { report(batch.files.size, batch.skipped); onSaved() }
                .onFailure { note = withHint(it.message) }
            busy = false
        }
    }

    // Menunggu daftar file termuat, supaya nama yang sudah ada bisa dikenali.
    LaunchedEffect(picked, tree) {
        if (picked.isEmpty() || tree == null) return@LaunchedEffect
        busy = true
        note = null
        val batch = withContext(Dispatchers.IO) {
            readBatch(context, repo, target, tree.nodes, picked.map { Uri.parse(it) })
        }
        busy = false
        if (batch.files.any { it.exists }) pending = batch else store(batch)
        picked = emptyList()
    }

    pending?.let { batch ->
        val names = batch.files.filter { it.exists }.joinToString("\n") { it.path }
        ConfirmDialog(
            stringResource(R.string.upload_overwrite, names), stringResource(R.string.overwrite),
            onConfirm = { store(batch) }, onClose = { pending = null }
        )
    }

    Column {
        OutlinedButton(
            modifier = Modifier.fillMaxWidth(),
            enabled = tree != null && !busy,
            onClick = {
                target = dir
                picker.launch(arrayOf("*/*"))
            }
        ) { Text(stringResource(R.string.upload)) }
        if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        note?.let { Text(it) }
    }
}
