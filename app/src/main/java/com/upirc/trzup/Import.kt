package com.upirc.trzup

import android.content.Context
import android.net.Uri
import android.util.Base64
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.ZipInputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val ENTRY_LIMIT = 5000
private const val FILE_BYTES = 5 * 1024 * 1024
private const val CHANGE_BYTES = 20 * 1024 * 1024
private const val READ_BYTES = 200L * 1024 * 1024
private const val CHANGE_COUNT = 300
private const val TEXT_BYTES = 100_000

private val GENERATED = setOf("build", ".gradle", "node_modules")

/** [doc] null berarti draf lama dibuang karena isi ZIP sama dengan GitHub. */
private class Change(val path: String, val doc: Doc?, val isNew: Boolean)
private class Plan(
    val changes: List<Change>, val deletions: List<Node>,
    val skipped: Int, val empty: List<String>, val folder: String
)

/** Path di luar folder proyek atau menyentuh .git membatalkan seluruh impor. */
private fun safePath(name: String): String {
    val path = name.removePrefix("./")
    val bad = path.startsWith("/") || '\\' in path || path.any { it < ' ' } ||
        path.split('/').any { it.isEmpty() || it == "." || it == ".." || it.equals(".git", true) }
    require(!bad) { "Path ditolak: $name" }
    return path
}

private fun junk(path: String) = path.startsWith("__MACOSX/") ||
    path.substringAfterLast('/') in setOf(".DS_Store", "Thumbs.db", "local.properties")

fun gitSha(bytes: ByteArray): String {
    val digest = MessageDigest.getInstance("SHA-1")
    digest.update("blob ${bytes.size}\u0000".toByteArray())
    return digest.digest(bytes).joinToString("") { "%02x".format(it) }
}

/** null bila bukan teks UTF-8 utuh atau terlalu besar untuk editor. */
fun asText(bytes: ByteArray): String? {
    if (bytes.size > TEXT_BYTES) return null
    val text = String(bytes, Charsets.UTF_8)
    return text.takeIf { '\u0000' !in it && it.toByteArray(Charsets.UTF_8).contentEquals(bytes) }
}

private fun <T> openZip(context: Context, uri: Uri, work: (ZipInputStream) -> T): T {
    val input: InputStream = context.contentResolver.openInputStream(uri) ?: error("ZIP tidak bisa dibaca")
    return ZipInputStream(input.buffered()).use(work)
}

private fun entryNames(context: Context, uri: Uri): List<String> = openZip(context, uri) { zip ->
    val names = mutableListOf<String>()
    while (true) {
        val entry = zip.nextEntry ?: break
        if (!entry.isDirectory) names += safePath(entry.name)
        require(names.size <= ENTRY_LIMIT) { "ZIP berisi lebih dari $ENTRY_LIMIT file" }
    }
    names.filterNot(::junk)
}

/** Membaca ZIP dan membandingkannya dengan repo. Belum menulis apa pun. */
private fun planImport(context: Context, repo: Repo, token: String, tree: Tree, uri: Uri): Plan {
    require(!tree.truncated) { "Daftar file repo terpotong, impor tidak aman dilakukan" }
    val drafts = Drafts(context).list(repo).toMap()
    require(drafts.values.none { it.from.isNotEmpty() }) { "Ada draf ganti nama. Commit atau batalkan dulu." }
    val files = tree.nodes.filter { !it.isDir }.associateBy { it.path }
    val dirs = tree.nodes.filter { it.isDir }.map { it.path }.toSet()

    val names = entryNames(context, uri)
    require(names.isNotEmpty()) { "ZIP tidak berisi file" }
    // Banyak ZIP membungkus proyek dalam satu folder; folder itu dibuang bila tidak ada di repo.
    val top = names.first().substringBefore('/', "")
    val folder = top.takeIf { it.isNotEmpty() && it !in dirs && names.all { n -> n.startsWith("$top/") } }.orEmpty()
    val prefix = if (folder.isEmpty()) "" else "$folder/"

    val present = mutableSetOf<String>()
    val changes = mutableListOf<Change>()
    val empty = mutableListOf<String>()
    var skipped = 0
    var read = 0L
    var kept = 0
    openZip(context, uri) { zip ->
        val buffer = ByteArray(16 * 1024)
        while (true) {
            val entry = zip.nextEntry ?: break
            if (entry.isDirectory) continue
            val name = safePath(entry.name)
            if (junk(name)) continue
            val path = name.removePrefix(prefix)
            val node = files[path]
            // Hasil build tidak ikut, kecuali memang sudah dilacak repo.
            if (node == null && path.split('/').dropLast(1).any { it in GENERATED }) {
                skipped++
                continue
            }
            require(present.add(path)) { "File ganda di ZIP: $path" }
            require(path !in dirs && generateSequence(path.substringBeforeLast('/', "")) { it.substringBeforeLast('/', "") }
                .takeWhile { it.isNotEmpty() }.none { it in files }) { "Bentrok nama file dan folder: $path" }
            val out = ByteArrayOutputStream()
            while (true) {
                val count = zip.read(buffer)
                if (count < 0) break
                out.write(buffer, 0, count)
                read += count
                require(out.size() <= FILE_BYTES) { "$path lebih dari 5 MB" }
                require(read <= READ_BYTES) { "Isi ZIP lebih dari 200 MB" }
            }
            val bytes = out.toByteArray()
            val old = drafts[path]
            if (node != null && node.sha == gitSha(bytes)) {
                if (old != null) changes += Change(path, null, false)
                continue
            }
            val text = asText(bytes)
            val base64 = if (text == null) Base64.encodeToString(bytes, Base64.NO_WRAP) else ""
            // Draf yang sudah sama dengan isi ZIP dibiarkan.
            if (old != null && !old.deleted && old.sha == node?.sha.orEmpty() &&
                (if (text == null) old.blob == base64 else old.blob.isEmpty() && old.text == text)
            ) continue
            // Draf tidak bisa menyimpan file baru kosong, atau file biner kosong.
            if (bytes.isEmpty() && (node == null || node.size == 0)) {
                empty += path
                continue
            }
            kept += bytes.size
            require(kept <= CHANGE_BYTES) { "Perubahan lebih dari 20 MB" }
            require(changes.size < CHANGE_COUNT) { "Lebih dari $CHANGE_COUNT file berubah" }
            var base = ""
            var textual = text != null
            if (textual && node != null) {
                if (node.size > TEXT_BYTES) textual = false
                else {
                    base = fetchBlob(repo, node.sha, token)
                    if ('\u0000' in base || '\uFFFD' in base) textual = false
                }
            }
            val doc = if (textual) Doc(node?.sha.orEmpty(), base, text.orEmpty())
            else Doc(node?.sha.orEmpty(), "", "", blob = Base64.encodeToString(bytes, Base64.NO_WRAP))
            if (textual || bytes.isNotEmpty()) changes += Change(path, doc, node == null)
            else empty += path
        }
    }
    // File pengaturan Git dan workflow sering tidak ikut di ZIP: tidak pernah ditawarkan untuk dihapus.
    val deletions = files.values.filter {
        it.path !in present && !it.path.startsWith(".github/") &&
            !it.path.substringAfterLast('/').startsWith(".git") && drafts[it.path]?.deleted != true
    }.sortedBy { it.path }
    return Plan(changes, deletions, skipped, empty, folder)
}

private fun applyImport(context: Context, repo: Repo, plan: Plan, delete: Boolean) {
    val drafts = Drafts(context)
    fun backup(path: String) {
        val old = drafts.load(repo, path) ?: return
        if (!old.opaque && old.text != old.base) History(context, repo, path).add(old.text)
    }
    plan.changes.forEach {
        backup(it.path)
        if (it.doc == null) drafts.remove(repo, it.path) else drafts.save(repo, it.path, it.doc)
    }
    if (delete) plan.deletions.forEach {
        backup(it.path)
        drafts.delete(repo, it.path, it.sha)
    }
}

/** Commit dan push hanya perubahan dari ZIP ini. Draf file lain tidak disentuh. */
private fun pushImport(context: Context, repo: Repo, token: String, plan: Plan, delete: Boolean): ImportResult {
    val paths = plan.changes.filter { it.doc != null }.map { it.path }.toSet() +
        if (delete) plan.deletions.map { it.path } else emptyList()
    val store = Drafts(context)
    val sending = store.list(repo).filter { it.first in paths }
    if (sending.isEmpty()) return ImportResult(context.getString(R.string.import_same))
    val saved = savedSecrets(context)
    val leaks = sending.mapNotNull { (path, doc) ->
        val content = when {
            doc.deleted -> ""
            doc.blob.isNotEmpty() -> String(Base64.decode(doc.blob, Base64.DEFAULT), Charsets.ISO_8859_1)
            else -> doc.text
        }
        path.takeIf { findSecrets(content, saved, doc.base).isNotEmpty() }
    }
    if (leaks.isNotEmpty()) return ImportResult(context.getString(R.string.import_leak, leaks.take(5).joinToString()), true)
    val conflicts = runCatching { pushDrafts(repo, token, "Impor ZIP: ${sending.size} file", sending) }
        .getOrElse { return ImportResult(context.getString(R.string.import_push_failed, withHint(it.message)), true) }
    if (conflicts.isNotEmpty()) return ImportResult(context.getString(R.string.import_conflict, conflicts.take(5).joinToString()), true)
    sending.forEach { store.remove(repo, it.first) }
    return ImportResult(context.getString(R.string.import_pushed, sending.size, repo.branch))
}

private class ImportResult(val text: String, val failed: Boolean = false, val undo: Map<String, Doc?> = emptyMap())

/** Kembalikan draf ke keadaan sebelum impor. */
private fun undoImport(context: Context, repo: Repo, before: Map<String, Doc?>) {
    val store = Drafts(context)
    before.forEach { (path, doc) -> if (doc == null) store.remove(repo, path) else store.save(repo, path, doc) }
}

private fun summary(context: Context, plan: Plan): String {
    fun section(title: Int, paths: List<String>): String? {
        if (paths.isEmpty()) return null
        val more = if (paths.size > 30) "\n… +${paths.size - 30}" else ""
        return context.getString(title, paths.size) + "\n" + paths.take(30).joinToString("\n") + more
    }
    return listOfNotNull(
        plan.folder.takeIf { it.isNotEmpty() }?.let { context.getString(R.string.import_folder, it) },
        section(R.string.import_new, plan.changes.filter { it.isNew }.map { it.path }),
        section(R.string.import_changed, plan.changes.filter { !it.isNew && it.doc != null }.map { it.path }),
        section(R.string.import_reverted, plan.changes.filter { it.doc == null }.map { it.path }),
        section(R.string.import_missing, plan.deletions.map { it.path }),
        section(R.string.import_empty, plan.empty),
        plan.skipped.takeIf { it > 0 }?.let { context.getString(R.string.import_skipped, it) }
    ).joinToString("\n\n")
}

/** Impor ZIP proyek. [blocked] true selama chat bekerja atau ada perubahan belum di-Keep. */
@Composable
fun ImportBar(repo: Repo, token: String, tree: Tree, blocked: Boolean, onSaved: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var plan by remember { mutableStateOf<Plan?>(null) }
    var delete by remember { mutableStateOf(false) }
    var direct by remember { mutableStateOf(true) }
    var note by remember { mutableStateOf<String?>(null) }
    var failed by remember { mutableStateOf<ImportResult?>(null) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        busy = true
        note = null
        scope.launch {
            withContext(Dispatchers.IO) { runCatching { planImport(context, repo, token, tree, uri) } }
                .onSuccess {
                    delete = false
                    direct = true
                    if (it.changes.isEmpty() && it.deletions.isEmpty()) note = context.getString(R.string.import_same)
                    else plan = it
                }
                .onFailure { note = withHint(it.message) }
            busy = false
        }
    }

    plan?.let { current ->
        TrzDialog(
            onDismissRequest = { plan = null },
            title = { Text(stringResource(R.string.import_zip)) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    if (current.deletions.isNotEmpty()) Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(delete, onCheckedChange = { delete = it })
                        Text(stringResource(R.string.import_delete, current.deletions.size))
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(direct, onCheckedChange = { direct = it })
                        Text(stringResource(R.string.import_direct, repo.branch))
                    }
                    Text(summary(context, current), style = MaterialTheme.typography.bodySmall)
                }
            },
            confirmButton = {
                TextButton(enabled = !blocked && (current.changes.isNotEmpty() || delete), onClick = {
                    plan = null
                    busy = true
                    val remove = delete
                    val send = direct
                    scope.launch {
                        withContext(Dispatchers.IO) { runCatching {
                            val store = Drafts(context)
                            val paths = current.changes.map { it.path } +
                                if (remove) current.deletions.map { it.path } else emptyList()
                            val before = paths.associateWith { store.load(repo, it) }
                            applyImport(context, repo, current, remove)
                            if (send) pushImport(context, repo, token, current, remove).let {
                                if (it.failed) ImportResult(it.text, true, before) else it
                            }
                            else ImportResult(context.getString(R.string.import_done, current.changes.size + if (remove) current.deletions.size else 0))
                        } }
                            .onSuccess { if (it.failed) failed = it else note = it.text }
                            .onFailure { note = withHint(it.message) }
                        busy = false
                        onSaved()
                    }
                }) { Text(stringResource(if (direct) R.string.import_push_action else R.string.import_action)) }
            },
            dismissButton = { TextButton(onClick = { plan = null }) { Text(stringResource(R.string.cancel)) } }
        )
    }

    Column {
        OutlinedButton(
            modifier = Modifier.fillMaxWidth(),
            enabled = !busy && !blocked,
            onClick = { picker.launch(arrayOf("application/zip", "application/x-zip-compressed", "application/octet-stream")) }
        ) { Text(stringResource(R.string.import_zip)) }
        if (blocked) Text(stringResource(R.string.import_blocked), style = MaterialTheme.typography.bodySmall)
        if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
    }
    failed?.let { result ->
        TrzDialog(
            onDismissRequest = {},
            title = { Text(stringResource(R.string.import_zip)) },
            text = { Text(result.text, Modifier.verticalScroll(rememberScrollState())) },
            confirmButton = {
                TextButton(onClick = {
                    failed = null
                    undoImport(context, repo, result.undo)
                    note = context.getString(R.string.import_undone)
                    onSaved()
                }) { Text("Batalkan impor") }
            },
            dismissButton = { TextButton(onClick = { failed = null }) { Text("Simpan sebagai draf") } }
        )
    }
    // Pesan di dialog: teks panjang di dalam ButtonRow merusak tata letak tombol.
    note?.let {
        TrzDialog(
            onDismissRequest = { note = null },
            title = { Text(stringResource(R.string.import_zip)) },
            text = { Text(it, Modifier.verticalScroll(rememberScrollState())) },
            confirmButton = { TextButton(onClick = { note = null }) { Text("Tutup") } }
        )
    }
}
