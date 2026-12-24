package com.upirc.trzup

import android.content.Context
import android.text.format.Formatter
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val TEXT_LIMIT = 100_000

private fun parents(path: String) = generateSequence(path.substringBeforeLast('/', "")) { it.substringBeforeLast('/', "") }
    .takeWhile { it.isNotEmpty() }

/** Daftar file GitHub setelah draf diterapkan: yang dihapus hilang, yang baru muncul. */
fun draftedNodes(nodes: List<Node>, drafts: List<Pair<String, Doc>>): List<Node> {
    if (drafts.isEmpty()) return nodes
    val kept = drafts.filter { !it.second.deleted }
    val gone = drafts.flatMap { (path, doc) -> listOfNotNull(path.takeIf { doc.deleted }, doc.from.ifEmpty { null }) }
        .toSet() - kept.map { it.first }.toSet()
    val old = nodes.filter { !it.isDir }
    val files = old.filter { it.path !in gone }
    val known = files.map { it.path }.toSet()
    val all = files + kept.filter { it.first !in known }.map { (path, doc) -> Node(path, false, doc.sha, doc.text.length) }
    val used = all.flatMap { parents(it.path).toList() }.toSet()
    val had = old.flatMap { parents(it.path).toList() }.toSet()
    // Folder yang semua filenya dihapus atau dipindah ikut hilang.
    val folders = nodes.filter { it.isDir && (it.path in used || it.path !in had) }
    val added = (used - folders.map { it.path }.toSet()).map { Node(it, true, "", 0) }
    return folders + added + all
}

private fun backup(context: Context, repo: Repo, path: String) {
    val doc = Drafts(context).load(repo, path) ?: return
    if (!doc.opaque && doc.text != doc.base) History(context, repo, path).add(doc.text)
}

/** Mengembalikan id pesan bila nama baru tidak bisa dipakai. */
private fun renameFile(context: Context, repo: Repo, token: String, node: Node, name: String, shown: List<Node>): Int? {
    val drafts = Drafts(context)
    val folder = node.path.substringBeforeLast('/', "")
    val to = if (folder.isEmpty()) name else "$folder/$name"
    if (to == node.path) return null
    if (name.isBlank() || '/' in name || name in listOf(".", "..", ".git")) return R.string.upload_bad_name
    if (shown.any { it.path == to }) return R.string.name_taken
    if (drafts.list(repo).any { it.first != node.path && it.second.from == to }) return R.string.name_reserved
    val current = drafts.load(repo, node.path) ?: run {
        // Isi teks ikut disimpan supaya tetap bisa diedit; selain itu cukup sha-nya.
        val text = if (node.size > TEXT_LIMIT) "" else fetchBlob(repo, node.sha, token)
            .takeUnless { '\u0000' in it || '\uFFFD' in it }.orEmpty()
        Doc(node.sha, text, text)
    }
    backup(context, repo, node.path)
    drafts.rename(repo, node.path, to, current)
    return null
}

/** Isi folder [dir]. [nodes] sudah termasuk hasil draf. */
@Composable
fun FileList(
    repo: Repo, token: String, dir: String, nodes: List<Node>,
    onDir: (String) -> Unit, onOpen: (String) -> Unit, onChanged: () -> Unit
) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var menu by remember { mutableStateOf<String?>(null) }
    var renaming by remember { mutableStateOf<Node?>(null) }
    var deleting by remember { mutableStateOf<Node?>(null) }
    var name by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var note by remember(dir) { mutableStateOf<String?>(null) }

    /** [work] mengembalikan pesan penolakan, atau null bila berhasil. */
    fun run(work: () -> String?) {
        busy = true
        note = null
        scope.launch {
            withContext(Dispatchers.IO) { runCatching(work) }
                .onSuccess { note = it; onChanged() }
                .onFailure { note = withHint(it.message) }
            busy = false
        }
    }

    renaming?.let { node ->
        TrzDialog(
            onDismissRequest = { renaming = null },
            title = { Text(stringResource(R.string.rename)) },
            text = { OutlinedTextField(name, onValueChange = { name = it }, singleLine = true) },
            confirmButton = {
                TextButton(enabled = name.isNotBlank(), onClick = {
                    renaming = null
                    val wanted = name.trim()
                    run { renameFile(context, repo, token, node, wanted, nodes)?.let { context.getString(it) } }
                }) { Text(stringResource(R.string.save)) }
            },
            dismissButton = { TextButton(onClick = { renaming = null }) { Text(stringResource(R.string.cancel)) } }
        )
    }
    deleting?.let { node ->
        ConfirmDialog(
            stringResource(R.string.delete_file_confirm, node.path), stringResource(R.string.delete),
            onConfirm = {
                run {
                    backup(context, repo, node.path)
                    Drafts(context).delete(repo, node.path, node.sha)
                    null
                }
            },
            onClose = { deleting = null }
        )
    }

    val children = nodes.filter { it.path.substringBeforeLast('/', "") == dir }
        .sortedWith(compareBy<Node> { !it.isDir }.thenBy { it.path.lowercase() })
    Column(Modifier.fillMaxSize()) {
        if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        note?.let { Text(it, Modifier.padding(horizontal = 16.dp)) }
        if (dir.isNotEmpty()) Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            TextButton(onClick = { onDir(dir.substringBeforeLast('/', "")) }) { Text("⬅ Kembali") }
            TextButton(onClick = { onDir("") }) { Text("🏠 Home") }
            Text("/$dir", Modifier.weight(1f).padding(end = 16.dp), maxLines = 1, style = MaterialTheme.typography.labelMedium)
        }
        if (children.isEmpty()) EmptyState(stringResource(R.string.folder_empty))
        else LazyColumn(Modifier.fillMaxSize()) {
            items(children, key = { it.path }) { node ->
                val label = node.path.substringAfterLast('/')
                Row(
                    Modifier.fillMaxWidth().clickable { if (node.isDir) onDir(node.path) else onOpen(node.path) },
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    // Folder: jumlah isi langsung dan total ukuran termasuk subfolder.
                    val info = remember(nodes, node) {
                        fun size(bytes: Long) = Formatter.formatShortFileSize(context, bytes)
                        if (!node.isDir) size(node.size.toLong()) else {
                            val inside = nodes.filter { it.path.startsWith("${node.path}/") }
                            val direct = inside.filter { it.path.substringBeforeLast('/', "") == node.path }
                            val total = inside.filter { !it.isDir }.sumOf { it.size.toLong() }
                            "${direct.count { !it.isDir }} file · ${direct.count { it.isDir }} folder · ${size(total)}"
                        }
                    }
                    Column(Modifier.weight(1f).padding(horizontal = 16.dp, vertical = 6.dp)) {
                        Text(
                            if (node.isDir) "📁 $label" else label,
                            color = if (node.isDir) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                            fontFamily = FontFamily.Monospace
                        )
                        Text(info, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    if (!node.isDir) Box {
                        IconButton(enabled = !busy, onClick = { menu = node.path }) {
                            Icon(Icons.Filled.MoreVert, stringResource(R.string.file_menu))
                        }
                        DropdownMenu(expanded = menu == node.path, onDismissRequest = { menu = null }) {
                            DropdownMenuItem(text = { Text(stringResource(R.string.rename)) }, onClick = {
                                menu = null
                                name = label
                                renaming = node
                            })
                            DropdownMenuItem(text = { Text(stringResource(R.string.delete)) }, onClick = {
                                menu = null
                                deleting = node
                            })
                        }
                    }
                }
                HorizontalDivider()
            }
        }
    }
}
