package com.upirc.trzup

import android.content.Context
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val OPEN_TASK = Regex("^\\s*[-*+] \\[ \\] +\\S.*")
private val ANY_TASK = Regex("^\\s*[-*+] \\[[ xX]\\] .*")
private const val RULES_LIMIT = 1500

/** Task README yang sedang dikerjakan. Dicentang setelah [left] habis di-Keep. */
data class NextTask(val line: String, val paths: Set<String>, val left: Set<String> = paths)

/** Baris task pertama yang belum dicentang beserta perintah untuk AI, atau null. */
fun findTask(readme: String): Pair<String, String>? {
    val lines = readme.split('\n').map { it.trimEnd('\r') }
    var fenced = false
    var heading = -1
    for ((index, line) in lines.withIndex()) {
        if (line.trimStart().startsWith("```")) fenced = !fenced
        if (fenced) continue
        if (line.startsWith("#")) heading = index
        if (!OPEN_TASK.matches(line)) continue
        // Judul bagian dan aturan di bawahnya ikut dikirim, begitu juga baris lanjutan task.
        val rules = if (heading < 0) "" else lines.subList(heading, index)
            .takeWhile { !ANY_TASK.matches(it) }.joinToString("\n").trim().take(RULES_LIMIT)
        val indent = line.indexOfFirst { !it.isWhitespace() }
        val more = lines.drop(index + 1).takeWhile {
            it.isNotBlank() && it.indexOfFirst { c -> !c.isWhitespace() } > indent
        }
        val order = "Kerjakan task berikut. Kerjakan hanya task ini dan jangan ubah daftar task.\n\n" +
            (if (rules.isEmpty()) "" else "$rules\n") + (listOf(line) + more).joinToString("\n")
        return line to order
    }
    return null
}

/** null bila baris task sudah tidak ada dalam keadaan belum dicentang. */
fun tickTask(readme: String, task: String): String? {
    val lines = readme.split('\n').toMutableList()
    val at = lines.indexOfFirst { it.trimEnd('\r') == task }
    if (at < 0) return null
    lines[at] = lines[at].replaceFirst("[ ]", "[x]")
    return lines.joinToString("\n")
}

/** Centang task di daftar aplikasi. Mengembalikan id pesan hasil. */
private fun tick(context: Context, repo: Repo, task: NextTask): Int {
    // Ada file task yang drafnya sudah dibuang: task dianggap batal.
    if (task.paths.any { Drafts(context).load(repo, it) == null }) return R.string.task_cancelled
    val text = tickTask(TaskStore.get(context, repo), task.line) ?: return R.string.task_line_missing
    TaskStore.set(context, repo, text)
    return R.string.task_ticked
}

/** Tombol task berikutnya; juga mencentang task setelah semua perubahannya di-Keep. */
@Composable
fun NextTaskBar(chat: RepoChat, repo: Repo, token: String, nodes: List<Node>, onTicked: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var reading by remember { mutableStateOf(false) }
    var note by remember(repo) { mutableStateOf<String?>(null) }
    val task = chat.task

    LaunchedEffect(task) {
        if (task == null || task.left.isNotEmpty()) return@LaunchedEffect
        withContext(Dispatchers.IO) { runCatching { tick(context, repo, task) } }
            .onSuccess {
                note = context.getString(it)
                chat.task = null
                onTicked()
            }
            // Task tetap disimpan; dicoba lagi saat layar ini dibuka kembali.
            .onFailure { note = withHint(it.message) }
    }

    if (TaskStore.get(context, repo).isBlank()) return
    Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp)) {
        TextButton(
            enabled = !reading && !chat.busy && !chat.loading && chat.waiting.isEmpty() && chat.images.isEmpty(),
            onClick = {
                reading = true
                note = null
                scope.launch {
                    withContext(Dispatchers.IO) { runCatching { findTask(TaskStore.get(context, repo)) } }
                        .onSuccess { found ->
                            if (found == null) note = context.getString(R.string.task_none)
                            else {
                                // Teks yang sedang diketik tidak ikut hilang.
                                val typed = chat.input
                                chat.input = found.second
                                chat.send(context, scope, repo, token, nodes, task = found.first)
                                chat.input = typed
                            }
                        }
                        .onFailure { note = withHint(it.message) }
                    reading = false
                }
            }
        ) { Text(stringResource(R.string.next_task)) }
        note?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
    }
}
