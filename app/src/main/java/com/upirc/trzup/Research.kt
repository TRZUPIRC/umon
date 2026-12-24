package com.upirc.trzup

import android.content.Context
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.*
import java.io.File
import java.net.URLEncoder

/** Catatan ("> ") dan task ("- [ ] ") per repo, disimpan di aplikasi, bukan di repo. */
object TaskStore {
    private fun prefs(context: Context) = context.getSharedPreferences("tasks", Context.MODE_PRIVATE)
    fun get(context: Context, repo: Repo) = prefs(context).getString("${repo.id}_${repo.name}", "").orEmpty()
    fun set(context: Context, repo: Repo, text: String) = prefs(context).edit().putString("${repo.id}_${repo.name}", text).apply()
}

private val SYMBOL = Regex("\\b(?:class|object|interface|fun|def|function|func|fn|struct)\\s+(?:<[^>]*>\\s*)?(?:\\w+\\.)?([A-Za-z_]\\w{2,})")
private const val MAP_MAX = 5000

/** Peta proyek padat: folder, file, dan nama simbol. Dibuat di HP, dibuat ulang hanya bila isi repo berubah. */
fun projectMap(context: Context, repo: Repo, token: String, nodes: List<Node>): String {
    val files = nodes.filter { !it.isDir }
    val stamp = files.map { it.path + it.sha }.hashCode().toString()
    val cache = File(context.filesDir, "map-" + URLEncoder.encode("${repo.name}:${repo.branch}", "UTF-8").take(180))
    if (cache.exists()) cache.readText().let { if (it.startsWith("$stamp\n")) return it.substringAfter('\n') }
    val symbols = HashMap<String, LinkedHashSet<String>>()
    val built = runCatching {
        val index = CodeIndex(context, repo)
        index.build(token)
        index.forEachChunk { chunk ->
            if (!chunk.path.endsWith(".md")) SYMBOL.findAll(chunk.text).forEach {
                symbols.getOrPut(chunk.path) { LinkedHashSet() }.add(it.groupValues[1])
            }
        }
    }.isSuccess
    fun render(limit: Int) = files.groupBy { it.path.substringBeforeLast('/', ".") }.entries.joinToString("\n") { (folder, list) ->
        "$folder/: " + list.joinToString("; ") { node ->
            val names = symbols[node.path].orEmpty().take(limit)
            node.path.substringAfterLast('/') + if (names.isEmpty()) "" else names.joinToString(",", "(", ")")
        }
    }
    var map = render(8)
    if (map.length > MAP_MAX) map = render(3)
    if (map.length > MAP_MAX) map = render(0)
    if (map.length > MAP_MAX) map = map.take(MAP_MAX) + "\n(peta terpotong)"
    if (built) cache.writeText("$stamp\n$map")
    return map
}

/** Bagian awal perintah: peta proyek dan catatan. */
fun briefing(context: Context, repo: Repo, token: String, nodes: List<Node>): String {
    val notes = TaskStore.get(context, repo).lines().filter { it.startsWith(">") }.joinToString("\n")
    return "[Peta proyek, ringkasan saja. Bagian yang tidak tercantum harus dibaca dulu, jangan ditebak]\n" +
        projectMap(context, repo, token, nodes) + "\n$notes\n\n"
}

@Composable
fun ResearchTab(repo: Repo, token: String, nodes: List<Node>, enabled: Boolean) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var text by remember(repo.name) { mutableStateOf(TaskStore.get(context, repo)) }
    var input by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf<String?>(null) }
    var proposal by remember { mutableStateOf<String?>(null) }
    fun save(new: String) {
        text = new
        TaskStore.set(context, repo, new)
    }
    val lines = text.lines().filter { it.isNotBlank() }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp)) {
        LocalRulesCard(repo)
        OutlinedTextField(input, { input = it }, Modifier.fillMaxWidth(), label = { Text("Task baru atau perintah untuk AI") })
        ButtonRow {
            Button(enabled = input.isNotBlank() && !busy, onClick = {
                save((lines + "- [ ] ${input.trim().replace('\n', ' ')}").joinToString("\n"))
                input = ""
            }) { Text("Tambah") }
            OutlinedButton(enabled = enabled && input.isNotBlank() && !busy, onClick = {
                val profile = AiStore(context).active()
                if (profile == null) note = "Pilih profil AI dulu" else {
                    busy = true
                    note = null
                    scope.launch {
                        runCatching {
                            withContext(Dispatchers.IO) {
                                AiStore(context).ask(
                                    profile, briefing(context, repo, token, nodes) +
                                        "Daftar saat ini:\n$text\n\nPermintaan: $input\n\nBalas HANYA daftar lengkap yang baru. " +
                                        "Task: '- [ ] ' atau '- [x] ', kecil, jelas, berdiri sendiri. Catatan penting (maks. 5 baris): '> '. " +
                                        "Jangan buat task uji yang tidak penting."
                                )
                            }
                        }.onSuccess { reply ->
                            val kept = reply.lines().map { it.trim() }.filter { it.startsWith(">") || it.startsWith("- [") }
                            if (kept.isEmpty()) note = "Balasan AI tidak berisi daftar" else proposal = kept.joinToString("\n")
                        }.onFailure { note = withHint(it.message) }
                        busy = false
                    }
                }
            }) { Text("Susun dengan AI") }
        }
        if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        note?.let { Text(it) }
        lines.forEachIndexed { i, line ->
            fun replace(new: String?) = save(lines.toMutableList().also { if (new == null) it.removeAt(i) else it[i] = new }.joinToString("\n"))
            val task = line.startsWith("- [")
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (task) Checkbox(line.startsWith("- [x]"), { done -> replace((if (done) "- [x]" else "- [ ]") + line.drop(5)) })
                // Teks bisa diedit langsung.
                OutlinedTextField(
                    if (task) line.drop(6) else line.removePrefix(">").removePrefix(" "),
                    { replace((if (task) line.take(5) + " " else "> ") + it.replace('\n', ' ')) },
                    Modifier.weight(1f), textStyle = MaterialTheme.typography.bodySmall
                )
                IconButton(onClick = { replace(null) }) { Icon(Icons.Filled.Close, "Hapus") }
            }
        }
    }
    proposal?.let { new ->
        TrzDialog(
            onDismissRequest = { proposal = null },
            title = { Text("Usulan AI") },
            text = { Text(new, Modifier.verticalScroll(rememberScrollState()), style = MaterialTheme.typography.bodySmall) },
            confirmButton = { TextButton(onClick = { save(new); input = ""; proposal = null }) { Text("Pakai") } },
            dismissButton = { TextButton(onClick = { proposal = null }) { Text("Batal") } }
        )
    }
}
