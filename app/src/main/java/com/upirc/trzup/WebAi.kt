package com.upirc.trzup

import android.content.Context
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val LONG_PROMPT = 60_000

/** Mode AI Web: perintah dan pilihan file disimpan per repo, jadi aman bila aplikasi ditutup saat pindah ke browser. */
@Composable
fun WebAiDialog(chat: RepoChat, repo: Repo, token: String, nodes: List<Node>) {
    val context = LocalContext.current.applicationContext
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    val saved = remember(repo.id) { context.getSharedPreferences("web_ai_${repo.id}", Context.MODE_PRIVATE) }
    var order by remember { mutableStateOf(chat.input.ifBlank { saved.getString("order", "").orEmpty() }) }
    var picks by remember { mutableStateOf(saved.getStringSet("picks", emptySet()).orEmpty().toSet()) }
    var filter by remember { mutableStateOf("") }
    var note by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var sent by remember { mutableStateOf("") }
    var risky by remember { mutableStateOf("") }
    var rejected by remember { mutableStateOf("") }
    val paths = remember(nodes) { nodes.filterNot { it.isDir }.map { it.path }.sorted() }

    fun save() {
        saved.edit().putString("order", order).putStringSet("picks", picks).apply()
    }

    fun <T> io(work: () -> T, done: (T) -> Unit) {
        save()
        busy = true
        scope.launch {
            withContext(Dispatchers.IO) { runCatching(work) }.onSuccess(done).onFailure { note = it.message ?: "Gagal" }
            busy = false
        }
    }

    TrzDialog(
        onDismissRequest = { save(); chat.webOpen = false },
        title = { Text("Mode AI Web") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(order, { order = it }, Modifier.fillMaxWidth(), label = { Text("Perintah") }, maxLines = 4)
                TextButton(enabled = !busy, onClick = {
                    io({ findTask(TaskStore.get(context, repo)) }) { found ->
                        if (found == null) note = "Tidak ada task yang belum dicentang di Task & aturan"
                        else order = found.second
                    }
                }) { Text("Ambil task berikutnya") }
                FilledTonalButton(enabled = !busy && order.isNotBlank() && nodes.isNotEmpty(), onClick = {
                    io({
                        val index = CodeIndex(context, repo)
                        if (!index.exists()) index.build(token)
                        index.search(order, 40_000).map { it.path }.distinct().filter { it in paths }.take(8)
                    }) { found ->
                        if (found.isEmpty()) note = "Tidak ada file yang cocok, pilih sendiri"
                        else {
                            picks = found.toSet()
                            note = "${found.size} file dipilih, periksa dulu"
                        }
                    }
                }) { Text("Pilih file otomatis") }
                OutlinedTextField(filter, { filter = it }, Modifier.fillMaxWidth(), label = { Text("Cari file (${picks.size} dipilih)") }, singleLine = true)
                LazyColumn(Modifier.heightIn(max = 160.dp)) {
                    items(paths.filter { it.contains(filter, true) }.sortedBy { it !in picks }) { path ->
                        val toggle = { picks = if (path in picks) picks - path else picks + path }
                        Row(Modifier.fillMaxWidth().clickable(onClick = toggle), verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(path in picks, { toggle() })
                            Text(path, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                Button(enabled = !busy && order.isNotBlank() && nodes.isNotEmpty(), onClick = {
                    io({
                        val prompt = chat.webPrompt(context, repo, token, nodes, order.trim(), picks.toList())
                        prompt to findSecrets(prompt, savedSecrets(context)).joinToString()
                    }) { (prompt, leaks) ->
                        // Ketuk kedua pada perintah yang sama berarti tetap disalin.
                        if (leaks.isNotEmpty() && risky != prompt) {
                            risky = prompt
                            note = "Ada key/token: $leaks. Ketuk Salin lagi bila tetap mau."
                        } else {
                            clipboard.setText(AnnotatedString(prompt))
                            sent = prompt
                            note = "Tersalin ${prompt.length} karakter." +
                                if (prompt.length > LONG_PROMPT) " Panjang, bisa terpotong di AI web: kurangi file." else " Tempel di chat baru AI web."
                        }
                    }
                }) { Text("1. Salin perintah") }
                OutlinedButton(enabled = !busy && order.isNotBlank() && nodes.isNotEmpty(), onClick = {
                    val reply = clipboard.getText()?.text.orEmpty()
                    if (reply.isBlank() || reply == sent) note = "Salin dulu seluruh balasan AI"
                    else io({
                        runCatching {
                            val written = chat.webWrite(context, repo, token, nodes, picks.toList(), reply)
                            // Task dicentang hanya bila perintahnya masih sama persis dengan task itu.
                            val found = findTask(TaskStore.get(context, repo))
                            written to found?.takeIf { it.second.trim() == order.trim() }?.first
                        }.onFailure { rejected = it.message ?: "format salah" }.getOrThrow()
                    }) { (written, linked) ->
                        chat.webShow(order.trim(), written.first, written.second, linked)
                        saved.edit().clear().apply()
                        chat.webOpen = false
                    }
                }) { Text("2. Tempel balasan") }
                if (rejected.isNotEmpty()) OutlinedButton(enabled = !busy, onClick = {
                    io({ chat.webPrompt(context, repo, token, nodes, order.trim(), picks.toList()) }) { prompt ->
                        val fix = "$prompt\n\n[Perbaikan]\nBalasan sebelumnya ditolak: $rejected\nKirim ulang seluruh perubahan persis sesuai format di atas."
                        val leaks = findSecrets(fix, savedSecrets(context))
                        if (leaks.isNotEmpty()) note = "Ada key/token: ${leaks.joinToString()}. Pakai Salin perintah dulu."
                        else {
                            clipboard.setText(AnnotatedString(fix))
                            sent = fix
                            note = "Perintah perbaikan tersalin"
                        }
                    }
                }) { Text("Salin perintah perbaikan") }
                if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                if (note.isNotEmpty()) Text(note, style = MaterialTheme.typography.bodySmall)
            }
        },
        confirmButton = { TextButton(onClick = { save(); chat.webOpen = false }) { Text("Tutup") } }
    )
}
