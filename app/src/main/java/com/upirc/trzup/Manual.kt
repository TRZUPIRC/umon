package com.upirc.trzup

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import java.util.concurrent.CompletableFuture

/** Saat semua kuota API habis: perintah disalin ke AI web, balasannya ditempel balik oleh pengguna. */
object Manual {
    class Job(val prompt: String, val hasImages: Boolean) {
        val reply = CompletableFuture<String>() // kosong = dibatalkan
    }

    var job by mutableStateOf<Job?>(null)

    /** Memblokir thread IO sampai pengguna menempel balasan atau membatalkan. */
    @Synchronized
    fun ask(prompt: String, hasImages: Boolean): String {
        val next = Job(prompt, hasImages)
        job = next
        try {
            return next.reply.get().also { check(it.isNotEmpty()) { "Kuota habis; mode salin-tempel dibatalkan" } }
        } finally {
            job = null
        }
    }
}

@Composable
fun ManualDialog() {
    val job = Manual.job ?: return
    val clipboard = LocalClipboardManager.current
    var note by remember(job) { mutableStateOf("") }
    TrzDialog(
        onDismissRequest = {},
        title = { Text("Kuota API habis") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("1. Salin  2. Kirim di AI web  3. Salin seluruh balasan  4. Tempel")
                if (job.hasImages) Text("Lampirkan gambarnya sendiri.")
                Button(onClick = {
                    clipboard.setText(AnnotatedString(job.prompt))
                    note = "Tersalin (${job.prompt.length} karakter)"
                }) { Text("Salin perintah") }
                OutlinedButton(onClick = {
                    val text = clipboard.getText()?.text.orEmpty()
                    if (text.isBlank() || text == job.prompt) note = "Salin dulu balasan AI"
                    else job.reply.complete(text)
                }) { Text("Tempel balasan") }
                Text(note, style = MaterialTheme.typography.bodySmall)
            }
        },
        confirmButton = { TextButton(onClick = { job.reply.complete("") }) { Text("Batal") } }
    )
}
