package com.upirc.trzup

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import android.util.Base64
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Arsip cabang aktif dari GitHub dengan semua draf diterapkan di atasnya. */
fun writeProjectZip(context: Context, repo: Repo, token: String, output: OutputStream) {
    val drafts = Drafts(context).list(repo)
    val written = drafts.map { it.first }.toSet()
    val moved = drafts.map { it.second.from }.filter { it.isNotEmpty() }.toSet()
    // Rename tanpa perubahan isi: byte-nya diambil dari file asal di arsip.
    val copies = drafts.filter { (_, d) -> d.from.isNotEmpty() && !d.deleted && d.blob.isEmpty() && d.text == d.base }
        .associate { (path, d) -> d.from to path }
    val copied = mutableSetOf<String>()

    val branch = URLEncoder.encode(repo.branch, "UTF-8")
    val connection = URL("https://api.github.com/repos/${repo.name}/zipball/$branch").openConnection() as HttpURLConnection
    try {
        connection.connectTimeout = 15000
        connection.readTimeout = 60000
        if (token.isNotEmpty()) connection.setRequestProperty("Authorization", "Bearer $token")
        val code = connection.responseCode
        check(code == 200) { "HTTP $code" }
        ZipOutputStream(output.buffered()).use { out ->
            fun put(path: String, write: () -> Unit) {
                out.putNextEntry(ZipEntry(path))
                write()
                out.closeEntry()
            }
            ZipInputStream(connection.inputStream).use { zip ->
                while (true) {
                    val entry = zip.nextEntry ?: break
                    // Buang folder teratas buatan GitHub (pemilik-repo-sha/).
                    val path = entry.name.substringAfter('/')
                    if (entry.isDirectory) continue
                    val target = copies[path]
                    val keep = path !in written && path !in moved
                    if (target != null) {
                        val bytes = zip.readBytes()
                        put(target) { out.write(bytes) }
                        copied += target
                        if (keep) put(path) { out.write(bytes) }
                    } else if (keep) put(path) { zip.copyTo(out) }
                }
            }
            drafts.forEach { (path, d) ->
                when {
                    d.deleted || path in copied -> Unit
                    d.blob.isNotEmpty() -> put(path) { out.write(Base64.decode(d.blob, Base64.DEFAULT)) }
                    else -> {
                        check(path !in copies.values) { "File asal ${d.from} tidak ada di GitHub" }
                        put(path) { out.write(d.text.toByteArray()) }
                    }
                }
            }
        }
    } finally {
        connection.disconnect()
    }
}

@Composable
fun DownloadBar(repo: Repo, token: String) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf<String?>(null) }
    val done = stringResource(R.string.download_done)

    fun export(uri: Uri) {
        busy = true
        note = null
        scope.launch {
            withContext(Dispatchers.IO) {
                runCatching {
                    checkNotNull(context.contentResolver.openOutputStream(uri, "wt")).use {
                        writeProjectZip(context, repo, token, it)
                    }
                }.onFailure {
                    // Jangan tinggalkan ZIP setengah jadi.
                    runCatching { DocumentsContract.deleteDocument(context.contentResolver, uri) }
                }
            }.onSuccess { note = done }
                .onFailure { note = withHint(it.message) }
            busy = false
        }
    }
    val saver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/zip")) { uri ->
        if (uri != null) export(uri)
    }

    Column {
        OutlinedButton(
            enabled = !busy,
            onClick = {
                val name = "${repo.name.substringAfter('/')}-${repo.branch}".replace('/', '-')
                saver.launch("$name.zip")
            }
        ) { Text(stringResource(R.string.download_zip)) }
        if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        note?.let { Text(it) }
    }
}
