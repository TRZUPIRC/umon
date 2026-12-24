package com.upirc.trzup

import android.content.Context
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import java.io.File

/** Mencatat penyebab aplikasi tertutup sendiri, hanya di perangkat ini. */
object CrashLog {
    private var installed = false
    private val SECRET = Regex("(gh[pousr]_|github_pat_|sk-|gsk_|AIza)[A-Za-z0-9_\\-]{10,}|Bearer +\\S+")

    fun file(context: Context) = File(context.filesDir, "crash.txt")

    fun install(context: Context) {
        if (installed) return
        installed = true
        val target = file(context.applicationContext)
        val next = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, error ->
            runCatching { target.writeText(error.stackTraceToString().replace(SECRET, "[disembunyikan]").take(6000)) }
            // Penanganan bawaan Android tetap berjalan.
            next?.uncaughtException(thread, error)
        }
    }
}

/** Muncul sekali setelah crash, agar log-nya bisa disalin untuk diperbaiki. */
@Composable
fun CrashNotice() {
    val context = LocalContext.current.applicationContext
    val clipboard = LocalClipboardManager.current
    var log by remember { mutableStateOf(runCatching { CrashLog.file(context).readText() }.getOrNull()) }
    val text = log ?: return
    fun close() {
        CrashLog.file(context).delete()
        log = null
    }
    TrzDialog(
        onDismissRequest = { close() },
        title = { Text(stringResource(R.string.crash_title)) },
        text = {
            Text(
                text, Modifier.heightIn(max = 240.dp).verticalScroll(rememberScrollState()),
                fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall
            )
        },
        confirmButton = {
            TextButton(onClick = {
                clipboard.setText(AnnotatedString(text))
                close()
            }) { Text(stringResource(R.string.copy)) }
        },
        dismissButton = { TextButton(onClick = { close() }) { Text(stringResource(R.string.close)) } }
    )
}
