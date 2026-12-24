package com.upirc.trzup

import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val MAX_FILE = 1_000_000

@Composable
fun BackupDialog(onRestored: (List<Repo>) -> Unit, onClose: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    // Sengaja bukan rememberSaveable: kata sandi tidak boleh masuk ke saved state.
    var password by remember { mutableStateOf("") }
    var repeated by remember { mutableStateOf("") }
    var source by remember { mutableStateOf<Uri?>(null) }
    var busy by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf<String?>(null) }

    fun <T> run(failed: Int, work: () -> T, done: (T) -> Unit) {
        busy = true
        note = null
        scope.launch {
            withContext(Dispatchers.IO) { runCatching(work) }
                .onSuccess(done)
                .onFailure { note = context.getString(failed) }
            busy = false
        }
    }
    fun finish(message: Int) {
        Toast.makeText(context, message, Toast.LENGTH_LONG).show()
        onClose()
    }

    val create = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val secret = password
        if (secret.length < MIN_PASSWORD) {
            note = context.getString(R.string.backup_short, MIN_PASSWORD)
            return@rememberLauncherForActivityResult
        }
        run(R.string.backup_failed, {
            val data = createBackup(context, secret)
            checkNotNull(context.contentResolver.openOutputStream(uri, "wt")).use { it.write(data.toByteArray()) }
        }) { finish(R.string.backup_saved) }
    }
    val open = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            source = uri
            password = ""
            note = null
        }
    }

    fun restore(uri: Uri) = run(R.string.restore_failed, {
        val bytes = checkNotNull(context.contentResolver.openInputStream(uri)).use { input ->
            val buffer = ByteArray(MAX_FILE + 1)
            var size = 0
            while (size < buffer.size) {
                val read = input.read(buffer, size, buffer.size - size)
                if (read < 0) break
                size += read
            }
            check(size <= MAX_FILE)
            buffer.copyOf(size)
        }
        restoreBackup(context, String(bytes), password)
    }) {
        finish(R.string.restore_done)
        onRestored(it)
    }

    TrzDialog(
        onDismissRequest = { if (!busy) onClose() },
        title = { Text(stringResource(R.string.backup_title)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    stringResource(if (source == null) R.string.backup_hint else R.string.backup_restore_hint),
                    style = MaterialTheme.typography.bodySmall
                )
                CompactInput(stringResource(R.string.backup_password), password, PasswordVisualTransformation()) { password = it }
                if (source == null) CompactInput(stringResource(R.string.backup_repeat), repeated, PasswordVisualTransformation()) { repeated = it }
                if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                note?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                val uri = source
                if (uri == null) {
                    Button(enabled = !busy, modifier = Modifier.fillMaxWidth(), onClick = {
                        note = when {
                            password.length < MIN_PASSWORD -> context.getString(R.string.backup_short, MIN_PASSWORD)
                            password != repeated -> context.getString(R.string.backup_mismatch)
                            else -> null
                        }
                        if (note == null) create.launch("trzup-cadangan.trzbak")
                    }) { Text(stringResource(R.string.backup_save)) }
                    OutlinedButton(enabled = !busy, modifier = Modifier.fillMaxWidth(), onClick = { open.launch(arrayOf("*/*")) }) {
                        Text(stringResource(R.string.restore_pick))
                    }
                } else Button(enabled = !busy && password.isNotEmpty(), modifier = Modifier.fillMaxWidth(), onClick = { restore(uri) }) {
                    Text(stringResource(R.string.restore_start))
                }
            }
        },
        confirmButton = {},
        dismissButton = { TextButton(enabled = !busy, onClick = onClose) { Text(stringResource(R.string.close)) } }
    )
}
