package com.upirc.trzup

import android.util.Base64
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

private const val ACCEPT = "application/vnd.github+json"
private const val MAX_BYTES = 48_000

/** GitHub hanya memberikan nama; nilai secret tidak bisa dibaca kembali. */
private fun listSecrets(repo: Repo, token: String): List<String> {
    val array = JSONObject(request("${repo.name}/actions/secrets?per_page=100", ACCEPT, token)).getJSONArray("secrets")
    return List(array.length()) { array.getJSONObject(it).getString("name") }
}

private fun putSecret(repo: Repo, token: String, name: String, value: String) {
    val key = JSONObject(request("${repo.name}/actions/secrets/public-key", ACCEPT, token))
    val sealed = seal(value.toByteArray(), Base64.decode(key.getString("key"), Base64.DEFAULT))
    val body = JSONObject().put("encrypted_value", Base64.encodeToString(sealed, Base64.NO_WRAP))
        .put("key_id", key.getString("key_id"))
    request("${repo.name}/actions/secrets/$name", ACCEPT, token, "PUT", body)
}

private fun validSecret(name: String) =
    Regex("[A-Za-z_][A-Za-z0-9_]*").matches(name) && !name.startsWith("GITHUB_", ignoreCase = true)

@Composable
fun SecretButton(repo: Repo, token: String, enabled: Boolean) {
    var open by remember(repo) { mutableStateOf(false) }
    OutlinedButton(enabled = enabled && token.isNotEmpty(), onClick = { open = true }) {
        Text(stringResource(R.string.secrets))
    }
    if (open) SecretDialog(repo, token, onClose = { open = false })
}

@Composable
private fun SecretDialog(repo: Repo, token: String, onClose: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var names by remember { mutableStateOf<List<String>?>(null) }
    var name by remember { mutableStateOf("") }
    // Sengaja bukan rememberSaveable: nilai secret tidak boleh masuk ke saved state.
    var value by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(true) }
    var note by remember { mutableStateOf<String?>(null) }
    var removing by remember { mutableStateOf<String?>(null) }

    suspend fun reload() {
        withContext(Dispatchers.IO) { runCatching { listSecrets(repo, token) } }
            .onSuccess { names = it }
            .onFailure { note = withHint(it.message) }
    }
    fun change(done: Int, work: () -> Unit) {
        busy = true
        note = null
        scope.launch {
            withContext(Dispatchers.IO) { runCatching(work) }
                .onSuccess {
                    note = context.getString(done)
                    value = ""
                    name = ""
                    reload()
                }
                .onFailure { note = withHint(it.message) }
            busy = false
        }
    }
    LaunchedEffect(Unit) {
        reload()
        busy = false
    }

    removing?.let { target ->
        ConfirmDialog(
            stringResource(R.string.secret_delete_confirm, target), stringResource(R.string.delete),
            onConfirm = { change(R.string.secret_deleted) { request("${repo.name}/actions/secrets/$target", ACCEPT, token, "DELETE") } },
            onClose = { removing = null }
        )
    }

    TrzDialog(
        onDismissRequest = { if (!busy) onClose() },
        title = { Text(stringResource(R.string.secrets)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                note?.let { Text(it) }
                if (names?.isEmpty() == true) Text(stringResource(R.string.secret_none))
                names.orEmpty().forEach {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(it, Modifier.weight(1f), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                        TextButton(enabled = !busy, onClick = { name = it }) { Text(stringResource(R.string.edit)) }
                        TextButton(enabled = !busy, onClick = { removing = it }) { Text(stringResource(R.string.delete)) }
                    }
                }
                HorizontalDivider()
                CompactInput(stringResource(R.string.secret_name), name) { name = it }
                CompactInput(stringResource(R.string.secret_value), value, PasswordVisualTransformation(), lines = 4) { value = it }
                Text(stringResource(R.string.secret_hint), style = MaterialTheme.typography.bodySmall)
            }
        },
        confirmButton = {
            TextButton(enabled = !busy && name.isNotBlank() && value.isNotEmpty(), onClick = {
                val wanted = name.trim()
                val secret = value
                when {
                    !validSecret(wanted) -> note = context.getString(R.string.secret_bad_name)
                    secret.toByteArray().size > MAX_BYTES -> note = context.getString(R.string.secret_too_big)
                    else -> change(R.string.secret_saved) { putSecret(repo, token, wanted, secret) }
                }
            }) { Text(stringResource(R.string.save)) }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onClose) { Text(stringResource(R.string.close)) } }
    )
}
