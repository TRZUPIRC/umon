package com.upirc.trzup

import android.widget.Toast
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun TemplateDialog(onCreated: (Repo) -> Unit, onClose: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    val token = remember { TokenStore(context).load() }
    var template by remember { mutableStateOf(Template.ANDROID) }
    var name by remember { mutableStateOf("") }
    var pkg by remember { mutableStateOf("com.example.app") }
    var hidden by remember { mutableStateOf(true) }
    var busy by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf<String?>(null) }

    fun create() {
        val wanted = name.trim()
        val id = pkg.trim()
        if (!validRepoName(wanted)) {
            note = context.getString(R.string.template_bad_name)
            return
        }
        if (template == Template.ANDROID && !validPackage(id)) {
            note = context.getString(R.string.template_bad_package)
            return
        }
        busy = true
        note = null
        scope.launch {
            withContext(Dispatchers.IO) {
                runCatching {
                    val repo = createRepo(token, wanted, hidden)
                    // Repo sudah jadi, jadi kegagalan mengisinya tidak boleh menghilangkannya dari daftar.
                    repo to runCatching { pushTemplate(repo, token, template, id) }.exceptionOrNull()
                }
            }.onSuccess { (repo, failure) ->
                Toast.makeText(
                    context,
                    if (failure == null) context.getString(R.string.template_done)
                    else context.getString(R.string.template_partial, failure.message.orEmpty()),
                    Toast.LENGTH_LONG
                ).show()
                onClose()
                onCreated(repo)
            }.onFailure {
                note = if (it.message == "HTTP 422") context.getString(R.string.template_exists) else withHint(it.message)
            }
            busy = false
        }
    }

    TrzDialog(
        onDismissRequest = { if (!busy) onClose() },
        title = { Text(stringResource(R.string.template_title)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Template.entries.forEach {
                        FilterChip(
                            selected = template == it, enabled = !busy, onClick = { template = it },
                            label = { Text(if (it == Template.ANDROID) "Android" else "Web") }
                        )
                    }
                }
                CompactInput(stringResource(R.string.template_name), name) { name = it }
                if (template == Template.ANDROID) CompactInput(stringResource(R.string.template_package), pkg) { pkg = it }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(R.string.template_private), Modifier.weight(1f))
                    Switch(checked = hidden, enabled = !busy, onCheckedChange = { hidden = it })
                }
                Text(stringResource(R.string.template_hint), style = MaterialTheme.typography.bodySmall)
                if (token.isEmpty()) Text(stringResource(R.string.template_need_token), color = MaterialTheme.colorScheme.error)
                if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                note?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            TextButton(enabled = !busy && token.isNotEmpty() && name.isNotBlank(), onClick = { create() }) {
                Text(stringResource(R.string.template_create))
            }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onClose) { Text(stringResource(R.string.cancel)) } }
    )
}
