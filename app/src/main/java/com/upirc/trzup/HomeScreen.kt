@file:OptIn(ExperimentalMaterial3Api::class)

package com.upirc.trzup

import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog

/** Daftar repo, dipakai sebagai panel kiri dan sebagai layar awal bila belum ada repo. */
@Composable
fun RepoPanel(
    repos: List<Repo>, selected: Long?, onUpdate: (List<Repo>) -> Unit,
    onToken: () -> Unit, onAi: () -> Unit, onOpen: (Long) -> Unit
) {
    var editingId by rememberSaveable { mutableStateOf<Long?>(null) }
    var deleting by remember { mutableStateOf<Repo?>(null) }
    val context = LocalContext.current
    val shared = TokenStore(context).load()
    val colors = MaterialTheme.colorScheme
    var backup by rememberSaveable { mutableStateOf(false) }
    if (backup) BackupDialog(onRestored = onUpdate, onClose = { backup = false })
    var templating by rememberSaveable { mutableStateOf(false) }
    if (templating) TemplateDialog(
        onCreated = {
            onUpdate(repos + it)
            onOpen(it.id)
        },
        onClose = { templating = false }
    )

    Column(Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding().padding(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(R.string.app_name), Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
            Text(stringResource(R.string.repo_count, repos.size), style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
        }
        Button(onClick = { editingId = 0L }, modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp).height(34.dp)) {
            Icon(Icons.Filled.Add, null, Modifier.size(18.dp))
            Text(stringResource(R.string.add), Modifier.padding(start = 8.dp))
        }
        OutlinedButton(onClick = { templating = true }, modifier = Modifier.fillMaxWidth().padding(bottom = 4.dp).height(34.dp)) {
            Text(stringResource(R.string.template_title))
        }
        LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            if (repos.isEmpty()) item { Text(stringResource(R.string.empty), color = colors.onSurfaceVariant) }
            items(repos, key = { it.id }) { repo ->
                val status = when {
                    repoTokens(context, repo.id).load().isNotEmpty() -> R.string.token_own
                    shared.isNotEmpty() -> R.string.token_shared
                    else -> R.string.token_none
                }
                Surface(
                    onClick = { onOpen(repo.id) }, shape = MaterialTheme.shapes.small,
                    color = if (repo.id == selected) colors.primaryContainer else colors.surfaceContainerHigh
                ) {
                    Row(Modifier.fillMaxWidth().padding(start = 10.dp, top = 3.dp, bottom = 3.dp), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(repo.name.substringAfter('/'), style = MaterialTheme.typography.titleSmall, maxLines = 1)
                            Text(
                                repo.name.substringBefore('/') + " · " + repo.branch,
                                style = MaterialTheme.typography.labelSmall, maxLines = 1, fontFamily = FontFamily.Monospace
                            )
                            Text(stringResource(status), style = MaterialTheme.typography.labelSmall, color = colors.onSurfaceVariant)
                        }
                        IconButton(onClick = { editingId = repo.id }, modifier = Modifier.size(30.dp)) {
                            Icon(Icons.Filled.Edit, stringResource(R.string.edit), Modifier.size(18.dp))
                        }
                        IconButton(onClick = { deleting = repo }, modifier = Modifier.size(30.dp)) {
                            Icon(Icons.Filled.Delete, stringResource(R.string.delete), Modifier.size(18.dp))
                        }
                    }
                }
            }
        }
        HorizontalDivider()
        TextButton(onClick = onAi, modifier = Modifier.height(30.dp)) {
            Icon(Icons.Filled.Build, null, Modifier.size(18.dp))
            Text(stringResource(R.string.ai), Modifier.padding(start = 8.dp))
        }
        TextButton(onClick = onToken, modifier = Modifier.height(30.dp)) {
            Icon(Icons.Filled.Settings, null, Modifier.size(18.dp))
            Text(stringResource(R.string.token), Modifier.padding(start = 8.dp))
        }
        TextButton(onClick = { backup = true }, modifier = Modifier.height(30.dp)) {
            Icon(Icons.Filled.Lock, null, Modifier.size(18.dp))
            Text(stringResource(R.string.backup_title), Modifier.padding(start = 8.dp))
        }
    }
    deleting?.let { repo ->
        ConfirmDialog(
            stringResource(R.string.delete_repo, repo.name), stringResource(R.string.delete),
            onConfirm = {
                repoTokens(context, repo.id).save("")
                onUpdate(repos.filterNot { it.id == repo.id })
            }, onClose = { deleting = null }
        )
    }
    editingId?.let { id ->
        val old = repos.find { it.id == id }
        val stored = old?.let { repoTokens(context, it.id).load() }.orEmpty()
        RepoDialog(old, stored, onClose = { editingId = null }) { name, branch, token ->
            val same = old != null && old.name == name && old.branch == branch
            val repo = Repo(old?.id ?: System.currentTimeMillis(), name, branch, if (same) old?.target.orEmpty() else "")
            if (token != stored) repoTokens(context, repo.id).save(token)
            onUpdate(if (old == null) repos + repo else repos.map { if (it.id == old.id) repo else it })
            editingId = null
            // Repo baru langsung dibuka.
            if (old == null) onOpen(repo.id)
        }
    }
}

@Composable
private fun RepoDialog(old: Repo?, stored: String, onClose: () -> Unit, onSave: (String, String, String) -> Unit) {
    // Sengaja bukan rememberSaveable: token tidak boleh masuk ke saved state.
    var token by remember { mutableStateOf(stored) }
    var removing by remember { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current
    var name by rememberSaveable { mutableStateOf(old?.name ?: "") }
    var branch by rememberSaveable { mutableStateOf(old?.branch ?: "main") }
    var invalid by rememberSaveable { mutableStateOf(false) }
    fun submit() = onSave(name.trim(), branch.trim().ifEmpty { "main" }, token.trim())
    if (removing) ConfirmDialog(
        stringResource(R.string.delete_repo_token), stringResource(R.string.delete),
        onConfirm = { submit() }, onClose = { removing = false }
    )
    Dialog(onDismissRequest = onClose) {
        TrzPanel {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(if (old == null) R.string.add else R.string.edit), Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
                    IconButton(onClick = onClose) { Icon(Icons.Filled.Close, stringResource(R.string.close)) }
                }
                Column(
                    Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    CompactInput(stringResource(R.string.repo), name) { name = it; invalid = false }
                    CompactInput(stringResource(R.string.branch), branch) { branch = it }
                    CompactInput(stringResource(R.string.repo_token), token, PasswordVisualTransformation()) { token = it }
                    TextButton(onClick = { clipboard.getText()?.text?.let { token = it.trim() } }) {
                        Text(stringResource(R.string.paste_token))
                    }
                    Text(
                        stringResource(R.string.repo_token_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (invalid) Text(stringResource(R.string.invalid), color = MaterialTheme.colorScheme.error)
                }
                Button(modifier = Modifier.fillMaxWidth(), onClick = {
                    val clean = name.trim()
                    if (!Regex("[\\w.-]+/[\\w.-]+").matches(clean)) invalid = true
                    else if (token.isBlank() && stored.isNotEmpty()) removing = true
                    else submit()
                }) { Text(stringResource(R.string.save)) }
            }
        }
    }
}

@Composable
fun CompactInput(
    label: String,
    value: String,
    transformation: VisualTransformation = VisualTransformation.None,
    lines: Int = 1,
    onChange: (String) -> Unit) {
    Column {
        Text(label, Modifier.padding(bottom = 6.dp), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        BasicTextField(
            value = value,
            onValueChange = onChange,
            singleLine = lines == 1,
            minLines = lines,
            maxLines = lines,
            visualTransformation = transformation,
            textStyle = MaterialTheme.typography.bodyMedium.copy(color = MaterialTheme.colorScheme.onSurface),
            cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
            modifier = Modifier.fillMaxWidth()
                .background(MaterialTheme.colorScheme.surfaceContainerHighest, MaterialTheme.shapes.small)
                .border(1.dp, MaterialTheme.colorScheme.outlineVariant, MaterialTheme.shapes.small)
                .padding(horizontal = 14.dp, vertical = 8.dp)
        )
    }
}
