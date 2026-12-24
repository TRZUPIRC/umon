@file:OptIn(ExperimentalMaterial3Api::class)

package com.upirc.trzup

import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.horizontalScroll
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun AiScreen(store: AiStore, onBack: () -> Unit) {
    var profiles by remember { mutableStateOf(store.list()) }
    var activeId by remember { mutableStateOf(store.active()?.id) }
    var editing by remember { mutableStateOf<Long?>(null) }
    var deleting by remember { mutableStateOf<Profile?>(null) }
    var output by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val testPrompt = stringResource(R.string.test_prompt)
    fun refresh() {
        profiles = store.list()
        activeId = store.active()?.id
    }
    BackHandler { onBack() }

    Scaffold(topBar = {
        TrzTopBar(
            title = { Text(stringResource(R.string.ai)) },
            navigationIcon = {
                IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.back)) }
            },
            actions = {
                IconButton(onClick = { editing = 0L }) { Icon(Icons.Filled.Add, stringResource(R.string.add_profile)) }
            }
        )
    }) { inner ->
        LazyColumn(
            Modifier.fillMaxSize().padding(inner).padding(horizontal = 12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            item { Text(stringResource(R.string.ai_warning), style = MaterialTheme.typography.bodySmall) }
            item { Text(stringResource(R.string.quota_note), style = MaterialTheme.typography.bodySmall) }
            items(profiles, key = { it.id }) { profile ->
                val pick = {
                    store.activate(profile.id)
                    refresh()
                }
                OutlinedCard(Modifier.fillMaxWidth().clickable(enabled = !busy, onClick = pick)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected = profile.id == activeId, onClick = pick, enabled = !busy)
                        Column(Modifier.weight(1f)) {
                            Text(profile.name)
                            Text(
                                stringResource(R.string.usage, "${profile.provider.title} / ${profile.model}", profile.tokens),
                                style = MaterialTheme.typography.bodySmall
                            )
                            if (profile.usage.calls > 0) Text(
                                profile.usage.let {
                                    stringResource(R.string.turn_usage, it.input, it.output, it.cacheWrite, it.cacheRead, it.calls)
                                },
                                style = MaterialTheme.typography.bodySmall
                            )
                            if (profile.emptyAt > 0) Text(
                                stringResource(R.string.empty_since, DateFormat.getDateTimeInstance().format(Date(profile.emptyAt))),
                                color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall
                            )
                        }
                        IconButton(enabled = !busy, onClick = { editing = profile.id }) {
                            Icon(Icons.Filled.Edit, stringResource(R.string.edit))
                        }
                        IconButton(enabled = !busy, onClick = { deleting = profile }) {
                            Icon(Icons.Filled.Delete, stringResource(R.string.delete))
                        }
                    }
                }
            }
            item {
                OutlinedButton(enabled = !busy && activeId != null, onClick = {
                    val profile = store.active() ?: return@OutlinedButton
                    busy = true
                    output = ""
                    scope.launch {
                        output = withContext(Dispatchers.IO) {
                            runCatching { store.ask(profile, testPrompt) }.getOrElse { withHint(it.message ?: it.toString()) }
                        }
                        refresh()
                        busy = false
                    }
                }) { Text(stringResource(R.string.test)) }
            }
            if (busy) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
            if (output.isNotEmpty()) item { Text(output) }
        }
    }
    deleting?.let { profile ->
        ConfirmDialog(
            stringResource(R.string.delete_profile, profile.name), stringResource(R.string.delete),
            onConfirm = { store.delete(profile.id); refresh() }, onClose = { deleting = null }
        )
    }
    editing?.let { id ->
        ProfileDialog(store, profiles.find { it.id == id }, onClose = { editing = null; refresh() })
    }
}

@Composable
private fun ProfileDialog(store: AiStore, old: Profile?, onClose: () -> Unit) {
    var name by remember { mutableStateOf(old?.name ?: "") }
    var provider by remember { mutableStateOf(old?.provider ?: Provider.GEMINI) }
    var key by remember { mutableStateOf(old?.let { store.keys(it.id).load() } ?: "") }
    var model by remember { mutableStateOf(old?.model ?: "") }
    var models by remember { mutableStateOf(emptyList<ModelInfo>()) }
    var url by remember { mutableStateOf(old?.url ?: "") }
    val custom = provider == Provider.CUSTOM
    val base = if (custom) customBase(url) else provider.base
    var error by remember { mutableStateOf("") }
    var saving by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    Dialog(onDismissRequest = onClose) {
        TrzPanel {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                LazyColumn(Modifier.weight(1f, fill = false), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    item {
                        CompactInput(stringResource(R.string.api_key), key, PasswordVisualTransformation()) {
                            key = it
                            val found = guessProvider(it.trim())
                            if (!custom && found != null && found != provider) {
                                provider = found
                                model = ""
                                models = emptyList()
                            }
                        }
                    }
                    item { Text("Cukup tempel key. Mistral dan Cohere: pilih penyedianya. API lain: pilih Lainnya.", style = MaterialTheme.typography.bodySmall) }
                    item {
                        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            Provider.entries.forEach {
                                FilterChip(selected = it == provider, label = { Text(it.title) }, onClick = {
                                    provider = it
                                    model = ""
                                    models = emptyList()
                                })
                            }
                        }
                    }
                    if (custom) {
                        item {
                            CompactInput("Alamat API (https://.../v1)", url) {
                                url = it
                                model = ""
                                models = emptyList()
                                error = ""
                            }
                        }
                        item { CompactInput("Nama model (kosong = otomatis)", model) { model = it } }
                        item { Text("Kode dan key dikirim ke alamat ini. Pakai penyedia yang Anda percaya.", style = MaterialTheme.typography.bodySmall) }
                    }
                    item { CompactInput(stringResource(R.string.profile_name) + " (opsional)", name) { name = it } }
                    item {
                        TextButton(enabled = key.isNotBlank() && base != null, onClick = {
                            val asked = provider
                            val address = base ?: return@TextButton
                            error = ""
                            scope.launch {
                                val result = withContext(Dispatchers.IO) { runCatching { fetchModels(asked, key.trim(), address) } }
                                if (asked == provider && (asked != Provider.CUSTOM || address == customBase(url))) result.onSuccess { models = it }.onFailure { error = withHint(it.message) }
                            }
                        }) { Text(stringResource(R.string.load_models)) }
                    }
                    if (model.isNotEmpty()) item { Text(stringResource(R.string.active_model, model)) }
                    if (error.isNotEmpty()) item { Text(error, color = MaterialTheme.colorScheme.error) }
                    items(models) { info ->
                        // Daftar tetap terbuka agar pilihan terlihat dan mudah diganti.
                        ModelRow(info, info.id == model) { model = info.id }
                    }
                }
                TextButton(onClick = onClose) { Text(stringResource(R.string.close)) }
                Button(
                    modifier = Modifier.fillMaxWidth(),
                    enabled = key.isNotBlank() && base != null && !saving,
                    onClick = {
                        val asked = provider
                        val secret = key.trim()
                        val address = base ?: return@Button
                        val chosen = model.trim()
                        saving = true
                        error = ""
                        scope.launch {
                            withContext(Dispatchers.IO) { runCatching { chosen.ifEmpty { autoModel(asked, secret, address) } } }
                                .onSuccess {
                                    val saved = if (asked == Provider.CUSTOM) address else ""
                                    val title = name.trim().ifEmpty { if (saved.isEmpty()) asked.title else java.net.URL(saved).host }
                                    store.save(Profile(old?.id ?: System.currentTimeMillis(), title, asked, it, old?.tokens ?: 0, url = saved, usage = old?.usage ?: Usage()), secret)
                                    onClose()
                                }
                                .onFailure { error = withHint(it.message) }
                            saving = false
                        }
                    }
                ) { Text(if (saving) "Memeriksa key..." else stringResource(R.string.save)) }
            }
        }
    }
}
