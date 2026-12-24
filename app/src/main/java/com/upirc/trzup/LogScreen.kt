@file:OptIn(ExperimentalMaterial3Api::class)

package com.upirc.trzup

import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp

private val ERROR_LINE = Regex("([\\w./-]+\\.(?:kts|kt|java|xml)):(\\d+)(?::\\d+)?:?\\s*(.*)")

fun fixOrder(messages: List<String>): String =
    "Perbaiki error build: " + messages.distinct().take(5).joinToString("; ")

/** File proyek yang disebut log, beserta baris dan pesan errornya. */
fun findErrors(log: String, nodes: List<Node>): Map<String, List<String>> {
    val files = nodes.filter { !it.isDir }.map { it.path }
    return log.lineSequence()
        .filter { !it.trimStart().startsWith("w:") }
        .mapNotNull { line ->
            val (found, number, message) = ERROR_LINE.find(line)?.destructured ?: return@mapNotNull null
            val path = files.filter { found == it || found.endsWith("/$it") }.maxByOrNull { it.length }
                ?: return@mapNotNull null
            path to "baris $number: $message"
        }
        .groupBy({ it.first }, { it.second })
}

@Composable
fun LogScreen(
    nodes: List<Node>, log: String, onLog: (String) -> Unit,
    onFix: (String, String) -> Unit, onAuto: () -> Unit, onBack: () -> Unit
) {
    val errors = remember(log, nodes) { findErrors(log, nodes).toList() }
    val context = LocalContext.current.applicationContext
    val store = remember { AiStore(context) }
    val profile = remember { store.active() }
    val scope = rememberCoroutineScope()
    val general = remember(log) { explainAll(log) }
    var busy by remember(log) { mutableStateOf(false) }
    var answer by remember(log) { mutableStateOf("") }
    var pending by remember(log) { mutableStateOf<Pair<String, List<String>>?>(null) }
    BackHandler { onBack() }

    fun send(prompt: String) {
        busy = true
        answer = ""
        scope.launch {
            answer = withContext(Dispatchers.IO) {
                runCatching { store.ask(checkNotNull(profile), Prompt(prompt, low = true)) }.getOrElse { withHint(it.message) }
            }
            busy = false
        }
    }
    pending?.let { (prompt, leaks) ->
        ConfirmDialog(
            stringResource(R.string.leak_ai, leaks.joinToString()), stringResource(R.string.send_anyway),
            onConfirm = { send(prompt) }, onClose = { pending = null }
        )
    }
    Scaffold(topBar = {
        TrzTopBar(title = { Text(stringResource(R.string.build_log)) }, navigationIcon = {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.back))
            }
        })
    }) { inner ->
        LazyColumn(
            Modifier.fillMaxSize().padding(inner).imePadding().padding(horizontal = 12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            item { CompactInput(stringResource(R.string.paste_log), log, lines = 8, onChange = onLog) }
            if (log.isNotBlank()) {
                item {
                    OutlinedButton(enabled = !busy && profile != null, modifier = Modifier.fillMaxWidth(), onClick = {
                        val prompt = "Jelaskan error build Android berikut dalam bahasa Indonesia secara singkat: " +
                            "penyebab dan langkah perbaikannya.\n\n" + errorExcerpt(log)
                        val leaks = findSecrets(prompt, savedSecrets(context))
                        if (leaks.isEmpty()) send(prompt) else pending = prompt to leaks
                    }) { Text(stringResource(R.string.explain_ai)) }
                }
                if (profile == null) item { Text(stringResource(R.string.no_model)) }
                if (busy) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
                if (answer.isNotEmpty()) item { SelectionContainer { Text(answer) } }
                if (errors.isEmpty()) {
                    item { Text(stringResource(R.string.no_errors)) }
                    items(general) { Text(stringResource(R.string.meaning, it)) }
                }
            }
            if (errors.isNotEmpty()) item {
                Button(modifier = Modifier.fillMaxWidth(), onClick = onAuto) {
                    Text(stringResource(R.string.auto_open, errors.size))
                }
            }
            items(errors, key = { it.first }) { (path, messages) ->
                val order = fixOrder(messages)
                OutlinedCard(Modifier.fillMaxWidth().clickable { onFix(path, order) }) {
                    Text(path, Modifier.padding(8.dp), color = MaterialTheme.colorScheme.primary)
                    Text(order, Modifier.padding(8.dp), maxLines = 4, style = MaterialTheme.typography.bodySmall)
                    messages.mapNotNull(::explain).distinct().take(3).forEach {
                        Text(stringResource(R.string.meaning, it), Modifier.padding(8.dp), style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }
}
