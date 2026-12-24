package com.upirc.trzup

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext


@Composable
fun AgentPanel(repo: Repo, path: String, source: String, initialOrder: String, onKeep: (String) -> Unit, onClose: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val store = remember { AiStore(context) }
    val profile = remember { store.active() }
    val emptyText = stringResource(R.string.quota_empty)
    val scope = rememberCoroutineScope()
    var order by remember { mutableStateOf(initialOrder) }
    var busy by remember { mutableStateOf(false) }
    var proposal by remember { mutableStateOf<Proposal?>(null) }
    var note by remember { mutableStateOf<String?>(null) }
    var tokens by remember { mutableStateOf(0) }
    val mismatch = stringResource(R.string.mismatch)
    var pending by remember { mutableStateOf<Pair<String, List<String>>?>(null) }
    BackHandler { onClose() }

    fun send(prompt: String) {
        busy = true
        tokens = prompt.length / 4
        scope.launch {
            withContext(Dispatchers.IO) { runCatching { store.ask(checkNotNull(profile), prompt) } }
                .onSuccess {
                    proposal = parseProposal(it, source)
                    if (proposal == null) note = mismatch
                }.onFailure {
                    val empty = it is HttpError && (it.code == 402 || it.code == 429)
                    note = if (empty) "$emptyText\n${it.message}" else withHint(it.message)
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

    LazyColumn(Modifier.fillMaxSize().padding(horizontal = 12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        item {
            Text(
                if (profile == null) stringResource(R.string.no_model)
                else stringResource(R.string.active_model, "${profile.name} / ${profile.model}")
            )
        }
        if (source.length > AI_ONE_FILE) item { Text(stringResource(R.string.agent_too_big)) }
        item { CompactInput(stringResource(R.string.order), order) { order = it } }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    enabled = !busy && profile != null && order.isNotBlank() && source.length <= AI_ONE_FILE,
                    onClick = {
                        busy = true
                        note = null
                        proposal = null
                        scope.launch {
                            withContext(Dispatchers.IO) {
                                runCatching {
                                    val related = CodeIndex(context, repo).search(order, 3000).filter { it.path != path }
                                    val prompt = projectRules(context, repo) + buildPrompt(path, source.replace("\r\n", "\n"), order, related)
                                    prompt to findSecrets(prompt, savedSecrets(context))
                                }
                            }.onSuccess { (prompt, leaks) ->
                                if (leaks.isEmpty()) send(prompt)
                                else {
                                    pending = prompt to leaks
                                    busy = false
                                }
                            }.onFailure {
                                note = withHint(it.message)
                                busy = false
                            }
                        }
                    }
                ) { Text(stringResource(R.string.send)) }
                TextButton(onClick = onClose) { Text(stringResource(R.string.close)) }
            }
        }
        if (busy) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
        if (tokens > 0) item { Text(stringResource(R.string.sent_tokens, tokens)) }
        note?.let { item { Text(it) } }
        proposal?.let { current ->
            items(current.edits) { DiffView(it) }
            item { CheckNote(path, source, current.result) }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { onKeep(current.result) }) { Text(stringResource(R.string.keep)) }
                    OutlinedButton(onClick = { proposal = null }) { Text(stringResource(R.string.reject)) }
                }
            }
        }
    }
}

@Composable
fun CheckNote(path: String, source: String, result: String) {
    val problem = remember(result) { checkSyntax(path, result) }
    val before = remember(source) { checkSyntax(path, source) }
    if (problem != null && before == null) {
        Text(stringResource(R.string.check_failed, problem), color = MaterialTheme.colorScheme.error)
    } else if (problem == null) {
        Text(stringResource(R.string.check_ok))
    } else {
        Text(stringResource(R.string.check_unsure, problem))
    }
}

/** Batas baris per sisi; ribuan baris sekaligus membuat layar macet. */
private const val DIFF_LINES = 150

@Composable
fun DiffView(edit: Edit) {
    val old = edit.before.split("\n")
    val new = if (edit.after.isEmpty()) emptyList() else edit.after.split("\n")
    var head = 0
    while (head < old.size && head < new.size && old[head] == new[head]) head++
    var tail = 0
    while (tail < old.size - head && tail < new.size - head && old[old.size - 1 - tail] == new[new.size - 1 - tail]) tail++
    Column(Modifier.fillMaxWidth()) {
        old.take(head).takeLast(2).forEach { DiffLine("  $it", Color.Transparent) }
        old.subList(head, old.size - tail).take(DIFF_LINES).forEach { DiffLine("- $it", Color(0x40E5484D)) }
        new.subList(head, new.size - tail).take(DIFF_LINES).forEach { DiffLine("+ $it", Color(0x4030A46C)) }
        val hidden = maxOf(0, old.size - tail - head - DIFF_LINES) + maxOf(0, new.size - tail - head - DIFF_LINES)
        if (hidden > 0) DiffLine("… $hidden baris lagi", Color.Transparent)
        old.takeLast(tail).take(2).forEach { DiffLine("  $it", Color.Transparent) }
    }
}

@Composable
fun DiffLine(text: String, color: Color) {
    Text(
        text, Modifier.fillMaxWidth().background(color),
        fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall
    )
}
