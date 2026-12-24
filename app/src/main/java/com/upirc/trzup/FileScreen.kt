@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)

package com.upirc.trzup

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val MAX_BYTES = 100_000
private const val VIEW_TEXT = 0
private const val VIEW_DIFF = 1
private const val VIEW_PREVIEW = 2

@Composable
private fun ViewButton(label: Int, selected: Boolean, onClick: () -> Unit) {
    if (selected) FilledTonalButton(onClick = onClick) { Text(stringResource(label)) }
    else TextButton(onClick = onClick) { Text(stringResource(label)) }
}

@Composable
fun FileScreen(
    repo: Repo, node: Node, token: String, initialOrder: String, onBack: () -> Unit,
    jump: Spot? = null, onJump: (Spot) -> Unit = {}
) {
    val context = LocalContext.current
    val drafts = remember { Drafts(context.applicationContext) }
    var doc by remember { mutableStateOf<Doc?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var attempt by remember { mutableIntStateOf(0) }
    var showAgent by remember { mutableStateOf(initialOrder.isNotEmpty()) }
    var discarding by remember { mutableStateOf(false) }
    var showHistory by remember { mutableStateOf(false) }
    var showGit by remember { mutableStateOf(false) }
    // Riwayat di GitHub memakai nama lama bila file baru diganti nama di draf.
    if (showGit) FileGitDialog(repo, token, doc?.from?.ifEmpty { null } ?: node.path, onClose = { showGit = false })
    // Ditentukan sekali saat file dimuat, agar mengetik tidak tiba-tiba pindah tampilan.
    var view by remember { mutableStateOf(VIEW_TEXT) }
    fun firstView(changed: Boolean) = if (isHtml(node.path)) VIEW_PREVIEW else if (changed) VIEW_DIFF else VIEW_TEXT
    val history = remember { History(context.applicationContext, repo, node.path) }
    val tooBig = node.size > MAX_BYTES
    var field by remember { mutableStateOf(TextFieldValue("")) }
    var target by remember { mutableStateOf(jump) }
    var looking by remember { mutableStateOf<String?>(null) }
    val focus = remember { FocusRequester() }
    val undo = remember { UndoStack() }
    var finding by remember { mutableStateOf(false) }
    var query by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()

    LaunchedEffect(attempt) {
        error = null
        val draft = drafts.load(repo, node.path)
        if (draft != null) {
            doc = draft
            view = firstView(draft.text != draft.base)
        } else if (!tooBig) {
            withContext(Dispatchers.IO) { runCatching { fetchBlob(repo, node.sha, token) } }
                .onSuccess {
                    doc = Doc(node.sha, it, it)
                    view = firstView(false)
                }
                .onFailure { error = it.message ?: "" }
        }
    }
    // Pindah ke baris definisi setelah isi file termuat.
    LaunchedEffect(target, doc != null) {
        val spot = target ?: return@LaunchedEffect
        val current = doc?.takeUnless { it.opaque } ?: return@LaunchedEffect
        showAgent = false
        showHistory = false
        view = VIEW_TEXT
        delay(150)
        runCatching { focus.requestFocus() }
        delay(100)
        var start = 0
        repeat(spot.line - 1) { start = current.text.indexOf('\n', start).let { if (it < 0) start else it + 1 } }
        val end = current.text.indexOf('\n', start).let { if (it < 0) current.text.length else it }
        val at = current.text.indexOf(spot.name, start).takeIf { it in start until end }
        field = TextFieldValue(current.text, if (at == null) TextRange(start) else TextRange(at, at + spot.name.length))
        target = null
    }
    looking?.let { name ->
        DefinitionDialog(
            repo, token, name, node.path, doc?.text.orEmpty(),
            onPick = {
                looking = null
                if (it.path == node.path) target = it else onJump(it)
            },
            onClose = { looking = null }
        )
    }
    LaunchedEffect(doc) {
        delay(500)
        doc?.let { drafts.save(repo, node.path, it) }
    }
    DisposableEffect(Unit) {
        onDispose { doc?.let { drafts.save(repo, node.path, it) } }
    }
    BackHandler { onBack() }
    if (discarding) ConfirmDialog(
        stringResource(
            if (doc?.opaque == true || doc?.from?.isNotEmpty() == true) R.string.cancel_change_confirm else R.string.discard_confirm, node.path
        ),
        stringResource(R.string.discard),
        onConfirm = {
            doc?.let {
                if (it.text != it.base) history.add(it.text)
                drafts.remove(repo, node.path)
                doc = null
                // File baru atau hasil rename tidak ada lagi setelah drafnya dibuang.
                if (it.sha.isEmpty() || it.from.isNotEmpty()) onBack() else attempt++
            }
        },
        onClose = { discarding = false }
    )

    Scaffold(topBar = {
        TrzTopBar(
            title = { Text(node.path.substringAfterLast('/'), maxLines = 1, style = MaterialTheme.typography.titleMedium) },
            navigationIcon = {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.back))
                }
            },
            actions = {
                val current = doc
                if (token.isNotEmpty()) TextButton(onClick = { showGit = true }) { Text("Git") }
                if (current != null && !current.opaque && '\u0000' !in current.base && '\uFFFD' !in current.base) {
                    IconButton(onClick = { showAgent = false; showHistory = true }) {
                        Icon(Icons.Filled.Refresh, stringResource(R.string.history))
                    }
                    TextButton(onClick = { showHistory = false; showAgent = true }) { Text(stringResource(R.string.agent)) }
                }
                if (current != null && (current.opaque || current.from.isNotEmpty() || current.text != current.base || current.sha != node.sha)) {
                    TextButton(onClick = { discarding = true }) { Text(stringResource(R.string.discard)) }
                }
            }
        )
    }) { inner ->
        Column(Modifier.fillMaxSize().padding(inner).consumeWindowInsets(inner).imePadding()) {
            val current = doc
            val message = error
            if (message != null) {
                Text(stringResource(R.string.failed, withHint(message)), Modifier.padding(16.dp))
                TextButton(onClick = { attempt++ }) { Text(stringResource(R.string.retry)) }
            } else if (current == null) {
                if (tooBig) Text(stringResource(R.string.too_big), Modifier.padding(16.dp))
                else LinearProgressIndicator(Modifier.fillMaxWidth())
            } else if (current.opaque) {
                Text(stringResource(if (current.deleted) R.string.marked_deleted else R.string.draft_not_text), Modifier.padding(16.dp))
            } else if ('\u0000' in current.base || '\uFFFD' in current.base) {
                Text(stringResource(R.string.binary), Modifier.padding(16.dp))
            } else if (showHistory) {
                HistoryPanel(history, onRestore = {
                    history.add(current.text)
                    undo.record(TextFieldValue(current.text), it)
                    doc = current.copy(text = it)
                    showHistory = false
                }, onClose = { showHistory = false })
            } else if (showAgent) {
                AgentPanel(repo, node.path, current.text, initialOrder, onKeep = {
                    history.add(current.text)
                    undo.record(TextFieldValue(current.text), it)
                    doc = current.copy(text = it)
                    view = firstView(true)
                    showAgent = false
                }, onClose = { showAgent = false })
            } else {
                if (current.sha != node.sha) Text(stringResource(R.string.outdated), Modifier.padding(12.dp), color = MaterialTheme.colorScheme.error)
                else if (current.text != current.base) Text(stringResource(R.string.draft), Modifier.padding(12.dp), color = MaterialTheme.colorScheme.primary)
                val changed = current.text != current.base
                val shown = if (view == VIEW_DIFF && !changed) VIEW_TEXT else view
                if (changed || isHtml(node.path)) Row {
                    if (isHtml(node.path)) ViewButton(R.string.preview, shown == VIEW_PREVIEW) { view = VIEW_PREVIEW }
                    if (changed) ViewButton(R.string.show_diff, shown == VIEW_DIFF) { view = VIEW_DIFF }
                    ViewButton(R.string.edit_text, shown == VIEW_TEXT) { view = VIEW_TEXT }
                }
                if (shown == VIEW_PREVIEW) HtmlPreview(current.text, node.path)
                else if (shown == VIEW_DIFF) HighlightView(current.base, current.text)
                else {
                val value = if (field.text == current.text) field else field.copy(text = current.text)
                val word = wordAt(value.text, value.selection.min)
                fun show(next: TextFieldValue) {
                    field = next
                    if (next.text != current.text) doc = current.copy(text = next.text)
                }
                fun edit(next: TextFieldValue) {
                    undo.record(value, next.text)
                    show(next)
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    TextButton(enabled = undo.canUndo, onClick = { show(undo.undo(value)) }) { Text(stringResource(R.string.editor_undo)) }
                    TextButton(enabled = undo.canRedo, onClick = { show(undo.redo(value)) }) { Text(stringResource(R.string.redo)) }
                    TextButton(onClick = { finding = !finding }) { Text(stringResource(R.string.find)) }
                    if (word.isNotEmpty()) TextButton(onClick = { looking = word }, modifier = Modifier.weight(1f)) {
                        Text(stringResource(R.string.definition_of, word), maxLines = 1)
                    }
                }
                if (finding) FindBar(value, query, onQuery = { query = it }, onSelect = { range ->
                    // Editor hanya menggulir ke kursor saat fokus.
                    scope.launch {
                        runCatching { focus.requestFocus() }
                        delay(100)
                        field = TextFieldValue(doc?.text.orEmpty(), range)
                    }
                }, onClose = { finding = false })
                BasicTextField(
                    value = value,
                    onValueChange = { edit(it) },
                    modifier = Modifier.weight(1f).fillMaxWidth().focusRequester(focus).padding(horizontal = 12.dp),
                    textStyle = MaterialTheme.typography.bodySmall.copy(
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurface
                    ),
                    cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false)
                )
                SymbolBar(value, node.path) { edit(it) }
                }
            }
        }
    }
}
