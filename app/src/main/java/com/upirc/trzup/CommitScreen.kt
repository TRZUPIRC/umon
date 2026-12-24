package com.upirc.trzup

import android.util.Base64
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Nama file beserta jenis perubahannya. */
@Composable
private fun draftLabel(path: String, doc: Doc): String = when {
    doc.deleted -> stringResource(R.string.deleted_file, path)
    doc.from.isNotEmpty() -> stringResource(R.string.renamed_file, doc.from, path)
    doc.blob.isNotEmpty() -> stringResource(
        if (doc.sha.isEmpty()) R.string.new_binary else R.string.changed_binary, path, (doc.blob.length * 3 / 4 + 1023) / 1024
    )
    doc.sha.isEmpty() -> stringResource(R.string.new_file, path)
    else -> path
}

@Composable
fun CommitScreen(repo: Repo, token: String, onRepo: (Repo) -> Unit, onPushed: () -> Unit, onBusy: (Boolean) -> Unit, onBack: () -> Unit,
    unkept: Set<String> = emptySet(), onBuildLog: (String) -> Unit = {}, aiBusy: Boolean = false, onOrder: (String) -> Unit = {}
) {
    val context = LocalContext.current.applicationContext
    val store = remember { Drafts(context) }
    var drafts by remember(repo) { mutableStateOf(store.list(repo)) }
    var skipped by remember { mutableStateOf(emptySet<String>()) }
    var message by remember { mutableStateOf("") }
    var note by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val conflictText = stringResource(R.string.conflict)
    val successText = stringResource(R.string.pushed)
    val chosen = drafts.filter { it.first !in skipped && it.first !in unkept }
    BackHandler { if (!busy) onBack() }
    val unmerged = remember(repo) { Unmerged() }
    var saving by remember { mutableStateOf(false) }
    var dropping by remember { mutableStateOf<Commit?>(null) }
    LaunchedEffect(busy, unmerged.writing) { onBusy(busy || unmerged.writing) }
    LaunchedEffect(unmerged) { if (repo.target.isNotEmpty()) unmerged.load(scope, repo, token) }
    val savedText = stringResource(R.string.done)
    val droppedText = stringResource(R.string.dropped)
    val nothingText = stringResource(R.string.nothing_to_merge)
    val resolvedText = stringResource(R.string.conflict_done)
    if (saving) ConfirmDialog(
        stringResource(R.string.save_confirm, repo.target), stringResource(R.string.save),
        onConfirm = {
            unmerged.act(scope, repo, token) { if (mergeToMain(repo, token)) savedText else nothingText }
        },
        onClose = { saving = false }
    )
    dropping?.let { commit ->
        ConfirmDialog(
            stringResource(R.string.drop_confirm, commit.message), stringResource(R.string.discard),
            onConfirm = {
                unmerged.act(scope, repo, token, after = onPushed) { droppedText.format(dropLastCommit(repo, token, commit.sha)) }
            },
            onClose = { dropping = null }
        )
    }
    var warning by remember { mutableStateOf<String?>(null) }
    var removing by remember { mutableStateOf<Int?>(null) }
    var clashes by remember(repo) { mutableStateOf(emptyList<String>()) }
    var viewing by remember { mutableStateOf<String?>(null) }
    var discarding by remember { mutableStateOf<Pair<String, Doc>?>(null) }
    discarding?.let { (path, doc) ->
        ConfirmDialog(
            stringResource(if (doc.opaque || doc.from.isNotEmpty()) R.string.cancel_change_confirm else R.string.discard_confirm, path),
            stringResource(R.string.discard),
            onConfirm = {
                if (doc.text != doc.base) History(context, repo, path).add(doc.text)
                store.remove(repo, path)
                drafts = store.list(repo)
                skipped = skipped - path
                viewing = null
            },
            onClose = { discarding = null }
        )
    }

    val ai = remember { AiStore(context) }
    var asking by remember { mutableStateOf(false) }
    val secretText = stringResource(R.string.suggest_secret)
    fun suggest() {
        val profile = ai.active()
        if (profile == null) {
            note = context.getString(R.string.suggest_no_ai)
            return
        }
        asking = true
        note = null
        val sending = chosen
        scope.launch {
            withContext(Dispatchers.IO) {
                runCatching {
                    val prompt = commitPrompt(sending)
                    check(findSecrets(prompt, savedSecrets(context)).isEmpty()) { secretText }
                    cleanMessage(ai.ask(profile, Prompt(prompt, low = true)))
                }
            }.onSuccess { if (it.isNotEmpty()) message = it }
                .onFailure { note = withHint(it.message) }
            asking = false
        }
    }

    fun push() {
        busy = true
        note = null
        clashes = emptyList()
        val sending = chosen
        scope.launch {
            withContext(Dispatchers.IO) {
                runCatching {
                    pushDrafts(repo, token, message.trim(), sending).also { conflicts ->
                        if (conflicts.isEmpty()) sending.forEach { (path, _) -> store.remove(repo, path) }
                    }
                }
            }.onSuccess { conflicts ->
                if (conflicts.isEmpty()) {
                    note = successText
                    drafts = store.list(repo)
                    onPushed()
                    if (repo.target.isNotEmpty()) unmerged.load(scope, repo, token)
                } else {
                    note = conflictText
                    clashes = conflicts
                }
            }.onFailure { note = withHint(it.message) }
            busy = false
        }
    }

    fun checkThenPush() {
        val saved = savedSecrets(context)
        val checked = chosen.map { (path, doc) ->
            // File yang diunggah (misalnya .env) juga diperiksa.
            val content = when {
                doc.deleted -> ""
                doc.blob.isNotEmpty() -> String(Base64.decode(doc.blob, Base64.DEFAULT), Charsets.ISO_8859_1)
                else -> doc.text
            }
            path to findSecrets(content, saved, doc.base)
        } +
            (context.getString(R.string.commit_message) to findSecrets(message, saved))
        val leaks = checked.filter { it.second.isNotEmpty() }
            .joinToString("\n") { "${it.first}: ${it.second.joinToString()}" }
        val removed = chosen.count { it.second.deleted }
        if (leaks.isNotEmpty()) warning = leaks else if (removed > 0) removing = removed else push()
    }
    removing?.let {
        ConfirmDialog(
            stringResource(R.string.delete_push, it, repo.branch), stringResource(R.string.push),
            onConfirm = { push() }, onClose = { removing = null }
        )
    }
    warning?.let {
        ConfirmDialog(
            stringResource(R.string.leak_push, it), stringResource(R.string.send_anyway),
            onConfirm = { push() }, onClose = { warning = null }
        )
    }

        LazyColumn(
            Modifier.fillMaxSize().imePadding().padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            item {
                GitTools(
                    repo, token, onRepo, onPushed,
                    canSwitch = !busy && !unmerged.writing, locked = aiBusy || unkept.isNotEmpty()
                ) {
                CommitLogButton(repo, token, enabled = !busy && !unmerged.writing) {
                    onPushed()
                    if (repo.target.isNotEmpty()) unmerged.load(scope, repo, token)
                }
                PullButton(repo, token, enabled = !busy && !unmerged.writing) {
                    onPushed()
                    if (repo.target.isNotEmpty()) unmerged.load(scope, repo, token)
                }
            IssueButton(repo, token, enabled = !busy && !unmerged.writing, onOrder = onOrder)
            SecretButton(repo, token, enabled = !busy && !unmerged.writing)
            BuildBar(repo, token, drafts.size, onBuildLog)
                }
            }
            if (repo.target.isNotEmpty()) item {
                UnmergedPanel(
                    unmerged, repo, token.isNotEmpty() && !busy,
                    onSave = { saving = true }, onDrop = { dropping = it },
                    onReload = { unmerged.load(scope, repo, token) }
                )
            }
            if (drafts.isEmpty()) item { EmptyState(stringResource(R.string.no_drafts)) }
            items(drafts, key = { it.first }) { (path, doc) ->
                Column {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(
                            checked = path !in skipped && path !in unkept, enabled = !busy && path !in unkept,
                            onCheckedChange = { skipped = if (it) skipped - path else skipped + path }
                        )
                        Text(
                            draftLabel(path, doc),
                            Modifier.weight(1f), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall
                        )
                    }
                    if (path in unkept) Text(
                        stringResource(R.string.not_kept), color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall
                    )
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                        if (!doc.opaque && doc.text != doc.base) TextButton(onClick = { viewing = if (viewing == path) null else path }) {
                            Text(stringResource(if (viewing == path) R.string.hide_diff else R.string.show_diff))
                        }
                        TextButton(enabled = !busy, onClick = { discarding = path to doc }) {
                            Text(stringResource(R.string.discard))
                        }
                    }
                    if (viewing == path && !doc.opaque) DiffView(Edit(doc.base.replace("\r\n", "\n"), doc.text.replace("\r\n", "\n")))
                }
            }
            if (drafts.isNotEmpty()) {
                item { CompactInput(stringResource(R.string.commit_message), message) { message = it } }
                item {
                    TextButton(enabled = !busy && !asking && chosen.isNotEmpty(), onClick = { suggest() }) {
                        Text(stringResource(R.string.suggest_message))
                    }
                    if (asking) LinearProgressIndicator(Modifier.fillMaxWidth())
                }
                item {
                    Button(
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy && token.isNotEmpty() && message.isNotBlank() && chosen.isNotEmpty(),
                        onClick = { checkThenPush() }
                    ) { Text(stringResource(R.string.push)) }
                }
            }
            if (token.isEmpty()) item { Text(stringResource(R.string.need_token)) }
            if (busy) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
            note?.let { item { Text(it) } }
            if (clashes.isNotEmpty()) item {
                ConflictPanel(repo, token, clashes, onResolved = {
                    clashes = clashes - it
                    drafts = store.list(repo)
                    if (clashes.isEmpty()) note = resolvedText
                })
            }
        }
}
