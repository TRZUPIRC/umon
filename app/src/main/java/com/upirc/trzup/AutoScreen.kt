@file:OptIn(ExperimentalMaterial3Api::class)

package com.upirc.trzup

import android.content.Context
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext


private data class Fix(
    val path: String, val doc: Doc? = null, val proposal: Proposal? = null,
    val skip: Int? = null, val error: String? = null, val kept: Boolean? = null
)

private fun propose(
    context: Context, repo: Repo, token: String, node: Node, order: String,
    store: AiStore, profile: Profile, saved: List<String>
): Fix {
    val path = node.path
    val drafts = Drafts(context)
    val draft = drafts.load(repo, path)
    if (draft?.opaque == true || (draft == null && drafts.movedAway(repo, path))) return Fix(path, skip = R.string.auto_pending)
    val doc = draft ?: run {
        if (node.size > 100_000) return Fix(path, skip = R.string.too_big)
        val text = fetchBlob(repo, node.sha, token)
        Doc(node.sha, text, text)
    }
    if ('\u0000' in doc.base || '\uFFFD' in doc.base) return Fix(path, skip = R.string.binary)
    if (doc.text.length > AI_ONE_FILE) return Fix(path, skip = R.string.agent_too_big)
    val related = CodeIndex(context, repo).search(order, 3000).filter { it.path != path }
    val prompt = projectRules(context, repo) + buildPrompt(path, doc.text.replace("\r\n", "\n"), order, related)
    if (findSecrets(prompt, saved).isNotEmpty()) return Fix(path, skip = R.string.auto_secret)
    val proposal = parseProposal(store.ask(profile, prompt), doc.text) ?: return Fix(path, skip = R.string.mismatch)
    return Fix(path, doc, proposal)
}

/** Semua file error diproses berurutan; hasilnya tetap menunggu Keep/Discard. */
@Composable
fun AutoScreen(
    repo: Repo, token: String, nodes: List<Node>, log: String,
    onCommit: () -> Unit, onBack: () -> Unit
) {
    val context = LocalContext.current.applicationContext
    val store = remember { AiStore(context) }
    val profile = remember { store.active() }
    val targets = remember(log, nodes) { findErrors(log, nodes).toList() }
    val fixes = remember { mutableStateListOf<Fix>() }
    var busy by remember { mutableStateOf(false) }
    var stopped by remember { mutableStateOf(false) }
    var current by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    BackHandler { onBack() }

    fun start(active: Profile) {
        busy = true
        fixes.clear()
        stopped = false
        scope.launch {
            val saved = withContext(Dispatchers.IO) { savedSecrets(context) }
            for ((path, messages) in targets.take(AI_FILES)) {
                current = path
                val node = nodes.first { it.path == path }
                val done = withContext(Dispatchers.IO) {
                    runCatching { propose(context, repo, token, node, fixOrder(messages), store, active, saved) }
                }
                fixes.add(done.getOrElse { Fix(path, error = withHint(it.message)) })
                val failure = done.exceptionOrNull()
                // Gagal berarti berhenti; file berikutnya tidak diproses.
                if (failure != null || done.getOrNull()?.skip == R.string.mismatch) {
                    stopped = true
                    break
                }
            }
            busy = false
        }
    }

    Scaffold(topBar = {
        TrzTopBar(title = { Text(stringResource(R.string.auto_title)) }, navigationIcon = {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.back))
            }
        })
    }) { inner ->
        LazyColumn(
            Modifier.fillMaxSize().padding(inner).padding(horizontal = 12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            item { Text(stringResource(R.string.auto_hint, targets.size, AI_FILES)) }
            if (profile == null) item { Text(stringResource(R.string.no_model)) }
            item {
                Button(
                    enabled = !busy && profile != null && targets.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { profile?.let { start(it) } }
                ) { Text(stringResource(R.string.auto_start)) }
            }
            items(fixes.size) { index ->
                val fix = fixes[index]
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    HorizontalDivider()
                    Text(fix.path, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.primary)
                    fix.skip?.let { Text(stringResource(it)) }
                    fix.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                    val doc = fix.doc
                    val proposal = fix.proposal
                    if (doc != null && proposal != null) {
                        if (fix.kept == null) {
                            proposal.edits.forEach { DiffView(it) }
                            CheckNote(fix.path, doc.text, proposal.result)
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(onClick = {
                                    History(context, repo, fix.path).add(doc.text)
                                    Drafts(context).save(repo, fix.path, doc.copy(text = proposal.result))
                                    fixes[index] = fix.copy(kept = true)
                                }) { Text(stringResource(R.string.keep)) }
                                OutlinedButton(onClick = { fixes[index] = fix.copy(kept = false) }) {
                                    Text(stringResource(R.string.reject))
                                }
                            }
                        } else {
                            Text(stringResource(if (fix.kept) R.string.auto_kept else R.string.auto_rejected))
                        }
                    }
                }
            }
            if (stopped) item { Text(stringResource(R.string.auto_stopped)) }
            if (busy) item {
                Text(current, style = MaterialTheme.typography.bodySmall)
                LinearProgressIndicator(Modifier.fillMaxWidth())
            }
            if (!busy && fixes.any { it.kept == true }) item {
                Button(modifier = Modifier.fillMaxWidth(), onClick = onCommit) {
                    Text(stringResource(R.string.auto_commit))
                }
            }
        }
    }
}
