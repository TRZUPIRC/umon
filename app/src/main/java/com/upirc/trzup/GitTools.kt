package com.upirc.trzup

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun GitTools(
    repo: Repo, token: String, onRepo: (Repo) -> Unit, onChanged: () -> Unit,
    canSwitch: Boolean = true, locked: Boolean = false, extra: @Composable () -> Unit = {}) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var confirm by remember { mutableStateOf("") }
    var note by remember { mutableStateOf<String?>(null) }
    val done = stringResource(R.string.done)

    fun <T> run(work: () -> T, success: (T) -> Unit) {
        busy = true
        note = null
        confirm = ""
        scope.launch {
            withContext(Dispatchers.IO) { runCatching(work) }
                .onSuccess(success)
                .onFailure { note = withHint(it.message) }
            busy = false
        }
    }
    val enabled = !busy && token.isNotEmpty()

    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Text(stringResource(R.string.current_branch, repo.branch))
        ButtonRow {
        BranchButton(repo, token, enabled && canSwitch, locked, onRepo)
        extra()
        if (repo.target.isEmpty()) {
            OutlinedButton(enabled = enabled, onClick = {
                run({
                    val safe = startSafeBranch(repo, token)
                    val drafts = Drafts(context)
                    drafts.list(repo).forEach { (path, doc) ->
                        drafts.save(safe, path, doc)
                        drafts.remove(repo, path)
                    }
                    safe
                }) { onRepo(it) }
            }) { Text(stringResource(R.string.safe_start)) }
            OutlinedButton(enabled = enabled, onClick = {
                if (confirm != "undo") confirm = "undo"
                else run({ undoLastCommit(repo, token) }) {
                    note = done
                    onChanged()
                }
            }) { Text(stringResource(if (confirm == "undo") R.string.sure else R.string.undo_commit, repo.branch)) }
        }
        }
        note?.let { Text(it) }
    }
}
