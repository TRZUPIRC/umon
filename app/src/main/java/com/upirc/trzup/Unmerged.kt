package com.upirc.trzup

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Keadaannya dipegang CommitScreen agar tidak hilang saat daftar digulir. */
class Unmerged {
    var commits by mutableStateOf<List<Commit>?>(null)
    var note by mutableStateOf<String?>(null)
    var busy by mutableStateOf(false)
    /** true hanya saat mengubah GitHub, bukan saat memuat daftar. */
    var writing by mutableStateOf(false)

    fun load(scope: CoroutineScope, repo: Repo, token: String) = act(scope, repo, token, write = false) { null }

    /** Jalankan [work], lalu muat ulang daftar. */
    fun act(scope: CoroutineScope, repo: Repo, token: String, after: () -> Unit = {}, write: Boolean = true, work: () -> String?) {
        busy = true
        writing = write
        note = null
        scope.launch {
            withContext(Dispatchers.IO) { runCatching(work) }
                .onSuccess { note = it; after() }
                .onFailure { note = withHint(it.message) }
            withContext(Dispatchers.IO) { runCatching { unmergedCommits(repo, token) } }
                .onSuccess { commits = it }
                .onFailure { commits = null; note = withHint(it.message) }
            busy = false
            writing = false
        }
    }
}

@Composable
fun UnmergedPanel(state: Unmerged, repo: Repo, canWrite: Boolean, onSave: () -> Unit, onDrop: (Commit) -> Unit, onReload: () -> Unit) {
    val commits = state.commits
    Column(Modifier.fillMaxWidth()) {
        Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.unmerged_title, repo.target), style = MaterialTheme.typography.titleMedium)
            TextButton(enabled = !state.busy, onClick = onReload) { Text(stringResource(R.string.reload)) }
        }
        if (state.busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        if (commits != null && commits.isEmpty()) Text(stringResource(R.string.nothing_to_merge))
        commits?.forEach {
            Text("${it.sha.take(7)}  ${it.message}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
        }
        if (!commits.isNullOrEmpty()) {
            Button(enabled = canWrite && !state.busy, modifier = Modifier.fillMaxWidth(), onClick = onSave) {
                Text(stringResource(R.string.save_all, repo.target))
            }
            OutlinedButton(
                enabled = canWrite && !state.busy && !commits.first().isMerge,
                modifier = Modifier.fillMaxWidth(), onClick = { onDrop(commits.first()) }
            ) { Text(stringResource(R.string.drop_last)) }
        }
        state.note?.let { Text(it) }
    }
}
