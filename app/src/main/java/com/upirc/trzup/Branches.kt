package com.upirc.trzup

import java.net.URLEncoder
import org.json.JSONArray
import org.json.JSONObject
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val ACCEPT = "application/vnd.github+json"
private const val MAX_PAGES = 5

/** Semua cabang repositori, paling banyak 500. */
fun listBranches(repo: Repo, token: String): List<String> {
    val names = mutableListOf<String>()
    for (page in 1..MAX_PAGES) {
        val array = JSONArray(request("${repo.name}/branches?per_page=100&page=$page", ACCEPT, token))
        repeat(array.length()) { names.add(array.getJSONObject(it).getString("name")) }
        if (array.length() < 100) break
    }
    return names
}

/** Buat cabang [name] dari ujung cabang aktif. */
fun createBranch(repo: Repo, token: String, name: String) {
    val from = repo.branch.split("/").joinToString("/") { URLEncoder.encode(it, "UTF-8") }
    val head = JSONObject(request("${repo.name}/git/ref/heads/$from", ACCEPT, token))
        .getJSONObject("object").getString("sha")
    request("${repo.name}/git/refs", ACCEPT, token, "POST", JSONObject().put("ref", "refs/heads/$name").put("sha", head))
}

/** Pindah cabang. Masuk cabang aman berarti cabang asal menjadi tujuan gabung. */
fun switched(repo: Repo, name: String) = repo.copy(
    branch = name,
    target = if (name == SAFE_BRANCH) repo.target.ifEmpty { repo.branch } else ""
)

/** Aturan nama ref Git yang umum dilanggar; sisanya ditolak GitHub. */
private fun validBranch(name: String) = name.isNotEmpty() &&
    name.none { it.isWhitespace() || it.isISOControl() || it in "~^:?*[\\" } &&
    ".." !in name && "@{" !in name && "//" !in name && name != "@" &&
    !name.startsWith("-") && !name.startsWith("/") && !name.endsWith("/") && !name.endsWith(".") &&
    name.split("/").none { it.startsWith(".") || it.endsWith(".lock") }

/** [locked] true selama AI bekerja atau ada perubahan yang belum di-Keep. */
@Composable
fun BranchButton(repo: Repo, token: String, enabled: Boolean, locked: Boolean, onRepo: (Repo) -> Unit) {
    var open by remember(repo) { mutableStateOf(false) }
    OutlinedButton(enabled = enabled && !locked, onClick = { open = true }) {
        Text(stringResource(R.string.branches))
    }
    if (locked) Text(stringResource(R.string.branch_locked), style = MaterialTheme.typography.bodySmall)
    if (open) BranchDialog(repo, token, onPick = { open = false; onRepo(switched(repo, it)) }, onClose = { open = false })
}

@Composable
private fun BranchDialog(repo: Repo, token: String, onPick: (String) -> Unit, onClose: () -> Unit) {
    val scope = rememberCoroutineScope()
    var names by remember { mutableStateOf<List<String>?>(null) }
    var name by remember { mutableStateOf("") }
    var note by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val invalid = stringResource(R.string.branch_invalid)
    val exists = stringResource(R.string.branch_exists)

    LaunchedEffect(Unit) {
        withContext(Dispatchers.IO) { runCatching { listBranches(repo, token) } }
            .onSuccess { names = it }
            .onFailure { names = emptyList(); note = withHint(it.message) }
    }

    fun create() {
        val wanted = name.trim()
        if (!validBranch(wanted)) {
            note = invalid
            return
        }
        busy = true
        note = null
        scope.launch {
            withContext(Dispatchers.IO) { runCatching { createBranch(repo, token, wanted) } }
                .onSuccess { onPick(wanted) }
                .onFailure {
                    note = if (it.message == "HTTP 422") exists else withHint(it.message)
                }
            busy = false
        }
    }

    TrzDialog(
        onDismissRequest = { if (!busy) onClose() },
        title = { Text(stringResource(R.string.branches)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(stringResource(R.string.branch_hint), style = MaterialTheme.typography.bodySmall)
                if (names == null || busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                LazyColumn(Modifier.weight(1f, fill = false).heightIn(max = 260.dp)) {
                    items(names.orEmpty()) { branch ->
                        val current = branch == repo.branch
                        Text(
                            if (current) stringResource(R.string.branch_current, branch) else branch,
                            Modifier.fillMaxWidth().clickable(enabled = !busy && !current) { onPick(branch) }
                                .padding(vertical = 6.dp),
                            color = if (current) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
                CompactInput(stringResource(R.string.branch_new, repo.branch), name) { name = it }
                note?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            TextButton(enabled = !busy && name.isNotBlank(), onClick = { create() }) {
                Text(stringResource(R.string.branch_create))
            }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onClose) { Text(stringResource(R.string.cancel)) } }
    )
}
