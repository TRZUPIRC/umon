package com.upirc.trzup

import android.util.Base64
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * Commit pertama berupa README.md. Git Data API menolak repositori kosong, jadi dipakai Contents API.
 * Mengembalikan repo dengan cabang bawaan GitHub, tempat commit itu dibuat.
 */
fun initRepo(repo: Repo, token: String): Repo {
    val json = "application/vnd.github+json"
    val content = "# ${repo.name.substringAfter('/')}\n"
    val body = JSONObject()
        .put("message", "Commit pertama")
        .put("content", Base64.encodeToString(content.toByteArray(), Base64.NO_WRAP))
    request("${repo.name}/contents/README.md", json, token, "PUT", body)
    // Commit sudah jadi; bila info repo gagal dibaca, pakai cabang yang tersimpan.
    val branch = runCatching { JSONObject(request(repo.name, json, token)).getString("default_branch") }
        .getOrDefault(repo.branch)
    return repo.copy(branch = branch, target = "")
}

@Composable
fun InitRepoButton(repo: Repo, token: String, onDone: (Repo) -> Unit) {
    val scope = rememberCoroutineScope()
    var confirming by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<String?>(null) }

    if (confirming) ConfirmDialog(
        stringResource(R.string.init_confirm, repo.name), stringResource(R.string.init_repo),
        onConfirm = {
            busy = true
            failure = null
            scope.launch {
                withContext(Dispatchers.IO) { runCatching { initRepo(repo, token) } }
                    .onSuccess { onDone(it) }
                    .onFailure { failure = withHint(it.message) }
                busy = false
            }
        },
        onClose = { confirming = false }
    )

    Button(enabled = !busy && token.isNotEmpty(), onClick = { confirming = true }, modifier = Modifier.padding(horizontal = 16.dp)) {
        Text(stringResource(R.string.init_repo))
    }
    if (token.isEmpty()) Text(stringResource(R.string.need_token), Modifier.padding(16.dp))
    failure?.let { Text(stringResource(R.string.failed, it), Modifier.padding(16.dp)) }
}
