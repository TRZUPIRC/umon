package com.upirc.trzup

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun PagesBar(repo: Repo, token: String, nodes: List<Node>) {
    var open by remember { mutableStateOf(false) }
    OutlinedButton(
        onClick = { open = true }
    ) { Text(stringResource(R.string.pages)) }
    if (open) PagesDialog(repo, token, pagesPath(nodes), onClose = { open = false })
}

@Composable
private fun PagesDialog(repo: Repo, token: String, path: String?, onClose: () -> Unit) {
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    val browser = LocalUriHandler.current
    var result by remember { mutableStateOf<Result<Site?>?>(null) }
    var attempt by remember { mutableIntStateOf(0) }
    var confirming by remember { mutableStateOf(false) }
    var disabling by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<String?>(null) }

    // Selama masih dibangun, status dicek ulang tiap 10 detik (paling lama sekitar 5 menit).
    LaunchedEffect(attempt) {
        result = null
        for (round in 1..30) {
            val next = withContext(Dispatchers.IO) { runCatching { fetchSite(repo, token) } }
            result = next
            val status = next.getOrNull()?.status
            if (status != "" && status != "queued" && status != "building") break
            delay(10_000)
        }
    }

    if (confirming && path != null) ConfirmDialog(
        stringResource(R.string.pages_confirm, repo.name, repo.mainBranch, path),
        stringResource(R.string.pages_publish),
        onConfirm = {
            busy = true
            failure = null
            scope.launch {
                withContext(Dispatchers.IO) { runCatching { enablePages(repo, token, path) } }
                    .onSuccess { attempt++ }
                    .onFailure { failure = it.message }
                busy = false
            }
        },
        onClose = { confirming = false }
    )

    if (disabling) ConfirmDialog(
        stringResource(R.string.pages_disable_confirm, repo.name),
        stringResource(R.string.pages_disable),
        onConfirm = {
            busy = true
            failure = null
            scope.launch {
                withContext(Dispatchers.IO) { runCatching { disablePages(repo, token) } }
                    .onSuccess { attempt++ }
                    .onFailure { failure = it.message }
                busy = false
            }
        },
        onClose = { disabling = false }
    )

    val current = result
    val site = current?.getOrNull()
    TrzDialog(
        onDismissRequest = { if (!busy) onClose() },
        title = { Text(stringResource(R.string.pages)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (current == null || busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                current?.exceptionOrNull()?.let { Text(stringResource(R.string.failed, withHint(it.message))) }
                if (current != null && current.isSuccess && site == null) {
                    Text(stringResource(if (path == null) R.string.pages_no_index else R.string.pages_off))
                }
                if (site != null) {
                    Text(
                        stringResource(
                            when (site.status) {
                                "built" -> R.string.pages_built
                                "errored" -> R.string.pages_errored
                                else -> R.string.pages_building
                            }
                        )
                    )
                    SelectionContainer { Text(site.url, color = MaterialTheme.colorScheme.primary) }
                    Text(stringResource(R.string.pages_source, site.branch, site.path), style = MaterialTheme.typography.bodySmall)
                    if (site.error.isNotEmpty()) Text(site.error, color = MaterialTheme.colorScheme.error)
                    Row {
                        TextButton(onClick = { runCatching { browser.openUri(site.url) } }) { Text(stringResource(R.string.pages_open)) }
                        TextButton(onClick = { clipboard.setText(AnnotatedString(site.url)) }) { Text(stringResource(R.string.pages_copy)) }
                    }
                    TextButton(enabled = !busy, onClick = { disabling = true }) {
                        Text(stringResource(R.string.pages_disable), color = MaterialTheme.colorScheme.error)
                    }
                }
                failure?.let {
                    Text(stringResource(R.string.failed, it), color = MaterialTheme.colorScheme.error)
                    Text(stringResource(R.string.pages_denied))
                }
            }
        },
        confirmButton = {
            if (current != null && current.isSuccess && site == null && path != null) {
                TextButton(enabled = !busy, onClick = { confirming = true }) { Text(stringResource(R.string.pages_publish)) }
            } else {
                TextButton(enabled = current != null && !busy, onClick = { attempt++ }) { Text(stringResource(R.string.pages_refresh)) }
            }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onClose) { Text(stringResource(R.string.pages_close)) } }
    )
}
