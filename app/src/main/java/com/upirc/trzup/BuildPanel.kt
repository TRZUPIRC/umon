package com.upirc.trzup

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.core.content.ContextCompat
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun BuildBar(repo: Repo, token: String, drafts: Int, onLog: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    OutlinedButton(enabled = token.isNotEmpty(), onClick = { open = true }) {
        Text(stringResource(R.string.build_apk))
    }
    if (open) BuildDialog(repo, token, drafts, onLog, onClose = { open = false })
}

@Composable
private fun BuildDialog(repo: Repo, token: String, drafts: Int, onLog: (String) -> Unit, onClose: () -> Unit) {
    val scope = rememberCoroutineScope()
    val browser = LocalUriHandler.current
    var run by remember { mutableStateOf<Run?>(null) }
    var loading by remember { mutableStateOf(true) }
    var starting by remember { mutableStateOf(false) }
    var confirming by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<String?>(null) }
    // Id run sebelum tombol ditekan; run baru belum muncul selama id masih sama.
    var after by remember { mutableStateOf<Long?>(null) }
    var attempt by remember { mutableIntStateOf(0) }
    val notAndroid = stringResource(R.string.build_not_android)
    val context = LocalContext.current.applicationContext
    var downloading by remember { mutableStateOf(false) }
    val noApk = stringResource(R.string.apk_missing)

    fun install(id: Long) {
        downloading = true
        failure = null
        scope.launch {
            withContext(Dispatchers.IO) { runCatching { downloadApk(context, repo, token, id, noApk) } }
                .mapCatching { installApk(context, it) }
                .onFailure { failure = withHint(it.message) }
            downloading = false
        }
    }

    // Status dicek tiap 10 detik selama dialog terbuka, paling lama sekitar 35 menit.
    LaunchedEffect(attempt) {
        loading = true
        for (round in 1..210) {
            val result = withContext(Dispatchers.IO) { runCatching { latestRun(repo, token) } }
            loading = false
            result.onFailure { failure = withHint(it.message) }
            if (result.isFailure) break
            run = result.getOrNull()
            val waiting = after != null && (run?.id ?: 0L) == after
            if (!waiting) after = null
            if (!waiting && run?.done != false) break
            delay(10_000)
        }
    }

    // Build yang sedang berjalan juga dipantau, misalnya setelah aplikasi dibuka ulang.
    LaunchedEffect(run?.id, run?.done) {
        if (run?.done == false) watchBuild(context, repo, 0)
    }

    val noLog = stringResource(R.string.log_missing)

    fun fix(id: Long) {
        downloading = true
        failure = null
        scope.launch {
            withContext(Dispatchers.IO) { runCatching { fetchBuildLog(repo, token, id, noLog) } }
                .onSuccess { onLog(it) }
                .onFailure { failure = withHint(it.message) }
            downloading = false
        }
    }

    fun start() {
        starting = true
        failure = null
        scope.launch {
            withContext(Dispatchers.IO) { runCatching { startBuild(repo, token, notAndroid) } }
                .onSuccess {
                    watchBuild(context, repo, it)
                    after = it
                    attempt++
                }
                .onFailure { failure = withHint(it.message) }
            starting = false
        }
    }
    // Build tetap dijalankan walau izin ditolak, hanya tanpa notifikasi.
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { start() }

    if (confirming) ConfirmDialog(
        stringResource(R.string.build_confirm, repo.name, repo.branch) +
            if (drafts > 0) "\n\n" + stringResource(R.string.build_drafts, drafts) else "",
        stringResource(R.string.build_start),
        onConfirm = {
            if (Build.VERSION.SDK_INT >= 33 &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
            ) permission.launch(Manifest.permission.POST_NOTIFICATIONS)
            else start()
        },
        onClose = { confirming = false }
    )

    val busy = starting || after != null || run?.done == false
    TrzDialog(
        onDismissRequest = { if (!starting && !downloading) onClose() },
        title = { Text(stringResource(R.string.build_apk)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (loading || busy || downloading) LinearProgressIndicator(Modifier.fillMaxWidth())
                val current = run
                when {
                    starting || after != null -> Text(stringResource(R.string.build_waiting))
                    current == null -> if (!loading && failure == null) Text(stringResource(R.string.build_none))
                    else -> Text(
                        stringResource(
                            when {
                                current.status == "in_progress" -> R.string.build_running
                                !current.done -> R.string.build_queued
                                current.conclusion == "success" -> R.string.build_success
                                current.conclusion == "cancelled" -> R.string.build_cancelled
                                else -> R.string.build_failed
                            },
                            current.number
                        )
                    )
                }
                if (!busy && current?.conclusion == "success") Button(enabled = !downloading, onClick = { install(current.id) }) {
                    Text(stringResource(R.string.apk_install))
                }
                if (!busy && current?.conclusion == "failure") Button(enabled = !downloading, onClick = { fix(current.id) }) {
                    Text(stringResource(R.string.log_fix))
                }
                if (current != null) TextButton(onClick = { runCatching { browser.openUri(current.url) } }) {
                    Text(stringResource(R.string.build_open))
                }
                failure?.let {
                    Text(stringResource(R.string.failed, it), color = MaterialTheme.colorScheme.error)
                    Text(stringResource(R.string.build_denied))
                }
            }
        },
        confirmButton = {
            TextButton(enabled = !loading && !busy && !downloading, onClick = { confirming = true }) { Text(stringResource(R.string.build_start)) }
        },
        dismissButton = {
            Row {
                TextButton(enabled = !starting && !downloading, onClick = { failure = null; attempt++ }) { Text(stringResource(R.string.build_refresh)) }
                TextButton(enabled = !starting && !downloading, onClick = onClose) { Text(stringResource(R.string.build_close)) }
            }
        }
    )
}
