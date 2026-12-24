@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)

package com.upirc.trzup

import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.height
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.Menu
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.foundation.layout.size
import androidx.compose.ui.Alignment
import kotlinx.coroutines.CoroutineScope
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.platform.LocalContext
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private const val TAB_CHAT = 0
private const val TAB_FILES = 1
private const val TAB_CHANGES = 2

@Composable
fun TreeScreen(
    repo: Repo, token: String, chat: RepoChat, scope: CoroutineScope,
    onRepo: (Repo) -> Unit, onBusy: (Boolean) -> Unit, onMenu: () -> Unit
) {
    var result by remember { mutableStateOf<Result<Tree>?>(null) }
    val context = LocalContext.current.applicationContext
    var tab by rememberSaveable { mutableIntStateOf(TAB_CHAT) }
    var pushing by remember { mutableStateOf(false) }
    var previewing by rememberSaveable { mutableStateOf(false) }
    var dir by rememberSaveable { mutableStateOf("") }
    var attempt by remember { mutableIntStateOf(0) }
    LaunchedEffect(attempt, repo.name, repo.branch, token) {
        result = null
        result = withContext(Dispatchers.IO) { runCatching { fetchTree(repo, token) } }
    }
    var openPath by rememberSaveable { mutableStateOf<String?>(null) }
    var openOrder by rememberSaveable { mutableStateOf("") }
    var jump by remember { mutableStateOf<Spot?>(null) }
    var showLog by rememberSaveable { mutableStateOf(false) }
    var log by remember { mutableStateOf("") }
    var version by remember { mutableIntStateOf(0) }
    var drafts by remember(repo) { mutableStateOf(emptyList<Pair<String, Doc>>()) }
    // Dimuat ulang tiap pindah tab, buka/tutup file, upload, rename, atau hapus.
    LaunchedEffect(repo, tab, openPath, version, result, chat.busy) {
        drafts = withContext(Dispatchers.IO) { Drafts(context).list(repo) }
    }
    val shown = remember(result, drafts) { draftedNodes(result?.getOrNull()?.nodes.orEmpty(), drafts) }
    val file = shown.find { it.path == openPath }
        // File yang ditandai hapus masih bisa dibuka dari Log atau Cari.
        ?: result?.getOrNull()?.nodes?.find { node -> node.path == openPath && drafts.none { it.second.from == node.path } }
    fun closeFile() {
        openPath = null
        openOrder = ""
        jump = null
    }
    var showIndex by rememberSaveable { mutableStateOf(false) }
    var query by rememberSaveable { mutableStateOf("") }
    var showAuto by remember { mutableStateOf(false) }
    fun up() {
        when {
            pushing -> Unit
            previewing -> previewing = false
            tab == TAB_FILES && dir.isNotEmpty() -> dir = dir.substringBeforeLast('/', "")
            tab != TAB_CHAT -> tab = TAB_CHAT
        }
    }
    // Di tab Chat, tombol kembali keluar dari aplikasi seperti biasa.
    BackHandler(enabled = pushing || previewing || tab != TAB_CHAT) { up() }
    val current = result
    val tree = current?.getOrNull()
    val assets = remember(repo, token, tree) { PreviewAssets(context, repo, token, tree?.nodes.orEmpty()) }
    CompositionLocalProvider(LocalPreviewAssets provides assets) {
    Box(Modifier.fillMaxSize()) {
    when {
    showIndex -> IndexScreen(repo, token, query, onQuery = { query = it }, onOpen = { openPath = it }, onBack = { showIndex = false })
    showAuto -> AutoScreen(
        repo, token, tree?.nodes.orEmpty(), log,
        onCommit = { showAuto = false; showLog = false; tab = TAB_CHANGES },
        onBack = { showAuto = false }
    )
    showLog -> LogScreen(
        tree?.nodes.orEmpty(), log, onLog = { log = it },
        onFix = { path, order -> openOrder = order; openPath = path },
        onAuto = { showAuto = true },
        onBack = { showLog = false }
    )
    else -> Scaffold(bottomBar = {
        if (chat.tasksOpen) ModalBottomSheet(onDismissRequest = { chat.tasksOpen = false }) {
            ResearchTab(repo, token, shown, enabled = tree != null && !chat.busy)
        }
        if (chat.webOpen) WebAiDialog(chat, repo, token, tree?.nodes.orEmpty())
        if (tab == TAB_CHAT && !previewing) ChatInput(chat, tree != null) {
            chat.send(context, scope, repo, token, tree?.nodes.orEmpty())
        }
    }, topBar = {
        Column {
            TrzTopBar(
                title = {
                    Text(if (tab == TAB_FILES && dir.isNotEmpty()) dir else repo.name, maxLines = 1, style = MaterialTheme.typography.titleMedium)
                },
                navigationIcon = {
                    IconButton(enabled = !pushing, onClick = onMenu, modifier = Modifier.size(40.dp)) {
                        Icon(Icons.Filled.Menu, stringResource(R.string.repo_list))
                    }
                },
                actions = {
                    if (previewing) PreviewActions()
                    else ReadmeAction(repo, token, shown, dir)
                    // Muncul otomatis bila ada file HTML, package.json, atau PHP.
                    if (previewing || hasPage(shown) || hasServer(shown)) FilledIconToggleButton(
                        checked = previewing, enabled = !pushing, onCheckedChange = { previewing = it },
                        modifier = Modifier.size(36.dp)
                    ) { Icon(Icons.Filled.PlayArrow, stringResource(R.string.preview)) }
                    IconButton(enabled = !pushing, onClick = { showLog = true }, modifier = Modifier.size(40.dp)) {
                        Icon(Icons.AutoMirrored.Filled.List, stringResource(R.string.log))
                    }
                    IconButton(enabled = !pushing, onClick = { showIndex = true }, modifier = Modifier.size(40.dp)) {
                        Icon(Icons.Filled.Search, stringResource(R.string.search))
                    }
                }
            )
            // Saat pratinjau, tab disembunyikan agar halaman dapat ruang penuh.
            if (!previewing) TabRow(selectedTabIndex = tab) {
                listOf(R.string.chat, R.string.files, R.string.changes).forEachIndexed { index, label ->
                    Tab(selected = tab == index, enabled = !pushing, modifier = Modifier.height(40.dp), onClick = { tab = index }, text = { Text(stringResource(label), maxLines = 1) })
                }
            }
        }
    }) { inner ->
        Column(Modifier.fillMaxSize().padding(inner).consumeWindowInsets(inner)) {
            if (current == null) LinearProgressIndicator(Modifier.fillMaxWidth())
            current?.exceptionOrNull()?.let {
                Text(
                    if (it.message?.contains("HTTP 409") == true) stringResource(R.string.repo_empty)
                    else stringResource(R.string.failed, withHint(it.message)),
                    Modifier.padding(16.dp)
                )
                // HTTP 409 dari daftar file berarti repositori belum punya commit.
                if (it.message?.contains("HTTP 409") == true) InitRepoButton(repo, token) { ready ->
                    if (ready != repo) onRepo(ready)
                    attempt++
                }
                TextButton(onClick = { attempt++ }) { Text(stringResource(R.string.retry)) }
            }
            var keeping by remember { mutableStateOf(false) }
            fun clearChat() {
                chat.pending = null
                chat.turns.clear()
            }
            MonitorPanel(
                chat.waiting.size, chat.busy, onKeepAll = { keeping = true },
                onCommit = { previewing = false; tab = TAB_CHANGES }, onClear = { clearChat() }
            )
            if (keeping) BatchDialog(
                stringResource(R.string.keep_confirm, chat.waiting.size), chat.waiting.map { it.change.path },
                stringResource(R.string.keep_all), Tone.KEEP,
                onConfirm = { chat.keep(chat.waiting.toList()) },
                onClose = { keeping = false }
            )
            if (previewing) {
                if (tree != null) PreviewScreen(repo, shown, onFix = {
                    chat.input = it
                    previewing = false
                    tab = TAB_CHAT
                })
            } else when (tab) {
                TAB_CHAT -> {
                    // Status AI disematkan di atas percakapan.
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.weight(1f)) { StatusBar(repo, chat.busy) }
                        TextButton(enabled = !chat.busy && chat.turns.isNotEmpty(), onClick = { clearChat() }) {
                            Text(stringResource(R.string.clear_chat))
                        }
                    }
                    HorizontalDivider()
                    if (tree != null) NextTaskBar(chat, repo, token, shown, onTicked = { version++ })
                    if (chat.turns.isEmpty() && chat.waiting.isEmpty()) EmptyState(stringResource(R.string.chat_empty))
                    else ChatLog(chat, repo, onCommit = { tab = TAB_CHANGES }, onApprove = {
                        if (tree != null) chat.send(context, scope, repo, token, tree.nodes, approved = it)
                    })
                }
                TAB_CHANGES -> CommitScreen(
                    repo, token, aiBusy = chat.busy,
                    // Hanya mengisi kotak chat; pengguna memeriksa lalu mengirim sendiri.
                    onOrder = {
                        chat.input = it
                        tab = TAB_CHAT
                    },
                    onRepo = {
                        // Pindah cabang: path, log, dan titik pulih cabang lama tidak berlaku lagi.
                        if (it.branch != repo.branch && chat.waiting.isEmpty()) {
                            dir = ""
                            log = ""
                            closeFile()
                            chat.pending = null
                            chat.task = null
                            chat.turns.forEach { turn -> turn.point = null }
                        }
                        onRepo(it)
                        attempt++
                    }, onPushed = {
                        attempt++
                        chat.turns.forEach { it.point = null }
                    },
                    onBusy = { pushing = it; onBusy(it) }, onBack = { tab = TAB_CHAT },
                    unkept = chat.waiting.map { it.change.path }.toSet(),
                    onBuildLog = {
                        log = it
                        showLog = true
                        // Ada file proyek yang disebut log: langsung ke layar perbaikan.
                        showAuto = findErrors(it, tree?.nodes.orEmpty()).isNotEmpty()
                    }
                )
                else -> {
                if (tree != null) FolderSummary(shown, dir)
                ButtonRow {
                UploadBar(repo, dir, tree, onSaved = { version++ })
                if (dir.isEmpty() && tree != null) ImportBar(
                    repo, token, tree, chat.busy || chat.waiting.isNotEmpty(), onSaved = { version++ }
                )
                if (dir.isEmpty() && tree != null) ReplaceButton(
                    repo, token, tree, chat.busy || chat.waiting.isNotEmpty(), onSaved = { version++ }
                )
                if (dir.isEmpty() && tree != null) ProjectZipButton(repo, token, tree)
                if (tree != null) ReadmeButton(repo, token, shown, dir)
                // GitHub Pages: hanya di folder utama proyek web.
                if (dir.isEmpty() && tree != null && hasPage(shown)) PagesBar(repo, token, tree.nodes)
                }
                if (tree != null) {
                    if (tree.truncated) Text(stringResource(R.string.truncated), Modifier.padding(16.dp))
                    FileList(
                        repo, token, dir, shown, onDir = { dir = it }, onOpen = { openPath = it },
                        onChanged = { version++ }
                    )
                }
                }
            }
        }
    }
    }
    file?.let {
        key(it.path) {
            FilePopup(onClose = { closeFile() }) {
                FileScreen(repo, it, token, openOrder, onBack = { closeFile() }, jump = jump, onJump = { spot ->
                    if (shown.none { node -> node.path == spot.path }) return@FileScreen
                    openOrder = ""
                    jump = spot
                    openPath = spot.path
                })
            }
        }
    }
    }
    }
}
