package com.upirc.trzup

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.width
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.ModalDrawerSheet
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.material3.Surface
import androidx.compose.material3.rememberDrawerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.runtime.snapshotFlow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        CrashLog.install(applicationContext)
        val store = RepoStore(applicationContext)
        val tokens = TokenStore(applicationContext)
        val ai = AiStore(applicationContext)
        val history = ChatStore(applicationContext)
        val last = getSharedPreferences("trzup_ui", MODE_PRIVATE)
        setContent {
            TrzTheme {
                ManualDialog()
                var openId by rememberSaveable { mutableStateOf(last.getLong("repo", 0)) }
                var showToken by rememberSaveable { mutableStateOf(false) }
                var showAi by rememberSaveable { mutableStateOf(false) }
                var repos by remember { mutableStateOf(store.load()) }
                var busy by remember { mutableStateOf(false) }
                val drawer = rememberDrawerState(DrawerValue.Closed)
                // Scope dan percakapan hidup di sini agar tidak hilang saat pindah repo.
                val scope = rememberCoroutineScope()
                val chats = remember { HashMap<String, RepoChat>() }
                val repo = repos.find { it.id == openId } ?: repos.firstOrNull()

                fun update(list: List<Repo>) {
                    // Percakapan repo yang dihapus ikut dibuang.
                    (repos.map { it.id } - list.map { it.id }.toSet()).forEach { history.delete(it) }
                    repos = list
                    store.save(list)
                }
                val panel: @Composable () -> Unit = {
                    RepoPanel(
                        repos, repo?.id, onUpdate = { update(it) }, onToken = { showToken = true },
                        onAi = { showAi = true },
                        onOpen = {
                            openId = it
                            last.edit().putLong("repo", it).apply()
                            scope.launch { drawer.close() }
                        }
                    )
                }
                if (showAi) {
                    AiScreen(ai, onBack = { showAi = false })
                } else if (repo == null) {
                    Surface(Modifier.fillMaxSize()) { panel() }
                } else {
                    // Geser hanya untuk menutup, agar tidak bentrok dengan geser di pratinjau.
                    ModalNavigationDrawer(
                        drawerState = drawer, gesturesEnabled = drawer.isOpen,
                        drawerContent = { ModalDrawerSheet(Modifier.width(300.dp)) { panel() } }
                    ) {
                        key(repo.id) {
                            TreeScreen(
                                repo, tokenFor(applicationContext, repo.id),
                                chats.getOrPut("${repo.id}:${repo.name}") {
                                    history.load(repo).also { chat ->
                                        // Disimpan tiap berubah, juga saat repo lain sedang dibuka.
                                        scope.launch {
                                            snapshotFlow { history.encode(chat) }.drop(1).collectLatest { data ->
                                                delay(300)
                                                withContext(Dispatchers.IO) { history.write(repo, data) }
                                            }
                                        }
                                    }
                                }, scope,
                                onRepo = { changed -> update(repos.map { if (it.id == changed.id) changed else it }) },
                                onBusy = { busy = it },
                                onMenu = { if (!busy) scope.launch { drawer.open() } }
                            )
                        }
                    }
                    BackHandler(enabled = drawer.isOpen) { scope.launch { drawer.close() } }
                }
                if (showToken) TokenDialog(tokens) { showToken = false }
                CrashNotice()
            }
        }
    }
}
