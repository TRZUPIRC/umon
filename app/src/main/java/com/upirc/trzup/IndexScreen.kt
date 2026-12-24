@file:OptIn(ExperimentalMaterial3Api::class)

package com.upirc.trzup

import android.content.Context
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.ui.Alignment
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun IndexScreen(
    repo: Repo, token: String, query: String,
    onQuery: (String) -> Unit, onOpen: (String) -> Unit, onBack: () -> Unit
) {
    val context = LocalContext.current
    val index = remember { CodeIndex(context.applicationContext, repo) }
    val scope = rememberCoroutineScope()
    var ready by remember { mutableStateOf(index.exists()) }
    var busy by remember { mutableStateOf(false) }
    var version by remember { mutableStateOf(0) }
    var note by remember { mutableStateOf<String?>(null) }
    var results by remember { mutableStateOf(emptyList<Chunk>()) }
    val partial = stringResource(R.string.index_partial)

    val web = remember { context.getSharedPreferences("web_ai_${repo.id}", Context.MODE_PRIVATE) }
    var picked by remember { mutableStateOf(web.getStringSet("picks", emptySet()).orEmpty().toSet()) }
    val words = remember(query) { query.split(Regex("[^A-Za-z0-9_]+")).filter { it.length >= 2 } }
    val mark = SpanStyle(background = MaterialTheme.colorScheme.primary.copy(alpha = 0.3f), fontWeight = FontWeight.Bold)

    fun build() {
        busy = true
        note = null
        scope.launch {
            withContext(Dispatchers.IO) { runCatching { index.build(token) } }
                .onSuccess { if (it) note = partial }
                .onFailure { note = withHint(it.message) }
            ready = index.exists()
            busy = false
            version++
        }
    }
    // Indeks dibuat sendiri saat pertama dibuka.
    LaunchedEffect(Unit) { if (!ready) build() }
    LaunchedEffect(query, version) {
        delay(400)
        results = withContext(Dispatchers.IO) { runCatching { index.search(query) }.getOrDefault(emptyList()) }
    }
    BackHandler { onBack() }

    Scaffold(topBar = {
        TrzTopBar(title = { Text("Cari kode") }, navigationIcon = {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.back))
            }
        }, actions = {
            IconButton(enabled = !busy, onClick = { build() }) {
                Icon(Icons.Filled.Refresh, stringResource(R.string.index_update))
            }
        })
    }) { inner ->
        Column(Modifier.fillMaxSize().padding(inner).imePadding().padding(horizontal = 12.dp)) {
            OutlinedTextField(
                query, onQuery, Modifier.fillMaxWidth().padding(vertical = 8.dp), singleLine = true,
                shape = RoundedCornerShape(28.dp),
                placeholder = { Text("Nama fungsi, teks, atau file") },
                leadingIcon = { Icon(Icons.Filled.Search, null) },
                trailingIcon = {
                    if (query.isNotEmpty()) IconButton(onClick = { onQuery("") }) { Icon(Icons.Filled.Clear, "Hapus") }
                }
            )
            if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
            note?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
            val groups = results.groupBy { it.path }.toList()
            if (query.isBlank()) Column(Modifier.fillMaxWidth().padding(top = 48.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(Icons.Filled.Search, null, Modifier.size(56.dp), tint = MaterialTheme.colorScheme.primary)
                Text("Temukan kode di seluruh proyek", style = MaterialTheme.typography.titleMedium)
                Text("Coba salah satu:", style = MaterialTheme.typography.bodySmall)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("Button", "token", "error").forEach { example ->
                        SuggestionChip(onClick = { onQuery(example) }, label = { Text(example) })
                    }
                }
            } else Text(
                when {
                    busy -> "Menyiapkan pencarian..."
                    !ready -> "Indeks belum ada, ketuk tombol segarkan"
                    results.isEmpty() -> "Tidak ada hasil"
                    else -> "${groups.size} file cocok"
                },
                style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(if (query.isBlank()) emptyList() else groups, key = { it.first }) { (path, chunks) ->
                    ElevatedCard(Modifier.fillMaxWidth().clickable { onOpen(path) }) {
                        Column(Modifier.padding(12.dp)) {
                            Text(path.substringAfterLast('/'), style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
                            Text(path, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            val lines = chunks.flatMap { chunk ->
                                chunk.text.lines().mapIndexed { i, line -> chunk.line + i to line.trim() }
                            }.distinctBy { it.first }
                            val hits = lines.filter { (_, line) -> words.any { line.contains(it, true) } }
                            (hits.ifEmpty { lines }).take(3).forEach { (number, line) ->
                                Text(
                                    buildAnnotatedString {
                                        val shown = "$number  ${line.take(120)}"
                                        append(shown)
                                        val from = number.toString().length + 2
                                        words.forEach { word ->
                                            var at = shown.indexOf(word, from, true)
                                            while (at >= 0) {
                                                addStyle(mark, at, at + word.length)
                                                at = shown.indexOf(word, at + word.length, true)
                                            }
                                        }
                                    },
                                    maxLines = 1, overflow = TextOverflow.Ellipsis,
                                    fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall
                                )
                            }
                            FilterChip(
                                selected = path in picked,
                                onClick = {
                                    picked = if (path in picked) picked - path else picked + path
                                    web.edit().putStringSet("picks", picked).apply()
                                },
                                label = { Text(if (path in picked) "Dipilih untuk AI Web" else "Pakai di AI Web") }
                            )
                        }
                    }
                }
            }
        }
    }
}
