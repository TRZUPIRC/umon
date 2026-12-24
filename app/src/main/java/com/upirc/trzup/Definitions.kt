package com.upirc.trzup

import android.content.Context
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** [line] mulai dari 1. */
data class Spot(val path: String, val line: Int, val name: String)
private class Definition(val spot: Spot, val preview: String)

private const val MAX_RESULTS = 50

private fun isWord(c: Char) = c.isLetterOrDigit() || c == '_' || c == '$'

/** Simbol di posisi kursor [at], atau "" bila bukan nama. */
fun wordAt(text: String, at: Int): String {
    var start = at.coerceIn(0, text.length)
    var end = start
    while (start > 0 && isWord(text[start - 1])) start--
    while (end < text.length && isWord(text[end])) end++
    val word = text.substring(start, end)
    return if (word.isEmpty() || word[0].isDigit()) "" else word
}

/** Pola baris definisi menurut jenis file; dicocokkan per baris, tanpa parser bahasa. */
private fun patterns(extension: String, name: String): List<Regex> {
    val n = Regex.escape(name) + "(?![A-Za-z0-9_\$])"
    return when (extension) {
        "kt", "kts" -> listOf("\\b(class|interface|object|fun|val|var|typealias)\\s+(<[^>]*>\\s*)?([A-Za-z0-9_<>?*, ]*\\.)?$n")
        "java" -> listOf(
            "\\b(class|interface|enum|record)\\s+$n",
            "^\\s*(?!return\\b|new\\b|else\\b|throw\\b)([A-Za-z0-9_<>\\[\\],.?]+\\s+)+$n\\s*\\([^;=]*$"
        )
        "js", "jsx", "ts", "tsx", "html", "php" -> listOf(
            "\\b(function\\*?|class|const|let|var|interface|type|enum)\\s+&?$n",
            "^\\s*((async|static|public|private|protected)\\s+)*$n\\s*\\([^)]*\\)\\s*(:[^={]+)?\\{",
            "(?<![A-Za-z0-9_\$])$n\\s*[:=]\\s*(async\\s*)?(function\\b|\\([^)]*\\)\\s*=>)"
        )
        "py" -> listOf("^\\s*(async\\s+)?(def|class)\\s+$n", "^$n\\s*=(?!=)")
        "go" -> listOf("\\b(func\\s+(\\([^)]*\\)\\s*)?|type\\s+|var\\s+|const\\s+)$n")
        "rs" -> listOf("\\b(fn|struct|enum|trait|type|const|static|mod)\\s+$n")
        "xml" -> listOf("(\\bname=\"|@\\+id/)$n")
        else -> emptyList()
    }.map { Regex(it) }
}

/** Cari di indeks, lalu timpa dengan isi draf dan isi editor [text] milik [path]. */
private fun findDefinitions(
    context: Context, repo: Repo, token: String, name: String, path: String, text: String, rebuild: Boolean
): List<Definition> {
    val index = CodeIndex(context, repo)
    if (rebuild || !index.exists()) index.build(token)
    val drafts = Drafts(context).list(repo).toMap()
    val replaced = drafts.keys + drafts.values.map { it.from } + path
    val cache = HashMap<String, List<Regex>>()
    val found = mutableListOf<Definition>()

    fun scan(file: String, first: Int, content: String) {
        val regexes = cache.getOrPut(file.substringAfterLast('.')) { patterns(file.substringAfterLast('.'), name) }
        if (regexes.isEmpty() || name !in content) return
        content.split('\n').forEachIndexed { i, line ->
            val trimmed = line.trim()
            if (found.size >= MAX_RESULTS || name !in line || trimmed.startsWith("//") || trimmed.startsWith("*")) return@forEachIndexed
            if (regexes.any { it.containsMatchIn(line.trimEnd('\r')) })
                found += Definition(Spot(file, first + i, name), trimmed.take(120))
        }
    }

    scan(path, 1, text)
    drafts.forEach { (file, doc) -> if (file != path && !doc.opaque) scan(file, 1, doc.text) }
    index.forEachChunk { if (it.path !in replaced) scan(it.path, it.line, it.text) }
    return found
}

/** Mencari [name]; satu hasil langsung dibuka, lebih dari satu dipilih dari daftar. */
@Composable
fun DefinitionDialog(
    repo: Repo, token: String, name: String, path: String, text: String,
    onPick: (Spot) -> Unit, onClose: () -> Unit
) {
    val context = LocalContext.current.applicationContext
    var found by remember { mutableStateOf<List<Definition>?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var rebuild by remember { mutableIntStateOf(0) }
    LaunchedEffect(rebuild) {
        found = null
        error = null
        withContext(Dispatchers.IO) {
            runCatching { findDefinitions(context, repo, token, name, path, text, rebuild > 0) }
        }.onSuccess {
            if (it.size == 1 && rebuild == 0) onPick(it.first().spot) else found = it
        }.onFailure { error = withHint(it.message) }
    }
    TrzDialog(
        onDismissRequest = onClose,
        title = { Text(name, fontFamily = FontFamily.Monospace) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                val list = found
                error?.let { Text(it) }
                if (list == null && error == null) LinearProgressIndicator(Modifier.fillMaxWidth())
                if (list != null && list.isEmpty()) Text(stringResource(R.string.definition_none))
                list?.forEach {
                    Column(Modifier.fillMaxWidth().clickable { onPick(it.spot) }.padding(vertical = 4.dp)) {
                        Text("${it.spot.path}:${it.spot.line}", style = MaterialTheme.typography.labelMedium)
                        Text(it.preview, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    }
                    HorizontalDivider()
                }
            }
        },
        confirmButton = { TextButton(onClick = onClose) { Text(stringResource(R.string.close)) } },
        dismissButton = {
            TextButton(enabled = found != null || error != null, onClick = { rebuild++ }) {
                Text(stringResource(R.string.definition_reindex))
            }
        }
    )
}
