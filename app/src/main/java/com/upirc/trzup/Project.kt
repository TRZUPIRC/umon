package com.upirc.trzup

import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.Icons
import android.text.format.Formatter
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.*
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.zip.ZipFile

private const val JSON = "application/vnd.github+json"

private class Packed(val file: File, val files: Int, val folders: Int, val missing: List<String>)

private fun folderCount(paths: List<String>) = paths.flatMap { p ->
    p.split('/').dropLast(1).runningReduce { a, b -> "$a/$b" }
}.toSet().size

/** Isi ZIP dicocokkan dengan daftar file repo ditambah draf. */
private fun pack(file: File, tree: Tree, drafts: List<Pair<String, Doc>>): Packed {
    val names = ZipFile(file).use { zip -> zip.entries().asSequence().map { it.name }.toList() }
    val gone = drafts.filter { it.second.deleted }.map { it.first } + drafts.map { it.second.from }
    val expected = tree.nodes.filter { !it.isDir }.map { it.path } - gone.toSet() +
        drafts.filter { !it.second.deleted }.map { it.first }
    return Packed(file, names.size, folderCount(names), (expected.toSet() - names.toSet()).toList())
}

/** Tag berikutnya: angka terakhir pada rilis terbaru ditambah satu. */
private fun nextTag(repo: Repo, token: String): String {
    val all = JSONArray(request("${repo.name}/releases?per_page=1", JSON, token))
    val last = if (all.length() == 0) return "v1.0.0" else all.getJSONObject(0).getString("tag_name")
    val number = Regex("\\d+(?=\\D*$)").find(last) ?: return "$last-2"
    return last.replaceRange(number.range, (number.value.toLong() + 1).toString())
}

private fun release(repo: Repo, token: String, tag: String, zip: File) {
    val body = JSONObject().put("tag_name", tag).put("name", tag).put("target_commitish", repo.branch)
    val id = JSONObject(request("${repo.name}/releases", JSON, token, "POST", body)).getLong("id")
    try {
        val name = URLEncoder.encode("${repo.name.substringAfter('/')}-$tag.zip", "UTF-8")
        val c = URL("https://uploads.github.com/repos/${repo.name}/releases/$id/assets?name=$name").openConnection() as HttpURLConnection
        try {
            c.requestMethod = "POST"
            c.doOutput = true
            c.connectTimeout = 15000
            c.readTimeout = 120000
            c.setRequestProperty("Authorization", "Bearer $token")
            c.setRequestProperty("Content-Type", "application/zip")
            c.setFixedLengthStreamingMode(zip.length())
            c.outputStream.use { out -> zip.inputStream().use { it.copyTo(out) } }
            check(c.responseCode == 201) { "HTTP ${c.responseCode}" }
        } finally {
            c.disconnect()
        }
    } catch (e: Exception) {
        // Jangan tinggalkan rilis tanpa berkas.
        runCatching { request("${repo.name}/releases/$id", JSON, token, "DELETE") }
        throw e
    }
}

@Composable
fun ProjectZipButton(repo: Repo, token: String, tree: Tree) {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var open by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var packed by remember { mutableStateOf<Packed?>(null) }
    var written by remember { mutableLongStateOf(0L) }
    var note by remember { mutableStateOf<String?>(null) }
    var tag by remember { mutableStateOf("") }
    var commit by remember { mutableStateOf("") }
    fun size(bytes: Long) = Formatter.formatShortFileSize(context, bytes)

    fun work(block: suspend () -> Unit) {
        busy = true
        note = null
        scope.launch {
            runCatching { block() }.onFailure { note = withHint(it.message) }
            busy = false
        }
    }
    val saver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/zip")) { uri ->
        val zip = packed?.file
        if (uri != null && zip != null) work {
            withContext(Dispatchers.IO) {
                checkNotNull(context.contentResolver.openOutputStream(uri, "wt")).use { out -> zip.inputStream().use { it.copyTo(out) } }
            }
            note = "ZIP tersimpan"
        }
    }

    OutlinedButton(onClick = {
        open = true
        packed = null
        written = 0
        tag = ""
        work {
            val file = File(context.cacheDir, "proyek-${repo.id}.zip")
            val poll = scope.launch { while (true) { written = file.length(); delay(300) } }
            try {
                packed = withContext(Dispatchers.IO) {
                    val drafts = Drafts(context).list(repo).size
                    check(drafts == 0) { "Commit atau buang dulu $drafts draf" }
                    val branch = URLEncoder.encode(repo.branch, "UTF-8")
                    if (repo.target.isNotEmpty()) {
                        val base = URLEncoder.encode(repo.target, "UTF-8")
                        val ahead = JSONObject(request("${repo.name}/compare/$base...$branch", JSON, token)).getInt("ahead_by")
                        check(ahead == 0) { "Gabungkan dulu $ahead commit dari cabang aman" }
                    }
                    // Dikunci ke satu commit agar ZIP, pengecekan, dan tag rilis sama persis.
                    val sha = request("${repo.name}/commits/$branch", "application/vnd.github.sha", token).trim()
                    val fixed = repo.copy(branch = sha)
                    val now = fetchTree(fixed, token)
                    file.outputStream().use { writeProjectZip(context, fixed, token, it) }
                    pack(file, now, emptyList()).also {
                        check(!now.truncated) { "Repo terlalu besar untuk dicek kelengkapannya" }
                        check(it.missing.isEmpty()) { "File tidak masuk ZIP: " + it.missing.take(5).joinToString() }
                        commit = sha
                    }
                }
            } finally {
                poll.cancel()
            }
            if (token.isNotEmpty()) tag = withContext(Dispatchers.IO) { runCatching { nextTag(repo, token) }.getOrDefault("") }
        }
    }) { Text("ZIP & Rilis") }

    if (open) TrzDialog(
        onDismissRequest = { if (!busy) open = false },
        title = { Text("Paket proyek") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (busy) {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                    Text("Memproses… ${size(written)}")
                }
                packed?.let { p ->
                    Text("${p.files} file · ${p.folders} folder · ${size(p.file.length())}")
                    Text("✓ Lengkap, sesuai commit ${commit.take(7)}", style = MaterialTheme.typography.bodySmall)
                    Button(enabled = !busy, onClick = { saver.launch("${repo.name.substringAfter('/')}-${repo.branch.replace('/', '-')}.zip") }) { Text("Unduh ZIP") }
                    if (tag.isNotEmpty()) {
                        HorizontalDivider()
                        OutlinedTextField(tag, { tag = it.trim() }, label = { Text("Versi rilis") }, singleLine = true)
                        Text("Rilis tersimpan di GitHub; di repo publik bisa diunduh siapa saja.", style = MaterialTheme.typography.bodySmall)
                        OutlinedButton(enabled = !busy && tag.isNotEmpty(), onClick = {
                            work {
                                withContext(Dispatchers.IO) { release(repo.copy(branch = commit), token, tag, p.file) }
                                note = "Rilis $tag dibuat"
                            }
                        }) { Text("Buat rilis") }
                    }
                }
                note?.let { Text(it) }
            }
        },
        confirmButton = { TextButton(enabled = !busy, onClick = { open = false }) { Text("Tutup") } }
    )
}

/** Ringkasan isi folder yang sedang dibuka, termasuk subfolder. */
@Composable
fun FolderSummary(nodes: List<Node>, dir: String) {
    val context = LocalContext.current
    val inside = nodes.filter { dir.isEmpty() || it.path.startsWith("$dir/") }
    val files = inside.filter { !it.isDir }
    val folders = inside.count { it.isDir }
    Text(
        "📄 ${files.size} file   📁 $folders folder   💾 ${Formatter.formatShortFileSize(context, files.sumOf { it.size.toLong() })}",
        Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
        style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary
    )
}

private const val CSS = """<meta name=viewport content='width=device-width,initial-scale=1'><style>
body{margin:0;padding:16px 16px 48px;background:#0d1117;color:#e6edf3;font:16px/1.5 -apple-system,'Segoe UI',Roboto,sans-serif;word-wrap:break-word;-webkit-text-size-adjust:100%}
body>:first-child,article>:first-child{margin-top:0}
h1,h2,h3,h4,h5,h6{margin:24px 0 16px;font-weight:600;line-height:1.25}
h1{font-size:2em}h2{font-size:1.5em}h3{font-size:1.25em}h4{font-size:1em}h5{font-size:.875em}h6{font-size:.85em;color:#9198a1}
h1,h2{border-bottom:1px solid #3d444db3;padding-bottom:.3em}
.anchor{display:none}
p,ul,ol,pre,table,blockquote,details,.highlight,.cp,.markdown-alert{margin:0 0 16px}
a{color:#4493f8;text-decoration:none}p a,li a{text-decoration:underline;text-underline-offset:.2rem}
img{max-width:100%;height:auto}
ul,ol{padding-left:2em}li+li{margin-top:.25em}li>ul,li>ol{margin:.25em 0 0}
.task-list-item{list-style:none}.task-list-item input{margin:0 .4em 0 -1.4em;vertical-align:middle}
hr{height:4px;margin:24px 0;background:#3d444d;border:0;border-radius:2px}
blockquote{padding:0 1em;border-left:4px solid #3d444d;color:#9198a1}
code,pre,kbd,tt{font-family:ui-monospace,'SF Mono',monospace}
code,tt{font-size:85%;padding:.2em .4em;background:#656c7633;border-radius:6px}
pre{padding:16px;overflow:auto;background:#151b23;border-radius:6px;font-size:85%;line-height:1.45}
pre code{padding:0;background:none;font-size:100%}
.highlight,.highlight pre,.cp pre{margin-bottom:0}.highlight,.cp{margin-bottom:16px}.highlight .cp{margin:0}
.cp{position:relative}.cp pre{padding-right:56px;min-height:20px}
.copy{position:absolute;top:8px;right:8px;width:32px;height:32px;display:flex;align-items:center;justify-content:center;background:#212830;border:1px solid #3d444d;border-radius:6px;color:#9198a1}
.copy:active{background:#2a313c}
kbd{font-size:11px;padding:3px 5px;background:#151b23;border:1px solid #3d444d;border-radius:6px;box-shadow:inset 0 -1px 0 #3d444d}
table{display:block;width:max-content;max-width:100%;overflow:auto;border-collapse:collapse}
th,td{padding:6px 13px;border:1px solid #3d444d}th{font-weight:600}tr:nth-child(2n){background:#151b23}
summary{cursor:pointer}
.markdown-alert{padding:8px 16px;border-left:4px solid var(--c)}.markdown-alert>:last-child{margin-bottom:0}
.markdown-alert-title{display:flex;align-items:center;gap:8px;color:var(--c);font-weight:500}.markdown-alert-title svg{fill:currentColor}
.markdown-alert-note{--c:#4493f8}.markdown-alert-tip{--c:#3fb950}.markdown-alert-important{--c:#ab7df8}.markdown-alert-warning{--c:#d29922}.markdown-alert-caution{--c:#f85149}
.pl-c{color:#9198a1}.pl-c1,.pl-v{color:#79c0ff}.pl-e,.pl-en{color:#d2a8ff}.pl-k{color:#ff7b72}.pl-s,.pl-pds{color:#a5d6ff}.pl-ent{color:#7ee787}.pl-smi{color:#f0f6fc}.pl-smw{color:#ffa657}
</style>"""

private const val COPY_ICON = "<svg width='16' height='16' viewBox='0 0 16 16' fill='none' stroke='currentColor' stroke-width='1.5'>" +
    "<rect x='5.5' y='5.5' width='8' height='8' rx='1.5'/><path d='M3 10.5h-.5v-8h8V3'/></svg>"

private fun findReadme(nodes: List<Node>, dir: String): Node? {
    val name = if (dir.isEmpty()) "README.md" else "$dir/README.md"
    return nodes.find { !it.isDir && it.path.equals(name, ignoreCase = true) }
}

private val CODE_BLOCK = Regex("<pre[^>]*>([\\s\\S]*?)</pre>")

private fun plainText(html: String) = html.replace(Regex("<[^>]+>"), "")
    .replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace("&amp;", "&")

/** README dirender oleh GitHub sendiri (API markdown), jadi hasilnya mirip halaman repo. */
@Composable
fun ReadmeButton(repo: Repo, token: String, nodes: List<Node>, dir: String) {
    val node = findReadme(nodes, dir) ?: return
    var open by remember { mutableStateOf(false) }
    OutlinedButton(onClick = { open = true }) { Text("README") }
    if (open) ReadmeDialog(repo, token, node) { open = false }
}

/** Ikon di bar atas: README folder ini, atau README utama. */
@Composable
fun ReadmeAction(repo: Repo, token: String, nodes: List<Node>, dir: String) {
    val node = findReadme(nodes, dir) ?: findReadme(nodes, "") ?: return
    var open by remember { mutableStateOf(false) }
    IconButton(onClick = { open = true }, modifier = Modifier.size(40.dp)) { Icon(Icons.Filled.Info, "README") }
    if (open) ReadmeDialog(repo, token, node) { open = false }
}

@Composable
private fun ReadmeDialog(repo: Repo, token: String, node: Node, onClose: () -> Unit) {
    val context = LocalContext.current
    val prefix = node.path.substringBeforeLast('/', "").let { if (it.isEmpty()) "" else "$it/" }
    var html by remember { mutableStateOf<String?>(null) }
    var blocks by remember { mutableStateOf(emptyList<String>()) }
    LaunchedEffect(node.path) {
        html = withContext(Dispatchers.IO) {
            runCatching {
                val text = Drafts(context).load(repo, node.path)?.text ?: fetchBlob(repo, node.sha, token)
                val page = api("markdown", "text/html", token, "POST", JSONObject().put("text", text).put("mode", "gfm").put("context", repo.name))
                // Tombol Salin berupa tautan, jadi JavaScript tetap mati.
                val found = mutableListOf<String>()
                CODE_BLOCK.replace(page) {
                    found += plainText(it.groupValues[1]).trimEnd()
                    "<div class=cp><a class=copy href='trzcopy:${found.size - 1}' aria-label='Salin'>$COPY_ICON</a>${it.value}</div>"
                }.also { blocks = found }
            }.getOrElse { "<p>Gagal memuat: ${it.message}</p>" }
        }
    }
    Dialog(onDismissRequest = onClose, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(Modifier.fillMaxSize()) {
            Column {
                TextButton(onClick = onClose) { Text("← ${node.path}") }
                val page = html
                if (page == null) LinearProgressIndicator(Modifier.fillMaxWidth())
                else AndroidView(modifier = Modifier.fillMaxSize(), factory = {
                    // JavaScript mati; tautan web dibuka di browser.
                    WebView(it).apply {
                        webViewClient = object : WebViewClient() {
                            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                                val url = request.url
                                if (url.scheme == "trzcopy") {
                                    blocks.getOrNull(url.schemeSpecificPart.toIntOrNull() ?: -1)?.let { code ->
                                        view.context.getSystemService(android.content.ClipboardManager::class.java)
                                            .setPrimaryClip(android.content.ClipData.newPlainText("README", code))
                                        android.widget.Toast.makeText(view.context, "Disalin", android.widget.Toast.LENGTH_SHORT).show()
                                    }
                                } else if (url.scheme == "https" || url.scheme == "http") {
                                    // Tautan relatif dan #judul dibuka di halaman GitHub, bukan file mentah.
                                    val raw = "https://raw.githubusercontent.com/${repo.name}/${repo.branch}/"
                                    val blob = "https://github.com/${repo.name}/blob/${repo.branch}/"
                                    val link = url.toString()
                                    val target = when {
                                        link.startsWith("$raw$prefix#") -> "$blob${node.path}#${url.encodedFragment}"
                                        link.startsWith(raw) -> blob + link.removePrefix(raw)
                                        else -> link
                                    }
                                    runCatching { view.context.startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse(target))) }
                                }
                                return true
                            }
                        }
                        setBackgroundColor(0xFF0D1117.toInt())
                        loadDataWithBaseURL("https://raw.githubusercontent.com/${repo.name}/${repo.branch}/$prefix", CSS + page, "text/html", "UTF-8", null)
                    }
                }, onRelease = { it.destroy() })
            }
        }
    }
}
