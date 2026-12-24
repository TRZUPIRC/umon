package com.upirc.trzup

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import java.net.URLEncoder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

private const val ACCEPT = "application/vnd.github+json"
private const val MAX_BLAME = 500_000

private data class FileCommit(val sha: String, val title: String, val info: String)

/** [header] terisi hanya di baris pertama tiap kelompok commit. */
private class BlameLine(val number: Int, val text: String, val header: String)

private fun encode(value: String) = URLEncoder.encode(value, "UTF-8").replace("+", "%20")

private fun fileCommits(repo: Repo, token: String, path: String, page: Int): List<FileCommit> {
    val url = "${repo.name}/commits?sha=${encode(repo.branch)}&path=${encode(path)}&per_page=30&page=$page"
    val array = JSONArray(request(url, ACCEPT, token))
    return List(array.length()) {
        val o = array.getJSONObject(it)
        val commit = o.getJSONObject("commit")
        val author = commit.getJSONObject("author")
        val sha = o.getString("sha")
        FileCommit(
            sha, commit.getString("message").lineSequence().first(),
            "${sha.take(7)} · ${author.optString("name")} · ${author.optString("date").take(10)}"
        )
    }
}

/** Perubahan [path] pada satu commit; null bila tidak ada di daftar (misalnya sebelum diganti nama). */
private fun fileChange(repo: Repo, token: String, sha: String, path: String): LogFile? {
    val array = JSONObject(request("${repo.name}/commits/$sha", ACCEPT, token)).optJSONArray("files") ?: return null
    val o = (0 until array.length()).map { array.getJSONObject(it) }.find { it.getString("filename") == path } ?: return null
    return LogFile(
        path, o.optString("previous_filename"), o.optString("status"),
        o.optInt("additions"), o.optInt("deletions"), o.optString("patch")
    )
}

/** Blame hanya ada di GraphQL API. Isi file diambil dari commit yang sama agar nomor barisnya cocok. */
private fun blame(repo: Repo, token: String, path: String): List<BlameLine> {
    val query = "query(\$owner:String!,\$name:String!,\$ref:String!,\$path:String!){repository(owner:\$owner,name:\$name){" +
        "object(expression:\$ref){... on Commit{oid blame(path:\$path){ranges{startingLine endingLine " +
        "commit{abbreviatedOid messageHeadline committedDate author{name}}}}}}}}"
    val variables = JSONObject().put("owner", repo.name.substringBefore('/')).put("name", repo.name.substringAfter('/'))
        .put("ref", repo.branch).put("path", path)
    val reply = JSONObject(api("graphql", ACCEPT, token, "POST", JSONObject().put("query", query).put("variables", variables)))
    reply.optJSONArray("errors")?.let { error(it.getJSONObject(0).optString("message")) }
    val commit = reply.getJSONObject("data").getJSONObject("repository").getJSONObject("object")

    val content = request("${repo.name}/contents/${path.split("/").joinToString("/") { encode(it) }}?ref=${commit.getString("oid")}",
        "application/vnd.github.raw+json", token)
    check(content.length <= MAX_BLAME && '\u0000' !in content) { "File terlalu besar atau bukan teks" }
    val lines = content.removeSuffix("\n").split('\n')

    val ranges = commit.getJSONObject("blame").getJSONArray("ranges")
    val result = mutableListOf<BlameLine>()
    for (i in 0 until ranges.length()) {
        val range = ranges.getJSONObject(i)
        val c = range.getJSONObject("commit")
        val header = "${c.getString("abbreviatedOid")} · ${c.optJSONObject("author")?.optString("name").orEmpty()} · " +
            "${c.getString("committedDate").take(10)} · ${c.getString("messageHeadline")}"
        val first = range.getInt("startingLine")
        for (number in first..minOf(range.getInt("endingLine"), lines.size)) {
            result.add(BlameLine(number, lines[number - 1].removeSuffix("\r"), if (number == first) header else ""))
        }
    }
    return result
}

@Composable
fun FileGitDialog(repo: Repo, token: String, path: String, onClose: () -> Unit) {
    val scope = rememberCoroutineScope()
    var blaming by remember { mutableStateOf(false) }
    var commits by remember { mutableStateOf(emptyList<FileCommit>()) }
    var page by remember { mutableIntStateOf(0) }
    var more by remember { mutableStateOf(false) }
    var lines by remember { mutableStateOf<List<BlameLine>?>(null) }
    var busy by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf<String?>(null) }
    var selected by remember { mutableStateOf<FileCommit?>(null) }
    var change by remember { mutableStateOf<LogFile?>(null) }
    var opened by remember { mutableStateOf(true) }
    val noDiff = stringResource(R.string.log_no_diff)

    fun <T> run(work: () -> T, done: (T) -> Unit) {
        busy = true
        note = null
        scope.launch {
            withContext(Dispatchers.IO) { runCatching(work) }
                .onSuccess(done)
                .onFailure { note = withHint(it.message) }
            busy = false
        }
    }
    fun loadCommits() {
        val next = page + 1
        run({ fileCommits(repo, token, path, next) }) {
            commits = commits + it
            page = next
            more = it.size == 30
        }
    }
    fun open(commit: FileCommit) {
        selected = commit
        change = null
        opened = true
        run({ fileChange(repo, token, commit.sha, path) }) {
            change = it
            if (it == null) note = noDiff
        }
    }
    LaunchedEffect(Unit) { loadCommits() }

    TrzDialog(
        onDismissRequest = onClose,
        title = { Text(path.substringAfterLast('/'), style = MaterialTheme.typography.titleMedium, maxLines = 1) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = !blaming, enabled = !busy, onClick = { blaming = false; note = null },
                        label = { Text(stringResource(R.string.history)) }
                    )
                    FilterChip(selected = blaming, enabled = !busy, label = { Text("Blame") }, onClick = {
                        blaming = true
                        selected = null
                        note = null
                        if (lines == null) run({ blame(repo, token, path) }) { lines = it }
                    })
                }
                if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                note?.let { Text(it) }
                val shown = selected
                LazyColumn(Modifier.weight(1f, fill = false)) {
                    if (blaming) items(lines.orEmpty()) { line ->
                        Column(Modifier.fillMaxWidth()) {
                            if (line.header.isNotEmpty()) {
                                HorizontalDivider()
                                Text(line.header, maxLines = 2, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                            }
                            Text("${line.number}  ${line.text}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                        }
                    } else if (shown != null) {
                        item { Text(shown.title + "\n" + shown.info, style = MaterialTheme.typography.bodySmall) }
                        change?.let { file -> item { LogFileRow(file, opened) { opened = !opened } } }
                        item { TextButton(onClick = { selected = null; note = null }) { Text(stringResource(R.string.back)) } }
                    } else {
                        items(commits) { commit ->
                            OutlinedCard(onClick = { open(commit) }, enabled = !busy, modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp)) {
                                Column(Modifier.padding(10.dp)) {
                                    Text(commit.title, style = MaterialTheme.typography.titleSmall)
                                    Text(commit.info, style = MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                        if (more) item { TextButton(enabled = !busy, onClick = { loadCommits() }) { Text(stringResource(R.string.pull_more)) } }
                        if (commits.isEmpty() && !busy && note == null) item { Text(stringResource(R.string.file_no_history)) }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onClose) { Text(stringResource(R.string.close)) } }
    )
}
