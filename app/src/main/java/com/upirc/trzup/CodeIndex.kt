package com.upirc.trzup

import android.content.Context
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.zip.ZipInputStream
import kotlin.math.ln
import org.json.JSONObject

data class Chunk(val path: String, val line: Int, val text: String)

private const val FILE_LIMIT = 100_000
private const val TOTAL_LIMIT = 5_000_000
private val EXTENSIONS = setOf("kt", "kts", "java", "xml", "gradle", "toml", "properties", "pro", "md", "json", "js", "ts", "py", "jsx", "tsx", "php", "go", "rs", "html")

fun terms(text: String): List<String> =
    text.replace(Regex("([a-z0-9])([A-Z])"), "$1 $2").lowercase()
        .split(Regex("[^a-z0-9]+")).filter { it.length > 2 }

class CodeIndex(context: Context, private val repo: Repo) {
    private val dir = File(context.filesDir, "index").apply { mkdirs() }
    private val file = File(dir, URLEncoder.encode("${repo.name}:${repo.branch}", "UTF-8").take(200))

    fun exists() = file.exists()

    /** Unduh satu arsip zip, simpan per potongan 40 baris. Hasil true bila terpotong batas. */
    fun build(token: String): Boolean {
        val branch = URLEncoder.encode(repo.branch, "UTF-8")
        val connection = URL("https://api.github.com/repos/${repo.name}/zipball/$branch").openConnection() as HttpURLConnection
        val temp = File(dir, "${file.name}.tmp")
        var total = 0
        var truncated = false
        try {
            connection.connectTimeout = 15000
            connection.readTimeout = 60000
            if (token.isNotEmpty()) connection.setRequestProperty("Authorization", "Bearer $token")
            val code = connection.responseCode
            check(code == 200) { "HTTP $code" }
            temp.bufferedWriter().use { out ->
                ZipInputStream(connection.inputStream).use { zip ->
                    val buffer = ByteArray(FILE_LIMIT + 1)
                    while (true) {
                        val entry = zip.nextEntry ?: break
                        val path = entry.name.substringAfter('/')
                        if (entry.isDirectory || path.substringAfterLast('.') !in EXTENSIONS) continue
                        var size = 0
                        while (size < buffer.size) {
                            val read = zip.read(buffer, size, buffer.size - size)
                            if (read < 0) break
                            size += read
                        }
                        if (size > FILE_LIMIT || total + size > TOTAL_LIMIT) {
                            truncated = true
                            continue
                        }
                        val text = String(buffer, 0, size)
                        if ('\u0000' in text) continue
                        total += size
                        text.lines().chunked(40).forEachIndexed { i, lines ->
                            val o = JSONObject().put("path", path).put("line", i * 40 + 1)
                            out.appendLine(o.put("text", lines.joinToString("\n")).toString())
                        }
                    }
                }
            }
            check(temp.renameTo(file)) { "rename" }
        } finally {
            connection.disconnect()
            temp.delete()
        }
        return truncated
    }

    fun forEachChunk(action: (Chunk) -> Unit) {
        if (!file.exists()) return
        file.forEachLine { row ->
            val o = JSONObject(row)
            action(Chunk(o.getString("path"), o.getInt("line"), o.getString("text")))
        }
    }

    /** Potongan paling relevan, dibatasi jumlah karakter agar hemat token. */
    fun search(query: String, budget: Int = 6000): List<Chunk> {
        var used = 0
        return rankChunks(terms(query).toSet(), ::forEachChunk).filter { chunk ->
            (used + chunk.text.length <= budget).also { if (it) used += chunk.text.length }
        }
    }
}

/** Potongan yang memuat kata [wanted], paling relevan dulu. [scan] memberi potongan satu per satu. */
fun rankChunks(wanted: Set<String>, scan: ((Chunk) -> Unit) -> Unit): List<Chunk> {
    if (wanted.isEmpty()) return emptyList()
    val found = mutableListOf<Pair<Chunk, Map<String, Double>>>()
    val frequency = HashMap<String, Int>()
    var count = 0
    scan { chunk ->
        count++
        val body = terms(chunk.text).groupingBy { it }.eachCount()
        val path = terms(chunk.path).toSet()
        val weights = wanted.associateWith {
            minOf(body[it] ?: 0, 3) + if (it in path) 2.0 else 0.0
        }.filterValues { it > 0 }
        if (weights.isNotEmpty()) {
            found.add(chunk to weights)
            weights.keys.forEach { frequency[it] = (frequency[it] ?: 0) + 1 }
        }
    }
    return found
        .sortedByDescending { (_, weights) ->
            weights.entries.sumOf { it.value * ln(1.0 + count.toDouble() / frequency.getValue(it.key)) }
        }
        .map { it.first }
}
