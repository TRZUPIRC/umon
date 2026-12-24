package com.upirc.trzup

import android.content.Context
import java.io.File
import java.security.MessageDigest
import org.json.JSONObject

/**
 * Satu draf. [blob] isi biner (base64), [deleted] file akan dihapus,
 * [from]/[fromSha] path dan sha asal bila nama file diubah.
 */
data class Doc(
    val sha: String, val base: String, val text: String,
    val blob: String = "", val deleted: Boolean = false,
    val from: String = "", val fromSha: String = ""
) {
    /** Tidak boleh dibaca atau diedit sebagai teks. */
    val opaque get() = deleted || blob.isNotEmpty() || (from.isNotEmpty() && base.isEmpty() && text.isEmpty())
}

private fun parse(o: JSONObject) = Doc(
    o.getString("sha"), o.getString("base"), o.getString("text"),
    o.optString("blob"), o.optBoolean("deleted"), o.optString("from"), o.optString("fromSha")
)

class Drafts(context: Context) {
    private val dir = File(context.filesDir, "drafts").apply { mkdirs() }

    private fun file(repo: Repo, path: String): File {
        val hash = MessageDigest.getInstance("SHA-256")
            .digest("${repo.name}:${repo.branch}:$path".toByteArray())
        return File(dir, hash.joinToString("") { "%02x".format(it) })
    }

    fun load(repo: Repo, path: String): Doc? = runCatching { parse(JSONObject(file(repo, path).readText())) }.getOrNull()

    fun list(repo: Repo): List<Pair<String, Doc>> = dir.listFiles().orEmpty()
        .filter { !it.name.endsWith(".tmp") }
        .mapNotNull {
            runCatching {
                val o = JSONObject(it.readText())
                check(o.getString("repo") == "${repo.name}:${repo.branch}")
                o.getString("path") to parse(o)
            }.getOrNull()
        }
        .sortedBy { it.first }

    /** true bila [path] sudah diubah namanya menjadi path lain. */
    fun movedAway(repo: Repo, path: String) = list(repo).any { it.second.from == path }

    fun remove(repo: Repo, path: String) {
        file(repo, path).delete()
    }

    fun save(repo: Repo, path: String, doc: Doc) {
        val target = file(repo, path)
        if (doc.text == doc.base && doc.blob.isEmpty() && !doc.deleted && doc.from.isEmpty()) {
            target.delete()
            return
        }
        val temp = File(dir, "${target.name}.tmp")
        val json = JSONObject().put("repo", "${repo.name}:${repo.branch}").put("path", path)
            .put("sha", doc.sha).put("base", doc.base).put("text", doc.text)
            .put("blob", doc.blob).put("deleted", doc.deleted).put("from", doc.from).put("fromSha", doc.fromSha)
        temp.writeText(json.toString())
        temp.renameTo(target)
    }

    /** File biner baru atau pengganti. [sha] kosong bila belum ada di GitHub. */
    fun putBinary(repo: Repo, path: String, sha: String, base64: String) {
        val old = load(repo, path)
        save(repo, path, Doc(old?.sha ?: sha, "", "", blob = base64, from = old?.from.orEmpty(), fromSha = old?.fromSha.orEmpty()))
    }

    /** File asal [doc] di [path] pernah ditimpa di atas file yang dihapus: tetap hapus file itu. */
    private fun keepDeleted(repo: Repo, path: String, doc: Doc) {
        if (doc.from.isNotEmpty() && doc.sha.isNotEmpty()) save(repo, path, Doc(doc.sha, "", "", deleted = true))
    }

    /** Tandai hapus. [sha] adalah sha file di GitHub. */
    fun delete(repo: Repo, path: String, sha: String) {
        val old = load(repo, path)
        when {
            // File hasil rename: yang dihapus adalah file asalnya.
            old != null && old.from.isNotEmpty() -> {
                remove(repo, path)
                keepDeleted(repo, path, old)
                save(repo, old.from, Doc(old.fromSha, "", "", deleted = true))
            }
            // File baru, atau pengisi path yang sudah dipindah: cukup buang drafnya.
            old != null && (old.sha.isEmpty() || movedAway(repo, path)) -> remove(repo, path)
            else -> save(repo, path, (old ?: Doc(sha, "", "")).copy(blob = "", deleted = true))
        }
    }

    /**
     * Ubah nama. [current] adalah isi file sekarang; untuk file teks isi base dan text
     * agar tetap bisa diedit, untuk file biner cukup sha-nya.
     */
    fun rename(repo: Repo, path: String, to: String, current: Doc) {
        if (path == to) return
        val old = load(repo, path) ?: current
        val replaced = load(repo, to)?.takeIf { it.deleted }?.sha.orEmpty()
        val moved = when {
            old.from.isNotEmpty() || old.sha.isEmpty() -> old
            // Path ini sudah dipindah draf lain, jadi isinya diperlakukan sebagai file baru.
            movedAway(repo, path) -> old.copy(sha = "", base = "")
            else -> old.copy(sha = "", from = path, fromSha = old.sha)
        }
        remove(repo, path)
        keepDeleted(repo, path, old)
        if (to == moved.from) save(repo, to, moved.copy(sha = moved.fromSha, from = "", fromSha = ""))
        else save(repo, to, moved.copy(sha = replaced))
    }
}
