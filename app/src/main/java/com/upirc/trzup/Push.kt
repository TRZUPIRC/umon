package com.upirc.trzup

import java.net.URLEncoder
import org.json.JSONArray
import org.json.JSONObject

private const val JSON = "application/vnd.github+json"

/** Satu commit untuk semua draf. Mengembalikan daftar file bentrok; kosong berarti berhasil. */
fun pushDrafts(repo: Repo, token: String, message: String, drafts: List<Pair<String, Doc>>): List<String> {
    fun call(path: String, method: String = "GET", body: JSONObject? = null) =
        JSONObject(request("${repo.name}/git/$path", JSON, token, method, body))

    val branch = repo.branch.split("/").joinToString("/") { URLEncoder.encode(it, "UTF-8") }
    val head = call("ref/heads/$branch").getJSONObject("object").getString("sha")
    val base = call("commits/$head").getJSONObject("tree").getString("sha")
    val array = call("trees/$base?recursive=1").getJSONArray("tree")
    val remote = List(array.length()) { array.getJSONObject(it) }.associateBy { it.getString("path") }

    fun remoteSha(path: String) = remote[path]?.getString("sha") ?: ""
    val conflicts = drafts.filter { (path, doc) ->
        remoteSha(path) != doc.sha || (doc.from.isNotEmpty() && remoteSha(doc.from) != doc.fromSha)
    }.map { it.first }
    if (conflicts.isNotEmpty()) return conflicts

    val written = drafts.map { it.first }.toSet()
    val entries = JSONArray()
    fun entry(path: String, mode: String) = JSONObject().put("path", path).put("mode", mode).put("type", "blob")
        .also { entries.put(it) }
    drafts.forEach { (path, doc) ->
        val mode = (remote[path] ?: remote[doc.from])?.getString("mode") ?: "100644" // file baru
        val item = entry(path, mode)
        when {
            doc.deleted -> item.put("sha", JSONObject.NULL)
            doc.blob.isNotEmpty() -> {
                val body = JSONObject().put("content", doc.blob).put("encoding", "base64")
                item.put("sha", call("blobs", "POST", body).getString("sha"))
            }
            // Rename tanpa perubahan isi: pakai blob lama, tidak perlu unggah ulang.
            doc.from.isNotEmpty() && doc.text == doc.base -> item.put("sha", doc.fromSha)
            else -> item.put("content", doc.text)
        }
        // Path lama dihapus, kecuali ada draf lain yang mengisinya.
        if (doc.from.isNotEmpty() && doc.from !in written) entry(doc.from, mode).put("sha", JSONObject.NULL)
    }
    val tree = call("trees", "POST", JSONObject().put("base_tree", base).put("tree", entries)).getString("sha")
    val commit = JSONObject().put("message", message).put("tree", tree).put("parents", JSONArray().put(head))
    val sha = call("commits", "POST", commit).getString("sha")
    call("refs/heads/$branch", "PATCH", JSONObject().put("sha", sha).put("force", false))
    return emptyList()
}
