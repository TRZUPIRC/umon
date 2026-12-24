package com.upirc.trzup

import java.net.URLEncoder
import org.json.JSONArray
import org.json.JSONObject

private data class Item(val mode: String, val type: String, val sha: String)

/**
 * Batalkan commit [sha] sebagai commit baru di cabang aktif. Cabang hanya digeser di langkah
 * terakhir, jadi bila ada satu file bentrok tidak ada yang berubah. Commit gabungan dibatalkan
 * terhadap induk pertamanya.
 */
fun revertCommit(repo: Repo, token: String, sha: String) {
    fun call(path: String, method: String = "GET", body: JSONObject? = null) =
        JSONObject(request("${repo.name}/git/$path", "application/vnd.github+json", token, method, body))

    fun files(tree: String): Map<String, Item> {
        val json = call("trees/$tree?recursive=1")
        check(!json.optBoolean("truncated")) { "Repo terlalu besar, commit tidak bisa dibatalkan dengan aman" }
        val array = json.getJSONArray("tree")
        return List(array.length()) { array.getJSONObject(it) }.filter { it.getString("type") != "tree" }
            .associate { it.getString("path") to Item(it.getString("mode"), it.getString("type"), it.getString("sha")) }
    }
    fun treeOf(commit: JSONObject) = commit.getJSONObject("tree").getString("sha")

    val branch = repo.branch.split("/").joinToString("/") { URLEncoder.encode(it, "UTF-8") }
    val head = call("ref/heads/$branch").getJSONObject("object").getString("sha")
    val target = call("commits/$sha")
    val parents = target.getJSONArray("parents")
    check(parents.length() > 0) { "Commit pertama tidak bisa dibatalkan" }
    val headTree = treeOf(call("commits/$head"))
    val now = files(headTree)
    val after = files(treeOf(target))
    val before = files(treeOf(call("commits/${parents.getJSONObject(0).getString("sha")}")))

    /** Isi teks utuh, atau null bila biner. */
    fun text(item: Item) = fetchBlob(repo, item.sha, token).takeUnless { '\u0000' in it || '\uFFFD' in it }

    val entries = JSONArray()
    val conflicts = mutableListOf<String>()
    val removed = mutableSetOf<String>()
    val restored = mutableListOf<String>()
    fun entry(path: String, item: Item) = JSONObject().put("path", path).put("mode", item.mode).put("type", item.type)
        .also { entries.put(it) }

    for (path in (before.keys + after.keys).sorted()) {
        val old = before[path]
        val new = after[path]
        val current = now[path]
        if (old == new || current == old) continue // tidak diubah commit ini, atau sudah kembali
        if (current == new) {
            if (old == null) {
                entry(path, new!!).put("sha", JSONObject.NULL)
                removed += path
            } else {
                entry(path, old).put("sha", old.sha)
                restored += path
            }
            continue
        }
        // Diubah lagi sesudahnya: coba gabungkan baris yang tidak tumpang tindih.
        val merged = if (old != null && new != null && current != null && old.type == "blob" &&
            old.mode == new.mode && new.mode == current.mode && old.mode.startsWith("100")
        ) {
            val base = text(new)
            val mine = text(current)
            val theirs = text(old)
            if (base == null || mine == null || theirs == null) null else merge3(base, mine, theirs)
        } else null
        if (merged == null) conflicts += path else entry(path, current!!).put("content", merged)
    }
    // File yang dikembalikan tidak boleh menimpa folder, atau berada di bawah sebuah file.
    restored.filter { it !in now }.forEach { path ->
        val folder = now.keys.any { it.startsWith("$path/") && it !in removed }
        val parent = path.indices.filter { path[it] == '/' }.map { path.substring(0, it) }
            .any { it in now && it !in removed }
        if (folder || parent) conflicts += path
    }
    check(conflicts.isEmpty()) {
        "Bentrok, tidak ada yang diubah:\n" + conflicts.take(20).joinToString("\n") +
            if (conflicts.size > 20) "\n… +${conflicts.size - 20}" else ""
    }
    check(entries.length() > 0) { "Perubahan commit ini sudah tidak ada di cabang" }

    val tree = call("trees", "POST", JSONObject().put("base_tree", headTree).put("tree", entries)).getString("sha")
    val title = target.getString("message").substringBefore('\n')
    val commit = JSONObject().put("message", "Revert \"$title\"\n\nThis reverts commit $sha.")
        .put("tree", tree).put("parents", JSONArray().put(head))
    val created = call("commits", "POST", commit).getString("sha")
    call("refs/heads/$branch", "PATCH", JSONObject().put("sha", created).put("force", false))
}
