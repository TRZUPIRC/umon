package com.upirc.trzup

import java.net.URLEncoder
import org.json.JSONArray
import org.json.JSONObject

const val SAFE_BRANCH = "trzup-aman"
private const val ACCEPT = "application/vnd.github+json"

private fun send(repo: Repo, token: String, path: String, method: String = "GET", body: JSONObject? = null) =
    JSONObject(request("${repo.name}/$path", ACCEPT, token, method, body))

private fun encode(branch: String) = branch.split("/").joinToString("/") { URLEncoder.encode(it, "UTF-8") }

/** Gabungkan head ke base. false bila tidak ada yang perlu digabung. */
private fun merge(repo: Repo, token: String, base: String, head: String): Boolean = try {
    send(repo, token, "merges", "POST", JSONObject().put("base", base).put("head", head))
    true
} catch (e: IllegalStateException) {
    if (e.message != "HTTP 204") throw e
    false
}

fun startSafeBranch(repo: Repo, token: String): Repo {
    val head = send(repo, token, "git/ref/heads/${encode(repo.branch)}").getJSONObject("object").getString("sha")
    try {
        send(repo, token, "git/refs", "POST", JSONObject().put("ref", "refs/heads/$SAFE_BRANCH").put("sha", head))
    } catch (e: IllegalStateException) {
        if (e.message != "HTTP 422") throw e
        merge(repo, token, SAFE_BRANCH, repo.branch) // cabang sudah ada: samakan dulu dengan utama
    }
    return repo.copy(branch = SAFE_BRANCH, target = repo.branch)
}

fun mergeToMain(repo: Repo, token: String) = merge(repo, token, repo.target, repo.branch)

/** Commit baru yang mengembalikan isi ke sebelum commit terakhir. Riwayat tidak dihapus. */
fun undoLastCommit(repo: Repo, token: String) {
    val ref = encode(repo.branch)
    val head = send(repo, token, "git/ref/heads/$ref").getJSONObject("object").getString("sha")
    val last = send(repo, token, "git/commits/$head")
    val parent = last.getJSONArray("parents").getJSONObject(0).getString("sha")
    val tree = send(repo, token, "git/commits/$parent").getJSONObject("tree").getString("sha")
    val body = JSONObject().put("message", "Batalkan: ${last.getString("message").lineSequence().first()}")
        .put("tree", tree).put("parents", JSONArray().put(head))
    val sha = send(repo, token, "git/commits", "POST", body).getString("sha")
    send(repo, token, "git/refs/heads/$ref", "PATCH", JSONObject().put("sha", sha).put("force", false))
}

data class Commit(val sha: String, val message: String, val isMerge: Boolean)

/** Commit di cabang aktif yang belum ada di cabang utama, terbaru di atas. */
fun unmergedCommits(repo: Repo, token: String): List<Commit> {
    val array = send(repo, token, "compare/${encode(repo.target)}...${encode(repo.branch)}").getJSONArray("commits")
    return List(array.length()) {
        val o = array.getJSONObject(it)
        Commit(o.getString("sha"), o.getJSONObject("commit").getString("message").lineSequence().first(), o.getJSONArray("parents").length() > 1)
    }.reversed()
}

/**
 * Keluarkan commit terakhir dari cabang aman. Sebelum cabang dimundurkan,
 * commit itu diberi cabang cadangan supaya masih bisa dipulihkan.
 */
fun dropLastCommit(repo: Repo, token: String, sha: String): String {
    check(repo.branch == SAFE_BRANCH) { "Hanya untuk cabang aman" }
    val ref = encode(repo.branch)
    val head = send(repo, token, "git/ref/heads/$ref").getJSONObject("object").getString("sha")
    check(head == sha) { "Cabang sudah berubah, muat ulang daftarnya" }
    val parents = send(repo, token, "git/commits/$head").getJSONArray("parents")
    check(parents.length() == 1) { "Commit gabungan tidak bisa dibuang" }
    val backup = "trzup-buang-${head.take(10)}"
    try {
        send(repo, token, "git/refs", "POST", JSONObject().put("ref", "refs/heads/$backup").put("sha", head))
    } catch (e: IllegalStateException) {
        if (e.message != "HTTP 422") throw e // cadangan sudah ada
    }
    send(repo, token, "git/refs/heads/$ref", "PATCH", JSONObject().put("sha", parents.getJSONObject(0).getString("sha")).put("force", true))
    return backup
}
