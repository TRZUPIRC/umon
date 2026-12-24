package com.upirc.trzup

import org.json.JSONObject

/** Keadaan GitHub Pages satu repositori. */
data class Site(val url: String, val status: String, val branch: String, val path: String, val error: String)

private const val JSON = "application/vnd.github+json"

private fun JSONObject.text(name: String) = if (isNull(name)) "" else optString(name)

/** Situs selalu terbit dari cabang utama, bukan cabang aman. */
val Repo.mainBranch get() = target.ifEmpty { branch }

/** Folder sumber yang punya index.html: "/", "/docs", atau null bila tidak ada. */
fun pagesPath(nodes: List<Node>): String? = when {
    nodes.any { !it.isDir && it.path == "index.html" } -> "/"
    nodes.any { !it.isDir && it.path == "docs/index.html" } -> "/docs"
    else -> null
}

/** null bila Pages belum aktif. */
fun fetchSite(repo: Repo, token: String): Site? {
    val json = try {
        JSONObject(request("${repo.name}/pages", JSON, token))
    } catch (e: IllegalStateException) {
        if (e.message == "HTTP 404") return null
        throw e
    }
    // Build terakhir lebih akurat daripada status situs; gagal membacanya tidak fatal.
    val build = runCatching { JSONObject(request("${repo.name}/pages/builds/latest", JSON, token)) }.getOrNull()
    val source = json.optJSONObject("source")
    return Site(
        url = json.text("html_url"),
        status = build?.text("status").orEmpty().ifEmpty { json.text("status") },
        branch = source?.text("branch").orEmpty(),
        path = source?.text("path").orEmpty(),
        error = build?.optJSONObject("error")?.text("message").orEmpty()
    )
}

fun enablePages(repo: Repo, token: String, path: String) {
    val source = JSONObject().put("branch", repo.mainBranch).put("path", path)
    request("${repo.name}/pages", JSON, token, "POST", JSONObject().put("source", source))
}

/** Situs berhenti tayang; file di repositori tidak berubah. */
fun disablePages(repo: Repo, token: String) {
    request("${repo.name}/pages", JSON, token, "DELETE")
}
