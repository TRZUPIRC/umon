package com.upirc.trzup

import android.content.Context
import android.util.Base64
import android.webkit.WebResourceResponse
import androidx.compose.runtime.staticCompositionLocalOf
import java.net.HttpURLConnection
import java.net.URL

/** Alamat palsu (.invalid tidak pernah ada di internet) untuk file dari repo. */
const val PREVIEW_HOST = "trzup.invalid"
private const val ASSET_LIMIT = 2_000_000
/** Mesin SQLite (WASM) dan berkas database boleh lebih besar. */
private const val DATA_LIMIT = 5_000_000
private val DATA_TYPES = setOf("wasm", "sqlite", "sqlite3", "db")

// Hanya jenis aset web. File lain tidak disajikan ke skrip pratinjau.
private val TYPES = mapOf(
    "wasm" to "application/wasm", "sqlite" to "application/octet-stream",
    "sqlite3" to "application/octet-stream", "db" to "application/octet-stream",
    "html" to "text/html", "htm" to "text/html", "json" to "application/json",
    "css" to "text/css", "js" to "text/javascript", "mjs" to "text/javascript",
    "png" to "image/png", "jpg" to "image/jpeg", "jpeg" to "image/jpeg", "gif" to "image/gif",
    "webp" to "image/webp", "svg" to "image/svg+xml", "ico" to "image/x-icon",
    "woff" to "font/woff", "woff2" to "font/woff2", "ttf" to "font/ttf"
)
private val TEXT_TYPES = setOf("css", "js", "mjs", "svg", "json")

class PreviewAssets(private val context: Context, private val repo: Repo, private val token: String, private val nodes: List<Node>) {
    /** Alamat terpisah tiap repo, supaya data yang disimpan halaman tidak tercampur. */
    val host = "r${repo.id}.$PREVIEW_HOST"

    /** Dipanggil WebView di thread latar. Draf didahulukan, lalu GitHub. */
    fun open(path: String): WebResourceResponse {
        val extension = path.substringAfterLast('.').lowercase()
        val type = TYPES[extension] ?: return missing()
        val bytes = runCatching {
            val drafts = Drafts(context)
            val draft = drafts.load(repo, path)
            val data = when {
                draft == null -> if (drafts.movedAway(repo, path)) null
                    else nodes.find { it.path == path && !it.isDir && it.size <= if (extension in DATA_TYPES) DATA_LIMIT else ASSET_LIMIT }?.let { download(it.sha) }
                draft.deleted -> null
                draft.blob.isNotEmpty() -> Base64.decode(draft.blob, Base64.DEFAULT)
                draft.from.isNotEmpty() && draft.text == draft.base -> download(draft.fromSha)
                else -> draft.text.toByteArray()
            }
            // Aset yang tampak berisi key/token tidak diberikan ke skrip.
            data?.takeUnless { extension in TEXT_TYPES && findSecrets(String(it), savedSecrets(context)).isNotEmpty() }
        }.getOrNull() ?: return missing()
        return WebResourceResponse(type, if (extension in TEXT_TYPES || extension in setOf("html", "htm")) "UTF-8" else null, bytes.inputStream())
    }

    private fun missing() = WebResourceResponse("text/plain", "UTF-8", 404, "Not Found", emptyMap(), "".byteInputStream())

    private fun download(sha: String): ByteArray {
        val connection = URL("https://api.github.com/repos/${repo.name}/git/blobs/$sha").openConnection() as HttpURLConnection
        try {
            connection.connectTimeout = 15000
            connection.readTimeout = 30000
            connection.setRequestProperty("Accept", "application/vnd.github.raw+json")
            if (token.isNotEmpty()) connection.setRequestProperty("Authorization", "Bearer $token")
            check(connection.responseCode == 200) { "HTTP ${connection.responseCode}" }
            return connection.inputStream.use { it.readBytes() }
        } finally {
            connection.disconnect()
        }
    }
}

val LocalPreviewAssets = staticCompositionLocalOf<PreviewAssets?> { null }
