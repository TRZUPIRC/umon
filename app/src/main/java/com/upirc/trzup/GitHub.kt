package com.upirc.trzup

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONObject

class TokenStore(context: Context, name: String = "trzup_auth") {
    private val prefs = context.getSharedPreferences(name, Context.MODE_PRIVATE)

    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey("trzup_token", null) as? SecretKey)?.let { return it }
        val spec = KeyGenParameterSpec.Builder("trzup_token", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            .apply { init(spec) }.generateKey()
    }

    fun save(token: String) {
        if (token.isBlank()) {
            prefs.edit().clear().apply()
            return
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key()) }
        val data = cipher.doFinal(token.trim().toByteArray())
        prefs.edit()
            .putString("iv", Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .putString("data", Base64.encodeToString(data, Base64.NO_WRAP))
            .apply()
    }

    fun load(): String = runCatching {
        val iv = Base64.decode(prefs.getString("iv", null), Base64.NO_WRAP)
        val data = Base64.decode(prefs.getString("data", null), Base64.NO_WRAP)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, iv))
        String(cipher.doFinal(data))
    }.getOrDefault("")
}

/** Token khusus satu repositori, terenkripsi terpisah per id. */
fun repoTokens(context: Context, id: Long) = TokenStore(context, "trzup_repo_$id")

/** Token sendiri didahulukan; kalau kosong pakai token umum. */
fun tokenFor(context: Context, id: Long): String =
    repoTokens(context, id).load().ifEmpty { TokenStore(context).load() }

data class Node(val path: String, val isDir: Boolean, val sha: String, val size: Int)
data class Tree(val nodes: List<Node>, val truncated: Boolean)

fun request(
    path: String, accept: String, token: String,
    method: String = "GET", body: JSONObject? = null
): String = api("repos/$path", accept, token, method, body)

/** Untuk endpoint di luar /repos, misalnya user/repos. */
fun api(
    path: String, accept: String, token: String,
    method: String = "GET", body: JSONObject? = null
): String {
    val connection = URL("https://api.github.com/$path").openConnection() as HttpURLConnection
    try {
        connection.requestMethod = method
        connection.connectTimeout = 15000
        connection.readTimeout = 30000
        connection.setRequestProperty("Accept", accept)
        if (token.isNotEmpty()) connection.setRequestProperty("Authorization", "Bearer $token")
        if (body != null) {
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/json")
            connection.outputStream.use { it.write(body.toString().toByteArray()) }
        }
        val code = connection.responseCode
        // 204: berhasil tanpa isi (misalnya DELETE).
        check(code in 200..201 || code == 204) { "HTTP $code" }
        return connection.inputStream.bufferedReader().use { it.readText() }
    } finally {
        connection.disconnect()
    }
}

fun fetchTree(repo: Repo, token: String): Tree {
    val branch = URLEncoder.encode(repo.branch, "UTF-8")
    val json = JSONObject(request("${repo.name}/git/trees/$branch?recursive=1", "application/vnd.github+json", token))
    val array = json.getJSONArray("tree")
    val nodes = List(array.length()) { array.getJSONObject(it) }
        .filter { it.getString("type") != "commit" }
        .map { Node(it.getString("path"), it.getString("type") == "tree", it.getString("sha"), it.optInt("size")) }
    return Tree(nodes, json.optBoolean("truncated"))
}

fun fetchBlob(repo: Repo, sha: String, token: String): String =
    request("${repo.name}/git/blobs/$sha", "application/vnd.github.raw+json", token)
