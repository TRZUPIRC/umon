package com.upirc.trzup

import android.content.Context
import android.util.Base64
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.json.JSONArray
import org.json.JSONObject

const val MIN_PASSWORD = 8
private const val ROUNDS = 600_000

/** PBKDF2-HMAC-SHA256 satu blok (32 byte). Ditulis sendiri karena API 24-25 tidak menyediakannya. */
private fun derive(password: String, salt: ByteArray): SecretKeySpec {
    val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(password.toByteArray(), "HmacSHA256")) }
    mac.update(salt)
    var block = mac.doFinal(byteArrayOf(0, 0, 0, 1))
    val result = block.copyOf()
    repeat(ROUNDS - 1) {
        block = mac.doFinal(block)
        for (i in result.indices) result[i] = (result[i].toInt() xor block[i].toInt()).toByte()
    }
    return SecretKeySpec(result, "AES")
}

private fun encode(data: ByteArray) = Base64.encodeToString(data, Base64.NO_WRAP)
private fun decode(text: String) = Base64.decode(text, Base64.NO_WRAP)

/** Daftar repo (beserta aturan dan task), token GitHub, dan profil AI beserta key, terenkripsi dengan [password]. */
fun createBackup(context: Context, password: String): String {
    val repos = JSONArray()
    RepoStore(context).load().forEach {
        repos.put(
            JSONObject().put("id", it.id).put("name", it.name).put("branch", it.branch)
                .put("target", it.target).put("token", repoTokens(context, it.id).load())
                .put("rules", localRules(context, it)).put("tasks", TaskStore.get(context, it))
        )
    }
    val ai = AiStore(context)
    val profiles = JSONArray()
    ai.list().forEach {
        profiles.put(
            JSONObject().put("id", it.id).put("name", it.name).put("provider", it.provider.name).put("url", it.url)
                .put("model", it.model).put("key", ai.keys(it.id).load())
        )
    }
    val plain = JSONObject().put("token", TokenStore(context).load()).put("repos", repos)
        .put("profiles", profiles).put("active", ai.active()?.id ?: 0L)

    val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
    // IV dibuat oleh Cipher.
    val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, derive(password, salt)) }
    val data = cipher.doFinal(plain.toString().toByteArray())
    return JSONObject().put("app", "trzup").put("version", 1)
        .put("salt", encode(salt)).put("iv", encode(cipher.iv)).put("data", encode(data)).toString()
}

/**
 * Gabungkan isi cadangan: yang sama diperbarui, yang lain dibiarkan, token kosong tidak menimpa.
 * Mengembalikan daftar repo hasil gabungan. Gagal dekripsi tidak mengubah apa pun.
 */
fun restoreBackup(context: Context, file: String, password: String): List<Repo> {
    val root = JSONObject(file)
    check(root.getString("app") == "trzup" && root.getInt("version") == 1)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.DECRYPT_MODE, derive(password, decode(root.getString("salt"))), GCMParameterSpec(128, decode(root.getString("iv"))))
    val plain = JSONObject(String(cipher.doFinal(decode(root.getString("data")))))

    plain.optString("token").let { if (it.isNotEmpty()) TokenStore(context).save(it) }

    val store = RepoStore(context)
    val repos = store.load().toMutableList()
    val savedRepos = plain.getJSONArray("repos")
    for (i in 0 until savedRepos.length()) {
        val o = savedRepos.getJSONObject(i)
        val saved = Repo(o.getLong("id"), o.getString("name"), o.getString("branch"), o.optString("target"))
        var at = repos.indexOfFirst { it.id == saved.id && it.name == saved.name }
        if (at < 0) at = repos.indexOfFirst { it.name == saved.name && it.branch == saved.branch }
        // Id lama dipertahankan agar percakapan tetap tersambung.
        val repo = if (at >= 0) saved.copy(id = repos[at].id) else saved
        if (at >= 0) repos[at] = repo else repos.add(repo)
        o.optString("token").let { if (it.isNotEmpty()) repoTokens(context, repo.id).save(it) }
        // Cadangan lama tidak punya dua isian ini; yang kosong tidak menimpa.
        o.optString("rules").let { if (it.isNotEmpty()) saveLocalRules(context, repo, it) }
        o.optString("tasks").let { if (it.isNotEmpty()) TaskStore.set(context, repo, it) }
    }
    store.save(repos)

    val ai = AiStore(context)
    val savedProfiles = plain.getJSONArray("profiles")
    for (i in 0 until savedProfiles.length()) {
        val o = savedProfiles.getJSONObject(i)
        val provider = Provider.valueOf(o.getString("provider"))
        val id = o.getLong("id")
        val name = o.getString("name")
        val model = o.getString("model")
        val url = o.optString("url")
        val all = ai.list()
        val old = all.find { it.name == name && it.provider == provider && it.model == model && it.url == url }
        // Id yang sudah dipakai profil lain tidak boleh ditimpa.
        val free = if (all.none { it.id == id }) id else all.maxOf { it.id } + 1
        val profile = old ?: Profile(free, name, provider, model, url = url)
        ai.save(profile, o.optString("key").ifEmpty { ai.keys(profile.id).load() })
        if (id == plain.optLong("active")) ai.activate(profile.id)
    }
    return repos
}
