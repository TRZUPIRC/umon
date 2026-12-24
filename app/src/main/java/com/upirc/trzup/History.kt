package com.upirc.trzup

import android.content.Context
import java.io.File
import java.net.URLEncoder
import java.security.MessageDigest
import org.json.JSONArray
import org.json.JSONObject

data class Snapshot(val time: Long, val text: String)

/** Menyimpan 10 cadangan terakhir per file. */
class History(context: Context, repo: Repo, path: String) {
    private val dir = File(context.filesDir, "history").apply { mkdirs() }
    private val file = File(
        dir,
        MessageDigest.getInstance("SHA-256")
            .digest(URLEncoder.encode("${repo.name}:${repo.target.ifEmpty { repo.branch }}:$path", "UTF-8").toByteArray())
            .joinToString("") { "%02x".format(it) }
    )

    fun list(): List<Snapshot> = runCatching {
        val array = JSONArray(file.readText())
        List(array.length()) {
            val o = array.getJSONObject(it)
            Snapshot(o.getLong("time"), o.getString("text"))
        }
    }.getOrDefault(emptyList())

    fun add(text: String) {
        val old = list()
        if (old.firstOrNull()?.text == text) return
        val array = JSONArray()
        (listOf(Snapshot(System.currentTimeMillis(), text)) + old).take(10).forEach {
            array.put(JSONObject().put("time", it.time).put("text", it.text))
        }
        val temp = File(dir, "${file.name}.tmp")
        // Penyimpanan penuh tidak boleh menutup aplikasi.
        runCatching {
            temp.writeText(array.toString())
            temp.renameTo(file)
        }
    }
}
