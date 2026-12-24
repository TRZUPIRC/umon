package com.upirc.trzup

import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import org.json.JSONArray
import org.json.JSONObject

private const val CLAUDE_VERSION = "2023-06-01"

/** Wajib di API asli. Sudah termasuk token berpikir, jadi dibuat longgar. */
private const val CLAUDE_MAX_OUTPUT = 32_000

/** Header API asli Claude: key hanya lewat x-api-key, tanpa Bearer. */
fun HttpURLConnection.claudeHeaders(key: String) {
    setRequestProperty("x-api-key", key)
    setRequestProperty("anthropic-version", CLAUDE_VERSION)
}

private fun textBlock(text: String) = JSONObject().put("type", "text").put("text", text)

/** Batas cache: semua dari awal permintaan sampai blok ini disimpan 5 menit. */
private fun JSONObject.cached() = put("cache_control", JSONObject().put("type", "ephemeral"))

/** Bagian tetap di system, lalu isi file, gambar, dan perintah. Blok kosong tidak dikirim karena ditolak API. */
private fun claudeBody(model: String, prompt: Prompt, images: List<String>, effort: String): JSONObject {
    val content = JSONArray()
    if (prompt.files.isNotEmpty()) content.put(textBlock(prompt.files).cached())
    images.forEach {
        val source = JSONObject().put("type", "base64").put("media_type", "image/jpeg").put("data", it)
        content.put(JSONObject().put("type", "image").put("source", source))
    }
    content.put(textBlock(prompt.task))
    val message = JSONObject().put("role", "user").put("content", content)
    val body = JSONObject().put("model", model).put("max_tokens", CLAUDE_MAX_OUTPUT)
        .put("stream", true).put("messages", JSONArray().put(message))
        .put("output_config", JSONObject().put("effort", effort))
    if (prompt.fixed.isNotEmpty()) body.put("system", JSONArray().put(textBlock(prompt.fixed).cached()))
    return body
}

/**
 * Kirim satu perintah ke /messages secara streaming, agar balasan panjang tidak putus karena batas waktu.
 * Mengembalikan teks beserta rincian token.
 */
fun claudeChat(base: String, model: String, key: String, prompt: Prompt, images: List<String>, effort: String): Reply {
    val body = claudeBody(model, prompt, images, effort)
    return try {
        stream(base, key, body)
    } catch (e: HttpError) {
        // Sebagian model tidak mengenal effort: kirim ulang sekali tanpanya.
        if (e.code != 400 || "effort" !in e.message.orEmpty()) throw e
        body.remove("output_config")
        stream(base, key, body)
    }
}

private fun stream(base: String, key: String, body: JSONObject): Reply {
    val connection = URL("$base/messages").openConnection() as HttpURLConnection
    try {
        connection.connectTimeout = 15000
        // Berlaku per jeda antar data, bukan untuk seluruh balasan.
        connection.readTimeout = 300_000
        connection.claudeHeaders(key)
        connection.doOutput = true
        connection.setRequestProperty("Content-Type", "application/json")
        connection.outputStream.use { it.write(body.toString().toByteArray()) }
        val code = connection.responseCode
        if (code != 200) {
            val detail = connection.errorStream?.bufferedReader()?.use { it.readText() }.orEmpty()
            throw HttpError(code, detail.take(300))
        }
        return connection.inputStream.bufferedReader().use { readClaudeStream(it.lineSequence()) }
    } finally {
        connection.disconnect()
    }
}

/** Hanya blok teks yang diambil; blok berpikir diabaikan. */
private fun readClaudeStream(lines: Sequence<String>): Reply {
    val reply = StringBuilder()
    var usage = Usage(calls = 1)
    var stop = ""
    var done = false
    for (line in lines) {
        if (!line.startsWith("data:")) continue
        val event = JSONObject(line.substring(5).trim())
        when (event.optString("type")) {
            "message_start" -> event.getJSONObject("message").optJSONObject("usage")?.let {
                usage = usage.copy(
                    input = it.optLong("input_tokens"), output = it.optLong("output_tokens"),
                    cacheWrite = it.optLong("cache_creation_input_tokens"),
                    cacheRead = it.optLong("cache_read_input_tokens")
                )
            }
            "content_block_delta" -> {
                val delta = event.getJSONObject("delta")
                if (delta.optString("type") == "text_delta") reply.append(delta.getString("text"))
            }
            "message_delta" -> {
                stop = event.getJSONObject("delta").optString("stop_reason")
                event.optJSONObject("usage")?.let { usage = usage.copy(output = it.optLong("output_tokens", usage.output)) }
            }
            "message_stop" -> done = true
            // Error di tengah stream diberi kode HTTP agar pindah profil tetap jalan.
            "error" -> {
                val error = event.getJSONObject("error")
                val code = when (error.optString("type")) {
                    "rate_limit_error" -> 429
                    "overloaded_error" -> 529
                    "invalid_request_error" -> 400
                    else -> 500
                }
                throw HttpError(code, error.optString("message").take(300))
            }
        }
        if (done) break
    }
    if (!done) throw IOException("Sambungan terputus sebelum balasan Claude selesai")
    val cut = stop == "max_tokens" || stop == "model_context_window_exceeded"
    // Tidak dilempar di sini, agar tokennya tetap tercatat.
    val problem = when {
        stop == "refusal" -> "Claude menolak perintah ini. Ubah kalimat perintah atau ganti model."
        !cut && reply.isEmpty() -> "Balasan Claude kosong"
        else -> null
    }
    return Reply(reply.toString(), usage, cut, problem)
}
