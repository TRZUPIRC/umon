package com.upirc.trzup

import android.content.Context
import java.net.HttpURLConnection
import java.net.URL
import org.json.JSONArray
import org.json.JSONObject

/** [prefix] awalan key untuk mengenali penyedia; [prefer] potongan nama model pilihan; [fallback] bila daftar model gagal. */
enum class Provider(val title: String, val base: String, val prefix: String, val prefer: String, val fallback: String) {
    GEMINI("Gemini", "https://generativelanguage.googleapis.com/v1beta/openai", "AIza", "flash", ""),
    GROQ("Groq", "https://api.groq.com/openai/v1", "gsk_", "gpt-oss-120b", "openai/gpt-oss-120b"),
    OPENROUTER("OpenRouter", "https://openrouter.ai/api/v1", "sk-or-", "openrouter/free", "openrouter/free"),
    CLAUDE("Claude", "https://api.anthropic.com/v1", "sk-ant-", "claude-sonnet-5-6", "claude-sonnet-5-6"),
    CEREBRAS("Cerebras", "https://api.cerebras.ai/v1", "csk-", "gpt-oss", ""),
    NVIDIA("NVIDIA", "https://integrate.api.nvidia.com/v1", "nvapi-", "nemotron", ""),
    MISTRAL("Mistral", "https://api.mistral.ai/v1", "", "codestral-latest", "codestral-latest"),
    COHERE("Cohere", "https://api.cohere.ai/compatibility/v1", "", "command-a", "command-a-plus-05-2026"),
    /** API lain yang kompatibel OpenAI; alamatnya disimpan di profil. */
    CUSTOM("Lainnya", "", "", "", "")
}

/** Merapikan alamat tempelan; null bila tidak sah atau bukan https (key tidak boleh dikirim polos). */
fun customBase(input: String): String? {
    var url = input.trim().trimEnd('/').removeSuffix("/chat/completions").removeSuffix("/models").trimEnd('/')
    if ("://" !in url) url = "https://$url"
    return url.takeIf { it.startsWith("https://") && runCatching { URL(it).host }.getOrNull()?.contains('.') == true }
}

fun guessProvider(key: String): Provider? = Provider.entries.find { it.prefix.isNotEmpty() && key.startsWith(it.prefix) }

/** Model bawaan untuk key baru. Key yang ditolak dilempar agar tidak tersimpan. Panggil di thread IO. */
fun autoModel(provider: Provider, key: String, base: String = provider.base): String {
    val models = try {
        fetchModels(provider, key, base)
    } catch (e: Exception) {
        if (provider.fallback.isEmpty() || e is HttpError && e.code in listOf(400, 401, 403)) throw e
        return provider.fallback
    }
    if (provider == Provider.OPENROUTER) return provider.fallback
    val good = models.filter { it.id.contains(provider.prefer) && !it.id.contains("lite") }
    return (good.find { it.latest } ?: good.firstOrNull() ?: models.find { it.latest } ?: models.firstOrNull())?.id
        ?: provider.fallback.ifEmpty { error("Tidak ada model untuk key ini") }
}

data class Profile(
    val id: Long, val name: String, val provider: Provider, val model: String,
    val tokens: Long = 0, val emptyAt: Long = 0, val url: String = "",
    val usage: Usage = Usage()
) {
    val base get() = if (provider == Provider.CUSTOM) url else provider.base
}

class HttpError(val code: Int, detail: String) : Exception("HTTP $code $detail")

class AiStore(private val context: Context) {
    private val prefs = context.getSharedPreferences("trzup_ai", Context.MODE_PRIVATE)

    init {
        // Pindahkan key lama (satu per penyedia) menjadi profil.
        if (!prefs.contains("profiles")) {
            val old = Provider.entries.mapIndexedNotNull { i, p ->
                val key = TokenStore(context, "trzup_ai_${p.name}").load()
                if (key.isBlank()) return@mapIndexedNotNull null
                val profile = Profile(i + 1L, p.title, p, prefs.getString("model_${p.name}", "") ?: "")
                keys(profile.id).save(key)
                TokenStore(context, "trzup_ai_${p.name}").save("")
                profile
            }
            write(old)
            old.find { it.provider.name == prefs.getString("provider", null) }?.let { activate(it.id) }
        }
    }

    fun keys(id: Long) = TokenStore(context, "trzup_key_$id")

    fun list(): List<Profile> {
        val array = JSONArray(prefs.getString("profiles", "[]"))
        return List(array.length()) {
            val o = array.getJSONObject(it)
            Profile(
                o.getLong("id"), o.getString("name"), Provider.valueOf(o.getString("provider")),
                o.getString("model"), o.optLong("tokens"), o.optLong("emptyAt"), o.optString("url"),
                Usage.from(o.optJSONObject("usage"))
            )
        }
    }

    private fun write(profiles: List<Profile>) {
        val array = JSONArray()
        profiles.forEach {
            array.put(
                JSONObject().put("id", it.id).put("name", it.name).put("provider", it.provider.name)
                    .put("model", it.model).put("tokens", it.tokens).put("emptyAt", it.emptyAt).put("url", it.url)
                    .put("usage", it.usage.toJson())
            )
        }
        prefs.edit().putString("profiles", array.toString()).apply()
    }

    /** Hanya satu id yang disimpan, jadi hanya satu profil bisa aktif. */
    fun activate(id: Long) = prefs.edit().putLong("active", id).apply()

    fun active(): Profile? = list().find { it.id == prefs.getLong("active", 0) }

    fun save(profile: Profile, key: String) {
        keys(profile.id).save(key)
        val all = list()
        write(if (all.any { it.id == profile.id }) all.map { if (it.id == profile.id) profile else it } else all + profile)
        if (active() == null) activate(profile.id)
    }

    fun delete(id: Long) {
        keys(id).save("")
        write(list().filterNot { it.id == id })
    }

    private fun change(id: Long, edit: (Profile) -> Profile) =
        write(list().map { if (it.id == id) edit(it) else it })

    /** Effort Claude untuk tugas yang tidak selalu rendah: false = Normal (medium), true = Hemat (low). */
    var saver: Boolean
        get() = prefs.getBoolean("saver", false)
        set(value) = prefs.edit().putBoolean("saver", value).apply()

    /** [images] berisi JPEG dalam base64. */
    /** Kena limit: coba profil resmi lain, lalu mode salin-tempel. */
    fun ask(profile: Profile, prompt: String, images: List<String> = emptyList(), meter: Meter? = null): String =
        ask(profile, Prompt(prompt), images, meter)

    fun ask(profile: Profile, prompt: Prompt, images: List<String> = emptyList(), meter: Meter? = null): String {
        val recent = System.currentTimeMillis() - 3_600_000
        val others = list().filter { it.id != profile.id && it.emptyAt < recent && keys(it.id).load().isNotBlank() }
        var limited = false
        var failure: HttpError? = null
        for (next in listOf(profile) + others) {
            try {
                return askOne(next, prompt, images, meter).also { if (next.id != profile.id) activate(next.id) }
            } catch (e: HttpError) {
                // Limit, key ditolak, atau server bermasalah: coba profil berikutnya.
                if (e.code in listOf(402, 413, 429)) limited = true
                else if (e.code == 401 || e.code == 403 || e.code >= 500) failure = e
                else throw e
            }
        }
        // Tanpa satu pun limit, tampilkan error aslinya, bukan "kuota habis".
        if (!limited) failure?.let { throw it }
        return Manual.ask(prompt.text, images.isNotEmpty())
    }

    private fun askOne(profile: Profile, prompt: Prompt, images: List<String>, meter: Meter?): String {
        try {
            val effort = if (prompt.low || saver) "low" else "medium"
            val reply = chat(profile.base, profile.model, keys(profile.id).load().trim(), prompt, images, effort)
            change(profile.id) {
                it.copy(tokens = it.tokens + reply.usage.total, usage = it.usage + reply.usage, emptyAt = 0)
            }
            meter?.add(reply.usage)
            check(reply.problem == null) { reply.problem.orEmpty() }
            // Balasan yang terpotong tidak boleh diterapkan sebagian.
            check(!reply.cut) { context.getString(R.string.reply_cut) }
            return reply.text
        } catch (e: HttpError) {
            if (e.code == 402 || e.code == 429) change(profile.id) { it.copy(emptyAt = System.currentTimeMillis()) }
            throw e
        }
    }
}

private fun call(url: String, key: String, body: JSONObject? = null): JSONObject {
    val connection = URL(url).openConnection() as HttpURLConnection
    try {
        connection.connectTimeout = 15000
        // Perintah ke model bisa lama; permintaan daftar model tidak perlu ditunggu selama itu.
        connection.readTimeout = if (body == null) 90_000 else 300_000
        if (url.startsWith(Provider.CLAUDE.base)) connection.claudeHeaders(key)
        else connection.setRequestProperty("Authorization", "Bearer $key")
        if (body != null) {
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/json")
            connection.outputStream.use { it.write(body.toString().toByteArray()) }
        }
        val code = connection.responseCode
        if (code != 200) {
            val detail = connection.errorStream?.bufferedReader()?.use { it.readText() }.orEmpty()
            throw HttpError(code, detail.take(300))
        }
        return JSONObject(connection.inputStream.bufferedReader().use { it.readText() })
    } finally {
        connection.disconnect()
    }
}

data class ModelInfo(val id: String, val context: Long, val output: Long, val latest: Boolean = false)

private val NOT_CHAT = Regex("whisper|tts|embed|guard|imagen|veo|audio|aqa|orpheus|lyria")
private val VERSION = Regex("(?<![\\d.])\\d{1,2}(\\.\\d+)?(?![\\dbBkK.])")

private fun family(id: String) = id.substringAfter('/').takeWhile { it.isLetter() }
private fun version(id: String) = VERSION.find(id.substringAfter('/'))?.value?.toDoubleOrNull() ?: 0.0

/** Hanya model teks; dikelompokkan per keluarga, versi tertinggi di atas. */
fun fetchModels(provider: Provider, key: String, base: String = provider.base): List<ModelInfo> {
    // Daftar model Claude dibagi per halaman (bawaan 20).
    val page = if (base.startsWith(Provider.CLAUDE.base)) "?limit=1000" else ""
    val data = call("$base/models$page", key).getJSONArray("data")
    val all = List(data.length()) {
        val o = data.getJSONObject(it)
        ModelInfo(
            o.getString("id").removePrefix("models/"),
            o.optLong("context_window", o.optLong("context_length")), o.optLong("max_completion_tokens")
        )
    }.filter { (provider != Provider.OPENROUTER || it.id.endsWith(":free")) && !NOT_CHAT.containsMatchIn(it.id) }
    val top = all.groupBy { family(it.id) }.mapValues { group -> group.value.maxOf { version(it.id) } }
    return all.sortedWith(compareBy<ModelInfo> { family(it.id) }.thenByDescending { version(it.id) }.thenBy { it.id })
        .map { it.copy(latest = version(it.id) > 0 && version(it.id) == top[family(it.id)]) }
}

private fun chat(base: String, model: String, key: String, prompt: Prompt, images: List<String>, effort: String): Reply {
    if (base.startsWith(Provider.CLAUDE.base)) return claudeChat(base, model, key, prompt, images, effort)
    val text = prompt.text
    // Tanpa gambar, isi tetap teks biasa agar model non-vision tidak terganggu.
    val content: Any = if (images.isEmpty()) text else JSONArray().apply {
        put(JSONObject().put("type", "text").put("text", text))
        images.forEach {
            put(JSONObject().put("type", "image_url").put("image_url", JSONObject().put("url", "data:image/jpeg;base64,$it")))
        }
    }
    val message = JSONObject().put("role", "user").put("content", content)
    val body = JSONObject().put("model", model).put("messages", JSONArray().put(message))
    val json = call("$base/chat/completions", key, body)
    val choice = json.getJSONArray("choices").getJSONObject(0)
    val reply = choice.getJSONObject("message").getString("content")
    return Reply(reply, openAiUsage(json.optJSONObject("usage"), text, reply), choice.optString("finish_reason") == "length")
}

/** Rincian token dari API kompatibel OpenAI; diperkirakan 4 karakter per token bila server tidak memberi. */
private fun openAiUsage(usage: JSONObject?, prompt: String, reply: String): Usage {
    val sent = usage?.optLong("prompt_tokens") ?: 0
    val total = usage?.optLong("total_tokens") ?: 0
    if (usage == null || sent == 0L && total == 0L)
        return Usage(prompt.length / 4L, reply.length / 4L, calls = 1)
    val cached = usage.optJSONObject("prompt_tokens_details")?.optLong("cached_tokens") ?: 0
    // Sebagian server hanya memasukkan token berpikir ke total.
    val output = maxOf(usage.optLong("completion_tokens"), total - sent)
    return Usage(maxOf(sent - cached, 0), output, cacheRead = cached, calls = 1)
}
