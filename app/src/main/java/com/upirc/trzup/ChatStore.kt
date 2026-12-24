package com.upirc.trzup

import android.content.Context
import java.io.File
import org.json.JSONArray
import org.json.JSONObject

private const val SAVED_TURNS = 30
private val TOKEN = Regex("(gh[pousr]_|github_pat_|sk-|gsk_|AIza)[A-Za-z0-9_\\-]{10,}")

/** Percakapan dan daftar "belum di-Keep" per repo, agar selamat saat aplikasi ditutup paksa. */
class ChatStore(context: Context) {
    private val dir = File(context.filesDir, "chat").apply { mkdirs() }

    private fun file(repo: Repo) = File(dir, "${repo.id}_${repo.name.replace('/', '_')}.json")

    fun load(repo: Repo): RepoChat {
        val chat = RepoChat()
        // Data rusak atau belum ada: mulai dengan percakapan kosong.
        runCatching {
            val root = JSONObject(file(repo).readText())
            val turns = root.getJSONArray("turns").objects().map { o ->
                Turn(o.getString("order"), o.optInt("images")).also { turn ->
                    turn.changes = o.getJSONArray("paths").strings().map { FileChange(it, "", "", "", "", emptyList()) }
                    turn.assets = o.getJSONArray("assets").strings()
                    turn.parts = o.optJSONArray("parts")?.strings().orEmpty()
                    turn.repaired = o.optJSONArray("repaired")?.strings().orEmpty()
                    o.optJSONObject("usage")?.let { turn.usage = Usage.from(it) }
                    o.optJSONObject("plan")?.let { p ->
                        turn.plan = TurnPlan(
                            p.getString("text"), p.getJSONArray("picks").strings(),
                            p.optString("task").ifEmpty { null }, p.optInt("count")
                        )
                    }
                    turn.note = o.optString("note").ifEmpty { null }
                        // Aplikasi tertutup selagi AI bekerja.
                        ?: if (turn.changes.isEmpty() && !o.has("plan")) "Terputus sebelum selesai. Kirim perintah lagi." else null
                }
            }
            val waiting = root.getJSONArray("waiting").objects().map { toPending(it) }
            root.getJSONArray("turns").objects().forEachIndexed { index, o ->
                o.optJSONObject("point")?.let { p ->
                    val drafts = p.getJSONArray("drafts").objects()
                        .associate { it.getString("path") to it.optJSONObject("doc")?.let { d -> toDoc(d) } }
                    turns[index].point = Point(drafts, p.getJSONArray("waiting").objects().map { toPending(it) })
                }
            }
            chat.turns.addAll(turns)
            chat.waiting.addAll(waiting)
            chat.kept = root.optBoolean("kept")
            chat.planMode = root.optBoolean("planMode")
            root.optJSONObject("task")?.let { t ->
                chat.task = NextTask(
                    t.getString("line"), t.getJSONArray("paths").strings().toSet(), t.getJSONArray("left").strings().toSet()
                )
            }
        }
        return chat
    }

    /** Membaca state Compose, jadi panggil di thread utama. */
    fun encode(chat: RepoChat): String {
        val turns = JSONArray()
        chat.turns.takeLast(SAVED_TURNS).forEach { turn ->
            val entry = JSONObject().put("order", turn.order.replace(TOKEN, "[disembunyikan]")).put("images", turn.imageCount)
                .put("note", turn.note.orEmpty())
                .put("paths", array(turn.changes.map { it.path })).put("assets", array(turn.assets))
                .put("parts", array(turn.parts)).put("repaired", array(turn.repaired))
            turn.usage?.let { entry.put("usage", it.toJson()) }
            turn.plan?.let {
                entry.put("plan", JSONObject().put("text", it.text.replace(TOKEN, "[disembunyikan]"))
                    .put("picks", array(it.picks)).put("task", it.task.orEmpty()).put("count", it.count))
            }
            turn.point?.let { point ->
                val drafts = JSONArray()
                point.drafts.forEach { (path, doc) ->
                    drafts.put(JSONObject().put("path", path).also { o -> doc?.let { o.put("doc", fromDoc(it)) } })
                }
                val before = JSONArray().also { list -> point.waiting.forEach { list.put(fromPending(it)) } }
                entry.put("point", JSONObject().put("drafts", drafts).put("waiting", before))
            }
            turns.put(entry)
        }
        val waiting = JSONArray()
        chat.waiting.forEach { waiting.put(fromPending(it)) }
        return JSONObject().put("turns", turns).put("waiting", waiting).put("kept", chat.kept).put("planMode", chat.planMode)
            .also { root ->
                chat.task?.let {
                    root.put("task", JSONObject().put("line", it.line)
                        .put("paths", array(it.paths.toList())).put("left", array(it.left.toList())))
                }
            }.toString()
    }

    private fun fromPending(item: Pending): JSONObject {
        val c = item.change
        val edits = JSONArray()
        c.edits.forEach { edits.put(JSONObject().put("before", it.before).put("after", it.after)) }
        val o = JSONObject().put("path", c.path).put("sha", c.sha).put("base", c.base)
            .put("before", c.before).put("after", c.after).put("edits", edits)
        item.restore?.let { o.put("restore", fromDoc(it)) }
        return o
    }

    private fun toPending(o: JSONObject): Pending {
        val edits = o.getJSONArray("edits").objects().map { Edit(it.getString("before"), it.getString("after")) }
        val change = FileChange(
            o.getString("path"), o.getString("sha"), o.getString("base"),
            o.getString("before"), o.getString("after"), edits
        )
        return Pending(change, o.optJSONObject("restore")?.let { toDoc(it) })
    }

    fun write(repo: Repo, data: String) {
        runCatching {
            val target = file(repo)
            val temp = File(dir, "${target.name}.tmp")
            temp.writeText(data)
            temp.renameTo(target)
        }
    }

    fun delete(repoId: Long) {
        dir.listFiles().orEmpty().filter { it.name.startsWith("${repoId}_") }.forEach { it.delete() }
    }

    private fun array(values: List<String>) = JSONArray().also { array -> values.forEach { array.put(it) } }
    private fun JSONArray.objects() = List(length()) { getJSONObject(it) }
    private fun JSONArray.strings() = List(length()) { getString(it) }

    private fun fromDoc(d: Doc) = JSONObject().put("sha", d.sha).put("base", d.base).put("text", d.text)
        .put("blob", d.blob).put("deleted", d.deleted).put("from", d.from).put("fromSha", d.fromSha)

    private fun toDoc(o: JSONObject) = Doc(
        o.getString("sha"), o.getString("base"), o.getString("text"),
        o.optString("blob"), o.optBoolean("deleted"), o.optString("from"), o.optString("fromSha")
    )
}
