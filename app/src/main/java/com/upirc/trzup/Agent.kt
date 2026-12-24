package com.upirc.trzup

data class Edit(val before: String, val after: String)
data class Proposal(val edits: List<Edit>, val result: String)

private const val RULES = """Kamu asisten coding. Ubah HANYA file target sesuai perintah.
Balas hanya dengan satu atau beberapa blok berikut, tanpa penjelasan:
<<<<<<< SEARCH
baris asli yang persis sama dan unik di file
=======
baris pengganti
>>>>>>> REPLACE
Buat blok sekecil mungkin. Konteks lain hanya referensi."""

fun buildPrompt(path: String, source: String, order: String, context: List<Chunk>): String = buildString {
    appendLine(RULES)
    context.forEach { appendLine("\n[Konteks ${it.path}:${it.line}]\n${it.text}") }
    appendLine("\n[File target $path]\n$source")
    appendLine("\n[Perintah]\n$order")
}

/** null bila balasan tidak bisa diterapkan dengan pasti. */
fun parseProposal(reply: String, original: String): Proposal? {
    val windows = "\r\n" in original
    var result = original.replace("\r\n", "\n")
    val pattern = Regex("<<<<<<< SEARCH\n(.*?)\n=======\n(.*?)\n?>>>>>>> REPLACE", RegexOption.DOT_MATCHES_ALL)
    val edits = pattern.findAll(reply.replace("\r\n", "\n"))
        .map { Edit(it.groupValues[1], it.groupValues[2]) }.toList()
    for (edit in edits) {
        val at = result.indexOf(edit.before)
        if (edit.before.isEmpty() || at < 0 || at != result.lastIndexOf(edit.before)) return null
        result = result.replaceRange(at, at + edit.before.length, edit.after)
    }
    // Blok terpotong (balasan AI tidak selesai) membatalkan seluruh usulan.
    if (edits.isEmpty() || edits.size != reply.split("<<<<<<< SEARCH").size - 1) return null
    return Proposal(edits, if (windows) result.replace("\n", "\r\n") else result)
}
