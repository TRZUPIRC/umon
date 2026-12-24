package com.upirc.trzup

private const val BLOCK = 40
private val COMMON = setOf(
    "yang", "dan", "untuk", "dengan", "dari", "pada", "ini", "itu", "agar", "supaya", "jadi", "jangan", "bisa", "ada",
    "tidak", "buat", "ubah", "ganti", "tambah", "tambahkan", "perbaiki", "hapus", "file", "kode", "baris", "the", "and", "for"
)

/** Potongan file besar untuk AI: [shown] dari [total] baris. [text] memuat penanda baris. */
class Excerpt(val text: String, val shown: Int, val total: Int)

/**
 * null berarti file dikirim utuh: tidak besar, atau tidak ada bagian yang cocok dan masih muat utuh.
 * Dibuat dari isi terbaru (termasuk draf), bukan dari indeks tersimpan yang bisa basi.
 */
fun excerpt(path: String, source: String, query: String): Excerpt? {
    if (source.length <= AI_BIG) return null
    val lines = source.replace("\r\n", "\n").removeSuffix("\n").split('\n')
    val blocks = lines.chunked(BLOCK).map { it.joinToString("\n") }
    // Baris yang disebut log build (Nama.kt:123) paling penting.
    val name = Regex.escape(path.substringAfterLast('/'))
    val mentioned = Regex("(?<![A-Za-z0-9_])$name:(\\d+)").findAll(query)
        .mapNotNull { it.groupValues[1].toIntOrNull() }.filter { it in 1..lines.size }
        .map { (it - 1) / BLOCK }.toList()
    // Kata dari nama file cocok di mana-mana, jadi tidak membantu memilih bagian.
    val wanted = terms(query).toSet() - terms(path).toSet() - COMMON
    val ranked = rankChunks(wanted) { add -> blocks.forEachIndexed { i, text -> add(Chunk("", i, text)) } }.map { it.line }
    val hits = (mentioned + ranked).distinct()
    if (hits.isEmpty() && source.length <= AI_ONE_FILE) return null

    val chosen = sortedSetOf<Int>()
    var used = 0
    fun take(i: Int) {
        if (i !in blocks.indices || i in chosen || used + blocks[i].length > AI_PART) return
        chosen.add(i)
        used += blocks[i].length
    }
    take(0) // package dan import
    // Tiga temuan teratas beserta tetangganya, agar satu fungsi tidak terpotong.
    hits.take(3).forEach { take(it) }
    hits.take(3).forEach { take(it + 1); take(it - 1) }
    hits.forEach { take(it) }
    if (hits.isEmpty()) blocks.indices.forEach { take(it) }
    if (chosen.isEmpty()) return null

    var shown = 0
    val text = buildString {
        append("[SEBAGIAN: file besar, hanya potongan yang relevan. Baris berawalan @@ adalah penanda, bukan isi file.]")
        chosen.forEach { i ->
            if (i - 1 !in chosen) {
                var end = i
                while (end + 1 in chosen) end++
                append("\n@@ baris ${i * BLOCK + 1}-${minOf((end + 1) * BLOCK, lines.size)} dari ${lines.size} @@")
            }
            append('\n').append(blocks[i])
            shown += minOf(BLOCK, lines.size - i * BLOCK)
        }
    }
    return Excerpt(text, shown, lines.size)
}
