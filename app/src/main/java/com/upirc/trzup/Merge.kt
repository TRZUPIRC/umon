package com.upirc.trzup

/** Baris [start] sampai sebelum [end] pada versi asal diganti [lines]. */
private data class Hunk(val start: Int, val end: Int, val lines: List<String>)

/** Di atas ini tabel perbandingan memakan terlalu banyak memori. */
private const val MAX_CELLS = 4_000_000L

/** null bila berkas terlalu besar untuk dibandingkan dengan aman. */
private fun changes(base: List<String>, other: List<String>): List<Hunk>? {
    var head = 0
    while (head < base.size && head < other.size && base[head] == other[head]) head++
    var tail = 0
    while (tail < base.size - head && tail < other.size - head && base[base.size - 1 - tail] == other[other.size - 1 - tail]) tail++
    val a = base.subList(head, base.size - tail)
    val b = other.subList(head, other.size - tail)
    if ((a.size + 1L) * (b.size + 1L) > MAX_CELLS) return null
    // Panjang urutan bersama terpanjang dari posisi (i, j) sampai akhir.
    val common = Array(a.size + 1) { IntArray(b.size + 1) }
    for (i in a.indices.reversed()) for (j in b.indices.reversed()) {
        common[i][j] = if (a[i] == b[j]) common[i + 1][j + 1] + 1 else maxOf(common[i + 1][j], common[i][j + 1])
    }
    val result = mutableListOf<Hunk>()
    var i = 0
    var j = 0
    var fromA = 0
    var fromB = 0
    fun close() {
        if (i > fromA || j > fromB) result.add(Hunk(head + fromA, head + i, b.subList(fromB, j).toList()))
    }
    while (i < a.size || j < b.size) {
        if (i < a.size && j < b.size && a[i] == b[j]) {
            close()
            i++
            j++
            fromA = i
            fromB = j
        } else if (j >= b.size || i < a.size && common[i + 1][j] >= common[i][j + 1]) i++
        else j++
    }
    close()
    return result
}

/**
 * Gabungan tiga arah per baris. null bila kedua pihak mengubah baris yang sama
 * atau bersebelahan, sehingga pilihan harus dibuat oleh pengguna.
 */
fun merge3(base: String, mine: String, theirs: String): String? {
    if (mine == theirs || theirs == base) return mine
    if (mine == base) return theirs
    fun lines(text: String) = text.replace("\r\n", "\n").split("\n")
    val origin = lines(base)
    val left = changes(origin, lines(mine)) ?: return null
    val right = changes(origin, lines(theirs)) ?: return null
    if (left.any { l -> right.any { r -> l != r && l.start <= r.end && r.start <= l.end } }) return null
    val result = origin.toMutableList()
    // Diterapkan dari bawah agar nomor baris di atasnya tidak bergeser.
    (left + right).distinct().sortedByDescending { it.start }.forEach {
        val part = result.subList(it.start, it.end)
        part.clear()
        part.addAll(it.lines)
    }
    val merged = result.joinToString("\n")
    return if ("\r\n" in theirs) merged.replace("\n", "\r\n") else merged
}
