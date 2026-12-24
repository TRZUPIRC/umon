package com.upirc.trzup

/** Blok dari AI yang berhasil disertakan sebagai acuan hanya bila sependek ini. */
private const val DONE_CONTEXT = 8_000

/** Hasil yang merusak sintaks dipindah ke daftar gagal. File yang memang sudah rusak sebelumnya dibiarkan. */
fun checked(result: Parsed): Parsed {
    val broken = result.good.mapNotNull { change ->
        val problem = checkSyntax(change.path, change.after)
        if (problem == null || checkSyntax(change.path, change.before) != null) null
        else Failure(change.path, R.string.syntax_stop, problem)
    }
    if (broken.isEmpty()) return result
    val paths = broken.map { it.path }.toSet()
    return parsed(result.good.filter { it.path !in paths }, result.failed + broken, result.blocks)
}

/** Path tidak sah tidak diminta ulang: balasan perbaikan hanya diterima untuk path yang sama. */
fun repairable(result: Parsed): Boolean =
    result.failed.isNotEmpty() && result.failed.none { it.problem == R.string.bad_path }

private fun reason(failure: Failure, sent: Boolean): String = when (failure.problem) {
    R.string.search_failed, R.string.search_failed_part ->
        "SEARCH tidak cocok persis dan unik dengan isi file, atau format blok salah"
    R.string.not_read ->
        if (sent) "isi file belum dibaca waktu itu, sekarang disertakan di atas" else "file belum ada, buat dengan === NEW"
    R.string.partial_overwrite -> "file hanya dibaca sebagian, pakai === FILE, dilarang === NEW"
    R.string.empty_block -> "blok kosong"
    R.string.repeated_path -> "path ditulis di lebih dari satu blok, gabungkan jadi satu blok"
    R.string.syntax_stop -> "hasilnya rusak: ${failure.detail}"
    else -> "blok tidak bisa diterapkan"
}

/** Keterangan untuk AI. [sent] file yang isinya disertakan lagi. Belum ada satu pun perubahan yang ditulis. */
fun repairNote(first: Parsed, sent: Set<String>): String = buildString {
    appendLine("[Perbaikan]")
    appendLine("Balasanmu untuk perintah di bawah gagal diterapkan pada file berikut. Isi file di atas belum berubah.")
    first.failed.forEach { appendLine("- ${it.path}: ${reason(it, it.path in sent)}") }
    appendLine("Kirim ulang HANYA blok untuk file tersebut dengan format yang sama; semua perubahan per file dalam satu blok.")
    if (first.good.isNotEmpty()) {
        appendLine("Blok file lain sudah diterima, jangan dikirim ulang: " + first.good.joinToString { it.path })
        val done = first.good.joinToString("\n") { first.blocks[it.path].orEmpty() }
        if (done.length <= DONE_CONTEXT) appendLine("\n[Blok yang sudah diterima, hanya acuan]\n$done")
    }
    appendLine("\n[Blok yang gagal]")
    first.failed.forEach { appendLine(first.blocks[it.path].orEmpty()) }
}

/** Gabungan yang berhasil dari balasan pertama dan perbaikannya. Blok untuk path lain di [second] diabaikan. */
fun combine(first: Parsed, second: Parsed): Parsed {
    val fixed = mutableListOf<FileChange>()
    val still = mutableListOf<Failure>()
    first.failed.forEach { old ->
        val change = second.good.find { it.path == old.path }
        if (change != null) fixed.add(change)
        else still.add(second.failed.find { it.path == old.path } ?: old)
    }
    return parsed(first.good + fixed, still, first.blocks + second.blocks)
}
