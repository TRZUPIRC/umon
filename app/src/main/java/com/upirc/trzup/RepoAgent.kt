package com.upirc.trzup

/** Satu perubahan usulan untuk satu file. [sha] kosong berarti file baru. */
data class FileChange(
    val path: String, val sha: String, val base: String,
    val before: String, val after: String, val edits: List<Edit>
)

private const val MULTI_RULES = """Kamu asisten coding untuk satu repositori. Kerjakan hanya yang diminta, sekecil mungkin.
Untuk MENGUBAH file yang isinya diberikan:
=== FILE: path
<<<<<<< SEARCH
baris asli yang persis sama dan unik
=======
baris pengganti
>>>>>>> REPLACE
=== END
Untuk MEMBUAT file baru, mengisi file kosong, atau menulis ulang sebagian besar file yang isinya diberikan:
=== NEW: path
seluruh isi file, lengkap dan tidak disingkat
=== END
File yang isinya bertanda SEBAGIAN hanya boleh diubah dengan === FILE, dilarang === NEW. SEARCH harus unik di seluruh file, jadi sertakan cukup baris di sekitarnya.
Boleh beberapa file. Setiap blok wajib ditutup === END. Jangan memakai pagar ``` dan jangan menulis penjelasan di luar blok."""

/**
 * Bagian tetap, sama persis untuk memilih file, rencana, dan perubahan agar cache-nya terpakai bersama.
 * [context] berisi aturan proyek, peta, dan catatan.
 */
fun fixedPrompt(context: String, paths: List<String>): String = buildString {
    appendLine(MULTI_RULES)
    // Web tanpa server: beri tahu cara memakai database di perangkat.
    if (paths.any { it.endsWith(".html") } && paths.none { it.endsWith("package.json") || it.endsWith(".php") })
        appendLine("Web ini berjalan tanpa server. Bila butuh database, pakai sql.js dari CDN dan simpan hasil export ke IndexedDB.")
    appendLine()
    append(context)
    appendLine("[Daftar file]")
    paths.take(400).forEach { appendLine(it) }
}

/** Urut path, bukan urutan pilihan AI, agar pilihan yang sama menghasilkan teks yang sama. */
private fun filesPrompt(files: Map<String, String>): String = buildString {
    files.toSortedMap().forEach { (path, text) -> appendLine("\n[Isi $path]\n" + text.replace("\r\n", "\n")) }
}

private fun taskPrompt(instruction: String, order: String, previous: List<String>, extra: String): String = buildString {
    if (instruction.isNotEmpty()) appendLine("\n$instruction")
    if (previous.isNotEmpty()) appendLine("\n[Perintah sebelumnya]\n" + previous.joinToString("\n"))
    if (extra.isNotEmpty()) appendLine(extra)
    appendLine("\n[Perintah]\n$order")
}

fun pickPrompt(fixed: String, order: String, previous: List<String>, extra: String = "") = Prompt(
    fixed = fixed,
    task = taskPrompt(
        "Untuk balasan ini JANGAN mengubah file dan JANGAN memakai format blok di atas.\n" +
            "Pilih file yang isinya perlu dibaca untuk mengerjakan perintah (maksimal $AI_FILES).\n" +
            "Sertakan file yang sudah ada bila akan diubah atau ditulis ulang (misalnya index.html untuk web).\n" +
            "Balas hanya daftar path, satu per baris. Jika hanya perlu membuat file baru, balas: -\n" +
            "Di baris terakhir tulis CARI: diikuti nama fungsi, kelas, atau kata dalam kode yang terkait perintah (lihat peta), dipisah spasi.",
        order, previous, extra
    ),
    low = true
)

fun planPrompt(fixed: String, files: Map<String, String>, order: String, previous: List<String>, extra: String = "") = Prompt(
    fixed = fixed,
    files = filesPrompt(files),
    task = taskPrompt(
        "Untuk balasan ini JANGAN memakai format blok di atas. Susun rencana untuk perintah di bawah, tanpa menulis kode atau isi file.\n" +
            "Jawab ringkas dalam bahasa Indonesia tanpa markdown: langkah-langkahnya, lalu daftar file yang diubah atau dibuat beserta alasannya (maksimal $AI_FILES).",
        order, previous, extra
    )
)

fun parsePicks(reply: String, paths: List<String>): List<String> {
    val known = paths.toSet()
    return reply.lines().map { it.trim().trimStart('-', '*', ' ').trim('`') }
        .filter { it in known }.distinct().take(AI_FILES)
}

/** Kata dari baris CARI, untuk memilih potongan file besar. */
fun searchWords(reply: String): String = reply.lines().map { it.trim().trimStart('-', '*', ' ') }
    .filter { it.startsWith("CARI:", ignoreCase = true) }.joinToString(" ") { it.substringAfter(':') }

/** Bagian tetap sama persis dengan permintaan pertama, jadi cache-nya terpakai lagi. */
fun repairPrompt(
    fixed: String, files: Map<String, String>, order: String, previous: List<String>, extra: String, note: String
) = Prompt(fixed = fixed, files = filesPrompt(files), task = taskPrompt(note, order, previous, extra))

fun changePrompt(fixed: String, files: Map<String, String>, order: String, previous: List<String>, extra: String = "") =
    Prompt(fixed = fixed, files = filesPrompt(files), task = taskPrompt("", order, previous, extra))

private val HEADER = Regex("(?m)^=== (FILE|NEW): *(.+?) *$")
private val END = Regex("(?m)^=== END *$")

private fun safePath(path: String) =
    path.isNotBlank() && !path.startsWith("/") && path.split("/").none { it.isBlank() || it == ".." || it == ".git" }

/** Isi satu blok, tanpa penutup dan tanpa pagar ``` yang sering ditambahkan model. */
private fun blockBody(raw: String, path: String): String {
    val end = END.findAll(raw).lastOrNull()
    var lines = raw.substring(0, end?.range?.first ?: raw.length).removePrefix("\n").trimEnd().lines()
    // Di file Markdown, pagar ``` adalah bagian dari isi.
    if (path.endsWith(".md")) return lines.joinToString("\n")
    if (lines.firstOrNull()?.startsWith("```") == true) {
        lines = lines.drop(1)
        lines = lines.dropLastWhile { it.trim() == "```" || it.isBlank() }
    } else if (end == null && lines.lastOrNull()?.trim() == "```" && lines.count { it.startsWith("```") } % 2 == 1) {
        lines = lines.dropLast(1)
    }
    return lines.joinToString("\n")
}

/** Satu file yang bloknya tidak bisa diterapkan. [problem] id pesan alasannya, [detail] keterangan tambahan. */
class Failure(val path: String, val problem: Int, val detail: String = "")

/**
 * [changes] null bila ada yang gagal; [problem], [path], dan [detail] milik kegagalan pertama.
 * [good] yang berhasil, [failed] yang gagal (satu per path), [blocks] blok asli dari AI per path.
 */
class Parsed(
    val changes: List<FileChange>?, val problem: Int = 0, val path: String = "", val detail: String = "",
    val good: List<FileChange> = emptyList(), val failed: List<Failure> = emptyList(),
    val blocks: Map<String, String> = emptyMap()
)

fun parsed(good: List<FileChange>, failed: List<Failure>, blocks: Map<String, String>): Parsed {
    val first = failed.firstOrNull()
    return if (first == null) Parsed(good, good = good, blocks = blocks)
    else Parsed(null, first.problem, first.path, first.detail, good, failed, blocks)
}

/**
 * Tiap blok diperiksa sendiri agar yang gagal bisa diminta ulang; penulisan tetap semua atau tidak sama sekali.
 * [partial] berisi file yang hanya dibaca sebagian oleh AI.
 */
fun parseChanges(reply: String, paths: List<String>, files: Map<String, Doc>, partial: Set<String> = emptySet()): Parsed {
    val text = reply.replace("\r\n", "\n")
    val headers = HEADER.findAll(text).toList()
    if (headers.isEmpty()) return Parsed(null, R.string.no_block)
    val good = mutableListOf<FileChange>()
    val failed = LinkedHashMap<String, Failure>()
    val blocks = LinkedHashMap<String, String>()
    headers.forEachIndexed { index, header ->
        val kind = header.groupValues[1]
        val path = header.groupValues[2].trim('`', '*', ' ')
        val next = headers.getOrNull(index + 1)?.range?.first ?: text.length
        val body = blockBody(text.substring(header.range.last + 1, next), path)
        val block = "=== $kind: $path\n$body\n=== END"
        blocks[path] = blocks[path]?.let { "$it\n$block" } ?: block
        fun fail(problem: Int) {
            failed.getOrPut(path) { Failure(path, problem) }
        }
        val doc = files[path]
        if (kind == "FILE") {
            if (doc == null) return@forEachIndexed fail(R.string.not_read)
            val proposal = parseProposal(body, doc.text)
                ?: return@forEachIndexed fail(if (path in partial) R.string.search_failed_part else R.string.search_failed)
            good.add(FileChange(path, doc.sha, doc.base, doc.text, proposal.result, proposal.edits))
        } else {
            if (!safePath(path)) return@forEachIndexed fail(R.string.bad_path)
            // Menimpa utuh hanya boleh bila AI sudah membaca isi lamanya.
            if (path in paths && doc == null) return@forEachIndexed fail(R.string.not_read)
            if (path in partial) return@forEachIndexed fail(R.string.partial_overwrite)
            if (body.isBlank()) return@forEachIndexed fail(R.string.empty_block)
            val old = doc?.text.orEmpty()
            val content = body.trimEnd('\n') + "\n"
            val after = if ("\r\n" in old) content.replace("\n", "\r\n") else content
            val edit = Edit(old.replace("\r\n", "\n").trimEnd('\n'), content.trimEnd('\n'))
            good.add(FileChange(path, doc?.sha.orEmpty(), doc?.base.orEmpty(), old, after, listOf(edit)))
        }
    }
    good.groupBy { it.path }.filter { it.value.size > 1 }.keys.forEach {
        failed.getOrPut(it) { Failure(it, R.string.repeated_path) }
    }
    // Satu blok gagal membuat seluruh file itu dianggap gagal.
    return parsed(good.filter { it.path !in failed }, failed.values.toList(), blocks)
}
