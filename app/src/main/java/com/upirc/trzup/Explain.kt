package com.upirc.trzup

private val RULES = listOf(
    "no longer available|is not found for API version" to "Model AI ini sudah tidak tersedia. Buka Model AI, ketuk pensil, Muat model, lalu pilih yang lain.",
    "HTTP 401" to "Token GitHub atau API key salah atau kedaluwarsa. Simpan ulang yang baru.",
    "HTTP 402" to "Saldo atau kuota API habis. Pindah ke profil AI lain.",
    "HTTP 403" to "Akses ditolak. Cek izin token, atau tunggu jika kena batas permintaan.",
    "HTTP 404" to "Tidak ditemukan. Cek nama repositori, branch, atau model, dan akses token.",
    "HTTP 409" to "Bentrok dengan isi terbaru di GitHub. Muat ulang lalu coba lagi.",
    "HTTP 422" to "Permintaan ditolak. Branch mungkin sudah berubah atau sudah ada.",
    "HTTP 429" to "Terlalu banyak permintaan. Tunggu sebentar atau ganti profil AI.",
    "HTTP 5\\d\\d" to "Server tujuan sedang bermasalah. Coba lagi nanti.",
    "Unable to resolve host" to "Tidak ada koneksi internet atau DNS gagal.",
    "(?i)timeout|timed out" to "Sambungan terlalu lama. Cek internet lalu coba lagi.",
    "Unresolved reference" to "Nama tidak dikenal. Biasanya import kurang, salah ketik, atau dependensi belum ditambahkan.",
    "(?i)type mismatch" to "Jenis data tidak cocok dengan yang diminta.",
    "No value passed for parameter" to "Ada argumen wajib yang belum diisi saat memanggil fungsi.",
    "No parameter (with name|named)|Cannot find a parameter" to "Nama argumen tidak ada di fungsi itu. Cek ejaan atau versi library.",
    "Too many arguments" to "Argumen yang dikirim lebih banyak daripada parameter fungsi.",
    "None of the (following )?(candidates|functions)" to "Tidak ada versi fungsi yang cocok dengan argumennya.",
    "Overload resolution ambiguity" to "Lebih dari satu fungsi cocok. Perjelas jenis argumennya.",
    "Conflicting overloads|Redeclaration" to "Nama yang sama dideklarasikan dua kali.",
    "Syntax error|Expecting |Missing '\\}" to "Salah penulisan. Cek kurung atau tanda koma di sekitar baris itu.",
    "@Composable invocations can only happen" to "Fungsi Composable dipanggil di luar konteks Composable, misalnya di dalam onClick.",
    "(?i)api is experimental|experimental material" to "API eksperimental. Tambahkan @OptIn yang disebut di pesan.",
    "'val' cannot be reassigned" to "Nilai val tidak bisa diubah. Pakai var atau state.",
    "Only safe \\(\\?\\.\\)" to "Nilai bisa null. Pakai ?. atau beri nilai cadangan.",
    "Smart cast to" to "Nilai bisa berubah setelah dicek. Simpan dulu ke val lokal.",
    "Could not (resolve|find) " to "Dependensi tidak bisa diunduh. Cek nama, versi, repositori, dan internet.",
    "Duplicate class" to "Dua dependensi membawa class yang sama. Samakan versinya atau buang salah satu.",
    "AAPT|resource .+ not found" to "Resource XML salah atau belum ada.",
    "OutOfMemoryError|Java heap space" to "Memori Gradle habis. Atur org.gradle.jvmargs di gradle.properties.",
    "SDK location not found" to "Lokasi Android SDK belum diatur di server build."
).map { Regex(it.first) to it.second }

/** Penjelasan lokal tanpa AI; null kalau pola tidak dikenal. */
fun explain(text: String): String? = RULES.firstOrNull { it.first.containsMatchIn(text) }?.second

fun explainAll(log: String): List<String> = log.lineSequence()
    .filter { !it.trimStart().startsWith("w:") }
    .mapNotNull(::explain).distinct().take(6).toList()

fun withHint(message: String?): String {
    val text = message.orEmpty()
    return explain(text)?.let { "$text\n\nArtinya: $it" } ?: text
}

/** Baris error beserta dua baris sesudahnya, agar prompt ke AI tetap kecil. */
fun errorExcerpt(log: String): String {
    val lines = log.lines().filter { !it.trimStart().startsWith("w:") }
    val mark = Regex("(?i)^\\s*e:|error|failed|went wrong|exception")
    val picked = lines.indices.filter { mark.containsMatchIn(lines[it]) }
        .flatMap { it..minOf(it + 2, lines.lastIndex) }.distinct()
    val result = if (picked.isEmpty()) lines.takeLast(40) else picked.take(40).map { lines[it] }
    return result.joinToString("\n").take(4000)
}
