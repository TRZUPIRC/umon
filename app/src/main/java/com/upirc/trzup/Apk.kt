package com.upirc.trzup

import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.zip.ZipInputStream
import org.json.JSONObject

internal fun open(url: String, token: String = ""): HttpURLConnection =
    (URL(url).openConnection() as HttpURLConnection).apply {
        connectTimeout = 15000
        readTimeout = 60000
        if (token.isNotEmpty()) {
            // Redirect diikuti manual: token GitHub tidak boleh ikut ke server penyimpanan.
            instanceFollowRedirects = false
            setRequestProperty("Authorization", "Bearer $token")
        }
    }

/** Alamat unduhan sementara yang diberikan GitHub untuk [path] di bawah /repos/. */
internal fun redirectOf(path: String, token: String, missing: String): String {
    val connection = open("https://api.github.com/repos/$path", token)
    try {
        check(connection.responseCode == 302) { "HTTP ${connection.responseCode}" }
        return checkNotNull(connection.getHeaderField("Location")) { missing }
    } finally {
        connection.disconnect()
    }
}

/** Mengunduh APK milik satu run ke cache aplikasi. APK run lain dibuang. */
fun downloadApk(context: Context, repo: Repo, token: String, runId: Long, missing: String): File {
    val list = JSONObject(request("${repo.name}/actions/runs/$runId/artifacts", "application/vnd.github+json", token))
        .getJSONArray("artifacts")
    val artifact = (0 until list.length()).map { list.getJSONObject(it) }
        .find { it.getString("name") == "apk-debug" && !it.optBoolean("expired") }
    val id = checkNotNull(artifact) { missing }.getLong("id")

    val location = redirectOf("${repo.name}/actions/artifacts/$id/zip", token, missing)

    val dir = File(context.cacheDir, "apk").apply { mkdirs() }
    dir.listFiles()?.forEach { it.delete() }
    val temp = File(dir, "unduh.tmp")
    val connection = open(location)
    try {
        check(connection.responseCode == 200) { "HTTP ${connection.responseCode}" }
        ZipInputStream(connection.inputStream).use { zip ->
            while (true) {
                val entry = checkNotNull(zip.nextEntry) { missing }
                // Nama file tujuan ditentukan sendiri, bukan dari isi arsip.
                if (!entry.isDirectory && entry.name.endsWith(".apk")) break
            }
            temp.outputStream().use { zip.copyTo(it) }
        }
        val apk = File(dir, "build-$runId.apk")
        check(temp.renameTo(apk)) { "rename" }
        return apk
    } finally {
        connection.disconnect()
        temp.delete()
    }
}

/** Membuka pemasang bawaan Android; pengguna tetap harus menyetujui di sana. */
fun installApk(context: Context, apk: File) {
    val uri = FileProvider.getUriForFile(context, "${context.packageName}.apk", apk)
    context.startActivity(
        Intent(Intent.ACTION_VIEW)
            .setDataAndType(uri, "application/vnd.android.package-archive")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
    )
}
