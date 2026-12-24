package com.upirc.trzup

import org.json.JSONObject

private val STAMP = Regex("^\\uFEFF?\\d{4}-\\d{2}-\\d{2}T[\\d:.]+Z ?")
private val COLOR = Regex("\u001B\\[[0-9;]*[A-Za-z]")
private val MARK = Regex("(?i)^\\s*e:|\\berror\\b|FAILURE|What went wrong|exception|failed")

/** Buang cap waktu dan warna, lalu ambil bagian error saja supaya kolom log dan prompt tetap kecil. */
fun trimLog(raw: String): String {
    val lines = raw.lineSequence().map { it.replace(STAMP, "").replace(COLOR, "") }
        .filter { !it.startsWith("w:") }.toList()
    val picked = lines.indices.filter { MARK.containsMatchIn(lines[it]) }
        .flatMap { it..minOf(it + 4, lines.lastIndex) }.distinct()
    val result = if (picked.isEmpty()) lines.takeLast(150) else picked.take(200).map { lines[it] }
    return result.joinToString("\n").take(20_000)
}

/** Log job yang gagal dari satu run. */
fun fetchBuildLog(repo: Repo, token: String, runId: Long, missing: String): String {
    val jobs = JSONObject(request("${repo.name}/actions/runs/$runId/jobs", "application/vnd.github+json", token))
        .getJSONArray("jobs")
    val job = (0 until jobs.length()).map { jobs.getJSONObject(it) }.find { it.optString("conclusion") == "failure" }
    val id = checkNotNull(job) { missing }.getLong("id")
    val connection = open(redirectOf("${repo.name}/actions/jobs/$id/logs", token, missing))
    try {
        check(connection.responseCode == 200) { "HTTP ${connection.responseCode}" }
        return trimLog(connection.inputStream.bufferedReader().use { it.readText() })
    } finally {
        connection.disconnect()
    }
}
