package com.upirc.trzup

import android.util.Base64
import java.net.URLEncoder
import org.json.JSONObject

/** Satu run workflow build. [conclusion] kosong selama belum selesai. */
data class Run(val id: Long, val number: Int, val status: String, val conclusion: String, val url: String) {
    val done get() = status == "completed"
}

private const val JSON = "application/vnd.github+json"
private const val FILE = "trzup-build.yml"
private const val PATH = ".github/workflows/$FILE"

// Runner Linux standar. Keystore debug disimpan di cache agar tanda tangan APK tetap sama antar build.
internal val WORKFLOW = """
name: TrzUp Build
on:
  workflow_dispatch:
permissions:
  contents: read
concurrency:
  group: trzup-build-${'$'}{{ github.ref }}
  cancel-in-progress: true
jobs:
  apk:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-java@v6
        with:
          distribution: temurin
          java-version: 21
      - uses: gradle/actions/setup-gradle@v6
        with:
          cache-provider: basic
      - uses: actions/cache@v6
        with:
          path: ~/.android/debug.keystore
          key: trzup-debug-keystore
      - name: Build APK debug
        run: |
          if [ -f gradlew ]; then
            chmod +x gradlew
            ./gradlew assembleDebug --stacktrace
          else
            gradle assembleDebug --stacktrace
          fi
      - uses: actions/upload-artifact@v7
        with:
          name: apk-debug
          path: '**/build/outputs/apk/debug/*.apk'
          if-no-files-found: error
          retention-days: 3
""".trimStart()

private fun encoded(value: String) = URLEncoder.encode(value, "UTF-8")

private fun exists(repo: Repo, token: String, path: String, branch: String): Boolean = try {
    request("${repo.name}/contents/$path?ref=${encoded(branch)}", JSON, token)
    true
} catch (e: IllegalStateException) {
    if (e.message != "HTTP 404") throw e
    false
}

/** Run terbaru di cabang aktif; null bila belum pernah atau workflow belum ada. */
fun latestRun(repo: Repo, token: String): Run? {
    val path = "${repo.name}/actions/workflows/$FILE/runs?branch=${encoded(repo.branch)}&event=workflow_dispatch&per_page=1"
    val json = try {
        JSONObject(request(path, JSON, token))
    } catch (e: IllegalStateException) {
        if (e.message == "HTTP 404") return null
        throw e
    }
    val o = json.getJSONArray("workflow_runs").optJSONObject(0) ?: return null
    return Run(
        o.getLong("id"), o.optInt("run_number"), o.getString("status"),
        if (o.isNull("conclusion")) "" else o.getString("conclusion"), o.getString("html_url")
    )
}

/** Workflow yang sudah ada tidak ditimpa, supaya ubahan sendiri tetap dipakai. */
private fun ensureWorkflow(repo: Repo, token: String, branch: String) {
    if (exists(repo, token, PATH, branch)) return
    val body = JSONObject()
        .put("message", "Tambah workflow build TrzUp")
        .put("content", Base64.encodeToString(WORKFLOW.toByteArray(), Base64.NO_WRAP))
        .put("branch", branch)
    request("${repo.name}/contents/$PATH", JSON, token, "PUT", body)
}

/** Menjalankan build cabang aktif. Mengembalikan id run sebelumnya (0 bila belum ada). */
fun startBuild(repo: Repo, token: String, notAndroid: String): Long {
    val android = listOf("settings.gradle.kts", "settings.gradle", "build.gradle.kts", "build.gradle")
        .any { exists(repo, token, it, repo.branch) }
    check(android) { notAndroid }
    val previous = latestRun(repo, token)?.id ?: 0L
    // GitHub hanya mengenali workflow_dispatch bila file ada di cabang bawaan.
    val main = JSONObject(request(repo.name, JSON, token)).getString("default_branch")
    ensureWorkflow(repo, token, main)
    if (repo.branch != main) ensureWorkflow(repo, token, repo.branch)

    val body = JSONObject().put("ref", repo.branch)
    var tries = 0
    while (true) {
        try {
            request("${repo.name}/actions/workflows/$FILE/dispatches", JSON, token, "POST", body)
            return previous
        } catch (e: IllegalStateException) {
            // Workflow yang baru dibuat butuh beberapa detik sampai dikenali.
            if (++tries >= 6 || (e.message != "HTTP 404" && e.message != "HTTP 422")) throw e
            Thread.sleep(3_000)
        }
    }
}
