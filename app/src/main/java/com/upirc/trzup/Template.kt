package com.upirc.trzup

import org.json.JSONArray
import org.json.JSONObject

private const val ACCEPT = "application/vnd.github+json"

enum class Template { ANDROID, WEB }

private val RESERVED = setOf(
    "as", "break", "class", "continue", "do", "else", "false", "for", "fun", "if", "in", "interface", "is",
    "null", "object", "package", "return", "super", "this", "throw", "true", "try", "typealias", "typeof",
    "val", "var", "when", "while", "int", "long", "new", "public", "private", "static", "default", "native"
)

fun validRepoName(name: String) = Regex("[A-Za-z0-9._-]{1,100}").matches(name) && name != "." && name != ".."

fun validPackage(name: String) =
    Regex("[a-z][a-z0-9_]*([.][a-z][a-z0-9_]*)+").matches(name) && name.split(".").none { it in RESERVED }

private fun androidFiles(name: String, pkg: String) = mapOf(
    "settings.gradle.kts" to """
        pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
        dependencyResolutionManagement { repositories { google(); mavenCentral() } }
        rootProject.name = "$name"
        include(":app")
    """,
    "build.gradle.kts" to """
        buildscript {
            dependencies { classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.3.20") }
        }
        plugins {
            id("com.android.application") version "9.3.0" apply false
            id("org.jetbrains.kotlin.plugin.compose") version "2.3.20" apply false
        }
    """,
    "gradle.properties" to """
        org.gradle.jvmargs=-Xmx2048m -Dfile.encoding=UTF-8
        android.useAndroidX=true
    """,
    "app/build.gradle.kts" to """
        plugins {
            id("com.android.application")
            id("org.jetbrains.kotlin.plugin.compose")
        }
        android {
            namespace = "$pkg"
            compileSdk = 36
            defaultConfig {
                applicationId = "$pkg"
                minSdk = 24
                targetSdk = 36
                versionCode = 1
                versionName = "0.1.0"
            }
            compileOptions {
                sourceCompatibility = JavaVersion.VERSION_21
                targetCompatibility = JavaVersion.VERSION_21
            }
            buildFeatures { compose = true }
        }
        dependencies {
            implementation(platform("androidx.compose:compose-bom:2025.12.00"))
            implementation("androidx.compose.material3:material3")
            implementation("androidx.activity:activity-compose:1.12.0")
        }
    """,
    "app/src/main/AndroidManifest.xml" to """
        <?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android">
            <application
                android:label="$name"
                android:theme="@android:style/Theme.Material.NoActionBar">
                <activity android:name=".MainActivity" android:exported="true">
                    <intent-filter>
                        <action android:name="android.intent.action.MAIN" />
                        <category android:name="android.intent.category.LAUNCHER" />
                    </intent-filter>
                </activity>
            </application>
        </manifest>
    """,
    "app/src/main/java/${pkg.replace('.', '/')}/MainActivity.kt" to """
        package $pkg

        import android.os.Bundle
        import androidx.activity.ComponentActivity
        import androidx.activity.compose.setContent
        import androidx.compose.foundation.layout.Box
        import androidx.compose.foundation.layout.fillMaxSize
        import androidx.compose.material3.MaterialTheme
        import androidx.compose.material3.Surface
        import androidx.compose.material3.Text
        import androidx.compose.ui.Alignment
        import androidx.compose.ui.Modifier

        class MainActivity : ComponentActivity() {
            override fun onCreate(savedInstanceState: Bundle?) {
                super.onCreate(savedInstanceState)
                setContent {
                    MaterialTheme {
                        Surface(Modifier.fillMaxSize()) {
                            Box(contentAlignment = Alignment.Center) { Text("$name") }
                        }
                    }
                }
            }
        }
    """,
    ".gitignore" to """
        .gradle/
        build/
        local.properties
    """,
    "README.md" to """
        # $name
        Aplikasi Android ($pkg). APK debug dibuild lewat GitHub Actions.
    """
)

private fun webFiles(name: String) = mapOf(
    "index.html" to """
        <!doctype html>
        <html lang="id">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>$name</title>
          <link rel="stylesheet" href="style.css">
        </head>
        <body>
          <main>
            <h1>$name</h1>
            <button id="count">Diketuk 0 kali</button>
          </main>
          <script src="app.js"></script>
        </body>
        </html>
    """,
    "style.css" to """
        body { font-family: system-ui, sans-serif; margin: 0; padding: 24px; }
        button { font: inherit; padding: 12px 16px; }
    """,
    "app.js" to """
        const button = document.getElementById('count');
        let total = 0;
        button.addEventListener('click', () => {
          total += 1;
          button.textContent = 'Diketuk ' + total + ' kali';
        });
    """,
    "README.md" to """
        # $name
        Situs statis. Bisa diterbitkan lewat GitHub Pages.
    """
)

private fun files(template: Template, name: String, pkg: String): Map<String, String> {
    val plain = (if (template == Template.ANDROID) androidFiles(name, pkg) else webFiles(name))
        .mapValues { it.value.trimIndent() + "\n" }
    if (template != Template.ANDROID) return plain
    // Templat tidak membawa gradle wrapper, jadi versi Gradle ditentukan di workflow.
    val workflow = WORKFLOW.replace("cache-provider: basic", "cache-provider: basic\n          gradle-version: 9.6.1")
    return plain + (".github/workflows/trzup-build.yml" to workflow)
}

/** Buat repositori di akun pemilik [token], sudah berisi satu commit README. */
fun createRepo(token: String, name: String, hidden: Boolean): Repo {
    val body = JSONObject().put("name", name).put("private", hidden).put("auto_init", true)
    val o = JSONObject(api("user/repos", ACCEPT, token, "POST", body))
    return Repo(System.currentTimeMillis(), o.getString("full_name"), o.optString("default_branch", "main"))
}

/** Kirim seluruh isi templat sebagai satu commit. */
fun pushTemplate(repo: Repo, token: String, template: Template, pkg: String) {
    fun send(path: String, method: String = "GET", body: JSONObject? = null) =
        JSONObject(request("${repo.name}/$path", ACCEPT, token, method, body))

    // Commit awal bisa butuh beberapa detik sampai terbaca.
    var tries = 0
    var head: String
    while (true) {
        try {
            head = send("git/ref/heads/${repo.branch}").getJSONObject("object").getString("sha")
            break
        } catch (e: IllegalStateException) {
            if (++tries >= 5 || (e.message != "HTTP 404" && e.message != "HTTP 409")) throw e
            Thread.sleep(2_000)
        }
    }
    val entries = JSONArray()
    files(template, repo.name.substringAfter('/'), pkg).forEach { (path, content) ->
        entries.put(JSONObject().put("path", path).put("mode", "100644").put("type", "blob").put("content", content))
    }
    val base = send("git/commits/$head").getJSONObject("tree").getString("sha")
    val tree = send("git/trees", "POST", JSONObject().put("base_tree", base).put("tree", entries)).getString("sha")
    val commit = send(
        "git/commits", "POST",
        JSONObject().put("message", "Isi awal dari templat TrzUp").put("tree", tree).put("parents", JSONArray().put(head))
    ).getString("sha")
    send("git/refs/heads/${repo.branch}", "PATCH", JSONObject().put("sha", commit))
}
