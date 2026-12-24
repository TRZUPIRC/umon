package com.upirc.trzup

import android.content.Context
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import java.net.URLEncoder

private const val RULES_MAX = 20_000

/** Aturan proyek yang hanya disimpan di HP, tidak pernah ikut commit. */
private fun rulesPrefs(context: Context) = context.getSharedPreferences("local_rules", Context.MODE_PRIVATE)
private fun rulesKey(repo: Repo) = "${repo.id}_${repo.name}"
private fun wrap(source: String, text: String) =
    "[Aturan proyek dari $source. Ikuti; format balasan yang diminta tetap berlaku]\n" +
        text.replace("\r\n", "\n").trim() + "\n[Akhir aturan proyek]\n\n"

fun localRules(context: Context, repo: Repo) = rulesPrefs(context).getString(rulesKey(repo), "").orEmpty()

fun saveLocalRules(context: Context, repo: Repo, text: String) =
    rulesPrefs(context).edit().putString(rulesKey(repo), text.take(RULES_MAX)).apply()

@Composable
fun LocalRulesCard(repo: Repo) {
    val context = LocalContext.current.applicationContext
    var open by remember { mutableStateOf(false) }
    var text by remember(repo.id, repo.name) { mutableStateOf(rulesPrefs(context).getString(rulesKey(repo), "").orEmpty()) }
    OutlinedCard(Modifier.fillMaxWidth().padding(bottom = 8.dp)) {
        Column(Modifier.padding(12.dp)) {
            Row(Modifier.fillMaxWidth().clickable { open = !open }, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Column(Modifier.weight(1f)) {
                    Text("Aturan proyek", style = MaterialTheme.typography.titleSmall)
                    Text(
                        if (text.isBlank()) "Belum diisi · hanya disimpan di HP" else "${text.length} karakter · hanya di HP",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Text(if (open) "Tutup" else if (text.isBlank()) "Isi" else "Ubah", color = MaterialTheme.colorScheme.primary)
            }
            if (open) OutlinedTextField(
                text, {
                    text = it.take(RULES_MAX)
                    rulesPrefs(context).edit().putString(rulesKey(repo), text).apply()
                },
                Modifier.fillMaxWidth().padding(top = 8.dp), minLines = 4, maxLines = 12,
                placeholder = { Text("Tujuan app, struktur, gaya kode, larangan") }
            )
        }
    }
}

/**
 * Aturan proyek dari AGENTS.md (draf didahulukan) sebagai awalan prompt, atau "" bila tidak ada.
 * Gagal membaca dilempar, agar aturan tidak terlewat diam-diam. Panggil di thread IO.
 */
fun projectRules(context: Context, repo: Repo, RULES_FILE: String = "AGENTS.md"): String {
    val local = rulesPrefs(context).getString(rulesKey(repo), "").orEmpty()
    if (local.isNotBlank()) return wrap("catatan pemilik", local)
    val drafts = Drafts(context)
    val draft = drafts.load(repo, RULES_FILE)
    val text = when {
        draft != null && draft.deleted -> return ""
        draft != null -> draft.text.also { check(!draft.opaque) { "$RULES_FILE tidak bisa dibaca sebagai teks" } }
        drafts.movedAway(repo, RULES_FILE) -> return ""
        else -> try {
            val branch = URLEncoder.encode(repo.branch, "UTF-8")
            request("${repo.name}/contents/$RULES_FILE?ref=$branch", "application/vnd.github.raw+json", tokenFor(context, repo.id))
        } catch (e: IllegalStateException) {
            if (e.message == "HTTP 404") return "" else throw e
        }
    }
    if (text.isBlank()) return ""
    check(text.length <= RULES_MAX) { "$RULES_FILE lebih dari $RULES_MAX karakter, ringkas dulu" }
    return "[Aturan proyek dari $RULES_FILE. Ikuti; format balasan yang diminta tetap berlaku]\n" +
        text.replace("\r\n", "\n").trim() + "\n[Akhir aturan proyek]\n\n"
}
