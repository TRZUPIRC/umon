package com.upirc.trzup

import android.content.Context
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource

private val SECRETS = listOf(
    "Token GitHub" to Regex("\\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})"),
    "API key Google" to Regex("\\b(AIza[A-Za-z0-9_-]{35}|AQ\\.[A-Za-z0-9_-]{30,})"),
    "API key Groq" to Regex("\\bgsk_[A-Za-z0-9]{40,}"),
    "API key OpenRouter/OpenAI" to Regex("\\bsk-[A-Za-z0-9_-]{32,}"),
    "Token bot Telegram" to Regex("\\b\\d{8,10}:[A-Za-z0-9_-]{35}"),
    "Access key AWS" to Regex("\\bAKIA[A-Z0-9]{16}\\b"),
    "Private key" to Regex("-----BEGIN [A-Z ]*PRIVATE KEY-----")
)

/** Jenis rahasia di [text] yang belum ada di [before]. Nilai rahasianya tidak pernah ditampilkan. */
fun findSecrets(text: String, saved: List<String>, before: String = ""): List<String> {
    val found = SECRETS.filter { (_, regex) -> regex.findAll(text).any { it.value !in before } }.map { it.first }
    val own = saved.any { it.length >= 8 && it in text && it !in before }
    return if (own) listOf("Key/token yang tersimpan di TrzUp") + found else found
}

/** Token GitHub dan semua API key yang tersimpan, untuk dicocokkan persis. */
fun savedSecrets(context: Context): List<String> {
    val ai = AiStore(context)
    val repos = RepoStore(context).load().map { repoTokens(context, it.id).load() }
    return listOf(TokenStore(context).load()) + repos + ai.list().map { ai.keys(it.id).load() }
}

@Composable
fun ConfirmDialog(message: String, action: String, onConfirm: () -> Unit, onClose: () -> Unit) {
    TrzDialog(
        onDismissRequest = onClose,
        text = { Text(message, Modifier.verticalScroll(rememberScrollState())) },
        confirmButton = { TextButton(onClick = { onClose(); onConfirm() }) { Text(action) } },
        dismissButton = { TextButton(onClick = onClose) { Text(stringResource(R.string.cancel)) } }
    )
}
