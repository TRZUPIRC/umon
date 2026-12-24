package com.upirc.trzup

import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp

private fun isNode(path: String) = path.substringAfterLast('/') == "package.json" && "node_modules/" !in path

fun hasServer(nodes: List<Node>) = nodes.any { !it.isDir && (isNode(it.path) || it.path.endsWith(".php")) }

/** Kutip untuk shell, karena nama cabang diketik bebas. */
private fun quote(value: String) = "'" + value.replace("'", "'\\''") + "'"

private fun commands(repo: Repo, php: Boolean, port: Int): String {
    val folder = quote(repo.name.substringAfter('/'))
    val start = if (php) "php -S 127.0.0.1:$port" else "npm install && PORT=$port npm start"
    return listOf(
        "pkg install -y git ${if (php) "php" else "nodejs"}",
        "[ -d $folder ] || git clone https://github.com/${repo.name}.git",
        "cd $folder && git checkout ${quote(repo.branch)} && git pull && $start"
    ).joinToString("\n")
}

/** Port server di Termux dan perintah siap salin. [onOpen] menerima alamat localhost. */
@Composable
fun ServerPanel(repo: Repo, nodes: List<Node>, onOpen: (String) -> Unit) {
    val context = LocalContext.current.applicationContext
    val clipboard = LocalClipboardManager.current
    val saved = remember { context.getSharedPreferences("trzup_server", Context.MODE_PRIVATE) }
    val php = nodes.none { isNode(it.path) }
    var port by remember(repo.id) { mutableStateOf(saved.getInt("port_${repo.id}", if (php) 8000 else 3000).toString()) }
    var help by remember { mutableStateOf(false) }
    val number = port.toIntOrNull()?.takeIf { it in 1024..65535 }
    val colors = MaterialTheme.colorScheme

    Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp), Arrangement.spacedBy(3.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("localhost :", style = MaterialTheme.typography.labelMedium)
            BasicTextField(
                value = port, onValueChange = { port = it.filter(Char::isDigit).take(5) }, singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                textStyle = MaterialTheme.typography.bodyMedium.copy(color = colors.onSurface),
                cursorBrush = SolidColor(colors.primary),
                modifier = Modifier.width(64.dp).background(colors.surfaceContainerHighest, MaterialTheme.shapes.small)
                    .padding(horizontal = 10.dp, vertical = 3.dp)
            )
            Pill(stringResource(R.string.open_server), Tone.KEEP) {
                number?.let {
                    saved.edit().putInt("port_${repo.id}", it).apply()
                    onOpen("http://localhost:$it/")
                }
            }
            Pill(stringResource(R.string.commands), Tone.VIEW) { help = !help }
        }
        if (help && number != null) {
            val text = commands(repo, php, number)
            Text(stringResource(R.string.server_hint), style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
            SelectionContainer { Text(text, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall) }
            Pill(stringResource(R.string.copy_commands), Tone.PREVIEW) { clipboard.setText(AnnotatedString(text)) }
        }
    }
}
