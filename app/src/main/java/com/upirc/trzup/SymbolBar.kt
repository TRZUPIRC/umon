package com.upirc.trzup

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp

private val SYMBOLS = "{ } ( ) [ ] < > = ; : \" ' . , / \\ _ - + * ! ? & | $ # @ % ^ ~ `".split(' ')

/** Lekukan mengikuti isi file: tab bila sudah dipakai, selain itu spasi. */
private fun indent(text: String, path: String) = when {
    text.startsWith("\t") || "\n\t" in text -> "\t"
    path.substringAfterLast('.') in setOf("yml", "yaml", "json", "html", "xml") -> "  "
    else -> "    "
}

/** Sisipkan di kursor; teks terpilih digantikan. */
private fun insert(value: TextFieldValue, piece: String) = TextFieldValue(
    value.text.replaceRange(value.selection.min, value.selection.max, piece),
    TextRange(value.selection.min + piece.length)
)

/** Geser kursor satu karakter; CRLF dan pasangan surrogate tidak terbelah. */
private fun move(value: TextFieldValue, step: Int): TextFieldValue {
    val text = value.text
    var at = if (step < 0) value.selection.min else value.selection.max
    if (value.selection.collapsed) at = (at + step).coerceIn(0, text.length)
    if (at in 1 until text.length &&
        (text[at - 1] == '\r' && text[at] == '\n' || text[at - 1].isHighSurrogate() && text[at].isLowSurrogate())
    ) at += step
    return value.copy(selection = TextRange(at), composition = null)
}

@Composable
private fun Key(label: String, onClick: () -> Unit) {
    Box(
        Modifier.defaultMinSize(minWidth = 40.dp, minHeight = 40.dp).clickable(onClick = onClick).padding(horizontal = 8.dp),
        contentAlignment = Alignment.Center
    ) { Text(label, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.titleMedium) }
}

@Composable
fun SymbolBar(value: TextFieldValue, path: String, onValue: (TextFieldValue) -> Unit) {
    Surface(color = MaterialTheme.colorScheme.surfaceContainerHigh) {
        Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState())) {
            Key("⇥") { onValue(insert(value, indent(value.text, path))) }
            Key("←") { onValue(move(value, -1)) }
            Key("→") { onValue(move(value, 1)) }
            SYMBOLS.forEach { symbol -> Key(symbol) { onValue(insert(value, symbol)) } }
        }
    }
}
