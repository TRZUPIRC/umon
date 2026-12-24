package com.upirc.trzup

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import kotlin.math.abs

private const val UNDO_STEPS = 100
private const val GROUP_MILLIS = 1000L

/** Riwayat undo/redo selama file terbuka. Ketikan beruntun digabung jadi satu langkah. */
class UndoStack {
    private val back = mutableStateListOf<TextFieldValue>()
    private val forward = mutableStateListOf<TextFieldValue>()
    private var last = 0L

    val canUndo get() = back.isNotEmpty()
    val canRedo get() = forward.isNotEmpty()

    /** [old] isi sebelum teks berubah menjadi [new]. */
    fun record(old: TextFieldValue, new: String) {
        if (old.text == new) return
        val now = System.currentTimeMillis()
        // Satu karakter bukan spasi/baris baru, tak lama setelah sebelumnya: masih satu ketikan.
        val typing = abs(new.length - old.text.length) == 1 && now - last < GROUP_MILLIS &&
            new.getOrNull(old.selection.min)?.isWhitespace() != true
        last = now
        forward.clear()
        if (typing && back.isNotEmpty()) return
        back.add(old)
        if (back.size > UNDO_STEPS) back.removeAt(0)
    }

    fun undo(current: TextFieldValue): TextFieldValue = step(back, forward, current)
    fun redo(current: TextFieldValue): TextFieldValue = step(forward, back, current)

    private fun step(from: MutableList<TextFieldValue>, to: MutableList<TextFieldValue>, current: TextFieldValue): TextFieldValue {
        if (from.isEmpty()) return current
        last = 0
        to.add(current)
        return from.removeAt(from.lastIndex)
    }
}

/** Posisi awal semua kecocokan, tanpa membedakan huruf besar/kecil. */
private fun matches(text: String, query: String): List<Int> {
    if (query.isEmpty()) return emptyList()
    val found = mutableListOf<Int>()
    var at = text.indexOf(query, 0, ignoreCase = true)
    while (at >= 0) {
        found.add(at)
        at = text.indexOf(query, at + query.length, ignoreCase = true)
    }
    return found
}

/** [onSelect] menyorot satu kecocokan di editor. */
@Composable
fun FindBar(value: TextFieldValue, query: String, onQuery: (String) -> Unit, onSelect: (TextRange) -> Unit, onClose: () -> Unit) {
    val found = remember(value.text, query) { matches(value.text, query) }
    val current = found.indexOf(value.selection.min)
        .takeIf { value.selection.max - value.selection.min == query.length } ?: -1
    fun select(at: Int) = onSelect(TextRange(at, at + query.length))
    Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp)) {
        CompactInput(stringResource(R.string.find_in_file), query) { onQuery(it.replace("\n", "")) }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("${current + 1}/${found.size}", Modifier.weight(1f), style = MaterialTheme.typography.labelMedium)
            TextButton(enabled = found.isNotEmpty(), onClick = {
                select(found.lastOrNull { it < value.selection.min } ?: found.last())
            }) { Text("↑") }
            TextButton(enabled = found.isNotEmpty(), onClick = {
                select(found.firstOrNull { it >= value.selection.max } ?: found.first())
            }) { Text("↓") }
            TextButton(onClick = onClose) { Text(stringResource(R.string.close)) }
        }
    }
}
