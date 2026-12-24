package com.upirc.trzup

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp

private const val SAME = ' '
private const val ADDED = '+'
private const val REMOVED = '-'
private const val MAX_CELLS = 4_000_000L

data class Line(val mark: Char, val text: String)

/** Selisih per baris (LCS). Bagian berbeda yang terlalu besar ditandai utuh. */
fun lineDiff(before: String, after: String): List<Line> {
    fun split(text: String) = if (text.isEmpty()) emptyList() else text.replace("\r\n", "\n").removeSuffix("\n").split("\n")
    val a = split(before)
    val b = split(after)
    var head = 0
    while (head < a.size && head < b.size && a[head] == b[head]) head++
    var tail = 0
    while (tail < a.size - head && tail < b.size - head && a[a.size - 1 - tail] == b[b.size - 1 - tail]) tail++
    val x = a.subList(head, a.size - tail)
    val y = b.subList(head, b.size - tail)

    val result = ArrayList<Line>()
    a.take(head).forEach { result.add(Line(SAME, it)) }
    if (x.size.toLong() * y.size > MAX_CELLS) {
        x.forEach { result.add(Line(REMOVED, it)) }
        y.forEach { result.add(Line(ADDED, it)) }
    } else {
        // length[i][j] = panjang urutan sama terpanjang dari x[i..] dan y[j..]
        val length = Array(x.size + 1) { IntArray(y.size + 1) }
        for (i in x.indices.reversed()) for (j in y.indices.reversed()) {
            length[i][j] = if (x[i] == y[j]) length[i + 1][j + 1] + 1 else maxOf(length[i + 1][j], length[i][j + 1])
        }
        var i = 0
        var j = 0
        while (i < x.size || j < y.size) {
            if (i < x.size && j < y.size && x[i] == y[j]) {
                result.add(Line(SAME, x[i]))
                i++
                j++
            } else if (i < x.size && (j == y.size || length[i + 1][j] >= length[i][j + 1])) {
                result.add(Line(REMOVED, x[i++]))
            } else {
                result.add(Line(ADDED, y[j++]))
            }
        }
    }
    a.takeLast(tail).forEach { result.add(Line(SAME, it)) }
    return result
}

@Composable
fun HighlightView(before: String, after: String) {
    val lines = remember(before, after) { lineDiff(before, after) }
    LazyColumn(Modifier.fillMaxSize()) {
        items(lines) {
            val color = when (it.mark) {
                ADDED -> Color(0x5030A46C)
                REMOVED -> Color(0x50E5484D)
                else -> Color.Transparent
            }
            Text(
                "${it.mark} ${it.text}",
                Modifier.fillMaxWidth().background(color).padding(horizontal = 12.dp),
                fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall
            )
        }
    }
}
