package com.upirc.trzup

import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** Tombol aksi dalam tiga kolom; tiap posisi diberi warna latar berbeda agar mudah dibedakan. */
@Composable
fun ButtonRow(content: @Composable () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    val tints = listOf(scheme.primary, scheme.secondary, Color(0xFFD99A2B), Color(0xFFB57BFF), Color(0xFF5FAE4E), Color(0xFFE0719A))
    var cells by remember { mutableStateOf(emptyList<Rect>()) }
    val type = MaterialTheme.typography
    MaterialTheme(typography = type.copy(labelLarge = type.labelLarge.copy(fontSize = 12.sp, lineHeight = 14.sp, textAlign = TextAlign.Center))) {
        Layout(content, Modifier.padding(vertical = 2.dp).drawBehind {
            val inset = 3.dp.toPx()
            cells.forEachIndexed { i, cell ->
                drawRoundRect(
                    tints[i % tints.size].copy(alpha = 0.18f), Offset(cell.left, cell.top + inset),
                    Size(cell.width, cell.height - 2 * inset), CornerRadius(cell.height / 2)
                )
            }
        }) { measurables, constraints ->
            val gap = 6.dp.roundToPx()
            val third = (constraints.maxWidth - 2 * gap) / 3
            // Dialog milik tombol berukuran nol, jadi tidak boleh memakan kolom.
            val rows = measurables.filter { it.maxIntrinsicHeight(third) > 0 }.chunked(3).map { row ->
                // Baris yang tidak penuh dibagi rata agar tidak ada ruang kosong.
                val width = (constraints.maxWidth - (row.size - 1) * gap) / row.size
                row.map { it.measure(Constraints(minWidth = width, maxWidth = width)) }
            }
            val heights = rows.map { row -> row.maxOf { it.height } }
            val placed = mutableListOf<Rect>()
            var y = 0
            rows.forEachIndexed { i, row ->
                row.forEachIndexed { x, item ->
                    val left = x * (item.width + gap)
                    val top = y + (heights[i] - item.height) / 2
                    placed.add(Rect(left.toFloat(), top.toFloat(), (left + item.width).toFloat(), (top + item.height).toFloat()))
                }
                y += heights[i]
            }
            layout(constraints.maxWidth, y) {
                cells = placed
                var at = 0
                rows.forEach { row ->
                    row.forEach { item ->
                        item.placeRelative(placed[at].left.toInt(), placed[at].top.toInt())
                        at++
                    }
                }
            }
        }
    }
}
