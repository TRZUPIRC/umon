package com.upirc.trzup

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog

/** Perubahan AI yang belum di-Keep. [restore] draf sebelum revisi pertama yang belum di-Keep. */
class Pending(val change: FileChange, val restore: Doc?)

/** Revisi berikutnya pada file yang sama ditumpuk, bukan dianggap sudah di-Keep. */
fun stack(old: Pending?, change: FileChange, before: Doc?): Pending {
    // before == null berarti draf lama sudah di-commit atau dibuang, jadi mulai dari awal.
    if (old == null || before == null) return Pending(change, before)
    val first = old.change.before
    val edit = Edit(first.replace("\r\n", "\n").trimEnd('\n'), change.after.replace("\r\n", "\n").trimEnd('\n'))
    return Pending(change.copy(sha = old.change.sha, before = first, edits = listOf(edit)), old.restore)
}

/** Warna lembut yang berbeda tiap aksi, agar tidak salah tekan. */
enum class Tone { KEEP, DISCARD, VIEW, PREVIEW }

/** Tombol kecil berbentuk pil. */
@Composable
fun Pill(label: String, tone: Tone, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val color = when (tone) {
        Tone.KEEP -> colors.primary
        Tone.DISCARD -> colors.error
        Tone.VIEW -> colors.secondary
        Tone.PREVIEW -> Color(0xFFD99A2B)
    }
    Text(
        label,
        Modifier.clip(CircleShape).background(color.copy(alpha = 0.16f)).clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 4.dp),
        color = color, style = MaterialTheme.typography.labelMedium, maxLines = 1
    )
}

/** Konfirmasi ringkas sebelum memproses semua file sekaligus. */
@Composable
fun BatchDialog(title: String, paths: List<String>, confirm: String, tone: Tone, onConfirm: () -> Unit, onClose: () -> Unit) {
    Dialog(onDismissRequest = onClose) {
        TrzPanel {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Column(Modifier.heightIn(max = 220.dp).verticalScroll(rememberScrollState())) {
                    paths.forEach { Text(it, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
                }
                Row(Modifier.fillMaxWidth(), Arrangement.End, Alignment.CenterVertically) {
                    Pill(androidx.compose.ui.res.stringResource(R.string.cancel), Tone.VIEW, onClose)
                    Spacer(Modifier.width(16.dp))
                    Pill(confirm, tone) {
                        onClose()
                        onConfirm()
                    }
                }
            }
        }
    }
}
