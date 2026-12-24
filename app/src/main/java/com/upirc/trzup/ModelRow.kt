package com.upirc.trzup

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

/** Perkiraan kuota gratis per 22 Des 2026; angka asli ada di halaman limit akun. */
private fun quota(id: String) = when {
    id.endsWith(":free") -> "gratis ±50 req/hari"
    "gpt-oss" in id || id.startsWith("qwen/") -> "gratis ±200K token/hari"
    "gemini" in id && "flash-lite" in id -> "gratis ±500 req/hari"
    "gemini" in id && "flash" in id -> "gratis ±20 req/hari"
    else -> "kuota: cek akun"
}

/** Kartu satu model: warna menandai versi terbaru, uji coba, atau lama. */
@Composable
fun ModelRow(model: ModelInfo, selected: Boolean, onPick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val trial = Regex("preview|exp").containsMatchIn(model.id)
    val color = if (trial) colors.tertiary else if (model.latest) colors.primary else colors.onSurfaceVariant
    Surface(
        onClick = onPick, modifier = Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.small,
        color = if (selected) colors.primaryContainer else colors.surfaceContainerLow,
        border = BorderStroke(1.dp, if (selected) colors.primary else color.copy(alpha = 0.5f))
    ) {
        Column(Modifier.padding(horizontal = 10.dp, vertical = 6.dp)) {
            Text(model.id, color = if (selected) colors.onPrimaryContainer else color, style = MaterialTheme.typography.bodyMedium)
            val details = listOfNotNull(
                quota(model.id),
                if (trial) "UJI COBA" else if (model.latest) "TERBARU" else null,
                if (model.context > 0) "konteks ${model.context / 1000}K" else "konteks: tidak diberi server",
                if (model.output > 0) "jawaban maks ${model.output / 1000}K" else null
            )
            Text(details.joinToString(" · "), style = MaterialTheme.typography.labelSmall, color = colors.onSurfaceVariant)
        }
    }
}
