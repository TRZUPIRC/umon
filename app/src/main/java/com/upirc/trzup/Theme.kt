@file:OptIn(ExperimentalMaterial3Api::class)

package com.upirc.trzup

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private fun c(v: Long) = Color(v)

private val Dark = darkColorScheme(
    primary = c(0xFF46E6C2), onPrimary = c(0xFF00261E), primaryContainer = c(0xFF0F4A41), onPrimaryContainer = c(0xFFB8FFEC),
    secondary = c(0xFF8FB4FF), onSecondary = c(0xFF08214F), secondaryContainer = c(0xFF1D3461), onSecondaryContainer = c(0xFFD9E4FF),
    background = c(0xFF081019), onBackground = c(0xFFE7F0F7), surface = c(0xFF081019), onSurface = c(0xFFE7F0F7),
    surfaceVariant = c(0xFF172635), onSurfaceVariant = c(0xFF9DB0C0), outline = c(0xFF3B5266), outlineVariant = c(0xFF22364A),
    surfaceContainerLowest = c(0xFF060C13), surfaceContainerLow = c(0xFF0D1823), surfaceContainer = c(0xFF101D2A),
    surfaceContainerHigh = c(0xFF132231), surfaceContainerHighest = c(0xFF192B3C)
)

private val Light = lightColorScheme(
    primary = c(0xFF00705E), onPrimary = Color.White, primaryContainer = c(0xFFB9F2E3), onPrimaryContainer = c(0xFF00201A),
    secondary = c(0xFF3559A8), background = c(0xFFF3F7FA), surface = c(0xFFF3F7FA), onSurfaceVariant = c(0xFF4B5D6B),
    surfaceContainerLow = Color.White, surfaceContainerHigh = Color.White, surfaceContainerHighest = c(0xFFE7EEF3),
    outlineVariant = c(0xFFD2DEE6)
)

@Composable
fun TrzTheme(content: @Composable () -> Unit) {
    val base = Typography()
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) Dark else Light,
        shapes = Shapes(small = RoundedCornerShape(12.dp), medium = RoundedCornerShape(18.dp), large = RoundedCornerShape(24.dp)),
        // Tinggi baris dibuat rapat agar layar kecil memuat lebih banyak.
        typography = base.copy(
            titleLarge = base.titleLarge.copy(fontWeight = FontWeight.Bold, fontSize = 20.sp, lineHeight = 24.sp),
            titleMedium = base.titleMedium.copy(fontWeight = FontWeight.SemiBold, lineHeight = 20.sp),
            titleSmall = base.titleSmall.copy(lineHeight = 17.sp),
            bodyLarge = base.bodyLarge.copy(lineHeight = 20.sp),
            bodyMedium = base.bodyMedium.copy(lineHeight = 17.sp),
            bodySmall = base.bodySmall.copy(lineHeight = 14.sp),
            labelLarge = base.labelLarge.copy(lineHeight = 17.sp),
            labelMedium = base.labelMedium.copy(lineHeight = 14.sp),
            labelSmall = base.labelSmall.copy(lineHeight = 13.sp)
        ),
        // Tombol, chip, dan kotak centang tidak lagi dipaksa setinggi 48 dp.
        content = { CompositionLocalProvider(LocalMinimumInteractiveComponentSize provides 32.dp, content = content) }
    )
}

@Composable
fun accentBrush() = Brush.linearGradient(listOf(MaterialTheme.colorScheme.primary, MaterialTheme.colorScheme.secondary))

@Composable
fun TrzTopBar(title: @Composable () -> Unit, navigationIcon: @Composable () -> Unit = {}, actions: @Composable RowScope.() -> Unit = {}) {
    Column {
        TopAppBar(title = title, navigationIcon = navigationIcon, actions = actions, expandedHeight = 44.dp)
        Box(Modifier.fillMaxWidth().height(2.dp).background(accentBrush()))
    }
}

@Composable
fun TrzPanel(content: @Composable () -> Unit) {
    Surface(
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        content = content
    )
}
