package com.upirc.trzup

import android.app.ActivityManager
import android.content.Context
import android.os.Process
import android.os.SystemClock
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay

private const val SAMPLES = 60
private const val EVERY_MS = 2000L
private const val WARN = 70
const val DANGER = 80
private val YELLOW = Color(0xFFD99A2B)

/** Persen dari batas memori aplikasi dan persen CPU seluruh inti yang dipakai aplikasi. */
class Sample(val ram: Int, val cpu: Int, val ramMb: Long, val maxMb: Long, val low: Boolean)

/** Riwayat dua menit terakhir; tetap ada saat pindah repo. */
object Monitor {
    val samples = mutableStateListOf<Sample>()
    var shown by mutableStateOf(false)

    val ram get() = samples.lastOrNull()?.ram ?: 0
    val danger get() = samples.lastOrNull()?.let { it.ram >= DANGER || it.low } == true

    suspend fun run(context: Context) {
        val manager = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        val cores = Runtime.getRuntime().availableProcessors().coerceAtLeast(1)
        var cpuBefore = Process.getElapsedCpuTime()
        var timeBefore = SystemClock.elapsedRealtime()
        while (true) {
            delay(EVERY_MS)
            val runtime = Runtime.getRuntime()
            val used = runtime.totalMemory() - runtime.freeMemory()
            val cpuNow = Process.getElapsedCpuTime()
            val timeNow = SystemClock.elapsedRealtime()
            val cpu = (cpuNow - cpuBefore) * 100 / ((timeNow - timeBefore).coerceAtLeast(1) * cores)
            cpuBefore = cpuNow
            timeBefore = timeNow
            val system = ActivityManager.MemoryInfo().also { manager.getMemoryInfo(it) }
            samples.add(
                Sample(
                    (used * 100 / runtime.maxMemory()).toInt(), cpu.toInt().coerceIn(0, 100),
                    used shr 20, runtime.maxMemory() shr 20, system.lowMemory
                )
            )
            if (samples.size > SAMPLES) samples.removeAt(0)
        }
    }
}

/** Grafik (bila dibuka) dan peringatan saat memori hampir habis. */
@Composable
fun MonitorPanel(waiting: Int, busy: Boolean, onKeepAll: () -> Unit, onCommit: () -> Unit, onClear: () -> Unit) {
    val context = LocalContext.current.applicationContext
    LaunchedEffect(Unit) { Monitor.run(context) }
    val last = Monitor.samples.lastOrNull() ?: return
    
    val colors = MaterialTheme.colorScheme
    Column(Modifier.fillMaxWidth()) {
            if (Monitor.danger) Column(Modifier.padding(horizontal = 12.dp)) {
                Text(stringResource(R.string.monitor_danger), color = colors.error, style = MaterialTheme.typography.bodySmall)
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    if (waiting > 0 && !busy) Pill(stringResource(R.string.keep_all), Tone.KEEP, onKeepAll)
                    Pill(stringResource(R.string.push_short), Tone.VIEW, onCommit)
                    if (!busy) Pill(stringResource(R.string.clear_chat), Tone.DISCARD, onClear)
                }
            }
        }
    }
