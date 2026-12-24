package com.upirc.trzup

import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationChannelCompat
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val PROGRESS = "build_progress"
private const val RESULT = "build_result"
private const val ONGOING_ID = 1
private const val POLL_MS = 20_000L
private const val ROUNDS = 180 // sekitar 60 menit

/**
 * Pantau build cabang aktif sampai selesai, juga saat aplikasi di latar belakang.
 * [after] id run sebelum build dimulai (0 bila tidak perlu). Token tidak dikirim lewat Intent.
 */
fun watchBuild(context: Context, repo: Repo, after: Long) {
    val intent = Intent(context, BuildWatchService::class.java)
        .putExtra("id", repo.id).putExtra("name", repo.name).putExtra("branch", repo.branch).putExtra("after", after)
    // Gagal bila aplikasi sudah di latar belakang: build tetap jalan, hanya tanpa notifikasi.
    runCatching { ContextCompat.startForegroundService(context, intent) }
}

/** Semua callback dan coroutine berjalan di thread utama, hanya jaringan yang dipindah ke IO. */
class BuildWatchService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private val jobs = HashMap<String, Job>()
    private var lock: PowerManager.WakeLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        createChannels()
        ServiceCompat.startForeground(
            this, ONGOING_ID,
            build(PROGRESS, getString(R.string.watch_title), getString(R.string.watch_text), true),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        )
        val name = intent?.getStringExtra("name")
        val branch = intent?.getStringExtra("branch")
        if (intent == null || name == null || branch == null) {
            if (jobs.isEmpty()) stopSelf()
            return START_NOT_STICKY
        }
        val repo = Repo(intent.getLongExtra("id", 0), name, branch)
        val after = intent.getLongExtra("after", 0)
        val key = "$name:$branch"
        holdAwake()
        jobs.remove(key)?.cancel()
        jobs[key] = scope.launch {
            val run = await(repo, after)
            notifyResult(repo, key, run)
            jobs.remove(key)
            if (jobs.isEmpty()) stopSelf()
        }
        return START_NOT_STICKY
    }

    /** null bila status tidak bisa dipastikan sampai batas waktu. */
    private suspend fun await(repo: Repo, after: Long): Run? {
        repeat(ROUNDS) {
            delay(POLL_MS)
            // Error jaringan sesaat diabaikan, dicoba lagi di putaran berikutnya.
            val run = withContext(Dispatchers.IO) {
                runCatching { latestRun(repo, tokenFor(applicationContext, repo.id)) }.getOrNull()
            }
            if (run != null && run.done && run.id != after) return run
        }
        return null
    }

    private fun notifyResult(repo: Repo, key: String, run: Run?) {
        val title = when {
            run == null -> getString(R.string.watch_unknown)
            run.conclusion == "success" -> getString(R.string.build_success, run.number)
            run.conclusion == "cancelled" -> getString(R.string.build_cancelled, run.number)
            else -> getString(R.string.build_failed, run.number)
        }
        // Ditolak bila izin notifikasi tidak diberikan.
        runCatching {
            NotificationManagerCompat.from(this)
                .notify(key, ONGOING_ID + 1, build(RESULT, title, "${repo.name} · ${repo.branch}", false))
        }
    }

    private fun createChannels() {
        val manager = NotificationManagerCompat.from(this)
        manager.createNotificationChannel(
            NotificationChannelCompat.Builder(PROGRESS, NotificationManagerCompat.IMPORTANCE_LOW)
                .setName(getString(R.string.watch_channel_progress)).build()
        )
        manager.createNotificationChannel(
            NotificationChannelCompat.Builder(RESULT, NotificationManagerCompat.IMPORTANCE_HIGH)
                .setName(getString(R.string.watch_channel_result)).build()
        )
    }

    private fun build(channel: String, title: String, text: String, ongoing: Boolean): Notification {
        val open = packageManager.getLaunchIntentForPackage(packageName)?.let {
            PendingIntent.getActivity(this, 0, it, PendingIntent.FLAG_IMMUTABLE)
        }
        return NotificationCompat.Builder(this, channel)
            .setSmallIcon(if (ongoing) android.R.drawable.stat_notify_sync else android.R.drawable.stat_sys_download_done)
            .setContentTitle(title).setContentText(text).setContentIntent(open)
            .setOngoing(ongoing).setAutoCancel(!ongoing)
            .build()
    }

    /** Agar pengecekan tidak berhenti saat layar mati; dilepas sendiri paling lama 65 menit. */
    private fun holdAwake() {
        lock?.let { if (it.isHeld) it.release() }
        lock = getSystemService(PowerManager::class.java)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "trzup:build")
            .apply {
                setReferenceCounted(false)
                acquire(65 * 60_000L)
            }
    }

    /** Android 15 membatasi lama layanan dataSync. */
    override fun onTimeout(startId: Int, fgsType: Int) {
        stopSelf()
    }

    override fun onDestroy() {
        scope.cancel()
        lock?.let { if (it.isHeld) it.release() }
        super.onDestroy()
    }
}
