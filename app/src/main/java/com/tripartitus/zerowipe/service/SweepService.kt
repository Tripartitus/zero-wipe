package com.tripartitus.zerowipe.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.IBinder
import android.os.PowerManager
import com.tripartitus.zerowipe.MainActivity
import com.tripartitus.zerowipe.R
import com.tripartitus.zerowipe.core.SettingsStore
import com.tripartitus.zerowipe.core.SpaceSweeper
import com.tripartitus.zerowipe.core.SweepState
import com.tripartitus.zerowipe.core.formatBytes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Keeps the sweep alive while the app is in the background and shows its
 * progress in a notification with a Stop action.
 */
class SweepService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val cancelled = AtomicBoolean(false)
    private var job: Job? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var lastNotify = 0L
    private lateinit var notificationManager: NotificationManager

    override fun onCreate() {
        super.onCreate()
        notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        createChannel()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> requestStop()
            ACTION_START -> startSweep(intent.getIntExtra(EXTRA_PASSES, SettingsStore(this).passes))
        }
        return START_NOT_STICKY
    }

    private fun startSweep(passes: Int) {
        if (job?.isActive == true) return
        cancelled.set(false)
        SweepState.start(passes)

        try {
            startForeground(NOTIF_ID, buildNotification(getString(R.string.sweep_starting), 0, true))
        } catch (e: Exception) {
            SweepState.finish(
                SpaceSweeper.Result(
                    completed = false,
                    cancelled = false,
                    passesDone = 0,
                    totalPasses = passes,
                    bytesWritten = 0L,
                    filesCreated = 0,
                    orphanFilesRemoved = 0,
                    error = e.message ?: e.javaClass.simpleName,
                )
            )
            stopSelf()
            return
        }

        acquireWakeLock()
        job = scope.launch {
            val sweeper = SpaceSweeper(applicationContext)
            val result = sweeper.sweep(
                passes = passes,
                onProgress = { progress ->
                    SweepState.update(progress)
                    val now = System.currentTimeMillis()
                    if (now - lastNotify >= NOTIFY_INTERVAL_MS) {
                        lastNotify = now
                        updateNotification(
                            progress.pass,
                            progress.totalPasses,
                            progress.percent,
                            formatBytes(progress.bytesWritten),
                        )
                    }
                },
                isCancelled = { cancelled.get() },
            )
            SweepState.finish(result)
            releaseWakeLock()
            notificationManager.cancel(NOTIF_ID)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun requestStop() {
        cancelled.set(true)
        if (job?.isActive != true) {
            stopSelf()
            return
        }
        notificationManager.notify(
            NOTIF_ID,
            buildNotification(getString(R.string.sweep_stopping), 0, true),
        )
    }

    private fun updateNotification(pass: Int, totalPasses: Int, percent: Int, written: String) {
        val text = getString(R.string.notification_progress, pass, totalPasses, percent, written)
        notificationManager.notify(NOTIF_ID, buildNotification(text, percent, false))
    }

    private fun buildNotification(text: String, percent: Int, indeterminate: Boolean): Notification {
        val openApp = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stop = PendingIntent.getService(
            this,
            1,
            Intent(this, SweepService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        val builder = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_sweep)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(text)
            .setContentIntent(openApp)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(
                Notification.Action.Builder(
                    R.drawable.ic_stat_sweep,
                    getString(R.string.stop_button),
                    stop,
                ).build()
            )

        if (indeterminate) {
            builder.setProgress(0, 0, true)
        } else {
            builder.setProgress(100, percent.coerceIn(0, 100), false)
        }
        return builder.build()
    }

    private fun createChannel() {
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        )
        channel.description = getString(R.string.notification_channel_description)
        channel.setShowBadge(false)
        notificationManager.createNotificationChannel(channel)
    }

    private fun acquireWakeLock() {
        if (wakeLock?.isHeld == true) return
        val powerManager = getSystemService(Context.POWER_SERVICE) as PowerManager
        wakeLock = powerManager
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ZeroWipe:sweep")
            .apply {
                setReferenceCounted(false)
                acquire(MAX_WAKE_LOCK_MS)
            }
    }

    private fun releaseWakeLock() {
        try {
            wakeLock?.let { if (it.isHeld) it.release() }
        } catch (_: Exception) {
        }
        wakeLock = null
    }

    override fun onDestroy() {
        cancelled.set(true)
        releaseWakeLock()
        scope.cancel()
        SweepState.stopped()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.tripartitus.zerowipe.action.START"
        const val ACTION_STOP = "com.tripartitus.zerowipe.action.STOP"
        const val EXTRA_PASSES = "passes"

        private const val CHANNEL_ID = "sweep"
        private const val NOTIF_ID = 1001
        private const val NOTIFY_INTERVAL_MS = 1000L
        private const val MAX_WAKE_LOCK_MS = 6L * 60L * 60L * 1000L
    }
}
