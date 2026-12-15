package com.tripartitus.zerowipe.protection

import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Environment
import android.os.FileObserver
import android.os.IBinder
import androidx.core.app.ServiceCompat
import java.io.File

/**
 * The only permanent protection notification. It appears only when the user
 * turns real-time protection on. It watches Download and Documents for new APK
 * files. Package changes are handled by PackageChangeReceiver.
 */
class ProtectionService : Service() {

    private val observers = ArrayList<FileObserver>()

    override fun onCreate() {
        super.onCreate()
        NotificationHelper.createChannels(this)
        startInForeground()
        startObservers()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!ProtectionSettings(this).realTime) {
            stopSelf()
            return START_NOT_STICKY
        }
        startInForeground()
        startObservers()
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        stopObservers()
        super.onDestroy()
    }

    private fun startInForeground() {
        try {
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                NotificationHelper.serviceNotification(this),
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
            )
        } catch (e: Exception) {
            stopSelf()
        }
    }

    private fun startObservers() {
        if (observers.isNotEmpty()) return
        val dirs = listOf(
            Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
            Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOCUMENTS),
        )
        for (dir in dirs) {
            try {
                if (!dir.exists()) dir.mkdirs()
                val observer = object : FileObserver(
                    dir.absolutePath,
                    CREATE or MOVED_TO or CLOSE_WRITE,
                ) {
                    override fun onEvent(event: Int, path: String?) {
                        if (path == null) return
                        if (!path.endsWith(".apk", ignoreCase = true)) return
                        val file = File(dir, path)
                        if (file.isFile) {
                            ProtectionScheduler.scanApk(this@ProtectionService, file.absolutePath)
                        }
                    }
                }
                observer.startWatching()
                observers.add(observer)
            } catch (e: Exception) {
            }
        }
    }

    private fun stopObservers() {
        observers.forEach { runCatching { it.stopWatching() } }
        observers.clear()
    }

    companion object {
        const val NOTIFICATION_ID = 1003
    }
}
