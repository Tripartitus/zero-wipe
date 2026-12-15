package com.tripartitus.zerowipe.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.RemoteInput
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import android.util.Log
import com.flyfishxu.kadb.Kadb
import com.flyfishxu.kadb.mdns.KadbMdnsAndroid
import com.flyfishxu.kadb.mdns.MdnsEndpoint
import com.tripartitus.zerowipe.DeepCleanActivity
import com.tripartitus.zerowipe.R
import com.tripartitus.zerowipe.deep.DeepCleanAddress
import com.tripartitus.zerowipe.deep.DeepCleanConnection
import com.tripartitus.zerowipe.deep.DeepCleanConnectionHolder
import com.tripartitus.zerowipe.deep.DeepCleanConnectionStatus
import com.tripartitus.zerowipe.deep.DeepCleanConnectionUi
import com.tripartitus.zerowipe.deep.DeepCleanEngine
import com.tripartitus.zerowipe.deep.DeepCleanState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Phase 0: pairs once, then keeps one ADB socket in the holder. The foreground
 * service keeps the process alive and shows Ready / Reconnecting / Off.
 * The socket is closed only by Disconnect or process death. Check/delete
 * completion does not stop the service.
 */
class DeepCleanService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null
    private var mdns: KadbMdnsAndroid? = null
    private var pairingEndpoint: MdnsEndpoint? = null
    private var monitorJob: Job? = null
    private lateinit var notificationManager: NotificationManager
    private lateinit var connection: DeepCleanConnection
    private var work: Work = Work.IDLE
    private var foregroundStarted = false

    private enum class Work { IDLE, PAIRING, CHECKS, DELETE }

    override fun onCreate() {
        super.onCreate()
        notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        createChannel()
        DeepCleanEngine.ensureConfigured(this)
        connection = DeepCleanConnectionHolder.get(this)
        DeepCleanState.setPaired(DeepCleanEngine.hasKey(this))

        scope.launch {
            connection.state.collect { state ->
                if (work == Work.IDLE) {
                    updateConnectionNotification(DeepCleanEngine.hasKey(this@DeepCleanService), state)
                }
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START_PAIRING -> {
                resetWork()
                startForegroundNow(getString(R.string.deep_pair_waiting), showCodeAction = true)
                startPairing()
            }

            ACTION_PAIR_CODE -> {
                val code = intent.getCharSequenceExtra(EXTRA_PAIR_CODE)?.toString()
                    ?: intent.getStringExtra(EXTRA_PAIR_CODE)
                resetWork()
                startForegroundNow(getString(R.string.deep_pair_checking_code))
                if (code == null) failPairing(getString(R.string.deep_pair_need_code)) else pair(code)
            }

            ACTION_PAIR_MANUAL -> {
                val host = intent.getStringExtra(EXTRA_HOST)
                val port = intent.getIntExtra(EXTRA_PORT, -1)
                val code = intent.getStringExtra(EXTRA_PAIR_CODE)
                resetWork()
                startForegroundNow(getString(R.string.deep_pair_checking_code))
                if (host == null || port <= 0 || code == null) {
                    failPairing(getString(R.string.deep_pair_bad_address))
                } else {
                    pair(code, host, port)
                }
            }

            ACTION_CHECKS -> {
                resetWork()
                startForegroundNow(getString(R.string.deep_connecting))
                runChecks(intent.getStringExtra(EXTRA_ADDRESS))
            }

            ACTION_DELETE_CACHE -> {
                resetWork()
                startForegroundNow(getString(R.string.deep_deleting))
                deleteCache(intent.getStringExtra(EXTRA_PACKAGE))
            }

            ACTION_CONNECT -> {
                resetWork()
                startForegroundNow(getString(R.string.deep_connecting))
                keepConnected(intent.getStringExtra(EXTRA_ADDRESS))
            }

            ACTION_DISCONNECT -> disconnectNow()

            ACTION_STOP -> cancelCurrentWork()

            null -> resumeAfterRestart()
        }
        return START_STICKY
    }

    private fun resetWork() {
        job?.cancel()
        job = null
        runCatching {
            mdns?.stop()
            mdns?.close()
        }
        mdns = null
    }

    private fun startForegroundNow(text: String, showCodeAction: Boolean = false) {
        startForeground(
            NOTIF_ID,
            notification(
                text,
                showCodeAction = showCodeAction,
                showProgress = true,
            ),
        )
        foregroundStarted = true
    }

    private fun startPairing() {
        work = Work.PAIRING
        DeepCleanState.start(getString(R.string.deep_pair_searching))

        val discovery = runCatching { KadbMdnsAndroid(applicationContext) }.getOrNull()
        if (discovery == null) {
            failPairing(getString(R.string.deep_pair_not_found))
            return
        }
        mdns = discovery

        job = scope.launch {
            try {
                discovery.start()
                val found = withTimeoutOrNull(PAIR_DISCOVERY_MS) {
                    discovery.state.mapNotNull { it.pairDevices.firstOrNull() }.first()
                }
                if (found == null) {
                    DeepCleanState.ready(getString(R.string.deep_pair_not_found))
                    notificationManager.notify(
                        NOTIF_ID,
                        notification(getString(R.string.deep_pair_not_found)),
                    )
                    delay(3_000)
                    stopIfNoConnection()
                    return@launch
                }

                pairingEndpoint = found
                val address = DeepCleanAddress.format(found.host, found.port)
                DeepCleanState.setPairingAddress(address)
                DeepCleanState.ready(getString(R.string.deep_pair_found, found.host, found.port))
                notificationManager.notify(
                    NOTIF_ID,
                    notification(
                        getString(R.string.deep_pair_found, found.host, found.port),
                        showCodeAction = true,
                    ),
                )

                // Keep the code field open for a while. The pair job replaces this one.
                delay(PAIR_CODE_WAIT_MS)
                if (!DeepCleanState.state.value.paired) {
                    DeepCleanState.ready(getString(R.string.deep_pair_timeout))
                    stopIfNoConnection()
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.w(TAG, "Pairing discovery failed", e)
                failPairing(getString(R.string.deep_pair_not_found))
            } finally {
                runCatching {
                    discovery.stop()
                    discovery.close()
                }
            }
        }
    }

    private fun pair(code: String, manualHost: String? = null, manualPort: Int = -1) {
        val cleanCode = code.trim()
        if (!cleanCode.matches(Regex("\\d{6}"))) {
            failPairing(getString(R.string.deep_pair_bad_code))
            return
        }

        work = Work.PAIRING
        DeepCleanState.start(getString(R.string.deep_pairing))
        startForegroundNow(getString(R.string.deep_pairing))

        job = scope.launch {
            try {
                val target = if (manualHost != null && manualPort > 0) {
                    manualHost to manualPort
                } else {
                    pairingEndpoint?.let { it.host to it.port }
                        ?: discoverFirstPairing(PAIR_DISCOVERY_MS)
                }
                if (target == null) {
                    failPairing(getString(R.string.deep_pair_no_endpoint))
                    return@launch
                }

                val paired = withTimeoutOrNull(PAIR_TIMEOUT_MS) {
                    Kadb.pair(target.first, target.second, cleanCode)
                    true
                } ?: false

                if (!paired) {
                    failPairing(getString(R.string.deep_pair_timeout))
                    return@launch
                }

                val saved = DeepCleanEngine.hasKey(this@DeepCleanService)
                DeepCleanState.setPaired(saved)
                if (!saved) {
                    failPairing(getString(R.string.deep_pair_failed))
                    return@launch
                }

                DeepCleanConnectionHolder.setStayConnected(this@DeepCleanService, true)
                DeepCleanState.finish(getString(R.string.deep_paired))
                work = Work.IDLE
                notificationManager.notify(
                    NOTIF_ID,
                    notification(getString(R.string.deep_connecting), showProgress = true),
                )
                val started = connection.start(DeepCleanState.state.value.connectAddress)
                startMonitor()
                if (started) {
                    DeepCleanState.finish(getString(R.string.deep_connected))
                }
                updateConnectionNotification(true, connection.state.value)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.w(TAG, "Pairing failed", e)
                failPairing(getString(R.string.deep_pair_failed_reason, e.message ?: e.javaClass.simpleName))
            }
        }
    }

    private fun keepConnected(address: String?) {
        if (!DeepCleanEngine.hasKey(this)) {
            failWork(getString(R.string.deep_set_up_first))
            return
        }
        DeepCleanConnectionHolder.setStayConnected(this, true)
        work = Work.IDLE
        startMonitor()
        job = scope.launch {
            val connected = connection.start(address ?: DeepCleanState.state.value.connectAddress)
            if (connected) {
                DeepCleanState.finish(getString(R.string.deep_connected))
            } else {
                DeepCleanState.fail(getString(R.string.deep_no_device))
            }
            updateConnectionNotification(true, connection.state.value)
        }
    }

    private fun runChecks(address: String?) {
        if (!DeepCleanEngine.hasKey(this)) {
            failWork(getString(R.string.deep_set_up_first))
            return
        }

        work = Work.CHECKS
        DeepCleanConnectionHolder.setStayConnected(this, true)
        DeepCleanState.start(getString(R.string.deep_connecting))
        startMonitor()

        job = scope.launch {
            try {
                val connected = connection.start(address ?: DeepCleanState.state.value.connectAddress)
                if (!connected) {
                    failWork(getString(R.string.deep_no_device))
                    return@launch
                }

                notificationManager.notify(
                    NOTIF_ID,
                    notification(getString(R.string.deep_reading_data)),
                )

                val output = StringBuilder()
                val idOutput = connection.shell("id")
                output.append("\$ id\n").append(idOutput.trim()).append("\n\n")
                val isShell = idOutput.contains("uid=2000(shell)")
                if (!isShell) {
                    val message = getString(R.string.deep_shell_bad)
                    finishWork(
                        message,
                        output = output.toString(),
                        shellOk = false,
                        packages = emptyList(),
                    )
                    return@launch
                }
                DeepCleanState.progress(getString(R.string.deep_reading_data), output.toString())

                val lsOutput = connection.shell("ls /sdcard/Android/data")
                val names = lsOutput.lineSequence()
                    .map { it.trim() }
                    .filter { it.matches(PACKAGE_REGEX) }
                    .distinct()
                    .sorted()
                    .toList()
                output.append("\$ ls /sdcard/Android/data\n")
                    .append(lsOutput.trim())
                    .append("\n\n")

                val measured = names.take(10)
                if (measured.isEmpty()) {
                    output.append("\$ du -sk /sdcard/Android/data/*/cache\n(no cache folders found)\n")
                } else {
                    val command = "du -sk " +
                        measured.joinToString(" ") { "/sdcard/Android/data/$it/cache" }
                    val duOutput = connection.shell("$command 2>/dev/null")
                    output.append("\$ $command\n")
                    val lines = duOutput.lineSequence().filter { it.isNotBlank() }.toList()
                    output.append(lines.take(MAX_DU_LINES).joinToString("\n"))
                    if (lines.size > MAX_DU_LINES) {
                        output.append("\n… ").append(lines.size - MAX_DU_LINES).append(" more lines")
                    }
                    output.append("\n")
                }

                val obbOutput = connection.shell("du -sk /sdcard/Android/obb/* 2>/dev/null")
                output.append(getString(R.string.deep_obb_header)).append("\n")
                val obbLines = obbOutput.lineSequence().filter { it.isNotBlank() }.toList()
                if (obbLines.isEmpty()) {
                    output.append(getString(R.string.deep_obb_none)).append("\n")
                } else {
                    output.append(obbLines.take(MAX_DU_LINES).joinToString("\n"))
                    if (obbLines.size > MAX_DU_LINES) {
                        output.append("\n… ").append(obbLines.size - MAX_DU_LINES).append(" more lines")
                    }
                    output.append("\n")
                }
                output.append("\n")

                finishWork(
                    getString(R.string.deep_checks_done, names.size),
                    output = output.toString(),
                    packages = names,
                    shellOk = true,
                    connectAddress = connection.state.value.address,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.w(TAG, "Checks failed", e)
                failWork(getString(R.string.deep_checks_failed, e.message ?: e.javaClass.simpleName))
            }
        }
    }

    private fun deleteCache(pkg: String?) {
        if (!DeepCleanEngine.hasKey(this)) {
            failWork(getString(R.string.deep_set_up_first))
            return
        }
        if (pkg == null || !pkg.matches(PACKAGE_REGEX)) {
            failWork(getString(R.string.deep_bad_package))
            return
        }

        work = Work.DELETE
        DeepCleanConnectionHolder.setStayConnected(this, true)
        DeepCleanState.start(getString(R.string.deep_deleting))
        startMonitor()

        job = scope.launch {
            try {
                val connected = connection.start(DeepCleanState.state.value.connectAddress)
                if (!connected) {
                    failWork(getString(R.string.deep_no_device))
                    return@launch
                }

                val base = "/sdcard/Android/data/$pkg"
                val output = StringBuilder()

                val checkCommand =
                    "if [ -L '$base' ] || [ -L '$base/cache' ]; then echo UNSAFE; " +
                        "elif [ ! -d '$base/cache' ]; then echo NOCACHE; else echo SAFE; fi"
                val check = connection.shell(checkCommand)
                val state = check.trim()
                output.append("\$ check\n").append(check.trim()).append("\n\n")

                if (state != "SAFE") {
                    val message = if (state == "NOCACHE") {
                        getString(R.string.deep_no_cache, pkg)
                    } else {
                        getString(R.string.deep_symlink_refused)
                    }
                    finishWork(
                        message,
                        output = output.toString(),
                        deleteResult = message,
                    )
                    return@launch
                }

                val deleteCommand =
                    "rm -rf \"$base/cache\"/* \"$base/cache\"/.[!.]* \"$base/cache\"/..?*; " +
                        "echo \"rm exit=\$?\""
                val deleted = connection.shell(deleteCommand)
                output.append("\$ rm -rf \"$base/cache\"/* …\n")
                    .append(deleted.trim())
                    .append("\n\n")

                val after = connection.shell("du -sk \"$base/cache\" 2>/dev/null")
                output.append("\$ du -sk \"$base/cache\"\n")
                    .append(after.trim())
                    .append("\n")

                val message = getString(R.string.deep_delete_done, pkg)
                finishWork(
                    message,
                    output = output.toString(),
                    deleteResult = message,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.w(TAG, "Delete failed", e)
                failWork(getString(R.string.deep_delete_failed, e.message ?: e.javaClass.simpleName))
            }
        }
    }

    private fun startMonitor() {
        if (monitorJob?.isActive == true) return
        monitorJob = scope.launch {
            while (isActive) {
                delay(KEEPALIVE_MS)
                if (!DeepCleanEngine.hasKey(this@DeepCleanService)) break
                if (!DeepCleanConnectionHolder.stayConnected(this@DeepCleanService)) break
                try {
                    val address = DeepCleanState.state.value.connectAddress
                    if (connection.state.value.status == DeepCleanConnectionStatus.READY) {
                        // A shell ping catches a socket that the phone already closed.
                        connection.shell("id")
                    } else {
                        connection.start(address)
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    Log.w(TAG, "Keepalive failed", e)
                }
            }
        }
    }

    private fun finishWork(
        message: String,
        output: String? = null,
        packages: List<String>? = null,
        connectAddress: String? = null,
        shellOk: Boolean? = null,
        deleteResult: String? = null,
    ) {
        work = Work.IDLE
        DeepCleanState.finish(
            message,
            output = output,
            packages = packages,
            connectAddress = connectAddress,
            shellOk = shellOk,
            deleteResult = deleteResult,
        )
        if (DeepCleanEngine.hasKey(this)) {
            updateConnectionNotification(true, connection.state.value)
            startMonitor()
        } else {
            stopIfNoConnection()
        }
    }

    private fun failWork(message: String) {
        work = Work.IDLE
        DeepCleanState.fail(message)
        if (DeepCleanEngine.hasKey(this)) {
            notificationManager.notify(
                NOTIF_ID,
                notification(message, showProgress = false, ongoing = true),
            )
            updateConnectionNotification(true, connection.state.value)
            startMonitor()
        } else {
            notificationManager.notify(
                NOTIF_ID,
                notification(message, showProgress = false, ongoing = false),
            )
            stopForeground(STOP_FOREGROUND_DETACH)
            stopSelf()
        }
    }

    private fun failPairing(message: String) {
        work = Work.IDLE
        DeepCleanState.fail(message)
        if (DeepCleanEngine.hasKey(this) && connection.state.value.status != DeepCleanConnectionStatus.OFF) {
            notificationManager.notify(
                NOTIF_ID,
                notification(message, showProgress = false, ongoing = true),
            )
            updateConnectionNotification(true, connection.state.value)
            startMonitor()
        } else {
            notificationManager.notify(
                NOTIF_ID,
                notification(message, showProgress = false, ongoing = false),
            )
            stopForeground(STOP_FOREGROUND_DETACH)
            stopSelf()
        }
    }

    private fun updateConnectionNotification(hasKey: Boolean, state: DeepCleanConnectionUi) {
        if (!foregroundStarted) return
        if (work != Work.IDLE) return
        val text = when {
            !hasKey -> getString(R.string.deep_settings_status_none)
            state.status == DeepCleanConnectionStatus.READY ->
                getString(R.string.deep_notification_ready)
            state.status == DeepCleanConnectionStatus.RECONNECTING ->
                getString(R.string.deep_notification_reconnecting)
            else -> getString(R.string.deep_notification_disconnected)
        }
        notificationManager.notify(
            NOTIF_ID,
            notification(
                text,
                showProgress = hasKey && state.status == DeepCleanConnectionStatus.RECONNECTING,
                ongoing = true,
            ),
        )
    }

    private fun stopIfNoConnection() {
        work = Work.IDLE
        if (DeepCleanEngine.hasKey(this) && connection.state.value.status != DeepCleanConnectionStatus.OFF) {
            updateConnectionNotification(true, connection.state.value)
            startMonitor()
        } else {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun cancelCurrentWork() {
        resetWork()
        stopIfNoConnection()
    }

    private fun disconnectNow() {
        resetWork()
        DeepCleanConnectionHolder.setStayConnected(this, false)
        connection.disconnect()
        DeepCleanState.finish(getString(R.string.deep_disconnect_done))
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun resumeAfterRestart() {
        if (!DeepCleanEngine.hasKey(this) ||
            !DeepCleanConnectionHolder.stayConnected(this)
        ) {
            stopSelf()
            return
        }
        startForegroundNow(getString(R.string.deep_notification_reconnecting))
        startMonitor()
        job = scope.launch {
            connection.start(DeepCleanState.state.value.connectAddress)
            updateConnectionNotification(true, connection.state.value)
        }
    }

    private suspend fun discoverFirstPairing(timeoutMs: Long): Pair<String, Int>? {
        val discovery = KadbMdnsAndroid(applicationContext)
        return try {
            discovery.start()
            withTimeoutOrNull(timeoutMs) {
                discovery.state.mapNotNull { it.pairDevices.firstOrNull() }.first()
            }?.let { it.host to it.port }
        } finally {
            runCatching {
                discovery.stop()
                discovery.close()
            }
        }
    }

    private fun notification(
        text: String,
        showCodeAction: Boolean = false,
        showProgress: Boolean = true,
        ongoing: Boolean = true,
    ): Notification {
        val openApp = PendingIntent.getActivity(
            this,
            0,
            Intent(this, DeepCleanActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        val builder = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_sweep)
            .setContentTitle(getString(R.string.deep_notification_title))
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(openApp)
            .setOngoing(ongoing)
            .setAutoCancel(!ongoing)
            .setOnlyAlertOnce(true)

        if (showProgress) {
            builder.setProgress(0, 0, true)
        }

        if (showCodeAction) {
            val remoteInput = RemoteInput.Builder(EXTRA_PAIR_CODE)
                .setLabel(getString(R.string.deep_pair_code_label))
                .setAllowFreeFormInput(true)
                .build()
            val mutableFlag = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_MUTABLE
            } else {
                0
            }
            val pairIntent = Intent(this, DeepCleanService::class.java)
                .setAction(ACTION_PAIR_CODE)
            val pairPending = PendingIntent.getForegroundService(
                this,
                1,
                pairIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or mutableFlag,
            )
            builder.addAction(
                Notification.Action.Builder(
                    R.drawable.ic_stat_sweep,
                    getString(R.string.deep_pair_code_action),
                    pairPending,
                ).addRemoteInput(remoteInput).build()
            )

            val cancel = PendingIntent.getService(
                this,
                2,
                Intent(this, DeepCleanService::class.java).setAction(ACTION_STOP),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            builder.addAction(
                Notification.Action.Builder(
                    R.drawable.ic_stat_sweep,
                    getString(R.string.cancel),
                    cancel,
                ).build()
            )
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }
        return builder.build()
    }

    private fun createChannel() {
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.deep_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        )
        channel.description = getString(R.string.deep_channel_description)
        channel.setShowBadge(false)
        notificationManager.createNotificationChannel(channel)
    }

    override fun onDestroy() {
        resetWork()
        scope.cancel()
        foregroundStarted = false
        // Do not close the socket here. The holder closes it only on Disconnect.
        super.onDestroy()
    }

    companion object {
        const val ACTION_START_PAIRING = "com.tripartitus.zerowipe.deep.START_PAIRING"
        const val ACTION_PAIR_CODE = "com.tripartitus.zerowipe.deep.PAIR_CODE"
        const val ACTION_PAIR_MANUAL = "com.tripartitus.zerowipe.deep.PAIR_MANUAL"
        const val ACTION_CHECKS = "com.tripartitus.zerowipe.deep.CHECKS"
        const val ACTION_DELETE_CACHE = "com.tripartitus.zerowipe.deep.DELETE_CACHE"
        const val ACTION_CONNECT = "com.tripartitus.zerowipe.deep.CONNECT"
        const val ACTION_DISCONNECT = "com.tripartitus.zerowipe.deep.DISCONNECT"
        const val ACTION_STOP = "com.tripartitus.zerowipe.deep.STOP"

        const val EXTRA_PAIR_CODE = "pair_code"
        const val EXTRA_HOST = "host"
        const val EXTRA_PORT = "port"
        const val EXTRA_PACKAGE = "package"
        const val EXTRA_ADDRESS = "address"

        private const val TAG = "DeepCleanService"
        private const val CHANNEL_ID = "deep_clean"
        private const val NOTIF_ID = 2001
        private const val PAIR_DISCOVERY_MS = 180_000L
        private const val PAIR_CODE_WAIT_MS = 5L * 60L * 1000L
        private const val PAIR_TIMEOUT_MS = 60_000L
        private const val KEEPALIVE_MS = 15_000L
        private const val MAX_DU_LINES = 12

        private val PACKAGE_REGEX = Regex("^[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+$")
    }
}
