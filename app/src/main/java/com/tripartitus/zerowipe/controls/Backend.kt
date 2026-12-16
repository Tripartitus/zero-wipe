package com.tripartitus.zerowipe.controls

import android.content.Context
import android.content.pm.PackageManager
import android.os.ParcelFileDescriptor
import com.tripartitus.zerowipe.deep.DeepCleanConnectionHolder
import com.tripartitus.zerowipe.deep.DeepCleanConnectionStatus
import com.tripartitus.zerowipe.powers.PowersAccessDetector
import com.tripartitus.zerowipe.powers.PowersPath
import com.tripartitus.zerowipe.powers.RootPowersRunner
import com.tripartitus.zerowipe.RootDevice
import com.tripartitus.zerowipe.root.RootEngine
import com.tripartitus.zerowipe.root.RootLog
import com.tripartitus.zerowipe.root.RootProfiles
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import moe.shizuku.server.IShizukuService
import rikka.shizuku.Shizuku
import java.io.IOException
import kotlin.concurrent.thread

data class ShizukuState(
    val installed: Boolean = false,
    val ready: Boolean = false,
    val granted: Boolean = false,
    val version: Int = 0,
)

data class BackendAccess(
    val path: BackendPath?,
    val rootActive: Boolean,
    val adbReady: Boolean,
    val shizuku: ShizukuState,
    val message: String,
)

/** The one place that chooses the shell path for the 5.0 controls. */
object BackendChoice {
    /** Root wins, then ZeroWipe's own ADB, then optional Shizuku. */
    fun choose(rootActive: Boolean, adbReady: Boolean, shizukuReady: Boolean): BackendPath? = when {
        rootActive -> BackendPath.ROOT
        adbReady -> BackendPath.ADB
        shizukuReady -> BackendPath.SHIZUKU
        else -> null
    }

    fun message(path: BackendPath?): String = when (path) {
        BackendPath.ROOT -> "Active root is ready. Commands use the guarded root shell."
        BackendPath.ADB -> "ADB is ready. Commands use ZeroWipe's own ADB connection."
        BackendPath.SHIZUKU -> "Shizuku is ready. Commands use the optional Shizuku helper."
        null -> "No shell path is ready. Connect ADB, start Shizuku, or use active root."
    }
}

class BackendSession(
    val access: BackendAccess,
    private val runner: suspend (String) -> String,
) {
    val path: BackendPath? get() = access.path

    suspend fun run(command: String): String {
        if (path == null) return "Error: ${BackendChoice.message(null)}"
        return try {
            runner(command).trim()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            "Error: ${e.message ?: e.javaClass.simpleName}"
        }
    }
}

/** Uses the same RootEngine state and su proof as the 4.9 Powers screen. */
class RootAccessGate(context: Context) {
    private val app = context.applicationContext
    private val prefs = app.getSharedPreferences("root_screen", Context.MODE_PRIVATE)
    private val engine = RootEngine(
        bundled = RootProfiles.parse(RootDevice.readBundled(app)),
        log = RootLog(),
        facts = { RootDevice.readFacts() },
        access = { RootDevice.detectAccess(app) },
        lastSupported = { prefs.getString("last_supported_kernel", null) },
        rememberSupported = { prefs.edit().putString("last_supported_kernel", it).apply() },
        askRoot = { RootPowersRunner().probe() },
    )

    suspend fun detect(): PowersPath = withContext(Dispatchers.IO) {
        runCatching {
            PowersAccessDetector(
                refresh = { engine.refresh() },
                askRoot = { RootPowersRunner().probe() },
            ).detect().path
        }.getOrDefault(PowersPath.ADB)
    }
}

object ShizukuProbe {
    private const val PACKAGE = "moe.shizuku.privileged.api"

    fun read(context: Context): ShizukuState = runCatching {
        val installed = try {
            context.packageManager.getPackageInfo(PACKAGE, 0)
            true
        } catch (e: Exception) {
            false
        }
        val ready = runCatching {
            Shizuku.pingBinder() && !Shizuku.isPreV11()
        }.getOrDefault(false)
        val version = if (ready) {
            runCatching { Shizuku.getVersion() }.getOrDefault(0)
        } else {
            0
        }
        val granted = ready && runCatching {
            Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
        }.getOrDefault(false)
        ShizukuState(
            installed = installed || ready,
            ready = ready,
            granted = granted,
            version = version,
        )
    }.getOrDefault(ShizukuState())
}

/** Optional Shizuku path. If Shizuku is absent nothing here runs. */
object ShizukuExecutor {
    private const val TIMEOUT_MS = 20_000L

    suspend fun run(command: String): String = withContext(Dispatchers.IO) {
        if (!Shizuku.pingBinder()) throw IOException("Shizuku is not running.")
        if (Shizuku.isPreV11()) throw IOException("This Shizuku version is too old.")
        if (Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED) {
            throw IOException("ZeroWipe does not have Shizuku permission.")
        }
        val service = IShizukuService.Stub.asInterface(Shizuku.getBinder())
            ?: throw IOException("Shizuku service is not available.")
        val remote = service.newProcess(arrayOf("sh", "-c", command), null, null)
            ?: throw IOException("Shizuku could not start the command.")
        val out = StringBuilder()
        val err = StringBuilder()
        val outReader = thread(start = true, isDaemon = true) {
            runCatching {
                ParcelFileDescriptor.AutoCloseInputStream(remote.inputStream)
                    .bufferedReader().use { out.append(it.readText()) }
            }
        }
        val errReader = thread(start = true, isDaemon = true) {
            runCatching {
                ParcelFileDescriptor.AutoCloseInputStream(remote.errorStream)
                    .bufferedReader().use { err.append(it.readText()) }
            }
        }
        val waiter = thread(start = true, isDaemon = true) {
            runCatching { remote.waitFor() }
        }
        waiter.join(TIMEOUT_MS)
        if (waiter.isAlive) {
            runCatching { remote.destroy() }
            runCatching { waiter.join(500) }
            throw IOException("Shizuku command timed out.")
        }
        outReader.join(1000)
        errReader.join(1000)
        runCatching { remote.destroy() }
        val stdout = out.toString().trim()
        val stderr = err.toString().trim()
        when {
            stdout.isEmpty() -> stderr
            stderr.isEmpty() -> stdout
            else -> "$stdout\n$stderr"
        }
    }
}

/** One read-only detection and one command runner for all 5.0 controls. */
class Backend(context: Context) {
    private val app = context.applicationContext
    private val rootGate = RootAccessGate(app)
    private val adb = DeepCleanConnectionHolder.get(app)

    suspend fun detect(): BackendAccess = withContext(Dispatchers.IO) {
        val rootActive = rootGate.detect() == PowersPath.ROOT
        val adbReady = adb.state.value.status == DeepCleanConnectionStatus.READY
        val shizuku = ShizukuProbe.read(app)
        val path = BackendChoice.choose(rootActive, adbReady, shizuku.granted)
        BackendAccess(
            path = path,
            rootActive = rootActive,
            adbReady = adbReady,
            shizuku = shizuku,
            message = BackendChoice.message(path),
        )
    }

    fun session(access: BackendAccess): BackendSession = BackendSession(access) { command ->
        when (access.path) {
            BackendPath.ROOT -> withContext(Dispatchers.IO) {
                RootPowersRunner().run(command)
            }
            BackendPath.ADB -> adb.shell(command)
            BackendPath.SHIZUKU -> ShizukuExecutor.run(command)
            null -> "Error: ${BackendChoice.message(null)}"
        }
    }

    suspend fun detectSession(): BackendSession = session(detect())
}
