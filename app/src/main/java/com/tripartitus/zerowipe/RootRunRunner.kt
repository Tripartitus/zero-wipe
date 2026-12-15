package com.tripartitus.zerowipe

import android.content.Context
import android.os.Build
import android.os.SystemClock
import com.tripartitus.zerowipe.root.BootloaderTest46
import com.tripartitus.zerowipe.root.NativeRootExecutor
import com.tripartitus.zerowipe.root.RootLog
import com.tripartitus.zerowipe.root.RootProfile
import com.tripartitus.zerowipe.root.RootRunSession
import com.tripartitus.zerowipe.root.RunResult
import java.io.File

/**
 * Runs the staged GhostLock payload for one exact profile. The stages, timeouts,
 * cleanup and log lines are the same as the 3.3 Root screen. [extraEnvironment]
 * adds the bootloader backup folder for the backup run only.
 */
class RootRunRunner(
    private val context: Context,
    private val log: RootLog,
) {
    fun run(profile: RootProfile, extraEnvironment: Map<String, String> = emptyMap()): String {
        // ZeroWipe 4.6 hard lock: this test-only build must never launch a
        // native bootloader write, even if a future caller passes an env map.
        if (BootloaderTest46.writeEnvBlocked(extraEnvironment)) {
            log.add("run", "Bootloader writing is turned off in this build. No run started.", ok = false)
            return "Bootloader writing is turned off in this build. Nothing was written."
        }
        if (!Build.SUPPORTED_ABIS.contains("arm64-v8a")) {
            return "This build runs only on arm64-v8a. No stage ran."
        }
        val binary = File(context.applicationInfo.nativeLibraryDir, "libghostlock.so")
        val compat = File(context.applicationInfo.nativeLibraryDir, "libghostlock32.so")
        if (!binary.isFile) {
            log.add("run", "Missing native payload: ${binary.absolutePath}", ok = false)
            return "The native payload is missing from this APK. No stage ran."
        }
        if (!compat.isFile) {
            log.add("run", "Missing 32-bit compat helper: ${compat.absolutePath}", ok = false)
            return "The 32-bit compat helper is missing from this APK. No stage ran."
        }
        val profileFile = File(context.filesDir, "ghostlock_duchamp.json")
        val profileText = runCatching {
            context.assets.open("ghostlock_duchamp.json")
                .bufferedReader(Charsets.UTF_8)
                .use { it.readText() }
        }.getOrNull()
        if (profileText == null || !profileText.contains(profile.kernel)) {
            log.add("run", "The bundled profile does not match the matched kernel.", ok = false)
            return "The bundled kernel profile is missing or does not match. No stage ran."
        }
        runCatching { profileFile.writeText(profileText) }
        val nativeLog = File(context.filesDir, "zw_native.log")
        val cleanupLog = File(context.filesDir, "zw_cleanup.log")
        val cleanupResult = File(context.filesDir, "zw_cleanup_result.txt")
        val env = mutableMapOf(
            "GHOSTLOCK_HOME" to context.filesDir.absolutePath,
            "TMPDIR" to context.filesDir.absolutePath,
            "HOME" to context.filesDir.absolutePath,
            "ZW_CLEANUP_LOG" to cleanupLog.absolutePath,
            "ZW_RESULT_PATH" to cleanupResult.absolutePath,
        )
        env.putAll(extraEnvironment)
        runCatching {
            @Suppress("DEPRECATION")
            val info = context.packageManager.getPackageInfo(context.packageName, 0)
            val bootWall = System.currentTimeMillis() - SystemClock.elapsedRealtime()
            if (info.lastUpdateTime > 0L && info.lastUpdateTime <= bootWall) {
                env["GHOSTLOCK_ANCHOR_TRUSTED"] = "1"
            }
        }
        runCatching { cleanupResult.delete() }
        runCatching { cleanupLog.delete() }
        val executor = NativeRootExecutor(
            binary = binary,
            profileFile = profileFile,
            workDir = context.filesDir,
            nativeLog = nativeLog,
            environment = env,
        )
        return try {
            val result = RootRunSession(log, executor).run()
            val tail = NativeRootExecutor.readTail(nativeLog, 120)
            for (line in tail) {
                log.add("native", line.take(400))
            }
            when (result) {
                is RunResult.Success -> "All stages finished."
                is RunResult.Stopped -> {
                    log.add(
                        "run",
                        "Stopped at ${result.stage?.id ?: "?"}: ${result.message}",
                        ok = false,
                    )
                    "Stopped at ${result.stage?.id ?: "?"}: ${result.message}"
                }
            }
        } finally {
            executor.close()
        }
    }
}
