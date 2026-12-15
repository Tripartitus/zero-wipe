package com.tripartitus.zerowipe

import android.content.Context
import android.os.Build
import com.tripartitus.zerowipe.root.BootloaderSlot
import com.tripartitus.zerowipe.root.DeviceFacts
import com.tripartitus.zerowipe.root.RootAccess
import com.tripartitus.zerowipe.root.RootDetection
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Reads the phone facts and root state the same way for the Root screen and the
 * bootloader screen. The kernel string is the exact `uname -r` release.
 */
object RootDevice {

    fun readFacts(): DeviceFacts {
        val kernel = runCatching {
            val process = ProcessBuilder("uname", "-r").redirectErrorStream(true).start()
            val text = process.inputStream.bufferedReader().use { it.readText() }
            if (process.waitFor(3, TimeUnit.SECONDS)) text.trim() else {
                process.destroy()
                ""
            }
        }.getOrDefault("")
        return DeviceFacts(
            kernel = kernel,
            model = "${Build.MANUFACTURER} ${Build.MODEL}".trim(),
            patch = Build.VERSION.SECURITY_PATCH.orEmpty(),
            codename = Build.DEVICE.orEmpty(),
        )
    }

    fun detectAccess(context: Context): RootAccess {
        val binary = RootDetection.SU_PATHS.any { File(it).exists() } || suOnPath()
        val manager = RootDetection.ROOT_MANAGERS.any { installed(context, it) }
        return RootDetection.from(binary, manager)
    }

    fun suOnPath(): Boolean = runCatching {
        val process = ProcessBuilder("sh", "-c", "command -v su")
            .redirectErrorStream(true)
            .start()
        val text = process.inputStream.bufferedReader().use { it.readText() }
        process.waitFor(2, TimeUnit.SECONDS) && text.isNotBlank()
    }.getOrDefault(false)

    fun installed(context: Context, packageName: String): Boolean =
        runCatching { context.packageManager.getPackageInfo(packageName, 0) }.isSuccess

    fun readBundled(context: Context): String = runCatching {
        context.assets.open("root_profiles.json")
            .bufferedReader(Charsets.UTF_8)
            .use { it.readText() }
    }.getOrDefault("")

    /**
     * Reads ro.boot.slot_suffix for the bootloader screen. No extra permission
     * is needed. The property API is tried first, then getprop, then bootconfig
     * and the kernel command line.
     */
    fun readSlotSuffix(): String {
        val direct = runCatching {
            val clazz = Class.forName("android.os.SystemProperties")
            val get = clazz.getMethod("get", String::class.java, String::class.java)
            (get.invoke(null, BootloaderSlot.PROPERTY, "") as? String).orEmpty().trim()
        }.getOrDefault("")
        if (direct.isNotEmpty()) return direct
        val fromTool = runCatching {
            val process = ProcessBuilder("getprop", BootloaderSlot.PROPERTY)
                .redirectErrorStream(true)
                .start()
            val text = process.inputStream.bufferedReader().use { it.readText() }
            if (process.waitFor(2, TimeUnit.SECONDS)) text.trim() else {
                process.destroy()
                ""
            }
        }.getOrDefault("")
        if (fromTool.isNotEmpty()) return fromTool
        for (path in listOf("/proc/bootconfig", "/proc/cmdline")) {
            val text = runCatching { File(path).readText() }.getOrDefault("")
            BootloaderSlot.suffixFromBootConfig(text)?.let { return it }
        }
        return ""
    }
}
