package com.tripartitus.zerowipe.apps

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import android.os.StatFs
import com.tripartitus.zerowipe.deep.DeepCleanConnection
import com.tripartitus.zerowipe.deep.DeepCleanConnectionHolder
import com.tripartitus.zerowipe.deep.DeepCleanConnectionStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Builds the All apps list. With ADB Ready it uses the shell package list, so
 * packages that the normal app API hides are still in the list. Otherwise it
 * uses the normal package API.
 *
 * This object only reads. It does not connect, remove, or change an app.
 */
object AppInventory {

    suspend fun load(context: Context): Inventory = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val visible = runCatching { pm.getInstalledPackages(0) }.getOrDefault(emptyList())
        val visibleByPackage = visible.associateBy { it.packageName }

        val connection = DeepCleanConnectionHolder.get(context)
        val adbReady = connection.state.value.status == DeepCleanConnectionStatus.READY
        var adbError: String? = null
        var shellRows = emptyList<ShellPackageRow>()
        if (adbReady) {
            val output = runCatching {
                connection.shell("pm list packages -f -U -i")
            }.getOrElse { error ->
                adbError = error.message
                null
            }
            if (output != null) shellRows = AppListParser.parsePackages(output)
        }

        val usedAdb = adbReady && shellRows.isNotEmpty()
        val packageNames = if (usedAdb) {
            shellRows.map { it.packageName }.distinct()
        } else {
            visible.map { it.packageName }.distinct()
        }
        val rowByPackage = shellRows.associateBy { it.packageName }
        val apkSizes = if (usedAdb) {
            readApkSizes(connection, shellRows.map { it.path }.distinct())
        } else {
            emptyMap()
        }
        val hiddenVersions = if (usedAdb) {
            readHiddenVersions(
                connection,
                shellRows.map { it.packageName }.filter { it !in visibleByPackage },
            )
        } else {
            emptyMap()
        }

        val entries = packageNames.map { packageName ->
            val info = visibleByPackage[packageName]
            val app = info?.applicationInfo
            val row = rowByPackage[packageName]
            val path = row?.path ?: app?.sourceDir
            val flags = app?.flags ?: 0
            val isSystem = (flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (row != null && AppListParser.isSystemPath(row.path))
            val label = app?.let {
                runCatching { pm.getApplicationLabel(it).toString() }.getOrNull()
            }?.takeIf { it.isNotBlank() } ?: packageName
            val version = info?.versionName?.takeIf { it.isNotBlank() }
                ?: hiddenVersions[packageName]
                ?: "Unknown"
            val apkBytes = path?.let { apkPath ->
                apkSizes[apkPath] ?: runCatching { File(apkPath).length() }.getOrDefault(0L)
            } ?: 0L
            AppEntry(
                packageName = packageName,
                label = label,
                version = version,
                apkPath = path,
                apkBytes = apkBytes,
                dataBytes = null,
                installer = row?.installer ?: installerOf(pm, packageName),
                isSystem = isSystem,
                firstInstallTime = info?.firstInstallTime ?: 0L,
                lastUpdateTime = info?.lastUpdateTime ?: 0L,
            )
        }

        Inventory(
            apps = entries,
            usedAdb = usedAdb,
            freeBytes = freeBytes(),
            error = adbError,
        )
    }

    suspend fun loadForPackages(
        context: Context,
        packageNames: Set<String>,
    ): List<AppEntry> = load(context).apps.filter { it.packageName in packageNames }

    /**
     * Reads /data/data sizes with the shell. This is the deep size scan.
     * A package without a readable data folder keeps a null data size.
     */
    suspend fun readDataSizes(
        context: Context,
        apps: List<AppEntry>,
    ): Map<String, Long> = withContext(Dispatchers.IO) {
        val connection = DeepCleanConnectionHolder.get(context)
        if (connection.state.value.status != DeepCleanConnectionStatus.READY) {
            return@withContext emptyMap()
        }
        val sizes = LinkedHashMap<String, Long>()
        for (chunk in apps.chunked(25)) {
            val command = "du -sk " +
                chunk.joinToString(" ") { "/data/data/${it.packageName}" } +
                " 2>/dev/null"
            val output = runCatching { connection.shell(command) }.getOrDefault("")
            sizes.putAll(AppListParser.parseDataSizes(output))
        }
        sizes
    }

    private suspend fun readApkSizes(
        connection: DeepCleanConnection,
        paths: List<String>,
    ): Map<String, Long> {
        val sizes = LinkedHashMap<String, Long>()
        for (chunk in paths.chunked(25)) {
            val command = "stat -c '%s %n' " +
                chunk.joinToString(" ") + " 2>/dev/null"
            val output = runCatching { connection.shell(command) }.getOrDefault("")
            sizes.putAll(AppListParser.parseFileSizes(output))
        }
        return sizes
    }

    private suspend fun readHiddenVersions(
        connection: DeepCleanConnection,
        packageNames: List<String>,
    ): Map<String, String> {
        val versions = LinkedHashMap<String, String>()
        for (chunk in packageNames.chunked(20)) {
            val command = "for p in ${chunk.joinToString(" ")}; " +
                "do echo PKG:\$p; dumpsys package \$p 2>/dev/null | grep -m1 versionName=; done"
            val output = runCatching { connection.shell(command) }.getOrDefault("")
            var current: String? = null
            for (line in output.lineSequence()) {
                if (line.startsWith("PKG:")) {
                    current = line.removePrefix("PKG:").trim()
                } else if (current != null && line.contains("versionName=")) {
                    val version = line.substringAfter("versionName=").trim()
                    if (version.isNotEmpty() && version != "null") {
                        versions[current!!] = version
                    }
                    current = null
                }
            }
        }
        return versions
    }

    private fun installerOf(pm: PackageManager, packageName: String): String? = try {
        if (Build.VERSION.SDK_INT >= 30) {
            pm.getInstallSourceInfo(packageName).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            pm.getInstallerPackageName(packageName)
        }
    } catch (e: Exception) {
        null
    }

    private fun freeBytes(): Long = runCatching {
        StatFs(Environment.getDataDirectory().absolutePath).availableBytes
    }.getOrDefault(0L)
}
