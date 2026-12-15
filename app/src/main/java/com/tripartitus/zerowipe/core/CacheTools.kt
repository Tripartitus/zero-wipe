package com.tripartitus.zerowipe.core

import android.app.AppOpsManager
import android.app.usage.StorageStatsManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.Process
import android.os.StatFs
import android.os.storage.StorageManager
import android.provider.Settings
import java.io.File
import java.io.IOException

data class AppCacheInfo(
    val packageName: String,
    val label: String,
    val cacheBytes: Long,
    val dataBytes: Long,
    val systemApp: Boolean,
)

/**
 * Result of a silent cache release.
 *
 * @param requested true when Android accepted the allocation request and
 *   deleted cached files of other apps.
 * @param freedBytes free space that appeared during the call, in bytes.
 */
data class CacheRelease(
    val requested: Boolean,
    val freedBytes: Long,
)

object CacheTools {

    /**
     * Cache sizes of other apps need the Usage access app-op. It is a normal
     * setting that the user turns on, not a root permission.
     */
    fun hasUsageAccess(context: Context): Boolean {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager ?: return false
        val mode = appOps.checkOpNoThrow(
            AppOpsManager.OPSTR_GET_USAGE_STATS,
            Process.myUid(),
            context.packageName,
        )
        return mode == AppOpsManager.MODE_ALLOWED
    }

    fun usageAccessIntent(): Intent = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)

    /** Android 11 and later needs this permission for the system cache dialog. */
    fun hasAllFilesAccess(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && Environment.isExternalStorageManager()

    fun allFilesAccessIntent(context: Context): Intent =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Intent(
                Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION,
                Uri.parse("package:" + context.packageName),
            )
        } else {
            Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:" + context.packageName),
            )
        }

    /**
     * Asks Android to free the cache of other apps. This is the only cache
     * clearing path that needs no permission and no dialog.
     *
     * `getAllocatableBytes()` adds the cached files that the system is willing
     * to delete to the free space of the volume. `allocateBytes()` then asks
     * the system to delete those cached files, so the requested space becomes
     * free. The cache of other apps is included; Android keeps a small cache
     * reserve and its low-storage reserve.
     *
     * The call can take several seconds, so run it on a background thread.
     */
    fun releaseCaches(context: Context): CacheRelease {
        val storage = context.getSystemService(Context.STORAGE_SERVICE) as? StorageManager
            ?: return CacheRelease(false, 0L)
        return try {
            val before = freeBytes()
            val uuid = StorageManager.UUID_DEFAULT
            val allocatable = storage.getAllocatableBytes(uuid)
            if (allocatable <= 0L) return CacheRelease(false, 0L)
            try {
                storage.allocateBytes(uuid, allocatable)
            } catch (e: IOException) {
                // Another app can take space between the two calls. Retry a
                // little lower, as the Android documentation advises.
                val retry = allocatable / 10L * 9L
                if (retry <= 0L) return CacheRelease(false, 0L)
                storage.allocateBytes(uuid, retry)
            }
            CacheRelease(true, (freeBytes() - before).coerceAtLeast(0L))
        } catch (e: Exception) {
            CacheRelease(false, 0L)
        }
    }

    /** Free space on the data partition, in bytes. */
    private fun freeBytes(): Long = try {
        StatFs(Environment.getDataDirectory().absolutePath).availableBytes
    } catch (e: Exception) {
        0L
    }

    /**
     * The system dialog that clears external cache folders of all apps. It does
     * not clear internal caches, and the user must agree. Null before Android 11.
     */
    fun clearAllCachesIntent(): Intent? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Intent(StorageManager.ACTION_CLEAR_APP_CACHE)
        } else {
            null
        }

    fun appStorageSettingsIntent(packageName: String): Intent =
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"))

    /**
     * Reads cache and data sizes for every visible app. This is slow on a phone
     * with many apps, so call it on a background thread.
     */
    fun listAppsWithCache(context: Context): List<AppCacheInfo> {
        val pm = context.packageManager
        val statsService = context.getSystemService(Context.STORAGE_STATS_SERVICE)
            as? StorageStatsManager ?: return emptyList()
        val user = Process.myUserHandle()
        val result = ArrayList<AppCacheInfo>()

        val packages = try {
            pm.getInstalledPackages(0)
        } catch (e: Exception) {
            return emptyList()
        }

        for (info in packages) {
            val appInfo = info.applicationInfo ?: continue
            val stats = try {
                statsService.queryStatsForPackage(
                    StorageManager.UUID_DEFAULT,
                    info.packageName,
                    user,
                )
            } catch (e: Exception) {
                // Hidden or removed package, or no permission yet.
                continue
            }
            result.add(
                AppCacheInfo(
                    packageName = info.packageName,
                    label = try {
                        pm.getApplicationLabel(appInfo).toString()
                    } catch (e: Exception) {
                        info.packageName
                    },
                    cacheBytes = stats.cacheBytes,
                    dataBytes = stats.dataBytes,
                    systemApp = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                )
            )
        }
        return result.sortedByDescending { it.cacheBytes }
    }

    /** Deletes the caches of this app only. This always works, with no permission. */
    fun cleanOwnCaches(context: Context): Long {
        var freed = 0L
        val dirs = ArrayList<File>()
        context.cacheDir?.let { dirs.add(it) }
        context.codeCacheDir?.let { dirs.add(it) }
        val external = context.externalCacheDirs
        for (dir in external) {
            if (dir != null) dirs.add(dir)
        }
        for (dir in dirs.distinct()) {
            freed += deleteContents(dir)
        }
        return freed
    }

    private fun deleteContents(dir: File): Long {
        if (!dir.isDirectory) return 0L
        var freed = 0L
        val children = dir.listFiles() ?: return 0L
        for (child in children) {
            val size = sizeOf(child)
            if (child.deleteRecursively()) freed += size
        }
        return freed
    }

    private fun sizeOf(file: File): Long {
        if (file.isFile) return file.length()
        var total = 0L
        val stack = ArrayDeque<File>()
        stack.addLast(file)
        while (stack.isNotEmpty()) {
            val current = stack.removeLast()
            val children = current.listFiles() ?: continue
            for (child in children) {
                if (child.isDirectory) stack.addLast(child) else total += child.length()
            }
        }
        return total
    }
}
