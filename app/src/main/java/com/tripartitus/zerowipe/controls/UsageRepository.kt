package com.tripartitus.zerowipe.controls

import android.app.AppOpsManager
import android.app.usage.NetworkStatsManager
import android.app.usage.StorageStatsManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.net.ConnectivityManager
import android.os.Process
import android.os.storage.StorageManager
import com.tripartitus.zerowipe.core.formatBytes
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.Locale

data class AppUsage(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
    val apkBytes: Long,
    val dataBytes: Long,
    val cacheBytes: Long,
    val wifiBytes: Long,
    val mobileBytes: Long,
) {
    val totalBytes: Long get() = apkBytes.coerceAtLeast(0L) + dataBytes.coerceAtLeast(0L)
    val totalNetworkBytes: Long get() = wifiBytes.coerceAtLeast(0L) + mobileBytes.coerceAtLeast(0L)
}

enum class UsageSort(val label: String) {
    SIZE("App size"),
    MOBILE("Mobile data"),
    WIFI("Wi-Fi data"),
    DATA("All data"),
    NAME("Name"),
}

object UsageRules {
    fun sort(list: List<AppUsage>, sort: UsageSort): List<AppUsage> = when (sort) {
        UsageSort.SIZE -> list.sortedWith(
            compareByDescending<AppUsage> { it.totalBytes }
                .thenBy { it.label.lowercase(Locale.US) }
                .thenBy { it.packageName }
        )
        UsageSort.MOBILE -> list.sortedWith(
            compareByDescending<AppUsage> { it.mobileBytes }
                .thenByDescending { it.wifiBytes }
                .thenBy { it.packageName }
        )
        UsageSort.WIFI -> list.sortedWith(
            compareByDescending<AppUsage> { it.wifiBytes }
                .thenByDescending { it.mobileBytes }
                .thenBy { it.packageName }
        )
        UsageSort.DATA -> list.sortedWith(
            compareByDescending<AppUsage> { it.totalNetworkBytes }
                .thenBy { it.label.lowercase(Locale.US) }
                .thenBy { it.packageName }
        )
        UsageSort.NAME -> list.sortedWith(
            compareBy<AppUsage> { it.label.lowercase(Locale.US) }
                .thenBy { it.packageName }
        )
    }

    fun sizeLine(item: AppUsage): String =
        "APK ${formatBytes(item.apkBytes)} · Data ${formatBytes(item.dataBytes)} · " +
            "Cache ${formatBytes(item.cacheBytes)}"

    fun networkLine(days: Int, wifiBytes: Long, mobileBytes: Long): String =
        "Wi-Fi ${formatBytes(wifiBytes)} · Mobile ${formatBytes(mobileBytes)} (last $days days)"
}

object UsageRepository {

    fun hasUsageAccess(context: Context): Boolean {
        val ops = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager
            ?: return false
        val mode = try {
            ops.checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName,
            )
        } catch (e: Exception) {
            return false
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    suspend fun loadAll(context: Context, days: Int = 30): List<AppUsage> =
        withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val packages = runCatching { pm.getInstalledPackages(0) }.getOrDefault(emptyList())
            val stats = context.getSystemService(Context.STORAGE_STATS_SERVICE) as? StorageStatsManager
            val network = context.getSystemService(Context.NETWORK_STATS_SERVICE)
                as? NetworkStatsManager
            val end = System.currentTimeMillis()
            val start = end - days * 24L * 60L * 60L * 1000L
            val user = Process.myUserHandle()
            val uuid = StorageManager.UUID_DEFAULT
            val out = ArrayList<AppUsage>()
            for (info in packages) {
                val app = info.applicationInfo ?: continue
                val label = runCatching { pm.getApplicationLabel(app).toString() }
                    .getOrDefault(info.packageName)
                var apk = 0L
                var data = 0L
                var cache = 0L
                if (stats != null) {
                    runCatching {
                        val s = stats.queryStatsForPackage(uuid, info.packageName, user)
                        apk = s.appBytes
                        data = s.dataBytes
                        cache = s.cacheBytes
                    }
                }
                val uid = app.uid
                val wifi = if (network != null) {
                    queryNetwork(network, ConnectivityManager.TYPE_WIFI, start, end, uid)
                } else 0L
                val mobile = if (network != null) {
                    queryNetwork(network, ConnectivityManager.TYPE_MOBILE, start, end, uid)
                } else 0L
                out.add(
                    AppUsage(
                        packageName = info.packageName,
                        label = label,
                        isSystem = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                        apkBytes = apk,
                        dataBytes = data,
                        cacheBytes = cache,
                        wifiBytes = wifi,
                        mobileBytes = mobile,
                    )
                )
            }
            out
        }

    suspend fun loadForPackage(
        context: Context,
        packageName: String,
        days: Int = 30,
    ): AppUsage? = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val info = runCatching { pm.getPackageInfo(packageName, 0) }.getOrNull()
            ?: return@withContext null
        val app = info.applicationInfo ?: return@withContext null
        val label = runCatching { pm.getApplicationLabel(app).toString() }
            .getOrDefault(packageName)
        var apk = 0L
        var data = 0L
        var cache = 0L
        val stats = context.getSystemService(Context.STORAGE_STATS_SERVICE) as? StorageStatsManager
        if (stats != null) {
            runCatching {
                val s = stats.queryStatsForPackage(
                    StorageManager.UUID_DEFAULT, packageName, Process.myUserHandle(),
                )
                apk = s.appBytes
                data = s.dataBytes
                cache = s.cacheBytes
            }
        }
        val network = context.getSystemService(Context.NETWORK_STATS_SERVICE)
            as? NetworkStatsManager
        val end = System.currentTimeMillis()
        val start = end - days * 24L * 60L * 60L * 1000L
        val wifi = if (network != null) {
            queryNetwork(network, ConnectivityManager.TYPE_WIFI, start, end, app.uid)
        } else 0L
        val mobile = if (network != null) {
            queryNetwork(network, ConnectivityManager.TYPE_MOBILE, start, end, app.uid)
        } else 0L
        AppUsage(
            packageName = packageName,
            label = label,
            isSystem = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
            apkBytes = apk,
            dataBytes = data,
            cacheBytes = cache,
            wifiBytes = wifi,
            mobileBytes = mobile,
        )
    }

    @Suppress("DEPRECATION")
    private fun queryNetwork(
        manager: NetworkStatsManager,
        type: Int,
        start: Long,
        end: Long,
        uid: Int,
    ): Long = try {
        val stats = manager.queryDetailsForUid(type, null, start, end, uid) ?: return 0L
        var total = 0L
        val bucket = android.app.usage.NetworkStats.Bucket()
        try {
            while (stats.hasNextBucket()) {
                stats.getNextBucket(bucket)
                total += bucket.rxBytes + bucket.txBytes
            }
        } finally {
            runCatching { stats.close() }
        }
        total
    } catch (e: Exception) {
        0L
    }
}
