package com.tripartitus.zerowipe.apps

import com.tripartitus.zerowipe.core.formatBytes
import com.tripartitus.zerowipe.protection.RiskRules
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.util.Locale

enum class AppFilter(val label: String) {
    ALL("All"),
    USER("User"),
    SYSTEM("System"),
    SIDELOADED("Sideloaded"),
    RECENT("Recently installed"),
}

enum class AppSort(val label: String) {
    SIZE("Size"),
    NAME("Name"),
    INSTALLED("Installed"),
    UPDATED("Updated"),
}

data class AppEntry(
    val packageName: String,
    val label: String,
    val version: String,
    val apkPath: String?,
    val apkBytes: Long,
    val dataBytes: Long? = null,
    val installer: String? = null,
    val isSystem: Boolean = false,
    val firstInstallTime: Long = 0L,
    val lastUpdateTime: Long = 0L,
) {
    val totalBytes: Long
        get() = apkBytes.coerceAtLeast(0L) + (dataBytes ?: 0L)
}

data class Inventory(
    val apps: List<AppEntry>,
    val usedAdb: Boolean,
    val freeBytes: Long,
    val error: String? = null,
)

data class RemovalResult(
    val app: AppEntry,
    val ok: Boolean,
    val message: String,
)

data class RemovalLogEntry(
    val time: Long,
    val label: String,
    val packageName: String,
    val ok: Boolean,
    val message: String,
    val freedBytes: Long,
)

/**
 * Pure rules for the All apps screen. This object never changes an app.
 * The protected list has no UI override.
 */
object AppRules {

    const val RECENT_MS = 7L * 24L * 60L * 60L * 1000L

    val PROTECTED_PARTS = listOf(
        "launcher",
        "settings",
        "systemui",
        "gms",
        "vending",
        "telecom",
        "phone",
        "mms",
        "packageinstaller",
        "permissioncontroller",
    )

    /**
     * Core packages that do not contain one of the words above.
     * Keep this list short. The word list above covers most core apps.
     */
    val PROTECTED_EXACT = setOf(
        "android",
        "com.android.shell",
        "com.android.providers.settings",
        "com.android.providers.contacts",
        "com.android.providers.telephony",
        "com.android.providers.media",
        "com.android.keychain",
        "com.android.certinstaller",
        "com.android.bluetooth",
        "com.android.nfc",
        "com.google.android.dialer",
        "com.google.android.apps.messaging",
        "com.google.android.gsf",
        "com.google.android.ext.services",
    )

    fun protectedReason(packageName: String, ownPackage: String): String? {
        if (packageName == ownPackage) return "ZeroWipe is protected."
        val lower = packageName.lowercase(Locale.US)
        if (lower in PROTECTED_EXACT) return "This is a core system app. It stays."
        if (PROTECTED_PARTS.any { lower.contains(it) }) {
            return "This is a core system app. It stays."
        }
        return null
    }

    fun isProtected(packageName: String, ownPackage: String): Boolean =
        protectedReason(packageName, ownPackage) != null

    fun isSideloaded(app: AppEntry): Boolean =
        !app.isSystem && !RiskRules.isKnownStore(app.installer)

    fun isRecent(app: AppEntry, now: Long): Boolean =
        app.firstInstallTime > 0L && now - app.firstInstallTime in 0L..RECENT_MS

    fun isUpdatedToday(
        app: AppEntry,
        now: Long,
        zone: ZoneId = ZoneId.systemDefault(),
    ): Boolean {
        if (app.lastUpdateTime <= 0L) return false
        val updated = Instant.ofEpochMilli(app.lastUpdateTime).atZone(zone).toLocalDate()
        val today = Instant.ofEpochMilli(now).atZone(zone).toLocalDate()
        return updated == today
    }

    /**
     * One label per row. An app updated today gets that label first, because
     * it is the most useful fact on the screen.
     */
    fun tag(
        app: AppEntry,
        now: Long,
        zone: ZoneId = ZoneId.systemDefault(),
    ): String = when {
        isUpdatedToday(app, now, zone) -> "Updated today"
        app.isSystem -> "System"
        isSideloaded(app) -> "Sideloaded"
        else -> "User"
    }

    fun installerLabel(installer: String?): String? {
        if (installer.isNullOrBlank()) return null
        return when (installer) {
            "com.android.vending" -> "From Play Store"
            "com.amazon.venezia" -> "From Amazon Appstore"
            "com.sec.android.app.samsungapps" -> "From Galaxy Store"
            "com.huawei.appmarket" -> "From AppGallery"
            "com.xiaomi.mipicks" -> "From GetApps"
            "org.fdroid.fdroid" -> "From F-Droid"
            else -> "Installer: $installer"
        }
    }

    fun sizeLabel(app: AppEntry): String {
        if (app.apkBytes <= 0L && app.dataBytes == null) return "Size unknown"
        val suffix = if (app.dataBytes == null) "APK only" else "APK + data"
        return "${formatBytes(app.totalBytes)} · $suffix"
    }
}

object AppQuery {

    fun apply(
        apps: List<AppEntry>,
        filter: AppFilter,
        sort: AppSort,
        search: String,
        now: Long,
        zone: ZoneId = ZoneId.systemDefault(),
        extra: ((AppEntry) -> Boolean)? = null,
    ): List<AppEntry> {
        val query = search.trim().lowercase(Locale.US)
        val filtered = apps.filter { app ->
            val matchesExtra = extra == null || extra(app)
            val matchesFilter = when (filter) {
                AppFilter.ALL -> true
                AppFilter.USER -> !app.isSystem
                AppFilter.SYSTEM -> app.isSystem
                AppFilter.SIDELOADED -> AppRules.isSideloaded(app)
                AppFilter.RECENT -> AppRules.isRecent(app, now)
            }
            val matchesSearch = query.isEmpty() ||
                app.label.lowercase(Locale.US).contains(query) ||
                app.packageName.lowercase(Locale.US).contains(query)
            matchesFilter && matchesSearch && matchesExtra
        }
        return when (sort) {
            AppSort.SIZE -> filtered.sortedWith(
                compareByDescending<AppEntry> { it.totalBytes }
                    .thenBy { it.label.lowercase(Locale.US) }
                    .thenBy { it.packageName }
            )
            AppSort.NAME -> filtered.sortedWith(
                compareBy<AppEntry> { it.label.lowercase(Locale.US) }
                    .thenBy { it.packageName }
            )
            AppSort.INSTALLED -> filtered.sortedWith(
                compareByDescending<AppEntry> { it.firstInstallTime }
                    .thenBy { it.label.lowercase(Locale.US) }
                    .thenBy { it.packageName }
            )
            AppSort.UPDATED -> filtered.sortedWith(
                compareByDescending<AppEntry> { it.lastUpdateTime }
                    .thenBy { it.label.lowercase(Locale.US) }
                    .thenBy { it.packageName }
            )
        }
    }
}

object RemovalRules {

    const val WARNING = "A removed app can only come back from the store. Its data is lost."

    fun commandsFor(app: AppEntry, ownPackage: String): List<String> {
        if (app.packageName == ownPackage) return emptyList()
        if (AppRules.isProtected(app.packageName, ownPackage)) return emptyList()
        return if (app.isSystem) {
            listOf("pm uninstall --user 0 ${app.packageName}")
        } else {
            listOf(
                "pm uninstall ${app.packageName}",
                "pm uninstall --user 0 ${app.packageName}",
            )
        }
    }

    fun totalBytes(apps: List<AppEntry>): Long =
        apps.sumOf { it.totalBytes }

    fun confirmMessage(apps: List<AppEntry>, ownPackage: String): String {
        val selected = apps.filter {
            it.packageName != ownPackage && !AppRules.isProtected(it.packageName, ownPackage)
        }
        if (selected.isEmpty()) return "No apps selected."
        val dataComplete = selected.all { it.dataBytes != null }
        return buildString {
            append("Remove ")
            append(selected.size)
            append(if (selected.size == 1) " app?\n\n" else " apps?\n\n")
            selected.forEach { app ->
                append("• ")
                append(app.label)
                append(" (")
                append(app.packageName)
                append(")\n")
            }
            append("\nSpace freed: ")
            append(formatBytes(totalBytes(selected)))
            if (!dataComplete) append(" (APK only for apps without a data size)")
            append("\n")
            if (selected.any { it.isSystem }) {
                append("\nSystem warning: a system app is removed for this user only. It stays in the system image.\n")
            }
            append("\n")
            append(WARNING)
        }
    }
}
