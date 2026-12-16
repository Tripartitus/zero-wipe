package com.tripartitus.zerowipe.controls

/**
 * ZeroWipe's own small debloat list. It is written for this app under
 * AGPL-3.0-or-later. It does not copy the UAD-NG list.
 *
 * SAFE entries can be removed for the current user or disabled.
 * CAREFUL entries can only be disabled, because another feature may need them.
 * Any other system app is UNKNOWN and can only be disabled, never removed.
 */
enum class DebloatSafety(val label: String, val canRemove: Boolean) {
    SAFE("Low risk", true),
    CAREFUL("Careful", false),
    UNKNOWN("Not on safe list", false),
    CRITICAL("Keep", false),
}

data class DebloatEntry(
    val packageName: String,
    val label: String,
    val group: String,
    val safety: DebloatSafety,
    val description: String,
)

data class DebloatInfo(
    val entry: DebloatEntry?,
    val safety: DebloatSafety,
    val description: String,
) {
    val canRemove: Boolean get() = safety.canRemove
    val canDisable: Boolean get() = safety != DebloatSafety.CRITICAL
}

object DebloatSafeList {

    val ENTRIES: List<DebloatEntry> = listOf(
        // Google apps and services
        DebloatEntry(
            "com.google.android.apps.maps", "Google Maps", "Google", DebloatSafety.SAFE,
            "Maps app. It is not needed for the phone to work. You can reinstall it from Play Store.",
        ),
        DebloatEntry(
            "com.google.android.youtube", "YouTube", "Google", DebloatSafety.SAFE,
            "YouTube app. It is not needed for calls, messages or the system.",
        ),
        DebloatEntry(
            "com.google.android.apps.photos", "Google Photos", "Google", DebloatSafety.SAFE,
            "Photos app. Gallery apps can still open your pictures after you remove it.",
        ),
        DebloatEntry(
            "com.google.android.gm", "Gmail", "Google", DebloatSafety.SAFE,
            "Gmail app. Other mail apps can still use the account.",
        ),
        DebloatEntry(
            "com.google.android.apps.docs", "Google Drive", "Google", DebloatSafety.SAFE,
            "Drive app. Files in Drive stay in your account.",
        ),
        DebloatEntry(
            "com.google.android.apps.youtube.music", "YouTube Music", "Google", DebloatSafety.SAFE,
            "Music app. It is not needed for the system.",
        ),
        DebloatEntry(
            "com.google.android.videos", "Google TV", "Google", DebloatSafety.SAFE,
            "Video store app. It is not needed for the system.",
        ),
        DebloatEntry(
            "com.google.android.apps.tachyon", "Google Meet", "Google", DebloatSafety.SAFE,
            "Video call app. It is not needed for phone calls or messages.",
        ),
        DebloatEntry(
            "com.google.android.feedback", "Google feedback", "Google", DebloatSafety.SAFE,
            "Sends feedback and crash notes to Google. It is not needed for the phone to work.",
        ),
        DebloatEntry(
            "com.google.android.apps.wellbeing", "Digital Wellbeing", "Google", DebloatSafety.CAREFUL,
            "Screen time and focus tools. Some parental controls use it. Disable it instead of removing it.",
        ),
        DebloatEntry(
            "com.google.android.as", "Android System Intelligence", "Google", DebloatSafety.CAREFUL,
            "Powers smart text, live captions and some suggestions. Disable may change those features.",
        ),
        DebloatEntry(
            "com.google.android.googlequicksearchbox", "Google app", "Google", DebloatSafety.CAREFUL,
            "Search, Assistant and some launcher search. Disable may change the home screen search.",
        ),
        DebloatEntry(
            "com.google.android.apps.nbu.files", "Files by Google", "Google", DebloatSafety.CAREFUL,
            "File manager and junk cleaner. Other file managers still work.",
        ),
        DebloatEntry(
            "com.google.android.projection.gearhead", "Android Auto", "Google", DebloatSafety.CAREFUL,
            "Connects the phone to a car screen. Disable it if you do not use a car display.",
        ),

        // Samsung
        DebloatEntry(
            "com.samsung.android.bixby.agent", "Bixby", "Samsung", DebloatSafety.SAFE,
            "Bixby voice helper. It is not needed for calls, messages or the system.",
        ),
        DebloatEntry(
            "com.samsung.android.bixby.wakeup", "Bixby wake-up", "Samsung", DebloatSafety.SAFE,
            "Wakes Bixby when you press the side key. The side key still works for other actions.",
        ),
        DebloatEntry(
            "com.samsung.android.app.spage", "Samsung Free", "Samsung", DebloatSafety.SAFE,
            "News and content panel. It is not needed for the system.",
        ),
        DebloatEntry(
            "com.samsung.android.game.gamehome", "Game Launcher", "Samsung", DebloatSafety.SAFE,
            "Games panel and game tools. Games still start without it.",
        ),
        DebloatEntry(
            "com.samsung.android.app.tips", "Samsung Tips", "Samsung", DebloatSafety.SAFE,
            "Tips and help links. It is not needed for the system.",
        ),
        DebloatEntry(
            "com.samsung.android.scloud", "Samsung Cloud", "Samsung", DebloatSafety.CAREFUL,
            "Samsung backup and sync. Back up your data before you disable it.",
        ),
        DebloatEntry(
            "com.samsung.android.kids", "Samsung Kids", "Samsung", DebloatSafety.CAREFUL,
            "Child mode. Do not disable it if a child profile uses it.",
        ),

        // Xiaomi and POCO
        DebloatEntry(
            "com.miui.analytics", "MIUI analytics", "Xiaomi", DebloatSafety.SAFE,
            "Sends usage and device data to Xiaomi. It is not needed for the phone to work.",
        ),
        DebloatEntry(
            "com.miui.msa.global", "MSA ads", "Xiaomi", DebloatSafety.SAFE,
            "Shows ads in Xiaomi apps. It is not needed for the system.",
        ),
        DebloatEntry(
            "com.xiaomi.mipicks", "GetApps", "Xiaomi", DebloatSafety.SAFE,
            "Xiaomi app store. Play Store and other stores still work.",
        ),
        DebloatEntry(
            "com.miui.player", "Mi Music", "Xiaomi", DebloatSafety.SAFE,
            "Music player. It is not needed for the system.",
        ),
        DebloatEntry(
            "com.miui.videoplayer", "Mi Video", "Xiaomi", DebloatSafety.SAFE,
            "Video player. It is not needed for the system.",
        ),
        DebloatEntry(
            "com.miui.gallery", "Mi Gallery", "Xiaomi", DebloatSafety.CAREFUL,
            "Xiaomi photo gallery. Removing it may leave another gallery as the only viewer.",
        ),
        DebloatEntry(
            "com.miui.securitycenter", "MIUI Security", "Xiaomi", DebloatSafety.CAREFUL,
            "Security, battery and permission tools. Disable it may change phone settings screens.",
        ),

        // OnePlus, OPPO and Realme
        DebloatEntry(
            "com.heytap.browser", "HeyTap Browser", "Oppo", DebloatSafety.CAREFUL,
            "Built-in browser. Make sure another browser is installed before you disable it.",
        ),
        DebloatEntry(
            "com.coloros.gallery3d", "ColorOS Gallery", "Oppo", DebloatSafety.CAREFUL,
            "Built-in gallery. Keep another gallery app for your photos.",
        ),

        // Preinstalled social and store apps
        DebloatEntry(
            "com.facebook.katana", "Facebook", "Preload", DebloatSafety.SAFE,
            "Facebook app. If the phone came with it, removing it for this user keeps the system copy.",
        ),
        DebloatEntry(
            "com.facebook.appmanager", "Facebook App Manager", "Preload", DebloatSafety.SAFE,
            "Updates Facebook apps. Not needed for the system.",
        ),
        DebloatEntry(
            "com.facebook.services", "Facebook Services", "Preload", DebloatSafety.SAFE,
            "Background helper for Facebook apps. Not needed for the system.",
        ),
        DebloatEntry(
            "com.facebook.system", "Facebook System", "Preload", DebloatSafety.SAFE,
            "Background helper for Facebook apps. Not needed for the system.",
        ),
        DebloatEntry(
            "com.amazon.appmanager", "Amazon App Manager", "Preload", DebloatSafety.SAFE,
            "Updates Amazon apps. Not needed for the system.",
        ),

        // Android parts
        DebloatEntry(
            "com.android.chrome", "Chrome", "Android", DebloatSafety.CAREFUL,
            "Built-in browser. Keep another browser before you disable it.",
        ),
        DebloatEntry(
            "com.android.printspooler", "Print service", "Android", DebloatSafety.CAREFUL,
            "Adds printing from apps. Disable may remove the Print menu item.",
        ),
        DebloatEntry(
            "com.android.dreams.basic", "Basic screensaver", "Android", DebloatSafety.SAFE,
            "Clock and colours screensaver while charging. Not needed for the system.",
        ),
        DebloatEntry(
            "com.android.bookmarkprovider", "Bookmark provider", "Android", DebloatSafety.SAFE,
            "Old browser bookmark storage. Not needed for the system.",
        ),
    )

    private val byPackage: Map<String, DebloatEntry> =
        ENTRIES.associateBy { it.packageName }

    fun find(packageName: String): DebloatEntry? = byPackage[packageName]

    /**
     * Gives the safe-list facts for one installed system app. Protected core
     * apps are always CRITICAL, even if a list entry is wrong.
     */
    fun infoFor(
        packageName: String,
        ownPackage: String,
        defaultHome: String? = null,
        keyboards: Set<String> = emptySet(),
    ): DebloatInfo {
        if (ControlRules.protectedReason(packageName, ownPackage, defaultHome, keyboards) != null) {
            return DebloatInfo(
                entry = null,
                safety = DebloatSafety.CRITICAL,
                description = ControlRules.protectedReason(
                    packageName, ownPackage, defaultHome, keyboards,
                ) ?: "This is a core app. It stays.",
            )
        }
        val entry = find(packageName)
        if (entry != null) {
            return DebloatInfo(entry, entry.safety, entry.description)
        }
        return DebloatInfo(
            entry = null,
            safety = DebloatSafety.UNKNOWN,
            description = "This package is not on ZeroWipe's small safe list. " +
                "ZeroWipe offers Disable instead of Remove. Disable stops the app and keeps its data.",
        )
    }
}
