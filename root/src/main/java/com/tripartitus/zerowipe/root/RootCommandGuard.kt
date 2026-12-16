package com.tripartitus.zerowipe.root

import java.util.Locale

/** The only uses the root shell is allowed to serve. */
enum class RootUse {
    DATA_SIZE, CACHE_DELETE, SETTINGS_READ, PROOF, POWER_GRANT, POWER_CHECK,
    APP_OP_READ, APP_OP_SET, PERMISSION_READ, PERMISSION_SET, APP_SUSPEND, APP_DISABLE,
    APP_UNINSTALL_USER, APP_RESTORE, APK_PATH, APK_COPY, SETTINGS_WRITE,
    FIREWALL_READ, FIREWALL_SET,
}

sealed class GuardResult {
    data class Allowed(
        val command: String,
        val use: RootUse,
        val packageName: String?,
    ) : GuardResult()

    data class Refused(val reason: String) : GuardResult()
}

/**
 * The guard for every command that goes into the root shell. It mirrors the
 * shell policy: a fixed list of shapes, no chaining, no dangerous verbs.
 * It is pure Kotlin, so the tests need no phone.
 */
object RootCommandGuard {

    const val MAX_LENGTH = 320
    const val OWN_PACKAGE = "com.tripartitus.zerowipe"

    private const val PACKAGE_PATTERN = "[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+"
    private val PACKAGE = Regex("^$PACKAGE_PATTERN$")
    private val KEY = Regex("^[a-z0-9_.]{1,60}$")
    private val NAMESPACES = setOf("secure", "global", "system")
    private val DNS_MODES = setOf("opportunistic", "hostname", "off")
    private val DNS_HOST = Regex("^[A-Za-z0-9]([A-Za-z0-9.-]{0,98}[A-Za-z0-9])?$")
    private val APK_SOURCE = Regex(
        "^/(data/app|product/app|product/priv-app|system/app|system/priv-app|vendor/app)/" +
            "[A-Za-z0-9_./~=+@-]+\\.apk$"
    )
    private val BACKUP_DEST = Regex(
        "^/sdcard/Android/data/$OWN_PACKAGE/files/Backups/" +
            "[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\\.apk$"
    )

    /** The fixed powers from the Powers without ADB screen. */
    private val POWER_PERMISSIONS = setOf(
        "android.permission.WRITE_SECURE_SETTINGS",
        "android.permission.READ_LOGS",
        "android.permission.DUMP",
        "android.permission.PACKAGE_USAGE_STATS",
        "android.permission.BATTERY_STATS",
        "android.permission.CHANGE_CONFIGURATION",
    )
    private val POWER_OPS = setOf(
        "GET_USAGE_STATS",
        "MANAGE_EXTERNAL_STORAGE",
        "WRITE_SETTINGS",
    )

    /** App ops that the per-app controls may read or change. */
    val CONTROL_OPS = setOf(
        "RUN_IN_BACKGROUND", "RUN_ANY_IN_BACKGROUND",
        "CAMERA", "RECORD_AUDIO",
        "FINE_LOCATION", "COARSE_LOCATION",
        "READ_CLIPBOARD", "WRITE_CLIPBOARD",
        "BODY_SENSORS", "ACTIVITY_RECOGNITION",
        "READ_CONTACTS", "WRITE_CONTACTS",
        "READ_CALL_LOG", "WRITE_CALL_LOG",
        "READ_SMS", "SEND_SMS", "RECEIVE_SMS",
        "READ_PHONE_STATE", "CALL_PHONE",
        "POST_NOTIFICATION", "SYSTEM_ALERT_WINDOW",
        "REQUEST_INSTALL_PACKAGES",
        "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO",
        "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
        "ACCESS_MEDIA_LOCATION",
    )
    private val OP_MODES = setOf("allow", "ignore", "foreground", "default")

    /** Runtime permissions that the per-app controls may grant or revoke. */
    val CONTROL_PERMISSIONS = setOf(
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_PHONE_STATE",
        "android.permission.CALL_PHONE",
        "android.permission.BODY_SENSORS",
        "android.permission.ACTIVITY_RECOGNITION",
        "android.permission.POST_NOTIFICATIONS",
        "android.permission.READ_MEDIA_IMAGES",
        "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_MEDIA_AUDIO",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
    )

    /** Core packages that no control command may touch. */
    private val PROTECTED_PARTS = listOf(
        "launcher", "settings", "systemui", "gms", "vending", "telecom",
        "phone", "dialer", "mms", "packageinstaller", "permissioncontroller",
        "inputmethod", "keyboard", "honeyboard", "swiftkey", "contacts", "messaging",
    )
    private val PROTECTED_EXACT = setOf(
        "android", "com.android.shell", "com.android.providers.settings",
        "com.android.providers.contacts", "com.android.providers.telephony",
        "com.android.providers.media", "com.android.keychain",
        "com.android.certinstaller", "com.android.bluetooth", "com.android.nfc",
        "com.google.android.dialer", "com.google.android.apps.messaging",
        "com.google.android.gsf", "com.google.android.ext.services",
        "com.google.android.inputmethod.latin", "com.android.inputmethod.latin",
        "com.touchtype.swiftkey", "com.samsung.android.honeyboard",
    )

    /** A command with any of these words is refused before the shape check. */
    private val DENY_WORDS = listOf(
        "reboot", "shutdown", "mount", "umount", "setenforce", "getenforce",
        "pm clear", "pm install", "setprop", "svc ",
        "insmod", "rmmod", "modprobe", "chmod", "chown", "flash", "fastboot",
        "sysctl", "iptables", "kill -9",
    )

    /** Chaining and redirection are never needed. Refuse them all. */
    private val CHAIN_MARKS = listOf(
        ";", "&", "|", ">", "<", "`", "$", "\\", "\"", "'", "*", "?", "\n", "\r", "(",
        ")",
    )

    fun check(raw: String): GuardResult {
        val command = raw.trim()
        if (command.isEmpty()) return refused("The command is empty.")
        if (raw != command) return refused("The command has leading or trailing space.")
        if (command.length > MAX_LENGTH) return refused("The command is too long.")
        for (mark in CHAIN_MARKS) {
            if (command.contains(mark)) {
                return refused("The command chains or redirects another command.")
            }
        }
        val lower = command.lowercase(Locale.US)
        for (word in DENY_WORDS) {
            if (lower.contains(word)) return refused("The command uses a refused word: $word.")
        }
        val tokens = command.split(" ")
        if (tokens.any { it.isEmpty() }) return refused("The command has a double space.")
        if (tokens[0] == "dd" || tokens[0] == "ln") {
            return refused("This command is not one of the allowed uses.")
        }
        return when (tokens[0]) {
            "id" -> if (tokens.size == 1) {
                GuardResult.Allowed(command, RootUse.PROOF, null)
            } else {
                refused("Only a bare id is allowed.")
            }
            "du" -> du(tokens, command)
            "rm" -> rm(tokens, command)
            "settings" -> settings(tokens, command)
            "pm" -> pm(tokens, command)
            "appops" -> appOps(tokens, command)
            "cmd" -> cmd(tokens, command)
            "cp" -> cp(tokens, command)
            else -> refused("This command is not one of the allowed uses.")
        }
    }

    private fun du(tokens: List<String>, command: String): GuardResult {
        if (tokens.size != 3 || tokens[1] != "-sk") {
            return refused("Only 'du -sk <path>' is allowed.")
        }
        val packageName = packageIn(tokens[2]) ?: return refused(
            "Only a path in /data/data or /data/user/0 is allowed.",
        )
        if (packageName == OWN_PACKAGE) return refused("ZeroWipe protects its own package.")
        return GuardResult.Allowed(command, RootUse.DATA_SIZE, packageName)
    }

    private fun rm(tokens: List<String>, command: String): GuardResult {
        if (tokens.size != 3 || tokens[1] != "-rf") {
            return refused("Only 'rm -rf <cache path>' is allowed.")
        }
        val path = tokens[2]
        val packageName = packageIn(path) ?: return refused(
            "Only a cache path in /data/data or /data/user/0 can be deleted.",
        )
        if (packageName == OWN_PACKAGE) return refused("ZeroWipe protects its own package.")
        if (!path.endsWith("/cache") && !path.endsWith("/code_cache")) {
            return refused("Only a cache folder can be deleted.")
        }
        return GuardResult.Allowed(command, RootUse.CACHE_DELETE, packageName)
    }

    private fun pm(tokens: List<String>, command: String): GuardResult {
        if (tokens.size == 4 && tokens[1] == "grant" &&
            tokens[2] == OWN_PACKAGE && tokens[3] in POWER_PERMISSIONS
        ) {
            return GuardResult.Allowed(command, RootUse.POWER_GRANT, OWN_PACKAGE)
        }
        if (tokens.size == 4 && tokens[1] == "check-permission" &&
            tokens[2] in POWER_PERMISSIONS && tokens[3] == OWN_PACKAGE
        ) {
            return GuardResult.Allowed(command, RootUse.POWER_CHECK, OWN_PACKAGE)
        }
        if (tokens.size == 4 && tokens[1] == "check-permission") {
            val permission = tokens[2]
            val packageName = tokens[3]
            if (packageName == OWN_PACKAGE || !PACKAGE.matches(packageName)) {
                return refused("Only another plain package can be checked.")
            }
            if (permission !in CONTROL_PERMISSIONS) {
                return refused("This permission is not on the app controls allowlist.")
            }
            return GuardResult.Allowed(command, RootUse.PERMISSION_READ, packageName)
        }
        if (tokens.size == 4 && (tokens[1] == "grant" || tokens[1] == "revoke")) {
            val packageName = tokens[2]
            if (packageName == OWN_PACKAGE || !PACKAGE.matches(packageName)) {
                return refused("Only another plain package can change a runtime permission.")
            }
            if (tokens[3] !in CONTROL_PERMISSIONS) {
                return refused("This permission is not on the app controls allowlist.")
            }
            if (isProtected(packageName)) return refused("A core app is protected.")
            return GuardResult.Allowed(command, RootUse.PERMISSION_SET, packageName)
        }
        if (tokens.size == 5 && tokens[1] == "uninstall" &&
            tokens[2] == "--user" && tokens[3] == "0"
        ) {
            val packageName = tokens[4]
            if (!PACKAGE.matches(packageName) || packageName == OWN_PACKAGE) {
                return refused("Only another plain package can be removed for this user.")
            }
            if (isProtected(packageName)) return refused("A core app is protected.")
            return GuardResult.Allowed(command, RootUse.APP_UNINSTALL_USER, packageName)
        }
        if (tokens.size == 5 && tokens[2] == "--user" && tokens[3] == "0") {
            val packageName = tokens[4]
            if (!PACKAGE.matches(packageName) || packageName == OWN_PACKAGE) {
                return refused("Only another plain package can be changed.")
            }
            if (isProtected(packageName)) return refused("A core app is protected.")
            return when (tokens[1]) {
                "suspend" -> GuardResult.Allowed(command, RootUse.APP_SUSPEND, packageName)
                "unsuspend" -> GuardResult.Allowed(command, RootUse.APP_RESTORE, packageName)
                "disable-user" -> GuardResult.Allowed(command, RootUse.APP_DISABLE, packageName)
                "enable" -> GuardResult.Allowed(command, RootUse.APP_RESTORE, packageName)
                else -> refused("Only suspend, unsuspend, disable-user and enable are allowed.")
            }
        }
        if (tokens.size == 3 && tokens[1] == "path") {
            val packageName = tokens[2]
            if (!PACKAGE.matches(packageName)) return refused("The package name is not plain.")
            return GuardResult.Allowed(command, RootUse.APK_PATH, packageName)
        }
        return refused("Only the fixed ZeroWipe commands are allowed.")
    }

    private fun appOps(tokens: List<String>, command: String): GuardResult {
        if (tokens.size == 5 && tokens[1] == "set" &&
            tokens[2] == OWN_PACKAGE && tokens[3] in POWER_OPS && tokens[4] == "allow"
        ) {
            return GuardResult.Allowed(command, RootUse.POWER_GRANT, OWN_PACKAGE)
        }
        if (tokens.size == 4 && tokens[1] == "get" &&
            tokens[2] == OWN_PACKAGE && tokens[3] in POWER_OPS
        ) {
            return GuardResult.Allowed(command, RootUse.POWER_CHECK, OWN_PACKAGE)
        }
        if (tokens.size == 4 && tokens[1] == "get") {
            val packageName = tokens[2]
            if (packageName == OWN_PACKAGE || !PACKAGE.matches(packageName)) {
                return refused("Only another plain package can be read.")
            }
            if (tokens[3] !in CONTROL_OPS) {
                return refused("This app op is not on the controls allowlist.")
            }
            return GuardResult.Allowed(command, RootUse.APP_OP_READ, packageName)
        }
        if (tokens.size == 5 && tokens[1] == "set") {
            val packageName = tokens[2]
            if (packageName == OWN_PACKAGE || !PACKAGE.matches(packageName)) {
                return refused("Only another plain package can be changed.")
            }
            if (tokens[3] !in CONTROL_OPS || tokens[4] !in OP_MODES) {
                return refused("Only an allowlisted app op and mode can be set.")
            }
            if (isProtected(packageName)) return refused("A core app is protected.")
            return GuardResult.Allowed(command, RootUse.APP_OP_SET, packageName)
        }
        return refused("Only the fixed ZeroWipe app ops are allowed.")
    }

    private fun cmd(tokens: List<String>, command: String): GuardResult {
        if (tokens.size == 6 && tokens[1] == "package" &&
            tokens[2] == "install-existing" && tokens[3] == "--user" && tokens[4] == "0"
        ) {
            val packageName = tokens[5]
            if (!PACKAGE.matches(packageName) || packageName == OWN_PACKAGE) {
                return refused("Only another plain package can be restored.")
            }
            return GuardResult.Allowed(command, RootUse.APP_RESTORE, packageName)
        }
        if (tokens.size == 3 && tokens[1] == "connectivity" &&
            tokens[2] == "get-chain3-enabled"
        ) {
            return GuardResult.Allowed(command, RootUse.FIREWALL_READ, null)
        }
        if (tokens.size == 4 && tokens[1] == "connectivity" &&
            tokens[2] == "set-chain3-enabled" && (tokens[3] == "true" || tokens[3] == "false")
        ) {
            return GuardResult.Allowed(command, RootUse.FIREWALL_SET, null)
        }
        if (tokens.size == 4 && tokens[1] == "connectivity" &&
            tokens[2] == "get-package-networking-enabled"
        ) {
            val packageName = tokens[3]
            if (!PACKAGE.matches(packageName)) return refused("The package name is not plain.")
            return GuardResult.Allowed(command, RootUse.FIREWALL_READ, packageName)
        }
        if (tokens.size == 5 && tokens[1] == "connectivity" &&
            tokens[2] == "set-package-networking-enabled" &&
            (tokens[3] == "true" || tokens[3] == "false")
        ) {
            val packageName = tokens[4]
            if (!PACKAGE.matches(packageName) || packageName == OWN_PACKAGE) {
                return refused("Only another plain package can change its network rule.")
            }
            if (isProtected(packageName)) return refused("A core app is protected.")
            return GuardResult.Allowed(command, RootUse.FIREWALL_SET, packageName)
        }
        return refused("Only allowlisted connectivity and package restore commands are allowed.")
    }

    private fun cp(tokens: List<String>, command: String): GuardResult {
        if (tokens.size != 3) return refused("Only 'cp <apk path> <backup path>' is allowed.")
        val source = tokens[1]
        val dest = tokens[2]
        if (!APK_SOURCE.matches(source) || source.contains("..")) {
            return refused("Only an installed APK path can be copied.")
        }
        if (!BACKUP_DEST.matches(dest) || dest.contains("..")) {
            return refused("Only ZeroWipe's own backup folder can receive the file.")
        }
        return GuardResult.Allowed(command, RootUse.APK_COPY, null)
    }

    private fun settings(tokens: List<String>, command: String): GuardResult {
        if (tokens.size == 4 && tokens[1] == "get") {
            if (tokens[2] !in NAMESPACES) {
                return refused("Only secure, global and system settings can be read.")
            }
            val key = tokens[3]
            if (!KEY.matches(key)) return refused("The key is not plain.")
            if (key.contains("lock")) return refused("A lock key is never read or changed.")
            if (tokens[2] == "global" && key.startsWith("private_dns_")) {
                return GuardResult.Allowed(command, RootUse.SETTINGS_READ, null)
            }
            return GuardResult.Allowed(command, RootUse.SETTINGS_READ, null)
        }
        if (tokens.size == 5 && tokens[1] == "put" && tokens[2] == "global" &&
            tokens[3] == "private_dns_mode" && tokens[4] in DNS_MODES
        ) {
            return GuardResult.Allowed(command, RootUse.SETTINGS_WRITE, null)
        }
        if (tokens.size == 5 && tokens[1] == "put" && tokens[2] == "global" &&
            tokens[3] == "private_dns_specifier" && DNS_HOST.matches(tokens[4]) &&
            tokens[4].contains(".") && !tokens[4].contains("..")
        ) {
            return GuardResult.Allowed(command, RootUse.SETTINGS_WRITE, null)
        }
        return refused("Only Private DNS settings can be changed through the root shell.")
    }

    /** Every core app that a control command must never change. */
    fun isProtected(packageName: String): Boolean {
        if (packageName == OWN_PACKAGE) return true
        if (packageName in PROTECTED_EXACT) return true
        val lower = packageName.lowercase(Locale.US)
        return PROTECTED_PARTS.any { lower.contains(it) }
    }

    /**
     * The package must be the first folder under /data/data or /data/user/0.
     * A file path inside the package is refused.
     */
    private fun packageIn(path: String): String? {
        val prefix = when {
            path.startsWith("/data/data/") -> "/data/data/"
            path.startsWith("/data/user/0/") -> "/data/user/0/"
            else -> return null
        }
        val rest = path.removePrefix(prefix)
        val packageName = rest.substringBefore('/')
        if (!PACKAGE.matches(packageName)) return null
        val tail = rest.removePrefix(packageName)
        if (tail.isNotEmpty() && tail != "/cache" && tail != "/code_cache") return null
        return packageName
    }

    private fun refused(reason: String): GuardResult = GuardResult.Refused(reason)
}
