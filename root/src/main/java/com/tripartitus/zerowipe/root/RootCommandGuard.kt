package com.tripartitus.zerowipe.root

import java.util.Locale

/** The only uses the root shell is allowed to serve. */
enum class RootUse { DATA_SIZE, CACHE_DELETE, SETTINGS_READ, PROOF, POWER_GRANT, POWER_CHECK }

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

    const val MAX_LENGTH = 200
    const val OWN_PACKAGE = "com.tripartitus.zerowipe"

    private const val PACKAGE_PATTERN = "[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+"
    private val PACKAGE = Regex("^$PACKAGE_PATTERN$")
    private val KEY = Regex("^[a-z0-9_.]{1,60}$")
    private val NAMESPACES = setOf("secure", "global", "system")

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

    /** A command with any of these words is refused before the shape check. */
    private val DENY_WORDS = listOf(
        "reboot", "shutdown", "mount", "umount", "setenforce", "getenforce",
        "pm clear", "pm uninstall", "pm install", "setprop", "svc ",
        "insmod", "rmmod", "modprobe", "chmod", "chown", "flash", "fastboot",
        "sysctl", "iptables", "kill -9",
    )

    /** Chaining and redirection are never needed. Refuse them all. */
    private val CHAIN_MARKS = listOf(
        ";", "&", "|", ">", "<", "`", "$", "\\", "\"", "'", "*", "?", "\n", "\r", "(",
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
            return refused("This command is not one of the three allowed uses.")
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
            "pm" -> powersPm(tokens, command)
            "appops" -> powersAppOps(tokens, command)
            else -> refused("This command is not one of the three allowed uses.")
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

    private fun powersPm(tokens: List<String>, command: String): GuardResult {
        if (tokens.size == 4 &&
            tokens[1] == "grant" &&
            tokens[2] == OWN_PACKAGE &&
            tokens[3] in POWER_PERMISSIONS
        ) {
            return GuardResult.Allowed(command, RootUse.POWER_GRANT, OWN_PACKAGE)
        }
        if (tokens.size == 4 &&
            tokens[1] == "check-permission" &&
            tokens[2] in POWER_PERMISSIONS &&
            tokens[3] == OWN_PACKAGE
        ) {
            return GuardResult.Allowed(command, RootUse.POWER_CHECK, OWN_PACKAGE)
        }
        return refused("Only the fixed ZeroWipe powers are allowed.")
    }

    private fun powersAppOps(tokens: List<String>, command: String): GuardResult {
        if (tokens.size == 5 &&
            tokens[1] == "set" &&
            tokens[2] == OWN_PACKAGE &&
            tokens[3] in POWER_OPS &&
            tokens[4] == "allow"
        ) {
            return GuardResult.Allowed(command, RootUse.POWER_GRANT, OWN_PACKAGE)
        }
        if (tokens.size == 4 &&
            tokens[1] == "get" &&
            tokens[2] == OWN_PACKAGE &&
            tokens[3] in POWER_OPS
        ) {
            return GuardResult.Allowed(command, RootUse.POWER_CHECK, OWN_PACKAGE)
        }
        return refused("Only the fixed ZeroWipe app ops are allowed.")
    }

    private fun settings(tokens: List<String>, command: String): GuardResult {
        if (tokens.size != 4 || tokens[1] != "get") {
            return refused("Only 'settings get <namespace> <key>' is allowed.")
        }
        if (tokens[2] !in NAMESPACES) {
            return refused("Only secure, global and system settings can be read.")
        }
        val key = tokens[3]
        if (!KEY.matches(key)) return refused("The key is not plain.")
        if (key.contains("lock")) return refused("A lock key is never read or changed.")
        return GuardResult.Allowed(command, RootUse.SETTINGS_READ, null)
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
