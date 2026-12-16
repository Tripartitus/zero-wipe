package com.tripartitus.zerowipe.controls

import com.tripartitus.zerowipe.apps.AppRules
import java.util.Locale

/** Which shell path runs a control command. */
enum class BackendPath(val label: String) {
    ROOT("Root shell"),
    ADB("ADB"),
    SHIZUKU("Shizuku"),
}

enum class OpMode(val command: String, val label: String) {
    ALLOW("allow", "Allow"),
    FOREGROUND("foreground", "Only while in use"),
    IGNORE("ignore", "Block"),
    DEFAULT("default", "Reset to default"),
}

data class AppOpDef(
    val id: String,
    val label: String,
    val detail: String,
)

data class PermissionDef(
    val name: String,
    val label: String,
)

enum class DnsMode(val command: String, val label: String) {
    AUTOMATIC("opportunistic", "Automatic"),
    HOSTNAME("hostname", "Private DNS provider hostname"),
    OFF("off", "Off"),
}

data class DnsPreset(
    val id: String,
    val label: String,
    val host: String?,
    val mode: DnsMode,
)

data class FixAction(
    val kind: Kind,
    val value: String,
) {
    enum class Kind { REVOKE_PERMISSION, BLOCK_OP }
}

sealed class OpValue {
    data class Set(val mode: OpMode) : OpValue()
    object Default : OpValue()
    data class Unavailable(val reason: String) : OpValue()
}

data class FirewallRead(
    val supported: Boolean,
    val chainEnabled: Boolean = false,
    val blocked: Boolean? = null,
    val message: String = "",
)

object ControlRules {

    /** App ops that ZeroWipe may read or change. Nothing outside this list runs. */
    val APP_OPS: List<AppOpDef> = listOf(
        AppOpDef("RUN_IN_BACKGROUND", "Run in background", "Let the app run when you are not using it."),
        AppOpDef("RUN_ANY_IN_BACKGROUND", "Run in background (any)", "Android's wider background switch."),
        AppOpDef("CAMERA", "Camera", "Use the camera."),
        AppOpDef("RECORD_AUDIO", "Microphone", "Record sound."),
        AppOpDef("FINE_LOCATION", "Exact location", "Read the exact location."),
        AppOpDef("COARSE_LOCATION", "Approximate location", "Read the approximate location."),
        AppOpDef("READ_CLIPBOARD", "Read clipboard", "Read copied text."),
        AppOpDef("WRITE_CLIPBOARD", "Write clipboard", "Put text in the clipboard."),
        AppOpDef("BODY_SENSORS", "Body sensors", "Read body sensors."),
        AppOpDef("ACTIVITY_RECOGNITION", "Activity", "Read steps and movement."),
        AppOpDef("READ_CONTACTS", "Read contacts", "Read the contact list."),
        AppOpDef("WRITE_CONTACTS", "Change contacts", "Change the contact list."),
        AppOpDef("READ_CALL_LOG", "Read call log", "Read the call history."),
        AppOpDef("WRITE_CALL_LOG", "Change call log", "Change the call history."),
        AppOpDef("READ_SMS", "Read messages", "Read your text messages."),
        AppOpDef("SEND_SMS", "Send messages", "Send text messages."),
        AppOpDef("RECEIVE_SMS", "Receive messages", "Receive text messages."),
        AppOpDef("READ_PHONE_STATE", "Phone state", "Read phone state and IDs."),
        AppOpDef("CALL_PHONE", "Make calls", "Start phone calls."),
        AppOpDef("POST_NOTIFICATION", "Notifications", "Post notifications."),
        AppOpDef("SYSTEM_ALERT_WINDOW", "Draw over other apps", "Show a window over other apps."),
        AppOpDef("REQUEST_INSTALL_PACKAGES", "Install apps", "Ask to install other apps."),
        AppOpDef("READ_MEDIA_IMAGES", "Read photos", "Read image files."),
        AppOpDef("READ_MEDIA_VIDEO", "Read videos", "Read video files."),
        AppOpDef("READ_MEDIA_AUDIO", "Read audio", "Read audio files."),
        AppOpDef("READ_EXTERNAL_STORAGE", "Read storage", "Read shared storage."),
        AppOpDef("WRITE_EXTERNAL_STORAGE", "Write storage", "Write shared storage."),
        AppOpDef("ACCESS_MEDIA_LOCATION", "Photo location", "Read where a photo was taken."),
    )

    val OP_IDS: Set<String> = APP_OPS.map { it.id }.toSet()

    val PERMISSIONS: List<PermissionDef> = listOf(
        PermissionDef("android.permission.CAMERA", "Camera"),
        PermissionDef("android.permission.RECORD_AUDIO", "Microphone"),
        PermissionDef("android.permission.ACCESS_FINE_LOCATION", "Exact location"),
        PermissionDef("android.permission.ACCESS_COARSE_LOCATION", "Approximate location"),
        PermissionDef("android.permission.READ_CONTACTS", "Read contacts"),
        PermissionDef("android.permission.WRITE_CONTACTS", "Change contacts"),
        PermissionDef("android.permission.READ_CALL_LOG", "Read call log"),
        PermissionDef("android.permission.WRITE_CALL_LOG", "Change call log"),
        PermissionDef("android.permission.READ_SMS", "Read messages"),
        PermissionDef("android.permission.SEND_SMS", "Send messages"),
        PermissionDef("android.permission.RECEIVE_SMS", "Receive messages"),
        PermissionDef("android.permission.READ_PHONE_STATE", "Phone state"),
        PermissionDef("android.permission.CALL_PHONE", "Make calls"),
        PermissionDef("android.permission.BODY_SENSORS", "Body sensors"),
        PermissionDef("android.permission.ACTIVITY_RECOGNITION", "Activity"),
        PermissionDef("android.permission.POST_NOTIFICATIONS", "Notifications"),
        PermissionDef("android.permission.READ_MEDIA_IMAGES", "Read photos"),
        PermissionDef("android.permission.READ_MEDIA_VIDEO", "Read videos"),
        PermissionDef("android.permission.READ_MEDIA_AUDIO", "Read audio"),
        PermissionDef("android.permission.READ_EXTERNAL_STORAGE", "Read storage"),
        PermissionDef("android.permission.WRITE_EXTERNAL_STORAGE", "Write storage"),
    )

    val PERMISSION_NAMES: Set<String> = PERMISSIONS.map { it.name }.toSet()

    /** Parts that always stay protected, on top of [AppRules]. */
    private val EXTRA_PROTECTED_PARTS = listOf(
        "inputmethod", "keyboard", "honeyboard", "swiftkey", "dialer",
        "contacts", "messaging",
    )
    private val EXTRA_PROTECTED_EXACT = setOf(
        "com.google.android.inputmethod.latin",
        "com.android.inputmethod.latin",
        "com.touchtype.swiftkey",
        "com.samsung.android.honeyboard",
        "com.emoji.keyboard.touchpal",
        "com.baidu.input",
        "com.sohu.inputmethod.sogou",
        "com.iflytek.inputmethod",
        "com.cootek.smartinputv5",
    )

    private const val BACKUP_ROOT = "/sdcard/Android/data/com.tripartitus.zerowipe/files/Backups"

    val DNS_PRESETS: List<DnsPreset> = listOf(
        DnsPreset("automatic", "Automatic", null, DnsMode.AUTOMATIC),
        DnsPreset("adguard", "AdGuard DNS", "dns.adguard-dns.com", DnsMode.HOSTNAME),
        DnsPreset("nextdns", "NextDNS", "dns.nextdns.io", DnsMode.HOSTNAME),
        DnsPreset("cloudflare", "Cloudflare", "one.one.one.one", DnsMode.HOSTNAME),
    )

    /**
     * The freeze, firewall and change controls must never touch these apps.
     * [defaultHome] and [keyboards] add the current launcher and keyboards.
     */
    fun protectedReason(
        packageName: String,
        ownPackage: String,
        defaultHome: String? = null,
        keyboards: Set<String> = emptySet(),
    ): String? {
        if (packageName == ownPackage) return "ZeroWipe is protected."
        if (packageName == defaultHome) return "This is the current launcher. It stays."
        if (packageName in keyboards) return "This is an active keyboard. It stays."
        AppRules.protectedReason(packageName, ownPackage)?.let { return it }
        val lower = packageName.lowercase(Locale.US)
        if (lower in EXTRA_PROTECTED_EXACT) return "This is a core system app. It stays."
        if (EXTRA_PROTECTED_PARTS.any { lower.contains(it) }) {
            return "This is a core system app. It stays."
        }
        return null
    }

    fun isPlainPackage(packageName: String): Boolean =
        Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$").matches(packageName)

    fun opGet(packageName: String, op: String): String = "appops get $packageName $op"

    fun opSet(packageName: String, op: String, mode: OpMode): String =
        "appops set $packageName $op ${mode.command}"

    fun permissionSet(packageName: String, permission: String, grant: Boolean): String =
        "pm ${if (grant) "grant" else "revoke"} $packageName $permission"

    fun checkPermission(permission: String, packageName: String): String =
        "pm check-permission $permission $packageName"

    fun suspendCommand(packageName: String): String = "pm suspend --user 0 $packageName"

    fun unsuspendCommand(packageName: String): String = "pm unsuspend --user 0 $packageName"

    fun disableCommand(packageName: String): String = "pm disable-user --user 0 $packageName"

    fun enableCommand(packageName: String): String = "pm enable --user 0 $packageName"

    fun uninstallUserCommand(packageName: String): String = "pm uninstall --user 0 $packageName"

    fun installExistingCommand(packageName: String): String =
        "cmd package install-existing --user 0 $packageName"

    fun apkPathCommand(packageName: String): String = "pm path $packageName"

    fun chain3Read(): String = "cmd connectivity get-chain3-enabled"

    fun chain3Set(enabled: Boolean): String =
        "cmd connectivity set-chain3-enabled ${if (enabled) "true" else "false"}"

    fun packageFirewallRead(packageName: String): String =
        "cmd connectivity get-package-networking-enabled $packageName"

    fun packageFirewallSet(packageName: String, allowed: Boolean): String =
        "cmd connectivity set-package-networking-enabled " +
            "${if (allowed) "true" else "false"} $packageName"

    fun dnsModeRead(): String = "settings get global private_dns_mode"

    fun dnsSpecifierRead(): String = "settings get global private_dns_specifier"

    fun dnsModeWrite(mode: DnsMode): String =
        "settings put global private_dns_mode ${mode.command}"

    fun dnsSpecifierWrite(host: String): String =
        "settings put global private_dns_specifier $host"

    /** Android refuses some commands with a known error string. */
    fun isFailure(output: String): Boolean {
        val text = output.lowercase(Locale.US)
        return text.contains("failure") ||
            text.contains("failed") ||
            text.contains("exception") ||
            text.contains("error") ||
            text.contains("denied") ||
            text.contains("refused") ||
            text.contains("cannot") ||
            text.contains("unknown command") ||
            text.contains("not found") ||
            text.contains("inaccessible") ||
            text.contains("unsupported") ||
            text.contains("not allowed")
    }

    fun cleanMessage(output: String): String =
        output.lineSequence().map { it.trim() }.firstOrNull { it.isNotEmpty() }
            ?.take(220) ?: "The command failed."

    fun parseOpOutput(op: String, output: String): OpValue {
        val text = output.trim()
        if (text.isEmpty()) return OpValue.Unavailable("Android gave no answer.")
        val lower = text.lowercase(Locale.US)
        if (lower.contains("no operations")) return OpValue.Default
        if (lower.contains("unknown operation") || lower.contains("bad operation")) {
            return OpValue.Unavailable("This Android version does not know this app op.")
        }
        if (isFailure(text)) return OpValue.Unavailable(cleanMessage(text))
        for (line in text.lineSequence()) {
            val clean = line.trim()
            val colon = clean.indexOf(':')
            if (colon <= 0) continue
            if (!clean.substring(0, colon).trim().equals(op, ignoreCase = true)) continue
            val value = clean.substring(colon + 1).substringBefore(';').trim().lowercase(Locale.US)
            return when (value) {
                "allow" -> OpValue.Set(OpMode.ALLOW)
                "foreground" -> OpValue.Set(OpMode.FOREGROUND)
                "ignore", "deny" -> OpValue.Set(OpMode.IGNORE)
                "default", "erased", "ask", "null", "" -> OpValue.Default
                else -> OpValue.Unavailable("Android gave an unknown mode: $value")
            }
        }
        return OpValue.Default
    }

    fun parsePermissionCheck(output: String): Boolean? {
        val first = output.trim().lowercase(Locale.US).lineSequence()
            .map { it.trim() }.firstOrNull { it.isNotEmpty() }.orEmpty()
        return when (first) {
            "granted" -> true
            "denied" -> false
            else -> null
        }
    }

    fun parseChain3(output: String): FirewallRead {
        val lower = output.trim().lowercase(Locale.US)
        if (lower.contains("chain:enabled")) return FirewallRead(true, chainEnabled = true)
        if (lower.contains("chain:disabled")) return FirewallRead(true, chainEnabled = false)
        if (isFailure(output) || lower.contains("unknown") || lower.contains("unsupported")) {
            return FirewallRead(
                false,
                message = "This phone refuses Android's per-app firewall commands (cmd connectivity chain 3).",
            )
        }
        return FirewallRead(
            false,
            message = "This phone did not answer the firewall check, so ZeroWipe treats it as unsupported.",
        )
    }

    fun parsePackageFirewall(packageName: String, output: String): FirewallRead {
        val lower = output.trim().lowercase(Locale.US)
        if (isFailure(output) || lower.contains("unsupported")) {
            return FirewallRead(false, message = "This phone refuses the per-app firewall command.")
        }
        return when {
            lower.contains(":deny") || lower.endsWith("deny") -> FirewallRead(true, blocked = true)
            lower.contains(":allow") || lower.endsWith("allow") -> FirewallRead(true, blocked = false)
            else -> FirewallRead(false, message = "Android gave no clear firewall state.")
        }
    }

    /** Reads `pm path` output and keeps only plain APK paths. */
    fun parsePmPath(output: String): List<String> {
        if (isFailure(output)) return emptyList()
        val out = LinkedHashSet<String>()
        for (line in output.lineSequence()) {
            val clean = line.trim()
            if (!clean.startsWith("package:")) continue
            val path = clean.removePrefix("package:").trim()
            if (path.endsWith(".apk") && path.startsWith("/") && !path.contains("..")) {
                out.add(path)
            }
        }
        return out.toList()
    }

    fun backupDirName(packageName: String): String =
        packageName.map { c -> if (c.isLetterOrDigit() || c == '.' || c == '-') c else '_' }
            .joinToString("").take(120).trim('.', '-').ifEmpty { "app" }

    fun backupFileName(sourcePath: String, index: Int): String {
        val name = sourcePath.substringAfterLast('/')
        val ok = Regex("^[A-Za-z0-9_.-]+\\.apk$").matches(name) && !name.contains("..")
        return if (ok) name else "part-$index.apk"
    }

    fun backupFolder(packageName: String): String = "$BACKUP_ROOT/${backupDirName(packageName)}"

    fun backupDestination(packageName: String, sourcePath: String, index: Int): String =
        "${backupFolder(packageName)}/${backupFileName(sourcePath, index)}"

    fun apkCopy(source: String, destination: String): String = "cp $source $destination"

    /** A fix for a scanner permission finding, or null when it is not safe to offer. */
    fun fixForPermission(permission: String?): FixAction? {
        if (permission.isNullOrBlank()) return null
        if (permission in PERMISSION_NAMES) {
            return FixAction(FixAction.Kind.REVOKE_PERMISSION, permission)
        }
        return when (permission) {
            "android.permission.REQUEST_INSTALL_PACKAGES" ->
                FixAction(FixAction.Kind.BLOCK_OP, "REQUEST_INSTALL_PACKAGES")
            "android.permission.SYSTEM_ALERT_WINDOW" ->
                FixAction(FixAction.Kind.BLOCK_OP, "SYSTEM_ALERT_WINDOW")
            else -> null
        }
    }

    fun fixCommand(packageName: String, permission: String?): String? {
        val fix = fixForPermission(permission) ?: return null
        return when (fix.kind) {
            FixAction.Kind.REVOKE_PERMISSION ->
                permissionSet(packageName, fix.value, grant = false)
            FixAction.Kind.BLOCK_OP ->
                opSet(packageName, fix.value, OpMode.IGNORE)
        }
    }

    /** A clear message when Android 17 refuses to remove a system app for a user. */
    fun removalRefusal(output: String, sdkInt: Int): String? {
        val lower = output.lowercase(Locale.US)
        val explicit = lower.contains("only root can delete system app") ||
            lower.contains("android 17") ||
            (lower.contains("system app") &&
                (lower.contains("cannot be uninstalled") || lower.contains("cannot be removed")))
        val failed = isFailure(output)
        if (!failed && !explicit) return null
        val android17 = sdkInt >= 37 || explicit
        return if (android17) {
            "Android 17 refused to remove this system app for this user. Nothing was removed. Use Disable instead."
        } else {
            null
        }
    }

    fun nextDnsHost(id: String): String {
        val clean = id.trim().lowercase(Locale.US)
        if (clean.isEmpty()) return "dns.nextdns.io"
        if (!Regex("^[a-z0-9-]{1,32}$").matches(clean)) return "dns.nextdns.io"
        return "$clean.dns.nextdns.io"
    }

    fun parseDnsMode(output: String): DnsMode? {
        val value = output.trim().lowercase(Locale.US).lineSequence()
            .map { it.trim() }.firstOrNull { it.isNotEmpty() } ?: return null
        if (isFailure(value)) return null
        return when {
            value == "opportunistic" -> DnsMode.AUTOMATIC
            value == "hostname" -> DnsMode.HOSTNAME
            value == "off" -> DnsMode.OFF
            else -> null
        }
    }

    fun parseDnsSpecifier(output: String): String {
        val value = output.trim().lines().firstOrNull()?.trim().orEmpty()
        if (value == "null" || isFailure(value)) return ""
        return value
    }

    fun isHostName(value: String): Boolean {
        val v = value.trim()
        return Regex("^[A-Za-z0-9]([A-Za-z0-9.-]{0,98}[A-Za-z0-9])?$").matches(v) &&
            v.contains(".") && !v.contains("..")
    }

    /** Commands to undo one recorded change. Empty when the type has no undo. */
    fun undoCommands(packageName: String, type: ChangeType): List<String> = when (type) {
        ChangeType.SUSPENDED -> listOf(unsuspendCommand(packageName))
        ChangeType.DISABLED -> listOf(enableCommand(packageName))
        ChangeType.BACKGROUND_BLOCKED -> listOf(
            opSet(packageName, "RUN_IN_BACKGROUND", OpMode.DEFAULT),
            opSet(packageName, "RUN_ANY_IN_BACKGROUND", OpMode.DEFAULT),
        )
        ChangeType.FIREWALL_BLOCKED -> listOf(packageFirewallSet(packageName, allowed = true))
        ChangeType.REMOVED_SYSTEM -> listOf(installExistingCommand(packageName))
    }
}
