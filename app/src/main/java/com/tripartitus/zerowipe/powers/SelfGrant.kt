package com.tripartitus.zerowipe.powers

import com.tripartitus.zerowipe.root.RootAnswer
import com.tripartitus.zerowipe.root.RootStatus

/**
 * The fixed set of powers ZeroWipe can grant to its own package while ADB is
 * connected. It holds no Android type, so the tests run without a phone.
 */
enum class PowerKind { PERMISSION, APP_OP }

enum class PowerState { GRANTED, NOT_GRANTED, FAILED }

/** Which shell runs the fixed powers commands. */
enum class PowersPath { ROOT, ADB }

data class PowersAccess(
    val path: PowersPath,
    val rootStatus: RootStatus,
    val rootAnswer: RootAnswer?,
) {
    val rootActive: Boolean get() = path == PowersPath.ROOT
}

/**
 * Uses the same RootEngine state as the Root and Bootloader screens, then asks
 * `su -c id` for proof. Only uid=0 opens the root path; a profile match alone
 * is never treated as active root.
 */
class PowersAccessDetector(
    private val refresh: () -> RootStatus,
    private val askRoot: () -> RootAnswer,
) {
    fun detect(): PowersAccess {
        val status = runCatching { refresh() }.getOrElse {
            RootStatus.Unsupported("Root state could not be read.")
        }
        val answer = when (status) {
            is RootStatus.Matched, is RootStatus.Rooted ->
                runCatching { askRoot() }.getOrDefault(RootAnswer.FAILED)
            is RootStatus.Unsupported -> null
        }
        val path = if (answer == RootAnswer.GRANTED) PowersPath.ROOT else PowersPath.ADB
        return PowersAccess(path, status, answer)
    }
}

data class Power(
    val id: String,
    val label: String,
    val kind: PowerKind,
    val name: String,
    val detail: String,
)

data class PowerResult(val state: PowerState, val message: String)

object SelfGrant {

    const val PACKAGE = "com.tripartitus.zerowipe"

    val POWERS: List<Power> = listOf(
        Power(
            id = "secure_settings",
            label = "Change secure settings",
            kind = PowerKind.PERMISSION,
            name = "android.permission.WRITE_SECURE_SETTINGS",
            detail = "Change system settings that a normal app cannot change.",
        ),
        Power(
            id = "read_logs",
            label = "Read the system log",
            kind = PowerKind.PERMISSION,
            name = "android.permission.READ_LOGS",
            detail = "Read the shared system and app log.",
        ),
        Power(
            id = "dump",
            label = "Read service dumps",
            kind = PowerKind.PERMISSION,
            name = "android.permission.DUMP",
            detail = "Read the state dumps of Android system services.",
        ),
        Power(
            id = "usage",
            label = "Read app usage data",
            kind = PowerKind.PERMISSION,
            name = "android.permission.PACKAGE_USAGE_STATS",
            detail = "Read the screen time and data use of other apps.",
        ),
        Power(
            id = "battery",
            label = "Read battery statistics",
            kind = PowerKind.PERMISSION,
            name = "android.permission.BATTERY_STATS",
            detail = "Read the detailed battery history.",
        ),
        Power(
            id = "config",
            label = "Change the display setup",
            kind = PowerKind.PERMISSION,
            name = "android.permission.CHANGE_CONFIGURATION",
            detail = "Change screen density and other display settings.",
        ),
        Power(
            id = "op_usage",
            label = "Usage access",
            kind = PowerKind.APP_OP,
            name = "GET_USAGE_STATS",
            detail = "The system op behind the usage permission.",
        ),
        Power(
            id = "op_storage",
            label = "All files access",
            kind = PowerKind.APP_OP,
            name = "MANAGE_EXTERNAL_STORAGE",
            detail = "Read and write the shared storage folders.",
        ),
        Power(
            id = "op_write",
            label = "Write system settings",
            kind = PowerKind.APP_OP,
            name = "WRITE_SETTINGS",
            detail = "Change normal system settings, such as brightness.",
        ),
    )

    /** One fixed command per power. Nothing else can be built here. */
    fun grantCommand(power: Power): String = when (power.kind) {
        PowerKind.PERMISSION -> "pm grant $PACKAGE ${power.name}"
        PowerKind.APP_OP -> "appops set $PACKAGE ${power.name} allow"
    }

    /** The read-back command for one power. */
    fun checkCommand(power: Power): String = when (power.kind) {
        PowerKind.PERMISSION -> "pm check-permission ${power.name} $PACKAGE"
        PowerKind.APP_OP -> "appops get $PACKAGE ${power.name}"
    }

    /** What the grant command itself said. An empty answer means it ran. */
    fun readGrant(output: String): PowerResult {
        val text = output.trim()
        if (text.isEmpty()) {
            return PowerResult(PowerState.GRANTED, "The command finished.")
        }
        return PowerResult(PowerState.FAILED, reasonFor(text))
    }

    /** The real state from the read-back command. Never assumes success. */
    fun readState(
        power: Power,
        output: String,
        path: PowersPath = PowersPath.ADB,
    ): PowerResult {
        val text = output.trim()
        if (text.isEmpty()) {
            val message = if (path == PowersPath.ROOT) {
                "Android gave no answer through the root shell. Tap Check again."
            } else {
                "Android gave no answer. Connect ADB and tap Check again."
            }
            return PowerResult(PowerState.FAILED, message)
        }
        return when (power.kind) {
            PowerKind.PERMISSION -> readPermissionState(text)
            PowerKind.APP_OP -> readOpState(power, text)
        }
    }

    private fun readPermissionState(text: String): PowerResult {
        val lower = text.lowercase()
        if (lower.contains("exception") || lower.contains("error")) {
            return PowerResult(PowerState.FAILED, reasonFor(text))
        }
        val first = text.lineSequence().map { it.trim() }.firstOrNull { it.isNotEmpty() }
            .orEmpty().lowercase()
        return when {
            first == "granted" -> PowerResult(PowerState.GRANTED, "Android reports this power is granted.")
            first == "denied" -> PowerResult(
                PowerState.NOT_GRANTED,
                "Android reports this power is not granted.",
            )
            lower.contains("unknown") || lower.contains("not found") ->
                PowerResult(PowerState.FAILED, "This Android version does not know this power.")
            else -> PowerResult(PowerState.FAILED, reasonFor(text))
        }
    }

    private fun readOpState(power: Power, text: String): PowerResult {
        val lower = text.lowercase()
        if (lower.contains("exception") || lower.contains("error")) {
            return PowerResult(PowerState.FAILED, reasonFor(text))
        }
        val value = opValue(power.name, text)
        return when (value) {
            "allow" -> PowerResult(PowerState.GRANTED, "Android reports this power is granted.")
            "deny" -> PowerResult(PowerState.NOT_GRANTED, "Android denies this power.")
            "default" -> PowerResult(
                PowerState.NOT_GRANTED,
                "Android has no answer for this power, so it stays off.",
            )
            "ignore" -> PowerResult(PowerState.NOT_GRANTED, "Android ignores this power.")
            "foreground", "ask" -> PowerResult(
                PowerState.NOT_GRANTED,
                "Android allows this power only in the foreground or after a tap.",
            )
            null -> PowerResult(
                PowerState.NOT_GRANTED,
                "Android has no setting for this power, so it stays off.",
            )
            else -> PowerResult(PowerState.FAILED, "Android gave an unknown answer: $value")
        }
    }

    /** Reads "OP: allow; time=..." and gives back "allow". */
    private fun opValue(op: String, text: String): String? {
        for (line in text.lineSequence()) {
            val clean = line.trim()
            val colon = clean.indexOf(':')
            if (colon <= 0) continue
            if (!clean.substring(0, colon).trim().equals(op, ignoreCase = true)) continue
            val value = clean.substring(colon + 1).substringBefore(';').trim().lowercase()
            return value.ifEmpty { null }
        }
        return null
    }

    /** Turns the first useful line of an error into a short reason. */
    fun reasonFor(output: String): String {
        val lower = output.lowercase()
        val first = output.lineSequence().map { it.trim() }.firstOrNull { it.isNotEmpty() }
            ?: return "The command failed."
        return when {
            lower.contains("not a changeable permission type") ->
                "Android does not allow this permission to be changed by hand."
            lower.contains("unknown operation string") || lower.contains("bad operation") ->
                "This Android version does not know this power."
            lower.contains("securityexception") || lower.contains("permission denial") ->
                "The shell user may not change this power."
            lower.contains("unknown package") || lower.contains("does not exist") ->
                "ZeroWipe is not installed for this user."
            lower.contains("inaccessible") || lower.contains("not found") ->
                "The command is not on this phone."
            else -> first.take(160)
        }
    }
}

/**
 * Runs the fixed commands over the existing shell holder. It runs nothing when
 * it is made; a caller must ask for a check or a grant. Every command and its
 * answer is kept in [entries].
 */
class SelfGrantSession(
    val path: PowersPath = PowersPath.ADB,
    private val shell: suspend (String) -> String,
) {

    data class Entry(
        val command: String,
        val output: String,
        val path: PowersPath = PowersPath.ADB,
    )

    val entries = mutableListOf<Entry>()

    suspend fun check(power: Power): PowerResult {
        val output = run(SelfGrant.checkCommand(power))
        return SelfGrant.readState(power, output, path)
    }

    suspend fun grant(power: Power): PowerResult {
        val output = run(SelfGrant.grantCommand(power))
        val commandResult = SelfGrant.readGrant(output)
        if (commandResult.state == PowerState.FAILED) return commandResult
        return check(power)
    }

    suspend fun checkAll(): List<Pair<Power, PowerResult>> =
        SelfGrant.POWERS.map { power -> power to check(power) }

    suspend fun grantAll(): List<Pair<Power, PowerResult>> =
        SelfGrant.POWERS.map { power -> power to grant(power) }

    private suspend fun run(command: String): String {
        val output = try {
            shell(command)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            "Error: ${e.message ?: e.javaClass.simpleName}"
        }
        entries.add(Entry(command, output.trim(), path))
        return output
    }
}
