package com.tripartitus.zerowipe.root

import java.util.Locale

/** What the phone reports about itself. */
data class DeviceFacts(
    val kernel: String,
    val model: String,
    val patch: String,
    val codename: String = "",
)

/** What the phone already has. */
enum class RootAccess { NONE, BINARY, MANAGER }

/** The three states of the Root screen. */
enum class RootState { PROFILE_MATCH, ROOT_AVAILABLE, UNSUPPORTED }

sealed class RootStatus {
    abstract val state: RootState

    data class Matched(val profile: RootProfile) : RootStatus() {
        override val state: RootState = RootState.PROFILE_MATCH
    }

    data class Rooted(val access: RootAccess) : RootStatus() {
        override val state: RootState = RootState.ROOT_AVAILABLE
    }

    data class Unsupported(val reason: String) : RootStatus() {
        override val state: RootState = RootState.UNSUPPORTED
    }
}

/** The answer from a root manager. The owner decides. */
enum class RootAnswer { GRANTED, DENIED, FAILED }

object RootDecision {

    /**
     * State 1: an exact profile match.
     * State 2: no match, but the phone already has root.
     * State 3: no match and no root.
     */
    fun decide(
        facts: DeviceFacts,
        profiles: List<RootProfile>,
        access: RootAccess,
        lastSupportedKernel: String?,
    ): RootStatus {
        val match = RootProfiles.match(profiles, facts.kernel)
        if (match != null) return RootStatus.Matched(match)
        if (access != RootAccess.NONE) return RootStatus.Rooted(access)
        return RootStatus.Unsupported(reason(facts.kernel, lastSupportedKernel))
    }

    /** A phone update changes the kernel, so the screen must say why it dropped. */
    fun reason(kernel: String, lastSupportedKernel: String?): String {
        if (kernel.isBlank()) {
            return "ZeroWipe could not read the kernel of this phone."
        }
        if (!lastSupportedKernel.isNullOrBlank() && lastSupportedKernel != kernel) {
            return "The kernel changed since ZeroWipe last saw this phone. " +
                "A phone update can change the kernel, and the old match no longer applies."
        }
        return "This kernel is not on the supported list."
    }
}

object RootDetection {

    val SU_PATHS = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/system/sbin/su",
        "/vendor/bin/su",
        "/data/adb/ksu/bin/su",
        "/data/adb/ap/bin/su",
        "/data/adb/modules/su/bin/su",
    )

    val ROOT_MANAGERS = listOf(
        "com.topjohnwu.magisk",
        "me.weishu.kernelsu",
        "me.bmax.apatch",
        "io.github.vvb2060.magisk",
    )

    fun from(suBinary: Boolean, rootManager: Boolean): RootAccess = when {
        suBinary -> RootAccess.BINARY
        rootManager -> RootAccess.MANAGER
        else -> RootAccess.NONE
    }
}

object RootRequest {

    /** Reads the answer of `su -c id`. Silence means the owner said no. */
    fun read(exitCode: Int, output: String): RootAnswer {
        val text = output.lowercase(Locale.US)
        if (exitCode == 0 && text.contains("uid=0")) return RootAnswer.GRANTED
        if (text.contains("denied") || text.contains("not allowed")) return RootAnswer.DENIED
        if (exitCode != 0) return RootAnswer.DENIED
        return RootAnswer.FAILED
    }
}

object RootActions {
    const val RUN_ENABLED = true
    const val RUN_LINE =
        "Runs the ported GhostLock kernel writes, restores SELinux when it can, " +
            "and stops before the root shell. Cleanup ignores TERM/HUP/INT so repair " +
            "runs, and shows its own lines, uid, exit code and enforcing readback. " +
            "A real kill names the signal and its source. No root shell and no root stay in this build."
    const val TOOLS_LINE =
        "The public tools need the exact model, the exact kernel and the patch level of this phone."
}
