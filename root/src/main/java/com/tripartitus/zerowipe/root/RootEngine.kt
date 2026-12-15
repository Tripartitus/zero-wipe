package com.tripartitus.zerowipe.root

/**
 * The Root screen logic. It never runs an exploit and never grants anything
 * by itself. It reads the phone, selects one of the three states and logs
 * every result. Only the built-in profile list is used; there is no remote
 * feed and no network call.
 */
class RootEngine(
    private val bundled: List<RootProfile> = emptyList(),
    val log: RootLog = RootLog(),
    private val facts: () -> DeviceFacts = { DeviceFacts("", "", "", "") },
    private val access: () -> RootAccess = { RootAccess.NONE },
    private val lastSupported: () -> String? = { null },
    private val rememberSupported: (String) -> Unit = {},
    private val askRoot: () -> RootAnswer = { RootAnswer.FAILED },
) {

    var status: RootStatus = RootStatus.Unsupported("Not checked yet.")
        private set

    var device: DeviceFacts = DeviceFacts("", "", "", "")
        private set

    fun profiles(): List<RootProfile> = bundled

    /** Reads the phone again and selects the state. Logs the match result. */
    fun refresh(): RootStatus {
        val current = facts()
        device = current
        val list = profiles()

        val found = RootProfiles.match(list, current.kernel)
        val next = RootDecision.decide(current, list, access(), lastSupported())
        if (found != null) rememberSupported(current.kernel)
        if (next.state != status.state || found != null) {
            log.add("state", "${next.state}: ${describe(next)}", next.state != RootState.UNSUPPORTED)
        }
        status = next
        log.add(
            "match",
            "kernel ${current.kernel.ifBlank { "(unreadable)" }}: " +
                (found?.let { "profile ${it.name} (${it.codename})" } ?: "no match"),
            found != null,
        )
        return next
    }

    /** The owner decides. Silence or a denial changes nothing. */
    fun askForRoot(): RootAnswer {
        log.add("root request", "asking the root manager")
        val answer = runCatching { askRoot() }.getOrElse { RootAnswer.FAILED }
        log.add(
            "root request",
            when (answer) {
                RootAnswer.GRANTED -> "granted by the owner"
                RootAnswer.DENIED -> "denied by the owner"
                RootAnswer.FAILED -> "no clear answer"
            },
            answer != RootAnswer.FAILED,
        )
        return answer
    }

    private fun describe(next: RootStatus): String = when (next) {
        is RootStatus.Matched -> "profile ${next.profile.name} matches this kernel"
        is RootStatus.Rooted -> "no match, root is already available"
        is RootStatus.Unsupported -> next.reason
    }
}
