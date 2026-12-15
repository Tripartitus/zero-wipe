package com.tripartitus.zerowipe.root

/** The stages of the port. The native code fills them; this file orders them. */
data class RootStage(val id: String, val label: String)

object RootStages {
    const val STAGE_TIMEOUT_MS = 30_000L

    /**
     * The cleanup script allows 8 attempts with a 5 s policy-load limit and a
     * 1 s retry pause, plus policy copy and memory-prep time. The 3.2 script
     * ignores TERM/HUP/INT so the repair always runs to its own end. The native
     * parent waits up to 80 s on the worker exit status; this stage limit
     * leaves time to retire the worker and report before the app stops it.
     */
    const val SHELL_TIMEOUT_MS = 90_000L
    const val TOTAL_TIMEOUT_MS = 240_000L

    /** Fixed order. The session never skips a stage and never goes back. */
    val ALL: List<RootStage> = listOf(
        RootStage("prepare", "Read the kernel profile"),
        RootStage("seccomp", "Check the seccomp fields the chain needs"),
        RootStage("trigger", "Trigger the kernel bug"),
        RootStage("write", "Take the kernel write and clear the child seccomp filter"),
        RootStage("shell", "Restore SELinux and stop before the root shell"),
        RootStage("proof", "Check uid=0"),
    )

    fun timeoutMs(stageId: String): Long =
        if (stageId == "shell") SHELL_TIMEOUT_MS else STAGE_TIMEOUT_MS
}

data class RootBudget(
    val stageMs: Long = RootStages.STAGE_TIMEOUT_MS,
    val totalMs: Long = RootStages.TOTAL_TIMEOUT_MS,
    val shellMs: Long = RootStages.SHELL_TIMEOUT_MS,
) {
    fun timeoutFor(stage: RootStage): Long =
        if (stage.id == "shell") maxOf(shellMs, stageMs) else stageMs
}

sealed class StageOutcome {
    object Ok : StageOutcome()
    data class Failed(val message: String) : StageOutcome()
    object TimedOut : StageOutcome()
}

/** The native side. The app drives one native process through the stage list. */
fun interface RootExecutor {
    fun run(stage: RootStage, timeoutMs: Long): StageOutcome
}

sealed class RunResult {
    data class Success(val ran: List<String>) : RunResult()
    data class Stopped(
        val stage: RootStage?,
        val message: String,
        val ran: List<String>,
    ) : RunResult()
}

/**
 * Runs the stages once, in order, with one time budget. It stops at the first
 * failed stage and never retries.
 */
class RootRunSession(
    private val log: RootLog,
    private val executor: RootExecutor,
    private val clock: () -> Long = System::currentTimeMillis,
    private val budget: RootBudget = RootBudget(),
) {
    private val ran = ArrayList<String>()

    fun run(): RunResult {
        val deadline = clock() + budget.totalMs
        for (stage in RootStages.ALL) {
            val now = clock()
            if (now > deadline) {
                return stop(stage, "The time limit was reached.")
            }
            log.add("stage", "${stage.id}: ${stage.label} started")
            ran += stage.id
            val remaining = (deadline - now).coerceAtLeast(1L)
            val outcome = executor.run(stage, minOf(budget.timeoutFor(stage), remaining))
            when (outcome) {
                is StageOutcome.Ok -> log.add("stage", "${stage.id}: done")
                is StageOutcome.Failed -> return stop(stage, outcome.message)
                is StageOutcome.TimedOut -> {
                    val message = if (stage.id == "shell") {
                        "The cleanup stage timed out after 90 s. The app sent SIGKILL to stop " +
                            "the native payload. SELinux enforcing restore is not confirmed. " +
                            "Reboot the phone now."
                    } else {
                        "The stage timed out."
                    }
                    return stop(stage, message)
                }
            }
        }
        log.add("run", "All stages finished.")
        return RunResult.Success(ran.toList())
    }

    private fun stop(stage: RootStage, message: String): RunResult {
        log.add("run", "Stopped at ${stage.id}: $message", ok = false)
        return RunResult.Stopped(stage, message, ran.toList())
    }
}

sealed class RunGate {
    object Open : RunGate()
    data class Closed(val reason: String) : RunGate()
}

object RootRunGate {
    /** Run is allowed only in state 1, an exact profile match. */
    fun check(status: RootStatus): RunGate = when (status) {
        is RootStatus.Matched -> RunGate.Open
        is RootStatus.Rooted -> RunGate.Closed("This phone does not match a profile.")
        is RootStatus.Unsupported -> RunGate.Closed("This phone does not match a profile.")
    }
}

/** The two confirmations. A missing answer on either one stops the run. */
data class RootConsent(
    val warningAccepted: Boolean = false,
    val secondAccepted: Boolean = false,
) {
    fun allowsRun(): Boolean = warningAccepted && secondAccepted

    companion object {
        const val TITLE = "Run the ported root stages?"
        const val RISK = "This build has not been tested on a real phone for this kernel. " +
            "Earlier builds reached cleanup on one phone but did not finish the policy repair. " +
            "A failed run can lose data or brick this phone. The app cannot repair it."
        const val REBOOT_LINE = "Nothing is kept after a reboot. Reboot at once if cleanup fails."
        const val FIRST_CHECK = "I understand: this build has not been tested on a real phone " +
            "for this kernel, a failed run can brick the phone, and the app cannot repair it."
        const val SECOND_CHECK = "I understand: this build starts no root shell, keeps no root, " +
            "and I must reboot the phone if the cleanup fails."

        val GIVES = listOf(
            "For this exact kernel only: prepare, seccomp check, trigger, write and cleanup, in that order.",
            "Cleanup ignores nonfatal stop signals so the SELinux policy repair still runs, shows the script lines, who ran it, its exit code and the enforcing readback, and turns enforcing back on when it can.",
            "If a signal really kills cleanup, the verdict names the signal and where it came from.",
            "The cleanup stage has a 90 second limit and the whole run has a 240 second limit.",
            "Stops before the root shell. It starts no root manager and keeps no root shell or root access.",
            "Stops at the first failure or timeout, shows the stage and the error, and never retries.",
        )

        val DOES_NOT = listOf(
            "No root shell, no uid 0 proof and no root access in this build.",
            "No root manager, kernel module, boot service, auto-run or persistence.",
            "No flashing, no /system or /vendor writes and no downloads. It works offline.",
            "No guarantee that SELinux cleanup succeeds; reboot the phone at once if the cleanup fails.",
        )

        /** The full warning shown in the scrolling area of the run dialog. */
        fun warningText(): String = buildString {
            append(RISK).append("\n\n")
            append(REBOOT_LINE).append("\n\n")
            append("What this build does:\n")
            for (line in GIVES) append("• ").append(line).append("\n")
            append("\nWhat it does not do:\n")
            for (line in DOES_NOT) append("• ").append(line).append("\n")
        }
    }
}

sealed class ShellAnswer {
    data class Output(val text: String) : ShellAnswer()
    data class Refused(val reason: String) : ShellAnswer()
}

/** The root shell side door. Every command passes the guard and the log. */
class RootShell(
    private val log: RootLog,
    private val exec: (String) -> String,
) {
    fun run(raw: String): ShellAnswer {
        return when (val gate = RootCommandGuard.check(raw)) {
            is GuardResult.Refused -> {
                log.add("root command", "refused: ${gate.reason}", ok = false)
                ShellAnswer.Refused(gate.reason)
            }
            is GuardResult.Allowed -> {
                log.add("root command", "${gate.use}: ${gate.command}")
                ShellAnswer.Output(exec(gate.command))
            }
        }
    }
}
