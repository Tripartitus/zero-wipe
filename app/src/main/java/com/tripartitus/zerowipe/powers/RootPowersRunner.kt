package com.tripartitus.zerowipe.powers

import com.tripartitus.zerowipe.root.RootAnswer
import com.tripartitus.zerowipe.root.RootDetection
import com.tripartitus.zerowipe.root.RootLog
import com.tripartitus.zerowipe.root.RootRequest
import com.tripartitus.zerowipe.root.RootShell
import com.tripartitus.zerowipe.root.ShellAnswer
import java.io.File
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * Runs the fixed powers commands through the guarded root shell. Every command
 * passes [RootShell] and its allowlist before `su -c` runs it. The root path is
 * used only after the same `su -c id` proof as the Root screen.
 */
class RootPowersRunner(
    log: RootLog = RootLog(),
    private val su: String = firstSu(),
) {
    private val shell = RootShell(log) { command -> execute(command) }

    /** Reads `su -c id` and returns the owner's answer. Silence is not success. */
    fun probe(): RootAnswer {
        val result = runSu(su, "id") ?: return RootAnswer.FAILED
        if (result.timedOut) return RootAnswer.FAILED
        return RootRequest.read(result.exitCode, result.output)
    }

    /** Runs one guarded command. Refusals become an error for the row and log. */
    fun run(command: String): String = when (val answer = shell.run(command)) {
        is ShellAnswer.Output -> answer.text
        is ShellAnswer.Refused -> "Error: ${answer.reason}"
    }

    private fun execute(command: String): String {
        val result = runSu(su, command)
            ?: return "Error: The root shell could not be started."
        if (result.timedOut) return "Error: The root shell timed out."
        if (result.exitCode != 0) {
            val text = result.output.trim()
            return if (text.isNotEmpty()) {
                text
            } else {
                "Error: The root shell exited with code ${result.exitCode}."
            }
        }
        return result.output
    }

    private data class SuResult(
        val exitCode: Int,
        val output: String,
        val timedOut: Boolean = false,
    )

    private fun runSu(binary: String, command: String): SuResult? {
        val process = try {
            ProcessBuilder(binary, "-c", command).redirectErrorStream(true).start()
        } catch (e: Exception) {
            return null
        }
        val output = StringBuffer()
        val reader = thread(start = true, isDaemon = true) {
            runCatching {
                process.inputStream.bufferedReader().use { stream ->
                    output.append(stream.readText())
                }
            }
        }
        val finished = try {
            process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
        if (!finished) {
            runCatching { process.destroyForcibly() }
            runCatching { reader.join(500) }
            return SuResult(-1, output.toString(), timedOut = true)
        }
        runCatching { reader.join(1000) }
        return SuResult(process.exitValue(), output.toString())
    }

    companion object {
        private const val TIMEOUT_SECONDS = 20L

        /** Finds the su binary the same way the Root screen does, without a prompt. */
        fun firstSu(): String {
            val fromPath = runCatching {
                val process = ProcessBuilder("sh", "-c", "command -v su")
                    .redirectErrorStream(true)
                    .start()
                val text = process.inputStream.bufferedReader().use { it.readText() }
                if (process.waitFor(2, TimeUnit.SECONDS) && process.exitValue() == 0) {
                    text.lineSequence().map { it.trim() }.firstOrNull { it.isNotEmpty() }
                } else {
                    null
                }
            }.getOrNull()
            if (!fromPath.isNullOrBlank()) return fromPath
            return RootDetection.SU_PATHS.firstOrNull {
                File(it).exists() && File(it).canExecute()
            } ?: "su"
        }
    }
}
