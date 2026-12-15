package com.tripartitus.zerowipe.root

import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.nio.charset.StandardCharsets
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Drives the staged arm64-v8a GhostLock payload (`libghostlock.so`) through
 * its line protocol. One process runs the whole stage list: the app opens the
 * process only when the Run gate is open and both confirmations are accepted.
 *
 * stdout is the protocol. stderr is redirected to [nativeLog] so the stage
 * timeout never waits on a log reader. No stage is ever retried.
 */
class NativeRootExecutor(
    private val binary: File,
    private val profileFile: File,
    private val workDir: File,
    private val nativeLog: File,
    private val environment: Map<String, String> = emptyMap(),
) : RootExecutor, AutoCloseable {

    private var process: Process? = null
    private var writer: BufferedWriter? = null
    private val replies = LinkedBlockingQueue<String>()
    private var readerThread: Thread? = null
    private var started = false
    private var startError: String = ""

    override fun run(stage: RootStage, timeoutMs: Long): StageOutcome {
        val deadline = System.currentTimeMillis() + timeoutMs
        if (!started) {
            if (!start(deadline)) {
                return StageOutcome.Failed(startError.ifBlank { "the native payload did not start" })
            }
        }
        val current = process ?: return StageOutcome.Failed("the native payload is not running")
        if (!current.isAlive) {
            return StageOutcome.Failed(stoppedMessage(stage.id))
        }
        try {
            writer?.write("STAGE ${stage.id}\n")
            writer?.flush()
        } catch (e: Exception) {
            return StageOutcome.Failed(stoppedMessage(stage.id))
        }
        val waitMs = (deadline - System.currentTimeMillis()).coerceAtLeast(1L)
        val line = try {
            replies.poll(waitMs, TimeUnit.MILLISECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            null
        }
        if (line == null) {
            destroyProcess()
            return StageOutcome.TimedOut
        }
        if (line == END) {
            return StageOutcome.Failed(stoppedMessage(stage.id))
        }
        if (line == "OK ${stage.id}") return StageOutcome.Ok
        if (line.startsWith("ERR ${stage.id} ")) {
            return StageOutcome.Failed(
                line.removePrefix("ERR ${stage.id} ").trim().ifEmpty { "the stage failed" },
            )
        }
        if (line.startsWith("ERR ")) {
            return StageOutcome.Failed(line.removePrefix("ERR ").trim().ifEmpty { "the native payload refused the run" })
        }
        return StageOutcome.Failed("unexpected native reply: ${line.take(160)}")
    }

    private fun start(deadline: Long): Boolean {
        started = true
        if (!binary.isFile) {
            startError = "the native payload is missing from this APK: ${binary.absolutePath}"
            return false
        }
        if (!profileFile.isFile) {
            startError = "the bundled kernel profile is missing"
            return false
        }
        runCatching {
            if (nativeLog.exists()) nativeLog.delete()
        }
        val builder = ProcessBuilder(binary.absolutePath, "--zerowipe-run", profileFile.absolutePath)
            .directory(workDir)
            .redirectError(ProcessBuilder.Redirect.to(nativeLog))
        val env = builder.environment()
        env.putAll(environment)
        val startedProcess = try {
            builder.start()
        } catch (e: Exception) {
            startError = "the native payload could not start: ${e.message ?: "unknown error"}"
            return false
        }
        process = startedProcess
        writer = BufferedWriter(OutputStreamWriter(startedProcess.outputStream, StandardCharsets.UTF_8))
        val reader = startedProcess.inputStream.bufferedReader(StandardCharsets.UTF_8)
        readerThread = Thread {
            try {
                while (true) {
                    val line = reader.readLine() ?: break
                    if (line.isNotBlank()) replies.add(line)
                }
            } catch (_: Exception) {
            } finally {
                replies.add(END)
            }
        }.apply {
            name = "zw-native-proto"
            isDaemon = true
            start()
        }
        val waitMs = (deadline - System.currentTimeMillis()).coerceAtLeast(1L)
        val hello = try {
            replies.poll(waitMs, TimeUnit.MILLISECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            null
        }
        if (hello == "READY") return true
        if (hello == null) {
            destroyProcess()
            startError = "the native payload did not become ready in time"
            return false
        }
        destroyProcess()
        startError = when {
            hello == END || hello.isNullOrBlank() -> stoppedMessage("start")
            hello.startsWith("ERR ") -> hello.removePrefix("ERR ").trim()
            else -> "the native payload refused the run: ${hello.take(160)}"
        }
        return false
    }

    private fun stoppedMessage(stageId: String): String {
        val tail = readTail(nativeLog, 3)
        val detail = tail.lastOrNull { it.isNotBlank() }?.take(280).orEmpty()
        return if (detail.isBlank()) {
            "the native payload stopped before answering $stageId"
        } else {
            "the native payload stopped before answering $stageId: $detail"
        }
    }

    private fun destroyProcess() {
        runCatching { writer?.close() }
        runCatching { process?.destroyForcibly() }
        runCatching { process?.waitFor(2, TimeUnit.SECONDS) }
    }

    override fun close() {
        val current = process
        if (current != null && current.isAlive) {
            runCatching {
                writer?.write("QUIT\n")
                writer?.flush()
            }
            runCatching { current.waitFor(1500, TimeUnit.MILLISECONDS) }
            if (current.isAlive) destroyProcess()
        }
        runCatching { writer?.close() }
        process = null
        readerThread?.join(500)
        // Leave no cleanup script or policy work copy behind. The logs, the
        // cleanup verdict and the boot-scoped anchor state file stay in the
        // app's private files folder so the screen and the next run can read it.
        runCatching { File(workDir, ".zw_cleanup.sh").delete() }
        runCatching { File(workDir, ".zw_cleanup.sh.conf").delete() }
        runCatching { File(workDir, "zw_selinux.policy").delete() }
        runCatching {
            workDir.listFiles()
                ?.filter { it.name.startsWith(".zw_load_done_") }
                ?.forEach { it.delete() }
        }
    }

    companion object {
        private const val END = "\u0000ZW-END"

        fun readTail(file: File, count: Int): List<String> {
            if (!file.isFile) return emptyList()
            return runCatching {
                file.useLines(StandardCharsets.UTF_8) { lines ->
                    lines.filter { it.isNotBlank() }.toList().takeLast(count)
                }
            }.getOrDefault(emptyList())
        }
    }
}
