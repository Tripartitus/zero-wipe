package com.tripartitus.zerowipe.root

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.TimeUnit

/**
 * Phone-free tests for the v3.2 cleanup path.
 *
 * The exact cleanup script text is extracted from cleanup.cpp and run with the
 * host /bin/sh. Mock `id`, `sleep`, `sync` and `load_policy` commands plus a
 * temporary SELinux directory let the tests exercise root, non-root, repair
 * failure, hung policy load, stop signals during setup and load, unreadable
 * readback and post-restore denied-write paths. A small host C++ test builds
 * and runs the shared verdict decoder used by the native payload.
 */
class CleanupContractTest {

    private fun source(relative: String): File {
        val candidates = listOf(File(relative), File("root/$relative"))
        return candidates.firstOrNull { it.exists() }
            ?: error("missing path: $relative (looked in ${candidates.map { it.path }})")
    }

    private fun cleanupScript(): String {
        val text = source("src/main/cpp/ghostlock/attack/cleanup.cpp").readText()
        val match = Regex(
            """const char \*kCleanupScript = R"SH\((.*?)\)SH";""",
            RegexOption.DOT_MATCHES_ALL,
        ).find(text) ?: error("cleanup script literal not found")
        return match.groupValues[1]
    }

    private fun shellQuote(value: String): String = "'" + value.replace("'", "'\\''") + "'"

    private fun executable(file: File, text: String) {
        file.writeText(text)
        assertTrue("could not make ${file.name} executable", file.setExecutable(true, false))
    }

    private fun magicHeader(): ByteArray {
        val bytes = Regex("..").findAll("8cff7cf9080000005345204c696e7578")
            .map { it.value.toInt(16).toByte() }
            .toList()
        return ByteArray(40).also { out ->
            bytes.forEachIndexed { index, value -> out[index] = value }
        }
    }

    private data class ScriptRun(
        val exitCode: Int,
        val output: String,
        val result: String,
        val log: String,
        val enforce: String,
    )

    private fun runScript(
        fakeUid: String = "0",
        fakeIdText: String = "uid=0(root) gid=0(root) groups=0(root)",
        loadRc: String = "0",
        loadHang: Boolean = false,
        syncSignals: String = "",
        loadSignals: String = "",
        postRestoreDenied: Boolean = false,
        readbackUnreadable: Boolean = false,
    ): ScriptRun {
        val dir = Files.createTempDirectory("zw-cleanup-test-").toFile()
        val bin = File(dir, "bin").apply { mkdirs() }
        val selinux = File(dir, "selinux").apply { mkdirs() }
        executable(
            File(bin, "id"),
            "#!/bin/sh\nif [ \"\$1\" = \"-u\" ]; then echo ${shellQuote(fakeUid)}; " +
                "else echo ${shellQuote(fakeIdText)}; fi\n",
        )
        executable(File(bin, "sleep"), "#!/bin/sh\nexec /bin/sleep 0.1\n")
        executable(
            File(bin, "sync"),
            """
            #!/bin/sh
            if [ -n "${'$'}{ZW_SYNC_SIGNAL:-}" ]; then
              for sig in ${'$'}ZW_SYNC_SIGNAL; do
                kill -s "${'$'}sig" "${'$'}PPID" 2>/dev/null
              done
            fi
            exit 0
            """.trimIndent() + "\n",
        )
        executable(
            File(bin, "cat"),
            "#!/bin/sh\nif [ \"\${ZW_FAKE_CAT_FAIL:-0}\" = \"1\" ]; then\n" +
                "  case \"\$1\" in */enforce) exit 1 ;; esac\nfi\n" +
                "exec /bin/cat \"\$@\"\n",
        )
        executable(
            File(bin, "load_policy"),
            """
            #!/bin/sh
            if [ -n "${'$'}{ZW_LOAD_SIGNAL:-}" ]; then
              for sig in ${'$'}ZW_LOAD_SIGNAL; do
                kill -s "${'$'}sig" "${'$'}PPID" 2>/dev/null
              done
            fi
            if [ "${'$'}{ZW_FAKE_LOAD_HANG:-0}" = "1" ]; then
              exec /bin/sleep 30
            fi
            if [ "${'$'}{ZW_FAKE_LOAD_RC:-0}" != "0" ]; then
              echo "simulated load_policy failure rc=${'$'}{ZW_FAKE_LOAD_RC}" >&2
              exit "${'$'}ZW_FAKE_LOAD_RC"
            fi
            echo "simulated load_policy ok ${'$'}*"
            printf '0123456789ab' > "${'$'}ZW_SELINUX_DIR/status"
            printf '\002' >> "${'$'}ZW_SELINUX_DIR/status"
            printf '\000\000\000' >> "${'$'}ZW_SELINUX_DIR/status"
            exit 0
            """.trimIndent() + "\n",
        )

        File(selinux, "policy").writeBytes(magicHeader())
        File(selinux, "status").writeBytes(ByteArray(16))
        File(selinux, "checkreqprot").writeText("1\n")
        val enforce = File(selinux, "enforce").apply { writeText("0\n") }

        val script = File(dir, ".zw_cleanup.sh")
        script.writeText(cleanupScript())
        assertTrue(script.setExecutable(true, false))
        val log = File(dir, "zw_cleanup.log")
        val result = File(dir, "zw_cleanup_result.txt")
        File(dir, ".zw_cleanup.sh.conf").writeText(
            "HOME_DIR=${shellQuote(dir.absolutePath)}\n" +
                "LOG=${shellQuote(log.absolutePath)}\n" +
                "RESULT_FILE=${shellQuote(result.absolutePath)}\n",
        )
        val process = ProcessBuilder("/bin/sh", script.absolutePath)
            .directory(dir)
            .redirectErrorStream(true)
        val env = process.environment()
        env["PATH"] = bin.absolutePath + File.pathSeparator + env["PATH"].orEmpty()
        env["ZW_SELINUX_DIR"] = selinux.absolutePath
        env["ZW_FAKE_LOAD_RC"] = loadRc
        env["ZW_FAKE_LOAD_HANG"] = if (loadHang) "1" else "0"
        env["ZW_SYNC_SIGNAL"] = syncSignals
        env["ZW_LOAD_SIGNAL"] = loadSignals
        env["ZW_FAKE_CAT_FAIL"] = if (readbackUnreadable) "1" else "0"
        env["ZW_TEST_DENY_POST_RESTORE"] = if (postRestoreDenied) "1" else "0"
        val started = process.start()
        assertTrue("cleanup script timed out", started.waitFor(25, TimeUnit.SECONDS))
        val output = started.inputStream.bufferedReader().use { it.readText() }
        val exitCode = started.exitValue()
        val run = ScriptRun(
            exitCode = exitCode,
            output = output,
            result = if (result.isFile) result.readText() else "",
            log = if (log.isFile) log.readText() else "",
            enforce = enforce.readText(),
        )
        dir.deleteRecursively()
        return run
    }

    private fun scriptCode(cause: Int, restoreBits: Int, denied: Boolean = false): Int =
        0x20 or (cause shl 3) or restoreBits or (if (denied) 0x80 else 0)

    @Test
    fun theCleanupScriptRepairsThePolicyAndRestoresEnforcing() {
        val run = runScript()
        assertEquals(scriptCode(0, 0), run.exitCode)
        assertTrue(run.output.contains("CLEANUP-START uid=0"))
        assertTrue(run.output.contains("policy repair attempt 1/8"))
        assertTrue(run.output.contains("load_policy rc=0 status before=0 after=2"))
        assertTrue(run.output.contains("policy repair done attempts=1"))
        assertTrue(
            run.output.contains(
                "ENFORCE-RESTORE reason=cleanup before=0 wrote=1 readback=1",
            ),
        )
        assertTrue(run.output.contains("CLEANUP-DIAG cleanup=ok"))
        assertTrue(run.result.contains("cleanup=ok"))
        assertTrue(run.result.contains("fixup=0"))
        assertTrue(run.result.contains("attempts=1"))
        assertTrue(run.result.contains("uid=0"))
        assertTrue(run.result.contains("id=uid=0(root) gid=0(root) groups=0(root)"))
        assertTrue(run.result.contains("restore_wrote=1"))
        assertTrue(run.result.contains("restore_readback=1"))
        assertTrue(run.result.contains("restore_done=1"))
        assertTrue(run.result.contains("signal_policy=ignore-term-hup-int"))
        assertTrue(run.log.contains("CLEANUP-START uid=0"))
        assertEquals("1\n", run.enforce)
    }

    @Test
    fun theCleanupScriptIgnoresStopSignalsDuringSetupAndLoad() {
        for (signal in listOf("TERM", "HUP", "INT")) {
            val run = runScript(syncSignals = signal, loadSignals = signal)
            assertEquals("signal $signal", scriptCode(0, 0), run.exitCode)
            assertTrue("signal $signal aborted repair", run.output.contains("policy repair done attempts=1"))
            assertTrue(run.result.contains("cleanup=ok"))
            assertTrue(run.result.contains("signal_policy=ignore-term-hup-int"))
            assertEquals("signal $signal restore", "1\n", run.enforce)
        }
        val all = runScript(syncSignals = "TERM HUP INT", loadSignals = "TERM HUP INT")
        assertEquals(scriptCode(0, 0), all.exitCode)
        assertTrue(all.output.contains("policy repair done attempts=1"))
        assertTrue(all.result.contains("cleanup=ok"))
    }

    @Test
    fun theCleanupScriptTimesOutAHungLoadAndStillRestores() {
        val run = runScript(loadHang = true)
        assertEquals(scriptCode(1, 0), run.exitCode)
        assertTrue(run.output.contains("policy repair attempt 8/8"))
        assertTrue(run.output.contains("load_policy rc=137"))
        assertTrue(run.result.contains("cleanup=fixup-failed"))
        assertTrue(run.result.contains("attempts=8"))
        assertTrue(run.result.contains("last_error=load_policy_rc_137"))
        assertTrue(run.result.contains("restore_wrote=1"))
        assertTrue(run.result.contains("restore_done=1"))
        assertEquals("1\n", run.enforce)
    }

    @Test
    fun theCleanupScriptNamesAPolicyRepairFailure() {
        val run = runScript(loadRc = "1")
        assertEquals(scriptCode(1, 0), run.exitCode)
        assertTrue(run.output.contains("policy repair attempt 8/8"))
        assertTrue(run.output.contains("load_policy rc=1"))
        assertTrue(run.output.contains("policy repair failed attempts=8 last_error=load_policy_rc_1"))
        assertTrue(run.result.contains("cleanup=fixup-failed"))
        assertTrue(run.result.contains("reason=load_policy_rc_1"))
        assertTrue(run.result.contains("fixup=1"))
        assertTrue(run.result.contains("attempts=8"))
        assertTrue(run.result.contains("max_attempts=8"))
        assertTrue(run.result.contains("last_error=load_policy_rc_1"))
        assertTrue(run.result.contains("restore_wrote=1"))
        assertTrue(run.result.contains("restore_readback=1"))
        assertTrue(run.result.contains("restore_done=1"))
        assertEquals("1\n", run.enforce)
    }

    @Test
    fun theCleanupScriptKeepsUnreadableReadbackAsProofOfEnforcing() {
        val run = runScript(readbackUnreadable = true)
        assertEquals(scriptCode(0, 1), run.exitCode)
        assertTrue(run.output.contains("policy repair done attempts=1"))
        assertTrue(run.output.contains("wrote=1 readback=unreadable"))
        assertTrue(run.result.contains("cleanup=ok"))
        assertTrue(run.result.contains("restore_wrote=1"))
        assertTrue(run.result.contains("restore_readback=unreadable"))
        assertTrue(run.result.contains("restore_done=1"))
        assertEquals("1\n", run.enforce)
    }

    @Test
    fun theCleanupScriptStopsWithoutUidZero() {
        val run = runScript(fakeUid = "1000", fakeIdText = "uid=1000(shell) gid=1000(shell)")
        assertEquals(scriptCode(2, 0), run.exitCode)
        assertTrue(run.output.contains("not uid 0 (uid=1000)"))
        assertFalse(run.output.contains("policy repair attempt"))
        assertTrue(run.result.contains("cleanup=failed"))
        assertTrue(run.result.contains("reason=not-root"))
        assertTrue(run.result.contains("uid=1000"))
        assertTrue(run.result.contains("restore_wrote=1"))
        assertTrue(run.result.contains("restore_done=1"))
        assertEquals("1\n", run.enforce)
    }

    @Test
    fun theCleanupScriptEncodesTheVerdictWhenPostRestoreWritesAreDenied() {
        val run = runScript(postRestoreDenied = true)
        assertEquals(scriptCode(0, 0, denied = true), run.exitCode)
        assertTrue(run.result.contains("cleanup=ok"))
        assertFalse(run.result.contains("restore_done=1"))
        assertFalse(run.output.contains("CLEANUP-DIAG"))
        assertTrue(run.enforce.startsWith("1"))
    }

    @Test
    fun theTimeoutBudgetCoversTheCleanupScript() {
        val script = cleanupScript()
        fun value(pattern: String): Long =
            Regex(pattern).find(script)?.groupValues?.get(1)?.toLong()
                ?: error("missing $pattern in cleanup script")
        val attempts = value("""MAX_ATTEMPTS=(\d+)""")
        val loadSeconds = value("""LOAD_TIMEOUT=(\d+)""")
        val retrySeconds = value("""RETRY_SLEEP=(\d+)""")
        val worstScriptMs = attempts * (loadSeconds + retrySeconds) * 1000L
        val header = source("src/main/cpp/ghostlock/attack/cleanup_verdict.hpp").readText()
        val waitMs = Regex("""kWaitMs\s*=\s*(\d+)""").find(header)!!.groupValues[1].toLong()
        assertEquals(80_000L, waitMs)
        assertTrue(
            "script worst case $worstScriptMs ms plus margin must fit in wait $waitMs ms",
            worstScriptMs + 20_000L <= waitMs,
        )
        assertTrue("native wait must fit in shell stage", waitMs <= RootStages.timeoutMs("shell"))
        assertEquals(90_000L, RootStages.timeoutMs("shell"))
        assertEquals(30_000L, RootStages.timeoutMs("prepare"))
        assertEquals(240_000L, RootStages.TOTAL_TIMEOUT_MS)
        assertTrue(
            "total budget must cover four 30 s stages plus the 90 s cleanup stage",
            RootStages.TOTAL_TIMEOUT_MS >=
                4 * RootStages.STAGE_TIMEOUT_MS + RootStages.SHELL_TIMEOUT_MS,
        )
    }

    @Test
    fun theShellStageGetsTheLongerTimeoutFromTheSession() {
        val seen = ArrayList<Pair<String, Long>>()
        val executor = RootExecutor { stage, timeoutMs ->
            seen += stage.id to timeoutMs
            if (stage.id == "shell") StageOutcome.Failed("stopped") else StageOutcome.Ok
        }
        val run = RootRunSession(RootLog(), executor).run()
        assertTrue(run is RunResult.Stopped)
        assertEquals("shell", (run as RunResult.Stopped).stage?.id)
        assertEquals(RootStages.timeoutMs("shell"), seen.last().second)
        assertEquals(RootStages.timeoutMs("prepare"), seen.first().second)
    }

    @Test
    fun theNativeCleanupPathLogsExitCodeAndReadback() {
        val main = source("src/main/cpp/ghostlock/zw_main.cpp").readText()
        assertTrue(main.contains("cleanup_verdict::kWaitMs"))
        assertTrue(main.contains("cleanup: script exit="))
        assertTrue(main.contains("cleanup: SELinux enforce before="))
        assertTrue(main.contains("cleanup: policy repair cleanup="))
        assertFalse(main.contains("> 20000"))
        val victim = source("src/main/cpp/ghostlock/session/victim_process.cpp").readText()
        assertTrue(victim.contains("waitpid(worker, &worker_status, 0)"))
        assertTrue(main.contains("signal_policy=%s"))
        assertTrue(main.contains("name=%s killed=%s"))
        val script = cleanupScript()
        assertTrue(script.contains("say \"CLEANUP-START uid=\$UID_NOW"))
        assertTrue(script.contains("8cff7cf9080000005345204c696e7578????????????????)"))
        assertTrue(script.contains("trap '' TERM HUP INT"))
        assertTrue(script.contains("signal_policy=ignore-term-hup-int"))
        assertTrue(script.contains(".zw_load_done_"))
        assertFalse(script.contains("kill \"\$SPID\""))
        assertFalse(script.contains("on_signal"))
        assertFalse(script.contains("interrupted_by_signal"))
    }

    @Test
    fun theHostVerdictParserPasses() {
        val includeDir = source("src/main/cpp/ghostlock/attack/cleanup.cpp").parentFile!!.parentFile!!
        val testSource = source("src/test/cpp/cleanup_verdict_test.cpp")
        val dir = Files.createTempDirectory("zw-verdict-test-").toFile()
        val binary = File(dir, "cleanup_verdict_test")
        val compile = ProcessBuilder(
            "g++",
            "-std=c++17",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I" + includeDir.absolutePath,
            testSource.absolutePath,
            "-o",
            binary.absolutePath,
        ).redirectErrorStream(true).start()
        val compileOutput = compile.inputStream.bufferedReader().use { it.readText() }
        assertTrue("g++ timed out", compile.waitFor(30, TimeUnit.SECONDS))
        assertEquals("g++ failed:\n$compileOutput", 0, compile.exitValue())
        val run = ProcessBuilder(binary.absolutePath).redirectErrorStream(true).start()
        val runOutput = run.inputStream.bufferedReader().use { it.readText() }
        assertTrue("verdict test timed out", run.waitFor(10, TimeUnit.SECONDS))
        assertEquals("verdict test failed:\n$runOutput", 0, run.exitValue())
        assertTrue(runOutput.contains("cleanup_verdict_test: ok"))
        dir.deleteRecursively()
    }
}
