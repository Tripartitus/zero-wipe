package com.tripartitus.zerowipe.root

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class RootRunSafetyTest {

    private val kernel = "6.1.138-android14-11-g6ab8c9a86a33-ab14396278"

    private val duchamp = RootProfile(
        id = "duchamp-g6ab8c9a86a33",
        name = "POCO X6 Pro 5G",
        codename = "duchamp",
        model = "2311DRK48G",
        kernel = kernel,
        patch = "",
    )

    private fun allowed(command: String): GuardResult.Allowed =
        RootCommandGuard.check(command) as GuardResult.Allowed

    private fun refused(command: String): String =
        (RootCommandGuard.check(command) as GuardResult.Refused).reason

    // --- the command guard: allowed shapes ---

    @Test
    fun theThreeUsesAreAllowed() {
        assertEquals(
            RootUse.DATA_SIZE,
            allowed("du -sk /data/data/com.example.app").use,
        )
        assertEquals(
            RootUse.DATA_SIZE,
            allowed("du -sk /data/user/0/com.other.app/cache").use,
        )
        assertEquals(
            RootUse.CACHE_DELETE,
            allowed("rm -rf /data/data/com.example.app/cache").use,
        )
        assertEquals(
            RootUse.CACHE_DELETE,
            allowed("rm -rf /data/user/0/com.other.app/code_cache").use,
        )
        assertEquals(
            RootUse.SETTINGS_READ,
            allowed("settings get secure android_id").use,
        )
        assertEquals(
            RootUse.SETTINGS_READ,
            allowed("settings get global device_provisioned").use,
        )
        assertEquals(
            RootUse.SETTINGS_READ,
            allowed("settings get system screen_brightness").use,
        )
        assertEquals(RootUse.PROOF, allowed("id").use)
    }

    @Test
    fun thePowersCommandsAreAllowedOnlyForZeroWipe() {
        val grants = listOf(
            "pm grant com.tripartitus.zerowipe android.permission.WRITE_SECURE_SETTINGS",
            "pm grant com.tripartitus.zerowipe android.permission.READ_LOGS",
            "pm grant com.tripartitus.zerowipe android.permission.DUMP",
            "pm grant com.tripartitus.zerowipe android.permission.PACKAGE_USAGE_STATS",
            "pm grant com.tripartitus.zerowipe android.permission.BATTERY_STATS",
            "pm grant com.tripartitus.zerowipe android.permission.CHANGE_CONFIGURATION",
            "appops set com.tripartitus.zerowipe GET_USAGE_STATS allow",
            "appops set com.tripartitus.zerowipe MANAGE_EXTERNAL_STORAGE allow",
            "appops set com.tripartitus.zerowipe WRITE_SETTINGS allow",
        )
        for (command in grants) {
            val result = allowed(command)
            assertEquals(command, RootUse.POWER_GRANT, result.use)
            assertEquals(command, RootCommandGuard.OWN_PACKAGE, result.packageName)
        }
        val checks = listOf(
            "pm check-permission android.permission.WRITE_SECURE_SETTINGS com.tripartitus.zerowipe",
            "pm check-permission android.permission.READ_LOGS com.tripartitus.zerowipe",
            "pm check-permission android.permission.DUMP com.tripartitus.zerowipe",
            "pm check-permission android.permission.PACKAGE_USAGE_STATS com.tripartitus.zerowipe",
            "pm check-permission android.permission.BATTERY_STATS com.tripartitus.zerowipe",
            "pm check-permission android.permission.CHANGE_CONFIGURATION com.tripartitus.zerowipe",
            "appops get com.tripartitus.zerowipe GET_USAGE_STATS",
            "appops get com.tripartitus.zerowipe MANAGE_EXTERNAL_STORAGE",
            "appops get com.tripartitus.zerowipe WRITE_SETTINGS",
        )
        for (command in checks) {
            val result = allowed(command)
            assertEquals(command, RootUse.POWER_CHECK, result.use)
            assertEquals(command, RootCommandGuard.OWN_PACKAGE, result.packageName)
        }
    }

    @Test
    fun thePowersGuardRefusesOtherPackagesAndUnknownCommands() {
        val commands = listOf(
            "pm grant com.example.app android.permission.READ_LOGS",
            "pm grant com.tripartitus.zerowipe android.permission.INSTALL_PACKAGES",
            "pm check-permission android.permission.READ_LOGS com.example.app",
            "pm grant com.tripartitus.zerowipe android.permission.READ_LOGS extra",
            "pm grant com.tripartitus.zerowipe android.permission.READ_LOGS; reboot",
            "appops set com.example.app GET_USAGE_STATS allow",
            "appops set com.tripartitus.zerowipe GET_USAGE_STATS deny",
            "appops set com.tripartitus.zerowipe GET_USAGE_STATS allow extra",
            "appops set com.tripartitus.zerowipe INSTALL_PACKAGES allow",
            "appops get com.example.app GET_USAGE_STATS",
            "appops get com.tripartitus.zerowipe GET_USAGE_STATS extra",
            "pm install /data/local/tmp/x.apk",
            "pm clear com.tripartitus.zerowipe",
            "pm uninstall com.tripartitus.zerowipe",
        )
        for (command in commands) {
            assertTrue(command, RootCommandGuard.check(command) is GuardResult.Refused)
        }
    }

    @Test
    fun aReadReportsThePackageItTouches() {
        assertEquals(
            "com.example.app",
            allowed("du -sk /data/data/com.example.app").packageName,
        )
        assertEquals(
            "com.other.app",
            allowed("rm -rf /data/user/0/com.other.app/cache").packageName,
        )
    }

    // --- the command guard: refused shapes ---

    @Test
    fun everyDangerousVerbIsRefused() {
        val commands = listOf(
            "reboot",
            "reboot -p",
            "/system/bin/reboot",
            "shutdown",
            "mount -o rw,remount /system",
            "umount /data",
            "setenforce 0",
            "getenforce",
            "dd if=/dev/zero of=/data/local/tmp/x",
            "pm clear com.example.app",
            "pm uninstall com.example.app",
            "pm install /data/local/tmp/x.apk",
            "setprop ro.x y",
            "svc power reboot",
            "insmod /data/local/tmp/x.ko",
            "rmmod x",
            "chmod 777 /data/data/com.example.app",
            "chown 0:0 /data/data/com.example.app",
            "flash boot /dev/block/x",
        )
        for (command in commands) {
            assertTrue(command, RootCommandGuard.check(command) is GuardResult.Refused)
        }
    }

    @Test
    fun aDeleteOutsideACachePathIsRefused() {
        val commands = listOf(
            "rm -rf /data/data/com.example.app",
            "rm -rf /data/data/com.example.app/files",
            "rm -rf /cache",
            "rm -rf /data/data/../system/cache",
            "rm -rf /sdcard/cache",
            "rm -rf /data/data/com.example.app/cache/../files",
            "rm -r /data/data/com.example.app/cache",
        )
        for (command in commands) {
            assertTrue(command, RootCommandGuard.check(command) is GuardResult.Refused)
        }
    }

    @Test
    fun aSettingsWriteOrALockKeyIsRefused() {
        val commands = listOf(
            "settings put secure x 1",
            "settings delete secure x",
            "settings get secure lock_screen_lock_after_timeout",
            "settings get system lockscreen.disabled",
            "settings get vendor x",
            "settings get secure",
        )
        for (command in commands) {
            assertTrue(command, RootCommandGuard.check(command) is GuardResult.Refused)
        }
    }

    @Test
    fun aChainedCommandIsRefused() {
        val commands = listOf(
            "id; reboot",
            "id && reboot",
            "id | sh",
            "id > /data/local/tmp/x",
            "\$(reboot)",
            "`reboot`",
            "id\nreboot",
        )
        for (command in commands) {
            assertTrue(command, RootCommandGuard.check(command) is GuardResult.Refused)
        }
    }

    @Test
    fun theOwnPackageIsProtected() {
        assertTrue(
            RootCommandGuard.check("du -sk /data/data/${RootCommandGuard.OWN_PACKAGE}") is
                GuardResult.Refused,
        )
        assertTrue(
            RootCommandGuard.check("rm -rf /data/data/${RootCommandGuard.OWN_PACKAGE}/cache") is
                GuardResult.Refused,
        )
    }

    @Test
    fun anEmptyOrPaddedCommandIsRefused() {
        assertTrue(RootCommandGuard.check("") is GuardResult.Refused)
        assertTrue(RootCommandGuard.check("   ") is GuardResult.Refused)
        assertTrue(RootCommandGuard.check("id ") is GuardResult.Refused)
        assertTrue(RootCommandGuard.check(" id") is GuardResult.Refused)
        assertTrue(RootCommandGuard.check("id  ") is GuardResult.Refused)
        assertTrue(RootCommandGuard.check("du  -sk /data/data/com.example.app") is GuardResult.Refused)
        assertTrue(
            RootCommandGuard.check("du -sk /data/data/" + "a".repeat(300)) is
                GuardResult.Refused,
        )
    }

    @Test
    fun anUnknownShapeIsRefused() {
        val commands = listOf(
            "ls /data/data/com.example.app",
            "cat /data/data/com.example.app/files/x",
            "find /data/data/com.example.app",
            "du -sh /data/data/com.example.app",
            "id uid=0",
            "whoami",
            "su",
        )
        for (command in commands) {
            assertTrue(command, RootCommandGuard.check(command) is GuardResult.Refused)
        }
    }

    // --- the staged runner ---

    private class RecordingExecutor(
        private val answer: (RootStage) -> StageOutcome = { StageOutcome.Ok },
    ) : RootExecutor {
        val stages = ArrayList<String>()

        override fun run(stage: RootStage, timeoutMs: Long): StageOutcome {
            stages += stage.id
            return answer(stage)
        }
    }

    @Test
    fun theStagesRunInTheFixedOrder() {
        val executor = RecordingExecutor()
        val run = RootRunSession(RootLog(), executor).run()
        assertTrue(run is RunResult.Success)
        assertEquals(RootStages.ALL.map { it.id }, executor.stages)
    }

    @Test
    fun aFailedStageStopsTheRunAndSkipsTheRest() {
        val executor = RecordingExecutor { stage ->
            if (stage.id == "trigger") StageOutcome.Failed("the kernel refused the write")
            else StageOutcome.Ok
        }
        val log = RootLog()
        val run = RootRunSession(log, executor).run()
        assertTrue(run is RunResult.Stopped)
        val stopped = run as RunResult.Stopped
        assertEquals("trigger", stopped.stage?.id)
        assertEquals("the kernel refused the write", stopped.message)
        assertEquals(listOf("prepare", "seccomp", "trigger"), executor.stages)
        assertTrue(log.entries().any { !it.ok && it.detail.contains("trigger") })
    }

    @Test
    fun aTimedOutStageStopsTheRunAndNeverRetries() {
        val executor = RecordingExecutor { stage ->
            if (stage.id == "seccomp") StageOutcome.TimedOut else StageOutcome.Ok
        }
        val run = RootRunSession(RootLog(), executor).run()
        assertTrue(run is RunResult.Stopped)
        assertEquals("seccomp", (run as RunResult.Stopped).stage?.id)
        assertEquals(listOf("prepare", "seccomp"), executor.stages)
    }

    @Test
    fun aShellTimeoutNamesTheAppKillAndAsksForReboot() {
        val executor = RecordingExecutor { stage ->
            if (stage.id == "shell") StageOutcome.TimedOut else StageOutcome.Ok
        }
        val run = RootRunSession(RootLog(), executor).run()
        assertTrue(run is RunResult.Stopped)
        val stopped = run as RunResult.Stopped
        assertEquals("shell", stopped.stage?.id)
        assertEquals(
            listOf("prepare", "seccomp", "trigger", "write", "shell"),
            executor.stages,
        )
        assertTrue(stopped.message.contains("cleanup stage timed out after 90 s"))
        assertTrue(stopped.message.contains("app sent SIGKILL"))
        assertTrue(stopped.message.contains("Reboot the phone now"))
    }

    @Test
    fun theTotalTimeLimitStopsTheRun() {
        var now = 0L
        val executor = RecordingExecutor {
            now += 60L
            StageOutcome.Ok
        }
        val run = RootRunSession(
            log = RootLog(),
            executor = executor,
            clock = { now },
            budget = RootBudget(stageMs = 30_000L, totalMs = 100L),
        ).run()
        assertTrue(run is RunResult.Stopped)
        assertEquals(RootStages.ALL[2].id, (run as RunResult.Stopped).stage?.id)
        assertEquals(RootStages.ALL.take(2).map { it.id }, executor.stages)
        assertTrue(run.message.contains("time"))
    }

    @Test
    fun theLogKeepsTheNewestTwoHundredLines() {
        val log = RootLog()
        repeat(250) { log.add("stage", "line $it") }
        assertEquals(200, log.entries().size)
        assertTrue(log.entries().last().detail == "line 249")
        assertTrue(log.entries().first().detail == "line 50")
    }

    // --- the gate and the two confirmations ---

    @Test
    fun runIsOpenOnlyOnAnExactMatch() {
        assertTrue(RootRunGate.check(RootStatus.Matched(duchamp)) is RunGate.Open)
        assertTrue(
            RootRunGate.check(RootStatus.Rooted(RootAccess.BINARY)) is RunGate.Closed,
        )
        assertTrue(
            RootRunGate.check(RootStatus.Unsupported("no match")) is RunGate.Closed,
        )
    }

    @Test
    fun theOwnerMustAcceptBothConfirmations() {
        assertFalse(RootConsent().allowsRun())
        assertFalse(RootConsent(warningAccepted = true).allowsRun())
        assertFalse(RootConsent(secondAccepted = true).allowsRun())
        assertTrue(RootConsent(true, true).allowsRun())
    }

    @Test
    fun theWarningTextKeepsTheRiskAndWhatTheBuildDoesAndDoesNotDo() {
        val text = RootConsent.warningText()
        assertTrue(text.contains(RootConsent.RISK))
        assertTrue(text.contains(RootConsent.REBOOT_LINE))
        assertTrue(text.contains("has not been tested on a real phone for this kernel"))
        assertTrue(text.contains("lose data or brick"))
        assertTrue(text.contains("Reboot at once if cleanup fails"))
        assertTrue(text.contains("What this build does:"))
        assertTrue(text.contains("What it does not do:"))
        for (line in RootConsent.GIVES + RootConsent.DOES_NOT) {
            assertTrue(text.contains(line))
        }
        assertTrue(RootConsent.FIRST_CHECK.contains("not been tested on a real phone"))
        assertTrue(RootConsent.SECOND_CHECK.contains("starts no root shell"))
        assertTrue(RootConsent.SECOND_CHECK.contains("reboot"))
    }

    // --- the guarded root shell ---

    @Test
    fun theRootShellRunsOnlyAllowedCommandsAndLogsThem() {
        val log = RootLog()
        val executed = ArrayList<String>()
        val shell = RootShell(log) { command ->
            executed += command
            "ok"
        }
        assertTrue(shell.run("du -sk /data/data/com.example.app") is ShellAnswer.Output)
        assertEquals(1, executed.size)
        assertTrue(shell.run("reboot") is ShellAnswer.Refused)
        assertEquals(1, executed.size)
        assertTrue(shell.run("rm -rf /data/data/com.example.app/files") is ShellAnswer.Refused)
        assertEquals(1, executed.size)
        assertTrue(log.entries().any { it.event == "root command" && it.ok })
        assertTrue(log.entries().any { it.event == "root command" && !it.ok })
    }

    // --- the port profile parses like 2.4 ---

    @Test
    fun thePortProfileParsesTheSameWay() {
        val port = RootProfiles.parse(File("src/test/resources/ghostlock_port_profile.json").readText())
        val bundled = RootProfiles.parse(File("src/main/assets/root_profiles.json").readText())
        assertEquals(1, port.size)
        assertEquals(1, bundled.size)
        assertEquals(bundled.first(), port.first())
        assertEquals(kernel, port.first().kernel)
        assertEquals(
            RootState.PROFILE_MATCH,
            RootDecision.decide(
                DeviceFacts(kernel, "Xiaomi 2311DRK48G", "2026-10-01", "duchamp"),
                port,
                RootAccess.NONE,
                null,
            ).state,
        )
    }
}
