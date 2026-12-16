package com.tripartitus.zerowipe.powers

import com.tripartitus.zerowipe.root.RootAnswer
import com.tripartitus.zerowipe.root.RootProfile
import com.tripartitus.zerowipe.root.RootRequest
import com.tripartitus.zerowipe.root.RootStatus
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SelfGrantTest {

    private fun power(id: String): Power = SelfGrant.POWERS.first { it.id == id }

    private class FakeShell(private val answer: (String) -> String) {
        val commands = mutableListOf<String>()

        suspend fun run(command: String): String {
            commands.add(command)
            return answer(command)
        }
    }

    @Test
    fun theListHoldsTheFixedPowersAndNothingElse() {
        assertEquals(9, SelfGrant.POWERS.size)
        assertEquals(
            listOf(
                "android.permission.WRITE_SECURE_SETTINGS",
                "android.permission.READ_LOGS",
                "android.permission.DUMP",
                "android.permission.PACKAGE_USAGE_STATS",
                "android.permission.BATTERY_STATS",
                "android.permission.CHANGE_CONFIGURATION",
            ),
            SelfGrant.POWERS.filter { it.kind == PowerKind.PERMISSION }.map { it.name },
        )
        assertEquals(
            listOf("GET_USAGE_STATS", "MANAGE_EXTERNAL_STORAGE", "WRITE_SETTINGS"),
            SelfGrant.POWERS.filter { it.kind == PowerKind.APP_OP }.map { it.name },
        )
    }

    @Test
    fun theGrantCommandForEachPowerIsFixed() {
        val expected = listOf(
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
        assertEquals(expected, SelfGrant.POWERS.map { SelfGrant.grantCommand(it) })
    }

    @Test
    fun theCheckCommandForEachPowerIsFixed() {
        val expected = listOf(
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
        assertEquals(expected, SelfGrant.POWERS.map { SelfGrant.checkCommand(it) })
    }

    @Test
    fun aSilentGrantCommandMeansTheCommandFinished() {
        assertEquals(PowerState.GRANTED, SelfGrant.readGrant("").state)
        assertEquals(PowerState.GRANTED, SelfGrant.readGrant("  \n ").state)
    }

    @Test
    fun everyKnownFailureGetsItsOwnReason() {
        val cases = listOf(
            "Error: java.lang.SecurityException: Permission android.permission.READ_LOGS " +
                "is not a changeable permission type" to "changed by hand",
            "Error: Unknown operation string: FOO" to "does not know this power",
            "java.lang.SecurityException: uid 2000 does not have permission" to "shell user",
            "Error: Unknown package: com.tripartitus.zerowipe" to "not installed",
            "Error: inaccessible or not found" to "not on this phone",
        )
        for ((output, needle) in cases) {
            val result = SelfGrant.readGrant(output)
            assertEquals(output, PowerState.FAILED, result.state)
            assertTrue(output, result.message.contains(needle))
        }
    }

    @Test
    fun aMissingAnswerIsNeverTreatedAsGranted() {
        val result = SelfGrant.readState(power("read_logs"), "")
        assertEquals(PowerState.FAILED, result.state)
        assertTrue(result.message.contains("no answer", ignoreCase = true))
    }

    @Test
    fun theRealStateOfAPermissionIsRead() {
        assertEquals(
            PowerState.GRANTED,
            SelfGrant.readState(power("read_logs"), "granted\n").state,
        )
        assertEquals(
            PowerState.NOT_GRANTED,
            SelfGrant.readState(power("read_logs"), "denied").state,
        )
        assertEquals(
            PowerState.FAILED,
            SelfGrant.readState(power("read_logs"), "Error: Unknown permission: x").state,
        )
    }

    @Test
    fun theRealStateOfAnAppOpIsRead() {
        assertEquals(
            PowerState.GRANTED,
            SelfGrant.readState(power("op_usage"), "GET_USAGE_STATS: allow; time=+1h2m").state,
        )
        assertEquals(
            PowerState.NOT_GRANTED,
            SelfGrant.readState(power("op_usage"), "GET_USAGE_STATS: deny").state,
        )
        assertEquals(
            PowerState.NOT_GRANTED,
            SelfGrant.readState(power("op_storage"), "MANAGE_EXTERNAL_STORAGE: default").state,
        )
        assertEquals(
            PowerState.NOT_GRANTED,
            SelfGrant.readState(power("op_write"), "No operations.").state,
        )
        assertEquals(
            PowerState.FAILED,
            SelfGrant.readState(power("op_write"), "WRITE_SETTINGS: sometimes").state,
        )
    }

    @Test
    fun anAlreadyGrantedPowerIsDetectedOnTheFirstCheck() {
        assertEquals(
            PowerState.GRANTED,
            SelfGrant.readState(power("secure_settings"), "granted").state,
        )
        assertEquals(
            PowerState.GRANTED,
            SelfGrant.readState(power("op_storage"), "MANAGE_EXTERNAL_STORAGE: allow").state,
        )
    }

    @Test
    fun theSessionRunsNothingByItself() = runBlocking {
        val fake = FakeShell { "granted" }
        val session = SelfGrantSession { fake.run(it) }
        assertEquals(0, fake.commands.size)
        assertTrue(session.entries.isEmpty())
    }

    @Test
    fun aCheckRunsOneReadOnlyCommandPerPower() = runBlocking {
        val fake = FakeShell { command ->
            if (command.startsWith("pm check-permission")) "granted"
            else "${command.substringAfterLast(' ')}: allow"
        }
        val session = SelfGrantSession { fake.run(it) }
        val results = session.checkAll()
        assertEquals(9, fake.commands.size)
        assertEquals(SelfGrant.POWERS.map { SelfGrant.checkCommand(it) }, fake.commands)
        assertTrue(results.all { it.second.state == PowerState.GRANTED })
        assertEquals(9, session.entries.size)
    }

    @Test
    fun aGrantRunsTheCommandThenReadsTheRealState() = runBlocking {
        val fake = FakeShell { command ->
            when {
                command.startsWith("pm grant") -> ""
                command.startsWith("appops set") -> ""
                command.startsWith("pm check-permission") -> "granted"
                else -> "${command.substringAfterLast(' ')}: allow"
            }
        }
        val session = SelfGrantSession { fake.run(it) }
        val results = session.grantAll()
        assertEquals(18, fake.commands.size)
        assertEquals(18, session.entries.size)
        assertTrue(results.all { it.second.state == PowerState.GRANTED })
    }

    @Test
    fun aFailedGrantIsNotFollowedByACheck() = runBlocking {
        val fake = FakeShell {
            "Error: java.lang.SecurityException: not a changeable permission type"
        }
        val session = SelfGrantSession { fake.run(it) }
        val result = session.grant(power("read_logs"))
        assertEquals(PowerState.FAILED, result.state)
        assertEquals(1, fake.commands.size)
        assertEquals(SelfGrant.grantCommand(power("read_logs")), fake.commands.first())
    }

    @Test
    fun aMissingAdbGivesAFailedRowAndNotACrash() = runBlocking {
        val session = SelfGrantSession { throw java.io.IOException("ADB is not connected") }
        val results = session.checkAll()
        assertTrue(results.all { it.second.state == PowerState.FAILED })
        assertTrue(results.first().second.message.contains("ADB is not connected"))
        assertEquals(9, session.entries.size)
    }

    private val profile = RootProfile(
        id = "duchamp",
        name = "POCO X6 Pro 5G",
        codename = "duchamp",
        model = "2311DRK48G",
        kernel = "6.1.138-android14-11-g6ab8c9a86a33-ab14396278",
        patch = "",
    )

    @Test
    fun aProfileMatchAloneDoesNotOpenTheRootPath() {
        var asked = false
        val detector = PowersAccessDetector(
            refresh = { RootStatus.Matched(profile) },
            askRoot = {
                asked = true
                RootAnswer.DENIED
            },
        )
        val access = detector.detect()
        assertTrue("the detector must ask su for proof", asked)
        assertEquals(PowersPath.ADB, access.path)
        assertFalse(access.rootActive)
        assertEquals(RootAnswer.DENIED, access.rootAnswer)
    }

    @Test
    fun uidZeroOpensTheRootPathForMatchedAndRootedPhones() {
        for (status in listOf(
            RootStatus.Matched(profile),
            RootStatus.Rooted(com.tripartitus.zerowipe.root.RootAccess.BINARY),
        )) {
            val access = PowersAccessDetector(
                refresh = { status },
                askRoot = { RootAnswer.GRANTED },
            ).detect()
            assertEquals(PowersPath.ROOT, access.path)
            assertTrue(access.rootActive)
            assertEquals(RootAnswer.GRANTED, access.rootAnswer)
        }
    }

    @Test
    fun noRootOrAFailedProbeFallsBackToAdb() {
        val status = RootStatus.Matched(profile)
        for (answer in listOf(RootAnswer.DENIED, RootAnswer.FAILED)) {
            val access = PowersAccessDetector(
                refresh = { status },
                askRoot = { answer },
            ).detect()
            assertEquals(PowersPath.ADB, access.path)
            assertFalse(access.rootActive)
        }
        val failed = PowersAccessDetector(
            refresh = { status },
            askRoot = { throw IllegalStateException("su not found") },
        ).detect()
        assertEquals(PowersPath.ADB, failed.path)
        assertEquals(RootAnswer.FAILED, failed.rootAnswer)
    }

    @Test
    fun anUnsupportedPhoneNeverAsksForRootAndStaysOnAdb() {
        var asked = false
        val access = PowersAccessDetector(
            refresh = { RootStatus.Unsupported("no profile") },
            askRoot = {
                asked = true
                RootAnswer.GRANTED
            },
        ).detect()
        assertFalse(asked)
        assertEquals(PowersPath.ADB, access.path)
        assertFalse(access.rootActive)
        assertEquals(null, access.rootAnswer)
    }

    @Test
    fun theRootProbeNeedsUidZeroAndASuccessfulExit() {
        assertEquals(RootAnswer.GRANTED, RootRequest.read(0, "uid=0(root) gid=0(root)"))
        assertEquals(RootAnswer.DENIED, RootRequest.read(1, "permission denied"))
        assertEquals(RootAnswer.DENIED, RootRequest.read(1, "uid=0(root)"))
        assertEquals(RootAnswer.FAILED, RootRequest.read(0, "uid=2000(shell)"))
        assertEquals(RootAnswer.FAILED, RootRequest.read(0, ""))
    }

    @Test
    fun allGrantsAndTheThreeSystemOperationsUseTheRootPath() = runBlocking {
        val fake = FakeShell { command ->
            when {
                command.startsWith("pm grant") -> ""
                command.startsWith("appops set") -> ""
                command.startsWith("pm check-permission") -> "granted"
                else -> "${command.substringAfterLast(' ')}: allow"
            }
        }
        val session = SelfGrantSession(PowersPath.ROOT) { fake.run(it) }
        val results = session.grantAll()
        assertEquals(18, fake.commands.size)
        assertTrue(results.all { it.second.state == PowerState.GRANTED })
        assertTrue(session.entries.all { it.path == PowersPath.ROOT })

        val opPowers = SelfGrant.POWERS.filter { it.kind == PowerKind.APP_OP }
        assertEquals(3, opPowers.size)
        for (power in opPowers) {
            assertTrue(
                "missing root grant for ${power.name}",
                fake.commands.contains(SelfGrant.grantCommand(power)),
            )
            assertTrue(
                "missing root readback for ${power.name}",
                fake.commands.contains(SelfGrant.checkCommand(power)),
            )
        }
        for (power in SelfGrant.POWERS) {
            assertEquals(
                "exactly one root grant for ${power.id}",
                1,
                fake.commands.count { it == SelfGrant.grantCommand(power) },
            )
        }
    }

    @Test
    fun aRootCheckUsesTheRootPathForAllNinePowers() = runBlocking {
        val fake = FakeShell { command ->
            if (command.startsWith("pm check-permission")) "granted"
            else "${command.substringAfterLast(' ')}: allow"
        }
        val session = SelfGrantSession(PowersPath.ROOT) { fake.run(it) }
        val results = session.checkAll()
        assertEquals(9, fake.commands.size)
        assertEquals(SelfGrant.POWERS.map { SelfGrant.checkCommand(it) }, fake.commands)
        assertTrue(results.all { it.second.state == PowerState.GRANTED })
        assertTrue(session.entries.all { it.path == PowersPath.ROOT })
    }

    @Test
    fun aRootMissingAnswerDoesNotTellTheUserToConnectAdb() {
        val result = SelfGrant.readState(power("read_logs"), "", PowersPath.ROOT)
        assertEquals(PowerState.FAILED, result.state)
        assertTrue(result.message.contains("root shell"))
        assertFalse(result.message.contains("Connect ADB"))
    }

    @Test
    fun noCommandTouchesAnotherAppOrADangerousVerb() {
        val forbiddenWords = listOf(
            "uninstall", "disable", "suspend", "force-stop", "pm clear", "pm install",
            "setprop", "reboot", "rm ", "svc ",
        )
        val forbiddenPackages = listOf(
            "com.android.systemui", "com.android.settings", "com.google.android.gms",
            "com.android.phone", "com.aistra.hail",
        )
        for (power in SelfGrant.POWERS) {
            for (command in listOf(
                SelfGrant.grantCommand(power),
                SelfGrant.checkCommand(power),
            )) {
                for (word in forbiddenWords) {
                    assertFalse("$command must not contain $word", command.contains(word))
                }
                for (packageName in forbiddenPackages) {
                    assertFalse("$command must not touch $packageName", command.contains(packageName))
                }
                assertTrue(command.contains(SelfGrant.PACKAGE))
                val packages = Regex("com\\.[A-Za-z0-9_.]+").findAll(command).count()
                assertEquals("$command must name one package", 1, packages)
            }
        }
    }
}
