package com.tripartitus.zerowipe.root

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class RootFoundationTest {

    private val kernel = "6.1.138-android14-11-g6ab8c9a86a33-ab14396278"

    private val duchamp = RootProfile(
        id = "duchamp-g6ab8c9a86a33",
        name = "POCO X6 Pro 5G",
        codename = "duchamp",
        model = "2311DRK48G",
        kernel = kernel,
        patch = "",
    )

    private fun facts(kernel: String = this.kernel, patch: String = "2026-10-01") =
        DeviceFacts(kernel = kernel, model = "Xiaomi 2311DRK48G", patch = patch, codename = "duchamp")

    private fun repoFile(relative: String): File {
        val candidates = listOf(File(relative), File("../$relative"), File("root/$relative"))
        return candidates.firstOrNull { it.exists() }
            ?: error("missing path: $relative (looked in ${candidates.map { it.path }})")
    }

    private fun repoHas(relative: String): Boolean {
        val candidates = listOf(File(relative), File("../$relative"), File("root/$relative"))
        return candidates.any { it.exists() }
    }

    private fun json(vararg entries: String): String =
        """{"version": 1, "profiles": [${entries.joinToString(",")}]}"""

    private fun entry(
        kernel: String = this.kernel,
        model: String = "2311DRK48G",
        name: String = "POCO X6 Pro 5G",
        id: String = "duchamp",
    ) = """{"id": "$id", "name": "$name", "codename": "duchamp", "model": "$model", "kernel": "$kernel", "patch": ""}"""

    // --- bundled list ---

    @Test
    fun theBundledFileHoldsTheDuchampProfile() {
        val text = File("src/main/assets/root_profiles.json").readText()
        val list = RootProfiles.parse(text)
        assertEquals(1, list.size)
        val profile = list.first()
        assertEquals("duchamp-g6ab8c9a86a33", profile.id)
        assertEquals(kernel, profile.kernel)
        assertEquals("duchamp", profile.codename)
        assertEquals("2311DRK48G", profile.model)
        assertEquals("POCO X6 Pro 5G", profile.name)
    }

    @Test
    fun anEmptyBundledListStillWorks() {
        val list = RootProfiles.parse("")
        assertTrue(list.isEmpty())
        val status = RootDecision.decide(facts(), list, RootAccess.NONE, null)
        assertEquals(RootState.UNSUPPORTED, status.state)
    }

    @Test
    fun aBrokenBundledListGivesAnEmptyListAndNoCrash() {
        assertTrue(RootProfiles.parse("{ this is not json").isEmpty())
        assertTrue(RootProfiles.parse("{\"profiles\": [").isEmpty())
        assertTrue(RootProfiles.parse("null").isEmpty())
        assertTrue(RootProfiles.parse("[]").isEmpty())
        assertEquals(
            RootState.UNSUPPORTED,
            RootDecision.decide(facts(), emptyList(), RootAccess.NONE, null).state,
        )
    }

    // --- exact kernel match ---

    @Test
    fun anExactKernelMatchPasses() {
        val status = RootDecision.decide(facts(), listOf(duchamp), RootAccess.NONE, null)
        assertEquals(RootState.PROFILE_MATCH, status.state)
        assertEquals(duchamp, (status as RootStatus.Matched).profile)
    }

    @Test
    fun aNearKernelMatchFails() {
        val near = listOf(
            kernel + "0",
            kernel + "-extra",
            kernel.replace("6.1.138", "6.1.139"),
            kernel.replace("android14", "android15"),
        )
        for (candidate in near) {
            assertNull(candidate, RootProfiles.match(listOf(duchamp), candidate))
            assertEquals(
                candidate,
                RootState.UNSUPPORTED,
                RootDecision.decide(facts(candidate), listOf(duchamp), RootAccess.NONE, null).state,
            )
        }
    }

    @Test
    fun aTruncatedKernelMatchFails() {
        val short = kernel.substring(0, kernel.length - 4)
        assertNull(RootProfiles.match(listOf(duchamp), short))
        assertEquals(
            RootState.UNSUPPORTED,
            RootDecision.decide(facts(short), listOf(duchamp), RootAccess.NONE, null).state,
        )
    }

    @Test
    fun anUnknownKernelFails() {
        val other = "6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k"
        assertNull(RootProfiles.match(listOf(duchamp), other))
        assertEquals(
            RootState.UNSUPPORTED,
            RootDecision.decide(facts(other), listOf(duchamp), RootAccess.NONE, null).state,
        )
    }

    @Test
    fun aKernelWithSpacesAroundItStillMatches() {
        val status = RootDecision.decide(facts("  $kernel\n"), listOf(duchamp), RootAccess.NONE, null)
        assertEquals(RootState.PROFILE_MATCH, status.state)
    }

    // --- built-in profile list (no remote feed) ---

    @Test
    fun theProfileListParserAcceptsGoodEntries() {
        val list = RootProfiles.parse(json(entry()))
        assertEquals(1, list.size)
        assertEquals(kernel, list.first().kernel)
        assertEquals(RootState.PROFILE_MATCH, RootDecision.decide(facts(), list, RootAccess.NONE, null).state)
    }

    @Test
    fun theProfileListParserRejectsBadEntries() {
        val bad = listOf(
            entry(kernel = "6.1.138"),
            entry(kernel = "not a kernel"),
            entry(kernel = ""),
            entry(model = ""),
            entry(name = ""),
            entry(id = ""),
            """{"id": "x", "name": "x", "model": "x", "kernel": 6}""",
            """{"only": "one"}""",
        )
        for (text in bad) {
            assertTrue(text, RootProfiles.parse(json(text)).isEmpty())
        }
    }

    @Test
    fun thereIsNoRemoteRootFeedInTheSources() {
        assertFalse(
            "RootFeed.kt must be gone",
            repoHas("src/main/java/com/tripartitus/zerowipe/root/RootFeed.kt"),
        )
        val files = listOf(
            "src/main/java/com/tripartitus/zerowipe/root/RootEngine.kt",
            "../app/src/main/java/com/tripartitus/zerowipe/RootActivity.kt",
            "../app/src/main/java/com/tripartitus/zerowipe/BootloaderActivity.kt",
            "../app/src/main/res/layout/activity_root.xml",
            "../app/src/main/res/values/strings.xml",
        )
        val banned = listOf(
            "zero-wipe-updates",
            "raw.githubusercontent",
            "httpurlconnection",
            "java.net.url",
            "rootfeed",
            "feedstore",
            "applyfeed",
            "rootcheckbutton",
            "rootfeedtext",
            "root_feed_",
            "root_check\"",
        )
        for (relative in files) {
            val text = repoFile(relative).readText().lowercase()
            for (word in banned) {
                assertFalse("$relative still contains $word", text.contains(word))
            }
        }
    }

    @Test
    fun everyRefreshUsesOnlyTheBuiltInList() {
        val engine = RootEngine(
            bundled = listOf(duchamp),
            facts = { facts() },
            access = { RootAccess.NONE },
        )
        val status = engine.refresh()
        assertEquals(RootState.PROFILE_MATCH, status.state)
        assertEquals(listOf(duchamp), engine.profiles())
        assertTrue(engine.log.entries().any { it.event == "match" && it.ok })
    }

    // --- three states ---

    @Test
    fun stateOneIsAProfileMatch() {
        val engine = RootEngine(
            bundled = listOf(duchamp),
            facts = { facts() },
            access = { RootAccess.NONE },
        )
        val status = engine.refresh()
        assertEquals(RootState.PROFILE_MATCH, status.state)
        assertEquals("POCO X6 Pro 5G", (status as RootStatus.Matched).profile.name)
    }

    @Test
    fun stateTwoIsRootAvailableWithoutAMatch() {
        val other = "6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k"
        for (access in listOf(RootAccess.BINARY, RootAccess.MANAGER)) {
            val status = RootDecision.decide(facts(other), listOf(duchamp), access, null)
            assertEquals(RootState.ROOT_AVAILABLE, status.state)
            assertEquals(access, (status as RootStatus.Rooted).access)
        }
    }

    @Test
    fun stateThreeIsNoMatchAndNoRoot() {
        val other = "6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k"
        val status = RootDecision.decide(facts(other), listOf(duchamp), RootAccess.NONE, null)
        assertEquals(RootState.UNSUPPORTED, status.state)
        assertTrue((status as RootStatus.Unsupported).reason.isNotBlank())
    }

    @Test
    fun suDetectionTellsRootApart() {
        assertEquals(RootAccess.NONE, RootDetection.from(false, false))
        assertEquals(RootAccess.BINARY, RootDetection.from(true, false))
        assertEquals(RootAccess.MANAGER, RootDetection.from(false, true))
        assertEquals(RootAccess.BINARY, RootDetection.from(true, true))
    }

    @Test
    fun theOwnerDeniedTheRootRequest() {
        var asked = 0
        val engine = RootEngine(
            bundled = listOf(duchamp),
            facts = { facts("6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k") },
            access = { RootAccess.BINARY },
            askRoot = {
                asked++
                RootAnswer.DENIED
            },
        )
        val status = engine.refresh()
        assertEquals(RootState.ROOT_AVAILABLE, status.state)
        assertEquals(RootAnswer.DENIED, engine.askForRoot())
        assertEquals(1, asked)
        assertEquals(RootState.ROOT_AVAILABLE, engine.status.state)
        assertTrue(engine.log.last(1).first().detail.contains("denied"))
    }

    @Test
    fun aKernelChangeDropsToStateThreeAndSaysWhy() {
        val newKernel = "6.1.140-android14-11-g000000000001-ab99999999"
        var last: String? = kernel
        val engine = RootEngine(
            bundled = listOf(duchamp),
            facts = { facts(newKernel) },
            access = { RootAccess.NONE },
            lastSupported = { last },
            rememberSupported = { last = it },
        )
        val status = engine.refresh()
        assertEquals(RootState.UNSUPPORTED, status.state)
        val reason = (status as RootStatus.Unsupported).reason
        assertTrue(reason.contains("changed"))
        assertEquals(kernel, last)
    }

    // --- the Run button ---

    @Test
    fun theRunButtonIsEnabledAndSaysWhatItDoes() {
        assertTrue(RootActions.RUN_ENABLED)
        assertTrue(RootActions.RUN_LINE.contains("stops before the root shell"))
        assertTrue(RootActions.RUN_LINE.contains("restores SELinux"))
    }

    // --- log ---

    @Test
    fun theLogHoldsTheStateTheMatchAndTheRequest() {
        val engine = RootEngine(
            bundled = listOf(duchamp),
            facts = { facts() },
            access = { RootAccess.NONE },
            askRoot = { RootAnswer.GRANTED },
        )
        engine.refresh()
        assertEquals(RootAnswer.GRANTED, engine.askForRoot())
        val events = engine.log.entries().map { it.event }
        assertTrue(events.contains("state"))
        assertTrue(events.contains("match"))
        assertTrue(events.contains("root request"))
        assertTrue(engine.log.entries().any { it.event == "match" && it.ok })
        assertTrue(engine.log.entries().any { it.detail.contains("granted") })
    }

    @Test
    fun theRootRequestParserReadsTheAnswer() {
        assertEquals(RootAnswer.GRANTED, RootRequest.read(0, "uid=0(root) gid=0(root)"))
        assertEquals(RootAnswer.DENIED, RootRequest.read(1, "Permission denied"))
        assertEquals(RootAnswer.DENIED, RootRequest.read(1, ""))
        assertEquals(RootAnswer.DENIED, RootRequest.read(0, "not allowed"))
        assertEquals(RootAnswer.FAILED, RootRequest.read(0, "su: no root manager"))
    }
}
