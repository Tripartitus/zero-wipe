package com.tripartitus.zerowipe.root

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets

class GhostlockPortTest {

    private val kernel = "6.1.138-android14-11-g6ab8c9a86a33-ab14396278"

    private fun source(relative: String): File {
        val candidates = listOf(File(relative), File("root/$relative"))
        return candidates.firstOrNull { it.exists() }
            ?: error("missing path: $relative (looked in ${candidates.map { it.path }})")
    }

    @Test
    fun theStageListMatchesNativeEntryPoints() {
        val main = source("src/main/cpp/ghostlock/zw_main.cpp").readText()
        val entries = Regex("""stage == "([a-z]+)"""")
            .findAll(main)
            .map { it.groupValues[1] }
            .toList()
        assertEquals(listOf("prepare", "seccomp", "trigger", "write", "shell", "proof"), entries)
        assertEquals(RootStages.ALL.map { it.id }, entries)
    }

    @Test
    fun theNativeLibrariesAreStagedForArm64Only() {
        val candidates = listOf(
            File("src/main/jniLibs"),
            File("root/src/main/jniLibs"),
        )
        val jni = candidates.firstOrNull { it.isDirectory }
            ?: error("jniLibs directory is missing; looked in ${candidates.map { it.path }}")
        val abiDirs = jni.listFiles()?.filter { it.isDirectory }?.map { it.name }?.sorted().orEmpty()
        assertEquals(listOf("arm64-v8a"), abiDirs)
        val arm64 = File(jni, "arm64-v8a")
        for (name in listOf("libghostlock.so", "libghostlock32.so")) {
            val file = File(arm64, name)
            assertTrue("missing $name", file.isFile)
            assertTrue("$name is too small", file.length() > 100_000)
            val head = file.inputStream().use { it.readNBytes(20) }
            assertEquals("$name is not ELF", 0x7f, head[0].toInt())
            assertEquals("$name is not ELF", 'E'.code, head[1].toInt())
            assertEquals("$name is not ELF", 'L'.code, head[2].toInt())
            assertEquals("$name is not ELF", 'F'.code, head[3].toInt())
            if (name == "libghostlock.so") {
                assertEquals("libghostlock.so must be 64-bit", 2, head[4].toInt())
                // e_machine at offset 18, little-endian: EM_AARCH64 = 0xB7
                val machine = (head[18].toInt() and 0xff) or ((head[19].toInt() and 0xff) shl 8)
                assertEquals("libghostlock.so must be aarch64", 0xB7, machine)
            } else {
                assertEquals("libghostlock32.so must be 32-bit", 1, head[4].toInt())
                // EM_ARM = 0x28
                val machine = (head[18].toInt() and 0xff) or ((head[19].toInt() and 0xff) shl 8)
                assertEquals("libghostlock32.so must be arm", 0x28, machine)
            }
        }
    }

    @Test
    fun theDuchampProfileLoadsForTheExactKernel() {
        val text = source("src/main/assets/ghostlock_duchamp.json").readText()
        val root = MiniJson(text).parse() as? Map<*, *>
        assertNotNull(root)
        root!!
        assertEquals(3, (root["schema_version"] as Number).toInt())
        assertEquals(kernel, root["release"])
        assertEquals("ghostlock", root["mode"])
        assertEquals(false, root["safe_mode"])
        val devices = root["devices"] as Map<*, *>
        assertEquals(setOf("duchamp"), devices.keys)
        val ghostlock = root["ghostlock"] as Map<*, *>
        assertEquals("multicast_waiter", ghostlock["syscall"])
        assertEquals("compat", ghostlock["carrier"])
        val syscalls = ghostlock["syscalls"] as Map<*, *>
        val multicast = syscalls["multicast_waiter"] as Map<*, *>
        val compat = multicast["compat"] as Map<*, *>
        assertEquals("time64", compat["futex_abi"])
        assertEquals(72, (compat["waiter_off"] as Number).toInt())
        val execution = ghostlock["execution"] as Map<*, *>
        val consumer = execution["consumer"] as Map<*, *>
        assertEquals(1, (consumer["max_calls"] as Number).toInt())
        assertEquals(1, (consumer["burst_calls"] as Number).toInt())
        val kernelMap = root["kernel"] as Map<*, *>
        val symbols = kernelMap["symbols"] as Map<*, *>
        assertEquals("0x2001a68", symbols["init_cred"])
        val bundled = RootProfiles.parse(source("src/main/assets/root_profiles.json").readText())
        assertEquals(1, bundled.size)
        assertEquals(bundled.first().kernel, root["release"])
    }

    @Test
    fun noForbiddenRootManagerNamesInTheNativePort() {
        val banned = listOf(
            "kernelsu", "ksud", "magisk", "sgpatch", "liblk", "lkpatcher",
            "lk-unlock", "late-load",
        )
        val root = source("src/main/cpp/ghostlock")
        val textFiles = root.walkTopDown().filter { it.isFile && it.extension != "so" && it.name != "LICENSE" }
        for (file in textFiles) {
            val text = file.readText(StandardCharsets.UTF_8).lowercase()
            for (word in banned) {
                assertFalse("${file.path} contains $word", text.contains(word))
            }
        }
        for (name in listOf("libghostlock.so", "libghostlock32.so")) {
            val file = source("src/main/jniLibs/arm64-v8a/$name")
            val bytes = file.readBytes()
            val lower = String(bytes, StandardCharsets.ISO_8859_1).lowercase()
            for (word in banned) {
                assertFalse("$name contains $word", lower.contains(word))
            }
        }
    }
}
