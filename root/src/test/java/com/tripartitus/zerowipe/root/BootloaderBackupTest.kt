package com.tripartitus.zerowipe.root

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class BootloaderBackupTest {

    private val kernel = "6.1.138-android14-11-g6ab8c9a86a33-ab14396278"
    private val model = "POCO X6 Pro 5G, 2311DRK48G"

    private fun source(relative: String): File {
        val candidates = listOf(File(relative), File("root/$relative"))
        return candidates.firstOrNull { it.exists() }
            ?: error("missing path: $relative (looked in ${candidates.map { it.path }})")
    }

    private fun tempDir(): File = Files.createTempDirectory("zw-bootloader-test-").toFile()

    private fun writeImages(dir: File, a: ByteArray, b: ByteArray) {
        dir.mkdirs()
        File(dir, "lk_a.img").writeBytes(a)
        File(dir, "lk_b.img").writeBytes(b)
    }

    private fun sampleDir(): File {
        val dir = tempDir()
        writeImages(dir, ByteArray(256) { (it % 251).toByte() }, ByteArray(512) { (it * 3 % 247).toByte() })
        return dir
    }

    // --- partition name list ---

    @Test
    fun partitionNameListIsLkAAndLkBInBothKotlinAndNative() {
        assertEquals(listOf("lk_a", "lk_b"), BootloaderBackup.PARTITIONS)
        assertEquals("lk_a.img", BootloaderBackup.imageName("lk_a"))
        assertEquals("lk_b.img", BootloaderBackup.imageName("lk_b"))
        for (name in listOf("lk_a", "lk_b")) {
            val info = BackupFileInfo(name, "$name.img", 8, "0".repeat(64))
            assertEquals("$name.img", BootloaderBackup.imageFile(tempDir(), name).name)
            assertEquals(8, info.size)
        }

        val header = source("src/main/cpp/ghostlock/attack/bootloader_backup.hpp").readText()
        val match = Regex("""kPartitions\[2\]\s*=\s*\{([^}]*)\}""").find(header)
        assertNotNull("native partition list is missing", match)
        val nativeNames = Regex("\"([a-z0-9_]+)\"").findAll(match!!.groupValues[1])
            .map { it.groupValues[1] }.toList()
        assertEquals(BootloaderBackup.PARTITIONS, nativeNames)

        val native = source("src/main/cpp/ghostlock/attack/bootloader_backup.cpp").readText()
        assertTrue(native.contains("/dev/block/by-name/"))
        assertTrue(native.contains("/dev/block/platform"))
        assertTrue(native.contains("/by-name/"))
        assertTrue(native.contains("BLKGETSIZE64"))
        assertTrue(native.contains("open(path, O_RDONLY | O_CLOEXEC)"))
        assertFalse("partitions must never be opened for writing", native.contains("O_RDWR"))
        assertTrue(native.contains("strerror"))
        val victim = source("src/main/cpp/ghostlock/session/victim_process.cpp").readText()
        assertTrue(victim.contains("cmd == 'B'"))
        val main = source("src/main/cpp/ghostlock/zw_main.cpp").readText()
        assertTrue(main.contains("run_bootloader_backup"))
        assertTrue(main.contains("ZW_BOOTLOADER_DIR") || main.contains("bootloader_backup_dir"))
    }

    @Test
    fun backupKeepsEverySyscallPathInAStackBuffer() {
        val native = source("src/main/cpp/ghostlock/attack/bootloader_backup.cpp").readText()
        // 4.0 passed heap std::string pointers to open() in the rooted child and
        // got EFAULT. No path syscall may take a .c_str() pointer now.
        assertTrue(native.contains("char by_name[kPath]"))
        assertTrue(native.contains("format_path("))
        assertFalse(
            "open() must not take a heap std::string pointer",
            Regex("""open\([^;\n]*\.c_str\(\)""").containsMatchIn(native),
        )
        assertFalse(
            "path syscalls must not take a heap std::string pointer",
            Regex("""(readlink|lstat|stat|opendir|openat)\([^;\n]*\.c_str\(\)""")
                .containsMatchIn(native),
        )
        assertTrue(native.contains("std::array<unsigned char, kChunk> buffer"))
        assertTrue(native.contains("O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC"))
        // Only the staging file may be opened for writing.
        val writeCompacts = native.replace(Regex("\\s+"), " ")
        assertEquals(2, Regex("O_WRONLY").findAll(native).count())
        assertTrue(writeCompacts.contains("open(part_path, O_WRONLY"))
        assertTrue(writeCompacts.contains("raw_openat(AT_FDCWD, part_path, O_WRONLY"))
    }

    @Test
    fun backupHasStackFallbacksAndLogsTheFailedPathDiagnostics() {
        val native = source("src/main/cpp/ghostlock/attack/bootloader_backup.cpp").readText()
        for (method in listOf(
            "by-name",
            "readlink",
            "by-name-dirfd",
            "stat-devnum",
            "platform-by-name",
            "sysfs-dev",
            "proc-partitions",
        )) {
            assertTrue("missing open method $method", native.contains("\"$method\""))
        }
        assertTrue(native.contains("/proc/partitions"))
        assertTrue(native.contains("SYS_openat"))
        assertTrue(native.contains("stat-devnum"))
        assertTrue(native.contains("/sys/class/block/%s/dev"))
        assertTrue(native.contains("/dev/block/%u:%u"))
        assertTrue(native.contains("lstat("))
        assertTrue(native.contains("readlink("))
        assertTrue(native.contains("stat("))
        assertTrue(native.contains("/proc/self/attr/current"))
        assertTrue(native.contains("/proc/self/ns/mnt"))
        assertTrue(native.contains("getuid()"))
        assertTrue(native.contains("open ok method="))
        assertTrue(native.contains("open failed method="))
        assertTrue(native.contains("saved file=%s bytes=%llu method=%s source=%s"))
        assertTrue(native.contains("open path=%s method=%s size_source=%s"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun unknownPartitionNameIsRejected() {
        BootloaderBackup.imageName("boot_a")
    }

    // --- path and hash format ---

    @Test
    fun pathFormatMatchesTheAndroidDataFolder() {
        val external = File("/storage/emulated/0/Android/data/com.tripartitus.zerowipe/files")
        assertEquals(
            "storage/emulated/0/Android/data/com.tripartitus.zerowipe/files/bootloader/lk_a.img",
            BootloaderBackup.displayPath(external, "lk_a"),
        )
        assertEquals(
            "storage/emulated/0/Android/data/com.tripartitus.zerowipe/files/bootloader/lk_b.img",
            BootloaderBackup.displayPath(external, "lk_b"),
        )
    }

    @Test
    fun sha256IsLowercaseSixtyFourHex() {
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            BootloaderBackup.sha256("abc".toByteArray(Charsets.UTF_8)),
        )
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            BootloaderBackup.sha256(ByteArray(0)),
        )
        val hash = BootloaderBackup.sha256(ByteArray(1024) { 7 })
        assertEquals(64, hash.length)
        assertTrue(Regex(BootloaderBackup.SHA256_REGEX).matches(hash))

        val file = File(tempDir(), "x.bin")
        file.writeBytes("abc".toByteArray(Charsets.UTF_8))
        assertEquals(BootloaderBackup.sha256("abc".toByteArray(Charsets.UTF_8)), BootloaderBackup.sha256(file))
    }

    @Test
    fun manifestLineFormatHasHashNameAndSize() {
        val dir = sampleDir()
        val check = BootloaderBackup.readFiles(dir) as BackupCheck.Verified
        val a = check.files.first { it.partition == "lk_a" }
        assertEquals("lk_a.img", a.name)
        assertEquals(256L, a.size)
        assertEquals(64, a.sha256.length)
        assertTrue(Regex(BootloaderBackup.SHA256_REGEX).matches(a.sha256))
        assertEquals("${a.sha256}  lk_a.img  size=256", BootloaderBackup.hashLine(a))

        val manifest = BootloaderBackup.formatManifest(check.files, model, kernel, 1234567890L)
        val lines = manifest.trim().lines()
        assertEquals("zerowipe-bootloader-backup 1", lines[0])
        assertEquals("model=$model", lines[1])
        assertEquals("kernel=$kernel", lines[2])
        assertEquals("created=1234567890", lines[3])
        assertEquals(BootloaderBackup.hashLine(check.files[0]), lines[4])
        assertEquals(BootloaderBackup.hashLine(check.files[1]), lines[5])
        val parsed = BootloaderBackup.parseManifest(manifest)
        assertNotNull(parsed)
        assertEquals(1234567890L, parsed!!.createdAt)
        assertEquals(check.files, parsed.files)
        assertEquals(model, parsed.model)
        assertEquals(kernel, parsed.kernel)
    }

    // --- backup verification logic ---

    @Test
    fun backupHashesBothFilesWritesRecordAndVerifiesByReRead() {
        val dir = sampleDir()
        val firstRead = BootloaderBackup.readFiles(dir)
        assertTrue(firstRead is BackupCheck.Verified)
        val expected = (firstRead as BackupCheck.Verified).files

        val created = BootloaderBackup.createAndVerify(
            dir = dir,
            model = model,
            kernel = kernel,
            expected = expected,
            createdAt = 4242L,
        )
        assertTrue("backup must verify: $created", created is BackupCheck.Verified)
        created as BackupCheck.Verified
        assertEquals(4242L, created.createdAt)
        assertEquals(2, created.files.size)
        assertEquals(listOf("lk_a", "lk_b"), created.files.map { it.partition })
        assertEquals(listOf(256L, 512L), created.files.map { it.size })
        assertEquals(BootloaderBackup.sha256(File(dir, "lk_a.img")), created.files[0].sha256)
        assertEquals(BootloaderBackup.sha256(File(dir, "lk_b.img")), created.files[1].sha256)
        assertTrue(BootloaderBackup.manifestFile(dir).isFile)
        assertEquals(created.manifestText, BootloaderBackup.manifestFile(dir).readText())

        val existing = BootloaderBackup.verifyExisting(dir)
        assertTrue("saved backup must verify: $existing", existing is BackupCheck.Verified)
        existing as BackupCheck.Verified
        assertEquals(created.files, existing.files)
        assertEquals(4242L, existing.createdAt)
    }

    @Test
    fun createRefusesWhenSavedCopyDoesNotMatchTheReadFile() {
        val dir = sampleDir()
        val expected = (BootloaderBackup.readFiles(dir) as BackupCheck.Verified).files
        val wrong = expected.map {
            if (it.partition == "lk_b") it.copy(sha256 = "0".repeat(64)) else it
        }
        val check = BootloaderBackup.createAndVerify(dir, model, kernel, wrong, 1L)
        assertTrue(check is BackupCheck.Refused)
        assertTrue((check as BackupCheck.Refused).reason.contains("lk_b.img"))
        assertFalse(BootloaderBackup.manifestFile(dir).exists())
        assertTrue(BootloaderBackup.verifyExisting(dir) is BackupCheck.Refused)
    }

    @Test
    fun tamperedFileIsRefusedAfterTheBackupWasVerified() {
        val dir = sampleDir()
        assertTrue(BootloaderBackup.createAndVerify(dir, model, kernel, createdAt = 1L) is BackupCheck.Verified)
        val file = File(dir, "lk_b.img")
        val bytes = file.readBytes()
        bytes[10] = (bytes[10].toInt() xor 0x55).toByte()
        file.writeBytes(bytes)

        val check = BootloaderBackup.verifyExisting(dir)
        assertTrue(check is BackupCheck.Refused)
        val refused = check as BackupCheck.Refused
        assertTrue(refused.reason.contains("lk_b.img"))
        assertTrue(refused.reason.contains("does not match"))
        assertFalse(BootloaderUnlockGate.laterStepsAllowed(check))
        assertEquals(BootloaderUnlockGate.LOCKED, BootloaderUnlockGate.nextStepMessage(check))
    }

    @Test
    fun missingOrEmptyFileIsRefused() {
        val dir = sampleDir()
        assertTrue(BootloaderBackup.createAndVerify(dir, model, kernel, createdAt = 1L) is BackupCheck.Verified)

        File(dir, "lk_a.img").delete()
        val missing = BootloaderBackup.verifyExisting(dir)
        assertTrue(missing is BackupCheck.Refused)
        assertTrue((missing as BackupCheck.Refused).reason.contains("lk_a.img"))

        File(dir, "lk_a.img").writeBytes(ByteArray(0))
        val empty = BootloaderBackup.verifyExisting(dir)
        assertTrue(empty is BackupCheck.Refused)
        assertTrue((empty as BackupCheck.Refused).reason.contains("empty"))
    }

    @Test
    fun badManifestIsRefused() {
        val dir = sampleDir()
        assertTrue(BootloaderBackup.createAndVerify(dir, model, kernel, createdAt = 5L) is BackupCheck.Verified)
        val manifestFile = BootloaderBackup.manifestFile(dir)
        val good = manifestFile.readText()

        manifestFile.writeText(good.replace("zerowipe-bootloader-backup 1", "zerowipe-bootloader-backup 2"))
        assertTrue(BootloaderBackup.verifyExisting(dir) is BackupCheck.Refused)

        manifestFile.writeText(good.replace(Regex("([0-9a-f]{64})  lk_a"), "ABC  lk_a"))
        assertTrue(BootloaderBackup.verifyExisting(dir) is BackupCheck.Refused)

        manifestFile.writeText(good.lines().filterNot { it.contains("lk_b.img") }.joinToString("\n"))
        assertTrue(BootloaderBackup.verifyExisting(dir) is BackupCheck.Refused)

        manifestFile.writeText(good.replace("size=512", "size=511"))
        assertTrue(BootloaderBackup.verifyExisting(dir) is BackupCheck.Refused)

        manifestFile.writeText(good.replace("size=256", "size=0"))
        assertTrue(BootloaderBackup.verifyExisting(dir) is BackupCheck.Refused)

        manifestFile.writeText(good + "\n$good")
        assertTrue(BootloaderBackup.verifyExisting(dir) is BackupCheck.Refused)

        manifestFile.writeText("")
        assertTrue(BootloaderBackup.verifyExisting(dir) is BackupCheck.Refused)

        assertNull(BootloaderBackup.parseManifest(good.replace("created=5", "created=abc")))
        assertNull(BootloaderBackup.parseManifest(good.replace("created=5", "created=-1")))
    }

    // --- refusal when no verified backup ---

    @Test
    fun laterStepsAreRefusedWhenNoBackupExists() {
        val empty = tempDir()
        val missing = File(empty, "not-there")
        for (dir in listOf(empty, missing)) {
            val check = BootloaderBackup.verifyExisting(dir)
            assertTrue(check is BackupCheck.Refused)
            assertFalse(BootloaderUnlockGate.laterStepsAllowed(check))
            assertEquals(BootloaderUnlockGate.LOCKED, BootloaderUnlockGate.nextStepMessage(check))
            assertFalse(BootloaderUnlockGate.nextStepMessage(check).contains("Next step comes"))
        }
        val noRecord = sampleDir()
        assertTrue(BootloaderBackup.verifyExisting(noRecord) is BackupCheck.Refused)
        assertFalse(BootloaderUnlockGate.laterStepsAllowed(BootloaderBackup.verifyExisting(noRecord)))
    }

    @Test
    fun verifiedBackupUnlocksOnlyTheLaterStepMessage() {
        val dir = sampleDir()
        val check = BootloaderBackup.createAndVerify(dir, model, kernel, createdAt = 9L)
        assertTrue(check is BackupCheck.Verified)
        assertTrue(BootloaderUnlockGate.laterStepsAllowed(check))
        assertEquals(
            "Backup done. Step 2 and Step 3 are ready below.",
            BootloaderUnlockGate.nextStepMessage(check),
        )
        assertEquals(
            BootloaderUnlockGate.REBOOT_FIRST,
            BootloaderUnlockGate.nextStepMessage(check, cleanupConfirmed = false),
        )
        assertEquals(BootloaderPatch.NEXT_LATER, "Step 2 done. Step 3 is below.")
    }

    // --- warning word and run outcome ---

    @Test
    fun warningWordMustBeTypedExactly() {
        assertEquals("UNLOCK", BootloaderWarningGate.WORD)
        assertTrue(BootloaderWarningGate.allows("UNLOCK"))
        assertTrue(BootloaderWarningGate.allows("  UNLOCK "))
        assertFalse(BootloaderWarningGate.allows(""))
        assertFalse(BootloaderWarningGate.allows("unlock"))
        assertFalse(BootloaderWarningGate.allows("UNLOCKED"))
        assertFalse(BootloaderWarningGate.allows("UNLOC"))
        assertFalse(BootloaderWarningGate.allows("NOLOCK"))
    }

    @Test
    fun cleanupOutcomeOnlyCountsAsConfirmedOnTheSuccessVerdict() {
        val good = "Stopped at shell: Stopped before the root shell: the upstream shell stage " +
            "starts a root manager, which ZeroWipe never includes. No root shell and no root " +
            "access are kept. Cleanup uid=0 (uid=0). Exit code 32. Step result: policy repair " +
            "succeeded in 1 attempt(s); SELinux enforcing restore: wrote=1, readback=unreadable " +
            "(read denied, treated as enforcing)."
        assertTrue(BootloaderRunOutcome.cleanupConfirmed(good))
        assertFalse(
            BootloaderRunOutcome.cleanupConfirmed(
                good.replace("succeeded in 1 attempt(s)", "failed after 8/8 attempts") +
                    " Reboot the phone now.",
            ),
        )
        assertFalse(BootloaderRunOutcome.cleanupConfirmed(good + " Reboot the phone now."))
        assertFalse(BootloaderRunOutcome.cleanupConfirmed("Stopped at trigger: trigger failed"))
        assertFalse(BootloaderRunOutcome.cleanupConfirmed("The stage timed out."))
    }
}
