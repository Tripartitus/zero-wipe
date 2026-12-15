package com.tripartitus.zerowipe.root

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * ZeroWipe 4.6 test-only bootloader patcher tests. The real-backup writer test
 * uses ZW_BACKUP_DIR when provided and is skipped in public CI because verified
 * backups are never committed to a public repository.
 */
class Bootloader46Test {

    private fun fixtureDir(): File? {
        val env = System.getenv("ZW_BACKUP_DIR")
        if (env.isNullOrBlank()) return null
        return File(env)
    }

    private fun tempDir(): File = Files.createTempDirectory("zw-bootloader46-test-").toFile()

    private fun sampleFile(
        partition: String,
        patched: Boolean,
        shaOverride: String? = null,
        sizeOverride: Long? = null,
    ): BootloaderTestFile {
        val name = BootloaderTest46.fileName(partition, patched)
        val expected = BootloaderTest46.expectedSha(partition, patched)
        return BootloaderTestFile(
            name = name,
            size = sizeOverride ?: BootloaderTest46.SIZE,
            sha256 = shaOverride ?: expected,
            expectedSha256 = expected,
        )
    }

    @Test
    fun writePathIsHardLockedInThisBuild() {
        assertFalse(BootloaderTest46.WRITE_ENABLED)
        assertFalse(BootloaderTest46.writeAllowed())
        assertFalse(BootloaderTest46.writeConfirmAllowed("WRITE", true))
        assertFalse(BootloaderTest46.writeConfirmAllowed("WRITE", false))
        assertFalse(BootloaderTest46.writeConfirmAllowed("write", true))
        assertFalse(BootloaderTest46.writeConfirmAllowed("RESTORE", true))
        assertEquals(
            "Writing is turned off in this build until the patched file is checked.",
            BootloaderTest46.WRITE_LOCK_NOTE,
        )
        assertTrue(
            BootloaderTest46.writeEnvBlocked(
                mapOf("ZW_BOOTLOADER_WRITE_DIR" to "/data/local/tmp/stage"),
            ),
        )
        assertTrue(
            BootloaderTest46.writeEnvBlocked(
                mapOf(
                    "ZW_BOOTLOADER_DIR" to "/data/local/tmp/backup",
                    "ZW_BOOTLOADER_WRITE_SHA_A" to Bootloader45.SHA_A,
                ),
            ),
        )
        assertFalse(BootloaderTest46.writeEnvBlocked(emptyMap()))
        assertFalse(
            BootloaderTest46.writeEnvBlocked(
                mapOf("ZW_BOOTLOADER_DIR" to "/data/local/tmp/backup"),
            ),
        )
    }

    @Test
    fun reportShowsEveryFileNameSizeAndSha256AndNoKeyMaterial() {
        val files = BootloaderBackup.PARTITIONS.flatMap { partition ->
            listOf(
                sampleFile(partition, patched = false),
                sampleFile(partition, patched = true),
            )
        }
        val report = BootloaderTest46.formatReport(
            appVersion = "4.6",
            versionCode = 21L,
            codename = "duchamp",
            build = "V816.0.3.0.UNLEUXM",
            buildFingerprint = "Xiaomi/duchamp/duchamp:14/UKQ1.231003.002/V816.0.3.0.UNLEUXM:user/release-keys",
            slotSuffix = "_a",
            activePartition = "lk_a",
            patchMode = BootloaderTest46.PATCH_MODE,
            folderDisplay = BootloaderTest46.folderDisplay("com.tripartitus.zerowipe"),
            files = files,
        )
        assertTrue(report.contains("self-check: OK"))
        assertTrue(report.contains("patch mode: ${BootloaderTest46.PATCH_MODE}"))
        assertTrue(report.contains("app version: 4.6 (versionCode 21)"))
        assertTrue(report.contains("phone codename: duchamp"))
        assertTrue(report.contains("phone build: V816.0.3.0.UNLEUXM"))
        assertTrue(report.contains("slot suffix: _a"))
        assertTrue(report.contains("active slot file: lk_a.img"))
        assertTrue(report.contains("tested slots: lk_a, lk_b"))
        assertTrue(
            report.contains("Android/data/com.tripartitus.zerowipe/files/bootloader-test/"),
        )
        assertTrue(report.contains("lk_a-original.img"))
        assertTrue(report.contains("lk_b-original.img"))
        assertTrue(report.contains("lk_a-patched.img"))
        assertTrue(report.contains("lk_b-patched.img"))
        assertTrue(report.contains("16,777,216 bytes (16777216 B)"))
        assertTrue(report.contains(Bootloader45.ORIGINAL_SHA_A))
        assertTrue(report.contains(Bootloader45.ORIGINAL_SHA_B))
        assertTrue(report.contains(Bootloader45.SHA_A))
        assertTrue(report.contains(Bootloader45.SHA_B))
        assertFalse(report.contains(Bootloader45.KEY_FINGERPRINT))
        assertFalse(report.contains(Bootloader45.KEY_MODULUS_SHA256))
        assertFalse(report.contains(Bootloader45.PUBLIC_KEY_MODULUS_HEX))
        assertFalse(report.contains("BEGIN", ignoreCase = true))
        assertFalse(report.contains("public key", ignoreCase = true))
        assertFalse(report.contains("fingerprint of", ignoreCase = true))
    }

    @Test
    fun mismatchedPatchedHashShowsSelfCheckFailed() {
        val files = BootloaderBackup.PARTITIONS.flatMap { partition ->
            listOf(
                sampleFile(partition, patched = false),
                sampleFile(partition, patched = true),
            )
        }.map { file ->
            if (file.name == BootloaderTest46.NAME_A_PATCHED) {
                file.copy(sha256 = "0".repeat(64))
            } else {
                file
            }
        }
        val report = BootloaderTest46.formatReport(
            appVersion = "4.6",
            versionCode = 21L,
            codename = "duchamp",
            build = "test-build",
            buildFingerprint = "test-fingerprint",
            slotSuffix = "_a",
            activePartition = "lk_a",
            patchMode = BootloaderTest46.PATCH_MODE,
            folderDisplay = BootloaderTest46.folderDisplay("com.tripartitus.zerowipe"),
            files = files,
        )
        assertTrue(report.contains("self-check: FAILED"))
        assertTrue(report.contains("failures:"))
        assertTrue(report.contains("lk_a-patched.img: SHA-256 is ${"0".repeat(64)}"))
        assertTrue(report.contains("expected ${Bootloader45.SHA_A}"))
    }

    @Test
    fun wrongSizeShowsSelfCheckFailed() {
        val files = BootloaderBackup.PARTITIONS.flatMap { partition ->
            listOf(
                sampleFile(partition, patched = false),
                sampleFile(partition, patched = true),
            )
        }.map { file ->
            if (file.name == BootloaderTest46.NAME_B_ORIGINAL) {
                file.copy(size = 1234L)
            } else {
                file
            }
        }
        val report = BootloaderTest46.formatReport(
            appVersion = "4.6",
            versionCode = 21L,
            codename = "duchamp",
            build = "test-build",
            buildFingerprint = "test-fingerprint",
            slotSuffix = "_a",
            activePartition = "lk_a",
            patchMode = BootloaderTest46.PATCH_MODE,
            folderDisplay = BootloaderTest46.folderDisplay("com.tripartitus.zerowipe"),
            files = files,
        )
        assertTrue(report.contains("self-check: FAILED"))
        assertTrue(report.contains("lk_b-original.img: size is 1234 bytes"))
        assertTrue(report.contains("expected 16,777,216 bytes"))
    }

    @Test
    fun writerWithoutValidBackupSavesLogAndFailsSelfCheck() {
        val dir = tempDir()
        val backupDir = tempDir()
        try {
            val result = BootloaderTestWriter.run(
                dir = dir,
                backupDir = backupDir,
                appVersion = "4.6",
                versionCode = 21L,
                codename = "duchamp",
                build = "test-build",
                buildFingerprint = "test-fingerprint",
                slotSuffix = "_a",
                activePartition = "lk_a",
                packageName = "com.tripartitus.zerowipe",
            )
            assertFalse(result.selfCheckOk)
            assertTrue(result.summary.contains("self-check: FAILED"))
            assertTrue(result.logFile.isFile)
            assertTrue(result.logFile.readText().contains("self-check: FAILED"))
            assertTrue(result.files.contains(result.logFile))
            for (name in BootloaderTest46.FILE_NAMES) {
                assertFalse(File(dir, name).exists())
            }
        } finally {
            dir.deleteRecursively()
            backupDir.deleteRecursively()
        }
    }

    @Test
    fun writerSavesFourExactFilesAndLogFromRealBackups() {
        val fixtures = fixtureDir()
        val sourceA = fixtures?.let { File(it, "lk_a.img") }
        val sourceB = fixtures?.let { File(it, "lk_b.img") }
        assumeTrue(
            "real backup fixtures are not present; skipped in public CI",
            sourceA != null &&
                sourceB != null &&
                sourceA.isFile &&
                sourceB.isFile,
        )
        val backupDir = tempDir()
        val dir = tempDir()
        try {
            sourceA!!.copyTo(File(backupDir, "lk_a.img"))
            sourceB!!.copyTo(File(backupDir, "lk_b.img"))
            val verified = BootloaderBackup.createAndVerify(
                dir = backupDir,
                model = "fixture",
                kernel = "fixture",
            )
            assertTrue("fixture backup must verify: $verified", verified is BackupCheck.Verified)
            val result = BootloaderTestWriter.run(
                dir = dir,
                backupDir = backupDir,
                appVersion = "4.6",
                versionCode = 21L,
                codename = "duchamp",
                build = "V816.0.3.0.UNLEUXM",
                buildFingerprint = "Xiaomi/duchamp/duchamp:14/UKQ1.231003.002/V816.0.3.0.UNLEUXM:user/release-keys",
                slotSuffix = "_a",
                activePartition = "lk_a",
                packageName = "com.tripartitus.zerowipe",
            )
            assertTrue(result.summary, result.selfCheckOk)
            assertTrue(result.summary.contains("self-check: OK"))
            assertNotNull(result.logFile)
            assertTrue(result.logFile.isFile)

            val expected = mapOf(
                BootloaderTest46.NAME_A_ORIGINAL to Bootloader45.ORIGINAL_SHA_A,
                BootloaderTest46.NAME_B_ORIGINAL to Bootloader45.ORIGINAL_SHA_B,
                BootloaderTest46.NAME_A_PATCHED to Bootloader45.SHA_A,
                BootloaderTest46.NAME_B_PATCHED to Bootloader45.SHA_B,
            )
            for ((name, sha) in expected) {
                val file = File(dir, name)
                assertTrue("$name must exist", file.isFile)
                assertEquals("$name size", 16_777_216L, file.length())
                assertEquals("$name SHA-256", sha, BootloaderBackup.sha256(file))
                assertTrue(result.summary.contains(name))
                assertTrue(result.summary.contains(sha))
                assertTrue(result.files.contains(file))
            }
            assertEquals(5, result.files.size)
            assertEquals(BootloaderTest46.LOG_NAME, result.logFile.name)
            val log = result.logFile.readText()
            assertTrue(log.contains("app version: 4.6 (versionCode 21)"))
            assertTrue(log.contains("phone codename: duchamp"))
            assertTrue(log.contains("phone build: V816.0.3.0.UNLEUXM"))
            assertTrue(log.contains("slot suffix: _a"))
            assertTrue(log.contains("active slot file: lk_a.img"))
            assertTrue(log.contains("patch mode: ${BootloaderTest46.PATCH_MODE}"))
            for (sha in expected.values) assertTrue(log.contains(sha))
            assertFalse(log.contains(Bootloader45.KEY_FINGERPRINT))
            assertFalse(log.contains(Bootloader45.KEY_MODULUS_SHA256))
            assertFalse(log.contains(Bootloader45.PUBLIC_KEY_MODULUS_HEX))

            // The original backups in files/bootloader/ remain unchanged.
            val after = BootloaderBackup.verifyExisting(backupDir)
            assertTrue(after is BackupCheck.Verified)
        } finally {
            dir.deleteRecursively()
            backupDir.deleteRecursively()
        }
    }
}
