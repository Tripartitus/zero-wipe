package com.tripartitus.zerowipe.root

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Unit tests for ZeroWipe 4.5 Step 3: exact hash checks, wrong-file refusal,
 * typed confirmation, write + re-read verification, and restore.
 */
class BootloaderWriteTest {

    private fun tempDir(): File = Files.createTempDirectory("zw-bootloader-write-test-").toFile()

    private fun sha(bytes: ByteArray): String = BootloaderBackup.sha256(bytes)

    private fun sampleBytes(seed: Int) = ByteArray(4096) { index ->
        ((index * 31 + seed * 17) % 251).toByte()
    }

    private fun sampleExpected(a: ByteArray, b: ByteArray): Map<String, String> = linkedMapOf(
        "lk_a" to sha(a),
        "lk_b" to sha(b),
    )

    private fun sampleOriginals(a: ByteArray, b: ByteArray): Map<String, String> = linkedMapOf(
        "lk_a" to sha(a + byteArrayOf(1)),
        "lk_b" to sha(b + byteArrayOf(2)),
    )

    private fun nativeOk(
        bytes: Long = Bootloader45.SIZE,
        verified: Boolean = true,
    ): NativeWriteResult = NativeWriteResult(
        reply = "ok",
        slots = linkedMapOf(
            "lk_a" to NativeSlotResult("ok", 0, bytes, wrote = true, verified = verified),
            "lk_b" to NativeSlotResult("ok", 0, bytes, wrote = true, verified = verified),
        ),
    )

    // --- recorded values and constants ---

    @Test
    fun recordedHashesAndNamesAreTheExactPatchedFiles() {
        assertEquals("lk_a-patched.img", Bootloader45.NAME_A)
        assertEquals("lk_b-patched.img", Bootloader45.NAME_B)
        assertEquals(16_777_216L, Bootloader45.SIZE)
        assertEquals(
            "d953a730ff91d11d04fd0cd602dda60d019b36f5a69d2b8c829ec5d21eb62d77",
            Bootloader45.SHA_A,
        )
        assertEquals(
            "8819a0e09c018fe4f107b6e7a4885747d5f0dd2bedf16269de994484e572b014",
            Bootloader45.SHA_B,
        )
        assertEquals(
            "a67c683b218e90934b4b6e1fe84f9cfbfc02a60449544af3c340a34cf40a44ec",
            Bootloader45.ORIGINAL_SHA_A,
        )
        assertEquals(
            "7d65db654c31ed2510aece705cd995408002b9b0229cc29286072a5b07b0bb4a",
            Bootloader45.ORIGINAL_SHA_B,
        )
        assertEquals(
            "e74ae35b911fd9e3c9965cafdfac0614a7deca3d91aab066243a8bf0dbc517d8",
            Bootloader45.KEY_FINGERPRINT,
        )
        assertEquals(64, Bootloader45.KEY_FINGERPRINT.length)
        assertEquals(64, Bootloader45.KEY_MODULUS_SHA256.length)
        assertEquals("lk_a-patched.img", Bootloader45.fileName("lk_a"))
        assertEquals("lk_b-patched.img", Bootloader45.fileName("lk_b"))
        assertEquals("lk_a.img", Bootloader45.stagedName("lk_a"))
        assertEquals("lk_b.img", Bootloader45.stagedName("lk_b"))
        assertEquals(mapOf("lk_a" to Bootloader45.SHA_A, "lk_b" to Bootloader45.SHA_B), Bootloader45.EXPECTED)
        assertEquals(
            mapOf("lk_a" to Bootloader45.ORIGINAL_SHA_A, "lk_b" to Bootloader45.ORIGINAL_SHA_B),
            Bootloader45.ORIGINAL,
        )
    }

    // --- hash-check refusal and wrong-file refusal ---

    @Test
    fun exactHashAndSizeIsAcceptedForEachSlot() {
        val a = sampleBytes(1)
        val b = sampleBytes(2)
        val expected = sampleExpected(a, b)
        val originals = sampleOriginals(a, b)

        val okA = BootloaderWriteImages.check(
            "lk_a", "lk_a-patched.img", Bootloader45.SIZE, expected.getValue("lk_a"), expected, originals,
        )
        assertTrue("exact lk_a hash must pass", okA.ok)
        assertNull(okA.reason)
        assertEquals(expected.getValue("lk_a"), okA.sha256)

        val okB = BootloaderWriteImages.check(
            "lk_b", "lk_b-patched.img", Bootloader45.SIZE, expected.getValue("lk_b"), expected, originals,
        )
        assertTrue("exact lk_b hash must pass", okB.ok)
        assertNull(okB.reason)
    }

    @Test
    fun anyOtherHashIsRefusedAndNothingIsWritten() {
        val a = sampleBytes(1)
        val b = sampleBytes(2)
        val expected = sampleExpected(a, b)
        val originals = sampleOriginals(a, b)
        val wrongHash = sha(ByteArray(16) { 9 })

        val wrong = BootloaderWriteImages.check(
            "lk_a", "random.img", Bootloader45.SIZE, wrongHash, expected, originals,
        )
        assertFalse(wrong.ok)
        assertNotNull(wrong.reason)
        assertTrue(wrong.reason!!.contains("Hash check failed"))
        assertTrue(wrong.reason!!.contains(expected.getValue("lk_a")))
        assertTrue(wrong.reason!!.contains(wrongHash))
        assertTrue(wrong.reason!!.contains("Nothing was written"))

        // An empty file and an oversized file are refused before the hash check.
        val empty = BootloaderWriteImages.check(
            "lk_a", "empty.img", 0L, expected.getValue("lk_a"), expected, originals,
        )
        assertFalse(empty.ok)
        assertTrue(empty.reason!!.contains("empty"))

        val large = BootloaderWriteImages.check(
            "lk_a", "big.img", Bootloader45.SIZE + 1L, expected.getValue("lk_a"), expected, originals,
        )
        assertFalse(large.ok)
        assertTrue(large.reason!!.contains("16,777,216"))
        assertTrue(large.reason!!.contains("Nothing was written"))

        val short = BootloaderWriteImages.check(
            "lk_a", "short.img", Bootloader45.SIZE - 1L, expected.getValue("lk_a"), expected, originals,
        )
        assertFalse(short.ok)
        assertTrue(short.reason!!.contains("Size check failed"))

        val malformed = BootloaderWriteImages.check(
            "lk_a", "hash.img", Bootloader45.SIZE, "not-a-hash", expected, originals,
        )
        assertFalse(malformed.ok)
        assertTrue(malformed.reason!!.contains("SHA-256"))
    }

    @Test
    fun wrongSlotFileAndOriginalBackupAreRefusedWithPlainReasons() {
        val a = sampleBytes(1)
        val b = sampleBytes(2)
        val expected = sampleExpected(a, b)
        val originals = sampleOriginals(a, b)

        val swapped = BootloaderWriteImages.check(
            "lk_a", "lk_b-patched.img", Bootloader45.SIZE, expected.getValue("lk_b"), expected, originals,
        )
        assertFalse(swapped.ok)
        assertTrue(swapped.reason!!.contains("lk_b patched file"))
        assertTrue(swapped.reason!!.contains("lk_a-patched.img"))
        assertTrue(swapped.reason!!.contains("Nothing was written"))

        val swappedB = BootloaderWriteImages.check(
            "lk_b", "lk_a-patched.img", Bootloader45.SIZE, expected.getValue("lk_a"), expected, originals,
        )
        assertFalse(swappedB.ok)
        assertTrue(swappedB.reason!!.contains("lk_a patched file"))

        val backupA = BootloaderWriteImages.check(
            "lk_a", "lk_a.img", Bootloader45.SIZE, originals.getValue("lk_a"), expected, originals,
        )
        assertFalse(backupA.ok)
        assertTrue(backupA.reason!!.contains("original backup"))
        assertTrue(backupA.reason!!.contains("Nothing was written"))

        val backupB = BootloaderWriteImages.check(
            "lk_b", "lk_b.img", Bootloader45.SIZE, originals.getValue("lk_b"), expected, originals,
        )
        assertFalse(backupB.ok)
        assertTrue(backupB.reason!!.contains("original backup"))
    }

    @Test
    fun byteCheckComputesTheHashAndRefusesATamperedPatchedFile() {
        val a = sampleBytes(4)
        val b = sampleBytes(5)
        val expected = sampleExpected(a, b)
        val originals = sampleOriginals(a, b)

        val ok = BootloaderWriteImages.checkBytes(
            "lk_a", "lk_a-patched.img", a, expected, originals, requiredSize = a.size.toLong(),
        )
        assertTrue(ok.ok)
        assertEquals(sha(a), ok.sha256)

        val bad = a.copyOf()
        bad[bad.size / 2] = (bad[bad.size / 2].toInt() xor 0x01).toByte()
        val refused = BootloaderWriteImages.checkBytes(
            "lk_a", "lk_a-patched.img", bad, expected, originals, requiredSize = bad.size.toLong(),
        )
        assertFalse(refused.ok)
        assertTrue(refused.reason!!.contains("Hash check failed"))
    }

    // --- confirmation gate ---

    @Test
    fun writeConfirmNeedsTheExactWordAndThePlainConfirmBox() {
        assertTrue(BootloaderWriteGate.typedWordOk("WRITE"))
        assertTrue(BootloaderWriteGate.typedWordOk("  WRITE "))
        assertFalse(BootloaderWriteGate.typedWordOk(""))
        assertFalse(BootloaderWriteGate.typedWordOk("write"))
        assertFalse(BootloaderWriteGate.typedWordOk("WRITE!"))
        assertFalse(BootloaderWriteGate.typedWordOk("WRIT"))
        assertFalse(BootloaderWriteGate.typedWordOk("UNLOCK"))

        assertTrue(BootloaderWriteGate.confirmAllowed("WRITE", checked = true))
        assertFalse("unchecked box must block", BootloaderWriteGate.confirmAllowed("WRITE", checked = false))
        assertFalse(BootloaderWriteGate.confirmAllowed("write", checked = true))
        assertFalse(BootloaderWriteGate.confirmAllowed("", checked = true))
        assertFalse(BootloaderWriteGate.confirmAllowed("WRITE", checked = false))
    }

    @Test
    fun restoreConfirmNeedsRestoreWordAndBox() {
        assertTrue(BootloaderWriteGate.restoreTypedWordOk("RESTORE"))
        assertTrue(BootloaderWriteGate.restoreTypedWordOk("  RESTORE "))
        assertFalse(BootloaderWriteGate.restoreTypedWordOk("WRITE"))
        assertFalse(BootloaderWriteGate.restoreTypedWordOk("restore"))
        assertFalse(BootloaderWriteGate.restoreTypedWordOk("RESTORED"))
        assertTrue(BootloaderWriteGate.restoreConfirmAllowed("RESTORE", checked = true))
        assertFalse(BootloaderWriteGate.restoreConfirmAllowed("RESTORE", checked = false))
        assertFalse(BootloaderWriteGate.restoreConfirmAllowed("WRITE", checked = true))
    }

    // --- native result parsing ---

    @Test
    fun nativeWriteResultParsesTheReplyAndBothSlots() {
        val text = """
            zerowipe-bootloader-write-result 1
            reply=ok
            lk_a_status=ok
            lk_a_errno=0
            lk_a_bytes=16777216
            lk_a_wrote=yes
            lk_a_verified=yes
            lk_b_status=ok
            lk_b_errno=0
            lk_b_bytes=16777216
            lk_b_wrote=yes
            lk_b_verified=yes
        """.trimIndent()
        val parsed = BootloaderWriteResult.parse(text)
        assertNotNull(parsed)
        parsed!!
        assertEquals("ok", parsed.reply)
        assertEquals("ok", parsed.slots.getValue("lk_a").status)
        assertTrue(parsed.slots.getValue("lk_a").verified)
        assertTrue(parsed.slots.getValue("lk_a").wrote)
        assertEquals(16_777_216L, parsed.slots.getValue("lk_b").bytes)
        assertTrue(parsed.slots.getValue("lk_b").verified)

        assertNull(BootloaderWriteResult.parse("bad header\nreply=ok"))
        assertNull(BootloaderWriteResult.parse(text.replace("lk_b_verified=yes", "lk_b_verified=maybe")))
        assertNull(BootloaderWriteResult.parse(text.replace("lk_a_bytes=16777216", "lk_a_bytes=-1")))
        assertNull(BootloaderWriteResult.parse(text.lines().filterNot { it.startsWith("lk_b_status") }.joinToString("\n")))
    }

    // --- write + re-read compare logic ---

    @Test
    fun writeVerificationPassesOnlyWhenBothNativeAndReadbackHashesMatch() {
        val expected = linkedMapOf("lk_a" to "a".repeat(64), "lk_b" to "b".repeat(64))
        val readback = mapOf("lk_a" to "a".repeat(64), "lk_b" to "b".repeat(64))
        val result = BootloaderWriteVerifier.evaluate(
            WriteOperation.WRITE, expected, nativeOk(), readback,
        )
        assertTrue(result.ok)
        assertNull(result.failedPartition)
        assertTrue(result.message.contains("Write verified"))
        assertTrue(result.message.contains("lk_a and lk_b"))
    }

    @Test
    fun anyReadbackMismatchStopsAndSaysWhichSlot() {
        val expected = linkedMapOf("lk_a" to "a".repeat(64), "lk_b" to "b".repeat(64))
        val badA = BootloaderWriteVerifier.evaluate(
            WriteOperation.WRITE,
            expected,
            nativeOk(),
            mapOf("lk_a" to "c".repeat(64), "lk_b" to "b".repeat(64)),
        )
        assertFalse(badA.ok)
        assertEquals("lk_a", badA.failedPartition)
        assertTrue(badA.message.contains("Write stopped"))
        assertTrue(badA.message.contains("lk_a"))
        assertTrue(badA.message.contains("does not match"))
        assertTrue(badA.message.contains("Do not continue"))
        assertFalse(badA.message.contains("Write verified"))

        val badB = BootloaderWriteVerifier.evaluate(
            WriteOperation.WRITE,
            expected,
            nativeOk(),
            mapOf("lk_a" to "a".repeat(64), "lk_b" to "d".repeat(64)),
        )
        assertFalse(badB.ok)
        assertEquals("lk_b", badB.failedPartition)
        assertTrue(badB.message.contains("Write stopped: lk_b"))

        val missingB = BootloaderWriteVerifier.evaluate(
            WriteOperation.WRITE,
            expected,
            nativeOk(),
            mapOf("lk_a" to "a".repeat(64), "lk_b" to null),
        )
        assertFalse(missingB.ok)
        assertEquals("lk_b", missingB.failedPartition)
        assertTrue(missingB.message.contains("missing"))

        // A native "verified" flag without a matching app hash must still fail.
        val nativeOnly = BootloaderWriteVerifier.evaluate(
            WriteOperation.WRITE,
            expected,
            nativeOk(),
            mapOf("lk_a" to "a".repeat(64), "lk_b" to "b".repeat(64) + "x"),
        )
        assertFalse(nativeOnly.ok)
    }

    @Test
    fun nativeMismatchOrMissingResultStopsTheWrite() {
        val expected = linkedMapOf("lk_a" to "a".repeat(64), "lk_b" to "b".repeat(64))
        val readback = mapOf("lk_a" to "a".repeat(64), "lk_b" to "b".repeat(64))

        val noResult = BootloaderWriteVerifier.evaluate(WriteOperation.WRITE, expected, null, readback)
        assertFalse(noResult.ok)
        assertTrue(noResult.message.contains("no result"))
        assertTrue(noResult.message.contains("Do not continue"))

        val timeout = BootloaderWriteVerifier.evaluate(
            WriteOperation.WRITE,
            expected,
            NativeWriteResult("timeout", emptyMap()),
            readback,
        )
        assertFalse(timeout.ok)
        assertTrue(timeout.message.contains("timeout"))

        val mismatch = NativeWriteResult(
            reply = "ok",
            slots = linkedMapOf(
                "lk_a" to NativeSlotResult("verify-mismatch", 0, 16_777_216L, true, false),
                "lk_b" to NativeSlotResult("not-attempted", 0, 0, false, false),
            ),
        )
        val stopped = BootloaderWriteVerifier.evaluate(WriteOperation.WRITE, expected, mismatch, readback)
        assertFalse(stopped.ok)
        assertEquals("lk_a", stopped.failedPartition)
        assertEquals("verify-mismatch", stopped.failedStatus)
        assertTrue(stopped.message.contains("Write stopped: lk_a"))
        assertTrue(stopped.message.contains("mismatch"))

        val sourceMismatch = NativeWriteResult(
            reply = "ok",
            slots = linkedMapOf(
                "lk_a" to NativeSlotResult("source-hash-mismatch", 0, 0, false, false),
                "lk_b" to NativeSlotResult("not-attempted", 0, 0, false, false),
            ),
        )
        val refused = BootloaderWriteVerifier.evaluate(WriteOperation.WRITE, expected, sourceMismatch, readback)
        assertFalse(refused.ok)
        assertEquals("lk_a", refused.failedPartition)
        assertTrue(refused.message.contains("staged file does not match"))

        val notVerified = BootloaderWriteVerifier.evaluate(
            WriteOperation.WRITE,
            expected,
            nativeOk(verified = false),
            readback,
        )
        assertFalse(notVerified.ok)
        assertEquals("lk_a", notVerified.failedPartition)
        assertTrue(notVerified.message.contains("did not confirm"))
    }

    // --- staging, restore, backups untouched ---

    @Test
    fun stagePrepareCopiesAndVerifiesBothSourcesThenRestorePlanUsesBackupHashes() {
        val dir = tempDir()
        val backupDir = File(dir, "bootloader").apply { mkdirs() }
        val a = sampleBytes(7)
        val b = sampleBytes(8)
        File(backupDir, "lk_a.img").writeBytes(a)
        File(backupDir, "lk_b.img").writeBytes(b)
        val manifest = BootloaderBackup.createAndVerify(
            backupDir, "POCO X6 Pro 5G, 2311DRK48G", "test-kernel", createdAt = 42L,
        )
        assertTrue(manifest is BackupCheck.Verified)
        manifest as BackupCheck.Verified
        val restoreExpected = BootloaderWritePlan.restoreExpected(manifest)
        assertNotNull(restoreExpected)
        assertEquals(mapOf("lk_a" to sha(a), "lk_b" to sha(b)), restoreExpected)

        // Stage the restore sources (the backup files) and verify the copies.
        val stage = File(dir, "write-stage")
        val prepared = BootloaderWriteStage.prepare(
            stage,
            linkedMapOf(
                "lk_a" to BootloaderBackup.imageFile(backupDir, "lk_a"),
                "lk_b" to BootloaderBackup.imageFile(backupDir, "lk_b"),
            ),
            restoreExpected!!,
            requiredSize = a.size.toLong(),
        )
        assertTrue(prepared.isSuccess)
        val staged = prepared.getOrThrow()
        assertEquals(listOf("lk_a.img", "lk_b.img"), staged.map { it.name })
        assertEquals(sha(a), BootloaderBackup.sha256(File(stage, "lk_a.img")))
        assertEquals(sha(b), BootloaderBackup.sha256(File(stage, "lk_b.img")))

        // The original backups are untouched and still verify after staging.
        val after = BootloaderBackup.verifyExisting(backupDir)
        assertTrue(after is BackupCheck.Verified)
        assertEquals(sha(a), BootloaderBackup.sha256(File(backupDir, "lk_a.img")))
        assertEquals(sha(b), BootloaderBackup.sha256(File(backupDir, "lk_b.img")))
        assertEquals(manifest.files, (after as BackupCheck.Verified).files)
    }

    @Test
    fun stagePrepareRefusesAWrongSourceHashBeforeAnyWrite() {
        val dir = tempDir()
        val a = sampleBytes(9)
        val b = sampleBytes(10)
        val sources = linkedMapOf(
            "lk_a" to File(dir, "a.img").apply { writeBytes(a) },
            "lk_b" to File(dir, "b.img").apply { writeBytes(b) },
        )
        val expected = linkedMapOf(
            "lk_a" to sha(a),
            "lk_b" to "0".repeat(64),
        )
        val stage = File(dir, "stage")
        val result = BootloaderWriteStage.prepare(stage, sources, expected)
        assertTrue(result.isFailure)
        val reason = result.exceptionOrNull()?.message.orEmpty()
        assertTrue(reason.contains("lk_b"))
        assertTrue(reason.contains("does not match"))
        assertTrue(reason.contains("Nothing was written"))
        assertFalse(File(stage, "lk_a.img").exists())
        assertFalse(File(stage, "lk_b.img").exists())
    }

    @Test
    fun restorePlanRefusesAnIncompleteOrMalformedBackupRecord() {
        val dir = tempDir()
        val a = sampleBytes(11)
        val b = sampleBytes(12)
        File(dir, "lk_a.img").writeBytes(a)
        File(dir, "lk_b.img").writeBytes(b)
        val check = BootloaderBackup.createAndVerify(dir, "model", "kernel", createdAt = 1L)
            as BackupCheck.Verified
        assertNotNull(BootloaderWritePlan.restoreExpected(check))

        val one = check.copy(files = listOf(check.files.first()))
        assertNull(BootloaderWritePlan.restoreExpected(one))

        val badName = check.copy(files = listOf(
            check.files.first().copy(name = "other.img"),
            check.files.last(),
        ))
        assertNull(BootloaderWritePlan.restoreExpected(badName))

        val badHash = check.copy(files = listOf(
            check.files.first().copy(sha256 = "ABC"),
            check.files.last(),
        ))
        assertNull(BootloaderWritePlan.restoreExpected(badHash))

        val zeroSize = check.copy(files = listOf(
            check.files.first().copy(size = 0L),
            check.files.last(),
        ))
        assertNull(BootloaderWritePlan.restoreExpected(zeroSize))
    }

    @Test
    fun restoreVerificationUsesTheOriginalBackupHashesAndRequiresBoth() {
        val a = sampleBytes(13)
        val b = sampleBytes(14)
        val expected = mapOf("lk_a" to sha(a), "lk_b" to sha(b))
        val readback = mapOf("lk_a" to sha(a), "lk_b" to sha(b))
        val ok = BootloaderWriteVerifier.evaluate(
            WriteOperation.RESTORE, expected, nativeOk(), readback,
        )
        assertTrue(ok.ok)
        assertTrue(ok.message.contains("Restore verified"))
        assertTrue(ok.message.contains("original backup"))

        val bad = BootloaderWriteVerifier.evaluate(
            WriteOperation.RESTORE,
            expected,
            nativeOk(),
            mapOf("lk_a" to sha(a), "lk_b" to "f".repeat(64)),
        )
        assertFalse(bad.ok)
        assertEquals("lk_b", bad.failedPartition)
        assertTrue(bad.message.contains("Restore stopped: lk_b"))
    }

    @Test
    fun writtenPatchedFilesCanUseTheRecordedConstantsOnly() {
        // A synthetic file is accepted only with its own synthetic expected map;
        // with the recorded real constants it is refused. This proves the app
        // does not fall back to "any different hash".
        val synthetic = ByteArray(128) { 1 }
        val checkDefault = BootloaderWriteImages.checkBytes(
            "lk_a", "fake.img", synthetic, requiredSize = synthetic.size.toLong(),
        )
        assertFalse(checkDefault.ok)
        assertTrue(checkDefault.reason!!.contains("Hash check failed"))
    }
}
