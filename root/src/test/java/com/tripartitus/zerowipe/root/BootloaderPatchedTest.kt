package com.tripartitus.zerowipe.root

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class BootloaderPatchedTest {

    private fun tempDir(): File = Files.createTempDirectory("zw-patched-test-").toFile()

    private fun uploadBytes(partition: String, image: ByteArray): ByteArray {
        val made = BootloaderUpload.make(partition, image)
        assertTrue("upload copy must be made: $made", made is UploadCopyResult.Ready)
        return (made as UploadCopyResult.Ready).bytes
    }

    // --- active slot mapping ---

    @Test
    fun activeSlotMapsOnlyTheTwoRealSlotSuffixes() {
        assertEquals("lk_a", BootloaderSlot.partitionForSuffix("_a"))
        assertEquals("lk_b", BootloaderSlot.partitionForSuffix(" _b "))
        assertNull(BootloaderSlot.partitionForSuffix(""))
        assertNull(BootloaderSlot.partitionForSuffix("_c"))
        assertNull(BootloaderSlot.partitionForSuffix("a"))
        assertEquals("_a", BootloaderSlot.suffixForPartition("lk_a"))
        assertEquals("_b", BootloaderSlot.suffixForPartition("lk_b"))
        assertEquals("_a", BootloaderSlot.suffixFromBootConfig("androidboot.slot_suffix = \"_a\""))
        assertEquals("_b", BootloaderSlot.suffixFromBootConfig("foo\nandroidboot.slot_suffix=_b\nbar"))
    }

    // --- upload copy: trimming and the 5 MiB limit ---

    @Test
    fun uploadCopyRemovesOnlyTheTrailingZerosAfterTheLkImage() {
        val before = OTHER.copyOf()
        val made = BootloaderUpload.make("lk_b", OTHER)
        assertTrue(made is UploadCopyResult.Ready)
        made as UploadCopyResult.Ready
        val info = made.info
        val bytes = made.bytes
        assertEquals("lk_b-upload.img", info.name)
        assertEquals("lk_b-upload.img", BootloaderUpload.nameFor("lk_b"))
        assertEquals("lk_a-upload.img", BootloaderUpload.nameFor("lk_a"))
        assertEquals(SIZE.toLong(), info.sourceSize)
        assertEquals(bytes.size.toLong(), info.size)
        assertEquals(SIZE.toLong() - bytes.size.toLong(), info.removedZeros)
        assertTrue(info.size > 0L)
        assertTrue(info.size < BootloaderPatch.MAX_UPLOAD_BYTES)
        assertEquals(BootloaderPatch.MAX_UPLOAD_BYTES, 5_242_880L)
        assertTrue(bytes.contentEquals(OTHER.copyOf(bytes.size)))
        assertTrue(OTHER.copyOfRange(bytes.size, SIZE).all { it == 0.toByte() })
        assertEquals(OTHER[bytes.size - 1], bytes.last())
        assertEquals(BootloaderBackup.sha256(bytes), info.sha256)
        assertEquals(64, info.sha256.length)
        assertTrue("the backup bytes must not change", OTHER.contentEquals(before))
        val end = LkImageParser.parse(bytes).blocks.last().endOffset
        assertEquals(bytes.size.toLong(), end)
    }

    @Test
    fun uploadCopyKeepsAZeroByteAtTheEndOfTheLastCert2Block() {
        val image = buildImage(160, 1, certSeed = 11, certTrailZero = true)
        val made = BootloaderUpload.make("lk_b", image) as UploadCopyResult.Ready
        assertEquals(0.toByte(), made.bytes.last())
        assertEquals(LkImageParser.parse(image).blocks.last().endOffset, made.info.size)
        val picked = flipPayload(made.bytes)
        val result = BootloaderPatchedVerifier.verifyBytes(
            "lk_b", image, SOURCE, made.bytes, "lk-patched.img", picked,
        )
        assertTrue(result.checks.joinToString { "${it.kind}:${it.ok}:${it.log}" }, result.ok)
        assertEquals(BootloaderPatch.REQUIRED_SIZE, result.paddedSize)
    }

    @Test
    fun uploadCopyRefusesAFileOverFiveMebibytes() {
        val tooBig = buildImage(BootloaderPatch.MAX_UPLOAD_BYTES.toInt(), 1, certSeed = 5)
        val made = BootloaderUpload.make("lk_a", tooBig)
        assertTrue(made is UploadCopyResult.Refused)
        made as UploadCopyResult.Refused
        assertTrue(made.reason.contains("5,242,880"))
        assertTrue(made.reason.contains("more than"))
    }

    @Test
    fun uploadCopyRefusesDataAfterTheLkImage() {
        val bad = SOURCE.copyOf().also { it[SIZE - 1] = 1 }
        val made = BootloaderUpload.make("lk_a", bad)
        assertTrue(made is UploadCopyResult.Refused)
        assertTrue((made as UploadCopyResult.Refused).reason.contains("data after the LK image"))
    }

    @Test
    fun uploadCopyRefusesABadBackupSize() {
        val made = BootloaderUpload.make("lk_a", ByteArray(1024))
        assertTrue(made is UploadCopyResult.Refused)
        assertTrue((made as UploadCopyResult.Refused).reason.contains("16,777,216"))
    }

    @Test
    fun uploadCopyIsSavedInTheUploadFolderAndOriginalsStayTheSame() {
        val dir = tempDir()
        val backupDir = File(dir, BootloaderBackup.DIR_NAME).apply { mkdirs() }
        val sourceFile = File(backupDir, "lk_a.img")
        sourceFile.writeBytes(SOURCE)
        val sourceHash = BootloaderBackup.sha256(sourceFile)
        val uploadDir = File(backupDir, BootloaderPatch.UPLOAD_DIR_NAME)

        val prepared = BootloaderUpload.prepare(uploadDir, "lk_a", sourceFile)
        assertTrue("prepare must pass: $prepared", prepared is UploadCopyResult.Ready)
        prepared as UploadCopyResult.Ready
        val target = File(uploadDir, "lk_a-upload.img")
        assertTrue(target.isFile)
        assertEquals(prepared.info.size, target.length())
        assertEquals(prepared.info.sha256, BootloaderBackup.sha256(target))
        assertTrue(target.readBytes().contentEquals(prepared.bytes))
        assertEquals(sourceHash, BootloaderBackup.sha256(sourceFile))
        assertEquals(SIZE.toLong(), sourceFile.length())
        dir.deleteRecursively()
    }

    @Test
    fun uploadCopyRefusalWritesNothingAndLeavesTheBackupAlone() {
        val dir = tempDir()
        val backupDir = File(dir, BootloaderBackup.DIR_NAME).apply { mkdirs() }
        val sourceFile = File(backupDir, "lk_a.img")
        sourceFile.writeBytes(buildImage(BootloaderPatch.MAX_UPLOAD_BYTES.toInt(), 1, certSeed = 5))
        val sourceHash = BootloaderBackup.sha256(sourceFile)
        val uploadDir = File(backupDir, BootloaderPatch.UPLOAD_DIR_NAME)

        val prepared = BootloaderUpload.prepare(uploadDir, "lk_a", sourceFile)
        assertTrue(prepared is UploadCopyResult.Refused)
        assertTrue((prepared as UploadCopyResult.Refused).reason.contains("5,242,880"))
        assertFalse(uploadDir.exists())
        assertEquals(sourceHash, BootloaderBackup.sha256(sourceFile))
        dir.deleteRecursively()
    }

    @Test
    fun uploadCopyPrepareRefusesAMissingFile() {
        val dir = tempDir()
        val uploadDir = File(dir, BootloaderPatch.UPLOAD_DIR_NAME)
        val prepared = BootloaderUpload.prepare(uploadDir, "lk_a", File(dir, "lk_a.img"))
        assertTrue(prepared is UploadCopyResult.Refused)
        assertFalse(uploadDir.exists())
        dir.deleteRecursively()
    }

    // --- padding ---

    @Test
    fun paddingAddsTrailingZerosToTheFullBackupSize() {
        val upload = uploadBytes("lk_a", SOURCE)
        val padded = BootloaderPatchedVerifier.padToRequiredSize(upload)
        assertEquals(SIZE, padded.size)
        assertTrue(padded.copyOfRange(0, upload.size).contentEquals(upload))
        assertTrue(padded.copyOfRange(upload.size, padded.size).all { it == 0.toByte() })
        assertEquals(BootloaderBackup.sha256(padded), BootloaderBackup.sha256(SOURCE))
    }

    @Test(expected = IllegalArgumentException::class)
    fun paddingRejectsAFileOverTheFullBackupSize() {
        BootloaderPatchedVerifier.padToRequiredSize(ByteArray(SIZE + 1))
    }

    // --- verifier checks ---

    @Test
    fun trimmedPatchedFilePassesAllFiveChecks() {
        val upload = uploadBytes("lk_a", SOURCE)
        val picked = flipPayload(upload)
        assertTrue(picked.size < SIZE)
        val result = BootloaderPatchedVerifier.verifyBytes(
            "lk_a", SOURCE, OTHER, upload, "lk-patched.img", picked,
        )
        assertTrue(result.checks.joinToString { "${it.kind}:${it.ok}:${it.log}" }, result.ok)
        assertEquals(BootloaderPatch.RESULT_OK, result.message)
        assertNull(result.reason)
        assertEquals(
            listOf("size", "hash", "header", "cert", "pad"),
            result.checks.map { it.kind },
        )
        assertTrue(result.checks.all { it.ok })
        assertEquals("lk_a.img", result.source.name)
        assertEquals("lk_a-upload.img", result.upload.name)
        assertEquals(upload.size.toLong(), result.upload.size)
        assertEquals(BootloaderBackup.sha256(upload), result.upload.sha256)
        assertEquals("lk_b.img", result.other.name)
        assertEquals("lk-patched.img", result.pickedName)
        assertEquals(picked.size.toLong(), result.pickedSize)
        assertNotEquals(result.upload.sha256, result.pickedSha256)
        assertNotEquals(result.source.sha256, result.pickedSha256)
        assertNotEquals(result.other.sha256, result.pickedSha256)
        assertEquals(BootloaderPatch.REQUIRED_SIZE, result.paddedSize)
        val padded = BootloaderPatchedVerifier.padToRequiredSize(picked)
        assertEquals(BootloaderBackup.sha256(padded), result.paddedSha256)
        assertNotEquals(result.source.sha256, result.paddedSha256)
        assertNotEquals(result.other.sha256, result.paddedSha256)
        assertNotEquals(result.upload.sha256, result.paddedSha256)
        assertTrue(padded.copyOfRange(0, picked.size).contentEquals(picked))
        assertTrue(padded.copyOfRange(picked.size, padded.size).all { it == 0.toByte() })
    }

    @Test
    fun fullSizePatchedFileStillPassesAllFiveChecks() {
        val upload = uploadBytes("lk_a", SOURCE)
        val picked = flipPayload(SOURCE)
        assertEquals(SIZE, picked.size)
        val result = BootloaderPatchedVerifier.verifyBytes(
            "lk_a", SOURCE, OTHER, upload, "lk-patched.img", picked,
        )
        assertTrue(result.checks.joinToString { "${it.kind}:${it.ok}:${it.log}" }, result.ok)
        assertEquals(BootloaderPatch.REQUIRED_SIZE, result.paddedSize)
        assertEquals(BootloaderBackup.sha256(picked), result.paddedSha256)
    }

    @Test
    fun emptyPickedFileFailsTheSizeCheck() {
        val upload = uploadBytes("lk_a", SOURCE)
        val result = BootloaderPatchedVerifier.verifyBytes(
            "lk_a", SOURCE, OTHER, upload, "empty.img", ByteArray(0),
        )
        assertFalse(result.ok)
        assertEquals(BootloaderPatch.RESULT_FAILED, result.message)
        assertFalse(result.checks.first { it.kind == "size" }.ok)
        assertTrue(result.reason.orEmpty().contains("Size check failed"))
        assertTrue(result.reason.orEmpty().contains("empty"))
    }

    @Test
    fun pickedFileOverSixteenMebibytesFailsTheSizeCheck() {
        val upload = uploadBytes("lk_a", SOURCE)
        val result = BootloaderPatchedVerifier.verifyBytes(
            "lk_a", SOURCE, OTHER, upload, "huge.img", ByteArray(SIZE + 1),
        )
        assertFalse(result.ok)
        assertFalse(result.checks.first { it.kind == "size" }.ok)
        assertTrue(result.reason.orEmpty().contains("Size check failed"))
        assertTrue(result.reason.orEmpty().contains("at most 16,777,216"))
    }

    @Test
    fun unchangedUploadCopyFailsTheHashCheck() {
        val upload = uploadBytes("lk_a", SOURCE)
        val result = BootloaderPatchedVerifier.verifyBytes(
            "lk_a", SOURCE, OTHER, upload, "lk_a-upload.img", upload.copyOf(),
        )
        assertFalse(result.ok)
        assertEquals(BootloaderPatch.RESULT_FAILED, result.message)
        assertFalse(result.checks.first { it.kind == "hash" }.ok)
        assertTrue(result.reason.orEmpty().contains("upload copy"))
        assertTrue(result.reason.orEmpty().contains("lk_a-upload.img"))
    }

    @Test
    fun unchangedSourceFileFailsTheHashCheck() {
        val upload = uploadBytes("lk_a", SOURCE)
        val result = BootloaderPatchedVerifier.verifyBytes(
            "lk_a", SOURCE, OTHER, upload, "lk_a.img", SOURCE.copyOf(),
        )
        assertFalse(result.ok)
        assertFalse(result.checks.first { it.kind == "hash" }.ok)
        assertTrue(result.reason.orEmpty().contains("original lk_a.img"))
    }

    @Test
    fun otherSlotFileFailsTheHashCheck() {
        val upload = uploadBytes("lk_a", SOURCE)
        val result = BootloaderPatchedVerifier.verifyBytes(
            "lk_a", SOURCE, OTHER, upload, "lk_b.img", OTHER.copyOf(),
        )
        assertFalse(result.ok)
        assertFalse(result.checks.first { it.kind == "hash" }.ok)
        assertTrue(result.reason.orEmpty().contains("other slot file"))
    }

    @Test
    fun brokenMagicFailsTheHeaderCheckAndWritesNothing() {
        val upload = uploadBytes("lk_a", SOURCE)
        val picked = flipPayload(upload).also { it[0] = 0 }
        val result = BootloaderPatchedVerifier.verifyBytes(
            "lk_a", SOURCE, OTHER, upload, "broken.img", picked,
        )
        assertFalse(result.ok)
        assertFalse(result.checks.first { it.kind == "header" }.ok)
        assertTrue(result.reason.orEmpty().contains("Header check failed"))
        assertTrue(result.reason.orEmpty().contains("magic"))
        val dir = File(tempDir(), BootloaderPatch.DIR_NAME)
        val saved = BootloaderPatchStore.saveAccepted(
            dir, result, BootloaderPatchedVerifier.padToRequiredSize(picked),
        )
        assertTrue(saved.isFailure)
        assertFalse(dir.exists())
    }

    @Test
    fun changedHeaderSizeFieldFailsTheHeaderCheck() {
        val upload = uploadBytes("lk_a", SOURCE)
        val picked = flipPayload(OTHER)
        val result = BootloaderPatchedVerifier.verifyBytes(
            "lk_a", SOURCE, OTHER, upload, "other-patched.img", picked,
        )
        assertFalse(result.ok)
        assertFalse(result.checks.first { it.kind == "header" }.ok)
        assertTrue(result.reason.orEmpty().contains("LK size field changed"))
    }

    @Test
    fun damagedCertBlockFailsTheCertCheck() {
        val upload = uploadBytes("lk_a", SOURCE)
        val damaged = buildImage(160, 1, certSeed = 11, corruptCert2 = true)
        val result = BootloaderPatchedVerifier.verifyBytes(
            "lk_a", SOURCE, OTHER, upload, "damaged.img", damaged,
        )
        assertFalse(result.ok)
        assertTrue("hash should pass", result.checks.first { it.kind == "hash" }.ok)
        assertTrue("header should still parse", result.checks.first { it.kind == "header" }.ok)
        assertFalse(result.checks.first { it.kind == "cert" }.ok)
        assertTrue(result.reason.orEmpty().contains("Cert check failed"))
    }

    @Test
    fun nonZeroDataAfterTheLkImageFailsThePadCheck() {
        val upload = uploadBytes("lk_a", SOURCE)
        val picked = flipPayload(upload) + byteArrayOf(1)
        val result = BootloaderPatchedVerifier.verifyBytes(
            "lk_a", SOURCE, OTHER, upload, "junk.img", picked,
        )
        assertFalse(result.ok)
        assertTrue(result.checks.first { it.kind == "size" }.ok)
        assertTrue(result.checks.first { it.kind == "hash" }.ok)
        assertTrue(result.checks.first { it.kind == "header" }.ok)
        assertTrue(result.checks.first { it.kind == "cert" }.ok)
        assertFalse(result.checks.first { it.kind == "pad" }.ok)
        assertTrue(result.reason.orEmpty().contains("Pad check failed"))
        assertTrue(result.reason.orEmpty().contains("data after the LK image"))
    }

    @Test
    fun cert2BypassFormsStillParseWithTheOriginalStructure() {
        val upload = uploadBytes("lk_a", SOURCE)
        for (mode in listOf("override", "wrap")) {
            val bypass = buildImage(160, 1, certSeed = 11, cert2Mode = mode)
            val picked = uploadBytes("lk_a", bypass)
            val result = BootloaderPatchedVerifier.verifyBytes(
                "lk_a", SOURCE, OTHER, upload, "lk-patched.img", picked,
            )
            assertTrue("$mode: ${result.reason}", result.ok)
            assertEquals(BootloaderPatch.RESULT_OK, result.message)
            assertTrue(result.checks.first { it.kind == "cert" }.ok)
            assertTrue(result.checks.first { it.kind == "pad" }.ok)
        }
    }

    // --- saving and patch.txt ---

    @Test
    fun acceptedFileSavesThePaddedReadyFileAndPatchRecord() {
        val upload = uploadBytes("lk_b", OTHER)
        val picked = flipPayload(upload)
        val result = BootloaderPatchedVerifier.verifyBytes(
            "lk_b", OTHER, SOURCE, upload, "lk-patched.img", picked,
        )
        assertTrue(result.ok)
        val padded = BootloaderPatchedVerifier.padToRequiredSize(picked)
        val dir = File(tempDir(), BootloaderPatch.DIR_NAME)
        val saved = BootloaderPatchStore.saveAccepted(dir, result, padded, 123456L)
        assertTrue(saved.isSuccess)
        val file = saved.getOrThrow()
        assertEquals("lk-patched.img", file.name)
        assertEquals(SIZE.toLong(), file.length())
        assertTrue(file.readBytes().contentEquals(padded))
        assertTrue(file.readBytes().copyOfRange(0, picked.size).contentEquals(picked))
        assertTrue(file.readBytes().copyOfRange(picked.size, SIZE).all { it == 0.toByte() })

        val record = File(dir, BootloaderPatch.RECORD_NAME).readText()
        val lines = record.lines()
        assertEquals(BootloaderPatch.RECORD_HEADER, lines.first())
        assertEquals("zerowipe-bootloader-patch 2", lines.first())
        assertTrue(record.contains("source_slot=_b"))
        assertTrue(record.contains("source_file=lk_b.img"))
        assertTrue(record.contains("source_size=$SIZE"))
        assertTrue(record.contains("source_sha256=${result.source.sha256}"))
        assertTrue(record.contains("upload_file=lk_b-upload.img"))
        assertTrue(record.contains("upload_size=${upload.size}"))
        assertTrue(record.contains("upload_sha256=${result.upload.sha256}"))
        assertTrue(record.contains("other_file=lk_a.img"))
        assertTrue(record.contains("other_sha256=${result.other.sha256}"))
        assertTrue(record.contains("picked_file=lk-patched.img"))
        assertTrue(record.contains("picked_size=${picked.size}"))
        assertTrue(record.contains("picked_sha256=${result.pickedSha256}"))
        assertTrue(record.contains("saved_file=lk-patched.img"))
        assertTrue(record.contains("ready_size=$SIZE"))
        assertTrue(record.contains("ready_sha256=${result.paddedSha256}"))
        for (kind in listOf("size", "hash", "header", "cert", "pad")) {
            assertTrue(record.contains("check_$kind=ok"))
        }
        assertTrue(record.contains("result=ok"))
        assertTrue(record.contains("created=123456"))
        dir.deleteRecursively()
    }

    @Test
    fun refusedFileWritesNothing() {
        val upload = uploadBytes("lk_a", SOURCE)
        val result = BootloaderPatchedVerifier.verifyBytes(
            "lk_a", SOURCE, OTHER, upload, "bad.img", upload.copyOf(),
        )
        assertFalse(result.ok)
        val dir = File(tempDir(), BootloaderPatch.DIR_NAME)
        val saved = BootloaderPatchStore.saveAccepted(
            dir, result, BootloaderPatchedVerifier.padToRequiredSize(upload),
        )
        assertTrue(saved.isFailure)
        assertFalse(dir.exists())
    }

    @Test
    fun savedFileMustBeThePaddedReadyFile() {
        val upload = uploadBytes("lk_b", OTHER)
        val picked = flipPayload(upload)
        val result = BootloaderPatchedVerifier.verifyBytes(
            "lk_b", OTHER, SOURCE, upload, "lk-patched.img", picked,
        )
        assertTrue(result.ok)
        val dir = File(tempDir(), BootloaderPatch.DIR_NAME)
        val saved = BootloaderPatchStore.saveAccepted(dir, result, picked)
        assertTrue(saved.isFailure)
        assertFalse(dir.exists())
    }

    @Test
    fun pickedFileNameIsMadeSafeForThePatchedFolder() {
        assertEquals("lk-patched.img", BootloaderPatchStore.safeName("lk-patched.img"))
        assertEquals("evil.img", BootloaderPatchStore.safeName("..\\evil.img"))
        assertEquals("lk-patched.img", BootloaderPatchStore.safeName("../patch.txt"))
        assertEquals("lk-patched.img", BootloaderPatchStore.safeName("   "))
        assertEquals("lk_b.img", BootloaderPatchStore.safeName("lk_b.img"))
    }

    companion object {
        private const val SIZE = 16_777_216
        private const val MAGIC = 0x58881688L
        private const val EXT_MAGIC = 0x58891689L
        private val OID_IMAGE = byteArrayOf(0x60, 0x86.toByte(), 0x76, 0x93.toByte(), 0x16, 0x02, 0x01)
        private val OID_HEADER = byteArrayOf(0x60, 0x86.toByte(), 0x76, 0x93.toByte(), 0x16, 0x02, 0x04)
        private val OID_OTHER = byteArrayOf(0x60, 0x86.toByte(), 0x76, 0x93.toByte(), 0x16, 0x02, 0x02)

        private val SOURCE: ByteArray by lazy { buildImage(160, 1, certSeed = 11) }
        private val OTHER: ByteArray by lazy { buildImage(144, 3, certSeed = 21) }

        private fun flipPayload(image: ByteArray): ByteArray =
            image.copyOf().also { it[512 + 10] = (it[512 + 10].toInt() xor 0x5a).toByte() }

        private fun buildImage(
            lkSize: Int,
            lkFill: Int,
            certSeed: Int,
            cert2Mode: String = "standard",
            corruptCert2: Boolean = false,
            certTrailZero: Boolean = false,
        ): ByteArray {
            require(cert2Mode in setOf("standard", "override", "wrap"))
            val out = ByteArray(SIZE)
            var offset = 0

            fun writeBlock(name: String, data: ByteArray, imageType: Long, listEnd: Int) {
                val header = header(name, data.size, imageType, listEnd)
                header.copyInto(out, offset)
                offset += 512
                data.copyInto(out, offset)
                offset += data.size
                val pad = (16 - (offset % 16)) % 16
                offset += pad
            }

            val dataParts = listOf(
                "lk" to ByteArray(lkSize) { (it + lkFill).toByte() },
                "bl2_ext" to ByteArray(256) { (it + 7).toByte() },
            )
            for ((index, part) in dataParts.withIndex()) {
                val (name, data) = part
                writeBlock(name, data, 0L, 0)
                writeBlock(
                    "cert1",
                    certDer(certSeed + index * 10, includeHashes = false),
                    0x02000000L,
                    0,
                )
                var cert2 = certDer(
                    certSeed + index * 10 + 1,
                    includeHashes = true,
                    trailZero = certTrailZero && index == dataParts.lastIndex,
                )
                if (name == "lk" && corruptCert2) {
                    cert2 = cert2.copyOf().also { it[0] = 0x31 }
                }
                if (name == "lk" && cert2Mode == "override") {
                    val overrideBlock = tlv(
                        0xa0,
                        join(
                            oid(OID_HEADER), bitString32(3),
                            oid(OID_IMAGE), bitString32(4),
                        ),
                    )
                    cert2 = join(overrideBlock, cert2)
                } else if (name == "lk" && cert2Mode == "wrap") {
                    val wrapped = tlv(0x03, join(byteArrayOf(0), cert2))
                    val forged = certDer(certSeed + index * 10 + 2, includeHashes = true)
                    cert2 = join(wrapped, forged)
                }
                val last = index == dataParts.lastIndex
                writeBlock("cert2", cert2, 0x02000002L, if (last) 1 else 0)
            }
            check(offset < SIZE)
            return out
        }

        private fun header(name: String, dataSize: Int, imageType: Long, listEnd: Int): ByteArray {
            val out = ByteArray(512)
            putU32(out, 0, MAGIC)
            putU32(out, 4, dataSize.toLong())
            name.toByteArray(Charsets.US_ASCII).copyInto(out, 8)
            putU32(out, 40, if (imageType == 0L) 0xffffffffL else 0x12345678L)
            putU32(out, 44, 0xffffffffL)
            putU32(out, 48, EXT_MAGIC)
            putU32(out, 52, 512)
            putU32(out, 56, 1)
            putU32(out, 60, imageType)
            putU32(out, 64, listEnd.toLong())
            putU32(out, 68, 16)
            putU32(out, 72, 0)
            putU32(out, 76, if (imageType == 0L) 0 else 0x22345678L)
            return out
        }

        private fun putU32(buffer: ByteArray, offset: Int, value: Long) {
            buffer[offset] = (value and 0xff).toByte()
            buffer[offset + 1] = ((value ushr 8) and 0xff).toByte()
            buffer[offset + 2] = ((value ushr 16) and 0xff).toByte()
            buffer[offset + 3] = ((value ushr 24) and 0xff).toByte()
        }

        private fun certDer(
            seed: Int,
            includeHashes: Boolean,
            trailZero: Boolean = false,
        ): ByteArray {
            val innerParts = ArrayList<ByteArray>()
            innerParts += tlv(0xa0, tlv(0x02, byteArrayOf(2)))
            innerParts += tlv(0x02, byteArrayOf(seed.toByte()))
            innerParts += tlv(0x30, join(oid(OID_OTHER), tlv(0x05, ByteArray(0))))
            if (includeHashes) {
                innerParts += oid(OID_IMAGE)
                innerParts += bitString32(seed + 1)
                innerParts += oid(OID_HEADER)
                innerParts += bitString32(seed + 2)
            }
            val inner = tlv(0x30, join(*innerParts.toTypedArray()))
            val algorithm = tlv(0x30, join(oid(OID_OTHER), tlv(0x05, ByteArray(0))))
            val signature = tlv(
                0x03,
                join(
                    byteArrayOf(0),
                    ByteArray(64) {
                        if (trailZero && it == 63) 0 else (it + seed).toByte()
                    },
                ),
            )
            return tlv(0x30, join(inner, algorithm, signature))
        }

        private fun bitString32(seed: Int): ByteArray =
            tlv(0x03, join(byteArrayOf(0), ByteArray(32) { (it + seed).toByte() }))

        private fun oid(value: ByteArray): ByteArray = tlv(0x06, value)

        private fun tlv(tag: Int, content: ByteArray): ByteArray {
            val length = derLength(content.size)
            val out = ByteArray(1 + length.size + content.size)
            out[0] = tag.toByte()
            length.copyInto(out, 1)
            content.copyInto(out, 1 + length.size)
            return out
        }

        private fun derLength(length: Int): ByteArray = when {
            length < 0x80 -> byteArrayOf(length.toByte())
            length <= 0xff -> byteArrayOf(0x81.toByte(), length.toByte())
            else -> byteArrayOf(
                0x82.toByte(),
                (length ushr 8).toByte(),
                (length and 0xff).toByte(),
            )
        }

        private fun join(vararg parts: ByteArray): ByteArray {
            val out = ByteArray(parts.sumOf { it.size })
            var offset = 0
            for (part in parts) {
                part.copyInto(out, offset)
                offset += part.size
            }
            return out
        }
    }
}
