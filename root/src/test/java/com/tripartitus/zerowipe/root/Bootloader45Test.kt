package com.tripartitus.zerowipe.root

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * ZeroWipe 4.5 on-phone patch tests. The real-backup test reads the verified
 * lk_a/lk_b fixtures from the folder named by ZW_BACKUP_DIR when it is present.
 * It is skipped in public CI because backups are never committed to a public
 * repository.
 */
class Bootloader45Test {

    private fun fixtureDir(): File? {
        val env = System.getenv("ZW_BACKUP_DIR")
        if (env.isNullOrBlank()) return null
        return File(env)
    }

    // --- real verified backups: exact known hashes ---

    @Test
    fun patchesVerifiedBackupsToTheExactKnownHashes() {
        val dir = fixtureDir()
        val fileA = dir?.let { File(it, "lk_a.img") }
        val fileB = dir?.let { File(it, "lk_b.img") }
        assumeTrue(
            "real backup fixtures are not present; skipped in public CI",
            fileA != null && fileB != null && fileA.isFile && fileB.isFile,
        )
        val bytesA = requireNotNull(fileA).readBytes()
        val bytesB = requireNotNull(fileB).readBytes()
        assertEquals(16_777_216, bytesA.size)
        assertEquals(16_777_216, bytesB.size)
        assertEquals(Bootloader45.ORIGINAL_SHA_A, BootloaderBackup.sha256(bytesA))
        assertEquals(Bootloader45.ORIGINAL_SHA_B, BootloaderBackup.sha256(bytesB))

        val resultA = BootloaderPatchEngine.patchVerifiedBackup("lk_a", bytesA)
        assertTrue("lk_a patch must succeed: $resultA", resultA is BootloaderPatchResult.Ready)
        val readyA = resultA as BootloaderPatchResult.Ready
        assertEquals(16_777_216L, readyA.info.size)
        assertEquals(16_777_216, readyA.bytes.size)
        assertEquals(Bootloader45.SHA_A, readyA.info.sha256)
        assertEquals(Bootloader45.SHA_A, BootloaderBackup.sha256(readyA.bytes))
        assertEquals(0xcc3cb, readyA.info.keyOffset)
        assertEquals(listOf("lk"), readyA.info.overriddenPartitions)
        assertTrue(readyA.info.customPatchOffsets.isEmpty())

        val resultB = BootloaderPatchEngine.patchVerifiedBackup("lk_b", bytesB)
        assertTrue("lk_b patch must succeed: $resultB", resultB is BootloaderPatchResult.Ready)
        val readyB = resultB as BootloaderPatchResult.Ready
        assertEquals(16_777_216L, readyB.info.size)
        assertEquals(16_777_216, readyB.bytes.size)
        assertEquals(Bootloader45.SHA_B, readyB.info.sha256)
        assertEquals(Bootloader45.SHA_B, BootloaderBackup.sha256(readyB.bytes))
        assertEquals(0xcc2fb, readyB.info.keyOffset)
        assertEquals(listOf("lk"), readyB.info.overriddenPartitions)
        assertTrue(readyB.info.customPatchOffsets.isEmpty())

        // Same-slot checks: a backup given for the wrong slot is refused.
        val swapped = BootloaderPatchEngine.patchVerifiedBackup("lk_a", bytesB)
        assertTrue(swapped is BootloaderPatchResult.Refused)
        assertTrue((swapped as BootloaderPatchResult.Refused).reason.contains("lk_b backup"))
    }

    // --- constants and key material ---

    @Test
    fun onlyTheRecordedPublicModulusIsInThePatchEngine() {
        assertEquals(512, Bootloader45.PUBLIC_KEY_MODULUS_HEX.length)
        assertEquals(
            Bootloader45.KEY_MODULUS_SHA256,
            BootloaderPatchEngine.publicModulusSha256(),
        )
        assertEquals(
            512,
            BootloaderPatchEngine.OLD_MODULUS_HEX.length,
        )
        assertEquals(64, Bootloader45.KEY_FINGERPRINT.length)
        assertEquals(Bootloader45.KEY_MODULUS_SHA256, sha256Hex(hexBytes(Bootloader45.PUBLIC_KEY_MODULUS_HEX)))
        assertFalse(Bootloader45.PUBLIC_KEY_MODULUS_HEX.contains("PRIVATE"))
    }

    // --- custom patch parsing and first-match behaviour ---

    @Test
    fun customPatchNeedsSameLengthAndValidWholeByteHex() {
        val patch = HexPatch.parse("de ad be ef", "DE AD BE EF")
        assertEquals(4, patch.search.size)
        assertEquals(4, patch.replace.size)
        val list = HexPatch.parseLines(
            """
            # comment
            deadbeef=cafebabe
            // another comment
            01 02 -> 03 04
            """.trimIndent(),
        )
        assertEquals(2, list.size)
        assertEquals(2, list[1].search.size)

        assertTrue(runCatching { HexPatch.parse("dead", "beefbeef") }.isFailure)
        assertTrue(runCatching { HexPatch.parse("abc", "def") }.isFailure)
        assertTrue(runCatching { HexPatch.parse("zz", "00") }.isFailure)
        assertTrue(runCatching { HexPatch.parseLines("deadbeef") }.isFailure)
    }

    @Test
    fun customPatchChangesOnlyTheFirstMatchAndRefusesAMissingPattern() {
        val image = syntheticImage()
        // Put the same pattern twice inside the lk payload.
        val first = 400
        val second = 700
        byteArrayOf(0xde.toByte(), 0xad.toByte(), 0xbe.toByte(), 0xef.toByte()).copyInto(image, 512 + first)
        byteArrayOf(0xde.toByte(), 0xad.toByte(), 0xbe.toByte(), 0xef.toByte()).copyInto(image, 512 + second)
        recomputeSyntheticCert2(image)

        val result = BootloaderPatchEngine.patchImage(
            "lk_a",
            image,
            listOf(HexPatch.parse("deadbeef", "cafebabe")),
        )
        assertTrue("custom patch must work: $result", result is BootloaderPatchResult.Ready)
        val ready = result as BootloaderPatchResult.Ready
        assertEquals(listOf(512 + first), ready.info.customPatchOffsets)
        assertEquals(listOf("lk"), ready.info.overriddenPartitions)
        val outLk = 512
        assertEquals(0xca.toByte(), ready.bytes[outLk + first])
        assertEquals(0xfe.toByte(), ready.bytes[outLk + first + 1])
        assertEquals(0xba.toByte(), ready.bytes[outLk + first + 2])
        assertEquals(0xbe.toByte(), ready.bytes[outLk + first + 3])
        assertEquals(0xde.toByte(), ready.bytes[outLk + second])
        assertEquals(0xef.toByte(), ready.bytes[outLk + second + 3])

        val missing = BootloaderPatchEngine.patchImage(
            "lk_a",
            image,
            listOf(HexPatch.parse("12345678", "87654321")),
        )
        assertTrue(missing is BootloaderPatchResult.Refused)
        assertTrue((missing as BootloaderPatchResult.Refused).reason.contains("not found"))
    }

    // --- safety gates and synthetic cert2 override ---

    @Test
    fun unverifiedBytesAndWrongSizesAreRefusedByTheProductionEntryPoint() {
        val zeros = ByteArray(16_777_216)
        val refused = BootloaderPatchEngine.patchVerifiedBackup("lk_a", zeros)
        assertTrue(refused is BootloaderPatchResult.Refused)
        assertTrue((refused as BootloaderPatchResult.Refused).reason.contains("not the app's verified backup"))

        val short = BootloaderPatchEngine.patchVerifiedBackup("lk_a", ByteArray(1024))
        assertTrue(short is BootloaderPatchResult.Refused)
        assertTrue((short as BootloaderPatchResult.Refused).reason.contains("16,777,216"))

        val unknown = BootloaderPatchEngine.patchVerifiedBackup("lk_c", zeros)
        assertTrue(unknown is BootloaderPatchResult.Refused)
    }

    @Test
    fun syntheticImageGetsTheKeyReplacementAndCert2OverrideBlock() {
        val image = syntheticImage()
        val result = BootloaderPatchEngine.patchImage("lk_a", image)
        assertTrue("synthetic patch must work: $result", result is BootloaderPatchResult.Ready)
        val ready = result as BootloaderPatchResult.Ready
        assertEquals(listOf("lk"), ready.info.overriddenPartitions)
        assertEquals(512 + 48, ready.info.keyOffset)
        assertEquals(16_777_216L, ready.info.size)
        assertEquals(Bootloader45.KEY_MODULUS_SHA256, sha256Hex(hexBytes(Bootloader45.PUBLIC_KEY_MODULUS_HEX)))
        // The new public modulus appears once in the lk payload instead of the old one.
        val outLk = 512
        val newMod = hexBytes(Bootloader45.PUBLIC_KEY_MODULUS_HEX)
        assertTrue(newMod.contentEquals(ready.bytes.copyOfRange(outLk + 48, outLk + 48 + 256)))
        assertFalse(hexBytes(BootloaderPatchEngine.OLD_MODULUS_HEX).contentEquals(
            ready.bytes.copyOfRange(outLk + 48, outLk + 48 + 256),
        ))
        // Cert2 starts with the 90-byte [0] hash override block (a0 58 ...).
        val cert2Offset = syntheticCert2Offset()
        assertEquals(0xa0.toByte(), ready.bytes[cert2Offset])
        assertEquals(0x58.toByte(), ready.bytes[cert2Offset + 1])
        val cert2HeaderOffset = cert2Offset - 512
        val newCert2Size = (ready.bytes[cert2HeaderOffset + 4].toLong() and 0xff) or
            ((ready.bytes[cert2HeaderOffset + 5].toLong() and 0xff) shl 8)
        assertEquals((90 + syntheticCert2().size).toLong(), newCert2Size)
    }

    // --- synthetic LK image builder ---

    private fun syntheticImage(): ByteArray {
        val header = header("lk", LK_DATA_SIZE, 0L, 0)
        val data = ByteArray(LK_DATA_SIZE) { (it % 251).toByte() }
        hexBytes(BootloaderPatchEngine.OLD_MODULUS_HEX).copyInto(data, 48)
        val cert1 = tlv(0x30, tlv(0x02, byteArrayOf(1)))
        val cert2 = cert2Der(header, data)
        val out = ByteArray(16_777_216)
        var offset = 0
        fun put(blockHeader: ByteArray, payload: ByteArray) {
            blockHeader.copyInto(out, offset)
            offset += 512
            payload.copyInto(out, offset)
            offset += payload.size
            offset += (16 - (offset % 16)) % 16
        }
        put(header, data)
        put(header("cert1", cert1.size, 0x02000000L, 0), cert1)
        put(header("cert2", cert2.size, 0x02000002L, 1), cert2)
        return out
    }

    private fun recomputeSyntheticCert2(image: ByteArray) {
        val lkHeader = image.copyOfRange(0, 512)
        val lkData = image.copyOfRange(512, 512 + LK_DATA_SIZE)
        val cert2 = cert2Der(lkHeader, lkData)
        val cert2Offset = syntheticCert2Offset()
        // Replace the old cert2 payload and its header size; the trailing space
        // is already zero in the synthetic image.
        writeU32(image, cert2Offset - 512 + 4, cert2.size.toLong())
        cert2.copyInto(image, cert2Offset)
    }

    private fun syntheticCert2Offset(): Int {
        val cert1Size = tlv(0x30, tlv(0x02, byteArrayOf(1))).size
        var offset = 0
        offset += 512 + LK_DATA_SIZE
        offset += (16 - (offset % 16)) % 16
        offset += 512 + cert1Size
        offset += (16 - (offset % 16)) % 16
        return offset + 512
    }

    private fun syntheticCert2(): ByteArray {
        val header = header("lk", LK_DATA_SIZE, 0L, 0)
        val data = ByteArray(LK_DATA_SIZE) { (it % 251).toByte() }
        hexBytes(BootloaderPatchEngine.OLD_MODULUS_HEX).copyInto(data, 48)
        return cert2Der(header, data)
    }

    private fun cert2Der(header: ByteArray, data: ByteArray): ByteArray {
        val headerHash = MessageDigest.getInstance("SHA-256").digest(header)
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(data)
        val pad = (16 - (data.size % 16)) % 16
        if (pad > 0) digest.update(ByteArray(pad))
        val imageHash = digest.digest()
        val children = ArrayList<ByteArray>()
        children += tlv(0xa0, tlv(0x02, byteArrayOf(2))) // 0
        children += tlv(0x02, byteArrayOf(1)) // 1
        children += tlv(0x30, tlv(0x05, ByteArray(0))) // 2
        children += tlv(0x30, tlv(0x05, ByteArray(0))) // 3
        children += tlv(0x30, tlv(0x05, ByteArray(0))) // 4
        children += tlv(0x30, tlv(0x05, ByteArray(0))) // 5
        children += tlv(0x30, tlv(0x05, ByteArray(0))) // 6
        children += tlv(0x06, byteArrayOf(0x60, 0x86.toByte(), 0x76, 0x93.toByte(), 0x16, 0x03, 0x01)) // 7
        children += tlv(0x02, byteArrayOf(0)) // 8
        children += tlv(0x06, OID_IMAGE) // 9
        children += tlv(0x03, byteArrayOf(0) + imageHash) // 10
        children += tlv(0x06, OID_OTHER) // 11
        children += tlv(0x02, byteArrayOf(1)) // 12
        children += tlv(0x06, OID_HEADER) // 13
        children += tlv(0x03, byteArrayOf(0) + headerHash) // 14
        val inner = tlv(0x30, join(*children.toTypedArray()))
        val algorithm = tlv(0x30, join(tlv(0x06, OID_OTHER), tlv(0x05, ByteArray(0))))
        val signature = tlv(0x03, join(byteArrayOf(0), ByteArray(64) { (it + 7).toByte() }))
        return tlv(0x30, join(inner, algorithm, signature))
    }

    private fun header(name: String, dataSize: Int, imageType: Long, listEnd: Int): ByteArray {
        val out = ByteArray(512)
        writeU32(out, 0, MAGIC)
        writeU32(out, 4, dataSize.toLong())
        name.toByteArray(Charsets.US_ASCII).copyInto(out, 8)
        writeU32(out, 40, if (imageType == 0L) 0xffffffffL else 0x12345678L)
        writeU32(out, 44, 0xffffffffL)
        writeU32(out, 48, EXT_MAGIC)
        writeU32(out, 52, 512)
        writeU32(out, 56, 1)
        writeU32(out, 60, imageType)
        writeU32(out, 64, listEnd.toLong())
        writeU32(out, 68, 16)
        writeU32(out, 72, 0)
        writeU32(out, 76, if (imageType == 0L) 0 else 0x22345678L)
        return out
    }

    private fun writeU32(buffer: ByteArray, offset: Int, value: Long) {
        buffer[offset] = (value and 0xff).toByte()
        buffer[offset + 1] = ((value ushr 8) and 0xff).toByte()
        buffer[offset + 2] = ((value ushr 16) and 0xff).toByte()
        buffer[offset + 3] = ((value ushr 24) and 0xff).toByte()
    }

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

    private fun hexBytes(hex: String): ByteArray {
        val clean = hex.filterNot { it.isWhitespace() }
        return ByteArray(clean.length / 2) { index ->
            ((Character.digit(clean[index * 2], 16) shl 4) or
                Character.digit(clean[index * 2 + 1], 16)).toByte()
        }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }

    private companion object {
        const val LK_DATA_SIZE = 1024
        const val MAGIC = 0x58881688L
        const val EXT_MAGIC = 0x58891689L
        val OID_IMAGE = byteArrayOf(0x60, 0x86.toByte(), 0x76, 0x93.toByte(), 0x16, 0x02, 0x01)
        val OID_HEADER = byteArrayOf(0x60, 0x86.toByte(), 0x76, 0x93.toByte(), 0x16, 0x02, 0x04)
        val OID_OTHER = byteArrayOf(0x60, 0x86.toByte(), 0x76, 0x93.toByte(), 0x16, 0x02, 0x02)
    }
}
