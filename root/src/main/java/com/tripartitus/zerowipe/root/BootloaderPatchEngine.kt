/*
 * ZeroWipe bootloader patch engine (version 4.5).
 * Copyright (C) 2026 Tripartitus
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Port and attribution notice:
 *  - The cert2 hash-override block, certificate digest layout and LK image
 *    header/rebuild logic are a Kotlin port of lk-unlock v2.0
 *    (https://github.com/georgiynesterov/lk-unlock, AGPL-3.0) and liblk 3.2.0
 *    (https://github.com/R0rt1z2/liblk, GPL-3.0-or-later).
 *  - The custom hex search/replace list follows the custom-patch behaviour of
 *    lkpatcher (https://github.com/R0rt1z2/lkpatcher, GPL-3.0-or-later):
 *    first match only, same length, no re-sign.
 *  - This file only replaces the public RSA modulus with the recorded public
 *    key and writes cert2 hash overrides. It never creates, reads or embeds a
 *    private key, and it never flashes or reboots the phone.
 */
package com.tripartitus.zerowipe.root

import java.io.ByteArrayOutputStream
import java.security.MessageDigest

class BootloaderPatchException(message: String) : Exception(message)

/**
 * One lkpatcher-style custom patch: a hex search pattern and a replacement of
 * the same byte length. Only the first match in the LK image is changed.
 */
data class HexPatch(
    val searchHex: String,
    val replaceHex: String,
) {
    val search: ByteArray
    val replace: ByteArray

    init {
        search = decodeHex(searchHex, "search")
        replace = decodeHex(replaceHex, "replacement")
        if (search.isEmpty()) {
            throw BootloaderPatchException("custom patch search must not be empty")
        }
        if (search.size != replace.size) {
            throw BootloaderPatchException(
                "custom patch search and replacement must have the same length",
            )
        }
    }

    companion object {
        fun parse(searchHex: String, replaceHex: String): HexPatch =
            HexPatch(searchHex, replaceHex)

        /**
         * Parses one patch per line as `search=replace`, `search->replace` or
         * `search:replace`. Hex may contain spaces, colons or underscores.
         * Blank lines and lines starting with # or // are ignored.
         */
        fun parseLines(text: String): List<HexPatch> {
            val out = ArrayList<HexPatch>()
            for ((lineIndex, rawLine) in text.lines().withIndex()) {
                val line = rawLine.trim()
                if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) continue
                val parts = when {
                    line.contains("->") -> line.split("->", limit = 2)
                    line.contains("=") -> line.split("=", limit = 2)
                    line.contains(":") -> line.split(":", limit = 2)
                    else -> throw BootloaderPatchException(
                        "custom patch line ${lineIndex + 1} needs search=replace",
                    )
                }
                if (parts.size != 2) {
                    throw BootloaderPatchException(
                        "custom patch line ${lineIndex + 1} needs search=replace",
                    )
                }
                try {
                    out += HexPatch(parts[0], parts[1])
                } catch (e: BootloaderPatchException) {
                    throw BootloaderPatchException(
                        "custom patch line ${lineIndex + 1}: ${e.message}",
                    )
                }
            }
            return out
        }

        private fun decodeHex(text: String, label: String): ByteArray {
            val clean = text.trim().filterNot {
                it.isWhitespace() || it == ':' || it == '_'
            }
            if (clean.isEmpty()) {
                throw BootloaderPatchException("custom patch $label hex is empty")
            }
            if (clean.length % 2 != 0) {
                throw BootloaderPatchException("custom patch $label hex needs whole bytes")
            }
            val out = ByteArray(clean.length / 2)
            for (index in out.indices) {
                out[index] = ((hexValue(clean[index * 2]) shl 4) or
                    hexValue(clean[index * 2 + 1])).toByte()
            }
            return out
        }

        private fun hexValue(ch: Char): Int = when (ch) {
            in '0'..'9' -> ch - '0'
            in 'a'..'f' -> ch - 'a' + 10
            in 'A'..'F' -> ch - 'A' + 10
            else -> throw BootloaderPatchException("custom patch hex has an invalid digit")
        }
    }
}

data class BootloaderPatchInfo(
    val partition: String,
    val sourceName: String,
    val sourceSha256: String,
    val size: Long,
    val sha256: String,
    val rawSize: Int,
    val keyOffset: Int,
    val overriddenPartitions: List<String>,
    val customPatchOffsets: List<Int>,
)

sealed class BootloaderPatchResult {
    data class Ready(
        val info: BootloaderPatchInfo,
        val bytes: ByteArray,
    ) : BootloaderPatchResult()

    data class Refused(val reason: String) : BootloaderPatchResult()
}

/**
 * ZeroWipe 4.5 on-phone LK patcher.
 *
 * The production entry point is [patchVerifiedBackup]: it only accepts the
 * app's recorded verified backups for lk_a or lk_b. It does three things:
 *  1. Replaces Xiaomi's public RSA modulus with the recorded public modulus of
 *     the existing key pair. The private key is not in the app.
 *  2. Applies the optional lkpatcher-style custom patch list, in order. Each
 *     patch changes the first match only, must have the same byte length and
 *     is never re-signed.
 *  3. Adds the lk-unlock cert2 override block (first [0] TLV with the new
 *     header and image hashes) to every partition whose cert2 no longer
 *     matches. It keeps the original cert2 bytes after the override block and
 *     rebuilds the LK image with the same alignment as liblk.
 *
 * The result is padded with trailing zeros to 16,777,216 bytes. For the two
 * verified backups with an empty custom patch list this produces the exact
 * recorded SHA-256 values in [Bootloader45].
 */
object BootloaderPatchEngine {

    const val SIZE = 16_777_216L
    private const val HEADER_SIZE = 512
    private const val MAGIC = 0x58881688L
    private const val EXT_MAGIC = 0x58891689L
    private const val IMAGE_HASH_ALIGNMENT = 16
    private const val IMAGE_HASH_INDEX = 10
    private const val HEADER_HASH_INDEX = 14
    private const val IMAGE_HASH_OID_INDEX = IMAGE_HASH_INDEX - 1
    private const val HEADER_HASH_OID_INDEX = HEADER_HASH_INDEX - 1

    /** Xiaomi's public modulus from lk-unlock's xiaomi.pem. Public data only. */
    const val OLD_MODULUS_HEX =
        "b7fbcde320b827e34f0d13c40ec5c8abbc13f0288d9a7c16731ed3e5d4c2d77" +
            "98804fdf3938be1fa0868dae6788f30b5530679bfcfe00661238d8e9fc32588c6" +
            "76f964a575f4438ccc97ef2d4476c3655bd5da7e50aabfdb998d3235181d9a1ed" +
            "cbcf49f866ddf6bf2856318edc49bdf151bd2ed7b438945029a3a73755682d0b0" +
            "669915fa3317dd7d57d06f51a34921460ba7cf3cd83cb7b5f62195dbbe4e5ba87" +
            "6bb41d3dc3d29c07317a190d205853c6a081d1807e7fcc271c1ea811b105d855c" +
            "2df1608ed5e6393ee7739f8b04e271652d68d37bc9d975e614bcc71e77e1e051b" +
            "a9e51ee9d3e55e1a5ba05fcf18620e96f4a5b21717239165ba135fb5041"

    private val OLD_MODULUS: ByteArray by lazy { hexBytes(OLD_MODULUS_HEX) }
    private val NEW_MODULUS: ByteArray by lazy { hexBytes(Bootloader45.PUBLIC_KEY_MODULUS_HEX) }
    private val IMAGE_OID_VALUE = byteArrayOf(
        0x60, 0x86.toByte(), 0x76, 0x93.toByte(), 0x16, 0x02, 0x01,
    )
    private val HEADER_OID_VALUE = byteArrayOf(
        0x60, 0x86.toByte(), 0x76, 0x93.toByte(), 0x16, 0x02, 0x04,
    )
    private val BIT_STRING_HASH_HEADER = byteArrayOf(0x03, 0x21, 0x00)

    /**
     * Patches one of the app's two verified backups. Any other bytes, any
     * wrong slot and any different size are refused before patching.
     */
    fun patchVerifiedBackup(
        partition: String,
        sourceBytes: ByteArray,
        customPatches: List<HexPatch> = emptyList(),
    ): BootloaderPatchResult {
        verifiedSourceRefusal(partition, sourceBytes)?.let { return it }
        val result = patchImage(partition, sourceBytes, customPatches)
        if (result is BootloaderPatchResult.Refused) return result
        if (customPatches.isEmpty()) {
            val expected = Bootloader45.EXPECTED[partition]
                ?: return BootloaderPatchResult.Refused(
                    "There is no recorded patched SHA-256 value for $partition. Nothing was patched.",
                )
            val ready = result as BootloaderPatchResult.Ready
            if (ready.info.sha256 != expected) {
                return BootloaderPatchResult.Refused(
                    "The patched result SHA-256 ${ready.info.sha256} does not match the recorded " +
                        "value $expected. Nothing was patched.",
                )
            }
        }
        return result
    }

    /**
     * Test-only entry for ZeroWipe 4.6. It accepts only the app's recorded
     * verified original backups, then returns the patched bytes even when the
     * result hash differs from the recorded value. This lets the 4.6 test
     * screen save the files, show "self-check FAILED" and still share them for
     * inspection. It never writes a partition and never asks for root.
     */
    fun patchVerifiedBackupForTest(
        partition: String,
        sourceBytes: ByteArray,
    ): BootloaderPatchResult {
        verifiedSourceRefusal(partition, sourceBytes)?.let { return it }
        return patchImage(partition, sourceBytes, emptyList())
    }

    private fun verifiedSourceRefusal(
        partition: String,
        sourceBytes: ByteArray,
    ): BootloaderPatchResult.Refused? {
        if (partition !in BootloaderBackup.PARTITIONS) {
            return BootloaderPatchResult.Refused("Unknown bootloader slot: $partition.")
        }
        if (sourceBytes.size.toLong() != Bootloader45.SIZE) {
            return BootloaderPatchResult.Refused(
                "The backup file is ${sourceBytes.size} bytes. It must be 16,777,216 bytes. " +
                    "Nothing was patched.",
            )
        }
        val other = BootloaderBackup.PARTITIONS.first { it != partition }
        val sourceSha = BootloaderBackup.sha256(sourceBytes)
        val wantOriginal = Bootloader45.ORIGINAL[partition]
            ?: return BootloaderPatchResult.Refused(
                "There is no recorded original SHA-256 value for $partition. Nothing was patched.",
            )
        if (sourceSha != wantOriginal) {
            if (sourceSha == Bootloader45.ORIGINAL[other]) {
                return BootloaderPatchResult.Refused(
                    "This is the $other backup (${BootloaderBackup.imageName(other)}), not the " +
                        "$partition backup. Nothing was patched.",
                )
            }
            return BootloaderPatchResult.Refused(
                "This is not the app's verified backup for $partition. " +
                    "Expected $wantOriginal, got $sourceSha. Nothing was patched.",
            )
        }
        return null
    }

    /**
     * Patches any structurally valid 16 MiB LK backup with the recorded public
     * modulus and cert2 override. Used by unit tests with synthetic images and
     * custom patch lists. Production code uses [patchVerifiedBackup].
     */
    internal fun patchImage(
        partition: String,
        sourceBytes: ByteArray,
        customPatches: List<HexPatch> = emptyList(),
    ): BootloaderPatchResult {
        if (partition !in BootloaderBackup.PARTITIONS) {
            return BootloaderPatchResult.Refused("Unknown bootloader slot: $partition.")
        }
        if (sourceBytes.size.toLong() != SIZE) {
            return BootloaderPatchResult.Refused(
                "The LK image is ${sourceBytes.size} bytes. It must be 16,777,216 bytes.",
            )
        }
        val originalClear = runCatching { parseChain(sourceBytes) }.getOrElse {
            return BootloaderPatchResult.Refused(
                "The backup could not be read as an LK image: ${it.message ?: "unknown error"}.",
            )
        }
        val logicalEnd = originalClear.endOffset
        for (index in logicalEnd until sourceBytes.size) {
            if (sourceBytes[index] != 0.toByte()) {
                return BootloaderPatchResult.Refused(
                    "The backup has data after the LK image at offset $index.",
                )
            }
        }

        val buffer = sourceBytes.copyOf()
        val keyOffset = findOnly(buffer, OLD_MODULUS, 0, buffer.size)
        if (keyOffset < 0) {
            return BootloaderPatchResult.Refused(
                "Xiaomi's public key modulus was not found exactly once in the backup. " +
                    "Nothing was patched.",
            )
        }
        System.arraycopy(NEW_MODULUS, 0, buffer, keyOffset, NEW_MODULUS.size)

        val patchOffsets = ArrayList<Int>(customPatches.size)
        for ((index, patch) in customPatches.withIndex()) {
            val at = findFirst(buffer, patch.search, 0, logicalEnd)
            if (at < 0) {
                return BootloaderPatchResult.Refused(
                    "Custom patch ${index + 1} search pattern was not found in the LK image. " +
                        "Nothing was patched.",
                )
            }
            System.arraycopy(patch.replace, 0, buffer, at, patch.replace.size)
            patchOffsets += at
        }

        val modified = runCatching { parseChain(buffer) }.getOrElse {
            return BootloaderPatchResult.Refused(
                "The patched LK image could not be read: ${it.message ?: "unknown error"}.",
            )
        }
        if (modified.endOffset != logicalEnd) {
            return BootloaderPatchResult.Refused(
                "The custom patch changed the LK image layout. Nothing was patched.",
            )
        }
        for (index in modified.endOffset until buffer.size) {
            if (buffer[index] != 0.toByte()) {
                return BootloaderPatchResult.Refused(
                    "The patched image has data after the LK image at offset $index.",
                )
            }
        }

        val overridden = ArrayList<String>()
        for (top in modified.partitions) {
            val cert2 = top.certs.firstOrNull { it.name.startsWith("cert2") }
                ?: return BootloaderPatchResult.Refused(
                    "Partition ${top.main.name} has no cert2 certificate block. " +
                        "Nothing was patched.",
                )
            val parsedCert = runCatching { parseCert2(cert2.data) }.getOrElse {
                return BootloaderPatchResult.Refused(
                    "The cert2 block of ${top.main.name} could not be parsed: " +
                        "${it.message ?: "unknown error"}. Nothing was patched.",
                )
            }
            val headerHash = sha256(top.main.header)
            val imageHash = dataHash(top.main.data)
            if (parsedCert.headerHash.contentEquals(headerHash) &&
                parsedCert.imageHash.contentEquals(imageHash)
            ) {
                continue
            }
            val block = buildOverrideBlock(parsedCert, headerHash, imageHash)
            val combined = ByteArray(block.size + cert2.data.size)
            System.arraycopy(block, 0, combined, 0, block.size)
            System.arraycopy(cert2.data, 0, combined, block.size, cert2.data.size)
            cert2.data = combined
            overridden += top.main.name
        }
        if (overridden.isEmpty()) {
            return BootloaderPatchResult.Refused(
                "No cert2 block needed the hash override. Nothing was patched.",
            )
        }

        val raw = runCatching { rebuild(modified.partitions) }.getOrElse {
            return BootloaderPatchResult.Refused(
                "The LK image could not be rebuilt: ${it.message ?: "unknown error"}.",
            )
        }
        if (raw.size.toLong() > SIZE) {
            return BootloaderPatchResult.Refused(
                "The patched LK image is ${raw.size} bytes. That is larger than 16,777,216 bytes.",
            )
        }
        val out = ByteArray(SIZE.toInt())
        System.arraycopy(raw, 0, out, 0, raw.size)
        val outSha = BootloaderBackup.sha256(out)
        val sourceSha = BootloaderBackup.sha256(sourceBytes)
        return BootloaderPatchResult.Ready(
            info = BootloaderPatchInfo(
                partition = partition,
                sourceName = BootloaderBackup.imageName(partition),
                sourceSha256 = sourceSha,
                size = out.size.toLong(),
                sha256 = outSha,
                rawSize = raw.size,
                keyOffset = keyOffset,
                overriddenPartitions = overridden,
                customPatchOffsets = patchOffsets,
            ),
            bytes = out,
        )
    }

    /** SHA-256 of the recorded public modulus. Used by tests and the UI. */
    fun publicModulusSha256(): String = BootloaderBackup.sha256(NEW_MODULUS)

    // --- cert2 DER parsing and override block (ported from liblk/lk-unlock) ---

    private data class ParsedCert2(
        val headerOidTlv: ByteArray,
        val imageOidTlv: ByteArray,
        val headerHash: ByteArray,
        val imageHash: ByteArray,
    )

    private data class Tlv(
        val tag: Int,
        val start: Int,
        val valueStart: Int,
        val valueEnd: Int,
    ) {
        val end: Int get() = valueEnd
    }

    private fun parseCert2(raw: ByteArray): ParsedCert2 {
        val root = readTlv(raw, 0, raw.size)
        if (root.tag != 0x30 || root.end != raw.size) {
            throw BootloaderPatchException("cert2 is not one DER sequence")
        }
        val inner = readTlv(raw, root.valueStart, root.valueEnd)
        if (inner.tag != 0x30) {
            throw BootloaderPatchException("cert2 inner sequence is missing")
        }
        val children = ArrayList<Tlv>()
        var offset = inner.valueStart
        while (offset < inner.valueEnd) {
            val tlv = readTlv(raw, offset, inner.valueEnd)
            children += tlv
            offset = tlv.end
        }
        if (offset != inner.valueEnd || children.size <= HEADER_HASH_INDEX) {
            throw BootloaderPatchException("cert2 inner sequence is too short")
        }
        val imageOid = children[IMAGE_HASH_OID_INDEX]
        val imageHashTlv = children[IMAGE_HASH_INDEX]
        val headerOid = children[HEADER_HASH_OID_INDEX]
        val headerHashTlv = children[HEADER_HASH_INDEX]
        if (imageOid.tag != 0x06 || headerOid.tag != 0x06) {
            throw BootloaderPatchException("cert2 hash algorithm OID is missing")
        }
        val imageOidValue = raw.copyOfRange(imageOid.valueStart, imageOid.valueEnd)
        val headerOidValue = raw.copyOfRange(headerOid.valueStart, headerOid.valueEnd)
        if (!imageOidValue.contentEquals(IMAGE_OID_VALUE) ||
            !headerOidValue.contentEquals(HEADER_OID_VALUE)
        ) {
            throw BootloaderPatchException("cert2 hash algorithm OID is not the expected one")
        }
        return ParsedCert2(
            headerOidTlv = raw.copyOfRange(headerOid.start, headerOid.end),
            imageOidTlv = raw.copyOfRange(imageOid.start, imageOid.end),
            headerHash = readHashBitString(raw, headerHashTlv),
            imageHash = readHashBitString(raw, imageHashTlv),
        )
    }

    private fun readHashBitString(raw: ByteArray, tlv: Tlv): ByteArray {
        if (tlv.tag != 0x03) {
            throw BootloaderPatchException("cert2 hash bit string is missing")
        }
        val length = tlv.valueEnd - tlv.valueStart
        if (length != 33 || raw[tlv.valueStart] != 0.toByte()) {
            throw BootloaderPatchException("cert2 hash bit string is not a 32-byte digest")
        }
        return raw.copyOfRange(tlv.valueStart + 1, tlv.valueEnd)
    }

    private fun readTlv(data: ByteArray, offset: Int, limit: Int): Tlv {
        if (offset < 0 || offset + 2 > limit) {
            throw BootloaderPatchException("DER value is cut off")
        }
        val tag = data[offset].toInt() and 0xff
        var at = offset + 1
        val first = data[at++].toInt() and 0xff
        var length: Int
        if (first and 0x80 == 0) {
            length = first
        } else {
            val count = first and 0x7f
            if (count == 0 || count > 4 || at + count > limit) {
                throw BootloaderPatchException("DER length is not valid")
            }
            var value = 0L
            for (index in 0 until count) {
                value = (value shl 8) or (data[at++].toLong() and 0xffL)
            }
            if (value > Int.MAX_VALUE) {
                throw BootloaderPatchException("DER length is too large")
            }
            length = value.toInt()
        }
        val valueStart = at
        val valueEnd = valueStart + length
        if (length < 0 || valueEnd > limit) {
            throw BootloaderPatchException("DER length points outside the block")
        }
        return Tlv(tag, offset, valueStart, valueEnd)
    }

    private fun buildOverrideBlock(
        cert: ParsedCert2,
        headerHash: ByteArray,
        imageHash: ByteArray,
    ): ByteArray {
        val content = ByteArrayOutputStream()
        content.write(cert.headerOidTlv)
        content.write(BIT_STRING_HASH_HEADER)
        content.write(headerHash)
        content.write(cert.imageOidTlv)
        content.write(BIT_STRING_HASH_HEADER)
        content.write(imageHash)
        val body = content.toByteArray()
        val length = derLength(body.size)
        return ByteArray(1 + length.size + body.size).also { out ->
            out[0] = 0xa0.toByte()
            System.arraycopy(length, 0, out, 1, length.size)
            System.arraycopy(body, 0, out, 1 + length.size, body.size)
        }
    }

    private fun derLength(length: Int): ByteArray {
        if (length < 0x80) return byteArrayOf(length.toByte())
        var value = length
        val bytes = ArrayList<Byte>()
        while (value > 0) {
            bytes.add(0, (value and 0xff).toByte())
            value = value ushr 8
        }
        return ByteArray(1 + bytes.size).also { out ->
            out[0] = (0x80 or bytes.size).toByte()
            for (index in bytes.indices) out[index + 1] = bytes[index]
        }
    }

    // --- LK image chain parsing and rebuild (ported from liblk) ---

    private class Entry(
        var header: ByteArray,
        var data: ByteArray,
        val name: String,
        val alignment: Int,
        val extended: Boolean,
    )

    private class TopPartition(
        val main: Entry,
        val certs: MutableList<Entry>,
    )

    private class Chain(
        val partitions: List<TopPartition>,
        val endOffset: Int,
    )

    private fun parseChain(data: ByteArray): Chain {
        val partitions = ArrayList<TopPartition>()
        var current: TopPartition? = null
        var offset = 0
        var ended = false
        var endOffset = 0
        var blocks = 0
        while (!ended && blocks < 64) {
            if (offset < 0 || offset + HEADER_SIZE > data.size) {
                throw BootloaderPatchException("the LK header is cut off at offset $offset")
            }
            val magic = u32(data, offset)
            if (magic != MAGIC) {
                throw BootloaderPatchException(
                    "the LK header magic is missing or wrong at offset $offset",
                )
            }
            val dsize = u32(data, offset + 4)
            val name = readName(data, offset + 8)
            val mode = u32(data, offset + 44)
            val extMagic = u32(data, offset + 48)
            val headerSize = u32(data, offset + 52)
            val headerVersion = u32(data, offset + 56)
            val listEnd = u32(data, offset + 64)
            val alignment = u32(data, offset + 68)
            val dsizeExtend = u32(data, offset + 72)
            if (extMagic != EXT_MAGIC) {
                throw BootloaderPatchException("the LK header layout magic is wrong at $name")
            }
            if (headerSize != HEADER_SIZE.toLong() || headerVersion != 1L) {
                throw BootloaderPatchException("the LK header version or header size is wrong")
            }
            if (alignment > 4096L || (alignment != 0L && (alignment and (alignment - 1)) != 0L)) {
                throw BootloaderPatchException("the LK header alignment is not valid")
            }
            if (listEnd != 0L && listEnd != 1L) {
                throw BootloaderPatchException("the LK partition end flag is not valid")
            }
            val extended = true
            val dataSize = (dsizeExtend shl 32) or dsize
            if (dataSize < 0L || dataSize > data.size.toLong()) {
                throw BootloaderPatchException("the LK size field is not valid at $name")
            }
            val dataStart = offset + HEADER_SIZE
            val dataEndLong = dataStart.toLong() + dataSize
            if (dataEndLong > data.size.toLong()) {
                throw BootloaderPatchException("the LK size field points past the end of the file")
            }
            val dataEnd = dataEndLong.toInt()
            val header = data.copyOfRange(offset, offset + HEADER_SIZE)
            val payload = data.copyOfRange(dataStart, dataEnd)
            val entry = Entry(
                header = header,
                data = payload,
                name = name,
                alignment = alignment.toInt(),
                extended = extended,
            )
            if (!name.startsWith("cert")) {
                current = TopPartition(entry, ArrayList())
                partitions += current
            } else {
                val owner = current ?: throw BootloaderPatchException(
                    "a certificate block is before any partition",
                )
                owner.certs += entry
            }
            blocks++
            if (listEnd == 1L) {
                ended = true
                endOffset = dataEnd
                break
            }
            var next = dataEnd
            val align = if (alignment == 0L) 8L else alignment
            if (next.toLong() % align != 0L) {
                next = (next.toLong() + align - (next.toLong() % align)).toInt()
            }
            if (next < 0 || next + HEADER_SIZE > data.size) {
                throw BootloaderPatchException("the LK partition list points past the end of the file")
            }
            // Keep unused mode validation explicit so malformed headers are refused.
            if (mode < 0L) throw BootloaderPatchException("the LK mode field is not valid")
            offset = next
        }
        if (!ended) throw BootloaderPatchException("the LK partition list has no end marker")
        if (partitions.isEmpty()) throw BootloaderPatchException("the LK image has no partitions")
        return Chain(partitions, endOffset)
    }

    private fun rebuild(partitions: List<TopPartition>): ByteArray {
        for (top in partitions) {
            writeU32(top.main.header, 64, 0L)
            for (cert in top.certs) writeU32(cert.header, 64, 0L)
        }
        val last = partitions.last()
        if (last.certs.isNotEmpty()) {
            writeU32(last.certs.last().header, 64, 1L)
        } else {
            writeU32(last.main.header, 64, 1L)
        }
        val out = ByteArrayOutputStream()
        fun emit(entry: Entry) {
            val size = entry.data.size
            writeU32(entry.header, 4, size.toLong() and 0xffffffffL)
            if (entry.extended) {
                writeU32(entry.header, 72, (size.toLong() ushr 32) and 0xffffffffL)
            }
            val align = if (entry.extended) entry.alignment else 8
            val pad = if (align > 0) (align - (size % align)) % align else 0
            out.write(entry.header)
            out.write(entry.data)
            if (pad > 0) out.write(ByteArray(pad))
        }
        for (top in partitions) {
            emit(top.main)
            for (cert in top.certs) emit(cert)
        }
        return out.toByteArray()
    }

    // --- helpers ---

    private fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun dataHash(data: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(data)
        val padding = (IMAGE_HASH_ALIGNMENT - (data.size % IMAGE_HASH_ALIGNMENT)) %
            IMAGE_HASH_ALIGNMENT
        if (padding > 0) digest.update(ByteArray(padding))
        return digest.digest()
    }

    private fun findOnly(data: ByteArray, needle: ByteArray, start: Int, endLimit: Int): Int {
        val first = findFirst(data, needle, start, endLimit)
        if (first < 0) return -1
        val second = findFirst(data, needle, first + 1, endLimit)
        return if (second >= 0) -1 else first
    }

    /** Returns the offset of the first full match with start+needle.size <= endLimit. */
    private fun findFirst(data: ByteArray, needle: ByteArray, start: Int, endLimit: Int): Int {
        if (needle.isEmpty()) return -1
        val last = endLimit - needle.size
        if (start > last) return -1
        var index = start
        outer@ while (index <= last) {
            for (offset in needle.indices) {
                if (data[index + offset] != needle[offset]) {
                    index++
                    continue@outer
                }
            }
            return index
        }
        return -1
    }

    private fun u32(data: ByteArray, offset: Int): Long =
        (data[offset].toLong() and 0xffL) or
            ((data[offset + 1].toLong() and 0xffL) shl 8) or
            ((data[offset + 2].toLong() and 0xffL) shl 16) or
            ((data[offset + 3].toLong() and 0xffL) shl 24)

    private fun writeU32(data: ByteArray, offset: Int, value: Long) {
        data[offset] = (value and 0xffL).toByte()
        data[offset + 1] = ((value ushr 8) and 0xffL).toByte()
        data[offset + 2] = ((value ushr 16) and 0xffL).toByte()
        data[offset + 3] = ((value ushr 24) and 0xffL).toByte()
    }

    private fun readName(data: ByteArray, offset: Int): String {
        var length = 0
        while (length < 32 && data[offset + length] != 0.toByte()) length++
        if (length == 0) throw BootloaderPatchException("the LK partition name is empty")
        for (index in 0 until length) {
            val value = data[offset + index].toInt() and 0xff
            if (value < 0x20 || value > 0x7e) {
                throw BootloaderPatchException("the LK partition name is not valid")
            }
        }
        return String(data, offset, length, Charsets.US_ASCII)
    }

    private fun hexBytes(hex: String): ByteArray {
        val clean = hex.filterNot { it.isWhitespace() }
        if (clean.length % 2 != 0) throw IllegalArgumentException("hex needs whole bytes")
        val out = ByteArray(clean.length / 2)
        for (index in out.indices) {
            val hi = Character.digit(clean[index * 2], 16)
            val lo = Character.digit(clean[index * 2 + 1], 16)
            if (hi < 0 || lo < 0) throw IllegalArgumentException("hex has an invalid digit")
            out[index] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}
