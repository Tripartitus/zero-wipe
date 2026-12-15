/*
 * ZeroWipe
 * Copyright (C) 2026 Tripartitus
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
package com.tripartitus.zerowipe.root

import java.io.File
import java.util.Locale

/** The active boot slot and the web tool used for Step 2. */
object BootloaderSlot {
    const val PROPERTY = "ro.boot.slot_suffix"
    const val WEB_TOOL_URL = "https://lkpatcher.r0rt1z2.com"
    const val EXPECTED_FILE_SIZE = 16_777_216L

    /** Turns ro.boot.slot_suffix into the matching lk partition. No guessing. */
    fun partitionForSuffix(suffix: String): String? =
        when (suffix.trim().lowercase(Locale.US)) {
            "_a" -> "lk_a"
            "_b" -> "lk_b"
            else -> null
        }

    fun suffixForPartition(partition: String): String? =
        when (partition) {
            "lk_a" -> "_a"
            "lk_b" -> "_b"
            else -> null
        }

    /** Fallback for a boot config line such as androidboot.slot_suffix = "_b". */
    fun suffixFromBootConfig(text: String): String? {
        val match = Regex("""androidboot\.slot_suffix\s*=\s*"?(_[ab])"?""").find(text)
        return match?.groupValues?.getOrNull(1)
    }
}

/** Fixed words and result text for Step 2. */
object BootloaderPatch {
    const val RESULT_OK = "File looks right"
    const val RESULT_FAILED = "This file is not right. Nothing was written."
    const val NEXT_LATER = "Step 2 done. Step 3 is below."
    const val DIR_NAME = "patched"
    const val UPLOAD_DIR_NAME = "upload"
    const val RECORD_NAME = "patch.txt"
    const val RECORD_HEADER = "zerowipe-bootloader-patch 2"
    const val REQUIRED_SIZE = 16_777_216L
    /** The web tool refuses any file larger than 5 MiB. */
    const val MAX_UPLOAD_BYTES = 5L * 1024L * 1024L
    const val UPLOAD_SUFFIX = "-upload.img"
}

data class UploadCopyInfo(
    val partition: String,
    val name: String,
    val size: Long,
    val sha256: String,
    val sourceSize: Long,
    val removedZeros: Long,
)

sealed class UploadCopyResult {
    class Ready(val info: UploadCopyInfo, val bytes: ByteArray) : UploadCopyResult()
    data class Refused(val reason: String) : UploadCopyResult()
}

/**
 * Makes the small file for the web tool. The full 16 MiB backup has an LK
 * block chain that ends at the last cert2 block. Every byte after that block
 * is zero. The upload copy keeps the whole LK image (including a zero byte at
 * the end of the last cert2 block, if there is one) and removes only the zero
 * bytes after it. The backup files are only read, never changed.
 */
object BootloaderUpload {
    fun nameFor(partition: String): String {
        require(partition in BootloaderBackup.PARTITIONS) { "unknown partition: $partition" }
        return partition + BootloaderPatch.UPLOAD_SUFFIX
    }

    fun make(activePartition: String, sourceBytes: ByteArray): UploadCopyResult {
        require(activePartition in BootloaderBackup.PARTITIONS) {
            "unknown partition: $activePartition"
        }
        if (sourceBytes.size.toLong() != BootloaderPatch.REQUIRED_SIZE) {
            return UploadCopyResult.Refused(
                "The backup file is ${sourceBytes.size} bytes. It must be 16,777,216 bytes.",
            )
        }
        val parsed = runCatching { LkImageParser.parse(sourceBytes) }.getOrElse {
            return UploadCopyResult.Refused(
                "The backup file could not be read as an LK image: " +
                    "${it.message ?: "unknown error"}.",
            )
        }
        val end = parsed.blocks.last().endOffset
        if (end <= 0L || end > sourceBytes.size.toLong()) {
            return UploadCopyResult.Refused(
                "The backup file has no valid LK image end.",
            )
        }
        for (index in end.toInt() until sourceBytes.size) {
            if (sourceBytes[index] != 0.toByte()) {
                return UploadCopyResult.Refused(
                    "The backup has data after the LK image. ZeroWipe cannot make the upload copy.",
                )
            }
        }
        if (end > BootloaderPatch.MAX_UPLOAD_BYTES) {
            return UploadCopyResult.Refused(
                "The trimmed file is $end bytes. That is more than 5,242,880 bytes (5 MiB), " +
                    "so the web tool will not accept it.",
            )
        }
        val bytes = sourceBytes.copyOf(end.toInt())
        return UploadCopyResult.Ready(
            info = UploadCopyInfo(
                partition = activePartition,
                name = nameFor(activePartition),
                size = end,
                sha256 = BootloaderBackup.sha256(bytes),
                sourceSize = sourceBytes.size.toLong(),
                removedZeros = sourceBytes.size.toLong() - end,
            ),
            bytes = bytes,
        )
    }

    /**
     * Makes the upload copy from [sourceFile] and saves it as [dir]/lk_*-upload.img.
     * A file over 5 MiB, a bad backup or a write error returns Refused.
     */
    fun prepare(dir: File, activePartition: String, sourceFile: File): UploadCopyResult {
        if (!sourceFile.isFile) {
            return UploadCopyResult.Refused("The backup file ${sourceFile.name} is missing.")
        }
        if (sourceFile.length() != BootloaderPatch.REQUIRED_SIZE) {
            return UploadCopyResult.Refused(
                "The backup file ${sourceFile.name} is ${sourceFile.length()} bytes. " +
                    "It must be 16,777,216 bytes.",
            )
        }
        val sourceBytes = runCatching { sourceFile.readBytes() }.getOrElse {
            return UploadCopyResult.Refused("The backup file ${sourceFile.name} cannot be read.")
        }
        val made = make(activePartition, sourceBytes)
        if (made !is UploadCopyResult.Ready) return made
        return runCatching {
            if (!dir.exists() && !dir.mkdirs()) error("Could not make files/bootloader/upload/.")
            if (!dir.isDirectory) error("files/bootloader/upload/ is not a folder.")
            val target = File(dir, made.info.name)
            val temp = File(dir, ".${made.info.name}.part")
            temp.writeBytes(made.bytes)
            if (target.exists() && !target.delete()) {
                temp.delete()
                error("Could not replace the old upload copy.")
            }
            if (!temp.renameTo(target)) {
                temp.delete()
                error("Could not save the upload copy.")
            }
            if (BootloaderBackup.sha256(target) != made.info.sha256) {
                error("The saved upload copy does not match.")
            }
            made
        }.getOrElse {
            UploadCopyResult.Refused(it.message ?: "Could not save the upload copy.")
        }
    }
}

data class PatchCheckLine(
    val kind: String,
    val ok: Boolean,
    val log: String,
    val plain: String? = null,
)

data class PatchFileInfo(
    val partition: String,
    val name: String,
    val size: Long,
    val sha256: String,
)

data class PatchCheckResult(
    val ok: Boolean,
    val source: PatchFileInfo,
    val upload: PatchFileInfo,
    val other: PatchFileInfo,
    val pickedName: String,
    val pickedSize: Long,
    val pickedSha256: String,
    val paddedSize: Long,
    val paddedSha256: String,
    val checks: List<PatchCheckLine>,
    val message: String,
    val reason: String?,
)

/**
 * Checks a file picked after the web tool ran. It never opens lk_a or lk_b for
 * writing and never writes a partition. The checks are:
 *  a) size is not empty and at most 16,777,216 bytes;
 *  b) SHA-256 differs from the upload copy, lk_a and lk_b;
 *  c) the LK header layout, magic and size field match the backup;
 *  d) every cert1/cert2 block parses with the same structure as the backup;
 *  e) the picked file pads with trailing zeros to 16,777,216 bytes, the
 *     picked bytes stay the same and the rest is zeros.
 *
 * This verifier keeps the original ZeroWipe implementation of the public
 * MediaTek LK on-disk format. The version 4.5 patch code (lk-unlock / liblk
 * port and lkpatcher-style custom patch list) is in BootloaderPatchEngine.kt.
 */
object BootloaderPatchedVerifier {

    fun verify(
        activePartition: String,
        sourceFile: File,
        otherFile: File,
        uploadFile: File,
        pickedName: String,
        picked: ByteArray,
    ): PatchCheckResult {
        require(activePartition in BootloaderBackup.PARTITIONS) {
            "unknown partition: $activePartition"
        }
        val source = sourceFile.readBytes()
        val other = otherFile.readBytes()
        if (!uploadFile.isFile) {
            throw IllegalStateException("The upload copy is missing. Run the backup again.")
        }
        val upload = uploadFile.readBytes()
        return verifyBytes(activePartition, source, other, upload, pickedName, picked)
    }

    fun verifyBytes(
        activePartition: String,
        sourceBytes: ByteArray,
        otherBytes: ByteArray,
        uploadBytes: ByteArray,
        pickedName: String,
        pickedBytes: ByteArray,
    ): PatchCheckResult {
        require(activePartition in BootloaderBackup.PARTITIONS) {
            "unknown partition: $activePartition"
        }
        val otherPartition = BootloaderBackup.PARTITIONS.first { it != activePartition }
        val sourceName = BootloaderBackup.imageName(activePartition)
        val otherName = BootloaderBackup.imageName(otherPartition)
        val uploadName = BootloaderUpload.nameFor(activePartition)
        val safePickedName = oneLine(pickedName).ifBlank { "lk-patched.img" }
        val sourceSize = sourceBytes.size.toLong()
        val otherSize = otherBytes.size.toLong()
        val uploadSize = uploadBytes.size.toLong()
        val pickedSize = pickedBytes.size.toLong()
        val sourceSha = BootloaderBackup.sha256(sourceBytes)
        val otherSha = BootloaderBackup.sha256(otherBytes)
        val uploadSha = BootloaderBackup.sha256(uploadBytes)
        val pickedSha = BootloaderBackup.sha256(pickedBytes)

        val checks = ArrayList<PatchCheckLine>(5)

        // (a) size: not empty and at most 16,777,216 bytes
        val sizeOk = pickedSize in 1..BootloaderPatch.REQUIRED_SIZE
        val sizePlain = when {
            pickedSize == 0L ->
                "Size check failed: the picked file is empty. It must not be empty."
            pickedSize > BootloaderPatch.REQUIRED_SIZE ->
                "Size check failed: the picked file is $pickedSize bytes. " +
                    "It must be at most 16,777,216 bytes."
            else -> null
        }
        checks += PatchCheckLine(
            kind = "size",
            ok = sizeOk,
            log = if (sizeOk) {
                "ok: picked file is $pickedSize bytes (not empty, at most 16,777,216 bytes)"
            } else {
                "FAILED: picked file is $pickedSize bytes; it must not be empty and " +
                    "must be at most ${BootloaderPatch.REQUIRED_SIZE} bytes"
            },
            plain = sizePlain,
        )

        // (b) hash: differs from the upload copy, lk_a and lk_b
        val hashOk = pickedSha != uploadSha && pickedSha != sourceSha && pickedSha != otherSha
        val hashPlain = when (pickedSha) {
            uploadSha ->
                "Hash check failed: the picked file is the same as the upload copy $uploadName. " +
                    "The web tool did not change it, or you picked the wrong file."
            sourceSha ->
                "Hash check failed: the picked file is the same as the original $sourceName. " +
                    "The web tool did not change it, or you picked the wrong file."
            otherSha ->
                "Hash check failed: the picked file is the same as the other slot file " +
                    "$otherName. Do not use the other slot file."
            else -> null
        }
        checks += PatchCheckLine(
            kind = "hash",
            ok = hashOk,
            log = if (hashOk) {
                "ok: picked SHA-256 $pickedSha differs from $uploadName, $sourceName and $otherName"
            } else {
                "FAILED: picked SHA-256 $pickedSha equals " + when (pickedSha) {
                    uploadSha -> uploadName
                    sourceSha -> sourceName
                    else -> otherName
                }
            },
            plain = hashPlain,
        )

        val sourceParsed = runCatching { LkImageParser.parse(sourceBytes) }
        val pickedParsed = runCatching { LkImageParser.parse(pickedBytes) }

        // (c) LK header
        val headerCheck = checkHeader(sourceParsed, pickedParsed)
        checks += headerCheck

        // (d) certificate blocks
        val certCheck = checkCertificates(sourceParsed, pickedParsed)
        checks += certCheck

        // (e) pad to 16,777,216 bytes and compare the padded data back
        val padOutcome = checkPad(
            pickedParsed = pickedParsed,
            pickedBytes = pickedBytes,
            sourceSha = sourceSha,
            otherSha = otherSha,
            uploadSha = uploadSha,
        )
        checks += padOutcome.line

        val firstFailure = checks.firstOrNull { !it.ok }
        val ok = firstFailure == null
        return PatchCheckResult(
            ok = ok,
            source = PatchFileInfo(activePartition, sourceName, sourceSize, sourceSha),
            upload = PatchFileInfo(activePartition, uploadName, uploadSize, uploadSha),
            other = PatchFileInfo(otherPartition, otherName, otherSize, otherSha),
            pickedName = safePickedName,
            pickedSize = pickedSize,
            pickedSha256 = pickedSha,
            paddedSize = padOutcome.padded?.size?.toLong() ?: 0L,
            paddedSha256 = padOutcome.paddedSha.orEmpty(),
            checks = checks,
            message = if (ok) BootloaderPatch.RESULT_OK else BootloaderPatch.RESULT_FAILED,
            reason = firstFailure?.plain,
        )
    }

    /** Pads a picked file with trailing zeros to 16,777,216 bytes. */
    fun padToRequiredSize(picked: ByteArray): ByteArray {
        require(picked.size.toLong() <= BootloaderPatch.REQUIRED_SIZE) {
            "the picked file is too large to pad"
        }
        val out = ByteArray(BootloaderPatch.REQUIRED_SIZE.toInt())
        System.arraycopy(picked, 0, out, 0, picked.size)
        return out
    }

    private fun checkHeader(
        sourceParsed: Result<LkImageParser.ParsedImage>,
        pickedParsed: Result<LkImageParser.ParsedImage>,
    ): PatchCheckLine {
        fun fail(logDetail: String, plain: String): PatchCheckLine =
            PatchCheckLine("header", false, "FAILED: $logDetail", plain)

        val original = sourceParsed.getOrElse {
            return fail(
                "the backup LK image could not be parsed: ${it.message}",
                "Header check failed: the backup file could not be parsed, so the picked file cannot be checked.",
            )
        }
        val picked = pickedParsed.getOrElse {
            return fail(
                "the picked file LK image could not be parsed: ${it.message}",
                "Header check failed: ${it.message}",
            )
        }
        val base = original.blocks.firstOrNull()
            ?: return fail("the backup has no LK header", "Header check failed: the backup has no LK header.")
        val other = picked.blocks.firstOrNull()
            ?: return fail("the picked file has no LK header", "Header check failed: the picked file has no LK header.")

        if (other.name != base.name) {
            return fail(
                "first partition is ${other.name}, expected ${base.name}",
                "Header check failed: the first LK header is not for ${base.name}.",
            )
        }
        if (!sameHeaderLayout(base, other)) {
            return fail(
                "header layout fields differ (magic=${other.magic}, ext=${other.extMagic}, " +
                    "header_size=${other.headerSize}, header_version=${other.headerVersion}, " +
                    "alignment=${other.alignment})",
                "Header check failed: the LK header layout changed. It must match the backup.",
            )
        }
        if (other.dataSize != base.dataSize) {
            return fail(
                "LK size field is ${other.dataSize}, expected ${base.dataSize}",
                "Header check failed: the LK size field changed. The backup says " +
                    "${base.dataSize} bytes; the picked file says ${other.dataSize} bytes.",
            )
        }
        if (picked.blocks.size != original.blocks.size) {
            return fail(
                "block count is ${picked.blocks.size}, expected ${original.blocks.size}",
                "Header check failed: the partition layout changed. The backup has " +
                    "${original.blocks.size} blocks; the picked file has ${picked.blocks.size}.",
            )
        }
        for (index in original.blocks.indices) {
            val a = original.blocks[index]
            val b = picked.blocks[index]
            if (a.name != b.name) {
                return fail(
                    "block ${index + 1} is ${b.name}, expected ${a.name}",
                    "Header check failed: the partition layout changed at block ${index + 1}. " +
                        "Expected ${a.name}, found ${b.name}.",
                )
            }
            if (!sameHeaderLayout(a, b) || a.imageListEnd != b.imageListEnd) {
                return fail(
                    "block ${index + 1} (${a.name}) changed its header layout or end flag",
                    "Header check failed: the LK header layout changed in the ${a.name} block. " +
                        "It must match the backup.",
                )
            }
            if (a.dataSize != b.dataSize && !a.name.startsWith("cert2")) {
                return fail(
                    "block ${index + 1} (${a.name}) size field is ${b.dataSize}, expected ${a.dataSize}",
                    "Header check failed: the size field of the ${a.name} block changed. " +
                        "The backup says ${a.dataSize} bytes; the picked file says ${b.dataSize} bytes.",
                )
            }
        }
        return PatchCheckLine(
            kind = "header",
            ok = true,
            log = "ok: magic=0x${hex32(base.magic)}, ext_magic=0x${hex32(base.extMagic)}, " +
                "header_version=${base.headerVersion}, lk_size=${base.dataSize}, " +
                "blocks=${original.blocks.size} match the backup",
        )
    }

    private class PadOutcome(
        val line: PatchCheckLine,
        val padded: ByteArray?,
        val paddedSha: String?,
    )

    private fun checkPad(
        pickedParsed: Result<LkImageParser.ParsedImage>,
        pickedBytes: ByteArray,
        sourceSha: String,
        otherSha: String,
        uploadSha: String,
    ): PadOutcome {
        fun fail(logDetail: String, plain: String): PadOutcome = PadOutcome(
            PatchCheckLine("pad", false, "FAILED: $logDetail", plain),
            null,
            null,
        )

        val picked = pickedParsed.getOrElse {
            return fail(
                "the picked LK image could not be parsed: ${it.message}",
                "Pad check failed: the picked file could not be parsed, so it cannot be padded.",
            )
        }
        val end = picked.blocks.lastOrNull()?.endOffset
            ?: return fail(
                "the picked file has no LK blocks",
                "Pad check failed: the picked file has no LK blocks.",
            )
        if (end > pickedBytes.size.toLong()) {
            return fail(
                "the LK image end ($end) is past the picked file size (${pickedBytes.size})",
                "Pad check failed: the picked file ends before the last LK block.",
            )
        }
        for (index in end.toInt() until pickedBytes.size) {
            if (pickedBytes[index] != 0.toByte()) {
                return fail(
                    "the picked file has a non-zero byte after the LK image at offset $index",
                    "Pad check failed: the picked file has data after the LK image. " +
                        "It must only have zeros after it.",
                )
            }
        }
        val padded = padToRequiredSize(pickedBytes)
        // Compare the padded data back: patched bytes are unchanged and the rest is zeros.
        var prefixSame = true
        for (index in pickedBytes.indices) {
            if (padded[index] != pickedBytes[index]) {
                prefixSame = false
                break
            }
        }
        var restZero = true
        for (index in pickedBytes.size until padded.size) {
            if (padded[index] != 0.toByte()) {
                restZero = false
                break
            }
        }
        if (!prefixSame || !restZero || padded.size.toLong() != BootloaderPatch.REQUIRED_SIZE) {
            return fail(
                "the padded data does not match the picked file",
                "Pad check failed: the padded file does not match the picked file.",
            )
        }
        val paddedSha = BootloaderBackup.sha256(padded)
        if (paddedSha == sourceSha || paddedSha == otherSha || paddedSha == uploadSha) {
            return fail(
                "padded SHA-256 $paddedSha equals a backup file or the upload copy",
                "Pad check failed: the padded file is the same as a backup file or the upload copy. " +
                    "Nothing changed.",
            )
        }
        return PadOutcome(
            PatchCheckLine(
                kind = "pad",
                ok = true,
                log = "ok: padded to ${BootloaderPatch.REQUIRED_SIZE} bytes with trailing zeros; " +
                    "picked bytes unchanged, rest zeros; ready SHA-256 $paddedSha",
            ),
            padded,
            paddedSha,
        )
    }

    private fun sameHeaderLayout(a: LkImageParser.Block, b: LkImageParser.Block): Boolean =
        a.magic == b.magic &&
            a.extMagic == b.extMagic &&
            a.headerSize == b.headerSize &&
            a.headerVersion == b.headerVersion &&
            a.imageType == b.imageType &&
            a.alignment == b.alignment &&
            a.memoryAddress == b.memoryAddress &&
            a.mode == b.mode &&
            a.memoryAddressExtend == b.memoryAddressExtend

    private fun checkCertificates(
        sourceParsed: Result<LkImageParser.ParsedImage>,
        pickedParsed: Result<LkImageParser.ParsedImage>,
    ): PatchCheckLine {
        fun fail(logDetail: String, plain: String): PatchCheckLine =
            PatchCheckLine("cert", false, "FAILED: $logDetail", plain)

        val original = sourceParsed.getOrElse {
            return fail(
                "the backup LK image could not be parsed: ${it.message}",
                "Cert check failed: the backup file could not be parsed, so the certificate blocks cannot be checked.",
            )
        }
        val picked = pickedParsed.getOrElse {
            return fail(
                "the picked file LK image could not be parsed: ${it.message}",
                "Cert check failed: the certificate blocks could not be read because the LK headers are not valid.",
            )
        }
        if (picked.blocks.size != original.blocks.size) {
            return fail(
                "block count is ${picked.blocks.size}, expected ${original.blocks.size}",
                "Cert check failed: the certificate blocks do not have the same layout as the backup.",
            )
        }
        var previousName = "lk"
        var checked = 0
        for (index in original.blocks.indices) {
            val a = original.blocks[index]
            val b = picked.blocks[index]
            if (!a.name.startsWith("cert")) {
                previousName = a.name
                continue
            }
            checked++
            if (b.name != a.name) {
                return fail(
                    "block ${index + 1} is ${b.name}, expected ${a.name}",
                    "Cert check failed: the $previousName certificate block is missing from the picked file.",
                )
            }
            val originalShape = runCatching {
                val node = DerParser.parseSingle(a.data)
                if (node.tag != 0x30) throw DerParseException("certificate is not a DER sequence")
                shape(a.data, node)
            }.getOrElse {
                return fail(
                    "${a.name} of $previousName in the backup is invalid: ${it.message}",
                    "Cert check failed: the backup certificate block for $previousName is not valid.",
                )
            }
            val valid = if (a.name == "cert2") {
                validateCert2(a.data, b.data, originalShape)
            } else {
                validateStandard(a.data, b.data, originalShape)
            }
            if (!valid) {
                return fail(
                    "${a.name} of $previousName does not parse with the same structure as the backup",
                    "Cert check failed: the ${a.name} certificate block for $previousName is missing " +
                        "or damaged. It does not parse the same as the backup.",
                )
            }
        }
        if (checked == 0) {
            return fail(
                "the image has no certificate blocks",
                "Cert check failed: the picked file has no certificate blocks.",
            )
        }
        return PatchCheckLine(
            kind = "cert",
            ok = true,
            log = "ok: $checked cert1/cert2 blocks parse with the same structure as the backup",
        )
    }

    private fun validateStandard(original: ByteArray, picked: ByteArray, originalShape: String): Boolean =
        runCatching {
            val nodes = DerParser.parseNodes(picked)
            if (nodes.size != 1) return@runCatching false
            val node = nodes.single()
            if (node.tag != 0x30) return@runCatching false
            shape(picked, node) == originalShape
        }.getOrDefault(false)

    private fun validateCert2(original: ByteArray, picked: ByteArray, originalShape: String): Boolean =
        runCatching {
            val nodes = DerParser.parseNodes(picked)
            if (nodes.isEmpty()) return@runCatching false
            if (nodes.size == 1) {
                val node = nodes.single()
                return@runCatching node.tag == 0x30 && shape(picked, node) == originalShape
            }
            if (nodes.size != 2) return@runCatching false
            val first = nodes[0]
            val second = nodes[1]
            if (second.tag != 0x30 || shape(picked, second) != originalShape) return@runCatching false
            val originalNode = DerParser.parseSingle(original)
            val originalOids = HashSet<String>()
            collectOids(original, originalNode, originalOids)
            if (first.tag == 0xa0) {
                validOverrideBlock(picked, first, originalOids)
            } else if (first.tag == 0x03) {
                validWrapBitString(picked, first, originalShape)
            } else {
                false
            }
        }.getOrDefault(false)

    private fun validOverrideBlock(
        data: ByteArray,
        node: DerNode,
        originalOids: Set<String>,
    ): Boolean {
        if (node.children.size != 4) return false
        val tags = node.children.map { it.tag }
        if (tags != listOf(0x06, 0x03, 0x06, 0x03)) return false
        val oid1 = hex(data, node.children[0].valueStart, node.children[0].valueEnd)
        val oid2 = hex(data, node.children[2].valueStart, node.children[2].valueEnd)
        if (oid1 !in originalOids || oid2 !in originalOids) return false
        for (index in listOf(1, 3)) {
            val bitString = node.children[index]
            if (bitString.valueEnd - bitString.valueStart != 33) return false
            if (data[bitString.valueStart] != 0.toByte()) return false
        }
        return true
    }

    private fun validWrapBitString(data: ByteArray, node: DerNode, originalShape: String): Boolean {
        val valueLength = node.valueEnd - node.valueStart
        if (valueLength < 2 || data[node.valueStart] != 0.toByte()) return false
        val inner = runCatching {
            DerParser.parseSingle(data, node.valueStart + 1, node.valueEnd)
        }.getOrNull() ?: return false
        return inner.tag == 0x30 && shape(data, inner) == originalShape
    }

    private fun collectOids(data: ByteArray, node: DerNode, out: MutableSet<String>) {
        if (node.tag == 0x06) out.add(hex(data, node.valueStart, node.valueEnd))
        for (child in node.children) collectOids(data, child, out)
    }

    private fun shape(data: ByteArray, node: DerNode): String {
        val out = StringBuilder()
        appendShape(data, node, out, 0)
        return out.toString()
    }

    private fun appendShape(data: ByteArray, node: DerNode, out: StringBuilder, depth: Int) {
        if (depth > 24) throw DerParseException("certificate is nested too deeply")
        out.append(node.tag.toString(16))
        if (node.tag == 0x06) {
            out.append('=')
            out.append(hex(data, node.valueStart, node.valueEnd))
        }
        if (node.children.isNotEmpty()) {
            out.append('(')
            for (child in node.children) {
                appendShape(data, child, out, depth + 1)
                out.append(',')
            }
            out.append(')')
        }
    }

    private fun hex(data: ByteArray, start: Int, end: Int): String {
        val chars = CharArray((end - start) * 2)
        var at = 0
        for (index in start until end) {
            val value = data[index].toInt() and 0xff
            chars[at++] = "0123456789abcdef"[value ushr 4]
            chars[at++] = "0123456789abcdef"[value and 0x0f]
        }
        return String(chars)
    }

    private fun hex32(value: Long): String =
        (value and 0xffffffffL).toString(16).padStart(8, '0')

    private fun oneLine(text: String): String =
        text.replace('\n', ' ').replace('\r', ' ').trim()
}

/** Saves the accepted copy and patch.txt. It must only run after checks pass. */
object BootloaderPatchRecord {
    fun format(result: PatchCheckResult, savedName: String, createdAt: Long): String = buildString {
        appendLine(BootloaderPatch.RECORD_HEADER)
        appendLine("source_slot=${BootloaderSlot.suffixForPartition(result.source.partition).orEmpty()}")
        appendLine("source_file=${oneLine(result.source.name)}")
        appendLine("source_size=${result.source.size}")
        appendLine("source_sha256=${result.source.sha256}")
        appendLine("upload_file=${oneLine(result.upload.name)}")
        appendLine("upload_size=${result.upload.size}")
        appendLine("upload_sha256=${result.upload.sha256}")
        appendLine("other_file=${oneLine(result.other.name)}")
        appendLine("other_sha256=${result.other.sha256}")
        appendLine("picked_file=${oneLine(result.pickedName)}")
        appendLine("picked_size=${result.pickedSize}")
        appendLine("picked_sha256=${result.pickedSha256}")
        appendLine("saved_file=${oneLine(savedName)}")
        appendLine("ready_size=${result.paddedSize}")
        appendLine("ready_sha256=${result.paddedSha256}")
        for (line in result.checks) {
            appendLine("check_${line.kind}=${if (line.ok) "ok" else "failed"}")
        }
        appendLine("result=${if (result.ok) "ok" else "refused"}")
        appendLine("created=$createdAt")
    }

    private fun oneLine(text: String): String =
        text.replace('\n', ' ').replace('\r', ' ').trim()
}

object BootloaderPatchStore {

    fun safeName(name: String): String {
        val base = name.substringAfterLast('/').substringAfterLast('\\').trim()
        val clean = buildString {
            for (ch in base) {
                when {
                    ch.code < 0x20 || ch.code == 0x7f -> Unit
                    ch in "\\:*?\"<>|" -> append('_')
                    else -> append(ch)
                }
            }
        }.trim().trim('.', ' ').take(80)
        if (clean.isBlank() || clean == "." || clean == "..") return "lk-patched.img"
        if (clean.equals(BootloaderPatch.RECORD_NAME, ignoreCase = true) ||
            clean.equals(".${BootloaderPatch.RECORD_NAME}.part", ignoreCase = true)
        ) {
            return "lk-patched.img"
        }
        return clean
    }

    /**
     * Saves [bytes] and patch.txt only when the check passed. A refused result
     * returns a failure and creates no folder or file.
     */
    fun saveAccepted(
        dir: File,
        result: PatchCheckResult,
        bytes: ByteArray,
        createdAt: Long = System.currentTimeMillis(),
    ): Result<File> {
        if (!result.ok) {
            return Result.failure(IllegalArgumentException("A refused file must not be saved."))
        }
        if (bytes.size.toLong() != BootloaderPatch.REQUIRED_SIZE) {
            return Result.failure(
                IllegalArgumentException("The ready file must be 16,777,216 bytes."),
            )
        }
        if (BootloaderBackup.sha256(bytes) != result.paddedSha256) {
            return Result.failure(
                IllegalArgumentException("The padded data does not match the check result."),
            )
        }
        return runCatching {
            if (!dir.exists() && !dir.mkdirs()) error("Could not make files/bootloader/patched/.")
            if (!dir.isDirectory) error("files/bootloader/patched/ is not a folder.")
            val savedName = safeName(result.pickedName)
            val target = File(dir, savedName)
            val targetTemp = File(dir, ".$savedName.part")
            targetTemp.writeBytes(bytes)
            if (target.exists() && !target.delete()) {
                targetTemp.delete()
                error("Could not replace the old copy of $savedName.")
            }
            if (!targetTemp.renameTo(target)) {
                targetTemp.delete()
                error("Could not save the patched copy.")
            }
            val recordText = BootloaderPatchRecord.format(result, savedName, createdAt)
            val record = File(dir, BootloaderPatch.RECORD_NAME)
            val recordTemp = File(dir, ".${BootloaderPatch.RECORD_NAME}.part")
            recordTemp.writeText(recordText, Charsets.UTF_8)
            if (record.exists() && !record.delete()) {
                recordTemp.delete()
                target.delete()
                error("Could not replace patch.txt.")
            }
            if (!recordTemp.renameTo(record)) {
                recordTemp.delete()
                target.delete()
                error("Could not save patch.txt.")
            }
            target
        }
    }
}

private class LkParseException(message: String) : Exception(message)
private class DerParseException(message: String) : Exception(message)

private class DerNode(
    val tag: Int,
    val valueStart: Int,
    val valueEnd: Int,
    val end: Int,
    val children: List<DerNode>,
)

/** Minimal DER reader for the MediaTek certificate blocks. */
private object DerParser {
    private const val MAX_DEPTH = 16
    private const val MAX_NODES = 20_000

    fun parseNodes(data: ByteArray, start: Int = 0, end: Int = data.size): List<DerNode> {
        if (start < 0 || end > data.size || start > end) throw DerParseException("invalid certificate range")
        val out = ArrayList<DerNode>()
        var off = start
        val counter = intArrayOf(0)
        while (off < end) {
            val node = parseOne(data, off, end, 0, counter)
            out.add(node)
            off = node.end
        }
        if (off != end) throw DerParseException("trailing bytes in certificate block")
        return out
    }

    fun parseSingle(data: ByteArray, start: Int = 0, end: Int = data.size): DerNode {
        val nodes = parseNodes(data, start, end)
        if (nodes.size != 1) throw DerParseException("expected one DER object")
        return nodes.single()
    }

    private fun parseOne(
        data: ByteArray,
        start: Int,
        limit: Int,
        depth: Int,
        counter: IntArray,
    ): DerNode {
        if (depth > MAX_DEPTH) throw DerParseException("certificate is nested too deeply")
        counter[0]++
        if (counter[0] > MAX_NODES) throw DerParseException("certificate has too many objects")
        var off = start
        if (off >= limit) throw DerParseException("certificate is cut off")
        val tag = data[off].toInt() and 0xff
        off++
        if ((tag and 0x1f) == 0x1f) throw DerParseException("unsupported DER tag")
        if (off >= limit) throw DerParseException("certificate length is missing")
        val first = data[off].toInt() and 0xff
        off++
        val length: Int
        if ((first and 0x80) == 0) {
            length = first
        } else {
            val count = first and 0x7f
            if (count == 0 || count > 4) throw DerParseException("invalid DER length")
            if (off + count > limit) throw DerParseException("DER length is cut off")
            var value = 0L
            for (i in 0 until count) {
                value = (value shl 8) or (data[off + i].toLong() and 0xffL)
            }
            off += count
            if (value < 0 || value > Int.MAX_VALUE) throw DerParseException("DER length is too large")
            length = value.toInt()
        }
        if (length < 0 || off + length > limit) throw DerParseException("DER length points outside the block")
        val valueStart = off
        val valueEnd = off + length
        val constructed = (tag and 0x20) != 0
        val children = if (!constructed) {
            emptyList()
        } else {
            val list = ArrayList<DerNode>()
            var childOff = valueStart
            while (childOff < valueEnd) {
                val child = parseOne(data, childOff, valueEnd, depth + 1, counter)
                list.add(child)
                childOff = child.end
            }
            if (childOff != valueEnd) throw DerParseException("DER child length mismatch")
            list
        }
        return DerNode(tag, valueStart, valueEnd, valueEnd, children)
    }
}

/** Parser for the MediaTek LK partition chain (not a patcher). */
internal object LkImageParser {
    const val MAGIC = 0x58881688L
    const val EXT_MAGIC = 0x58891689L
    const val HEADER_SIZE = 512

    data class Block(
        val name: String,
        val magic: Long,
        val dataSize: Long,
        val memoryAddress: Long,
        val mode: Long,
        val extMagic: Long,
        val headerSize: Long,
        val headerVersion: Long,
        val imageType: Long,
        val imageListEnd: Long,
        val alignment: Long,
        val memoryAddressExtend: Long,
        val data: ByteArray,
        /** Offset in the file just after this block's data. */
        val endOffset: Long,
    )

    data class ParsedImage(val blocks: List<Block>)

    fun parse(data: ByteArray): ParsedImage {
        if (data.size < HEADER_SIZE) throw LkParseException("the file is too small to hold an LK header")
        val blocks = ArrayList<Block>()
        var offset = 0L
        var ended = false
        while (blocks.size < 64) {
            if (offset + HEADER_SIZE > data.size) {
                throw LkParseException("the LK header is cut off")
            }
            val at = offset.toInt()
            val magic = u32(data, at)
            if (magic != MAGIC) {
                throw LkParseException(
                    "the LK header magic is missing or wrong at block ${blocks.size + 1}",
                )
            }
            val dsize = u32(data, at + 4)
            val name = readName(data, at + 8)
            val maddr = u32(data, at + 40)
            val mode = u32(data, at + 44)
            val extMagic = u32(data, at + 48)
            val headerSize = u32(data, at + 52)
            val headerVersion = u32(data, at + 56)
            val imageType = u32(data, at + 60)
            val listEnd = u32(data, at + 64)
            val alignment = u32(data, at + 68)
            val dsizeExtend = u32(data, at + 72)
            val maddrExtend = u32(data, at + 76)

            if (extMagic != EXT_MAGIC) {
                throw LkParseException(
                    "the LK header layout magic is not the same as the original lk image",
                )
            }
            if (headerSize != HEADER_SIZE.toLong() || headerVersion != 1L) {
                throw LkParseException("the LK header version or header size changed")
            }
            if (alignment > 4096L || (alignment != 0L && (alignment and (alignment - 1)) != 0L)) {
                throw LkParseException("the LK header alignment is not valid")
            }
            if (listEnd != 0L && listEnd != 1L) {
                throw LkParseException("the LK partition end flag is not valid")
            }
            val dataSize = (dsizeExtend shl 32) or dsize
            if (dataSize < 0) throw LkParseException("the LK size field is not valid")
            val dataStart = offset + HEADER_SIZE
            val dataEnd = dataStart + dataSize
            if (dataEnd > data.size.toLong()) {
                throw LkParseException("the LK header size field points past the end of the file")
            }
            blocks.add(
                Block(
                    name = name,
                    magic = magic,
                    dataSize = dataSize,
                    memoryAddress = maddr,
                    mode = mode,
                    extMagic = extMagic,
                    headerSize = headerSize,
                    headerVersion = headerVersion,
                    imageType = imageType,
                    imageListEnd = listEnd,
                    alignment = alignment,
                    memoryAddressExtend = maddrExtend,
                    data = data.copyOfRange(dataStart.toInt(), dataEnd.toInt()),
                    endOffset = dataEnd,
                ),
            )
            if (listEnd == 1L) {
                ended = true
                break
            }
            var next = dataEnd
            val align = if (alignment == 0L) 8L else alignment
            if (next % align != 0L) next += align - (next % align)
            if (next > data.size.toLong()) {
                throw LkParseException("the LK partition list points past the end of the file")
            }
            offset = next
        }
        if (!ended) throw LkParseException("the LK partition list has no end marker")
        return ParsedImage(blocks)
    }

    private fun u32(data: ByteArray, offset: Int): Long =
        (data[offset].toLong() and 0xffL) or
            ((data[offset + 1].toLong() and 0xffL) shl 8) or
            ((data[offset + 2].toLong() and 0xffL) shl 16) or
            ((data[offset + 3].toLong() and 0xffL) shl 24)

    private fun readName(data: ByteArray, offset: Int): String {
        val raw = data.copyOfRange(offset, offset + 32)
        var length = 0
        while (length < raw.size && raw[length] != 0.toByte()) length++
        if (length == 0) throw LkParseException("the LK partition name is empty")
        for (i in 0 until length) {
            val value = raw[i].toInt() and 0xff
            if (value < 0x20 || value > 0x7e) {
                throw LkParseException("the LK partition name is not valid")
            }
        }
        return String(raw, 0, length, Charsets.US_ASCII)
    }
}
