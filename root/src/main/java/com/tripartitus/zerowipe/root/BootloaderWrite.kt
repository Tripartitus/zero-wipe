/*
 * ZeroWipe
 * Copyright (C) 2026 Tripartitus
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
package com.tripartitus.zerowipe.root

import java.io.File
import java.util.Locale

/**
 * Fixed values for Step 3 of ZeroWipe 4.5. The two patched results are made on
 * the phone from the app's verified backups with the lk-unlock v2.0 override
 * mode and padded to 16,777,216 bytes. Only these exact SHA-256 values are
 * accepted for a write. The private key is not in this app and is never
 * downloaded by it. The public modulus is the only key material in the app.
 */
object Bootloader45 {
    const val SIZE = 16_777_216L
    const val NAME_A = "lk_a-patched.img"
    const val NAME_B = "lk_b-patched.img"
    const val SHA_A = "d953a730ff91d11d04fd0cd602dda60d019b36f5a69d2b8c829ec5d21eb62d77"
    const val SHA_B = "8819a0e09c018fe4f107b6e7a4885747d5f0dd2bedf16269de994484e572b014"
    const val ORIGINAL_SHA_A = "a67c683b218e90934b4b6e1fe84f9cfbfc02a60449544af3c340a34cf40a44ec"
    const val ORIGINAL_SHA_B = "7d65db654c31ed2510aece705cd995408002b9b0229cc29286072a5b07b0bb4a"
    const val KEY_FINGERPRINT = "e74ae35b911fd9e3c9965cafdfac0614a7deca3d91aab066243a8bf0dbc517d8"
    const val KEY_MODULUS_SHA256 =
        "3bd05b3eb9305eb003d0c6591493a6330837f777ba53df1f2184e03d0142ead0"

    /** The recorded RSA-2048 public modulus of the existing key pair (public key only). */
    const val PUBLIC_KEY_MODULUS_HEX =
        "99f6ed95c98c2e48b538d2a2b16abd2d97c77cadf55721fa1abb5d38425bb6b9" +
            "f16d76e6820ab9765ea6b7d678cc9459f9ce3771505c1294ba377781bd673aca" +
            "827c4abe5286174b2d1c0ded11fa1674d72d521e221e7881c602204514abb1" +
            "4a4a01f4b363cf4b03c5f43fc326309675906ac2b0d61dd3b213963c306c9893" +
            "f5a92f7de75549b15540d0c8090c9ccadfdf3d6ed8f2d27790749079b707d178" +
            "ddefd42f4ded64eb4a3fa059baf6ff4c23e2fd770f1d29015840bb5daafaa39" +
            "e25cd924a68c3f594fe288d4f842fb8814d78da07d020930498da1ca66912fa3" +
            "52a369e0359ef043067a51510d24b793e565e9d2096e686586c14d1358186122" +
            "0ed"

    val EXPECTED: Map<String, String> = linkedMapOf(
        "lk_a" to SHA_A,
        "lk_b" to SHA_B,
    )

    val ORIGINAL: Map<String, String> = linkedMapOf(
        "lk_a" to ORIGINAL_SHA_A,
        "lk_b" to ORIGINAL_SHA_B,
    )

    fun fileName(partition: String): String = when (partition) {
        "lk_a" -> NAME_A
        "lk_b" -> NAME_B
        else -> throw IllegalArgumentException("unknown partition: $partition")
    }

    fun stagedName(partition: String): String {
        if (partition !in BootloaderBackup.PARTITIONS) {
            throw IllegalArgumentException("unknown partition: $partition")
        }
        return "$partition.img"
    }
}

data class PatchedFileCheck(
    val partition: String,
    val pickedName: String,
    val size: Long,
    val sha256: String,
    val ok: Boolean,
    val reason: String?,
)

/**
 * Checks one picked patched file for Step 3. A file is accepted only when its
 * size is exactly 16,777,216 bytes and its SHA-256 is the recorded value for
 * that slot. Everything else is refused with a plain reason.
 */
object BootloaderWriteImages {
    private val SHA = Regex("[0-9a-f]{64}")

    fun check(
        partition: String,
        pickedName: String,
        size: Long,
        sha256: String,
        expected: Map<String, String> = Bootloader45.EXPECTED,
        originals: Map<String, String> = Bootloader45.ORIGINAL,
        requiredSize: Long = Bootloader45.SIZE,
    ): PatchedFileCheck {
        require(partition in BootloaderBackup.PARTITIONS) { "unknown partition: $partition" }
        val other = BootloaderBackup.PARTITIONS.first { it != partition }
        val safeName = pickedName.replace('\n', ' ').replace('\r', ' ').trim()
            .ifBlank { "picked file" }
        val hash = sha256.trim().lowercase(Locale.US)
        val wantName = expected[partition]?.let { Bootloader45.fileName(partition) }
            ?: Bootloader45.fileName(partition)
        fun refuse(reason: String) = PatchedFileCheck(
            partition = partition,
            pickedName = safeName,
            size = size,
            sha256 = hash,
            ok = false,
            reason = reason,
        )

        if (size <= 0L) {
            return refuse("Size check failed: the picked file is empty. Pick $wantName.")
        }
        if (size != requiredSize) {
            val wantSize = String.format(Locale.US, "%,d", requiredSize)
            return refuse(
                "Size check failed: the picked file is $size bytes. " +
                    "It must be $wantSize bytes. Nothing was written.",
            )
        }
        if (!SHA.matches(hash)) {
            return refuse(
                "Hash check failed: the picked file has no valid SHA-256 value. " +
                    "Nothing was written.",
            )
        }
        val want = expected[partition]
            ?: return refuse("This slot has no recorded patched SHA-256 value. Nothing was written.")
        if (hash == want) {
            return PatchedFileCheck(
                partition = partition,
                pickedName = safeName,
                size = size,
                sha256 = hash,
                ok = true,
                reason = null,
            )
        }
        val otherExpected = expected[other]
        if (otherExpected != null && hash == otherExpected) {
            return refuse(
                "This is the ${other} patched file (${Bootloader45.fileName(other)}), not " +
                    "${Bootloader45.fileName(partition)}. Pick the right file. Nothing was written.",
            )
        }
        if (hash == originals[partition] || hash == originals[other]) {
            return refuse(
                "Hash check failed: this is an original backup file, not a patched file. " +
                    "Pick ${Bootloader45.fileName(partition)}. Nothing was written.",
            )
        }
        return refuse(
            "Hash check failed: this file is not the exact patched file for $partition. " +
                "Expected $want, got $hash. Nothing was written.",
        )
    }

    fun checkBytes(
        partition: String,
        pickedName: String,
        bytes: ByteArray,
        expected: Map<String, String> = Bootloader45.EXPECTED,
        originals: Map<String, String> = Bootloader45.ORIGINAL,
        requiredSize: Long = Bootloader45.SIZE,
    ): PatchedFileCheck = check(
        partition = partition,
        pickedName = pickedName,
        size = bytes.size.toLong(),
        sha256 = BootloaderBackup.sha256(bytes),
        expected = expected,
        originals = originals,
        requiredSize = requiredSize,
    )
}

/** The typed confirmation word and the plain confirm box before a write. */
object BootloaderWriteGate {
    const val WORD = "WRITE"
    const val RESTORE_WORD = "RESTORE"

    fun typedWordOk(input: String): Boolean = input.trim() == WORD

    fun confirmAllowed(input: String, checked: Boolean): Boolean =
        checked && typedWordOk(input)

    fun restoreTypedWordOk(input: String): Boolean = input.trim() == RESTORE_WORD

    fun restoreConfirmAllowed(input: String, checked: Boolean): Boolean =
        checked && restoreTypedWordOk(input)
}

/** The expected hashes for a write or a restore run. */
object BootloaderWritePlan {
    fun patchedExpected(): Map<String, String> = Bootloader45.EXPECTED

    /** Uses the hashes from the verified backup record for a restore. */
    fun restoreExpected(backup: BackupCheck.Verified): Map<String, String>? {
        val out = LinkedHashMap<String, String>(2)
        for (partition in BootloaderBackup.PARTITIONS) {
            val file = backup.files.firstOrNull { it.partition == partition } ?: return null
            if (file.name != BootloaderBackup.imageName(partition)) return null
            if (file.size <= 0L) return null
            if (!Regex(BootloaderBackup.SHA256_REGEX).matches(file.sha256)) return null
            out[partition] = file.sha256
        }
        return out
    }
}

data class NativeSlotResult(
    val status: String,
    val errno: Int,
    val bytes: Long,
    val wrote: Boolean,
    val verified: Boolean,
)

data class NativeWriteResult(
    val reply: String,
    val slots: Map<String, NativeSlotResult>,
)

/** Reads the result file written by the native parent for a write run. */
object BootloaderWriteResult {
    const val HEADER = "zerowipe-bootloader-write-result 1"

    fun parse(text: String): NativeWriteResult? {
        val lines = text.trim().lines().map { it.trimEnd('\r') }
        if (lines.firstOrNull() != HEADER) return null
        val values = HashMap<String, String>()
        for (line in lines.drop(1)) {
            if (line.isBlank()) continue
            val at = line.indexOf('=')
            if (at <= 0) return null
            values[line.substring(0, at)] = line.substring(at + 1)
        }
        val reply = values["reply"]?.takeIf { it.isNotBlank() } ?: return null
        val slots = LinkedHashMap<String, NativeSlotResult>(2)
        for (partition in BootloaderBackup.PARTITIONS) {
            val status = values["${partition}_status"] ?: return null
            if (status.isBlank()) return null
            val errno = values["${partition}_errno"]?.toIntOrNull() ?: return null
            val bytes = values["${partition}_bytes"]?.toLongOrNull() ?: return null
            val wrote = parseYesNo(values["${partition}_wrote"]) ?: return null
            val verified = parseYesNo(values["${partition}_verified"]) ?: return null
            if (errno < 0 || bytes < 0L) return null
            slots[partition] = NativeSlotResult(status, errno, bytes, wrote, verified)
        }
        return NativeWriteResult(reply, slots)
    }

    private fun parseYesNo(value: String?): Boolean? = when (value) {
        "yes" -> true
        "no" -> false
        else -> null
    }
}

enum class WriteOperation { WRITE, RESTORE }

data class WriteEvaluation(
    val ok: Boolean,
    val operation: WriteOperation,
    val message: String,
    val failedPartition: String? = null,
    val failedStatus: String? = null,
)

/**
 * Compares the native write result and the app's own read-back hashes with the
 * expected SHA-256 values. Any difference stops the run and says which slot
 * failed. The root helper stops before the second slot after a mismatch; this
 * check also stops at the first failed slot in the reply.
 */
object BootloaderWriteVerifier {
    fun evaluate(
        operation: WriteOperation,
        expected: Map<String, String>,
        native: NativeWriteResult?,
        readback: Map<String, String?>,
    ): WriteEvaluation {
        val verb = if (operation == WriteOperation.WRITE) "Write" else "Restore"
        fun failed(
            message: String,
            partition: String? = null,
            status: String? = null,
        ) = WriteEvaluation(
            ok = false,
            operation = operation,
            message = "$verb stopped: $message",
            failedPartition = partition,
            failedStatus = status,
        )

        if (native == null) {
            return failed(
                "the root write returned no result. Nothing is confirmed. " +
                    "Do not continue. Use Restore original bootloader from backup if needed.",
            )
        }
        if (native.reply != "ok") {
            return failed(
                "the root write did not complete (reply ${native.reply}). Nothing is confirmed. " +
                    "Do not continue. Use Restore original bootloader from backup if needed.",
            )
        }
        for (partition in BootloaderBackup.PARTITIONS) {
            val slot = native.slots[partition]
                ?: return failed(
                    "the root write did not report $partition.",
                    partition = partition,
                    status = "missing",
                )
            if (slot.status != "ok") {
                return failed(
                    "$partition: ${plainStatus(slot.status, slot.errno)}",
                    partition = partition,
                    status = slot.status,
                )
            }
            if (!slot.verified) {
                return failed(
                    "$partition: the root write did not confirm the read-back hash.",
                    partition = partition,
                    status = slot.status,
                )
            }
            val want = expected[partition]
                ?: return failed(
                    "$partition: there is no expected SHA-256 value.",
                    partition = partition,
                    status = slot.status,
                )
            val got = readback[partition]?.trim()?.lowercase(Locale.US)
            if (got.isNullOrBlank()) {
                return failed(
                    "$partition: the partition read-back file is missing.",
                    partition = partition,
                    status = slot.status,
                )
            }
            if (got != want) {
                return failed(
                    "$partition: the read-back SHA-256 does not match the expected value. " +
                        "Expected $want, got $got. Do not continue.",
                    partition = partition,
                    status = "verify-mismatch",
                )
            }
        }
        val message = if (operation == WriteOperation.WRITE) {
            "Write verified. lk_a and lk_b match the expected patched SHA-256 values."
        } else {
            "Restore verified. lk_a and lk_b match the original backup SHA-256 values."
        }
        return WriteEvaluation(
            ok = true,
            operation = operation,
            message = message,
        )
    }

    fun plainStatus(status: String, errno: Int): String = when (status) {
        "ok" -> "ok"
        "source-open-failed" ->
            "the staged file could not be opened (errno $errno). Nothing was written for this slot."
        "source-size-failed" ->
            "the staged file is not 16,777,216 bytes. Nothing was written for this slot."
        "source-hash-mismatch" ->
            "the staged file does not match the expected SHA-256. Nothing was written for this slot."
        "partition-open-failed" ->
            "the partition could not be opened for writing (errno $errno)."
        "size-failed" ->
            "the partition size could not be read (errno $errno). Nothing was written."
        "size-mismatch" ->
            "the partition is not 16,777,216 bytes. Nothing was written."
        "write-failed" ->
            "the write failed (errno $errno)."
        "readback-open-failed" ->
            "the partition could not be opened again for the read-back check (errno $errno)."
        "readback-failed" ->
            "the partition could not be read back for the hash check."
        "readback-save-failed" ->
            "the read-back copy could not be saved (errno $errno)."
        "verify-mismatch" ->
            "the read-back SHA-256 does not match the expected value. This is a mismatch."
        "not-attempted" -> "this partition was not attempted because an earlier step failed."
        "bad-request" -> "the write request was not valid. Nothing was written."
        else -> "status $status (errno $errno)."
    }
}

/** Copies checked sources into a clean staging folder and verifies the copies. */
object BootloaderWriteStage {
    fun prepare(
        stageDir: File,
        sources: Map<String, File>,
        expected: Map<String, String>,
        requiredSize: Long = Bootloader45.SIZE,
    ): Result<List<BackupFileInfo>> {
        if (sources.keys != BootloaderBackup.PARTITIONS.toSet()) {
            return Result.failure(IllegalArgumentException("both lk_a and lk_b files are needed"))
        }
        for (partition in BootloaderBackup.PARTITIONS) {
            val want = expected[partition]
                ?: return Result.failure(
                    IllegalArgumentException("missing expected SHA-256 for $partition"),
                )
            val source = sources[partition]
                ?: return Result.failure(IllegalArgumentException("missing $partition source file"))
            if (!source.isFile) {
                return Result.failure(
                    IllegalArgumentException("the source file for $partition is missing"),
                )
            }
            val got = runCatching { BootloaderBackup.sha256(source) }.getOrNull()
                ?: return Result.failure(
                    IllegalArgumentException("the source file for $partition cannot be read"),
                )
            if (got != want) {
                return Result.failure(
                    IllegalArgumentException(
                        "the source file for $partition does not match the expected SHA-256 " +
                            "($got, expected $want). Nothing was written.",
                    ),
                )
            }
        }
        return runCatching {
            if (stageDir.exists() && !stageDir.deleteRecursively()) {
                error("Could not clear the write staging folder.")
            }
            if (!stageDir.exists() && !stageDir.mkdirs()) {
                error("Could not make the write staging folder.")
            }
            if (!stageDir.isDirectory) error("The write staging path is not a folder.")
            val files = ArrayList<BackupFileInfo>(2)
            for (partition in BootloaderBackup.PARTITIONS) {
                val source = sources.getValue(partition)
                val want = expected.getValue(partition)
                val target = File(stageDir, Bootloader45.stagedName(partition))
                source.inputStream().use { input ->
                    target.outputStream().use { output -> input.copyTo(output) }
                }
                val gotSize = target.length()
                val gotHash = BootloaderBackup.sha256(target)
                if (gotSize != requiredSize || gotHash != want) {
                    stageDir.deleteRecursively()
                    error(
                        "The staged copy of $partition does not match the expected SHA-256. " +
                            "Nothing was written.",
                    )
                }
                files += BackupFileInfo(
                    partition = partition,
                    name = target.name,
                    size = gotSize,
                    sha256 = gotHash,
                )
            }
            files
        }
    }

    fun cleanup(stageDir: File) {
        runCatching { stageDir.deleteRecursively() }
    }
}
