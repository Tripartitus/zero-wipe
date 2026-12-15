/*
 * ZeroWipe
 * Copyright (C) 2026 Tripartitus
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
package com.tripartitus.zerowipe.root

import java.io.File
import java.util.Locale

/** One file row shown in the 4.6 test-only bootloader report. */
data class BootloaderTestFile(
    val name: String,
    val size: Long,
    val sha256: String,
    val expectedSha256: String,
    val exists: Boolean = true,
) {
    val sizeOk: Boolean get() = exists && size == BootloaderTest46.SIZE
    val hashOk: Boolean get() = exists && sha256 == expectedSha256
    val ok: Boolean get() = sizeOk && hashOk
}

/** Result of one 4.6 test-only run. Nothing here writes a partition. */
data class BootloaderTestResult(
    val folder: File,
    val summary: String,
    val selfCheckOk: Boolean,
    val files: List<File>,
    val logFile: File,
    val error: String? = null,
)

/**
 * ZeroWipe 4.6 test-only bootloader patcher.
 *
 * This build saves four files and a log in the app's own external files folder
 * (Android/data/com.tripartitus.zerowipe/files/bootloader-test/). It never
 * writes lk_a, lk_b or any block device, and it does not use root.
 *
 * Writing is hard-locked for this build: [WRITE_ENABLED] is false, the UI
 * buttons are disabled, and the root runner refuses any write environment.
 */
object BootloaderTest46 {
    const val VERSION_NAME = "4.6"
    const val VERSION_CODE = 21L
    const val DIR_NAME = "bootloader-test"
    const val LOG_NAME = "bootloader-test-log.txt"
    const val NAME_A_ORIGINAL = "lk_a-original.img"
    const val NAME_B_ORIGINAL = "lk_b-original.img"
    const val NAME_A_PATCHED = "lk_a-patched.img"
    const val NAME_B_PATCHED = "lk_b-patched.img"
    const val SIZE = 16_777_216L
    const val PATCH_MODE = "lk-unlock v2.0 cert2 override (empty custom patch list)"
    const val UNKNOWN = "unknown"
    const val WRITE_ENABLED = false
    const val WRITE_LOCK_NOTE =
        "Writing is turned off in this build until the patched file is checked."

    val FILE_NAMES: List<String> = listOf(
        NAME_A_ORIGINAL,
        NAME_B_ORIGINAL,
        NAME_A_PATCHED,
        NAME_B_PATCHED,
    )

    fun fileName(partition: String, patched: Boolean): String = when (partition) {
        "lk_a" -> if (patched) NAME_A_PATCHED else NAME_A_ORIGINAL
        "lk_b" -> if (patched) NAME_B_PATCHED else NAME_B_ORIGINAL
        else -> throw IllegalArgumentException("unknown partition: $partition")
    }

    fun folderDisplay(packageName: String): String =
        "Android/data/$packageName/files/$DIR_NAME/"

    fun expectedSha(partition: String, patched: Boolean): String =
        if (patched) {
            Bootloader45.EXPECTED.getValue(partition)
        } else {
            Bootloader45.ORIGINAL.getValue(partition)
        }

    fun writeAllowed(): Boolean = WRITE_ENABLED

    /** Always false in this build, even with the exact word WRITE and the box ticked. */
    fun writeConfirmAllowed(word: String, checked: Boolean): Boolean = false

    /** The root runner refuses any bootloader write environment in this build. */
    fun writeEnvBlocked(extraEnvironment: Map<String, String>): Boolean =
        !WRITE_ENABLED && extraEnvironment.keys.any { it.startsWith("ZW_BOOTLOADER_WRITE") }

    fun formatReport(
        appVersion: String,
        versionCode: Long,
        codename: String,
        build: String,
        buildFingerprint: String,
        slotSuffix: String,
        activePartition: String?,
        patchMode: String,
        folderDisplay: String,
        files: List<BootloaderTestFile>,
        extraErrors: List<String> = emptyList(),
    ): String {
        val failures = ArrayList<String>(extraErrors)
        for (file in files) {
            if (!file.exists) {
                failures += "${file.name}: file is missing"
                continue
            }
            if (!file.sizeOk) {
                failures += "${file.name}: size is ${file.size} bytes, expected 16,777,216 bytes " +
                    "(16777216 B)"
            }
            if (!file.hashOk) {
                failures += "${file.name}: SHA-256 is ${file.sha256}, expected ${file.expectedSha256}"
            }
        }
        val selfCheckOk = files.size == 4 && files.all { it.ok } && failures.isEmpty()
        val activeLine = activePartition?.takeIf { it.isNotBlank() }
            ?.let { BootloaderBackup.imageName(it) } ?: UNKNOWN
        return buildString {
            appendLine("ZeroWipe bootloader test patch (test only, no partition write)")
            appendLine("self-check: ${if (selfCheckOk) "OK" else "FAILED"}")
            appendLine("patch mode: $patchMode")
            appendLine("app version: $appVersion (versionCode $versionCode)")
            appendLine("phone codename: ${codename.ifBlank { "unknown" }}")
            appendLine("phone build: ${build.ifBlank { "unknown" }}")
            appendLine("phone build fingerprint: ${buildFingerprint.ifBlank { "unknown" }}")
            appendLine("slot suffix: ${slotSuffix.ifBlank { "(empty)" }}")
            appendLine("active slot file: $activeLine")
            appendLine("tested slots: lk_a, lk_b")
            appendLine("folder: $folderDisplay")
            appendLine("log file: $LOG_NAME")
            appendLine()
            appendLine("files:")
            for (file in files) {
                if (!file.exists) {
                    appendLine("${file.name} | missing | SHA-256: missing")
                } else {
                    val formatted = String.format(Locale.US, "%,d", file.size)
                    appendLine(
                        "${file.name} | size: $formatted bytes (${file.size} B) | " +
                            "SHA-256: $file.sha256",
                    )
                }
            }
            appendLine()
            appendLine("expected patched SHA-256:")
            appendLine("$NAME_A_PATCHED: ${Bootloader45.SHA_A}")
            appendLine("$NAME_B_PATCHED: ${Bootloader45.SHA_B}")
            if (failures.isNotEmpty()) {
                appendLine()
                appendLine("failures:")
                for (failure in failures) appendLine("- $failure")
            }
        }.trimEnd() + "\n"
    }
}

/**
 * Builds the four test files and the log next to them. It only reads the
 * app's verified backups and never opens a partition or asks for root.
 */
object BootloaderTestWriter {

    fun run(
        dir: File,
        backupDir: File,
        appVersion: String,
        versionCode: Long,
        codename: String,
        build: String,
        buildFingerprint: String,
        slotSuffix: String,
        activePartition: String?,
        packageName: String,
    ): BootloaderTestResult {
        val display = BootloaderTest46.folderDisplay(packageName)
        val errors = ArrayList<String>()
        val checkNow = BootloaderBackup.verifyExisting(backupDir)
        val prepared = runCatching {
            if (dir.exists() && !dir.deleteRecursively()) error("Could not clear the old test folder.")
            if (!dir.exists() && !dir.mkdirs()) error("Could not make the bootloader-test folder.")
            if (!dir.isDirectory) error("The bootloader-test path is not a folder.")
        }.exceptionOrNull()
        if (prepared != null) {
            errors += prepared.message ?: "Could not prepare the bootloader-test folder."
        }

        if (checkNow !is BackupCheck.Verified) {
            errors += "The verified backup is not valid now. Run Step 1 again. " +
                (checkNow as? BackupCheck.Refused)?.reason.orEmpty()
        } else if (prepared == null) {
            for (partition in BootloaderBackup.PARTITIONS) {
                val sourceFile = BootloaderBackup.imageFile(backupDir, partition)
                val sourceBytes = runCatching { sourceFile.readBytes() }.getOrNull()
                if (sourceBytes == null) {
                    errors += "$partition: the verified backup could not be read"
                    continue
                }
                val originalName = BootloaderTest46.fileName(partition, patched = false)
                saveBytes(dir, originalName, sourceBytes)?.let { errors += it }

                val patchResult = runCatching {
                    BootloaderPatchEngine.patchVerifiedBackupForTest(partition, sourceBytes)
                }.getOrElse {
                    BootloaderPatchResult.Refused(it.message ?: "patch failed")
                }
                when (patchResult) {
                    is BootloaderPatchResult.Ready -> {
                        val patchedName = BootloaderTest46.fileName(partition, patched = true)
                        saveBytes(dir, patchedName, patchResult.bytes)?.let { errors += it }
                    }
                    is BootloaderPatchResult.Refused -> {
                        errors += "$partition patch refused: ${patchResult.reason}"
                    }
                }
            }
        }

        val files = ArrayList<BootloaderTestFile>(4)
        if (prepared == null) {
            for (partition in BootloaderBackup.PARTITIONS) {
                files += fileRow(dir, partition, patched = false)
            }
            for (partition in BootloaderBackup.PARTITIONS) {
                files += fileRow(dir, partition, patched = true)
            }
        } else {
            for (partition in BootloaderBackup.PARTITIONS) {
                files += missingRow(partition, patched = false)
            }
            for (partition in BootloaderBackup.PARTITIONS) {
                files += missingRow(partition, patched = true)
            }
        }

        var summary = BootloaderTest46.formatReport(
            appVersion = appVersion,
            versionCode = versionCode,
            codename = codename,
            build = build,
            buildFingerprint = buildFingerprint,
            slotSuffix = slotSuffix,
            activePartition = activePartition,
            patchMode = BootloaderTest46.PATCH_MODE,
            folderDisplay = display,
            files = files,
            extraErrors = errors,
        )
        val logFile = File(dir, BootloaderTest46.LOG_NAME)
        if (prepared == null) {
            val logError = runCatching {
                logFile.writeText(summary, Charsets.UTF_8)
                null
            }.getOrElse { it.message ?: "Could not write the log file." }
            if (logError != null) {
                errors += "log file: $logError"
                summary = BootloaderTest46.formatReport(
                    appVersion = appVersion,
                    versionCode = versionCode,
                    codename = codename,
                    build = build,
                    buildFingerprint = buildFingerprint,
                    slotSuffix = slotSuffix,
                    activePartition = activePartition,
                    patchMode = BootloaderTest46.PATCH_MODE,
                    folderDisplay = display,
                    files = files,
                    extraErrors = errors,
                )
            }
        }
        val selfCheckOk = files.all { it.ok } && errors.isEmpty() && prepared == null
        val shareFiles = ArrayList<File>()
        if (prepared == null) {
            for (name in BootloaderTest46.FILE_NAMES) {
                val file = File(dir, name)
                if (file.isFile) shareFiles += file
            }
            if (logFile.isFile) shareFiles += logFile
        }
        return BootloaderTestResult(
            folder = dir,
            summary = summary,
            selfCheckOk = selfCheckOk,
            files = shareFiles,
            logFile = logFile,
            error = errors.firstOrNull(),
        )
    }

    private fun fileRow(dir: File, partition: String, patched: Boolean): BootloaderTestFile {
        val name = BootloaderTest46.fileName(partition, patched)
        val file = File(dir, name)
        val expected = BootloaderTest46.expectedSha(partition, patched)
        if (!file.isFile) return BootloaderTestFile(name, 0L, "", expected, exists = false)
        val sha = runCatching { BootloaderBackup.sha256(file) }.getOrDefault("")
        return BootloaderTestFile(
            name = name,
            size = file.length(),
            sha256 = sha,
            expectedSha256 = expected,
            exists = sha.isNotBlank(),
        )
    }

    private fun missingRow(partition: String, patched: Boolean): BootloaderTestFile =
        BootloaderTestFile(
            name = BootloaderTest46.fileName(partition, patched),
            size = 0L,
            sha256 = "",
            expectedSha256 = BootloaderTest46.expectedSha(partition, patched),
            exists = false,
        )

    private fun saveBytes(dir: File, name: String, bytes: ByteArray): String? {
        val target = File(dir, name)
        val temp = File(dir, ".$name.part")
        return runCatching {
            temp.writeBytes(bytes)
            if (target.exists() && !target.delete()) {
                error("Could not replace the old $name.")
            }
            if (!temp.renameTo(target)) {
                error("Could not save $name.")
            }
            null
        }.getOrElse { error ->
            runCatching { temp.delete() }
            "$name: ${error.message ?: "could not be saved"}"
        }
    }
}
