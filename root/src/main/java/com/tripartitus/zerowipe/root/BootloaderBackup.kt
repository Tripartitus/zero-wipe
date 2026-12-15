package com.tripartitus.zerowipe.root

import java.io.File
import java.security.MessageDigest
import java.util.Locale

/** One saved bootloader image: its partition, file name, size and SHA-256. */
data class BackupFileInfo(
    val partition: String,
    val name: String,
    val size: Long,
    val sha256: String,
)

/** The result of checking or making a bootloader backup. */
sealed class BackupCheck {
    data class Verified(
        val files: List<BackupFileInfo>,
        val manifestText: String,
        val createdAt: Long,
    ) : BackupCheck()

    data class Refused(val reason: String) : BackupCheck()
}

/** The text record saved next to lk_a.img and lk_b.img. */
data class BackupManifest(
    val model: String,
    val kernel: String,
    val createdAt: Long,
    val files: List<BackupFileInfo>,
)

/**
 * First part of the bootloader unlock: copy lk_a and lk_b, hash each file, then
 * re-read the files and confirm the hashes still match. Nothing here writes to a
 * partition or needs root; the native read happens before this class runs.
 */
object BootloaderBackup {
    val PARTITIONS: List<String> = listOf("lk_a", "lk_b")
    const val IMAGE_SUFFIX = ".img"
    const val DIR_NAME = "bootloader"
    const val MANIFEST_NAME = "backup.txt"
    const val MANIFEST_HEADER = "zerowipe-bootloader-backup 1"
    const val SHA256_REGEX = "[0-9a-f]{64}"

    private val HASH_LINE = Regex("^([0-9a-f]{64})  (lk_a\\.img|lk_b\\.img)  size=([0-9]+)$")

    fun imageName(partition: String): String {
        require(partition in PARTITIONS) { "unknown partition: $partition" }
        return partition + IMAGE_SUFFIX
    }

    fun imageFile(dir: File, partition: String): File = File(dir, imageName(partition))

    fun manifestFile(dir: File): File = File(dir, MANIFEST_NAME)

    /**
     * The path shown on the screen and copied by the Copy button. The app's
     * external files folder is
     * /storage/emulated/0/Android/data/com.tripartitus.zerowipe/files.
     */
    fun displayPath(externalFilesDir: File, partition: String): String {
        val base = externalFilesDir.absolutePath.trimEnd('/').trimStart('/')
        return "$base/$DIR_NAME/${imageName(partition)}"
    }

    fun hashLine(info: BackupFileInfo): String =
        "${info.sha256}  ${info.name}  size=${info.size}"

    fun sha256(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return hex(digest)
    }

    fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count <= 0) break
                digest.update(buffer, 0, count)
            }
        }
        return hex(digest.digest())
    }

    private fun hex(bytes: ByteArray): String {
        val out = StringBuilder(bytes.size * 2)
        for (byte in bytes) {
            out.append(String.format(Locale.US, "%02x", byte.toInt() and 0xff))
        }
        return out.toString()
    }

    fun formatManifest(
        files: List<BackupFileInfo>,
        model: String,
        kernel: String,
        createdAt: Long,
    ): String = buildString {
        appendLine(MANIFEST_HEADER)
        appendLine("model=${oneLine(model)}")
        appendLine("kernel=${oneLine(kernel)}")
        appendLine("created=$createdAt")
        for (file in files) appendLine(hashLine(file))
    }

    fun parseManifest(text: String): BackupManifest? {
        val lines = text.trim().lines().map { it.trimEnd('\r') }
        if (lines.size != 6 || lines[0] != MANIFEST_HEADER) return null
        if (!lines[1].startsWith("model=") ||
            !lines[2].startsWith("kernel=") ||
            !lines[3].startsWith("created=")
        ) {
            return null
        }
        val created = lines[3].removePrefix("created=").toLongOrNull() ?: return null
        if (created < 0L) return null
        val files = ArrayList<BackupFileInfo>(PARTITIONS.size)
        val seen = HashSet<String>()
        for (index in 4..5) {
            val match = HASH_LINE.matchEntire(lines[index]) ?: return null
            val hash = match.groupValues[1]
            val name = match.groupValues[2]
            val size = match.groupValues[3].toLongOrNull() ?: return null
            if (size <= 0L) return null
            val partition = name.removeSuffix(IMAGE_SUFFIX)
            if (partition !in PARTITIONS || !seen.add(partition)) return null
            files += BackupFileInfo(partition, name, size, hash)
        }
        if (seen.size != PARTITIONS.size) return null
        return BackupManifest(
            model = lines[1].removePrefix("model="),
            kernel = lines[2].removePrefix("kernel="),
            createdAt = created,
            files = files.sortedBy { PARTITIONS.indexOf(it.partition) },
        )
    }

    /** Reads both image files and computes size and SHA-256. No manifest write. */
    fun readFiles(dir: File): BackupCheck {
        val out = ArrayList<BackupFileInfo>(PARTITIONS.size)
        for (partition in PARTITIONS) {
            val name = imageName(partition)
            val file = File(dir, name)
            if (!file.isFile) return BackupCheck.Refused("The file $name is missing.")
            val size = file.length()
            if (size <= 0L) return BackupCheck.Refused("The file $name is empty.")
            val hash = runCatching { sha256(file) }.getOrNull()
                ?: return BackupCheck.Refused("The file $name cannot be read.")
            out += BackupFileInfo(partition, name, size, hash)
        }
        return BackupCheck.Verified(out, "", 0L)
    }

    /**
     * Computes the SHA-256 of each saved file, checks it against [expected]
     * when given, writes the manifest, then re-reads and re-hashes both files
     * to confirm the hashes still match. A mismatch saves no manifest.
     */
    fun createAndVerify(
        dir: File,
        model: String,
        kernel: String,
        expected: List<BackupFileInfo> = emptyList(),
        createdAt: Long = System.currentTimeMillis(),
    ): BackupCheck {
        val first = readFiles(dir)
        if (first is BackupCheck.Refused) return first
        first as BackupCheck.Verified
        for (want in expected) {
            val got = first.files.firstOrNull { it.partition == want.partition }
                ?: return BackupCheck.Refused("The saved copy of ${want.name} is missing.")
            if (got.size != want.size || got.sha256 != want.sha256) {
                return BackupCheck.Refused(
                    "The saved copy of ${want.name} does not match the file that was read. " +
                        "Backup not accepted.",
                )
            }
        }
        val second = readFiles(dir)
        if (second is BackupCheck.Refused) return second
        second as BackupCheck.Verified
        for (a in first.files) {
            val b = second.files.firstOrNull { it.partition == a.partition }
                ?: return BackupCheck.Refused("The file ${a.name} is missing on the second read.")
            if (a.size != b.size || a.sha256 != b.sha256) {
                return BackupCheck.Refused(
                    "The file ${a.name} changed while it was checked. Backup not accepted.",
                )
            }
        }
        val manifest = formatManifest(first.files, model, kernel, createdAt)
        val saved = runCatching {
            dir.mkdirs()
            manifestFile(dir).writeText(manifest, Charsets.UTF_8)
        }.isSuccess
        if (!saved) return BackupCheck.Refused("The backup record could not be saved.")
        return BackupCheck.Verified(first.files, manifest, createdAt)
    }

    /**
     * Reads the saved manifest and re-reads and re-hashes both files. A backup
     * is verified only when the manifest is valid and both real files match it.
     */
    fun verifyExisting(dir: File): BackupCheck {
        if (!dir.isDirectory) return BackupCheck.Refused("No verified backup yet.")
        val file = manifestFile(dir)
        if (!file.isFile) return BackupCheck.Refused("No verified backup yet.")
        val text = runCatching { file.readText(Charsets.UTF_8) }.getOrNull()
            ?: return BackupCheck.Refused("The backup record cannot be read.")
        val manifest = parseManifest(text)
            ?: return BackupCheck.Refused("The backup record is not valid. Run the backup again.")
        val actual = readFiles(dir)
        if (actual is BackupCheck.Refused) return actual
        actual as BackupCheck.Verified
        for (want in manifest.files) {
            val got = actual.files.firstOrNull { it.partition == want.partition }
                ?: return BackupCheck.Refused("The file ${want.name} is missing.")
            if (got.size != want.size || got.sha256 != want.sha256) {
                return BackupCheck.Refused(
                    "The file ${want.name} does not match the backup record. Run the backup again.",
                )
            }
        }
        if (actual.files.size != manifest.files.size) {
            return BackupCheck.Refused("The backup record does not list both files.")
        }
        return BackupCheck.Verified(actual.files, text, manifest.createdAt)
    }

    private fun oneLine(text: String): String =
        text.replace('\n', ' ').replace('\r', ' ').trim()
}

/**
 * Step 2 stays locked until a backup exists and its hashes verify. The old
 * NEXT_STEP_LATER text is kept for the old release tests; the live screen now
 * points at Step 2 after the backup and shows the later-build message only
 * after the patched file passes its checks.
 */
object BootloaderUnlockGate {
    const val NEXT_STEP_LATER = "Backup done. Next step comes in a later build."
    const val NEXT_STEP_READY = "Backup done. Step 2 and Step 3 are ready below."
    const val LOCKED =
        "Locked. A verified backup is needed before any later step. No later step can run without it."
    const val REBOOT_FIRST = "Reboot the phone now. The cleanup did not finish cleanly."

    fun laterStepsAllowed(check: BackupCheck): Boolean = check is BackupCheck.Verified

    fun nextStepMessage(check: BackupCheck, cleanupConfirmed: Boolean = true): String = when {
        check !is BackupCheck.Verified -> LOCKED
        !cleanupConfirmed -> REBOOT_FIRST
        else -> NEXT_STEP_READY
    }
}

/** The typed confirmation word on the warning screen. */
object BootloaderWarningGate {
    const val WORD = "UNLOCK"

    fun allows(text: String): Boolean = text.trim() == WORD
}

/** Plain checks on the text of the temporary-root run outcome. */
object BootloaderRunOutcome {
    /** True only when the native verdict says the policy repair succeeded and
     *  does not ask for a reboot. */
    fun cleanupConfirmed(outcome: String): Boolean =
        outcome.contains("Step result: policy repair succeeded") &&
            !outcome.contains("Reboot the phone now")
}
