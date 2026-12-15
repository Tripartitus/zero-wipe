package com.tripartitus.zerowipe.core

import android.content.Context
import android.os.StatFs
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.security.SecureRandom
import java.util.Locale

/**
 * Fills the free space of the data partition with zeros and deletes the fill
 * files again. The algorithm follows BleachBit's wipe_path() in Wipe.py:
 *
 *  1. Make a file with a long random name in a folder we own.
 *  2. Write 64 KiB blocks of zeros until the file system reports ENOSPC.
 *  3. Flush and fsync the file, so the zeros are on the storage.
 *  4. Truncate the file to zero bytes, then delete it.
 *  5. Repeat for every pass.
 *
 * BleachBit deletes these files without shredding. The files only hold zeros,
 * so a second overwrite adds no value. It also shrinks the block size when the
 * volume runs out of space, and it keeps one long file name to hide the old
 * directory entry data. This class does the same.
 */
class SpaceSweeper(context: Context) {

    private val appContext = context.applicationContext
    private val random = SecureRandom()

    data class Progress(
        val pass: Int,
        val totalPasses: Int,
        val percent: Int,
        val bytesWritten: Long,
        val freeBytes: Long,
        val bytesPerSecond: Long,
        val etaSeconds: Long,
    )

    data class Result(
        val completed: Boolean,
        val cancelled: Boolean,
        val passesDone: Int,
        val totalPasses: Int,
        val bytesWritten: Long,
        val filesCreated: Int,
        val orphanFilesRemoved: Int,
        val error: String?,
    )

    suspend fun sweep(
        passes: Int,
        onProgress: (Progress) -> Unit,
        isCancelled: () -> Boolean,
    ): Result = withContext(Dispatchers.IO) {
        val totalPasses = passes.coerceIn(SettingsStore.MIN_PASSES, SettingsStore.MAX_PASSES)
        val startTime = System.currentTimeMillis()
        var lastReport = 0L
        var totalWritten = 0L
        var filesCreated = 0
        var passesDone = 0
        var cancelled = false
        var error: String? = null
        var orphans = 0

        try {
            val dir = workDir()
            orphans = cleanupOrphans(dir)
            val estimate = freeBytes(dir).coerceAtLeast(MIN_ESTIMATE) * totalPasses

            var pass = 1
            while (pass <= totalPasses && !isCancelled()) {
                var diskFull = false
                var chunk = CHUNK_SIZE
                val created = ArrayList<File>()

                while (!diskFull && !isCancelled()) {
                    val file = createFillFile(dir)
                    if (file == null) {
                        diskFull = true
                        break
                    }
                    created.add(file)
                    filesCreated++

                    var stream: FileOutputStream? = null
                    try {
                        val out = FileOutputStream(file)
                        stream = out
                        while (!isCancelled()) {
                            try {
                                out.write(ZERO, 0, chunk)
                                totalWritten += chunk
                            } catch (e: IOException) {
                                if (isNoSpace(e, dir)) {
                                    if (chunk > MIN_CHUNK_SIZE) {
                                        chunk /= 2
                                        continue
                                    }
                                    diskFull = true
                                    break
                                }
                                throw e
                            }
                            val now = System.currentTimeMillis()
                            if (now - lastReport >= REPORT_INTERVAL_MS) {
                                lastReport = now
                                onProgress(progressOf(pass, totalPasses, totalWritten, estimate, dir, startTime))
                            }
                        }
                        try {
                            out.flush()
                            out.fd.sync()
                        } catch (e: IOException) {
                            if (isNoSpace(e, dir)) diskFull = true else throw e
                        }
                    } finally {
                        try {
                            stream?.close()
                        } catch (_: IOException) {
                        }
                    }

                    if (!diskFull && !isCancelled() && freeBytes(dir) < MIN_FREE_AFTER_FILE) {
                        diskFull = true
                    }
                }

                // The files of one pass are deleted before the next pass starts.
                for (file in created) {
                    deleteFillFile(file)
                }

                passesDone = pass
                onProgress(progressOf(pass, totalPasses, totalWritten, estimate, dir, startTime))
                pass++
            }
            cancelled = isCancelled()
        } catch (e: Exception) {
            Log.w(TAG, "Sweep failed", e)
            error = e.message ?: e.javaClass.simpleName
        }

        Result(
            completed = error == null && !cancelled && passesDone == totalPasses,
            cancelled = cancelled,
            passesDone = passesDone,
            totalPasses = totalPasses,
            bytesWritten = totalWritten,
            filesCreated = filesCreated,
            orphanFilesRemoved = orphans,
            error = error,
        )
    }

    /**
     * Deletes fill files that an interrupted sweep left behind. Only files with
     * our prefix and with zero content qualify, so nothing else is touched.
     */
    fun removeOrphanFiles(): Int {
        if (SweepState.isRunning) return 0
        return try {
            cleanupOrphans(workDir())
        } catch (e: Exception) {
            Log.w(TAG, "Orphan cleanup failed", e)
            0
        }
    }

    private fun cleanupOrphans(dir: File): Int {
        var removed = 0
        val files = dir.listFiles() ?: return 0
        for (file in files) {
            if (!file.isFile) continue
            if (!file.name.startsWith(FILL_PREFIX)) continue
            if (file.name.length < FILL_PREFIX.length + 32) continue
            if (!looksZeroFilled(file)) continue
            deleteFillFile(file)
            removed++
        }
        return removed
    }

    private fun looksZeroFilled(file: File): Boolean = try {
        val buffer = ByteArray(4096)
        val read = file.inputStream().use { it.read(buffer) }
        if (read <= 0) true else (0 until read).all { buffer[it] == 0.toByte() }
    } catch (e: Exception) {
        false
    }

    private fun workDir(): File {
        val external = appContext.getExternalFilesDir(null)
        val base = if (external != null && (external.exists() || external.mkdirs())) {
            external
        } else {
            appContext.filesDir
        }
        val dir = File(base, WORK_SUBDIR)
        if (!dir.exists() && !dir.mkdirs()) {
            throw IOException("Cannot create folder " + dir.absolutePath)
        }
        if (!dir.canWrite()) {
            throw IOException("Folder is not writable: " + dir.absolutePath)
        }
        return dir
    }

    private fun createFillFile(dir: File): File? {
        repeat(4) {
            val file = File(dir, FILL_PREFIX + randomSuffix())
            try {
                if (file.createNewFile()) return file
            } catch (e: IOException) {
                if (isNoSpace(e, dir)) return null
                throw e
            }
        }
        return null
    }

    private fun randomSuffix(): String {
        val builder = StringBuilder(NAME_LENGTH)
        repeat(NAME_LENGTH) {
            builder.append(ALPHABET[random.nextInt(ALPHABET.length)])
        }
        return builder.toString()
    }

    private fun deleteFillFile(file: File) {
        // Cut the file to zero bytes first, like BleachBit truncate_f().
        try {
            RandomAccessFile(file, "rw").use { it.setLength(0) }
        } catch (_: Exception) {
        }
        try {
            file.delete()
        } catch (_: Exception) {
        }
    }

    private fun freeBytes(dir: File): Long = try {
        StatFs(dir.absolutePath).availableBytes
    } catch (e: Exception) {
        0L
    }

    private fun isNoSpace(e: IOException, dir: File): Boolean {
        val message = e.message?.lowercase(Locale.ROOT).orEmpty()
        if (message.contains("no space left") ||
            message.contains("enospc") ||
            message.contains("disk quota")
        ) {
            return true
        }
        return freeBytes(dir) < MIN_CHUNK_SIZE
    }

    private fun progressOf(
        pass: Int,
        totalPasses: Int,
        written: Long,
        estimate: Long,
        dir: File,
        startTime: Long,
    ): Progress {
        val elapsed = (System.currentTimeMillis() - startTime).coerceAtLeast(1L)
        val speed = written * 1000L / elapsed
        val remaining = (estimate - written).coerceAtLeast(0L)
        val eta = if (speed > 0) remaining / speed else -1L
        val percent = if (estimate > 0) {
            (written * 100L / estimate).toInt().coerceIn(0, 100)
        } else {
            0
        }
        return Progress(pass, totalPasses, percent, written, freeBytes(dir), speed, eta)
    }

    companion object {
        private const val TAG = "SpaceSweeper"

        /** Prefix for the temporary zero files. */
        const val FILL_PREFIX = "zw_fill_"

        private const val WORK_SUBDIR = "sweep"
        private const val CHUNK_SIZE = 64 * 1024
        private const val MIN_CHUNK_SIZE = 4 * 1024
        private const val MIN_FREE_AFTER_FILE = 64L * 1024L
        private const val MIN_ESTIMATE = 1024L * 1024L
        private const val REPORT_INTERVAL_MS = 250L
        private const val NAME_LENGTH = 180
        private const val ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"

        private val ZERO = ByteArray(CHUNK_SIZE)
    }
}
