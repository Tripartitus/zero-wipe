package com.tripartitus.zerowipe

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import com.tripartitus.zerowipe.root.BootloaderBackup
import java.io.File

sealed class ExportResult {
    data class Ok(val folder: String) : ExportResult()
    data class Unavailable(val reason: String) : ExportResult()
    data class Failed(val reason: String) : ExportResult()
}

/**
 * Copies both verified bootloader files to Download/ZeroWipeBootloader with
 * MediaStore. No root, no shell and no new permission: MediaStore.Downloads
 * works without a permission on Android 10 and later. On older Android it
 * reports that the Files app must copy the files instead.
 */
object BootloaderExport {
    const val FOLDER_NAME = "ZeroWipeBootloader"
    private const val RELATIVE_PATH = "Download/$FOLDER_NAME"

    fun export(context: Context, dir: File): ExportResult {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return ExportResult.Unavailable(
                "Automatic export needs Android 10 or later. Copy the files with the Files app " +
                    "from the path shown above.",
            )
        }
        return runCatching {
            val resolver = context.contentResolver
            for (partition in BootloaderBackup.PARTITIONS) {
                val source = BootloaderBackup.imageFile(dir, partition)
                if (!source.isFile || source.length() <= 0L) {
                    return ExportResult.Failed(
                        "The file ${source.name} is missing. Run the backup first.",
                    )
                }
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, BootloaderBackup.imageName(partition))
                    put(MediaStore.Downloads.MIME_TYPE, "application/octet-stream")
                    put(MediaStore.Downloads.RELATIVE_PATH, RELATIVE_PATH)
                    put(MediaStore.Downloads.IS_PENDING, 1)
                }
                val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    ?: return ExportResult.Failed(
                        "Android refused the export. Copy the files with the Files app from the path above.",
                    )
                try {
                    resolver.openOutputStream(uri)?.use { output ->
                        source.inputStream().use { input -> input.copyTo(output) }
                    } ?: return ExportResult.Failed(
                        "Android refused the export. Copy the files with the Files app from the path above.",
                    )
                    val done = ContentValues().apply {
                        put(MediaStore.Downloads.IS_PENDING, 0)
                    }
                    resolver.update(uri, done, null, null)
                } catch (e: Exception) {
                    runCatching { resolver.delete(uri, null, null) }
                    return ExportResult.Failed(
                        "The export failed. Copy the files with the Files app from the path above.",
                    )
                }
            }
            ExportResult.Ok(RELATIVE_PATH)
        }.getOrElse {
            ExportResult.Failed(
                "The export failed. Copy the files with the Files app from the path above.",
            )
        }
    }
}
