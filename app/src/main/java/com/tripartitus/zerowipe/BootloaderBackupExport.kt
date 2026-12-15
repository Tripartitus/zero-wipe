/*
 * ZeroWipe
 * Copyright (C) 2026 Tripartitus
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
package com.tripartitus.zerowipe

import android.content.ContentResolver
import android.content.ContentUris
import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.provider.MediaStore
import com.tripartitus.zerowipe.root.BackupCheck
import com.tripartitus.zerowipe.root.BootloaderBackup
import java.io.File

/**
 * Copies the two verified bootloader backups into the shared Downloads folder
 * at Download/ZeroWipeBootloader/. It uses MediaStore on Android 10 and later,
 * so it needs no root, no shell and no extra storage permission.
 */
object BootloaderBackupExport {
    const val FOLDER_NAME = "ZeroWipeBootloader"
    const val DISPLAY_FOLDER = "Download/$FOLDER_NAME/"
    const val RELATIVE_PATH = "Download/$FOLDER_NAME/"
    const val MIME_TYPE = "application/octet-stream"

    val FILE_NAMES: List<String> =
        BootloaderBackup.PARTITIONS.map { BootloaderBackup.imageName(it) }

    fun isSupportedAt(sdk: Int): Boolean = sdk >= Build.VERSION_CODES.Q

    fun isSupported(): Boolean = isSupportedAt(Build.VERSION.SDK_INT)

    /** Returns Download/ZeroWipeBootloader/ on success. Runs off the main thread. */
    fun export(context: Context, backupDir: File): Result<String> {
        if (!isSupported()) {
            return Result.failure(IllegalStateException("Export needs Android 10 or later."))
        }
        val check = BootloaderBackup.verifyExisting(backupDir)
        if (check !is BackupCheck.Verified) {
            val reason = (check as BackupCheck.Refused).reason
            return Result.failure(
                IllegalStateException("The verified backup is not valid. $reason"),
            )
        }
        return runCatching {
            val resolver = context.contentResolver
            val collection = MediaStore.Downloads.getContentUri(
                MediaStore.VOLUME_EXTERNAL_PRIMARY,
            )
            for (partition in BootloaderBackup.PARTITIONS) {
                val name = BootloaderBackup.imageName(partition)
                val source = BootloaderBackup.imageFile(backupDir, partition)
                exportOne(resolver, collection, source, name)
            }
            DISPLAY_FOLDER
        }
    }

    private fun exportOne(
        resolver: ContentResolver,
        collection: Uri,
        source: File,
        name: String,
    ) {
        val projection = arrayOf(MediaStore.Downloads._ID)
        val selection = "${MediaStore.Downloads.DISPLAY_NAME}=? AND " +
            "${MediaStore.Downloads.RELATIVE_PATH}=?"
        val existingId = resolver.query(
            collection,
            projection,
            selection,
            arrayOf(name, RELATIVE_PATH),
            null,
        )?.use { cursor ->
            if (cursor.moveToFirst()) cursor.getLong(0) else null
        }
        val uri = if (existingId != null) {
            ContentUris.withAppendedId(collection, existingId)
        } else {
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, name)
                put(MediaStore.Downloads.MIME_TYPE, MIME_TYPE)
                put(MediaStore.Downloads.RELATIVE_PATH, RELATIVE_PATH)
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            resolver.insert(collection, values)
                ?: error("Android could not create $name in $DISPLAY_FOLDER")
        }
        try {
            val output = resolver.openOutputStream(uri, "wt")
                ?: error("Android could not open $name in $DISPLAY_FOLDER.")
            val copied = output.use { out ->
                source.inputStream().use { input -> input.copyTo(out) }
            }
            if (copied != source.length()) {
                error("Only $copied of ${source.length()} bytes were copied for $name.")
            }
            if (existingId == null) {
                val done = ContentValues().apply {
                    put(MediaStore.Downloads.IS_PENDING, 0)
                }
                resolver.update(uri, done, null, null)
            }
        } catch (error: Exception) {
            if (existingId == null) {
                runCatching { resolver.delete(uri, null, null) }
            }
            throw error
        }
    }
}
