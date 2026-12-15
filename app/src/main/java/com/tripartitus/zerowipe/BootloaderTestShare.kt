/*
 * ZeroWipe
 * Copyright (C) 2026 Tripartitus
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
package com.tripartitus.zerowipe

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.core.content.FileProvider
import com.tripartitus.zerowipe.root.BootloaderTest46
import java.io.File

/**
 * Shares the four bootloader-test image files and the log file through the
 * app's FileProvider. Nothing is copied to Downloads.
 */
object BootloaderTestShare {

    fun filesToShare(folder: File): List<File> {
        val out = ArrayList<File>()
        for (name in BootloaderTest46.FILE_NAMES) {
            val file = File(folder, name)
            if (file.isFile) out += file
        }
        val log = File(folder, BootloaderTest46.LOG_NAME)
        if (log.isFile) out += log
        return out
    }

    fun share(context: Context, files: List<File>) {
        require(files.isNotEmpty()) { "no files to share" }
        val authority = "${context.packageName}.fileprovider"
        val uris = ArrayList<Uri>(files.size)
        for (file in files) {
            uris += FileProvider.getUriForFile(context, authority, file)
        }
        val send = Intent(Intent.ACTION_SEND_MULTIPLE).apply {
            type = "*/*"
            putParcelableArrayListExtra(Intent.EXTRA_STREAM, uris)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            clipData = ClipData.newUri(
                context.contentResolver,
                "ZeroWipe bootloader test files",
                uris.first(),
            ).also { clip ->
                for (index in 1 until uris.size) {
                    clip.addItem(ClipData.Item(uris[index]))
                }
            }
        }
        val chooser = Intent.createChooser(send, "Share bootloader test files").apply {
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(chooser)
    }
}
