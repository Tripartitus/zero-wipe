package com.tripartitus.zerowipe.shell

import android.content.Context
import java.io.File
import java.security.MessageDigest

/** The debug APK carries the small server dex as an asset. */
object ShellDex {

    private const val ASSET = "zerowipe-shell.dex"

    data class Prepared(val path: String, val sha256: String, val bytes: Long)

    fun prepare(context: Context): Prepared {
        val base = context.getExternalFilesDir(null) ?: context.filesDir
        val dir = File(base, "shell")
        if (!dir.isDirectory && !dir.mkdirs()) {
            throw IllegalStateException("Cannot create ${dir.absolutePath}")
        }
        val target = File(dir, ASSET)
        val digest = MessageDigest.getInstance("SHA-256")
        var size = 0L
        context.assets.open(ASSET).use { input ->
            target.outputStream().use { output ->
                val buffer = ByteArray(16 * 1024)
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    output.write(buffer, 0, read)
                    digest.update(buffer, 0, read)
                    size += read
                }
            }
        }
        val hash = digest.digest().joinToString("") { "%02x".format(it) }
        return Prepared(target.absolutePath, hash, size)
    }
}
