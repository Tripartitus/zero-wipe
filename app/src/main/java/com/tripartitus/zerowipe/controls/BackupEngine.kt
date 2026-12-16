package com.tripartitus.zerowipe.controls

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

data class BackupResult(
    val ok: Boolean,
    val message: String,
    val files: List<File> = emptyList(),
)

/**
 * Copies an app's base APK and split APKs into ZeroWipe's own folder:
 * Android/data/com.tripartitus.zerowipe/files/Backups/<package>/
 * It never writes to the phone's Downloads folder.
 */
object BackupEngine {

    fun backupDir(context: Context, packageName: String): File {
        val base = context.getExternalFilesDir("Backups")
            ?: File(context.filesDir, "Backups")
        return File(base, ControlRules.backupDirName(packageName))
    }

    suspend fun backup(
        context: Context,
        session: BackendSession,
        packageName: String,
        label: String,
    ): BackupResult = withContext(Dispatchers.IO) {
        if (session.path == null) {
            return@withContext BackupResult(false, BackendChoice.message(null))
        }
        val paths = ControlRules.parsePmPath(
            session.run(ControlRules.apkPathCommand(packageName)),
        )
        if (paths.isEmpty()) {
            return@withContext BackupResult(
                false,
                "Android gave no APK paths for this app. Connect ADB, start Shizuku, or use active root.",
            )
        }
        val dir = backupDir(context, packageName)
        if (!dir.isDirectory && !dir.mkdirs()) {
            return@withContext BackupResult(false, "ZeroWipe could not make its backup folder.")
        }
        val saved = ArrayList<File>()
        val failures = ArrayList<String>()
        paths.forEachIndexed { index, source ->
            val name = ControlRules.backupFileName(source, index)
            val dest = File(dir, name)
            runCatching { dest.delete() }
            val direct = runCatching {
                File(source).inputStream().use { input ->
                    dest.outputStream().use { output -> input.copyTo(output) }
                }
            }.isSuccess && dest.length() > 0L
            if (!direct) {
                // Shell/root copy into ZeroWipe's own external files folder.
                val shellDest = ControlRules.backupDestination(packageName, source, index)
                runCatching { dest.delete() }
                val out = session.run(ControlRules.apkCopy(source, shellDest))
                if (ControlRules.isFailure(out) || !dest.isFile || dest.length() <= 0L) {
                    failures.add(
                        "$name: " + (if (ControlRules.isFailure(out)) ControlRules.cleanMessage(out)
                        else "the copy did not appear")
                    )
                    return@forEachIndexed
                }
            }
            if (dest.isFile && dest.length() > 0L) saved.add(dest)
        }
        if (saved.isNotEmpty()) {
            runCatching {
                File(dir, "manifest.txt").writeText(
                    buildString {
                        appendLine("ZeroWipe APK backup")
                        appendLine("App: $label")
                        appendLine("Package: $packageName")
                        appendLine("Files: ${saved.size} of ${paths.size}")
                        saved.forEach { appendLine(it.name) }
                    }
                )
            }
        }
        when {
            failures.isEmpty() -> BackupResult(
                true,
                "Saved ${saved.size} APK file(s) in ZeroWipe's own folder: ${dir.absolutePath}",
                saved,
            )
            saved.isEmpty() -> BackupResult(
                false,
                "Backup failed. ${failures.first()}",
                emptyList(),
            )
            else -> BackupResult(
                false,
                "Saved ${saved.size} of ${paths.size} files. Failed: ${failures.joinToString("; ")}",
                saved,
            )
        }
    }
}
