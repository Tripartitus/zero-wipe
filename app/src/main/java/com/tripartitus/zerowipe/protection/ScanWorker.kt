package com.tripartitus.zerowipe.protection

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import androidx.work.workDataOf

class ScanWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result = try {
        val settings = ProtectionSettings(applicationContext)
        val report = ProtectionScanner(applicationContext).scan(
            deep = inputData.getBoolean(KEY_DEEP, false),
            packageFilter = inputData.getString(KEY_PACKAGE),
            apkFilter = inputData.getString(KEY_APK),
        ) { progress ->
            setProgress(
                workDataOf(
                    "stage" to progress.stage,
                    "current" to progress.current,
                    "total" to progress.total,
                )
            )
        }
        val db = ProtectionDatabase.get(applicationContext)
        val id = db.saveReport(report)
        val saved = report.copy(id = id)
        if (saved.findings.isNotEmpty()) {
            NotificationHelper.notifyFindings(applicationContext, saved)
            if (settings.autoRemoveHigh && !settings.askBeforeRemove) {
                ProtectionActions.autoRemoveHigh(applicationContext, saved)
            }
        }
        Result.success(workDataOf("report" to id, "findings" to saved.findings.size))
    } catch (e: Exception) {
        Result.failure(workDataOf("error" to (e.message ?: "Scan failed")))
    }

    companion object {
        const val KEY_PACKAGE = "package"
        const val KEY_APK = "apk"
        const val KEY_DEEP = "deep"
    }
}
