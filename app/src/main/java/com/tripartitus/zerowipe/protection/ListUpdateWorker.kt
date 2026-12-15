package com.tripartitus.zerowipe.protection

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import androidx.work.workDataOf

class ListUpdateWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result = try {
        val result = ProtectionLists.updateAll(applicationContext) { name, done, total ->
            setProgress(
                workDataOf(
                    "source" to name,
                    "done" to done,
                    "total" to total,
                )
            )
        }
        Result.success(
            workDataOf(
                "ok" to result.ok,
                "failed" to result.failed,
                "entries" to result.totalEntries,
            )
        )
    } catch (e: Exception) {
        Result.failure(workDataOf("error" to (e.message ?: "Update failed")))
    }
}
