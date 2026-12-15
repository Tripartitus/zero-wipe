/*
 * ZeroWipe 4.7 -- Worker for signed threat-list updates.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe.protection

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import com.tripartitus.zerowipe.protection.threat.ThreatUpdater

class ListUpdateWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result = try {
        val phishing = inputData.getBoolean(KEY_PHISHING, false)
        val updater = ThreatUpdater(applicationContext)
        val outcome = if (phishing) {
            updater.downloadPhishing { name, done, total ->
                setProgress(
                    workDataOf(
                        "source" to name,
                        "done" to done,
                        "total" to total,
                    )
                )
            }
        } else {
            updater.updateBundled { name, done, total ->
                setProgress(
                    workDataOf(
                        "source" to name,
                        "done" to done,
                        "total" to total,
                    )
                )
            }
        }
        if (outcome.ok) {
            Result.success(
                workDataOf(
                    "ok" to 1,
                    "failed" to 0,
                    "entries" to 0,
                    "message" to outcome.message,
                )
            )
        } else {
            Result.failure(
                workDataOf(
                    "ok" to 0,
                    "failed" to 1,
                    "error" to outcome.message,
                    "message" to outcome.message,
                )
            )
        }
    } catch (e: Exception) {
        Result.failure(workDataOf("error" to (e.message ?: "Update failed")))
    }

    companion object {
        const val KEY_PHISHING = "phishing"
    }
}
