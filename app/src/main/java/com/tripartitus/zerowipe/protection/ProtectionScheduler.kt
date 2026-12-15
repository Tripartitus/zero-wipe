/*
 * ZeroWipe 4.7 -- threat-list integration and real-time link checks.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe.protection

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.OutOfQuotaPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.workDataOf
import java.util.concurrent.TimeUnit

object ProtectionScheduler {

    const val UPDATE_NOW = "protection_update_now"
    const val PHISHING_NOW = "protection_phishing_download_now"
    const val UPDATE_PERIODIC = "protection_update_periodic"
    const val SCAN_PERIODIC = "protection_scan_periodic"

    fun sync(context: Context) {
        val settings = ProtectionSettings(context)
        if (settings.realTime) {
            startService(context)
            scheduleScan(context, settings.scanIntervalHours)
        } else {
            stopService(context)
            cancelScan(context)
        }
        if (settings.autoUpdate) scheduleUpdate(context) else cancelUpdate(context)
    }

    fun updateNow(context: Context) {
        val request = OneTimeWorkRequestBuilder<ListUpdateWorker>()
            .setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
            .build()
        WorkManager.getInstance(context)
            .enqueueUniqueWork(UPDATE_NOW, ExistingWorkPolicy.REPLACE, request)
    }

    /** Manual only. The periodic worker never carries this flag. */
    fun downloadPhishingNow(context: Context) {
        val request = OneTimeWorkRequestBuilder<ListUpdateWorker>()
            .setInputData(workDataOf(ListUpdateWorker.KEY_PHISHING to true))
            .setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
            .build()
        WorkManager.getInstance(context)
            .enqueueUniqueWork(PHISHING_NOW, ExistingWorkPolicy.REPLACE, request)
    }

    fun scheduleScan(context: Context, hours: Int) {
        val request = PeriodicWorkRequestBuilder<ScanWorker>(
            hours.toLong().coerceAtLeast(1L),
            TimeUnit.HOURS,
        ).build()
        WorkManager.getInstance(context)
            .enqueueUniquePeriodicWork(SCAN_PERIODIC, ExistingPeriodicWorkPolicy.UPDATE, request)
    }

    fun cancelScan(context: Context) {
        WorkManager.getInstance(context).cancelUniqueWork(SCAN_PERIODIC)
    }

    fun scheduleUpdate(context: Context) {
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()
        val request = PeriodicWorkRequestBuilder<ListUpdateWorker>(24, TimeUnit.HOURS)
            .setConstraints(constraints)
            .build()
        WorkManager.getInstance(context)
            .enqueueUniquePeriodicWork(UPDATE_PERIODIC, ExistingPeriodicWorkPolicy.UPDATE, request)
    }

    fun cancelUpdate(context: Context) {
        WorkManager.getInstance(context).cancelUniqueWork(UPDATE_PERIODIC)
    }

    fun scanPackage(context: Context, packageName: String) {
        if (!ProtectionSettings(context).realTime) return
        val request = OneTimeWorkRequestBuilder<ScanWorker>()
            .setInputData(workDataOf(ScanWorker.KEY_PACKAGE to packageName))
            .build()
        WorkManager.getInstance(context).enqueueUniqueWork(
            "scan_pkg_${packageName.hashCode()}",
            ExistingWorkPolicy.REPLACE,
            request,
        )
    }

    fun scanApk(context: Context, path: String) {
        if (!ProtectionSettings(context).realTime) return
        val request = OneTimeWorkRequestBuilder<ScanWorker>()
            .setInputData(workDataOf(ScanWorker.KEY_APK to path))
            .build()
        WorkManager.getInstance(context).enqueueUniqueWork(
            "scan_apk_${path.hashCode()}",
            ExistingWorkPolicy.REPLACE,
            request,
        )
    }

    fun startService(context: Context) {
        ContextCompat.startForegroundService(
            context,
            Intent(context, ProtectionService::class.java),
        )
    }

    fun stopService(context: Context) {
        context.stopService(Intent(context, ProtectionService::class.java))
    }
}
