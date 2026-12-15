package com.tripartitus.zerowipe.protection

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.tripartitus.zerowipe.R
import com.tripartitus.zerowipe.ScanReportActivity
import com.tripartitus.zerowipe.SystemProtectionActivity

object NotificationHelper {

    const val CHANNEL_FINDINGS = "protection_findings"
    const val CHANNEL_SERVICE = "protection_service"

    fun createChannels(context: Context) {
        if (Build.VERSION.SDK_INT < 26) return
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val findings = NotificationChannel(
            CHANNEL_FINDINGS,
            context.getString(R.string.protection_channel_findings),
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            description = context.getString(R.string.protection_channel_findings_help)
        }
        val service = NotificationChannel(
            CHANNEL_SERVICE,
            context.getString(R.string.protection_channel_service),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = context.getString(R.string.protection_channel_service_help)
            setShowBadge(false)
        }
        manager.createNotificationChannels(listOf(findings, service))
    }

    fun serviceNotification(context: Context): android.app.Notification {
        val open = PendingIntent.getActivity(
            context,
            0,
            Intent(context, SystemProtectionActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(context, CHANNEL_SERVICE)
            .setSmallIcon(R.drawable.ic_stat_protection)
            .setContentTitle(context.getString(R.string.protection_service_title))
            .setContentText(context.getString(R.string.protection_service_text))
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .build()
    }

    fun notifyFindings(context: Context, report: ScanReport) {
        if (!canNotify(context)) return
        val groups = report.findings
            .filter { it.severity != Severity.LOW }
            .groupBy { keyOf(it) }
        for ((key, findings) in groups) {
            val top = findings.maxByOrNull { it.severity.rank } ?: continue
            notifyFinding(context, top, report.id, findings.size, key)
        }
    }

    fun cancel(context: Context, key: String) {
        NotificationManagerCompat.from(context).cancel(key.hashCode())
    }

    private fun notifyFinding(
        context: Context,
        finding: Finding,
        reportId: Long,
        count: Int,
        key: String,
    ) {
        val open = PendingIntent.getActivity(
            context,
            key.hashCode(),
            Intent(context, ScanReportActivity::class.java)
                .putExtra(ScanReportActivity.EXTRA_REPORT_ID, reportId),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val ignore = PendingIntent.getBroadcast(
            context,
            key.hashCode() + 1,
            Intent(context, IgnoreReceiver::class.java)
                .putExtra(IgnoreReceiver.EXTRA_KEY, key),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val text = if (count > 1) {
            "${finding.title}. ${finding.evidence} ($count findings)"
        } else {
            "${finding.title}. ${finding.evidence}"
        }
        val builder = NotificationCompat.Builder(context, CHANNEL_FINDINGS)
            .setSmallIcon(R.drawable.ic_stat_protection)
            .setContentTitle(finding.appLabel)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(open)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setGroup("protection")
            .addAction(0, context.getString(R.string.protection_open_report), open)
            .addAction(0, context.getString(R.string.protection_ignore), ignore)
        NotificationManagerCompat.from(context).notify(key.hashCode(), builder.build())
    }

    private fun keyOf(finding: Finding): String =
        if (finding.source == "apk" || finding.source == "deep") {
            finding.apkPath?.let { "file:$it" } ?: finding.packageName ?: finding.id
        } else {
            finding.packageName ?: finding.apkPath?.let { "file:$it" } ?: finding.id
        }

    private fun canNotify(context: Context): Boolean {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            return false
        }
        return NotificationManagerCompat.from(context).areNotificationsEnabled()
    }
}
