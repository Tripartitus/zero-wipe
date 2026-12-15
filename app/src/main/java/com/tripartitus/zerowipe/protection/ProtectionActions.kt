package com.tripartitus.zerowipe.protection

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.provider.Settings
import com.tripartitus.zerowipe.R
import com.tripartitus.zerowipe.deep.DeepCleanConnectionHolder
import com.tripartitus.zerowipe.deep.DeepCleanConnectionStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

data class ActionResult(val ok: Boolean, val message: String)

/**
 * The only place that changes another app. It uses the existing ADB holder and
 * never touches a system app, a file, or the app's own package.
 */
object ProtectionActions {

    fun isAdbReady(context: Context): Boolean =
        DeepCleanConnectionHolder.get(context).state.value.status ==
            DeepCleanConnectionStatus.READY

    suspend fun disable(context: Context, packageName: String): ActionResult {
        if (!isAdbReady(context)) return ActionResult(false, context.getString(R.string.protection_adb_needed))
        if (isSystemApp(context, packageName)) return ActionResult(false, context.getString(R.string.protection_system_app))
        return runCommand(context, "pm disable-user --user 0 $packageName")
    }

    suspend fun remove(context: Context, packageName: String): ActionResult {
        if (!isAdbReady(context)) return ActionResult(false, context.getString(R.string.protection_adb_needed))
        if (isSystemApp(context, packageName)) return ActionResult(false, context.getString(R.string.protection_system_app))
        return runCommand(context, "pm uninstall --user 0 $packageName")
    }

    suspend fun revoke(context: Context, packageName: String, permission: String): ActionResult {
        if (!isAdbReady(context)) return ActionResult(false, context.getString(R.string.protection_adb_needed))
        if (isSystemApp(context, packageName)) return ActionResult(false, context.getString(R.string.protection_system_app))
        return runCommand(context, "pm revoke $packageName $permission")
    }

    suspend fun autoRemoveHigh(context: Context, report: ScanReport) {
        val settings = ProtectionSettings(context)
        if (!settings.autoRemoveHigh || settings.askBeforeRemove) return
        if (!isAdbReady(context)) return
        val db = ProtectionDatabase.get(context)
        val own = context.packageName
        for (finding in report.findings) {
            if (finding.severity != Severity.HIGH) continue
            val packageName = finding.packageName ?: continue
            if (packageName == own) continue
            if (finding.systemApp) continue
            if (!finding.canRemove) continue
            if (db.isAllowed(packageName)) continue
            val removed = remove(context, packageName)
            if (!removed.ok) disable(context, packageName)
        }
    }

    fun openAppInfo(context: Context, packageName: String) {
        val intent = Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.parse("package:$packageName"),
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        runCatching { context.startActivity(intent) }
    }

    fun ignore(context: Context, finding: Finding) {
        val key = when {
            finding.source == "apk" && finding.apkPath != null -> "file:${finding.apkPath}"
            finding.source == "deep" && finding.apkPath != null && finding.packageName == null ->
                "file:${finding.apkPath}"
            finding.packageName != null -> finding.packageName
            finding.apkPath != null -> "file:${finding.apkPath}"
            else -> return
        }
        ProtectionDatabase.get(context).addAllowed(key)
    }

    fun isSystemApp(context: Context, packageName: String): Boolean = try {
        val info = context.packageManager.getApplicationInfo(packageName, 0)
        info.flags and ApplicationInfo.FLAG_SYSTEM != 0
    } catch (e: Exception) {
        false
    }

    private suspend fun runCommand(context: Context, command: String): ActionResult =
        withContext(Dispatchers.IO) {
            try {
                val output = DeepCleanConnectionHolder.get(context).shell(command)
                val failed = output.contains("Failure", ignoreCase = true) ||
                    output.contains("Exception", ignoreCase = true) ||
                    output.contains("Error", ignoreCase = true)
                ActionResult(
                    ok = !failed,
                    message = if (failed) {
                        output.trim().ifEmpty { context.getString(R.string.protection_action_failed) }
                    } else {
                        context.getString(R.string.protection_action_done)
                    },
                )
            } catch (e: Exception) {
                ActionResult(
                    false,
                    e.message ?: context.getString(R.string.protection_action_failed),
                )
            }
        }
}
