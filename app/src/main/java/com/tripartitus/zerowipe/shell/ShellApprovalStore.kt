package com.tripartitus.zerowipe.shell

import android.content.Context
import android.content.pm.PackageManager

/**
 * The saved answers for apps that ask for shell access. The app is the only
 * writer. A new uid or a new install time drops the old answer.
 */
class ShellApprovalStore(context: Context) {

    private val app = context.applicationContext
    private val prefs = app.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val packageManager = app.packageManager

    /** On by default. Approved apps may call system services on the shell server. */
    var transactEnabled: Boolean
        get() = prefs.getBoolean(KEY_TRANSACT, true)
        set(value) {
            prefs.edit().putBoolean(KEY_TRANSACT, value).apply()
        }

    fun entries(): List<ApprovalRecords.Entry> {
        val stored = ApprovalRecords.parse(prefs.getString(KEY_RECORDS, "") ?: "")
        return ApprovalRecords.keepFresh(stored) { packageName -> installedAt(packageName) }
    }

    fun raw(): String = ApprovalRecords.serialize(entries())

    fun isAllowed(packageName: String, uid: Int): Boolean =
        ApprovalRecords.isAllowed(entries(), packageName, uid)

    fun decision(packageName: String, uid: Int): ApprovalRecords.Decision? =
        ApprovalRecords.decisionFor(entries(), packageName, uid)

    fun allow(packageName: String, uid: Int) {
        save(ApprovalRecords.put(entries(), packageName, uid,
            ApprovalRecords.Decision.ALLOW, System.currentTimeMillis(), installedAt(packageName)))
    }

    fun deny(packageName: String, uid: Int) {
        save(ApprovalRecords.put(entries(), packageName, uid,
            ApprovalRecords.Decision.DENY, System.currentTimeMillis(), installedAt(packageName)))
    }

    fun denyForever(packageName: String, uid: Int) {
        save(ApprovalRecords.put(entries(), packageName, uid,
            ApprovalRecords.Decision.DENY_FOREVER, System.currentTimeMillis(), installedAt(packageName)))
    }

    fun revoke(packageName: String) {
        save(ApprovalRecords.remove(entries(), packageName))
    }

    /** The uid Android gives this package now, or -1. */
    fun uidOf(packageName: String): Int = try {
        packageManager.getApplicationInfo(packageName, 0).uid
    } catch (e: Exception) {
        -1
    }

    fun installedAt(packageName: String): Long = try {
        packageManager.getPackageInfo(packageName, 0).firstInstallTime
    } catch (e: PackageManager.NameNotFoundException) {
        0L
    } catch (e: Exception) {
        0L
    }

    private fun save(entries: List<ApprovalRecords.Entry>) {
        prefs.edit().putString(KEY_RECORDS, ApprovalRecords.serialize(entries)).apply()
    }

    private companion object {
        const val PREFS_NAME = "zerowipe_shell_approvals"
        const val KEY_RECORDS = "records"
        const val KEY_TRANSACT = "transact_enabled"
    }
}
