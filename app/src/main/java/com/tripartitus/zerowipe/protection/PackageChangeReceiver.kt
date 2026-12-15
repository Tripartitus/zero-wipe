package com.tripartitus.zerowipe.protection

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

class PackageChangeReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (!ProtectionSettings(context).realTime) return
        val action = intent.action ?: return
        if (action != Intent.ACTION_PACKAGE_ADDED && action != Intent.ACTION_PACKAGE_REPLACED) return
        val packageName = intent.data?.schemeSpecificPart ?: return
        if (packageName.isEmpty()) return
        ProtectionScheduler.scanPackage(context, packageName)
    }
}
