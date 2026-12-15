package com.tripartitus.zerowipe.shell

import android.content.Context
import android.content.pm.PackageManager

/**
 * Apps that ship a Shizuku provider. The server sends its binder to these
 * packages only. A new app needs a stop and start of the server.
 */
object ShizukuClients {

    fun list(context: Context): List<String> {
        val out = LinkedHashSet<String>()
        out.add(ShizukuProtocol.TEST_CLIENT_PACKAGE)
        val packageManager = context.packageManager
        val packages = try {
            packageManager.getInstalledPackages(PackageManager.GET_PROVIDERS)
        } catch (e: Exception) {
            emptyList()
        }
        for (info in packages) {
            val providers = info.providers ?: continue
            for (provider in providers) {
                if (provider.authority == info.packageName + ".shizuku") {
                    out.add(info.packageName)
                }
            }
        }
        return out.toList()
    }

    fun joined(context: Context): String = list(context).joinToString(",")
}
