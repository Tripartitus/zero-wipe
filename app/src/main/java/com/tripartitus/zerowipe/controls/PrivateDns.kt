package com.tripartitus.zerowipe.controls

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.provider.Settings

/** Reads and writes Android's Private DNS setting through shell or WRITE_SECURE_SETTINGS. */
object PrivateDns {

    data class Current(
        val mode: DnsMode,
        val host: String,
        val fromShell: Boolean,
    )

    private const val KEY_MODE = "private_dns_mode"
    private const val KEY_HOST = "private_dns_specifier"

    fun canWriteDirect(context: Context): Boolean =
        context.checkSelfPermission(Manifest.permission.WRITE_SECURE_SETTINGS) ==
            PackageManager.PERMISSION_GRANTED

    fun readLocal(context: Context): Current {
        val resolver = context.contentResolver
        val modeText = runCatching {
            Settings.Global.getString(resolver, KEY_MODE)
        }.getOrNull().orEmpty()
        val host = runCatching {
            Settings.Global.getString(resolver, KEY_HOST)
        }.getOrNull().orEmpty()
        val mode = when (modeText.trim().lowercase()) {
            "hostname" -> DnsMode.HOSTNAME
            "off" -> DnsMode.OFF
            "opportunistic" -> DnsMode.AUTOMATIC
            else -> DnsMode.AUTOMATIC
        }
        return Current(mode, host, fromShell = false)
    }

    suspend fun read(context: Context, session: BackendSession?): Current {
        if (session?.path != null) {
            val modeOut = session.run(ControlRules.dnsModeRead())
            val hostOut = session.run(ControlRules.dnsSpecifierRead())
            val mode = ControlRules.parseDnsMode(modeOut)
            if (mode != null) {
                return Current(mode, ControlRules.parseDnsSpecifier(hostOut), fromShell = true)
            }
        }
        return readLocal(context)
    }

    suspend fun apply(
        context: Context,
        session: BackendSession?,
        mode: DnsMode,
        host: String?,
    ): ActionOutcome {
        if (mode == DnsMode.HOSTNAME) {
            if (host == null || !ControlRules.isHostName(host)) {
                return ActionOutcome(false, "That Private DNS hostname is not valid.")
            }
        }
        val useShell = session?.path != null
        if (!useShell && !canWriteDirect(context)) {
            return ActionOutcome(
                false,
                "No shell path is ready and ZeroWipe does not have WRITE_SECURE_SETTINGS. " +
                    "Grant it on the Powers without ADB screen, or connect ADB, start Shizuku, or use active root.",
            )
        }
        if (useShell && session != null) {
            if (mode == DnsMode.HOSTNAME && host != null) {
                val hostOut = session.run(ControlRules.dnsSpecifierWrite(host))
                if (ControlRules.isFailure(hostOut)) {
                    return ActionOutcome(false, ControlRules.cleanMessage(hostOut))
                }
            }
            val modeOut = session.run(ControlRules.dnsModeWrite(mode))
            if (ControlRules.isFailure(modeOut)) {
                return ActionOutcome(false, ControlRules.cleanMessage(modeOut))
            }
        } else {
            val resolver = context.contentResolver
            val result = runCatching {
                if (mode == DnsMode.HOSTNAME && host != null) {
                    Settings.Global.putString(resolver, KEY_HOST, host)
                }
                Settings.Global.putString(resolver, KEY_MODE, mode.command)
            }
            if (result.isFailure) {
                return ActionOutcome(
                    false,
                    result.exceptionOrNull()?.message ?: "Android refused the Private DNS change.",
                )
            }
        }
        val back = read(context, session)
        val modeOk = back.mode == mode
        val hostOk = mode != DnsMode.HOSTNAME || back.host.equals(host, ignoreCase = true)
        if (!modeOk || !hostOk) {
            return ActionOutcome(
                false,
                "Android did not apply the Private DNS change. Current: ${describe(back)}",
            )
        }
        return ActionOutcome(true, "Private DNS is now ${describe(back)}.")
    }

    fun describe(current: Current): String = when (current.mode) {
        DnsMode.AUTOMATIC -> "Automatic"
        DnsMode.OFF -> "Off"
        DnsMode.HOSTNAME -> current.host.ifBlank { "hostname mode (no host)" }
    }
}
