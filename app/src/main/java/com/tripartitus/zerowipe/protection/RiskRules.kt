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

import android.Manifest
import java.util.Locale

data class AppSignals(
    val packageName: String,
    val label: String,
    val systemApp: Boolean,
    val installer: String?,
    val permissions: Set<String>,
    val accessibility: Boolean,
    val deviceAdmin: Boolean,
    val notificationListener: Boolean,
    val overlay: Boolean,
    val internet: Boolean,
    val debugSigned: Boolean,
    val certChanged: Boolean,
    val trackerSignatures: List<String>,
    val firstInstallTime: Long,
    val knownPackage: Boolean,
    val adwareDomain: String?,
    val phishingDomain: String?,
    val apkPath: String?,
    val apkHash: String?,
    val certHash: String?,
    val threatMatches: List<com.tripartitus.zerowipe.protection.threat.ThreatMatch> = emptyList(),
    val now: Long = System.currentTimeMillis(),
)

data class RiskFinding(
    val category: FindingCategory,
    val severity: Severity,
    val title: String,
    val evidence: String,
    val advice: String,
    val permission: String? = null,
)

/**
 * Pure rules. The scanner supplies the facts; this object decides what is
 * worth telling the user. It never changes an app.
 */
object RiskRules {

    val KNOWN_STORES = setOf(
        "com.android.vending",
        "com.amazon.venezia",
        "com.sec.android.app.samsungapps",
        "com.huawei.appmarket",
        "com.xiaomi.mipicks",
        "com.oppo.market",
        "org.fdroid.fdroid",
        "com.vivo.appstore",
        "com.heytap.market",
        "com.oneplus.market",
    )

    private const val SEVEN_DAYS = 7L * 24L * 60L * 60L * 1000L

    fun isKnownStore(installer: String?): Boolean =
        installer != null && installer in KNOWN_STORES

    fun isDebugCert(subject: String?): Boolean {
        if (subject == null) return false
        val value = subject.lowercase(Locale.US)
        return value.contains("cn=android debug") ||
            value.contains("cn=test key") ||
            value.contains("cn=android test")
    }

    fun evaluate(s: AppSignals): List<RiskFinding> {
        val out = ArrayList<RiskFinding>()
        val sideloaded = !isKnownStore(s.installer) && !s.systemApp

        if (s.knownPackage) {
            out += RiskFinding(
                FindingCategory.MALWARE,
                Severity.HIGH,
                "Known bad app",
                "The package name is on a threat list.",
                "Remove this app.",
            )
        }
        if (s.phishingDomain != null) {
            out += RiskFinding(
                FindingCategory.SPYWARE,
                Severity.HIGH,
                "Matches a phishing list",
                "The app name or package matches a phishing domain: ${s.phishingDomain}.",
                "Remove this app.",
            )
        }
        for (match in s.threatMatches) {
            val reason = buildString {
                append(match.list.displayName)
                append(": ")
                append(match.list.reason)
                append(" — ")
                append(match.listedDomain)
                if (match.host != match.listedDomain) {
                    append(" (link host ")
                    append(match.host)
                    append(")")
                }
            }
            out += RiskFinding(
                FindingCategory.RISKWARE,
                Severity.MEDIUM,
                "Links to a listed phishing/scam domain",
                reason + ". The list covers phishing/scam websites only, not malware apps.",
                "Review the app and the link. Remove the app if you did not expect it.",
            )
        }
        if (s.adwareDomain != null) {
            out += RiskFinding(
                FindingCategory.ADWARE,
                Severity.MEDIUM,
                "Ad or tracker match",
                "The app name or package matches an ad or tracker domain: ${s.adwareDomain}.",
                "Review the app. Remove it if you did not install it.",
            )
        }
        if (sideloaded && s.accessibility) {
            out += RiskFinding(
                FindingCategory.SPYWARE,
                Severity.HIGH,
                "Sideloaded app can read your screen",
                "It was not installed by Play Store and asks for Accessibility.",
                "Remove it unless you trust it.",
            )
        }
        if (sideloaded && s.deviceAdmin) {
            out += RiskFinding(
                FindingCategory.SPYWARE,
                Severity.HIGH,
                "Sideloaded app can control the phone",
                "It was not installed by Play Store and asks for Device admin.",
                "Remove it unless you trust it.",
            )
        }
        if (s.accessibility && s.internet) {
            out += RiskFinding(
                FindingCategory.SPYWARE,
                Severity.HIGH,
                "Accessibility and internet",
                "It can read your screen and send data online.",
                "Review the app.",
            )
        }
        if (s.deviceAdmin && s.internet) {
            out += RiskFinding(
                FindingCategory.SPYWARE,
                Severity.HIGH,
                "Device admin and internet",
                "It can control the phone and send data online.",
                "Review the app.",
            )
        }
        if (s.notificationListener && s.internet) {
            out += RiskFinding(
                FindingCategory.SPYWARE,
                Severity.HIGH,
                "Notification access and internet",
                "It can read your notifications and send data online.",
                "Review the app.",
            )
        }
        if (s.overlay && s.accessibility) {
            out += RiskFinding(
                FindingCategory.SPYWARE,
                Severity.HIGH,
                "Overlay and accessibility",
                "It can draw over other apps and read your screen.",
                "Review the app.",
            )
        }

        val sms = listOf(
            Manifest.permission.SEND_SMS,
            Manifest.permission.RECEIVE_SMS,
            Manifest.permission.READ_SMS,
        ).firstOrNull { it in s.permissions }
        if (sms != null && s.internet) {
            out += RiskFinding(
                FindingCategory.RISKWARE,
                Severity.HIGH,
                "SMS and internet",
                "It can send or read messages and use the internet.",
                "Review the app.",
                sms,
            )
        }
        if (Manifest.permission.REQUEST_INSTALL_PACKAGES in s.permissions && s.internet) {
            out += RiskFinding(
                FindingCategory.RISKWARE,
                Severity.HIGH,
                "Installs apps and uses internet",
                "It can install other apps and use the internet.",
                "Review the app.",
                Manifest.permission.REQUEST_INSTALL_PACKAGES,
            )
        }
        if (s.debugSigned) {
            out += RiskFinding(
                FindingCategory.RISKWARE,
                Severity.MEDIUM,
                "Debug or test signature",
                "The app is signed with a debug or test key.",
                "Use a release build from a known store.",
            )
        }
        if (s.certChanged) {
            out += RiskFinding(
                FindingCategory.WEIRD,
                Severity.HIGH,
                "Signing certificate changed",
                "The signing certificate is different from the first scan.",
                "Remove the app. It may be a fake update.",
            )
        }
        if (sideloaded) {
            out += RiskFinding(
                FindingCategory.RISKWARE,
                Severity.LOW,
                "Installed outside a known store",
                "Installer: ${s.installer ?: "unknown"}.",
                "Review the app.",
            )
        }
        if (s.trackerSignatures.isNotEmpty()) {
            out += RiskFinding(
                FindingCategory.ADWARE,
                Severity.LOW,
                "Tracker SDKs",
                "Contains: ${s.trackerSignatures.joinToString(", ")}.",
                "Review the app's privacy.",
            )
        }
        val age = s.now - s.firstInstallTime
        if (age in 0..SEVEN_DAYS) {
            out += RiskFinding(
                FindingCategory.WEIRD,
                Severity.LOW,
                "Recently installed",
                "Installed in the last 7 days.",
                "Review the app.",
            )
        }
        return out
    }
}
