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
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import android.view.accessibility.AccessibilityManager
import androidx.core.app.NotificationManagerCompat
import com.tripartitus.zerowipe.core.AllFilesAccess
import com.tripartitus.zerowipe.core.formatBytes
import com.tripartitus.zerowipe.deep.DeepCleanConnection
import com.tripartitus.zerowipe.deep.DeepCleanConnectionHolder
import com.tripartitus.zerowipe.protection.threat.ApkLinkExtractor
import com.tripartitus.zerowipe.protection.threat.ThreatIndex
import com.tripartitus.zerowipe.protection.threat.ThreatMatch
import com.tripartitus.zerowipe.protection.threat.ThreatRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest

/**
 * The scanner only reads. It never deletes a file, never runs pm clear, and
 * never changes an app. Actions live in ProtectionActions.
 */
class ProtectionScanner(private val context: Context) {

    private val pm = context.packageManager
    private val db = ProtectionDatabase.get(context)

    suspend fun scan(
        deep: Boolean = false,
        packageFilter: String? = null,
        apkFilter: String? = null,
        onProgress: suspend (ScanProgress) -> Unit = {},
    ): ScanReport = withContext(Dispatchers.IO) {
        val started = System.currentTimeMillis()
        val findings = ArrayList<Finding>()
        val threatIndex = runCatching { ThreatRepository.get(context).index() }.getOrNull()
        if (threatIndex == null) {
            findings += Finding(
                id = "threat-lists-unavailable",
                packageName = null,
                appLabel = "Threat lists",
                category = FindingCategory.RISKWARE,
                severity = Severity.LOW,
                title = "Threat lists could not be loaded",
                evidence = "The phishing and scam lists failed to load. Link checks against the lists are skipped in this scan.",
                advice = "Open Threat lists in System protection and tap Update now, or reinstall ZeroWipe.",
                canDisable = false,
                canRemove = false,
                canRevoke = false,
                source = "scan",
            )
        }
        val allowed = db.allowedPackages()
        val own = context.packageName
        val installed = pm.getInstalledPackages(FLAGS)
        val accessibility = accessibilityPackages(installed)
        val deviceAdmins = deviceAdminPackages(installed)
        val notificationListeners = notificationListenerPackages(installed)
        val overlay = overlayPackages(installed)
        val vpn = vpnPackages()

        val targets = installed.filter { info ->
            val app = info.applicationInfo ?: return@filter false
            info.packageName != own &&
                (packageFilter == null || info.packageName == packageFilter) &&
                (app.flags and ApplicationInfo.FLAG_SYSTEM) == 0 &&
                info.packageName !in allowed
        }

        var index = 0
        for (info in targets) {
            index++
            onProgress(ScanProgress("Checking apps", index, targets.size))
            val app = info.applicationInfo ?: continue
            val pkg = info.packageName
            val label = runCatching { pm.getApplicationLabel(app).toString() }.getOrDefault(pkg)
            val installer = installerOf(pkg)
            val cert = certOf(info)
            val apkHash = hashFile(File(app.sourceDir))
            val trackers = TrackerSignatures.scan(File(app.sourceDir))
            val reputation = db.getReputation(pkg)
            val certChanged = reputation?.certSha256 != null &&
                cert?.sha256 != null &&
                reputation.certSha256 != cert.sha256
            db.saveReputation(pkg, cert?.sha256, apkHash, System.currentTimeMillis())

            val permissions = info.requestedPermissions?.toSet() ?: emptySet()
            val internet = permissions.contains(Manifest.permission.INTERNET)
            val tokens = ListParser.packageTokens(pkg, label)
            var adware: String? = null
            for (token in tokens) {
                if (adware == null) adware = db.adwareToken(token)
            }
            val threatMatches = threatIndex?.let { index ->
                val apks = ArrayList<File>()
                apks.add(File(app.sourceDir))
                app.splitSourceDirs?.forEach { apks.add(File(it)) }
                ApkLinkExtractor.scanFiles(apks, index)
            }.orEmpty()

            val signals = AppSignals(
                packageName = pkg,
                label = label,
                systemApp = false,
                installer = installer,
                permissions = permissions,
                accessibility = pkg in accessibility,
                deviceAdmin = pkg in deviceAdmins,
                notificationListener = pkg in notificationListeners,
                overlay = pkg in overlay,
                internet = internet,
                debugSigned = RiskRules.isDebugCert(cert?.subject),
                certChanged = certChanged,
                trackerSignatures = trackers,
                firstInstallTime = info.firstInstallTime,
                knownPackage = db.isKnownPackage(pkg),
                adwareDomain = adware,
                phishingDomain = null,
                apkPath = app.sourceDir,
                apkHash = apkHash,
                certHash = cert?.sha256,
                threatMatches = threatMatches,
            )
            for (risk in RiskRules.evaluate(signals)) {
                findings += risk.toFinding(pkg, label, false, app.sourceDir)
            }
        }

        if (packageFilter == null && apkFilter == null) {
            findings += scanSharedApks(allowed, threatIndex, onProgress)
        }
        if (apkFilter != null) {
            findings += scanOneApk(File(apkFilter), allowed, threatIndex)
        }
        if (deep) {
            findings += deepScan(
                installed = installed,
                accessibility = accessibility,
                deviceAdmins = deviceAdmins,
                notificationListeners = notificationListeners,
                vpn = vpn,
                allowed = allowed,
                threatIndex = threatIndex,
                onProgress = onProgress,
            )
        }

        val deduped = findings.distinctBy { it.id }
        ScanReport(
            created = started,
            deep = deep,
            scannedApps = targets.size,
            findings = deduped,
            durationMs = System.currentTimeMillis() - started,
        )
    }

    private fun accessibilityPackages(installed: List<PackageInfo>): Set<String> {
        val out = LinkedHashSet<String>()
        try {
            val manager = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
            manager.getInstalledAccessibilityServiceList().forEach { info ->
                info.resolveInfo?.serviceInfo?.packageName?.let { out.add(it) }
            }
        } catch (e: Exception) {
        }
        installed.forEach { info ->
            info.services?.forEach { service ->
                if (service.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE") {
                    out.add(info.packageName)
                }
            }
        }
        return out
    }

    private fun deviceAdminPackages(installed: List<PackageInfo>): Set<String> {
        val out = LinkedHashSet<String>()
        try {
            val manager = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            manager.activeAdmins?.forEach { out.add(it.packageName) }
        } catch (e: Exception) {
        }
        installed.forEach { info ->
            info.receivers?.forEach { receiver ->
                if (receiver.permission == "android.permission.BIND_DEVICE_ADMIN") {
                    out.add(info.packageName)
                }
            }
        }
        return out
    }

    private fun notificationListenerPackages(installed: List<PackageInfo>): Set<String> {
        val out = LinkedHashSet<String>()
        try {
            out.addAll(NotificationManagerCompat.getEnabledListenerPackages(context))
        } catch (e: Exception) {
        }
        installed.forEach { info ->
            info.services?.forEach { service ->
                if (service.permission == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE") {
                    out.add(info.packageName)
                }
            }
        }
        return out
    }

    private fun overlayPackages(installed: List<PackageInfo>): Set<String> {
        val ops = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager
            ?: return emptySet()
        val out = LinkedHashSet<String>()
        for (info in installed) {
            val app = info.applicationInfo ?: continue
            try {
                val mode = if (Build.VERSION.SDK_INT >= 29) {
                    ops.unsafeCheckOpNoThrow(
                        AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW,
                        app.uid,
                        info.packageName,
                    )
                } else {
                    @Suppress("DEPRECATION")
                    ops.checkOpNoThrow(
                        AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW,
                        app.uid,
                        info.packageName,
                    )
                }
                if (mode == AppOpsManager.MODE_ALLOWED) out.add(info.packageName)
            } catch (e: Exception) {
            }
        }
        return out
    }

    private fun vpnPackages(): Set<String> = try {
        pm.queryIntentServices(Intent("android.net.VpnService"), 0)
            .mapNotNull { it.serviceInfo?.packageName }
            .toSet()
    } catch (e: Exception) {
        emptySet()
    }

    private suspend fun scanSharedApks(
        allowed: Set<String>,
        threatIndex: ThreatIndex?,
        onProgress: suspend (ScanProgress) -> Unit,
    ): List<Finding> {
        if (!AllFilesAccess.isGranted(context)) {
            return listOf(
                Finding(
                    id = "apk-scan-skipped",
                    packageName = null,
                    appLabel = "APK file scan",
                    category = FindingCategory.RISKWARE,
                    severity = Severity.LOW,
                    title = "APK file scan skipped",
                    evidence = "All files access is off. ZeroWipe cannot read Download and Documents.",
                    advice = "Grant All files access in Settings, then scan again.",
                    canDisable = false,
                    canRemove = false,
                    canRevoke = false,
                    source = "scan",
                )
            )
        }
        val roots = listOf(
            Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
            Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOCUMENTS),
            Environment.getExternalStorageDirectory(),
        )
        val files = LinkedHashSet<File>()
        for (root in roots) {
            if (!root.exists()) continue
            try {
                root.walkTopDown()
                    .maxDepth(5)
                    .onEnter { dir -> !dir.name.startsWith(".") && dir.name != "Android" }
                    .filter { it.isFile && it.name.endsWith(".apk", ignoreCase = true) }
                    .take(200)
                    .forEach { files.add(it) }
            } catch (e: Exception) {
            }
        }
        val out = ArrayList<Finding>()
        files.forEachIndexed { index, file ->
            onProgress(ScanProgress("Checking APK files", index + 1, files.size))
            out += scanOneApk(file, allowed, threatIndex)
        }
        return out
    }

    private fun scanOneApk(
        file: File,
        allowed: Set<String>,
        threatIndex: ThreatIndex?,
    ): List<Finding> {
        if (!file.isFile) return emptyList()
        val key = "file:${file.absolutePath}"
        if (key in allowed) return emptyList()
        val hash = hashFile(file)
        val archive = runCatching { pm.getPackageArchiveInfo(file.absolutePath, 0) }.getOrNull()
        val pkg = archive?.packageName
        val label = archive?.applicationInfo?.let {
            runCatching { pm.getApplicationLabel(it).toString() }.getOrNull()
        } ?: file.name
        val knownPackage = pkg != null && db.isKnownPackage(pkg)
        val knownHash = hash != null && db.knownHash(hash) != null
        val nameTokens = ListParser.packageTokens(file.nameWithoutExtension, file.nameWithoutExtension)
        val nameMatch = nameTokens.firstNotNullOfOrNull {
            db.adwareToken(it) ?: db.phishingToken(it)
        }
        val bad = knownPackage || knownHash || nameMatch != null
        val category = if (bad) FindingCategory.MALWARE else FindingCategory.RISKWARE
        val severity = if (bad) Severity.HIGH else Severity.MEDIUM
        val title = if (bad) "Known bad APK file" else "APK file in shared storage"
        val evidence = buildString {
            append(file.name)
            append(", ")
            append(formatBytes(file.length()))
            if (pkg != null) {
                append(", package ")
                append(pkg)
            }
            if (hash != null) {
                append(", SHA-256 ")
                append(hash)
            }
            when {
                knownHash -> append(". The hash is on a threat list.")
                knownPackage -> append(". The package is on a threat list.")
                nameMatch != null -> append(". The name matches a listed domain: $nameMatch.")
            }
        }
        val out = ArrayList<Finding>()
        out += Finding(
            id = "apk|${file.absolutePath}|$title",
            packageName = pkg,
            appLabel = label,
            category = category,
            severity = severity,
            title = title,
            evidence = evidence,
            advice = "Delete the file if you did not download it. ZeroWipe does not delete files.",
            canDisable = false,
            canRemove = false,
            canRevoke = false,
            apkPath = file.absolutePath,
            source = "apk",
        )
        if (threatIndex != null) {
            for (match in ApkLinkExtractor.scanFile(file, threatIndex)) {
                out += threatMatchFinding(
                    appLabel = label,
                    packageName = pkg,
                    apkPath = file.absolutePath,
                    source = "apk",
                    match = match,
                    idPrefix = "apk|${file.absolutePath}",
                )
            }
        }
        return out
    }

    private fun threatMatchFinding(
        appLabel: String,
        packageName: String?,
        apkPath: String?,
        source: String,
        match: ThreatMatch,
        idPrefix: String,
    ): Finding {
        val evidence = buildString {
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
            append(". The list covers phishing/scam websites only, not malware apps.")
        }
        return Finding(
            id = "$idPrefix|threat|${match.list.id}|${match.listedDomain}|${match.host}",
            packageName = packageName,
            appLabel = appLabel,
            category = FindingCategory.RISKWARE,
            severity = Severity.MEDIUM,
            title = "Links to a listed phishing/scam domain",
            evidence = evidence,
            advice = "Review the app and the link. Remove the app or file if you did not expect it.",
            canDisable = packageName != null && source == "rule",
            canRemove = packageName != null && source == "rule",
            canRevoke = false,
            apkPath = apkPath,
            source = source,
        )
    }

    private suspend fun deepScan(
        installed: List<PackageInfo>,
        accessibility: Set<String>,
        deviceAdmins: Set<String>,
        notificationListeners: Set<String>,
        vpn: Set<String>,
        allowed: Set<String>,
        threatIndex: ThreatIndex?,
        onProgress: suspend (ScanProgress) -> Unit,
    ): List<Finding> {
        if (!ProtectionActions.isAdbReady(context)) {
            throw IllegalStateException(context.getString(com.tripartitus.zerowipe.R.string.protection_adb_needed))
        }
        val connection = DeepCleanConnectionHolder.get(context)
        val out = ArrayList<Finding>()

        onProgress(ScanProgress("Deep scan: packages", 0, 1))
        val shellPackages = runCatching {
            connection.shell("pm list packages -f -U -i")
        }.getOrDefault("")
        val normalPackages = installed.map { it.packageName }.toSet()
        parseShellPackages(shellPackages)
            .filter { it.packageName !in normalPackages }
            .forEach { pkg ->
                out += Finding(
                    id = "hidden|${pkg.packageName}",
                    packageName = pkg.packageName,
                    appLabel = pkg.packageName,
                    category = FindingCategory.WEIRD,
                    severity = Severity.MEDIUM,
                    title = "Package hidden from normal apps",
                    evidence = "The shell sees ${pkg.packageName} at ${pkg.path}, but the normal app list does not.",
                    advice = "Review this package. It may be a system package or a hidden app.",
                    canDisable = false,
                    canRemove = false,
                    canRevoke = false,
                    source = "deep",
                )
            }

        onProgress(ScanProgress("Deep scan: root checks", 0, 1))
        out += rootkitFindings(connection)
        onProgress(ScanProgress("Deep scan: access", 0, 1))
        out += accessFindings(installed, accessibility, deviceAdmins, notificationListeners, vpn, allowed)
        onProgress(ScanProgress("Deep scan: APK files", 0, 1))
        out += deepApkFindings(connection, allowed, threatIndex)
        onProgress(ScanProgress("Deep scan: app data", 0, 1))
        out += appDataFindings(connection, installed, allowed)
        onProgress(ScanProgress("Deep scan: temp files", 0, 1))
        out += tempFileFindings(connection)
        return out
    }

    private suspend fun rootkitFindings(connection: DeepCleanConnection): List<Finding> {
        val out = ArrayList<Finding>()
        val paths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/data/local/su",
            "/data/local/bin/su", "/data/local/xbin/su", "/system/sd/xbin/su",
            "/system/bin/failsafe/su", "/data/adb/magisk", "/sbin/.magisk",
            "/system/app/SuperSU", "/system/app/Superuser", "/data/adb/modules",
        )
        val found = runCatching {
            connection.shell("ls -d ${paths.joinToString(" ")} 2>/dev/null")
        }.getOrDefault("").trim()
        if (found.isNotEmpty()) {
            out += deepFinding(
                "Root files found",
                FindingCategory.ROOTKIT,
                Severity.HIGH,
                "Found: ${found.replace('\n', ' ')}",
                "The phone may be rooted. Review it.",
            )
        }
        val which = runCatching {
            connection.shell("command -v su; command -v busybox; command -v magisk")
        }.getOrDefault("").trim()
        if (which.isNotEmpty()) {
            out += deepFinding(
                "Root tools found",
                FindingCategory.ROOTKIT,
                Severity.HIGH,
                "Found: ${which.replace('\n', ' ')}",
                "The phone may be rooted. Review it.",
            )
        }
        val mounts = runCatching { connection.shell("mount") }.getOrDefault("")
        val writable = mounts.lineSequence()
            .filter { line ->
                (line.contains(" /system ") || line.contains(" /vendor ")) && line.contains("rw,")
            }
            .toList()
        if (writable.isNotEmpty()) {
            out += deepFinding(
                "System is writable",
                FindingCategory.ROOTKIT,
                Severity.HIGH,
                writable.joinToString(" "),
                "A writable system partition is a root sign.",
            )
        }
        val setuid = runCatching {
            connection.shell("find /data/local/tmp /data/adb -perm -4000 -type f 2>/dev/null")
        }.getOrDefault("").trim()
        if (setuid.isNotEmpty()) {
            out += deepFinding(
                "Setuid files found",
                FindingCategory.ROOTKIT,
                Severity.HIGH,
                setuid.replace('\n', ' '),
                "Setuid files can give root. Review them.",
            )
        }
        val processes = runCatching { connection.shell("ps -A") }.getOrDefault("")
        val badProcesses = processes.lineSequence()
            .filter { line ->
                listOf("magisk", "supersu", "daemonsu", "busybox", "frida", "xposed", "riru", "zygisk")
                    .any { line.contains(it, ignoreCase = true) }
            }
            .toList()
        if (badProcesses.isNotEmpty()) {
            out += deepFinding(
                "Root process found",
                FindingCategory.ROOTKIT,
                Severity.HIGH,
                badProcesses.joinToString(" "),
                "A root process is running.",
            )
        }
        val props = runCatching {
            connection.shell("getprop ro.debuggable; getprop ro.secure; getprop ro.build.tags; getprop ro.build.type")
        }.getOrDefault("")
        val values = props.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
        val debuggable = values.getOrNull(0) == "1"
        val insecure = values.getOrNull(1) == "0"
        val tags = values.getOrNull(2) ?: ""
        val type = values.getOrNull(3) ?: ""
        if (debuggable || insecure || tags.contains("test-keys") || type == "userdebug") {
            out += deepFinding(
                "Debug build signs",
                FindingCategory.WEIRD,
                Severity.MEDIUM,
                "ro.debuggable=$debuggable, ro.secure=${!insecure}, tags=$tags, type=$type",
                "A debug build or test keys can make the phone less secure.",
            )
        }
        val selinux = runCatching { connection.shell("getenforce") }.getOrDefault("").trim()
        if (selinux.equals("Permissive", ignoreCase = true)) {
            out += deepFinding(
                "SELinux is permissive",
                FindingCategory.ROOTKIT,
                Severity.HIGH,
                "getenforce: $selinux",
                "Permissive SELinux is a root sign.",
            )
        }
        return out
    }

    private fun accessFindings(
        installed: List<PackageInfo>,
        accessibility: Set<String>,
        deviceAdmins: Set<String>,
        notificationListeners: Set<String>,
        vpn: Set<String>,
        allowed: Set<String>,
    ): List<Finding> {
        val out = ArrayList<Finding>()
        val byPackage = installed.associateBy { it.packageName }
        fun check(packageName: String, kind: String) {
            if (packageName in allowed) return
            val info = byPackage[packageName] ?: return
            val app = info.applicationInfo ?: return
            if (app.flags and ApplicationInfo.FLAG_SYSTEM != 0) return
            val installer = installerOf(packageName)
            val sideloaded = !RiskRules.isKnownStore(installer)
            val recent = System.currentTimeMillis() - info.firstInstallTime <= SEVEN_DAYS
            if (!sideloaded && !recent) return
            val label = runCatching { pm.getApplicationLabel(app).toString() }.getOrDefault(packageName)
            val why = when {
                sideloaded && recent -> "sideloaded and recently installed"
                sideloaded -> "sideloaded"
                else -> "recently installed"
            }
            out += Finding(
                id = "access|$packageName|$kind",
                packageName = packageName,
                appLabel = label,
                category = FindingCategory.SPYWARE,
                severity = Severity.HIGH,
                title = "$kind app needs review",
                evidence = "The app is $why. It holds $kind access.",
                advice = "Remove it unless you trust it.",
                canDisable = true,
                canRemove = true,
                canRevoke = false,
                source = "deep",
            )
        }
        accessibility.forEach { check(it, "Accessibility") }
        deviceAdmins.forEach { check(it, "Device admin") }
        notificationListeners.forEach { check(it, "Notification listener") }
        vpn.forEach { check(it, "VPN") }
        return out
    }

    private suspend fun deepApkFindings(
        connection: DeepCleanConnection,
        allowed: Set<String>,
        threatIndex: ThreatIndex?,
    ): List<Finding> {
        val out = ArrayList<Finding>()
        val paths = runCatching {
            connection.shell("find /sdcard -type f -iname '*.apk' 2>/dev/null")
        }.getOrDefault("").lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .take(100)
            .toList()
        for (path in paths) {
            if ("file:$path" in allowed) continue
            val size = runCatching {
                connection.shell("stat -c %s '$path' 2>/dev/null")
            }.getOrDefault("").trim()
            val full = runCatching {
                connection.shell("sha256sum '$path' 2>/dev/null")
            }.getOrDefault("").trim().substringBefore(' ')
            val first = runCatching {
                connection.shell("head -c 8388608 '$path' | sha256sum 2>/dev/null")
            }.getOrDefault("").trim().substringBefore(' ')
            val known = full.isNotEmpty() && db.knownHash(full) != null
            val name = File(path).name
            out += Finding(
                id = "deepapk|$path",
                packageName = null,
                appLabel = name,
                category = if (known) FindingCategory.MALWARE else FindingCategory.RISKWARE,
                severity = if (known) Severity.HIGH else Severity.MEDIUM,
                title = if (known) "Known bad APK file" else "APK file in shared storage",
                evidence = "$name, ${size.ifEmpty { "?" }} bytes, full SHA-256 ${full.ifEmpty { "?" }}, first 8 MB SHA-256 ${first.ifEmpty { "?" }}.",
                advice = "Delete the file if you did not download it. ZeroWipe does not delete files.",
                canDisable = false,
                canRemove = false,
                canRevoke = false,
                apkPath = path,
                source = "deep",
            )
            val local = File(path)
            if (threatIndex != null && local.isFile && local.canRead()) {
                for (match in ApkLinkExtractor.scanFile(local, threatIndex)) {
                    out += threatMatchFinding(
                        appLabel = name,
                        packageName = null,
                        apkPath = path,
                        source = "deep",
                        match = match,
                        idPrefix = "deepapk|$path",
                    )
                }
            }
        }
        return out
    }

    private suspend fun appDataFindings(
        connection: DeepCleanConnection,
        installed: List<PackageInfo>,
        allowed: Set<String>,
    ): List<Finding> {
        val out = ArrayList<Finding>()
        val domains = db.sampleDomains(20)
        if (domains.isEmpty()) return out
        val pattern = domains.joinToString("|") { Regex.escape(it) }
        for (info in installed.take(80)) {
            val packageName = info.packageName
            if (packageName in allowed) continue
            val app = info.applicationInfo ?: continue
            if (app.flags and ApplicationInfo.FLAG_SYSTEM != 0) continue
            val result = runCatching {
                connection.shell(
                    "grep -R -I -l -E '$pattern' /sdcard/Android/data/$packageName 2>/dev/null | head -n 3"
                )
            }.getOrDefault("").trim()
            if (result.isNotEmpty()) {
                val label = runCatching { pm.getApplicationLabel(app).toString() }.getOrDefault(packageName)
                out += Finding(
                    id = "data|$packageName",
                    packageName = packageName,
                    appLabel = label,
                    category = FindingCategory.SPYWARE,
                    severity = Severity.MEDIUM,
                    title = "Known bad domain in app data",
                    evidence = "Found a listed domain in: ${result.replace('\n', ' ')}",
                    advice = "Review the app. ZeroWipe only reports this; it does not change the file.",
                    canDisable = true,
                    canRemove = true,
                    canRevoke = false,
                    source = "deep",
                )
            }
        }
        return out
    }

    private suspend fun tempFileFindings(connection: DeepCleanConnection): List<Finding> {
        val out = ArrayList<Finding>()
        val paths = runCatching {
            connection.shell(
                "find /data/local/tmp /sdcard/Download -type f \\( -name '*.sh' -o -name '*.apk' -o -name '*.so' \\) 2>/dev/null"
            )
        }.getOrDefault("").lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .take(50)
            .toList()
        for (path in paths) {
            val name = File(path).name
            val odd = path.startsWith("/data/local/tmp/") ||
                name.startsWith(".") ||
                name.count { it == '.' } > 1 ||
                (name.any { it.isDigit() } && name.length > 20)
            if (!odd) continue
            out += Finding(
                id = "temp|$path",
                packageName = null,
                appLabel = name,
                category = FindingCategory.WEIRD,
                severity = Severity.MEDIUM,
                title = "Odd file in a shared folder",
                evidence = "Found $path.",
                advice = "Review the file. ZeroWipe does not delete files.",
                canDisable = false,
                canRemove = false,
                canRevoke = false,
                apkPath = path,
                source = "deep",
            )
        }
        return out
    }

    private fun deepFinding(
        title: String,
        category: FindingCategory,
        severity: Severity,
        evidence: String,
        advice: String,
    ): Finding = Finding(
        id = "deep|$title|${evidence.take(80)}",
        packageName = null,
        appLabel = "Deep scan",
        category = category,
        severity = severity,
        title = title,
        evidence = evidence,
        advice = advice,
        canDisable = false,
        canRemove = false,
        canRevoke = false,
        source = "deep",
    )

    private data class ShellPackage(
        val packageName: String,
        val path: String,
        val installer: String?,
    )

    private fun parseShellPackages(output: String): List<ShellPackage> {
        val out = ArrayList<ShellPackage>()
        for (line in output.lineSequence()) {
            val text = line.trim()
            if (!text.startsWith("package:")) continue
            val body = text.removePrefix("package:")
            val eq = body.indexOf('=')
            if (eq <= 0) continue
            val path = body.substring(0, eq)
            val rest = body.substring(eq + 1)
            val packageName = rest.substringBefore(' ').trim()
            if (packageName.isEmpty()) continue
            val installer = Regex("installer=(\\S+)").find(rest)?.groupValues?.getOrNull(1)
            out += ShellPackage(packageName, path, installer)
        }
        return out
    }

    private data class Cert(val sha256: String, val subject: String?)

    private fun installerOf(packageName: String): String? = try {
        if (Build.VERSION.SDK_INT >= 30) {
            pm.getInstallSourceInfo(packageName).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            pm.getInstallerPackageName(packageName)
        }
    } catch (e: Exception) {
        null
    }

    private fun certOf(info: PackageInfo): Cert? = try {
        if (Build.VERSION.SDK_INT >= 28) {
            info.signingInfo?.apkContentsSigners?.firstOrNull()?.let { signatureCert(it) }
        } else {
            @Suppress("DEPRECATION")
            info.signatures?.firstOrNull()?.let { signatureCert(it) }
        }
    } catch (e: Exception) {
        null
    }

    private fun signatureCert(signature: android.content.pm.Signature): Cert? = try {
        val bytes = signature.toByteArray()
        val factory = java.security.cert.CertificateFactory.getInstance("X.509")
        val certificate = factory.generateCertificate(
            java.io.ByteArrayInputStream(bytes)
        ) as java.security.cert.X509Certificate
        Cert(sha256(bytes), certificate.subjectDN.name)
    } catch (e: Exception) {
        null
    }

    private fun hashFile(file: File): String? {
        if (!file.isFile) return null
        return try {
            val digest = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    digest.update(buffer, 0, read)
                }
            }
            digest.digest().joinToString("") { "%02x".format(it) }
        } catch (e: Exception) {
            null
        }
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }

    private fun RiskFinding.toFinding(
        packageName: String,
        label: String,
        system: Boolean,
        apkPath: String?,
    ): Finding = Finding(
        id = "$packageName|${category.name}|$title|${evidence.hashCode()}",
        packageName = packageName,
        appLabel = label,
        category = category,
        severity = severity,
        title = title,
        evidence = evidence,
        advice = advice,
        permission = permission,
        systemApp = system,
        canDisable = !system,
        canRemove = !system,
        canRevoke = permission != null && !system,
        apkPath = apkPath,
        source = "rule",
    )

    companion object {
        private const val SEVEN_DAYS = 7L * 24L * 60L * 60L * 1000L

        private val FLAGS = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_SIGNATURES or
            PackageManager.GET_SIGNING_CERTIFICATES or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_SERVICES or
            PackageManager.GET_META_DATA
    }
}
