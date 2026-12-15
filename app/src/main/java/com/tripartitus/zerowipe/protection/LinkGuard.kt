/*
 * ZeroWipe 4.7 -- real-time link checking service.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe.protection

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.AccessibilityServiceInfo
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityManager
import com.tripartitus.zerowipe.protection.threat.LinkTextExtractor
import com.tripartitus.zerowipe.protection.threat.ThreatMatch
import com.tripartitus.zerowipe.protection.threat.ThreatRepository
import java.util.Locale

object LinkGuard {
    fun isEnabled(context: Context): Boolean {
        val component = ComponentName(context, LinkGuardService::class.java)
        val manager = context.getSystemService(AccessibilityManager::class.java)
        val enabled = runCatching {
            manager?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                .orEmpty()
                .any { info ->
                    val service = info.resolveInfo?.serviceInfo
                    service != null &&
                        service.packageName == component.packageName &&
                        service.name == component.className
                }
        }.getOrDefault(false)
        if (enabled) return true
        val raw = runCatching {
            Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
            )
        }.getOrNull() ?: return false
        return raw.split(':').any { token ->
            val normalized = token.trim().lowercase(Locale.US)
            normalized == component.flattenToString().lowercase(Locale.US) ||
                normalized == component.flattenToShortString().lowercase(Locale.US)
        }
    }

    fun openAccessibilitySettings(context: Context) {
        val intent = Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        runCatching { context.startActivity(intent) }
    }

    /**
     * Browsers whose address bar and page text are checked. The default browser
     * is added at runtime, so uncommon browsers work too.
     */
    fun browserPackages(context: Context): Set<String> {
        val out = HashSet<String>()
        out.addAll(
            listOf(
                "com.android.chrome",
                "com.chrome.beta",
                "com.chrome.dev",
                "com.chrome.canary",
                "org.mozilla.firefox",
                "org.mozilla.firefox_beta",
                "org.mozilla.focus",
                "org.mozilla.klar",
                "com.sec.android.app.sbrowser",
                "com.microsoft.emmx",
                "com.brave.browser",
                "com.opera.browser",
                "com.opera.mini.native",
                "com.duckduckgo.mobile.android",
                "com.android.browser",
                "com.kiwibrowser.browser",
                "com.vivaldi.browser",
                "com.ecosia.android",
                "com.qwant.liberty",
                "com.yandex.browser",
            )
        )
        try {
            val pm = context.packageManager
            for (scheme in listOf("https", "http")) {
                val intent = Intent(Intent.ACTION_VIEW, Uri.parse("$scheme://example.com"))
                @Suppress("DEPRECATION")
                val resolved = pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
                resolved?.activityInfo?.packageName?.let { out.add(it) }
            }
        } catch (e: Exception) {
        }
        return out
    }
}

/**
 * Accessibility-based best-effort link check. Android does not let an ordinary
 * app see or block other apps' browser traffic, so this service reads visible
 * text while the user has explicitly enabled Accessibility access. It warns
 * with a notification and never claims to block a page.
 */
class LinkGuardService : AccessibilityService() {

    private var browsers: Set<String> = emptySet()
    private var lastAlertKey: String? = null
    private var lastAlertAt: Long = 0L
    private val loading = java.util.concurrent.atomic.AtomicBoolean(false)

    override fun onServiceConnected() {
        super.onServiceConnected()
        browsers = LinkGuard.browserPackages(this)
        warmIndex()
    }

    private fun warmIndex() {
        val repo = ThreatRepository.get(applicationContext)
        if (repo.cachedIndex() != null) return
        if (!loading.compareAndSet(false, true)) return
        Thread {
            try {
                repo.index()
            } catch (e: Exception) {
            } finally {
                loading.set(false)
            }
        }.start()
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        if (!ProtectionSettings(this).realTime) return
        val packageName = event.packageName?.toString() ?: return
        if (packageName == this.packageName) return
        val browserEvent = packageName in browsers
        if (!browserEvent && event.eventType != AccessibilityEvent.TYPE_VIEW_CLICKED) return
        val texts = ArrayList<String>()
        event.text?.forEach { text -> if (!text.isNullOrEmpty()) texts.add(text.toString()) }
        event.contentDescription?.let { if (it.isNotEmpty()) texts.add(it.toString()) }
        if (event.eventType == AccessibilityEvent.TYPE_VIEW_CLICKED ||
            event.eventType == AccessibilityEvent.TYPE_VIEW_FOCUSED ||
            event.eventType == AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED ||
            event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED
        ) {
            runCatching { event.source?.text?.toString() }.getOrNull()
                ?.takeIf { it.isNotEmpty() }
                ?.let { texts.add(it) }
        }
        if (texts.isEmpty()) return
        val combined = texts.joinToString("\n")
        if (!browserEvent && !combined.contains("http://", true) &&
            !combined.contains("https://", true)
        ) {
            return
        }
        val hosts = LinkTextExtractor.extractHosts(combined)
        if (hosts.isEmpty()) return
        val index = ThreatRepository.get(applicationContext).cachedIndex() ?: run {
            warmIndex()
            return
        }
        for (host in hosts) {
            if (!index.tldAllowed(host)) continue
            val match = index.matchHost(host) ?: continue
            alert(host, match)
            break
        }
    }

    private fun alert(host: String, match: ThreatMatch) {
        val now = System.currentTimeMillis()
        val key = match.list.id + "|" + match.listedDomain
        if (key == lastAlertKey && now - lastAlertAt < ALERT_DEBOUNCE_MS) return
        lastAlertKey = key
        lastAlertAt = now
        NotificationHelper.notifyUnsafeLink(
            context = this,
            host = host,
            match = match,
        )
    }

    override fun onInterrupt() {
    }

    companion object {
        private const val ALERT_DEBOUNCE_MS = 60_000L
    }
}
