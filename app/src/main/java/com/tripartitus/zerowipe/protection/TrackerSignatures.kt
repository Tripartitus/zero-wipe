package com.tripartitus.zerowipe.protection

import java.io.File
import java.util.zip.ZipFile

/**
 * Looks for well-known tracker and ad SDK class names inside the APK DEX files.
 * This is a local signature check; it makes no network call.
 */
object TrackerSignatures {

    private val SIGNATURES = linkedMapOf(
        "com/applovin" to "AppLovin",
        "com/google/android/gms/ads" to "Google Ads",
        "com/facebook/ads" to "Facebook Ads",
        "com/unity3d/ads" to "Unity Ads",
        "com/mopub" to "MoPub",
        "com/inmobi" to "InMobi",
        "com/chartboost" to "Chartboost",
        "com/tapjoy" to "Tapjoy",
        "com/vungle" to "Vungle",
        "com/adcolony" to "AdColony",
        "com/ironsource" to "ironSource",
        "com/supersonic" to "Supersonic",
        "com/startapp" to "StartApp",
        "com/flurry" to "Flurry",
        "com/crashlytics" to "Crashlytics",
        "com/amplitude" to "Amplitude",
        "com/mixpanel" to "Mixpanel",
        "com/segment" to "Segment",
        "com/adjust" to "Adjust",
        "com/appsflyer" to "AppsFlyer",
        "com/kochava" to "Kochava",
        "com/branch" to "Branch",
        "com/onesignal" to "OneSignal",
    )

    fun scan(apk: File): List<String> {
        if (!apk.isFile) return emptyList()
        val found = LinkedHashSet<String>()
        try {
            ZipFile(apk).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (!entry.name.endsWith(".dex", ignoreCase = true)) continue
                    val bytes = zip.getInputStream(entry).use { it.readBytes() }
                    val text = String(bytes, Charsets.ISO_8859_1)
                    for ((signature, label) in SIGNATURES) {
                        if (text.contains(signature)) found.add(label)
                    }
                }
            }
        } catch (e: Exception) {
            // A split APK or a protected APK can fail here. The rest of the scan continues.
        }
        return found.toList()
    }
}
