package com.tripartitus.zerowipe

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.zip.ZipFile

class RootPortApkTest {

    private val kernel = "6.1.138-android14-11-g6ab8c9a86a33-ab14396278"

    private fun apk(): File {
        val candidates = listOf(
            File("build/outputs/apk/debug/app-debug.apk"),
            File("app/build/outputs/apk/debug/app-debug.apk"),
        )
        return candidates.firstOrNull { it.isFile }
            ?: error("debug APK is missing; looked in ${candidates.map { it.path }}")
    }

    private fun entryText(zip: ZipFile, name: String): String {
        val entry = zip.getEntry(name) ?: error("APK is missing $name")
        return zip.getInputStream(entry).bufferedReader(Charsets.UTF_8).use { it.readText() }
    }

    @Test
    fun theNativePayloadIsInTheApkForArm64Only() {
        ZipFile(apk()).use { zip ->
            val names = zip.entries().asSequence().map { it.name }.toList()
            assertTrue(names.contains("lib/arm64-v8a/libghostlock.so"))
            assertTrue(names.contains("lib/arm64-v8a/libghostlock32.so"))
            for (name in names) {
                if (name.contains("libghostlock")) {
                    assertTrue(name, name.startsWith("lib/arm64-v8a/"))
                }
            }
            val native = zip.getEntry("lib/arm64-v8a/libghostlock.so")!!
            assertTrue(zip.getInputStream(native).use { it.readAllBytes() }.size > 100_000)
            val compat = zip.getEntry("lib/arm64-v8a/libghostlock32.so")!!
            assertTrue(zip.getInputStream(compat).use { it.readAllBytes() }.size > 100_000)
        }
    }

    @Test
    fun theDuchampProfileIsInTheApk() {
        ZipFile(apk()).use { zip ->
            val profile = entryText(zip, "assets/ghostlock_duchamp.json")
            assertTrue(profile.contains("\"release\": \"$kernel\""))
            assertTrue(profile.contains("\"syscall\": \"multicast_waiter\""))
            assertTrue(profile.contains("\"carrier\": \"compat\""))
            assertTrue(profile.contains("\"mode\": \"ghostlock\""))
        }
    }

    @Test
    fun theBuiltInRootProfileIsInTheApk() {
        ZipFile(apk()).use { zip ->
            val profile = entryText(zip, "assets/root_profiles.json")
            assertTrue(profile.contains("\"id\": \"duchamp-g6ab8c9a86a33\""))
            assertTrue(profile.contains("\"name\": \"POCO X6 Pro 5G\""))
            assertTrue(profile.contains("\"codename\": \"duchamp\""))
            assertTrue(profile.contains("\"model\": \"2311DRK48G\""))
            assertTrue(profile.contains("\"kernel\": \"$kernel\""))
            assertFalse(profile.contains("http"))
        }
    }

    @Test
    fun theApkDoesNotCarryTheRemovedRootFeed() {
        ZipFile(apk()).use { zip ->
            for (name in listOf(
                "classes.dex",
                "resources.arsc",
                "assets/root_profiles.json",
                "AndroidManifest.xml",
            )) {
                val entry = zip.getEntry(name) ?: continue
                val text = String(
                    zip.getInputStream(entry).use { it.readAllBytes() },
                    Charsets.ISO_8859_1,
                )
                assertFalse("$name still carries the removed root feed URL", text.contains("zero-wipe-updates"))
                assertFalse("$name still carries a raw root feed URL", text.contains("raw.githubusercontent.com/Tripartitus/zero-wipe-updates"))
                assertFalse("$name still has root feed text", text.contains("root_feed_"))
            }
        }
    }

    @Test
    fun theLicenceNoticesAreInTheApk() {
        ZipFile(apk()).use { zip ->
            val notices = entryText(zip, "assets/third_party_notices.txt")
            assertTrue(notices.contains("GhostLock (CVE-2026-43499) native port"))
            assertTrue(
                notices.contains("fb3b44648ca9bb56b7519f74124549dd53180a"),
            )
            assertTrue(notices.contains("Apache License, Version 2.0"))
            assertFalse(notices.contains("Planned port, pending"))
            val licence = entryText(zip, "assets/ghostlock_apache2_license.txt")
            assertTrue(licence.contains("Apache License"))
            assertTrue(licence.contains("Version 2.0"))
            assertTrue(notices.contains("GNU Affero General Public License"))
            assertTrue(notices.contains("Cabelotus"))
            assertTrue(notices.contains("lk-unlock"))
            assertTrue(notices.contains("lkpatcher"))
            assertTrue(notices.contains("liblk"))
            assertTrue(notices.contains("GPL-3.0"))
            val noticesLower = notices.lowercase()
            for (word in listOf("kernelsu", "ksud")) {
                assertFalse("notices name $word", noticesLower.contains(word))
            }
            val names = zip.entries().asSequence().map { it.name }.toList()
            for (name in names) {
                assertFalse("APK carries a private key file: $name", name.endsWith(".pem") || name.endsWith(".jks") || name.endsWith(".keystore"))
            }
            assertFalse("APK notices carry a private key marker", notices.contains("PRIVATE KEY"))
        }
    }
}
