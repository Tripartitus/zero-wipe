/*
 * ZeroWipe 4.7 -- hostname matching and URL/text extraction tests.
 * Copyright (C) 2026 Tripartitus, AGPL-3.0-or-later.
 */
package com.tripartitus.zerowipe.protection.threat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ThreatMatcherTest {

    private fun index(): ThreatIndex = ThreatIndex.build(
        lists = listOf(
            ThreatLists.CERT to listOf("phish-login.com", "a.example-plat.com"),
            ThreatLists.SCAM to listOf("scam-shop.net", "phish-login.com"),
            ThreatLists.PHISHING to listOf("phish-only.org"),
        ),
    )

    @Test
    fun matchesExactHostAndSubdomainsOnly() {
        val index = index()
        val exact = index.matchHost("phish-login.com")
        assertNotNull(exact)
        assertEquals("CERT Polska", exact!!.list.displayName)
        assertEquals("phishing domain", exact.list.reason)
        assertEquals("CERT Polska: phishing domain", exact.hitLabel)

        val sub = index.matchHost("login.phish-login.com")!!
        assertEquals("phish-login.com", sub.listedDomain)
        assertEquals("login.phish-login.com", sub.host)
        assertEquals("CERT Polska", sub.list.displayName)

        assertNull(index.matchHost("com"))
        assertNull(index.matchHost("notphish-login.com"))
        assertNull(index.matchHost("phish-login.com.evil.net"))
    }

    @Test
    fun neverMatchesTheParentOfAListedSubdomain() {
        val index = index()
        val listedSub = index.matchHost("a.example-plat.com")!!
        assertEquals("a.example-plat.com", listedSub.listedDomain)
        assertEquals("CERT Polska", listedSub.list.displayName)
        val below = index.matchHost("b.a.example-plat.com")!!
        assertEquals("a.example-plat.com", below.listedDomain)
        assertNull(index.matchHost("example-plat.com"))
        assertNull(index.matchHost("b.example-plat.com"))
    }

    @Test
    fun usesScamReasonAndPriorityOrder() {
        val index = index()
        val scam = index.matchHost("shop.scam-shop.net")!!
        assertEquals("Scam Blocklist: scam domain", scam.hitLabel)
        val priority = index.matchHost("phish-login.com")!!
        assertEquals("CERT Polska", priority.list.displayName)
        val only = index.matchHost("www.phish-only.org")!!
        assertEquals("Phishing.Database: phishing domain", only.hitLabel)
    }

    @Test
    fun normalisesTextUrlsPortsAndTrailingDots() {
        val hosts = LinkTextExtractor.extractHosts(
            "Open HTTPS://Login.Phish-Login.COM:443/path?x=1 and scam-shop.net."
        )
        assertTrue(hosts.contains("login.phish-login.com"))
        assertTrue(hosts.contains("scam-shop.net"))
        val index = index()
        val matches = index.matchesInText("visit http://sub.phish-login.com:8080/a")
        assertEquals(1, matches.size)
        assertEquals("phish-login.com", matches.first().listedDomain)
        assertEquals("login.phish-login.com", index.matchHost("login.phish-login.com.")!!.host)
    }

    @Test
    fun scansApkEntriesForUrlsAndDomains() {
        val index = index()
        val dir = Files.createTempDirectory("zw-apk-test-").toFile()
        val apk = File(dir, "sample.apk")
        ZipOutputStream(apk.outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry("classes.dex"))
            zip.write("https://login.phish-login.com/open and scam-shop.net".toByteArray(StandardCharsets.ISO_8859_1))
            zip.closeEntry()
            zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
            val utf16 = "https://shop.scam-shop.net/x".toByteArray(StandardCharsets.UTF_16LE)
            zip.write(utf16)
            zip.closeEntry()
        }
        val matches = ApkLinkExtractor.scanFile(apk, index)
        val labels = matches.map { it.hitLabel }.toSet()
        assertTrue(labels.contains("CERT Polska: phishing domain"))
        assertTrue(labels.contains("Scam Blocklist: scam domain"))
        assertTrue(matches.any { it.listedDomain == "phish-login.com" })
        assertTrue(matches.any { it.listedDomain == "scam-shop.net" })
        apk.delete()
        dir.delete()
    }
}
