/*
 * ZeroWipe 4.7 -- gzip handling and size-cap rejection tests.
 * Copyright (C) 2026 Tripartitus, AGPL-3.0-or-later.
 */
package com.tripartitus.zerowipe.protection.threat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.zip.GZIPOutputStream

class ThreatPayloadTest {

    private fun gzip(text: String): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { it.write(text.toByteArray(StandardCharsets.UTF_8)) }
        return out.toByteArray()
    }

    private fun meta(url: String, gz: ByteArray, raw: String, entries: Int = raw.lines().count { it.isNotBlank() }): ThreatListMeta =
        ThreatListMeta(
            id = ThreatLists.CERT_POLSKA,
            name = "CERT Polska",
            reason = "phishing domain",
            date = "2026-12-15",
            sourceUrl = "https://hole.cert.pl/domains/v2/domains.txt",
            url = url,
            compressedBytes = gz.size.toLong(),
            uncompressedBytes = raw.toByteArray(StandardCharsets.UTF_8).size.toLong(),
            entries = entries,
            sha256 = ThreatPayload.sha256(gz),
            licence = "test",
        )

    @Test
    fun parsesValidGzipDomains() {
        val raw = "evil-phish.com\nscam-shop.net\n"
        val parsed = ThreatPayload.parseGzipBytes(gzip(raw))
        assertEquals(2, parsed.entries)
        assertEquals(raw.toByteArray(StandardCharsets.UTF_8).size.toLong(), parsed.uncompressedBytes)
        assertTrue(parsed.tlds.contains("com"))
        assertTrue(parsed.tlds.contains("net"))
    }

    @Test
    fun rejectsCorruptGzip() {
        val gz = gzip("evil-phish.com\n")
        gz[gz.size - 1] = (gz[gz.size - 1].toInt() xor 0x55).toByte()
        try {
            ThreatPayload.parseGzipBytes(gz)
            fail("corrupt gzip was accepted")
        } catch (e: ThreatException) {
            assertTrue(e.message!!.contains("gzip", ignoreCase = true) || e.message!!.contains("size"))
        }
    }

    @Test
    fun rejectsUnnormalisedOrInvalidLines() {
        try {
            ThreatPayload.parseGzipBytes(gzip("EVIL-PHISH.COM\n"))
            fail("unnormalised line was accepted")
        } catch (e: ThreatException) {
            assertTrue(e.message!!.contains("normalised"))
        }
        try {
            ThreatPayload.parseGzipBytes(gzip("http://evil-phish.com/path\n"))
            fail("URL line was accepted")
        } catch (e: ThreatException) {
            assertTrue(e.message!!.contains("Invalid"))
        }
    }

    @Test
    fun rejectsCompressedSizeCapDuringDownload() {
        val raw = "evil-phish.com\n"
        val gz = gzip(raw)
        val limits = PayloadLimits(maxCompressedBytes = 10, minEntries = 1)
        val tmp = Files.createTempFile("zw-threat-cap-", ".gz").toFile()
        val fetcher = object : ThreatFetcher {
            override fun open(url: String, maxBytes: Long): ThreatFetchResponse {
                return ThreatFetchResponse(
                    code = 200,
                    contentLength = -1,
                    stream = ByteArrayInputStream(gz),
                    finalUrl = url,
                )
            }
        }
        try {
            ThreatPayload.downloadAndValidate(
                fetcher,
                meta("https://raw.githubusercontent.com/Tripartitus/zero-wipe/main/threat-lists/cert_polska.txt.gz", gz, raw),
                tmp,
                limits,
            )
            fail("compressed cap was not enforced")
        } catch (e: ThreatException) {
            assertTrue(e.message!!.contains("Compressed size cap", ignoreCase = true))
        }
        assertTrue(!tmp.exists())
    }

    @Test
    fun rejectsUncompressedSizeCap() {
        val raw = (1..1000).joinToString("\n") { "phish-$it.com" } + "\n"
        val gz = gzip(raw)
        try {
            ThreatPayload.parseGzipBytes(
                gz,
                PayloadLimits(maxUncompressedBytes = 500, maxEntries = 10_000),
            )
            fail("uncompressed cap was not enforced")
        } catch (e: ThreatException) {
            assertTrue(e.message!!.contains("Uncompressed size cap", ignoreCase = true))
        }
    }

    @Test
    fun rejectsEntryCap() {
        val raw = "one-phish.com\ntwo-phish.com\nthree-phish.com\n"
        try {
            ThreatPayload.parseGzipBytes(
                gzip(raw),
                PayloadLimits(maxEntries = 2),
            )
            fail("entry cap was not enforced")
        } catch (e: ThreatException) {
            assertTrue(e.message!!.contains("Entry cap", ignoreCase = true))
        }
    }

    @Test
    fun rejectsSha256MismatchAndKeepsNoTempFile() {
        val raw = "evil-phish.com\n"
        val gz = gzip(raw)
        val good = meta("https://raw.githubusercontent.com/Tripartitus/zero-wipe/main/threat-lists/cert_polska.txt.gz", gz, raw)
        val bad = good.copy(sha256 = "0".repeat(64))
        val tmp = File.createTempFile("zw-threat-sha-", ".gz")
        val fetcher = object : ThreatFetcher {
            override fun open(url: String, maxBytes: Long): ThreatFetchResponse =
                ThreatFetchResponse(200, gz.size.toLong(), ByteArrayInputStream(gz), url)
        }
        try {
            ThreatPayload.downloadAndValidate(fetcher, bad, tmp, PayloadLimits(minEntries = 1))
            fail("bad SHA-256 was accepted")
        } catch (e: ThreatException) {
            assertTrue(e.message!!.contains("SHA-256"))
        }
        assertTrue(!tmp.exists())
    }

    @Test
    fun acceptsValidDownloadedPayload() {
        val raw = "evil-phish.com\nscam-shop.net\n"
        val gz = gzip(raw)
        val tmp = File.createTempFile("zw-threat-ok-", ".gz")
        val fetcher = object : ThreatFetcher {
            override fun open(url: String, maxBytes: Long): ThreatFetchResponse =
                ThreatFetchResponse(200, gz.size.toLong(), ByteArrayInputStream(gz), url)
        }
        val result = ThreatPayload.downloadAndValidate(
            fetcher,
            meta("https://raw.githubusercontent.com/Tripartitus/zero-wipe/main/threat-lists/cert_polska.txt.gz", gz, raw),
            tmp,
            PayloadLimits(minEntries = 1),
        )
        assertEquals(2, result.entries)
        assertTrue(tmp.isFile)
        tmp.delete()
    }
}
