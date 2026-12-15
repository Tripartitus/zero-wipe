/*
 * ZeroWipe 4.7 -- bundled bootstrapping, atomic swap and fallback tests.
 * Copyright (C) 2026 Tripartitus, AGPL-3.0-or-later.
 */
package com.tripartitus.zerowipe.protection.threat

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.util.zip.GZIPOutputStream

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ThreatStoreTest {

    private lateinit var context: Context
    private lateinit var baseDir: File
    private lateinit var store: ThreatStore

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        baseDir = File(context.cacheDir, "threat-store-test-${System.nanoTime()}")
        store = ThreatStore(baseDir, AndroidThreatAssets(context))
    }

    @After
    fun tearDown() {
        store.deleteRecursively(baseDir)
    }

    private fun gzip(domains: List<String>): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { gz ->
            gz.write((domains.sorted().joinToString("\n") + "\n").toByteArray(Charsets.UTF_8))
        }
        return out.toByteArray()
    }

    private fun meta(def: ThreatListDef, domains: List<String>, gz: ByteArray): ThreatListMeta {
        val raw = (domains.sorted().joinToString("\n") + "\n").toByteArray(Charsets.UTF_8)
        return ThreatListMeta(
            id = def.id,
            name = def.displayName,
            reason = def.reason,
            date = "2026-12-16",
            sourceUrl = def.sourceUrl,
            url = "https://raw.githubusercontent.com/Tripartitus/zero-wipe/main/threat-lists/${def.id}.txt.gz",
            compressedBytes = gz.size.toLong(),
            uncompressedBytes = raw.size.toLong(),
            entries = domains.size,
            sha256 = ThreatPayload.sha256(gz),
            licence = "test",
        )
    }

    private fun stageSnapshot(version: Int, certDomains: List<String>, scamDomains: List<String>) {
        val staging = store.prepareStaging()
        val certGz = gzip(certDomains)
        val scamGz = gzip(scamDomains)
        File(staging, "cert_polska.txt.gz").writeBytes(certGz)
        File(staging, "scam_blocklist.txt.gz").writeBytes(scamGz)
        val metas = listOf(
            meta(ThreatLists.CERT, certDomains, certGz),
            meta(ThreatLists.SCAM, scamDomains, scamGz),
        )
        store.promoteStaging(
            ThreatSnapshotMeta(
                version = version,
                generatedAt = "2026-12-16T00:00:00Z",
                lists = metas,
            )
        )
    }

    @Test
    fun bootstrappedFallbackUsesBundledAssetsWhenNoSnapshotExists() {
        val bundled = store.bundledMeta()
        assertEquals("2026-12-15", bundled.bundledDate)
        val index = store.loadIndex()
        assertEquals(SnapshotOrigin.BUNDLED, index.origin)
        assertEquals(bundled.version, index.version)
        assertEquals(
            setOf(ThreatLists.CERT_POLSKA, ThreatLists.SCAM_BLOCKLIST),
            index.lists.map { it.definition.id }.toSet(),
        )
        assertNotNull(index.lists.firstOrNull { it.definition.id == ThreatLists.CERT_POLSKA })
        assertTrue(index.lists.first { it.definition.id == ThreatLists.CERT_POLSKA }.hashes.size > 100_000)
        assertTrue(index.lists.first { it.definition.id == ThreatLists.SCAM_BLOCKLIST }.hashes.size > 2_000)

        val repo = ThreatRepository(store, null)
        val rows = repo.overview()
        val certRow = rows.first { it.definition.id == ThreatLists.CERT_POLSKA }
        val scamRow = rows.first { it.definition.id == ThreatLists.SCAM_BLOCKLIST }
        val phishingRow = rows.first { it.definition.id == ThreatLists.PHISHING_DATABASE }
        assertTrue(certRow.usingBundled)
        assertTrue(scamRow.usingBundled)
        assertEquals("2026-12-15", certRow.bundled?.date)
        assertTrue(certRow.active!!.entries > 100_000)
        assertTrue(scamRow.active!!.entries > 2_000)
        assertEquals(false, phishingRow.installed)
        assertTrue(repo.bundledDate() == "2026-12-15")
    }

    @Test
    fun corruptActiveSnapshotFallsBackToBundledCopy() {
        store.activeDir.mkdirs()
        File(store.activeDir, "meta.json").writeText("{broken")
        File(store.activeDir, "cert_polska.txt.gz").writeText("junk")
        val index = store.loadIndex()
        assertEquals(SnapshotOrigin.BUNDLED, index.origin)
        assertTrue(ThreatRepository(store, null).overview()
            .first { it.definition.id == ThreatLists.CERT_POLSKA }.usingBundled)
    }

    @Test
    fun atomicSwapAndPreviousFallbackKeepTheOldSnapshot() {
        val baseVersion = store.bundledMeta().version
        val cert = (1..20).map { "cert-snap$it-phish.com" }
        val scam = (1..20).map { "scam-snap$it-shop.net" }
        stageSnapshot(baseVersion + 1, cert, scam)
        val first = store.loadIndex()
        assertEquals(SnapshotOrigin.ACTIVE, first.origin)
        assertEquals(baseVersion + 1, first.version)
        assertNotNull(first.matchHost("login.cert-snap1-phish.com"))
        assertEquals("CERT Polska", first.matchHost("login.cert-snap1-phish.com")!!.list.displayName)
        assertEquals("Scam Blocklist", first.matchHost("scam-snap1-shop.net")!!.list.displayName)

        val cert2 = (1..20).map { "cert-next$it-phish.com" }
        stageSnapshot(baseVersion + 2, cert2, scam)
        val second = store.loadIndex()
        assertEquals(SnapshotOrigin.ACTIVE, second.origin)
        assertEquals(baseVersion + 2, second.version)
        assertNull(second.matchHost("cert-snap1-phish.com"))
        assertNotNull(second.matchHost("cert-next1-phish.com"))

        // Damage the active copy: the loader must fall back to the previous snapshot.
        File(store.activeDir, "cert_polska.txt.gz").writeText("corrupted")
        val fallback = store.loadIndex()
        assertEquals(SnapshotOrigin.PREVIOUS, fallback.origin)
        assertEquals(baseVersion + 1, fallback.version)
        assertNotNull(fallback.matchHost("cert-snap1-phish.com"))
    }

    @Test
    fun optionalPhishingCopyIsSeparateAndCanBeRemoved() {
        val domains = (1..10).map { "optional-phish$it.org" }
        val staging = store.prepareOptionalStaging()
        val gz = gzip(domains)
        File(staging, "phishing_database.txt.gz").writeBytes(gz)
        val meta = meta(ThreatLists.PHISHING, domains, gz)
        store.promoteOptionalStaging(meta, store.bundledMeta().version + 5)
        val index = store.loadIndex()
        assertNotNull(index.phishingMeta)
        assertEquals("Phishing.Database", index.matchHost("www.optional-phish1.org")!!.list.displayName)
        assertTrue(ThreatRepository(store, null).overview()
            .first { it.definition.id == ThreatLists.PHISHING_DATABASE }.installed)
        store.removeOptional()
        val removed = store.loadIndex()
        assertNull(removed.phishingMeta)
        assertNull(removed.matchHost("optional-phish1.org"))
    }

    @Test
    fun bundledAssetsAreSmallCompressedFiles() {
        val cert = context.assets.open("threat_lists/cert_polska.txt.gz.bin").use { it.readBytes() }
        val scam = context.assets.open("threat_lists/scam_blocklist.txt.gz.bin").use { it.readBytes() }
        assertTrue(cert[0] == 0x1f.toByte() && cert[1] == 0x8b.toByte())
        assertTrue(scam[0] == 0x1f.toByte() && scam[1] == 0x8b.toByte())
        assertTrue(cert.isNotEmpty() && cert.size < 2 * 1024 * 1024)
        assertTrue(scam.isNotEmpty() && scam.size < 64 * 1024)
    }
}
