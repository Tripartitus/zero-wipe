/*
 * ZeroWipe 4.7 -- signed manifest tests, including a bad signature.
 * Copyright (C) 2026 Tripartitus, AGPL-3.0-or-later.
 */
package com.tripartitus.zerowipe.protection.threat

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ThreatManifestTest {

    private fun keyPair(): KeyPair =
        KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

    private fun rawPublic(pair: KeyPair): ByteArray {
        val encoded = pair.public.encoded
        return encoded.copyOfRange(encoded.size - 32, encoded.size)
    }

    private fun sign(pair: KeyPair, bytes: ByteArray): ByteArray {
        val signer = Signature.getInstance("Ed25519")
        signer.initSign(pair.private)
        signer.update(bytes)
        return signer.sign()
    }

    private fun metaJson(
        id: String,
        name: String,
        reason: String,
        url: String,
        entries: Int = 120,
    ): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("reason", reason)
        put("date", "2026-12-15")
        put("sourceUrl", "https://example.invalid/source")
        put("url", url)
        put("compressedBytes", 1000)
        put("uncompressedBytes", 5000)
        put("entries", entries)
        put("sha256", "a".repeat(64))
        put("licence", "test licence")
    }

    private fun payload(version: Int = 2026121502): JSONObject {
        val base = "https://raw.githubusercontent.com/Tripartitus/zero-wipe/main/threat-lists/"
        return JSONObject().apply {
            put("schema", 1)
            put("version", version)
            put("generatedAt", "2026-12-15T23:00:00Z")
            put(
                "lists",
                JSONArray().apply {
                    put(metaJson(ThreatLists.CERT_POLSKA, "CERT Polska", "phishing domain", base + "cert_polska.txt.gz"))
                    put(metaJson(ThreatLists.SCAM_BLOCKLIST, "Scam Blocklist", "scam domain", base + "scam_blocklist.txt.gz"))
                    put(metaJson(ThreatLists.PHISHING_DATABASE, "Phishing.Database", "phishing domain", base + "phishing_database.txt.gz"))
                },
            )
        }
    }

    private fun envelope(payload: JSONObject, pair: KeyPair, signerPair: KeyPair = pair): ByteArray {
        val payloadBytes = payload.toString().toByteArray(Charsets.UTF_8)
        val signature = sign(signerPair, payloadBytes)
        return JSONObject().apply {
            put("format", 1)
            put("keyId", ThreatManifest.KEY_ID)
            put("payload", Base64.encodeToString(payloadBytes, Base64.NO_WRAP))
            put("signature", Base64.encodeToString(signature, Base64.NO_WRAP))
        }.toString().toByteArray(Charsets.UTF_8)
    }

    @Test
    fun verifiesAValidSignedManifest() {
        val pair = keyPair()
        val parsed = ThreatManifest.parseAndVerify(envelope(payload(), pair), rawPublic(pair))
        assertEquals(2026121502, parsed.version)
        assertEquals(3, parsed.lists.size)
        assertNotNull(parsed.byId(ThreatLists.CERT_POLSKA))
        assertEquals("https://raw.githubusercontent.com/Tripartitus/zero-wipe/main/threat-lists/cert_polska.txt.gz", parsed.byId(ThreatLists.CERT_POLSKA)!!.url)
    }

    @Test
    fun rejectsABadSignature() {
        val pair = keyPair()
        val pair2 = keyPair()
        val env = envelope(payload(), pair)
        val obj = JSONObject(String(env, Charsets.UTF_8))
        val signature = Base64.decode(obj.getString("signature"), Base64.DEFAULT)
        signature[0] = (signature[0].toInt() xor 1).toByte()
        obj.put("signature", Base64.encodeToString(signature, Base64.NO_WRAP))
        try {
            ThreatManifest.parseAndVerify(obj.toString().toByteArray(), rawPublic(pair))
            fail("bad signature was accepted")
        } catch (e: ThreatException) {
            assertTrue(e.message!!.contains("signature", ignoreCase = true))
        }
        try {
            ThreatManifest.parseAndVerify(env, rawPublic(pair2))
            fail("wrong key was accepted")
        } catch (e: ThreatException) {
            assertTrue(e.message!!.contains("signature", ignoreCase = true))
        }
    }

    @Test
    fun rejectsTamperedPayload() {
        val pair = keyPair()
        val env = JSONObject(String(envelope(payload(), pair), Charsets.UTF_8))
        val payloadBytes = Base64.decode(env.getString("payload"), Base64.DEFAULT)
        val text = String(payloadBytes, Charsets.UTF_8).replace("2026121502", "2026121599")
        env.put("payload", Base64.encodeToString(text.toByteArray(), Base64.NO_WRAP))
        try {
            ThreatManifest.parseAndVerify(env.toString().toByteArray(), rawPublic(pair))
            fail("tampered payload was accepted")
        } catch (e: ThreatException) {
            assertTrue(e.message!!.contains("signature", ignoreCase = true))
        }
    }

    @Test
    fun rejectsDisallowedHostAndSizeCapsInTheManifest() {
        val pair = keyPair()
        val badHost = payload().apply {
            getJSONArray("lists").getJSONObject(0).put(
                "url",
                "https://evil.example/cert_polska.txt.gz",
            )
        }
        try {
            ThreatManifest.parseAndVerify(envelope(badHost, pair), rawPublic(pair))
            fail("disallowed host was accepted")
        } catch (e: ThreatException) {
            assertTrue(e.message!!.contains("not allowed") || e.message!!.contains("fixed"))
        }
        val tooBig = payload().apply {
            getJSONArray("lists").getJSONObject(0)
                .put("compressedBytes", ThreatLimits.MAX_COMPRESSED_BYTES + 1)
        }
        try {
            ThreatManifest.parseAndVerify(envelope(tooBig, pair), rawPublic(pair))
            fail("oversized compressed size was accepted")
        } catch (e: ThreatException) {
            assertTrue(e.message!!.contains("cap"))
        }
    }

    @Test
    fun acceptsThePublishedManifestWithTheEmbeddedKey() {
        val file = listOf(
            File("../threat-lists/manifest.json"),
            File("threat-lists/manifest.json"),
        ).firstOrNull { it.isFile }
        assumeTrue("published manifest is not in this working directory", file != null)
        val parsed = ThreatManifest.parseAndVerify(file!!.readBytes())
        assertTrue(parsed.version > 0)
        assertTrue(parsed.lists.any { it.id == ThreatLists.CERT_POLSKA })
        assertTrue(parsed.lists.any { it.id == ThreatLists.SCAM_BLOCKLIST })
        assertTrue(parsed.lists.any { it.id == ThreatLists.PHISHING_DATABASE })
    }

    @Test
    fun rejectsMalformedEnvelope() {
        try {
            ThreatManifest.parseAndVerify("{}".toByteArray())
            fail("empty envelope was accepted")
        } catch (e: ThreatException) {
            assertTrue(e.message!!.contains("format") || e.message!!.contains("JSON"))
        }
    }
}
