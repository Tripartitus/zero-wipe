/*
 * ZeroWipe 4.7 -- Ed25519-signed threat-list manifest parser.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe.protection.threat

import android.util.Base64
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.util.Locale

object ThreatManifest {

    /** Public verification key embedded in the APK. The private key is never shipped. */
    const val PUBLIC_KEY_HEX =
        "9ef8506ad5cad3ffcd3d15fc066b5d737600fe08bff33251ec568e8d9bc069a4"
    const val KEY_ID = "zw-threat-1"

    fun parseAndVerify(
        envelopeBytes: ByteArray,
        publicKey: ByteArray = Ed25519.hex(PUBLIC_KEY_HEX)
            ?: error("invalid embedded public key"),
    ): ThreatSnapshotMeta {
        if (envelopeBytes.isEmpty() || envelopeBytes.size > ThreatLimits.MAX_MANIFEST_BYTES) {
            throw ThreatException("Manifest is empty or too large.")
        }
        val envelope = try {
            JSONObject(String(envelopeBytes, StandardCharsets.UTF_8))
        } catch (e: Exception) {
            throw ThreatException("Manifest is not valid JSON.")
        }
        if (envelope.optInt("format", -1) != 1) {
            throw ThreatException("Unsupported manifest format.")
        }
        if (envelope.optString("keyId") != KEY_ID) {
            throw ThreatException("Unknown manifest signing key.")
        }
        val payloadBytes = try {
            Base64.decode(envelope.getString("payload"), Base64.DEFAULT)
        } catch (e: Exception) {
            throw ThreatException("Manifest payload is not valid base64.")
        }
        val signature = try {
            Base64.decode(envelope.getString("signature"), Base64.DEFAULT)
        } catch (e: Exception) {
            throw ThreatException("Manifest signature is not valid base64.")
        }
        if (payloadBytes.isEmpty() || payloadBytes.size > ThreatLimits.MAX_MANIFEST_BYTES) {
            throw ThreatException("Manifest payload is empty or too large.")
        }
        if (signature.size != 64) {
            throw ThreatException("Manifest signature has the wrong length.")
        }
        if (!Ed25519.verify(publicKey, payloadBytes, signature)) {
            throw ThreatException("Manifest signature check failed.")
        }
        val payload = try {
            JSONObject(String(payloadBytes, StandardCharsets.UTF_8))
        } catch (e: Exception) {
            throw ThreatException("Manifest payload is not valid JSON.")
        }
        if (payload.optInt("schema", -1) != 1) {
            throw ThreatException("Unsupported manifest schema.")
        }
        val version = payload.optInt("version", 0)
        if (version <= 0) throw ThreatException("Manifest version is missing.")
        val generatedAt = payload.optString("generatedAt", "")
        if (generatedAt.isEmpty()) throw ThreatException("Manifest date is missing.")
        val arrays = payload.optJSONArray("lists") ?: throw ThreatException("Manifest has no lists.")
        val metas = ArrayList<ThreatListMeta>()
        for (i in 0 until arrays.length()) {
            val obj = arrays.optJSONObject(i) ?: throw ThreatException("Bad manifest list entry.")
            val meta = parseMeta(obj, requireUrl = true)
            val definition = ThreatLists.byId(meta.id)
                ?: throw ThreatException("Unknown list in manifest: ${meta.id}")
            if (meta.name != definition.displayName || meta.reason != definition.reason) {
                throw ThreatException("List name or reason changed for ${meta.id}.")
            }
            if (metas.any { it.id == meta.id }) {
                throw ThreatException("Duplicate list in manifest: ${meta.id}")
            }
            validatePayloadUrl(meta.url ?: throw ThreatException("Payload URL is missing."))
            metas.add(meta)
        }
        for (required in ThreatLists.BUNDLED) {
            if (metas.none { it.id == required.id }) {
                throw ThreatException("Manifest is missing ${required.displayName}.")
            }
        }
        return ThreatSnapshotMeta(version = version, generatedAt = generatedAt, lists = metas)
    }

    fun parseBundled(json: String): ThreatSnapshotMeta {
        val doc = try {
            JSONObject(json)
        } catch (e: Exception) {
            throw ThreatException("Bundled metadata is not valid JSON.")
        }
        if (doc.optInt("schema", -1) != 1) throw ThreatException("Bad bundled schema.")
        val version = doc.optInt("version", 0)
        if (version <= 0) throw ThreatException("Bad bundled version.")
        val generatedAt = doc.optString("generatedAt", "")
        val bundledDate = doc.optString("bundledDate", "")
        val arrays = doc.optJSONArray("lists") ?: throw ThreatException("Bundled lists missing.")
        val metas = ArrayList<ThreatListMeta>()
        for (i in 0 until arrays.length()) {
            val obj = arrays.optJSONObject(i) ?: throw ThreatException("Bad bundled list entry.")
            val meta = parseMeta(obj, requireUrl = false)
            if (meta.id !in ThreatLists.BUNDLED.map { it.id }) {
                throw ThreatException("Unexpected bundled list: ${meta.id}")
            }
            val definition = ThreatLists.byId(meta.id)!!
            if (meta.name != definition.displayName || meta.reason != definition.reason) {
                throw ThreatException("Bundled list name changed: ${meta.id}")
            }
            metas.add(meta)
        }
        for (required in ThreatLists.BUNDLED) {
            if (metas.none { it.id == required.id }) {
                throw ThreatException("Bundled list missing: ${required.displayName}")
            }
        }
        return ThreatSnapshotMeta(
            version = version,
            generatedAt = generatedAt,
            bundledDate = bundledDate.ifEmpty { null },
            lists = metas,
        )
    }

    fun parseMeta(obj: JSONObject, requireUrl: Boolean): ThreatListMeta {
        val id = obj.optString("id", "")
        val name = obj.optString("name", "")
        val reason = obj.optString("reason", "")
        val date = obj.optString("date", "")
        val sourceUrl = obj.optString("sourceUrl", "")
        val url = if (obj.has("url") && !obj.isNull("url")) obj.optString("url") else null
        val compressed = obj.optLong("compressedBytes", -1L)
        val uncompressed = obj.optLong("uncompressedBytes", -1L)
        val entries = obj.optInt("entries", -1)
        val sha = obj.optString("sha256", "").lowercase(Locale.US)
        val licence = obj.optString("licence", "")
        if (id.isEmpty() || name.isEmpty() || reason.isEmpty() || date.isEmpty() ||
            sourceUrl.isEmpty() || licence.isEmpty()
        ) {
            throw ThreatException("Manifest entry is missing fields.")
        }
        if (compressed <= 0 || compressed > ThreatLimits.MAX_COMPRESSED_BYTES) {
            throw ThreatException("Compressed list size is outside the cap: $id")
        }
        if (uncompressed <= 0 || uncompressed > ThreatLimits.MAX_UNCOMPRESSED_BYTES) {
            throw ThreatException("Uncompressed list size is outside the cap: $id")
        }
        if (entries <= 0 || entries > ThreatLimits.MAX_ENTRIES) {
            throw ThreatException("List entry count is outside the cap: $id")
        }
        if (!sha.matches(Regex("[0-9a-f]{64}"))) {
            throw ThreatException("List SHA-256 is invalid: $id")
        }
        if (requireUrl && url == null) throw ThreatException("Payload URL is missing: $id")
        if (!requireUrl && url != null) throw ThreatException("Bundled list must not have a URL: $id")
        return ThreatListMeta(
            id = id,
            name = name,
            reason = reason,
            date = date,
            sourceUrl = sourceUrl,
            url = url,
            compressedBytes = compressed,
            uncompressedBytes = uncompressed,
            entries = entries,
            sha256 = sha,
            licence = licence,
        )
    }

    private fun validatePayloadUrl(url: String) {
        ThreatSources.requireAllowedHttps(url)
        val fixedPrefix = "https://raw.githubusercontent.com/Tripartitus/zero-wipe/main/threat-lists/"
        if (!url.startsWith(fixedPrefix)) {
            throw ThreatException("Payload URL is not one of the fixed ZeroWipe update URLs.")
        }
    }
}
