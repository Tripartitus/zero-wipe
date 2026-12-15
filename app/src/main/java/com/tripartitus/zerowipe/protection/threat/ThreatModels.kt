/*
 * ZeroWipe 4.7 -- threat-list models and canonical list definitions.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe.protection.threat

import java.net.URL
import java.util.Locale

data class ThreatListDef(
    val id: String,
    val displayName: String,
    val reason: String,
    val licence: String,
    val sourceUrl: String,
    val optional: Boolean,
    val approxPlainMb: Int = 0,
    val approxGzipMb: Double = 0.0,
) {
    fun hitLabel(): String = "$displayName: $reason"
}

object ThreatLists {
    const val CERT_POLSKA = "cert_polska"
    const val SCAM_BLOCKLIST = "scam_blocklist"
    const val PHISHING_DATABASE = "phishing_database"

    val CERT = ThreatListDef(
        id = CERT_POLSKA,
        displayName = "CERT Polska",
        reason = "phishing domain",
        licence = "CERT Polska Warning List, NASK-PIB. Use for any purpose including commercial, without warranty. Attribution is not required.",
        sourceUrl = "https://hole.cert.pl/domains/v2/domains.txt",
        optional = false,
    )

    val SCAM = ThreatListDef(
        id = SCAM_BLOCKLIST,
        displayName = "Scam Blocklist",
        reason = "scam domain",
        licence = "MIT License, Copyright (c) 2019 durablenapkin",
        sourceUrl = "https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/hosts.txt",
        optional = false,
    )

    val PHISHING = ThreatListDef(
        id = PHISHING_DATABASE,
        displayName = "Phishing.Database",
        reason = "phishing domain",
        licence = "MIT License, Copyright (c) 2018-2025 Mitchell Krog, Nissar Chababy, and contributors",
        sourceUrl = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt",
        optional = true,
        approxPlainMb = 11,
        approxGzipMb = 3.7,
    )

    val ALL: List<ThreatListDef> = listOf(CERT, SCAM, PHISHING)
    val BUNDLED: List<ThreatListDef> = listOf(CERT, SCAM)
    val OPTIONAL: List<ThreatListDef> = listOf(PHISHING)

    fun byId(id: String): ThreatListDef? = ALL.firstOrNull { it.id == id }
}

data class ThreatListMeta(
    val id: String,
    val name: String,
    val reason: String,
    val date: String,
    val sourceUrl: String,
    val url: String?,
    val compressedBytes: Long,
    val uncompressedBytes: Long,
    val entries: Int,
    val sha256: String,
    val licence: String,
)

data class ThreatMatch(
    val host: String,
    val listedDomain: String,
    val list: ThreatListDef,
) {
    val hitLabel: String get() = list.hitLabel()
}

data class ThreatSnapshotMeta(
    val version: Int,
    val generatedAt: String,
    val bundledDate: String? = null,
    val lists: List<ThreatListMeta>,
) {
    fun byId(id: String): ThreatListMeta? = lists.firstOrNull { it.id == id }
}

enum class SnapshotOrigin { ACTIVE, PREVIOUS, BUNDLED, OPTIONAL, NONE }

data class ThreatListOverview(
    val definition: ThreatListDef,
    val active: ThreatListMeta?,
    val bundled: ThreatListMeta?,
    val installed: Boolean,
    val usingBundled: Boolean,
    val origin: SnapshotOrigin,
    val lastStatus: ThreatAttempt?,
)

data class ThreatAttempt(
    val ok: Boolean,
    val message: String,
    val at: Long,
)

object ThreatLimits {
    const val MAX_COMPRESSED_BYTES = 15L * 1024L * 1024L
    const val MAX_UNCOMPRESSED_BYTES = 25L * 1024L * 1024L
    const val MAX_ENTRIES = 1_000_000
    const val MIN_UPDATE_ENTRIES = 100
    const val MAX_MANIFEST_BYTES = 1_000_000

    fun maxBytesForCheck(compressed: Long): Long =
        if (compressed > MAX_COMPRESSED_BYTES) compressed else MAX_COMPRESSED_BYTES
}

object ThreatSources {
    const val MANIFEST_URL =
        "https://raw.githubusercontent.com/Tripartitus/zero-wipe/main/threat-lists/manifest.json"

    val ALLOWED_HOSTS: Set<String> = setOf("raw.githubusercontent.com")

    fun requireAllowedHttps(url: String): URL {
        val parsed = try {
            URL(url)
        } catch (e: Exception) {
            throw ThreatException("Bad update URL.")
        }
        if (!parsed.protocol.equals("https", ignoreCase = true)) {
            throw ThreatException("Update URLs must use HTTPS.")
        }
        val host = parsed.host?.lowercase(Locale.US) ?: throw ThreatException("Update URL has no host.")
        if (host !in ALLOWED_HOSTS) {
            throw ThreatException("Update host is not allowed: $host")
        }
        if (parsed.userInfo != null || parsed.ref != null) {
            throw ThreatException("Update URL has an invalid shape.")
        }
        if (parsed.port != -1 && parsed.port != 443) {
            throw ThreatException("Update URL uses a non-standard port.")
        }
        return parsed
    }
}

class ThreatException(message: String) : Exception(message)
