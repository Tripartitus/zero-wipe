/*
 * ZeroWipe 4.7 -- compact domain index and hostname matching.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe.protection.threat

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

/**
 * A compact open-addressing set of 128-bit SHA-256 prefixes. A false positive
 * needs a 128-bit collision, which is far below the error rate of a phone.
 */
class DomainHashSet(expected: Int) {
    private var keysA = LongArray(capacityFor(expected))
    private var keysB = LongArray(keysA.size)
    var size: Int = 0
        private set

    fun add(a: Long, b: Long): Boolean {
        val keyA = if (a == 0L && b == 0L) 1L else a
        if ((size + 1) * 10 >= keysA.size * 6) grow()
        var slot = slotFor(keyA, keysB.size)
        while (true) {
            val cur = keysA[slot]
            val other = keysB[slot]
            if (cur == 0L && other == 0L) {
                keysA[slot] = keyA
                keysB[slot] = b
                size++
                return true
            }
            if (cur == keyA && other == b) return false
            slot = (slot + 1) and (keysA.size - 1)
        }
    }

    fun contains(a: Long, b: Long): Boolean {
        val keyA = if (a == 0L && b == 0L) 1L else a
        var slot = slotFor(keyA, keysB.size)
        while (true) {
            val cur = keysA[slot]
            val other = keysB[slot]
            if (cur == 0L && other == 0L) return false
            if (cur == keyA && other == b) return true
            slot = (slot + 1) and (keysA.size - 1)
        }
    }

    private fun grow() {
        val oldA = keysA
        val oldB = keysB
        val next = oldA.size * 2
        keysA = LongArray(next)
        keysB = LongArray(next)
        size = 0
        for (i in oldA.indices) {
            val a = oldA[i]
            if (a == 0L) continue
            add(a, oldB[i])
        }
    }

    private fun slotFor(a: Long, capacity: Int): Int {
        var x = a xor (a ushr 33)
        x *= -49064778989728563L // 0xff51afd7ed558ccd
        x = x xor (x ushr 33)
        return (x.toInt() and (capacity - 1))
    }

    private fun capacityFor(expected: Int): Int {
        var cap = 16
        val want = (expected.coerceAtLeast(1) * 2).coerceAtLeast(16)
        while (cap < want) cap = cap shl 1
        return cap
    }
}

data class ThreatListIndex(
    val definition: ThreatListDef,
    val hashes: DomainHashSet,
    val meta: ThreatListMeta?,
)

class ThreatIndex internal constructor(
    val lists: List<ThreatListIndex>,
    val version: Int,
    val origin: SnapshotOrigin,
    val generatedAt: String?,
    val bundledDate: String?,
    val activeMeta: List<ThreatListMeta>,
    val phishingMeta: ThreatListMeta?,
) {
    private val knownTlds: MutableSet<String> = ConcurrentHashMap.newKeySet()

    internal fun tlds(): Set<String> = knownTlds.toSet()
    private val matchCache = ConcurrentHashMap<String, Any>()
    private val digests = ThreadLocal.withInitial { MessageDigest.getInstance("SHA-256") }

    internal fun addTld(tld: String) {
        knownTlds.add(tld)
    }

    fun tldAllowed(host: String): Boolean {
        val dot = host.lastIndexOf('.')
        if (dot <= 0) return false
        return host.substring(dot + 1) in knownTlds
    }

    /**
     * Matches a host and its parent domains, never the parent of a listed host.
     * The first matching list in priority order wins (CERT, Scam, Phishing).
     */
    fun matchHost(rawHost: String): ThreatMatch? {
        val host = cleanHost(rawHost) ?: return null
        if (!tldAllowed(host)) return null
        val cached = matchCache[host]
        if (cached != null) return if (cached === NONE) null else cached as ThreatMatch
        val result = findMatch(host)
        if (matchCache.size > 2048) matchCache.clear()
        matchCache[host] = result ?: NONE
        return result
    }

    fun matchesInText(text: String): List<ThreatMatch> {
        val out = LinkedHashSet<String>()
        val matches = ArrayList<ThreatMatch>()
        LinkTextExtractor.visitHosts(text) { host ->
            if (!tldAllowed(host)) return@visitHosts
            val match = matchHost(host) ?: return@visitHosts
            val key = "${match.list.id}|${match.listedDomain}"
            if (out.add(key)) matches.add(match)
        }
        return matches
    }

    private fun findMatch(host: String): ThreatMatch? {
        var candidate = host
        while (true) {
            val digest = digests.get()!!
            digest.reset()
            val bytes = candidate.toByteArray(StandardCharsets.UTF_8)
            val hash = digest.digest(bytes)
            val buffer = ByteBuffer.wrap(hash).order(ByteOrder.LITTLE_ENDIAN)
            val a = buffer.long
            val b = buffer.long
            for (list in lists) {
                if (list.hashes.contains(a, b)) {
                    return ThreatMatch(host = host, listedDomain = candidate, list = list.definition)
                }
            }
            val dots = candidate.count { it == '.' }
            if (dots < 2) return null
            candidate = candidate.substringAfter('.')
        }
    }

    private fun cleanHost(raw: String): String? {
        var value = raw.trim()
        if (value.isEmpty()) return null
        value = value.removePrefix("http://").removePrefix("https://")
        value = value.substringBefore('/').substringBefore('?').substringBefore('#')
        value = value.substringAfterLast('@')
        value = value.trimEnd('.', ',', ';', '!', '?', ')', ']', '}')
        if (value.startsWith("[")) return null
        if (value.count { it == ':' } == 1) value = value.substringBefore(':')
        return ThreatListParser.normaliseHost(value)
    }

    companion object {
        private val NONE = Any()

        fun build(
            lists: List<Pair<ThreatListDef, List<String>>>,
            version: Int = 0,
            origin: SnapshotOrigin = SnapshotOrigin.BUNDLED,
            generatedAt: String? = null,
            bundledDate: String? = null,
            activeMeta: List<ThreatListMeta> = emptyList(),
            phishingMeta: ThreatListMeta? = null,
        ): ThreatIndex {
            val digest = MessageDigest.getInstance("SHA-256")
            val built = ArrayList<ThreatListIndex>()
            val tldSet = HashSet<String>()
            for ((definition, domains) in lists) {
                val set = DomainHashSet(domains.size)
                for (domain in domains) {
                    val normal = ThreatListParser.normaliseHost(domain) ?: continue
                    digest.reset()
                    val bytes = normal.toByteArray(StandardCharsets.UTF_8)
                    val hash = digest.digest(bytes)
                    val buffer = ByteBuffer.wrap(hash).order(ByteOrder.LITTLE_ENDIAN)
                    set.add(buffer.long, buffer.long)
                    normal.substringAfterLast('.').let { tldSet.add(it) }
                }
                if (set.size == 0) continue
                val meta = activeMeta.firstOrNull { it.id == definition.id }
                built.add(ThreatListIndex(definition, set, meta))
            }
            val index = ThreatIndex(
                lists = built,
                version = version,
                origin = origin,
                generatedAt = generatedAt,
                bundledDate = bundledDate,
                activeMeta = activeMeta,
                phishingMeta = phishingMeta,
            )
            index.knownTlds.addAll(tldSet)
            return index
        }

        internal fun fromLoaded(
            lists: List<ThreatListIndex>,
            tldSet: Set<String>,
            version: Int,
            origin: SnapshotOrigin,
            generatedAt: String?,
            bundledDate: String?,
            activeMeta: List<ThreatListMeta>,
            phishingMeta: ThreatListMeta?,
        ): ThreatIndex {
            val index = ThreatIndex(
                lists = lists,
                version = version,
                origin = origin,
                generatedAt = generatedAt,
                bundledDate = bundledDate,
                activeMeta = activeMeta,
                phishingMeta = phishingMeta,
            )
            index.knownTlds.addAll(tldSet)
            return index
        }
    }
}

/** Extracts URLs and bare domain names from arbitrary text. */
object LinkTextExtractor {
    private val URL = Regex(
        "(?i)\\b(?:https?|wss?)\\s*://[^\\s\"'<>\\\\)\\]\\}]+"
    )
    private val DOMAIN = Regex(
        "(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{1,59})"
    )

    fun visitHosts(text: String, onHost: (String) -> Unit) {
        if (text.isEmpty() || text.length > MAX_SCAN_CHARS) {
            if (text.length > MAX_SCAN_CHARS) {
                visitHosts(text.substring(0, MAX_SCAN_CHARS), onHost)
            }
            return
        }
        val seen = HashSet<String>()
        for (match in URL.findAll(text)) {
            val raw = match.value.substringAfter("://")
            val authority = raw.substringBefore('/').substringBefore('?').substringBefore('#')
                .trimEnd('.', ',', ';', '!', '?', ')', ']', '}')
            val hostPart = authority.substringAfterLast('@')
            val host = hostPart.removePrefix("[").let { value ->
                if (value.contains(']')) value.substringAfter("]") else value
            }
            val cleaned = if (host.count { it == ':' } == 1) host.substringBefore(':') else host
            ThreatListParser.normaliseHost(cleaned)?.let { normalised ->
                if (seen.add(normalised)) onHost(normalised)
            }
        }
        for (match in DOMAIN.findAll(text)) {
            val cleaned = match.value.trimEnd('.')
            ThreatListParser.normaliseHost(cleaned)?.let { normalised ->
                if (seen.add(normalised)) onHost(normalised)
            }
        }
    }

    fun extractHosts(text: String): List<String> {
        val out = ArrayList<String>()
        visitHosts(text) { out.add(it) }
        return out
    }

    private const val MAX_SCAN_CHARS = 200_000
}
