/*
 * ZeroWipe 4.7 -- extracts URLs and domains from APKs and checks the lists.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe.protection.threat

import java.io.File
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.util.zip.ZipFile

/**
 * Reads the strings inside an APK (manifest, resources, DEX files and assets)
 * and reports every URL, link and domain that matches a threat list. Binary
 * images are scanned as bytes as well; false candidates are filtered by the
 * TLDs that actually appear in the loaded lists.
 */
object ApkLinkExtractor {

    private const val CHUNK_BYTES = 256 * 1024
    private const val OVERLAP_BYTES = 512
    private const val MAX_ENTRY_BYTES = 24L * 1024L * 1024L
    private const val MAX_TOTAL_BYTES = 96L * 1024L * 1024L
    private const val MAX_MATCHES = 500

    fun scanFiles(files: Collection<File>, index: ThreatIndex): List<ThreatMatch> {
        val out = LinkedHashMap<String, ThreatMatch>()
        val seenHosts = HashSet<String>()
        for (file in files) {
            if (out.size >= MAX_MATCHES) break
            if (!file.isFile) continue
            scanZip(file, index, seenHosts, out)
        }
        return out.values.toList()
    }

    fun scanFile(file: File, index: ThreatIndex): List<ThreatMatch> =
        scanFiles(listOf(file), index)

    private fun scanZip(
        file: File,
        index: ThreatIndex,
        seenHosts: MutableSet<String>,
        out: MutableMap<String, ThreatMatch>,
    ) {
        var total = 0L
        try {
            ZipFile(file).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    if (out.size >= MAX_MATCHES || total >= MAX_TOTAL_BYTES) break
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    val limit = minOf(MAX_ENTRY_BYTES, MAX_TOTAL_BYTES - total)
                    if (limit <= 0) break
                    val entryName = entry.name
                    try {
                        zip.getInputStream(entry).use { input ->
                            total += scanEntryStream(input, entryName, limit, index, seenHosts, out)
                        }
                    } catch (e: Exception) {
                        // A broken, encrypted or unusual entry must not stop the other entries.
                    }
                }
            }
        } catch (e: Exception) {
            // A split APK or a protected APK can fail here. The rest of the scan continues.
        }
    }

    private fun scanEntryStream(
        input: InputStream,
        name: String,
        limit: Long,
        index: ThreatIndex,
        seenHosts: MutableSet<String>,
        out: MutableMap<String, ThreatMatch>,
    ): Long {
        var total = 0L
        val buffer = ByteArray(CHUNK_BYTES)
        var tail = ByteArray(0)
        val utf16Possible = name.endsWith(".xml", true) ||
            name.endsWith(".arsc", true) ||
            name.equals("AndroidManifest.xml", true) ||
            name.startsWith("assets/", true) ||
            name.endsWith(".json", true) ||
            name.endsWith(".txt", true)
        var utf16Decoded = false
        while (total < limit && out.size < MAX_MATCHES) {
            val read = input.read(buffer, 0, minOf(buffer.size.toLong(), limit - total).toInt())
            if (read <= 0) break
            total += read
            val combined = if (tail.isEmpty()) {
                buffer.copyOf(read)
            } else {
                val merged = ByteArray(tail.size + read)
                System.arraycopy(tail, 0, merged, 0, tail.size)
                System.arraycopy(buffer, 0, merged, tail.size, read)
                merged
            }
            scanText(String(combined, StandardCharsets.ISO_8859_1), index, seenHosts, out)
            if (utf16Possible && !utf16Decoded && combined.size <= 4 * 1024 * 1024 &&
                looksLikeUtf16(combined)
            ) {
                scanText(String(combined, StandardCharsets.UTF_16LE), index, seenHosts, out)
                utf16Decoded = true
            }
            tail = combined.copyOfRange(maxOf(0, combined.size - OVERLAP_BYTES), combined.size)
        }
        return total
    }

    private fun looksLikeUtf16(bytes: ByteArray): Boolean {
        val sample = minOf(bytes.size, 2048)
        if (sample < 8) return false
        var oddZeros = 0
        var evenZeros = 0
        var count = 0
        var i = 0
        while (i + 1 < sample) {
            if (bytes[i].toInt() == 0) evenZeros++
            if (bytes[i + 1].toInt() == 0) oddZeros++
            count++
            i += 2
        }
        return count > 0 && oddZeros > count / 4 && oddZeros > evenZeros * 2
    }

    internal fun scanText(
        text: String,
        index: ThreatIndex,
        seenHosts: MutableSet<String>,
        out: MutableMap<String, ThreatMatch>,
    ) {
        LinkTextExtractor.visitHosts(text) { host ->
            if (!index.tldAllowed(host)) return@visitHosts
            if (!seenHosts.add(host)) return@visitHosts
            val match = index.matchHost(host) ?: return@visitHosts
            val key = "${match.list.id}|${match.listedDomain}|${match.host}"
            if (out.size < MAX_MATCHES) out.putIfAbsent(key, match)
        }
    }
}
