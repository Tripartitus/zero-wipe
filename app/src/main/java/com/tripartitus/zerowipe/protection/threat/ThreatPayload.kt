/*
 * ZeroWipe 4.7 -- gzip payload validation with hard size and entry caps.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe.protection.threat

import java.io.BufferedReader
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.zip.GZIPInputStream

data class PayloadLimits(
    val maxCompressedBytes: Long = ThreatLimits.MAX_COMPRESSED_BYTES,
    val maxUncompressedBytes: Long = ThreatLimits.MAX_UNCOMPRESSED_BYTES,
    val maxEntries: Int = ThreatLimits.MAX_ENTRIES,
    val minEntries: Int = 1,
)

data class PayloadValidation(
    val entries: Int,
    val uncompressedBytes: Long,
    val compressedBytes: Long,
)

internal data class ParsedDomains(
    val entries: Int,
    val uncompressedBytes: Long,
    val hashes: DomainHashSet,
    val tlds: Set<String>,
)

object ThreatPayload {

    /**
     * Downloads one gzip payload, checks the compressed cap, SHA-256, gzip
     * structure, uncompressed cap, line shape and entry cap, and writes the
     * verified compressed bytes to [target]. A failure deletes [target].
     */
    fun downloadAndValidate(
        fetcher: ThreatFetcher,
        meta: ThreatListMeta,
        target: File,
        limits: PayloadLimits = PayloadLimits(),
        previousEntries: Int? = null,
        onProgress: ((Long) -> Unit)? = null,
    ): PayloadValidation {
        val url = meta.url ?: throw ThreatException("Update list has no payload URL.")
        ThreatSources.requireAllowedHttps(url)
        val parent = target.parentFile
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw ThreatException("Could not create the list staging folder.")
        }
        val digest = MessageDigest.getInstance("SHA-256")
        var compressed = 0L
        try {
            fetcher.open(url, limits.maxCompressedBytes).use { response ->
                if (response.code != 200) throw ThreatException("HTTP ${response.code}.")
                if (response.contentLength > limits.maxCompressedBytes) {
                    throw ThreatException("Compressed size cap exceeded.")
                }
                response.stream.use { input ->
                    FileOutputStream(target).use { output ->
                        val buffer = ByteArray(64 * 1024)
                        while (true) {
                            val read = input.read(buffer)
                            if (read <= 0) break
                            compressed += read
                            if (compressed > limits.maxCompressedBytes) {
                                throw ThreatException("Compressed size cap exceeded.")
                            }
                            digest.update(buffer, 0, read)
                            output.write(buffer, 0, read)
                            onProgress?.invoke(compressed)
                        }
                    }
                }
            }
            if (compressed != meta.compressedBytes) {
                throw ThreatException("Downloaded size does not match the manifest.")
            }
            val sha = digest.digest().joinToString("") { "%02x".format(it) }
            if (!sha.equals(meta.sha256, ignoreCase = true)) {
                throw ThreatException("SHA-256 check failed.")
            }
            val parsed = parseGzipStream(FileInputStream(target), limits, previousEntries)
            if (parsed.entries != meta.entries) {
                throw ThreatException("Entry count does not match the manifest.")
            }
            if (parsed.uncompressedBytes != meta.uncompressedBytes) {
                throw ThreatException("Uncompressed size does not match the manifest.")
            }
            return PayloadValidation(
                entries = parsed.entries,
                uncompressedBytes = parsed.uncompressedBytes,
                compressedBytes = compressed,
            )
        } catch (e: Exception) {
            runCatching { target.delete() }
            if (e is ThreatException) throw e
            throw ThreatException(e.message ?: "List validation failed.")
        }
    }

    /** Validates an already-downloaded or bundled gzip file without trusting it. */
    fun validateGzipFile(
        file: File,
        limits: PayloadLimits = PayloadLimits(),
        previousEntries: Int? = null,
    ): PayloadValidation {
        if (!file.isFile) throw ThreatException("List file is missing.")
        val compressedBytes = file.length()
        if (compressedBytes <= 0 || compressedBytes > limits.maxCompressedBytes) {
            throw ThreatException("Compressed size cap exceeded.")
        }
        val parsed = parseGzipStream(FileInputStream(file), limits, previousEntries)
        return PayloadValidation(
            entries = parsed.entries,
            uncompressedBytes = parsed.uncompressedBytes,
            compressedBytes = compressedBytes,
        )
    }

    internal fun parseGzipStream(
        input: InputStream,
        limits: PayloadLimits = PayloadLimits(),
        previousEntries: Int? = null,
    ): ParsedDomains {
        var count = 0
        val domains = DomainHashSet(1024)
        val digest = MessageDigest.getInstance("SHA-256")
        val tlds = HashSet<String>()
        val uncompressedBytes: Long
        try {
            GZIPInputStream(input).use { gzip ->
                val limited = CountingInputStream(gzip, limits.maxUncompressedBytes)
                BufferedReader(InputStreamReader(limited, StandardCharsets.UTF_8)).use { reader ->
                    while (true) {
                        val line = reader.readLine() ?: break
                        val trimmed = line.trim().removePrefix("\uFEFF").trim()
                        if (trimmed.isEmpty()) continue
                        if (trimmed.startsWith("#") || trimmed.startsWith("!") ||
                            trimmed.startsWith("//") || trimmed.startsWith(";")
                        ) {
                            continue
                        }
                        val domain = ThreatListParser.parseLine(trimmed)
                            ?: throw ThreatException("Invalid domain line in list.")
                        if (domain != trimmed) {
                            throw ThreatException("List line is not a normalised hostname.")
                        }
                        digest.reset()
                        val hash = digest.digest(domain.toByteArray(StandardCharsets.UTF_8))
                        val buffer = ByteBuffer.wrap(hash).order(ByteOrder.LITTLE_ENDIAN)
                        val inserted = domains.add(buffer.long, buffer.long)
                        if (inserted) {
                            count++
                            if (count > limits.maxEntries) {
                                throw ThreatException("Entry cap exceeded.")
                            }
                            tlds.add(domain.substringAfterLast('.'))
                        }
                    }
                }
                uncompressedBytes = limited.count
            }
        } catch (e: ThreatException) {
            throw e
        } catch (e: IOException) {
            throw ThreatException("Invalid gzip list: ${e.message ?: "read failed"}")
        }
        if (count == 0) throw ThreatException("List has no valid entries.")
        if (count < limits.minEntries) {
            throw ThreatException("List has implausibly few entries.")
        }
        if (previousEntries != null && previousEntries > 0) {
            if (previousEntries >= 1000 && count < previousEntries / 10) {
                throw ThreatException("List shrank too much since the last copy.")
            }
            if (count > previousEntries.toLong() * 10L) {
                throw ThreatException("List grew too much since the last copy.")
            }
        }
        return ParsedDomains(
            entries = count,
            uncompressedBytes = uncompressedBytes,
            hashes = domains,
            tlds = tlds,
        )
    }

    internal fun parseGzipBytes(
        bytes: ByteArray,
        limits: PayloadLimits = PayloadLimits(),
        previousEntries: Int? = null,
    ): ParsedDomains {
        if (bytes.isEmpty() || bytes.size > limits.maxCompressedBytes) {
            throw ThreatException("Compressed size cap exceeded.")
        }
        return parseGzipStream(ByteArrayInputStream(bytes), limits, previousEntries)
    }

    fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }

    fun sha256(file: File): String {
        if (!file.isFile) throw ThreatException("List file is missing.")
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private class CountingInputStream(
        input: InputStream,
        private val maxBytes: Long,
    ) : FilterInputStream(input) {
        var count: Long = 0
            private set

        override fun read(): Int {
            val value = super.read()
            if (value >= 0) {
                count++
                checkCap()
            }
            return value
        }

        override fun read(b: ByteArray): Int = read(b, 0, b.size)

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val read = super.read(b, off, len)
            if (read > 0) {
                count += read
                checkCap()
            }
            return read
        }

        override fun skip(n: Long): Long {
            val skipped = super.skip(n)
            if (skipped > 0) {
                count += skipped
                checkCap()
            }
            return skipped
        }

        private fun checkCap() {
            if (count > maxBytes) throw ThreatException("Uncompressed size cap exceeded.")
        }
    }
}
