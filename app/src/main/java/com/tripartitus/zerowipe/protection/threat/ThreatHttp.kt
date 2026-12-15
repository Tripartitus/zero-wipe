/*
 * ZeroWipe 4.7 -- fixed HTTPS fetcher for threat-list updates.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe.protection.threat

import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale

class ThreatFetchResponse(
    val code: Int,
    val contentLength: Long,
    val stream: InputStream,
    val finalUrl: String,
) : AutoCloseable {
    override fun close() {
        runCatching { stream.close() }
    }
}

interface ThreatFetcher {
    /** Opens a fixed HTTPS URL. Redirects are handled only inside the allowlist. */
    fun open(url: String, maxBytes: Long): ThreatFetchResponse
}

/**
 * Real network fetcher. It uses no cookies, no accounts, no API keys and no
 * custom headers that identify a user. Redirects to other hosts are refused.
 */
class HttpThreatFetcher : ThreatFetcher {
    override fun open(url: String, maxBytes: Long): ThreatFetchResponse {
        var current = ThreatSources.requireAllowedHttps(url)
        var attempts = 0
        while (true) {
            attempts++
            val connection = (current.openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = false
                connectTimeout = 20_000
                readTimeout = 60_000
                requestMethod = "GET"
                useCaches = false
                setRequestProperty("User-Agent", "ZeroWipe/4.7")
                setRequestProperty("Accept", "application/json, text/plain, */*")
            }
            try {
                val code = connection.responseCode
                if (code in 300..399) {
                    val location = connection.getHeaderField("Location")
                    connection.disconnect()
                    if (location.isNullOrBlank()) {
                        throw ThreatException("Update redirect has no target.")
                    }
                    if (attempts > 3) throw ThreatException("Too many update redirects.")
                    val next = URL(current, location)
                    current = ThreatSources.requireAllowedHttps(next.toString())
                    continue
                }
                if (code != 200) {
                    connection.disconnect()
                    throw ThreatException("HTTP $code from update server.")
                }
                val declared = connection.contentLengthLong
                if (declared > maxBytes) {
                    connection.disconnect()
                    throw ThreatException("Download exceeds the compressed size cap.")
                }
                val raw = connection.inputStream
                val wrapped = object : FilterInputStream(raw) {
                    override fun close() {
                        runCatching { super.close() }
                        runCatching { connection.disconnect() }
                    }
                }
                return ThreatFetchResponse(
                    code = code,
                    contentLength = declared,
                    stream = wrapped,
                    finalUrl = current.toString(),
                )
            } catch (e: ThreatException) {
                throw e
            } catch (e: IOException) {
                connection.disconnect()
                throw ThreatException("Network error: ${e.message ?: "update download failed"}")
            } catch (e: Exception) {
                connection.disconnect()
                throw e
            }
        }
    }
}

object ThreatHttpSupport {
    fun readAllLimited(input: InputStream, maxBytes: Long): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(16 * 1024)
        var total = 0L
        while (true) {
            val read = input.read(buffer)
            if (read <= 0) break
            total += read
            if (total > maxBytes) {
                throw ThreatException("Manifest size cap exceeded.")
            }
            out.write(buffer, 0, read)
        }
        return out.toByteArray()
    }

    fun allowedHost(host: String): Boolean =
        host.lowercase(Locale.US) in ThreatSources.ALLOWED_HOSTS
}
