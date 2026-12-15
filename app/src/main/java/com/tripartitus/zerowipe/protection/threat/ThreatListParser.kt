/*
 * ZeroWipe 4.7 -- parser for CERT Polska, Scam Blocklist and Phishing.Database.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe.protection.threat

import java.net.IDN
import java.util.Locale

/**
 * Parses hosts files and plain domain lists into normalised lower-case hosts.
 * Comments, blank lines, URLs, IP addresses and unsafe local names are dropped.
 */
object ThreatListParser {

    private val LABEL = Regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
    private val IPV4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
    private val PORT = Regex(":\\d{1,5}$")

    private val SKIP_SUFFIXES = listOf(
        ".local", ".localhost", ".test", ".invalid", ".example", ".arpa",
    )
    private val SKIP_HOSTS = setOf("localhost", "localhost.localdomain", "broadcasthost")

    fun parseLines(lines: Sequence<String>): List<String> {
        val out = LinkedHashSet<String>()
        for (line in lines) {
            val domain = parseLine(line) ?: continue
            out.add(domain)
        }
        return out.toList()
    }

    fun parseLine(raw: String): String? {
        var line = raw.trim().removePrefix("\uFEFF").trim()
        if (line.isEmpty()) return null
        if (line.startsWith("#") || line.startsWith("!") ||
            line.startsWith("//") || line.startsWith(";")
        ) {
            return null
        }
        val hash = line.indexOf('#')
        if (hash >= 0) line = line.substring(0, hash).trim()
        val bang = line.indexOf('!')
        if (bang >= 0) line = line.substring(0, bang).trim()
        if (line.isEmpty()) return null

        if (line.startsWith("||")) line = line.removePrefix("||")
        if (line.startsWith("|")) line = line.removePrefix("|")
        if (line.startsWith("*.")) line = line.removePrefix("*.")
        if (line.contains('$')) line = line.substringBefore('$')
        line = line.trim().trimEnd('^', '|').trim()
        if (line.isEmpty()) return null

        val parts = line.split(Regex("\\s+"))
        val candidate = when {
            parts.size >= 2 && isIp(parts[0]) -> parts[1]
            parts.size == 1 -> parts[0]
            else -> return null
        }
        if (candidate.contains('/') || candidate.contains('@')) return null
        val withoutPort = if (candidate.count { it == ':' } == 1) {
            candidate.replace(PORT, "")
        } else {
            candidate
        }
        return normaliseHost(withoutPort)
    }

    /** Normalises a host, including punycode, a port and a trailing dot. */
    fun normaliseHost(raw: String): String? {
        var host = raw.trim().removePrefix("\uFEFF").trim()
        if (host.isEmpty()) return null
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length - 1)
        if (host.startsWith(".")) host = host.removePrefix(".")
        host = host.trimEnd('.')
        if (host.isEmpty() || host.length > 253) return null
        if (host.contains('/') || host.contains('@') || host.contains(' ')) return null
        host = try {
            IDN.toASCII(host).lowercase(Locale.US)
        } catch (e: Exception) {
            return null
        }
        if (host.isEmpty() || host.length > 253) return null
        if (host.contains(':') || host.contains('/') || host.contains('@')) return null
        if (isIp(host)) return null
        if (host in SKIP_HOSTS || SKIP_SUFFIXES.any { host.endsWith(it) }) return null
        val labels = host.split('.')
        if (labels.size < 2) return null
        if (labels.any { it.isEmpty() || it.length > 63 || !LABEL.matches(it) }) return null
        val tld = labels.last()
        if (tld.length < 2 || !tld[0].isLetter()) return null
        return host
    }

    fun parentHost(host: String): String? {
        val dot = host.indexOf('.')
        if (dot <= 0 || dot == host.length - 1) return null
        val parent = host.substring(dot + 1)
        return if (parent.contains('.')) parent else null
    }

    private fun isIp(token: String): Boolean {
        if (token == "0.0.0.0" || token == "127.0.0.1" || token == "::1" || token == "::") return true
        if (token.contains(':')) return true
        if (!IPV4.matches(token)) return false
        return token.split('.').all { (it.toIntOrNull() ?: 256) in 0..255 }
    }
}
