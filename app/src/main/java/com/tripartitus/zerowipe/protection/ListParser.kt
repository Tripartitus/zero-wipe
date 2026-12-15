package com.tripartitus.zerowipe.protection

import java.util.Locale

/**
 * Parses hosts files, wildcard lists and plain domain lists.
 *
 * The parser is deliberately conservative. It keeps only a domain that has a
 * valid public shape, drops the usual local and safe names, and never keeps a
 * URL, a path, an IP address or a comment.
 */
object ListParser {

    data class ParsedList(
        val domains: Set<String>,
        val packages: Set<String>,
    )

    private val LABEL = Regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
    private val PACKAGE_LABEL = Regex("^[a-zA-Z][a-zA-Z0-9_]*$")
    private val TOKEN = Regex("^[a-z0-9][a-z0-9-]*$")
    private val IPV4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    private val SAFE_DOMAINS = setOf(
        "localhost", "localhost.localdomain", "local", "broadcasthost",
        "ip6-localhost", "ip6-loopback", "0.0.0.0", "127.0.0.1", "::1",
        "example.com", "example.org", "example.net",
        "google.com", "googleapis.com", "gstatic.com", "android.com",
        "play.google.com", "youtube.com", "whatsapp.com", "facebook.com",
        "instagram.com", "amazon.com", "microsoft.com", "apple.com",
        "cloudflare.com", "github.com", "githubusercontent.com",
        "wikipedia.org", "mozilla.org", "signal.org", "telegram.org",
        "paypal.com", "stripe.com", "netflix.com", "spotify.com",
        "twitter.com", "x.com",
    )

    private val SAFE_TOKENS = setOf(
        "google", "googleapis", "gstatic", "android", "youtube", "whatsapp",
        "facebook", "instagram", "amazon", "microsoft", "apple", "cloudflare",
        "github", "wikipedia", "mozilla", "signal", "telegram", "paypal",
        "stripe", "netflix", "spotify", "twitter",
    )

    fun parse(lines: Sequence<String>): ParsedList {
        val domains = LinkedHashSet<String>()
        val packages = LinkedHashSet<String>()
        for (line in lines) {
            val domain = parseLine(line) ?: continue
            domains.add(domain)
            if (isPackageLike(domain)) packages.add(domain)
        }
        return ParsedList(domains, packages)
    }

    /** Returns one clean domain, or null for a comment, junk or safe name. */
    fun parseLine(raw: String): String? {
        var line = raw.trim().removePrefix("\uFEFF")
        if (line.isEmpty()) return null
        if (line.startsWith("#") || line.startsWith("!") ||
            line.startsWith("//") || line.startsWith(";")
        ) {
            return null
        }
        line = line.substringBefore('#')
            .substringBefore('!')
            .substringBefore(';')
            .trim()
        if (line.isEmpty()) return null

        if (line.startsWith("||")) line = line.removePrefix("||")
        if (line.startsWith("|")) line = line.removePrefix("|")
        if (line.startsWith("*.")) line = line.removePrefix("*.")
        if (line.startsWith(".")) line = line.removePrefix(".")
        line = line.substringBefore('$').trim()
        if (line.isEmpty()) return null

        val parts = line.split(Regex("\\s+"))
        if (parts.size >= 2 && isIp(parts[0])) {
            return parts.drop(1).firstNotNullOfOrNull { normalizeDomain(it) }
        }
        if (parts.size != 1) return null
        return normalizeDomain(parts[0])
    }

    fun isPackageLike(domain: String): Boolean {
        if (domain in SAFE_DOMAINS) return false
        val labels = domain.split('.')
        if (labels.size < 3) return false
        return labels.all { it.matches(PACKAGE_LABEL) }
    }

    /** The label before the public suffix, used for adware and phishing matching. */
    fun token(domain: String): String? {
        val labels = domain.split('.')
        if (labels.size < 2) return null
        val value = labels[labels.size - 2].lowercase(Locale.US)
        if (value.length < 3) return null
        if (value in SAFE_TOKENS) return null
        if (!value.matches(TOKEN)) return null
        return value
    }

    /** Package and app-name words that can match a listed ad or tracker domain. */
    fun packageTokens(packageName: String, label: String): Set<String> {
        val out = LinkedHashSet<String>()
        fun add(raw: String) {
            val value = raw.lowercase(Locale.US).filter { it.isLetterOrDigit() }
            if (value.length >= 4 && value !in SAFE_TOKENS) out.add(value)
        }
        packageName.split('.', '_').forEach { add(it) }
        label.split(Regex("[^A-Za-z0-9]+")).forEach { add(it) }
        return out
    }

    private fun normalizeDomain(raw: String): String? {
        var domain = raw.trim().trimEnd('^', '|', '.', ' ').lowercase(Locale.US)
        if (domain.startsWith("*.")) domain = domain.removePrefix("*.")
        if (domain.startsWith(".")) domain = domain.removePrefix(".")
        if (domain.isEmpty() || domain.length > 253) return null
        if (domain in SAFE_DOMAINS) return null
        if (domain.endsWith(".local") || domain.endsWith(".localhost") ||
            domain.endsWith(".test") || domain.endsWith(".invalid") ||
            domain.endsWith(".example") || domain.endsWith(".arpa")
        ) {
            return null
        }
        val labels = domain.split('.')
        if (labels.size < 2) return null
        if (labels.any { it.isEmpty() || it.length > 63 || !it.matches(LABEL) }) return null
        val tld = labels.last()
        if (tld.length < 2 || !tld[0].isLetter()) return null
        if (domain.matches(IPV4)) return null
        return domain
    }

    private fun isIp(token: String): Boolean =
        token == "0.0.0.0" || token == "127.0.0.1" || token == "::1" ||
            token == "::" || token.matches(IPV4) || token.contains(':')
}
