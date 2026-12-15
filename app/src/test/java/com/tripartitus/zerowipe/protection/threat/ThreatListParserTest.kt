/*
 * ZeroWipe 4.7 -- threat-list parser and normalisation tests.
 * Copyright (C) 2026 Tripartitus, AGPL-3.0-or-later.
 */
package com.tripartitus.zerowipe.protection.threat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatListParserTest {

    @Test
    fun parsesHostsPlainWildcardAndAdblockLines() {
        val parsed = ThreatListParser.parseLines(
            sequenceOf(
                "# comment",
                "! adblock comment",
                "0.0.0.0 evil-phish.com",
                "127.0.0.1 scam-shop.net # inline",
                "*.wild-phish.org",
                "||adblock-phish.io^",
                "plain-phish.dev",
                "PLAIN-PHISH.DEV",
                "0.0.0.0 0.0.0.0",
                "localhost",
                "http://not-a-domain.com/path",
                "bad..phish.com",
                "not a domain",
                "  spaced-phish.com  ",
            )
        )
        assertEquals(
            listOf(
                "evil-phish.com",
                "scam-shop.net",
                "wild-phish.org",
                "adblock-phish.io",
                "plain-phish.dev",
                "spaced-phish.com",
            ),
            parsed,
        )
        assertFalse(parsed.contains("localhost"))
        assertFalse(parsed.any { it.contains('/') })
    }

    @Test
    fun normalisesPortsTrailingDotsAndIdn() {
        assertEquals("evil-phish.com", ThreatListParser.normaliseHost("EVIL-PHISH.COM."))
        assertEquals("evil-phish.com", ThreatListParser.parseLine("evil-phish.com:443"))
        assertNull(ThreatListParser.parseLine("https://evil-phish.com"))
        val idn = ThreatListParser.normaliseHost("bücher-phish.com")!!
        assertTrue(idn.startsWith("xn--"))
        assertTrue(idn.endsWith(".com"))
    }

    @Test
    fun dropsIpsLocalNamesAndJunk() {
        assertNull(ThreatListParser.parseLine("127.0.0.1"))
        assertNull(ThreatListParser.parseLine("0.0.0.0"))
        assertNull(ThreatListParser.parseLine("localhost"))
        assertNull(ThreatListParser.parseLine("something.local"))
        assertNull(ThreatListParser.parseLine("bad..phish.com"))
        assertNull(ThreatListParser.parseLine("https://evil-phish.com/path"))
        assertNull(ThreatListParser.parseLine(""))
        assertNull(ThreatListParser.parseLine("not a domain"))
    }

    @Test
    fun parentHostStopsAtPublicName() {
        assertEquals("bad.com", ThreatListParser.parentHost("sub.bad.com"))
        assertNull(ThreatListParser.parentHost("bad.com"))
    }
}
