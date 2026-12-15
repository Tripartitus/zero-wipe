package com.tripartitus.zerowipe.protection

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ListParserTest {

    @Test
    fun parsesHostsWildcardAdblockAndPlainLines() {
        val parsed = ListParser.parse(
            sequenceOf(
                "# comment",
                "! another comment",
                "0.0.0.0 bad.example.com",
                "127.0.0.1 other.example.net # inline",
                "*.wild.example.org",
                "||adblock.example.io^",
                "plain.example.dev",
                "plain.example.dev",
                "localhost",
                "0.0.0.0 0.0.0.0",
                "http://not-a-domain/path",
                "not a domain",
                "bad..example.com",
                "good.example.com extra",
                "  spaced.example.com  ",
                "UPPER.EXAMPLE.COM",
            )
        )

        assertEquals(7, parsed.domains.size)
        assertTrue(parsed.domains.contains("bad.example.com"))
        assertTrue(parsed.domains.contains("other.example.net"))
        assertTrue(parsed.domains.contains("wild.example.org"))
        assertTrue(parsed.domains.contains("adblock.example.io"))
        assertTrue(parsed.domains.contains("plain.example.dev"))
        assertTrue(parsed.domains.contains("spaced.example.com"))
        assertTrue(parsed.domains.contains("upper.example.com"))
        assertFalse(parsed.domains.contains("localhost"))
        assertFalse(parsed.domains.contains("not a domain"))
        assertTrue(parsed.packages.contains("bad.example.com"))
    }

    @Test
    fun dropsSafeAndJunkDomains() {
        assertNull(ListParser.parseLine("localhost"))
        assertNull(ListParser.parseLine("example.com"))
        assertNull(ListParser.parseLine("127.0.0.1"))
        assertNull(ListParser.parseLine("bad..example.com"))
        assertNull(ListParser.parseLine("https://example.com/path"))
        assertNull(ListParser.parseLine("not a domain"))
    }

    @Test
    fun readsPackageAndTokenShapes() {
        assertTrue(ListParser.isPackageLike("com.example.app"))
        assertFalse(ListParser.isPackageLike("example.com"))
        assertEquals("applovin", ListParser.token("applovin.com"))
        assertNull(ListParser.token("ads.google.com"))
        assertTrue(
            ListParser.packageTokens("com.applovin.sdk", "AppLovin")
                .contains("applovin")
        )
    }
}
