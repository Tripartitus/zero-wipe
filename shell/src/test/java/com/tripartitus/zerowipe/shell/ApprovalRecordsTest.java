package com.tripartitus.zerowipe.shell;

import org.junit.Test;

import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class ApprovalRecordsTest {

    private static final String APP = "com.example.app";
    private static final String HAIL = "com.aistra.hail";

    @Test
    public void allowMakesCheckSelfPermissionTrue() {
        List<ApprovalRecords.Entry> entries = ApprovalRecords.put(
                ApprovalRecords.empty(), HAIL, 10123,
                ApprovalRecords.Decision.ALLOW, 1000L, 500L);
        assertTrue(ApprovalRecords.isAllowed(entries, HAIL, 10123));
        assertEquals(ApprovalRecords.Decision.ALLOW,
                ApprovalRecords.decisionFor(entries, HAIL, 10123));
    }

    @Test
    public void denyAndDenyForeverKeepItFalse() {
        List<ApprovalRecords.Entry> denied = ApprovalRecords.put(
                ApprovalRecords.empty(), HAIL, 10123,
                ApprovalRecords.Decision.DENY, 1000L, 500L);
        assertFalse(ApprovalRecords.isAllowed(denied, HAIL, 10123));
        assertEquals(ApprovalRecords.Decision.DENY,
                ApprovalRecords.decisionFor(denied, HAIL, 10123));

        List<ApprovalRecords.Entry> never = ApprovalRecords.put(
                denied, HAIL, 10123,
                ApprovalRecords.Decision.DENY_FOREVER, 2000L, 500L);
        assertFalse(ApprovalRecords.isAllowed(never, HAIL, 10123));
        assertEquals(ApprovalRecords.Decision.DENY_FOREVER,
                ApprovalRecords.decisionFor(never, HAIL, 10123));
        assertEquals(1, never.size());
    }

    @Test
    public void revokeAsksAgain() {
        List<ApprovalRecords.Entry> entries = ApprovalRecords.put(
                ApprovalRecords.empty(), HAIL, 10123,
                ApprovalRecords.Decision.ALLOW, 1000L, 500L);
        List<ApprovalRecords.Entry> revoked = ApprovalRecords.remove(entries, HAIL);
        assertTrue(revoked.isEmpty());
        assertNull(ApprovalRecords.decisionFor(revoked, HAIL, 10123));
    }

    @Test
    public void aNewInstallAsksAgain() {
        List<ApprovalRecords.Entry> entries = ApprovalRecords.put(
                ApprovalRecords.empty(), HAIL, 10123,
                ApprovalRecords.Decision.ALLOW, 1000L, 500L);
        ApprovalRecords.Entry entry = ApprovalRecords.find(entries, HAIL);
        assertTrue(ApprovalRecords.isStale(entry, 9000L));
        assertFalse(ApprovalRecords.isStale(entry, 500L));

        List<ApprovalRecords.Entry> fresh = ApprovalRecords.keepFresh(entries,
                packageName -> 9000L);
        assertTrue(fresh.isEmpty());
        List<ApprovalRecords.Entry> current = ApprovalRecords.keepFresh(entries,
                packageName -> 500L);
        assertEquals(1, current.size());
    }

    @Test
    public void aChangedUidAsksAgain() {
        List<ApprovalRecords.Entry> entries = ApprovalRecords.put(
                ApprovalRecords.empty(), HAIL, 10123,
                ApprovalRecords.Decision.ALLOW, 1000L, 500L);
        assertFalse(ApprovalRecords.isAllowed(entries, HAIL, 10999));
        assertNull(ApprovalRecords.decisionFor(entries, HAIL, 10999));

        List<ApprovalRecords.Entry> changed = ApprovalRecords.put(
                entries, HAIL, 10999, ApprovalRecords.Decision.ALLOW, 2000L, 500L);
        assertEquals(1, changed.size());
        assertTrue(ApprovalRecords.isAllowed(changed, HAIL, 10999));
        assertFalse(ApprovalRecords.isAllowed(changed, HAIL, 10123));
    }

    @Test
    public void twoAppsStayApart() {
        List<ApprovalRecords.Entry> entries = ApprovalRecords.put(
                ApprovalRecords.empty(), HAIL, 10123,
                ApprovalRecords.Decision.ALLOW, 1000L, 500L);
        entries = ApprovalRecords.put(entries, APP, 10456,
                ApprovalRecords.Decision.DENY, 1100L, 600L);
        assertEquals(2, entries.size());
        assertTrue(ApprovalRecords.isAllowed(entries, HAIL, 10123));
        assertFalse(ApprovalRecords.isAllowed(entries, APP, 10456));
    }

    @Test
    public void textRoundTripAndBadLines() {
        List<ApprovalRecords.Entry> entries = ApprovalRecords.put(
                ApprovalRecords.empty(), HAIL, 10123,
                ApprovalRecords.Decision.ALLOW, 1000L, 500L);
        String text = ApprovalRecords.serialize(entries);
        List<ApprovalRecords.Entry> parsed = ApprovalRecords.parse(text);
        assertEquals(1, parsed.size());
        assertEquals(HAIL, parsed.get(0).packageName);
        assertEquals(10123, parsed.get(0).uid);
        assertEquals(ApprovalRecords.Decision.ALLOW, parsed.get(0).decision);
        assertEquals(500L, parsed.get(0).installedAt);

        List<ApprovalRecords.Entry> mixed = ApprovalRecords.parse(
                "# comment\n\nbroken\ncom.a\tx\tALLOW\ncom.b\t-1\tNOPE\ncom.c\t2048\tDENY\t5\t6\n");
        assertEquals(1, mixed.size());
        assertEquals("com.c", mixed.get(0).packageName);
        assertEquals(2048, mixed.get(0).uid);
        assertEquals(ApprovalRecords.Decision.DENY, mixed.get(0).decision);
    }

    @Test
    public void emptyStoreAllowsNothing() {
        assertFalse(ApprovalRecords.isAllowed(ApprovalRecords.empty(), HAIL, 10123));
        assertNull(ApprovalRecords.decisionFor(null, HAIL, 10123));
        assertTrue(ApprovalRecords.parse(null).isEmpty());
        assertTrue(ApprovalRecords.parse("").isEmpty());
    }
}
