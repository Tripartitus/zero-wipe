package com.tripartitus.zerowipe.shell;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class TransactLogTest {

    @Test
    public void theLineHasEveryField() {
        String line = TransactLog.line(
                "com.aistra.hail", "android.content.pm.IPackageManager", 77, 0, 12, null);
        assertTrue(line.startsWith("TRANSACT"));
        assertTrue(line.contains("caller=com.aistra.hail"));
        assertTrue(line.contains("target=android.content.pm.IPackageManager"));
        assertTrue(line.contains("code=77"));
        assertTrue(line.contains("flags=0"));
        assertTrue(line.contains("reply=12B"));
        assertTrue(line.trim().endsWith("ok"));
        assertFalse(line.contains("error="));
    }

    @Test
    public void anErrorLineSaysWhatFailed() {
        String line = TransactLog.line(
                "com.aistra.hail", "android.content.pm.IPackageManager", 77, 1, 0,
                "SecurityException: denied");
        assertTrue(line.contains("error=SecurityException: denied"));
        assertFalse(line.trim().endsWith("ok"));
    }

    @Test
    public void aRefusalIsLoggedAsAnError() {
        String line = TransactLog.line("com.aistra.hail", null, 3, 0, 0, "refused=RATE_LIMIT");
        assertTrue(line.contains("target=unknown"));
        assertTrue(line.contains("error=refused=RATE_LIMIT"));
    }

    @Test
    public void theLineNeverHoldsAParcelOrANewLine() {
        String descriptor = "android.content.pm.IPackageManager\nsecond\tline";
        String line = TransactLog.line("com.aistra.hail", descriptor, 5, 0, 4, null);
        assertEquals(1, line.split("\n").length);
        assertFalse(line.contains("\t"));
        assertTrue(line.contains("target=android.content.pm.IPackageManager second line"));
    }

    @Test
    public void longTextIsCut() {
        StringBuilder descriptor = new StringBuilder();
        for (int i = 0; i < 400; i++) {
            descriptor.append('x');
        }
        String line = TransactLog.line("com.aistra.hail", descriptor.toString(), 5, 0, 0, null);
        assertTrue(line.length() < 400);
        assertTrue(line.contains("target=xxx"));
    }

    @Test
    public void theSwitchTextIsShort() {
        assertEquals("", TransactLog.safe(null, 10));
        assertEquals("abc", TransactLog.safe("abc", 10));
        assertEquals("ab", TransactLog.safe("abcdef", 2));
        assertEquals("a b", TransactLog.safe("a\nb", 10));
    }
}
