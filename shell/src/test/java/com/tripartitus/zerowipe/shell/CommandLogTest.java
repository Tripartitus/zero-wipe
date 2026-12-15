package com.tripartitus.zerowipe.shell;

import org.junit.Test;

import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class CommandLogTest {

    @Test
    public void requestLineHasTimePackageLineAndAnswer() {
        String allowed = CommandLog.requestLine(
                "12-14 10:00:00", "com.aistra.hail",
                "pm disable-user --user 0 com.example.app", true, "");
        assertTrue(allowed.contains("12-14 10:00:00"));
        assertTrue(allowed.contains("com.aistra.hail"));
        assertTrue(allowed.contains("allowed"));
        assertTrue(allowed.contains("pm disable-user --user 0 com.example.app"));
        assertFalse(allowed.contains("refused"));

        String refused = CommandLog.requestLine(
                "12-14 10:00:01", "com.aistra.hail", "reboot", false,
                "reboot and shutdown are not allowed");
        assertTrue(refused.contains("refused: reboot and shutdown are not allowed"));
        assertTrue(refused.contains("| reboot"));
    }

    @Test
    public void oneLinePerRequest() {
        String line = CommandLog.requestLine(
                "t", "p", "echo a\nreboot\r\nid", true, "");
        assertFalse(line.contains("\n"));
        assertFalse(line.contains("\r"));
        assertTrue(line.contains("echo a reboot  id") || line.contains("echo a reboot id"));
    }

    @Test
    public void exitLineHasCodeAndStderrTail() {
        String line = CommandLog.exitLine("t", "com.aistra.hail", 126,
                "Refused by ZeroWipe: rm is not allowed\n");
        assertTrue(line.contains("code=126"));
        assertTrue(line.contains("err=Refused by ZeroWipe: rm is not allowed"));
        String clean = CommandLog.exitLine("t", "p", 0, "");
        assertFalse(clean.contains("err="));
    }

    @Test
    public void stderrTailKeepsTheEnd() {
        String text = "0123456789";
        assertEquals("56789", CommandLog.tail(text, 5));
        assertEquals("0123456789", CommandLog.tail(text, 40));
        assertEquals("", CommandLog.tail(null, 5));
    }

    @Test
    public void refusalMessageIsExact() {
        assertEquals("Refused by ZeroWipe: pm clear is not allowed\n",
                CommandLog.refusalMessage("pm clear is not allowed"));
    }

    @Test
    public void logKeepsTheNewestTwoHundredLines() {
        LogRing ring = new LogRing(ShizukuProtocol.LOG_LINES);
        for (int i = 0; i < 250; i++) {
            ring.add(CommandLog.requestLine("t", "p", "id " + i, true, ""));
        }
        assertEquals(200, ring.size());
        List<String> lines = ring.snapshot();
        assertEquals(200, lines.size());
        assertTrue(lines.get(0).contains("id 50"));
        assertTrue(lines.get(199).contains("id 249"));
    }

    @Test
    public void clearDropsEveryLine() {
        LogRing ring = new LogRing(ShizukuProtocol.LOG_LINES);
        ring.add("a");
        ring.add("b");
        ring.clear();
        assertEquals(0, ring.size());
        assertTrue(ring.snapshot().isEmpty());
    }
}
