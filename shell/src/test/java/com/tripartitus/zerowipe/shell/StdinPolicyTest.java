package com.tripartitus.zerowipe.shell;

import org.junit.Test;

import java.io.BufferedReader;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class StdinPolicyTest {

    private static final class Collector implements StdinPolicy.Sink {
        final List<String> written = new ArrayList<>();
        String refusedLine;
        String refusedReason;

        @Override
        public void write(String line) {
            written.add(line);
        }

        @Override
        public void refuse(String line, String reason) {
            refusedLine = line;
            refusedReason = reason;
        }
    }

    private static StdinPolicy.Result pump(String input, Collector sink) throws Exception {
        return StdinPolicy.pump(new BufferedReader(new StringReader(input)), sink);
    }

    @Test
    public void allowedLinesReachTheShell() throws Exception {
        Collector sink = new Collector();
        StdinPolicy.Result result = pump(
                "pm disable-user --user 0 com.example.app\n"
                        + "am force-stop com.example.app\n", sink);
        assertFalse(result.refused);
        assertEquals(2, sink.written.size());
        assertEquals("pm disable-user --user 0 com.example.app", sink.written.get(0));
        assertEquals("am force-stop com.example.app", sink.written.get(1));
        assertEquals(2, result.allowedLines);
    }

    @Test
    public void hailWritesNoTrailingNewline() throws Exception {
        // Hail writes the command bytes and closes stdin. The last line still counts.
        Collector sink = new Collector();
        StdinPolicy.Result result = pump("pm disable-user com.example.app", sink);
        assertFalse(result.refused);
        assertEquals(1, sink.written.size());
        assertEquals("pm disable-user com.example.app", sink.written.get(0));
    }

    @Test
    public void refusedLineNeverReachesTheShell() throws Exception {
        Collector sink = new Collector();
        StdinPolicy.Result result = pump("id\nrm -rf /data\nid\n", sink);
        assertTrue(result.refused);
        assertEquals("rm -rf /data", result.line);
        assertEquals("rm is not allowed", result.reason);
        assertEquals(1, sink.written.size());
        assertEquals("id", sink.written.get(0));
        assertEquals("rm -rf /data", sink.refusedLine);
        assertEquals("rm is not allowed", sink.refusedReason);
    }

    @Test
    public void blankLinesAreForwardedAndRunsNothing() throws Exception {
        Collector sink = new Collector();
        StdinPolicy.Result result = pump("\nid\n\n", sink);
        assertFalse(result.refused);
        assertEquals(3, sink.written.size());
    }

    @Test
    public void destructiveScriptWritesNothing() throws Exception {
        Collector sink = new Collector();
        pump("pm clear com.example.app\n", sink);
        assertEquals(0, sink.written.size());
        pump("reboot\n", sink);
        assertEquals(0, sink.written.size());
        pump("echo hi > /sdcard/x\n", sink);
        assertEquals(0, sink.written.size());
    }

    @Test
    public void emptyInputEndsCleanly() throws Exception {
        Collector sink = new Collector();
        StdinPolicy.Result result = pump("", sink);
        assertFalse(result.refused);
        assertEquals(0, result.allowedLines);
        assertEquals(0, sink.written.size());
    }
}
