package com.tripartitus.zerowipe.shell;

import org.junit.Test;

import java.util.List;

import static org.junit.Assert.assertEquals;

public class LogRingTest {

    @Test
    public void keepsOnlyNewestLines() {
        LogRing ring = new LogRing(3);
        ring.add("a");
        ring.add("b");
        ring.add("c");
        ring.add("d");
        List<String> lines = ring.snapshot();
        assertEquals(3, lines.size());
        assertEquals("b", lines.get(0));
        assertEquals("c", lines.get(1));
        assertEquals("d", lines.get(2));
        assertEquals(3, ring.size());
    }

    @Test
    public void clearEmptiesTheRing() {
        LogRing ring = new LogRing(2);
        ring.add("a");
        ring.clear();
        assertEquals(0, ring.size());
    }
}
