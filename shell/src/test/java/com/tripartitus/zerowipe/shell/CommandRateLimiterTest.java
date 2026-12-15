package com.tripartitus.zerowipe.shell;

import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class CommandRateLimiterTest {

    @Test
    public void limitsEachKeyIndependently() {
        CommandRateLimiter limiter = new CommandRateLimiter(2, 1000L);
        assertTrue(limiter.allow("a", 0L));
        assertTrue(limiter.allow("a", 10L));
        assertFalse(limiter.allow("a", 20L));
        assertTrue(limiter.allow("b", 20L));
    }

    @Test
    public void windowSlides() {
        CommandRateLimiter limiter = new CommandRateLimiter(1, 1000L);
        assertTrue(limiter.allow("a", 0L));
        assertFalse(limiter.allow("a", 500L));
        assertTrue(limiter.allow("a", 1001L));
    }

    @Test
    public void clearRemovesHistory() {
        CommandRateLimiter limiter = new CommandRateLimiter(1, 1000L);
        assertTrue(limiter.allow("a", 0L));
        assertFalse(limiter.allow("a", 1L));
        limiter.clear();
        assertTrue(limiter.allow("a", 2L));
    }
}
