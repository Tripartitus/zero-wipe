package com.tripartitus.zerowipe.shell;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;

/** A simple sliding window limiter. The server will use it when a command API exists. */
public final class CommandRateLimiter {

    private final int maxPerWindow;
    private final long windowMs;
    private final Map<String, Deque<Long>> events = new HashMap<>();

    public CommandRateLimiter() {
        this(30, 60_000L);
    }

    public CommandRateLimiter(int maxPerWindow, long windowMs) {
        if (maxPerWindow <= 0 || windowMs <= 0) {
            throw new IllegalArgumentException("limits must be positive");
        }
        this.maxPerWindow = maxPerWindow;
        this.windowMs = windowMs;
    }

    public synchronized boolean allow(String key, long nowMs) {
        String safeKey = key == null ? "" : key;
        Deque<Long> queue = events.get(safeKey);
        if (queue == null) {
            queue = new ArrayDeque<>();
            events.put(safeKey, queue);
        }
        while (!queue.isEmpty() && nowMs - queue.peekFirst() > windowMs) {
            queue.removeFirst();
        }
        if (queue.size() >= maxPerWindow) {
            return false;
        }
        queue.addLast(nowMs);
        return true;
    }

    public synchronized void clear() {
        events.clear();
    }
}
