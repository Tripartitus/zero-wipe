package com.tripartitus.zerowipe.shell;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.List;

/** Keeps the newest N lines and drops the oldest. */
public final class LogRing {

    private final int capacity;
    private final Deque<String> lines = new ArrayDeque<>();

    public LogRing(int capacity) {
        if (capacity <= 0) {
            throw new IllegalArgumentException("capacity must be positive");
        }
        this.capacity = capacity;
    }

    public synchronized void add(String line) {
        if (line == null) {
            return;
        }
        if (lines.size() == capacity) {
            lines.removeFirst();
        }
        lines.addLast(line);
    }

    public synchronized List<String> snapshot() {
        return Collections.unmodifiableList(new ArrayList<>(lines));
    }

    public synchronized int size() {
        return lines.size();
    }

    public synchronized void clear() {
        lines.clear();
    }

    public int capacity() {
        return capacity;
    }
}
