package com.tripartitus.zerowipe.shell;

/**
 * The state of one remote process: its exit code, its refusal and destroy.
 * It has no Android calls, so the tests can drive it directly.
 */
public final class RemoteProcessState {

    public static final int NOT_EXITED = Integer.MIN_VALUE;
    public static final int DESTROYED_CODE = 137;

    private int exitCode = NOT_EXITED;
    private boolean refused;
    private String refusal = "";

    public synchronized void markExited(int code) {
        if (exitCode == NOT_EXITED && !refused) {
            exitCode = code;
        }
        notifyAll();
    }

    public synchronized void markRefused(String reason) {
        refused = true;
        refusal = reason == null ? "" : reason;
        if (exitCode == NOT_EXITED) {
            exitCode = CommandPolicy.REFUSED_EXIT_CODE;
        }
        notifyAll();
    }

    public synchronized void markDestroyed() {
        if (exitCode == NOT_EXITED) {
            exitCode = DESTROYED_CODE;
        }
        notifyAll();
    }

    public synchronized boolean refused() {
        return refused;
    }

    public synchronized String refusal() {
        return refusal;
    }

    public synchronized boolean hasExited() {
        return exitCode != NOT_EXITED;
    }

    /** Waits until the process ends, with no time limit. */
    public synchronized int waitFor() {
        while (exitCode == NOT_EXITED) {
            try {
                wait(100L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return exitCode == NOT_EXITED ? DESTROYED_CODE : exitCode;
    }

    /** Returns false when the time runs out. */
    public synchronized boolean waitFor(long timeoutMs) {
        long deadline = System.currentTimeMillis() + Math.max(0L, timeoutMs);
        while (exitCode == NOT_EXITED) {
            long left = deadline - System.currentTimeMillis();
            if (left <= 0) {
                return false;
            }
            try {
                wait(Math.min(left, 100L));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return true;
    }

    public synchronized int exitValue() {
        if (exitCode == NOT_EXITED) {
            throw new IllegalThreadStateException("the process has not finished");
        }
        return exitCode;
    }

    public synchronized boolean alive() {
        return exitCode == NOT_EXITED;
    }
}
