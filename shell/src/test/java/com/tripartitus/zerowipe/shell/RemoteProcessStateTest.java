package com.tripartitus.zerowipe.shell;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RemoteProcessStateTest {

    @Test
    public void exitCodeComesFromTheShell() {
        RemoteProcessState state = new RemoteProcessState();
        state.markExited(0);
        assertTrue(state.hasExited());
        assertEquals(0, state.exitValue());
        assertFalse(state.alive());
        assertEquals(0, state.waitFor());
    }

    @Test
    public void nonzeroExitCodeIsKept() {
        RemoteProcessState state = new RemoteProcessState();
        state.markExited(1);
        assertEquals(1, state.exitValue());
    }

    @Test
    public void refusedLineGives126() {
        RemoteProcessState state = new RemoteProcessState();
        state.markRefused("reboot and shutdown are not allowed");
        assertTrue(state.refused());
        assertEquals("reboot and shutdown are not allowed", state.refusal());
        assertEquals(CommandPolicy.REFUSED_EXIT_CODE, state.exitValue());
        assertEquals(126, state.exitValue());
    }

    @Test
    public void destroyGives137() {
        RemoteProcessState state = new RemoteProcessState();
        state.markDestroyed();
        assertEquals(RemoteProcessState.DESTROYED_CODE, state.exitValue());
        assertEquals(137, state.exitValue());
    }

    @Test
    public void firstResultWins() {
        RemoteProcessState state = new RemoteProcessState();
        state.markExited(0);
        state.markRefused("too late");
        assertEquals(0, state.exitValue());

        RemoteProcessState other = new RemoteProcessState();
        other.markRefused("refused");
        other.markExited(0);
        assertEquals(126, other.exitValue());
    }

    @Test
    public void waitForTimeout() {
        RemoteProcessState state = new RemoteProcessState();
        assertTrue(state.alive());
        assertFalse(state.waitFor(30L));
        state.markExited(3);
        assertTrue(state.waitFor(30L));
        assertEquals(3, state.exitValue());
    }

    @Test
    public void exitValueBeforeTheEndThrows() {
        RemoteProcessState state = new RemoteProcessState();
        try {
            state.exitValue();
            fail("expected IllegalThreadStateException");
        } catch (IllegalThreadStateException expected) {
            // This is the same contract as java.lang.Process.
        }
    }

    @Test
    public void waitForReturnsAfterMarkExitedFromAnotherThread() throws Exception {
        RemoteProcessState state = new RemoteProcessState();
        Thread worker = new Thread(() -> {
            try {
                Thread.sleep(50L);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            state.markExited(7);
        });
        worker.start();
        assertEquals(7, state.waitFor());
        worker.join();
    }
}
