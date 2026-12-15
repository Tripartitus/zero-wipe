package com.tripartitus.zerowipe.shell;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class TransactGateTest {

    private static final String HAIL = "com.aistra.hail";
    private static final String PACKAGE_MANAGER = "android.content.pm.IPackageManager";

    private static TransactGate.Target remote(String descriptor) {
        return new TransactGate.Target(descriptor, false);
    }

    private static CommandRateLimiter limiter() {
        return new CommandRateLimiter(TransactGate.MAX_PER_MINUTE, 60_000L);
    }

    @Test
    public void unapprovedCallerIsRejected() {
        assertEquals(
                TransactGate.Refusal.NOT_APPROVED,
                TransactGate.check(remote(PACKAGE_MANAGER), false, true, limiter(), HAIL, 0L));
    }

    @Test
    public void switchOffRejectsAnApprovedCaller() {
        assertEquals(
                TransactGate.Refusal.DISABLED,
                TransactGate.check(remote(PACKAGE_MANAGER), true, false, limiter(), HAIL, 0L));
    }

    @Test
    public void approvedCallerWithTheSwitchOnPasses() {
        assertEquals(
                TransactGate.Refusal.NONE,
                TransactGate.check(remote(PACKAGE_MANAGER), true, true, limiter(), HAIL, 0L));
    }

    @Test
    public void ownProviderAndServerAreRefused() {
        CommandRateLimiter limiter = limiter();
        assertEquals(
                TransactGate.Refusal.OWN_TARGET,
                TransactGate.check(remote(ShizukuProtocol.APPROVAL_AUTHORITY), true, true,
                        limiter, HAIL, 0L));
        assertEquals(
                TransactGate.Refusal.OWN_TARGET,
                TransactGate.check(remote("android.content.IContentProvider"), true, true,
                        limiter, HAIL, 1L));
        assertEquals(
                TransactGate.Refusal.OWN_TARGET,
                TransactGate.check(remote(ShizukuProtocol.DESCRIPTOR), true, true,
                        limiter, HAIL, 2L));
        assertEquals(
                TransactGate.Refusal.OWN_TARGET,
                TransactGate.check(new TransactGate.Target(PACKAGE_MANAGER, true), true, true,
                        limiter, HAIL, 3L));
    }

    @Test
    public void missingTargetIsRefused() {
        assertEquals(
                TransactGate.Refusal.NO_TARGET,
                TransactGate.check(null, true, true, limiter(), HAIL, 0L));
    }

    @Test
    public void aTargetWithoutADescriptorIsStillAllowed() {
        assertEquals(
                TransactGate.Refusal.NONE,
                TransactGate.check(remote(null), true, true, limiter(), HAIL, 0L));
    }

    @Test
    public void rateLimitTripsAtTheLimit() {
        CommandRateLimiter limiter = limiter();
        for (int i = 0; i < TransactGate.MAX_PER_MINUTE; i++) {
            assertEquals("call " + i, TransactGate.Refusal.NONE,
                    TransactGate.check(remote(PACKAGE_MANAGER), true, true, limiter, HAIL,
                            i * 100L));
        }
        assertEquals(
                TransactGate.Refusal.RATE_LIMIT,
                TransactGate.check(remote(PACKAGE_MANAGER), true, true, limiter, HAIL,
                        TransactGate.MAX_PER_MINUTE * 100L));
    }

    @Test
    public void rateLimitLetsTheAppBackInAfterAMinute() {
        CommandRateLimiter limiter = limiter();
        for (int i = 0; i < TransactGate.MAX_PER_MINUTE; i++) {
            TransactGate.check(remote(PACKAGE_MANAGER), true, true, limiter, HAIL, i * 100L);
        }
        assertEquals(
                TransactGate.Refusal.RATE_LIMIT,
                TransactGate.check(remote(PACKAGE_MANAGER), true, true, limiter, HAIL, 20_000L));
        assertEquals(
                TransactGate.Refusal.NONE,
                TransactGate.check(remote(PACKAGE_MANAGER), true, true, limiter, HAIL, 80_100L));
    }

    @Test
    public void theRateLimitIsPerApp() {
        CommandRateLimiter limiter = limiter();
        for (int i = 0; i < TransactGate.MAX_PER_MINUTE; i++) {
            TransactGate.check(remote(PACKAGE_MANAGER), true, true, limiter, HAIL, i);
        }
        assertEquals(
                TransactGate.Refusal.RATE_LIMIT,
                TransactGate.check(remote(PACKAGE_MANAGER), true, true, limiter, HAIL, 500L));
        assertEquals(
                TransactGate.Refusal.NONE,
                TransactGate.check(remote(PACKAGE_MANAGER), true, true, limiter,
                        "com.example.other", 500L));
    }

    @Test
    public void theSwitchIsOnUnlessTheAppSaysOff() {
        assertTrue(TransactGate.enabledFrom(null));
        assertTrue(TransactGate.enabledFrom(""));
        assertTrue(TransactGate.enabledFrom("1"));
        assertFalse(TransactGate.enabledFrom("0"));
        assertFalse(TransactGate.enabledFrom("false"));
        assertFalse(TransactGate.enabledFrom(" 0 "));
    }

    @Test
    public void theMessagesAreClear() {
        assertTrue(TransactGate.message(TransactGate.Refusal.RATE_LIMIT, HAIL).contains("200"));
        assertTrue(TransactGate.message(TransactGate.Refusal.RATE_LIMIT, HAIL)
                .contains("Try again in a minute"));
        assertTrue(TransactGate.message(TransactGate.Refusal.NOT_APPROVED, HAIL)
                .contains("not approved"));
        assertTrue(TransactGate.message(TransactGate.Refusal.DISABLED, HAIL)
                .contains("Allow apps to call system services"));
        assertTrue(TransactGate.message(TransactGate.Refusal.OWN_TARGET, HAIL)
                .contains("own provider"));
        assertTrue(TransactGate.message(TransactGate.Refusal.NO_TARGET, HAIL)
                .contains("no target"));
    }
}
