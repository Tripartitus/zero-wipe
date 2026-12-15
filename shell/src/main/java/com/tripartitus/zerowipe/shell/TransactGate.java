package com.tripartitus.zerowipe.shell;

/**
 * The checks for transactRemote. It uses no Android type, so the tests run on a
 * phone-free JVM. The server does the binder work around it.
 */
public final class TransactGate {

    /** The limit for one app in one minute. */
    public static final int MAX_PER_MINUTE = 200;

    /** The content provider binder of this app. */
    static final String PROVIDER_DESCRIPTOR = "android.content.IContentProvider";

    public enum Refusal {
        NONE,
        NOT_APPROVED,
        DISABLED,
        NO_TARGET,
        OWN_TARGET,
        RATE_LIMIT
    }

    /** What the server knows about the target binder. */
    public static final class Target {
        public final String descriptor;
        public final boolean local;

        public Target(String descriptor, boolean local) {
            this.descriptor = descriptor;
            this.local = local;
        }
    }

    private TransactGate() {
    }

    public static Refusal check(Target target, boolean approved, boolean enabled,
                                CommandRateLimiter limiter, String packageName, long nowMs) {
        if (!approved) {
            return Refusal.NOT_APPROVED;
        }
        if (!enabled) {
            return Refusal.DISABLED;
        }
        if (target == null) {
            return Refusal.NO_TARGET;
        }
        if (target.local || isOwnDescriptor(target.descriptor)) {
            return Refusal.OWN_TARGET;
        }
        if (limiter == null || !limiter.allow(packageName, nowMs)) {
            return Refusal.RATE_LIMIT;
        }
        return Refusal.NONE;
    }

    /**
     * True for this app's own binders: the shell server, the approval provider
     * and any content provider.
     */
    static boolean isOwnDescriptor(String descriptor) {
        if (descriptor == null) {
            return false;
        }
        return descriptor.equals(ShizukuProtocol.DESCRIPTOR)
                || descriptor.equals(ShizukuProtocol.APPROVAL_AUTHORITY)
                || descriptor.equals(PROVIDER_DESCRIPTOR)
                || descriptor.equals(ShizukuProtocol.SERVER_PACKAGE + ".shell");
    }

    /** The switch is on unless the app wrote a clear off. */
    public static boolean enabledFrom(String value) {
        if (value == null) {
            return true;
        }
        String clean = value.trim();
        return !clean.equals("0") && !clean.equalsIgnoreCase("false");
    }

    public static String message(Refusal refusal, String packageName) {
        switch (refusal) {
            case NOT_APPROVED:
                return "Permission Denial: transactRemote from package " + packageName
                        + " is not approved";
            case DISABLED:
                return "System service calls are off in ZeroWipe. "
                        + "Turn on \"Allow apps to call system services\" first.";
            case NO_TARGET:
                return "The system service call has no target binder.";
            case OWN_TARGET:
                return "ZeroWipe does not allow calls to its own provider or the shell server.";
            case RATE_LIMIT:
                return "Rate limit: " + MAX_PER_MINUTE
                        + " system service calls per minute for this app. Try again in a minute.";
            default:
                return "The system service call is allowed.";
        }
    }
}
