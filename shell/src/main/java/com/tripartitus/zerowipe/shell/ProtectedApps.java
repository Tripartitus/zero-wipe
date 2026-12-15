package com.tripartitus.zerowipe.shell;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Apps that a client may not uninstall, disable or suspend.
 * This follows the app's own protection list (AppRules in the app module).
 */
public final class ProtectedApps {

    private static final List<String> PARTS = Collections.unmodifiableList(Arrays.asList(
            "launcher",
            "settings",
            "systemui",
            "gms",
            "vending",
            "telecom",
            "phone",
            "mms",
            "packageinstaller",
            "permissioncontroller"));

    private static final Set<String> EXACT = Collections.unmodifiableSet(
            new LinkedHashSet<>(Arrays.asList(
                    "android",
                    "com.android.shell",
                    "com.android.providers.settings",
                    "com.android.providers.contacts",
                    "com.android.providers.telephony",
                    "com.android.providers.media",
                    "com.android.keychain",
                    "com.android.certinstaller",
                    "com.android.bluetooth",
                    "com.android.nfc",
                    "com.google.android.dialer",
                    "com.google.android.apps.messaging",
                    "com.google.android.gsf",
                    "com.google.android.ext.services",
                    "com.tripartitus.zerowipe")));

    private ProtectedApps() {
    }

    public static boolean isProtected(String packageName) {
        if (packageName == null || packageName.isEmpty()) {
            return false;
        }
        String lower = packageName.toLowerCase(Locale.US);
        if (EXACT.contains(lower)) {
            return true;
        }
        for (String part : PARTS) {
            if (lower.contains(part)) {
                return true;
            }
        }
        return false;
    }

    /** Returns the first protected package in a command, or null. */
    public static String firstProtected(Iterable<String> tokens) {
        for (String token : tokens) {
            String clean = token.replaceAll("^[\"']|[\"']$", "");
            if (isProtected(clean)) {
                return clean;
            }
        }
        return null;
    }

    public static Set<String> exact() {
        return EXACT;
    }

    public static List<String> parts() {
        return PARTS;
    }
}
