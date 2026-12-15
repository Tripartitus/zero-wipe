package com.tripartitus.zerowipe.shell;

/** The words on the in-app approval prompt. */
public final class PromptText {

    public static final String REASON =
            "wants to run commands as the Android shell user";

    private PromptText() {
    }

    public static String title(String appName) {
        return safeName(appName) + " wants shell access";
    }

    public static String body(String appName, String packageName, int uid) {
        return safeName(appName) + " " + REASON + ".\n\n"
                + "Package: " + packageName + "\n"
                + "UID: " + uid + "\n\n"
                + "An approved app can run commands as the Android shell user on this phone. "
                + "Allow it only if you trust this app.";
    }

    public static String allow() {
        return "Allow";
    }

    public static String deny() {
        return "Deny";
    }

    public static String denyForever() {
        return "Deny and stop asking";
    }

    public static String saved(String appName, boolean allowed) {
        return allowed
                ? safeName(appName) + " can use shell access."
                : safeName(appName) + " is denied.";
    }

    private static String safeName(String appName) {
        if (appName == null || appName.trim().isEmpty()) {
            return "This app";
        }
        return appName.trim();
    }
}
