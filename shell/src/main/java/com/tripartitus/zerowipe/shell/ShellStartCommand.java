package com.tripartitus.zerowipe.shell;

/** Builds the two app_process start forms. */
public final class ShellStartCommand {

    private ShellStartCommand() {
    }

    public static String start(String dexPath, String sha256) {
        return start(dexPath, sha256, ShizukuProtocol.TEST_CLIENT_PACKAGE);
    }

    public static String start(String dexPath, String sha256, String clients) {
        String arguments = " --clients=" + safeClients(clients);
        return "mkdir -p " + ShizukuProtocol.WORK_DIR + "; "
                + "APK=$(pm path " + ShizukuProtocol.SERVER_PACKAGE
                + " | sed -n 's/^package://p' | head -n1); "
                + "SHA=$(sha256sum \"" + dexPath + "\" 2>/dev/null | cut -d' ' -f1); "
                + "if [ \"$SHA\" = \"" + safeHash(sha256) + "\" ]; then "
                + "/system/bin/cp \"" + dexPath + "\" " + ShizukuProtocol.SHELL_DEX + "; "
                + "chmod 700 " + ShizukuProtocol.SHELL_DEX + "; "
                + "nohup app_process -Djava.class.path=" + ShizukuProtocol.SHELL_DEX
                + " /system/bin --nice-name=" + ShizukuProtocol.SERVER_NICE_NAME
                + " " + ShizukuProtocol.SERVER_MAIN + arguments
                + " </dev/null >" + ShizukuProtocol.START_LOG + " 2>&1 & "
                + "echo STARTED:$!; "
                + "else echo HASH_MISMATCH; fi";
    }

    public static String fallback(String dexPath, String sha256) {
        return fallback(dexPath, sha256, ShizukuProtocol.TEST_CLIENT_PACKAGE);
    }

    public static String fallback(String dexPath, String sha256, String clients) {
        String arguments = " --clients=" + safeClients(clients);
        String expected = safeHash(sha256);
        return "mkdir -p " + ShizukuProtocol.WORK_DIR + "; "
                + "DEX=\"" + dexPath + "\"; EXPECT=\"" + expected + "\"; "
                + "SHA=$(sha256sum \"$DEX\" 2>/dev/null | cut -d' ' -f1); "
                + "if [ \"$SHA\" != \"$EXPECT\" ]; then echo FALLBACK_HASH_MISMATCH; else "
                + "/system/bin/setsid sh -c '/system/bin/cp \"$1\" " + ShizukuProtocol.SHELL_DEX
                + "; chmod 700 " + ShizukuProtocol.SHELL_DEX
                + "; exec app_process -Djava.class.path=" + ShizukuProtocol.SHELL_DEX
                + " /system/bin --nice-name=" + ShizukuProtocol.SERVER_NICE_NAME
                + " " + ShizukuProtocol.SERVER_MAIN + arguments
                + "' shell \"$DEX\""
                + " </dev/null >" + ShizukuProtocol.START_LOG + " 2>&1 & "
                + "echo FALLBACK_STARTED:$!; fi";
    }

    public static String statusCommand() {
        return "cat " + ShizukuProtocol.STATE_FILE + " 2>/dev/null";
    }

    public static String logCommand() {
        return "tail -n " + ShizukuProtocol.LOG_LINES + " "
                + ShizukuProtocol.LOG_FILE + " 2>/dev/null";
    }

    public static String clearLogCommand() {
        return "mkdir -p " + ShizukuProtocol.WORK_DIR + "; "
                + ": > " + ShizukuProtocol.LOG_FILE + "; "
                + ": > " + ShizukuProtocol.START_LOG + "; "
                + "echo LOG_CLEARED";
    }

    public static String startLogCommand() {
        return "tail -n 40 " + ShizukuProtocol.START_LOG + " 2>/dev/null";
    }

    public static String stopCommand() {
        return "PID=$(cat " + ShizukuProtocol.PID_FILE + " 2>/dev/null); "
                + "if [ -n \"$PID\" ] && grep -q " + ShizukuProtocol.SERVER_NICE_NAME
                + " /proc/$PID/cmdline 2>/dev/null; then "
                + "kill \"$PID\" && echo STOPPED:$PID; "
                + "elif [ -n \"$PID\" ]; then echo STALE_PID; "
                + "rm -f " + ShizukuProtocol.STATE_FILE + " " + ShizukuProtocol.PID_FILE + "; "
                + "else echo NOT_RUNNING; rm -f " + ShizukuProtocol.STATE_FILE + "; fi";
    }

    public static String processCommand() {
        return "ps -A | grep " + ShizukuProtocol.SERVER_NICE_NAME + " || true";
    }

    private static String safePackage(String packageName) {
        return packageName != null && packageName.matches("[A-Za-z0-9_.]+")
                ? packageName : ShizukuProtocol.TEST_CLIENT_PACKAGE;
    }

    private static String safeClients(String clients) {
        if (clients == null || !clients.matches("[A-Za-z0-9_.,]+")) {
            return safePackage(ShizukuProtocol.TEST_CLIENT_PACKAGE);
        }
        String clean = clients.replaceAll("^,+", "").replaceAll(",+$", "");
        return clean.isEmpty() ? safePackage(ShizukuProtocol.TEST_CLIENT_PACKAGE) : clean;
    }

    private static String safeHash(String hash) {
        return hash != null && hash.matches("[0-9a-fA-F]{64}") ? hash : "";
    }
}
