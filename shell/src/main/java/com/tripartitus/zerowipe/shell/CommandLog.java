package com.tripartitus.zerowipe.shell;

/** One line of the request log. It never goes into a notification. */
public final class CommandLog {

    private static final int MAX_STDERR = 200;

    private CommandLog() {
    }

    public static String requestLine(String time, String packageName, String command,
                                     boolean allowed, String reason) {
        String line = command == null ? "" : command.replace("\r", "").replace("\n", " ");
        return time + " REQ " + packageName + " "
                + (allowed ? "allowed" : "refused: " + reason)
                + " | " + line;
    }

    public static String exitLine(String time, String packageName, int code, String stderr) {
        return time + " EXIT " + packageName + " code=" + code
                + (stderr == null || stderr.isEmpty() ? "" : " err=" + tail(stderr, MAX_STDERR));
    }

    public static String refusalMessage(String reason) {
        return "Refused by ZeroWipe: " + reason + "\n";
    }

    public static String tail(String text, int max) {
        if (text == null) {
            return "";
        }
        String flat = text.replace("\r", "").trim();
        if (flat.length() <= max) {
            return flat;
        }
        return flat.substring(flat.length() - max);
    }
}
