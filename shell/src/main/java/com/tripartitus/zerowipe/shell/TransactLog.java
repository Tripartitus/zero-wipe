package com.tripartitus.zerowipe.shell;

/**
 * One log line for transactRemote. It never holds parcel contents, only the
 * descriptor, the code, the flags and the reply size.
 */
public final class TransactLog {

    private static final int MAX_DESCRIPTOR = 120;
    private static final int MAX_PACKAGE = 80;
    private static final int MAX_ERROR = 160;

    private TransactLog() {
    }

    public static String line(String packageName, String descriptor, int code, int flags,
                              int replyBytes, String error) {
        StringBuilder out = new StringBuilder("TRANSACT caller=");
        out.append(safe(packageName, MAX_PACKAGE));
        out.append(" target=");
        out.append(descriptor == null || descriptor.isEmpty()
                ? "unknown" : safe(descriptor, MAX_DESCRIPTOR));
        out.append(" code=").append(code);
        out.append(" flags=").append(flags);
        out.append(" reply=").append(replyBytes).append('B');
        out.append(error == null ? " ok" : " error=" + safe(error, MAX_ERROR));
        return out.toString();
    }

    static String safe(String text, int max) {
        if (text == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(text.length());
        for (int i = 0; i < text.length() && out.length() < max; i++) {
            char c = text.charAt(i);
            out.append(c < 0x20 || c == 0x7f ? ' ' : c);
        }
        return out.toString();
    }
}
