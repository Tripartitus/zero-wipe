package com.tripartitus.zerowipe.shell;

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/** Writes a small local log. It never logs command output. */
public final class ServerLog {

    private static final long MAX_BYTES = 512 * 1024L;
    private static final Object LOCK = new Object();
    private static boolean ready;

    private ServerLog() {
    }

    public static void init() {
        synchronized (LOCK) {
            File dir = new File(ShizukuProtocol.WORK_DIR);
            if (!dir.exists()) {
                //noinspection ResultOfMethodCallIgnored
                dir.mkdirs();
            }
            ready = dir.isDirectory();
        }
    }

    public static void i(String message) {
        write("I", message);
    }

    public static void w(String message) {
        write("W", message);
    }

    public static void e(String message) {
        write("E", message);
    }

    /** The time stamp used in request log lines. */
    public static String now() {
        return new SimpleDateFormat("MM-dd HH:mm:ss", Locale.US).format(new Date());
    }

    private static void write(String level, String message) {
        String line = new SimpleDateFormat("MM-dd HH:mm:ss.SSS", Locale.US)
                .format(new Date()) + " " + level + " " + message;
        System.out.println(line);
        synchronized (LOCK) {
            if (!ready) {
                return;
            }
            try {
                File file = new File(ShizukuProtocol.LOG_FILE);
                if (file.exists() && file.length() > MAX_BYTES) {
                    File old = new File(ShizukuProtocol.LOG_FILE + ".1");
                    //noinspection ResultOfMethodCallIgnored
                    old.delete();
                    //noinspection ResultOfMethodCallIgnored
                    file.renameTo(old);
                }
                try (PrintWriter out = new PrintWriter(new FileWriter(file, true))) {
                    out.println(line);
                }
            } catch (Throwable ignored) {
                // Logging must never stop the server.
            }
        }
    }
}
