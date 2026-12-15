package com.tripartitus.zerowipe.shell;

import android.os.Looper;
import android.os.Process;

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.io.RandomAccessFile;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** Runs with app_process as uid 2000. */
public final class ServerMain {

    private static RandomAccessFile lockRaf;
    private static FileLock lock;
    private static ShizukuServer server;

    private ServerMain() {
    }

    public static void main(String[] args) {
        ServerLog.init();
        if (Process.myUid() != 2000) {
            ServerLog.e("refusing to start: uid is " + Process.myUid() + ", not 2000");
            return;
        }
        Set<String> clientPackages = new LinkedHashSet<>();
        for (String arg : args) {
            if (arg.startsWith("--clients=")) {
                for (String item : arg.substring("--clients=".length()).split(",")) {
                    String clean = item.trim();
                    if (!clean.isEmpty()) {
                        clientPackages.add(clean);
                    }
                }
            } else if (arg.startsWith("--test-client=")) {
                String clean = arg.substring("--test-client=".length()).trim();
                if (!clean.isEmpty()) {
                    clientPackages.add(clean);
                }
            }
        }
        File dir = new File(ShizukuProtocol.WORK_DIR);
        if (!dir.exists() && !dir.mkdirs()) {
            ServerLog.e("cannot create " + ShizukuProtocol.WORK_DIR);
            return;
        }
        try {
            lockRaf = new RandomAccessFile(ShizukuProtocol.LOCK_FILE, "rw");
            FileChannel channel = lockRaf.getChannel();
            lock = channel.tryLock();
            if (lock == null) {
                ServerLog.w("another server is already running");
                return;
            }
        } catch (Throwable e) {
            ServerLog.e("cannot take lock: " + e);
            return;
        }

        writeFile(ShizukuProtocol.PID_FILE, String.valueOf(Process.myPid()));
        writeFile(ShizukuProtocol.STATE_FILE,
                "running pid=" + Process.myPid() + " version=" + ShizukuProtocol.SERVER_VERSION);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                writeFile(ShizukuProtocol.STATE_FILE, "stopped");
                //noinspection ResultOfMethodCallIgnored
                new File(ShizukuProtocol.PID_FILE).delete();
            } catch (Throwable ignored) {
            }
            try {
                if (lock != null) {
                    lock.release();
                }
            } catch (Throwable ignored) {
            }
            try {
                if (lockRaf != null) {
                    lockRaf.close();
                }
            } catch (Throwable ignored) {
            }
        }, "zerowipe-shutdown"));

        Looper.prepareMainLooper();
        server = new ShizukuServer();
        ServerLog.i("server started pid=" + Process.myPid()
                + " version=" + ShizukuProtocol.SERVER_VERSION
                + " phase=1"
                + " clients=" + clientPackages);

        final List<String> sendTo = new ArrayList<>(clientPackages);
        final ShizukuServer serverInstance = server;
        Thread sender = new Thread(() -> {
            while (true) {
                for (String packageName : sendTo) {
                    ProviderBinderSender.send(packageName, serverInstance, 0);
                }
                try {
                    Thread.sleep(10_000L);
                } catch (InterruptedException e) {
                    return;
                }
            }
        }, "zerowipe-binder-sender");
        sender.setDaemon(true);
        sender.start();

        Looper.loop();
    }

    private static void writeFile(String path, String text) {
        try (PrintWriter out = new PrintWriter(new FileWriter(path, false))) {
            out.println(text);
        } catch (Throwable e) {
            ServerLog.w("write " + path + " failed: " + e);
        }
    }
}
