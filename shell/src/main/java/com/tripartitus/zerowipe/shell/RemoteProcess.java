package com.tripartitus.zerowipe.shell;

import android.os.ParcelFileDescriptor;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

import moe.shizuku.server.IRemoteProcess;

/**
 * One real shell process with a filtered stdin.
 *
 * The client writes its commands to a pipe. A thread reads that pipe line by
 * line, asks {@link CommandPolicy} about every line, and writes only allowed
 * lines to the shell. A refused line stops the process: the exit code is 126
 * and the reason goes to stderr. The command text never runs.
 */
public final class RemoteProcess extends IRemoteProcess.Stub {

    private final String packageName;
    private final CommandExecutor.Running running;
    private final RemoteProcessState state = new RemoteProcessState();

    private final ParcelFileDescriptor clientStdin;
    private final ParcelFileDescriptor serverStdin;
    private final ParcelFileDescriptor clientStdout;
    private final ParcelFileDescriptor serverStdout;
    private final ParcelFileDescriptor clientStderr;
    private final ParcelFileDescriptor serverStderr;

    private final StringBuilder stderrTail = new StringBuilder();

    private RemoteProcess(String packageName, CommandExecutor.Running running,
                         ParcelFileDescriptor clientStdin, ParcelFileDescriptor serverStdin,
                         ParcelFileDescriptor clientStdout, ParcelFileDescriptor serverStdout,
                         ParcelFileDescriptor clientStderr, ParcelFileDescriptor serverStderr) {
        this.packageName = packageName;
        this.running = running;
        this.clientStdin = clientStdin;
        this.serverStdin = serverStdin;
        this.clientStdout = clientStdout;
        this.serverStdout = serverStdout;
        this.clientStderr = clientStderr;
        this.serverStderr = serverStderr;
        start();
    }

    public static RemoteProcess start(String packageName, String[] command, String[] environment,
                                      String directory, CommandExecutor executor)
            throws IOException {
        ParcelFileDescriptor[] in = ParcelFileDescriptor.createPipe();
        ParcelFileDescriptor[] out = ParcelFileDescriptor.createPipe();
        ParcelFileDescriptor[] err = ParcelFileDescriptor.createPipe();
        CommandExecutor.Running running;
        try {
            running = executor.start(command, environment, directory);
        } catch (Exception e) {
            closeQuietly(in[0]);
            closeQuietly(in[1]);
            closeQuietly(out[0]);
            closeQuietly(out[1]);
            closeQuietly(err[0]);
            closeQuietly(err[1]);
            throw new IOException("Could not start sh: " + e.getMessage(), e);
        }
        return new RemoteProcess(packageName, running,
                in[1], in[0], out[0], out[1], err[0], err[1]);
    }

    private void start() {
        Thread filter = new Thread(this::filterStdin, "zerowipe-stdin");
        filter.setDaemon(true);
        filter.start();

        Thread copyOut = new Thread(() -> copy(running.stdout(), serverStdout, false), "zerowipe-out");
        copyOut.setDaemon(true);
        copyOut.start();

        Thread copyErr = new Thread(() -> copy(running.stderr(), serverStderr, true), "zerowipe-err");
        copyErr.setDaemon(true);
        copyErr.start();

        Thread waiter = new Thread(this::waitForExit, "zerowipe-wait");
        waiter.setDaemon(true);
        waiter.start();
    }

    private void filterStdin() {
        OutputStream shellIn = running.stdin();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new ParcelFileDescriptor.AutoCloseInputStream(serverStdin),
                StandardCharsets.UTF_8))) {
            StdinPolicy.pump(reader, new StdinPolicy.Sink() {
                @Override
                public void write(String line) throws IOException {
                    shellIn.write((line + "\n").getBytes(StandardCharsets.UTF_8));
                    shellIn.flush();
                    ServerLog.i(CommandLog.requestLine(
                            ServerLog.now(), packageName, line, true, ""));
                }

                @Override
                public void refuse(String line, String reason) throws IOException {
                    ServerLog.w(CommandLog.requestLine(
                            ServerLog.now(), packageName, line, false, reason));
                    state.markRefused(reason);
                    running.destroy();
                    writeRefusal(reason);
                }
            });
        } catch (Throwable e) {
            ServerLog.w("stdin filter stopped: " + e);
        } finally {
            closeQuietly(shellIn);
        }
    }

    private void writeRefusal(String reason) {
        try (OutputStream out = new ParcelFileDescriptor.AutoCloseOutputStream(serverStderr)) {
            out.write(CommandLog.refusalMessage(reason).getBytes(StandardCharsets.UTF_8));
            out.flush();
        } catch (Throwable ignored) {
            // The client may be gone already.
        }
    }

    private void copy(InputStream source, ParcelFileDescriptor target, boolean keepTail) {
        OutputStream out = null;
        try {
            out = new ParcelFileDescriptor.AutoCloseOutputStream(target);
            byte[] buffer = new byte[4096];
            int read;
            while ((read = source.read(buffer)) >= 0) {
                out.write(buffer, 0, read);
                out.flush();
                if (keepTail) {
                    appendTail(new String(buffer, 0, read, StandardCharsets.UTF_8));
                }
            }
        } catch (Throwable ignored) {
            // A closed pipe is normal when the client leaves.
        } finally {
            if (out != null) {
                try {
                    out.close();
                } catch (Throwable ignored) {
                    // Already closed.
                }
            }
        }
    }

    private synchronized void appendTail(String text) {
        stderrTail.append(text);
        if (stderrTail.length() > 8192) {
            stderrTail.delete(0, stderrTail.length() - 4096);
        }
    }

    private void waitForExit() {
        int code;
        try {
            code = running.waitFor();
        } catch (Throwable e) {
            code = 1;
        }
        state.markExited(code);
        String tail;
        synchronized (this) {
            tail = stderrTail.toString();
        }
        ServerLog.i(CommandLog.exitLine(ServerLog.now(), packageName, state.exitValue(), tail));
        closeQuietly(serverStdout);
        closeQuietly(serverStderr);
    }

    @Override
    public ParcelFileDescriptor getOutputStream() {
        return clientStdin;
    }

    @Override
    public ParcelFileDescriptor getInputStream() {
        return clientStdout;
    }

    @Override
    public ParcelFileDescriptor getErrorStream() {
        return clientStderr;
    }

    @Override
    public int waitFor() {
        return state.waitFor();
    }

    @Override
    public int exitValue() {
        return state.exitValue();
    }

    @Override
    public void destroy() {
        running.destroy();
        state.markDestroyed();
        closeQuietly(clientStdin);
        closeQuietly(serverStdin);
        closeQuietly(serverStdout);
        closeQuietly(serverStderr);
    }

    @Override
    public boolean alive() {
        return state.alive();
    }

    @Override
    public boolean waitForTimeout(long timeout, String unit) {
        long millis;
        try {
            millis = TimeUnit.valueOf(unit).toMillis(timeout);
        } catch (Throwable e) {
            millis = timeout;
        }
        return state.waitFor(millis);
    }

    private static void closeQuietly(ParcelFileDescriptor descriptor) {
        if (descriptor == null) {
            return;
        }
        try {
            descriptor.close();
        } catch (Throwable ignored) {
            // Already closed.
        }
    }

    private static void closeQuietly(OutputStream stream) {
        if (stream == null) {
            return;
        }
        try {
            stream.close();
        } catch (Throwable ignored) {
            // Already closed.
        }
    }
}
