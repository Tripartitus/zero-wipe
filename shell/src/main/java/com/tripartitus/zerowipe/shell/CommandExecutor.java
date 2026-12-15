package com.tripartitus.zerowipe.shell;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Map;

/** Starts the real shell. The tests use a fake instead. */
public interface CommandExecutor {

    /** One running shell process. */
    interface Running {
        OutputStream stdin();

        InputStream stdout();

        InputStream stderr();

        int waitFor();

        void destroy();
    }

    Running start(String[] command, String[] environment, String directory) throws Exception;

    final class SystemExecutor implements CommandExecutor {

        @Override
        public Running start(String[] command, String[] environment, String directory)
                throws Exception {
            ProcessBuilder builder = new ProcessBuilder(command);
            if (directory != null && !directory.trim().isEmpty()) {
                File dir = new File(directory);
                if (dir.isDirectory()) {
                    builder.directory(dir);
                }
            }
            if (environment != null) {
                Map<String, String> env = builder.environment();
                for (String entry : environment) {
                    if (entry == null) {
                        continue;
                    }
                    int eq = entry.indexOf('=');
                    if (eq <= 0) {
                        continue;
                    }
                    env.put(entry.substring(0, eq), entry.substring(eq + 1));
                }
            }
            Process process = builder.start();
            return new Running() {
                @Override
                public OutputStream stdin() {
                    return new BufferedOutputStream(process.getOutputStream());
                }

                @Override
                public InputStream stdout() {
                    return new BufferedInputStream(process.getInputStream());
                }

                @Override
                public InputStream stderr() {
                    return new BufferedInputStream(process.getErrorStream());
                }

                @Override
                public int waitFor() {
                    try {
                        return process.waitFor();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return 1;
                    }
                }

                @Override
                public void destroy() {
                    try {
                        process.destroy();
                    } catch (Throwable ignored) {
                        // Already gone.
                    }
                }
            };
        }
    }
}
