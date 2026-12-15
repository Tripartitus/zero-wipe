package com.tripartitus.zerowipe.shell;

import java.io.BufferedReader;
import java.io.IOException;

/**
 * Reads the client's stdin one line at a time and writes only allowed lines to
 * the shell. A refused line never reaches the shell. The caller stops the
 * process and writes the reason to stderr.
 */
public final class StdinPolicy {

    public interface Sink {
        void write(String line) throws IOException;

        void refuse(String line, String reason) throws IOException;
    }

    public static final class Result {
        public final boolean refused;
        public final String line;
        public final String reason;
        public final int allowedLines;

        Result(boolean refused, String line, String reason, int allowedLines) {
            this.refused = refused;
            this.line = line;
            this.reason = reason;
            this.allowedLines = allowedLines;
        }
    }

    private StdinPolicy() {
    }

    public static Result pump(BufferedReader reader, Sink sink) throws IOException {
        int allowed = 0;
        String line;
        while ((line = reader.readLine()) != null) {
            CommandPolicy.Decision decision = CommandPolicy.checkLine(line);
            if (!decision.allowed) {
                sink.refuse(line, decision.reason);
                return new Result(true, line, decision.reason, allowed);
            }
            sink.write(line);
            allowed++;
        }
        return new Result(false, "", "", allowed);
    }
}
