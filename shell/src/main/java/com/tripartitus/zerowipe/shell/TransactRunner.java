package com.tripartitus.zerowipe.shell;

import android.os.Parcel;

/**
 * Calls one target binder and reports what happened. The reply size is read
 * after the call; the parcel contents are never copied into the log.
 */
public final class TransactRunner {

    public interface Target {
        void transact(int code, Parcel data, Parcel reply, int flags) throws Exception;
    }

    public static final class Result {
        public final boolean ok;
        public final int replyBytes;
        public final String error;

        Result(boolean ok, int replyBytes, String error) {
            this.ok = ok;
            this.replyBytes = replyBytes;
            this.error = error;
        }
    }

    private TransactRunner() {
    }

    public static Result run(Target target, Parcel data, Parcel reply, int code, int flags) {
        try {
            target.transact(code, data, reply, flags);
            return new Result(true, sizeOf(reply), null);
        } catch (Throwable e) {
            String message = e.getClass().getSimpleName();
            if (e.getMessage() != null && !e.getMessage().isEmpty()) {
                message = message + ": " + e.getMessage();
            }
            return new Result(false, sizeOf(reply), message);
        }
    }

    private static int sizeOf(Parcel parcel) {
        if (parcel == null) {
            return 0;
        }
        try {
            return parcel.dataSize();
        } catch (Throwable e) {
            return 0;
        }
    }
}
