package com.tripartitus.zerowipe.shell;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.os.Parcel;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

@RunWith(RobolectricTestRunner.class)
public class TransactRoundTripTest {

    private static final class TestTarget implements TransactRunner.Target {
        final String replyText;
        final RuntimeException failure;
        int seenCode = -1;
        int seenFlags = -1;
        String seenData;

        TestTarget(String replyText, RuntimeException failure) {
            this.replyText = replyText;
            this.failure = failure;
        }

        @Override
        public void transact(int code, Parcel data, Parcel reply, int flags) {
            seenCode = code;
            seenFlags = flags;
            if (data != null) {
                data.setDataPosition(0);
                seenData = data.readString();
            }
            if (failure != null) {
                throw failure;
            }
            if (reply != null) {
                reply.writeString(replyText);
            }
        }
    }

    @Test
    public void theReplyComesBackFromTheTarget() {
        TestTarget target = new TestTarget("pong", null);
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeString("ping");
            TransactRunner.Result result = TransactRunner.run(target, data, reply, 42, 0);

            assertNull(result.error, result.error);
            assertTrue(result.ok);
            assertEquals(42, target.seenCode);
            assertEquals(0, target.seenFlags);
            assertEquals("ping", target.seenData);
            assertEquals(reply.dataSize(), result.replyBytes);
            assertTrue(result.replyBytes > 0);

            reply.setDataPosition(0);
            assertEquals("pong", reply.readString());
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    @Test
    public void theFlagsGoToTheTarget() {
        TestTarget target = new TestTarget("ok", null);
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            TransactRunner.Result result = TransactRunner.run(target, data, reply, 7, 1);
            assertTrue(result.ok);
            assertEquals(1, target.seenFlags);
            assertEquals(7, target.seenCode);
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    @Test
    public void aTargetErrorIsReportedWithNoSilentFailure() {
        TestTarget target = new TestTarget("", new IllegalStateException("denied by the service"));
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            TransactRunner.Result result = TransactRunner.run(target, data, reply, 3, 0);
            assertFalse(result.ok);
            assertTrue(result.error.contains("IllegalStateException"));
            assertTrue(result.error.contains("denied by the service"));
            assertEquals(0, result.replyBytes);
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    @Test
    public void aNullReplyIsSafe() {
        TestTarget target = new TestTarget("ignored", null);
        Parcel data = Parcel.obtain();
        try {
            TransactRunner.Result result = TransactRunner.run(target, data, null, 3, 0);
            assertTrue(result.ok);
            assertEquals(0, result.replyBytes);
        } finally {
            data.recycle();
        }
    }
}
