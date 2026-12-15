package com.tripartitus.zerowipe.shell;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import android.os.Binder;
import android.os.Parcel;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

/** A real Parcel round trip, with a local Binder as the target. */
@RunWith(RobolectricTestRunner.class)
public class TransactParcelTest {

    @Test
    public void theParcelReplyComesBackThroughTheTarget() throws Exception {
        Binder binder = new Binder() {
            @Override
            protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) {
                assertEquals(77, code);
                assertEquals(0, flags);
                String word = data.readString();
                if (reply != null) {
                    reply.writeString(word + "-pong");
                }
                return true;
            }
        };
        TransactRunner.Target target =
                (code, data, reply, flags) -> binder.transact(code, data, reply, flags);

        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeString("ping");
            TransactRunner.Result result = TransactRunner.run(target, data, reply, 77, 0);

            assertTrue(result.error, result.ok);
            assertEquals(result.replyBytes, reply.dataSize());
            assertTrue(result.replyBytes > 0);
            reply.setDataPosition(0);
            assertEquals("ping-pong", reply.readString());
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    @Test
    public void aThrowInsideTheTargetIsReported() {
        TransactRunner.Target target = (code, data, reply, flags) -> {
            throw new IllegalStateException("service refused");
        };
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            TransactRunner.Result result = TransactRunner.run(target, data, reply, 1, 0);
            assertTrue(result.error.contains("service refused"));
            assertEquals(0, result.replyBytes);
        } finally {
            data.recycle();
            reply.recycle();
        }
    }
}
