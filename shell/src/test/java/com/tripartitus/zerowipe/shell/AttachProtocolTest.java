package com.tripartitus.zerowipe.shell;

import android.os.Bundle;
import android.os.Parcel;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class AttachProtocolTest {

    @Test
    public void v13RequestRoundTrip() {
        Parcel data = Parcel.obtain();
        try {
            Bundle args = new Bundle();
            args.putString(ShizukuProtocol.KEY_PACKAGE, ShizukuProtocol.TEST_CLIENT_PACKAGE);
            args.putInt(ShizukuProtocol.KEY_API_VERSION, 13);
            AttachProtocol.writeV13(data, null, args);
            data.setDataPosition(0);

            AttachProtocol.AttachRequest request = AttachProtocol.readV13(data);
            assertNull(request.application);
            assertEquals(ShizukuProtocol.TEST_CLIENT_PACKAGE,
                    AttachProtocol.packageName(request.args));
            assertEquals(13, AttachProtocol.apiVersion(request.args));
        } finally {
            data.recycle();
        }
    }

    @Test
    public void v13RequestWithoutBundle() {
        Parcel data = Parcel.obtain();
        try {
            AttachProtocol.writeV13(data, null, null);
            data.setDataPosition(0);
            AttachProtocol.AttachRequest request = AttachProtocol.readV13(data);
            assertNull(request.args);
            assertEquals(-1, AttachProtocol.apiVersion(request.args));
        } finally {
            data.recycle();
        }
    }

    @Test
    public void legacyRequestRoundTrip() {
        Parcel data = Parcel.obtain();
        try {
            AttachProtocol.writeLegacy(data, null, "com.example.legacy");
            data.setDataPosition(0);
            AttachProtocol.AttachRequest request = AttachProtocol.readLegacy(data);
            assertEquals("com.example.legacy", AttachProtocol.packageName(request.args));
            assertEquals(-1, AttachProtocol.apiVersion(request.args));
        } finally {
            data.recycle();
        }
    }

    @Test
    public void replyHasAllDesignedKeys() {
        Bundle granted = AttachProtocol.buildReply(true);
        assertEquals(android.os.Process.myUid(),
                granted.getInt(ShizukuProtocol.KEY_REPLY_UID));
        assertEquals(12, granted.getInt(ShizukuProtocol.KEY_REPLY_VERSION));
        assertEquals(0, granted.getInt(ShizukuProtocol.KEY_REPLY_PATCH));
        assertTrue(granted.containsKey(ShizukuProtocol.KEY_REPLY_SECONTEXT));
        assertTrue(granted.getBoolean(ShizukuProtocol.KEY_REPLY_GRANTED));
        assertFalse(granted.getBoolean(ShizukuProtocol.KEY_REPLY_RATIONALE));

        Bundle refused = AttachProtocol.buildReply(false);
        assertFalse(refused.getBoolean(ShizukuProtocol.KEY_REPLY_GRANTED));
    }
}
