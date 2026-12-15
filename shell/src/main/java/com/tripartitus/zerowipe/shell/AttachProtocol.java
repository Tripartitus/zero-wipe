package com.tripartitus.zerowipe.shell;

import android.os.Bundle;
import android.os.IBinder;
import android.os.Parcel;

import java.io.BufferedReader;
import java.io.FileReader;

import moe.shizuku.server.IShizukuApplication;

/** Reads the three attach forms and builds the reply Bundle. */
public final class AttachProtocol {

    private AttachProtocol() {
    }

    public static final class AttachRequest {
        public final IShizukuApplication application;
        public final Bundle args;

        public AttachRequest(IShizukuApplication application, Bundle args) {
            this.application = application;
            this.args = args;
        }
    }

    public static AttachRequest readV13(Parcel data) {
        data.enforceInterface(ShizukuProtocol.DESCRIPTOR);
        IBinder binder = data.readStrongBinder();
        int hasBundle = data.readInt();
        Bundle args = hasBundle != 0 ? Bundle.CREATOR.createFromParcel(data) : null;
        return new AttachRequest(IShizukuApplication.Stub.asInterface(binder), args);
    }

    public static AttachRequest readLegacy(Parcel data) {
        data.enforceInterface(ShizukuProtocol.DESCRIPTOR);
        IBinder binder = data.readStrongBinder();
        String packageName = data.readString();
        Bundle args = new Bundle();
        args.putString(ShizukuProtocol.KEY_PACKAGE, packageName);
        args.putInt(ShizukuProtocol.KEY_API_VERSION, -1);
        return new AttachRequest(IShizukuApplication.Stub.asInterface(binder), args);
    }

    public static void writeV13(Parcel data, IBinder application, Bundle args) {
        data.writeInterfaceToken(ShizukuProtocol.DESCRIPTOR);
        data.writeStrongBinder(application);
        if (args == null) {
            data.writeInt(0);
        } else {
            data.writeInt(1);
            args.writeToParcel(data, 0);
        }
    }

    public static void writeLegacy(Parcel data, IBinder application, String packageName) {
        data.writeInterfaceToken(ShizukuProtocol.DESCRIPTOR);
        data.writeStrongBinder(application);
        data.writeString(packageName);
    }

    public static String packageName(Bundle args) {
        return args == null ? null : args.getString(ShizukuProtocol.KEY_PACKAGE);
    }

    public static int apiVersion(Bundle args) {
        return args == null ? -1 : args.getInt(ShizukuProtocol.KEY_API_VERSION, -1);
    }

    public static Bundle buildReply(boolean granted) {
        Bundle reply = new Bundle();
        reply.putInt(ShizukuProtocol.KEY_REPLY_UID, android.os.Process.myUid());
        reply.putInt(ShizukuProtocol.KEY_REPLY_VERSION, ShizukuProtocol.SERVER_VERSION);
        reply.putInt(ShizukuProtocol.KEY_REPLY_PATCH, ShizukuProtocol.SERVER_PATCH_VERSION);
        reply.putString(ShizukuProtocol.KEY_REPLY_SECONTEXT, selinuxContext());
        reply.putBoolean(ShizukuProtocol.KEY_REPLY_GRANTED, granted);
        reply.putBoolean(ShizukuProtocol.KEY_REPLY_RATIONALE, false);
        return reply;
    }

    public static String selinuxContext() {
        try (BufferedReader reader = new BufferedReader(
                new FileReader("/proc/self/attr/current"))) {
            String line = reader.readLine();
            if (line != null && !line.trim().isEmpty()) {
                return line.trim();
            }
        } catch (Throwable ignored) {
            // Fall through to the normal shell context.
        }
        return "u:r:shell:s0";
    }
}
