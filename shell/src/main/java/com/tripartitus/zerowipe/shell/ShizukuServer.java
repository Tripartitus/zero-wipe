package com.tripartitus.zerowipe.shell;

import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Binder;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Parcel;
import android.os.Process;
import android.os.RemoteException;
import android.os.SystemClock;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import moe.shizuku.server.IRemoteProcess;
import moe.shizuku.server.IShizukuApplication;
import moe.shizuku.server.IShizukuService;
import moe.shizuku.server.IShizukuServiceConnection;

/**
 * The phase 1 server. It attaches clients, answers version 12 and uid 2000,
 * asks ZeroWipe for an answer when a client asks for permission, and runs one
 * real shell with a filtered stdin.
 */
public final class ShizukuServer extends IShizukuService.Stub {

    private static final long APPROVAL_WAIT_MS = 180_000L;

    private static final class ClientRecord {
        final int uid;
        final int pid;
        final String packageName;
        final IShizukuApplication application;

        ClientRecord(int uid, int pid, String packageName, IShizukuApplication application) {
            this.uid = uid;
            this.pid = pid;
            this.packageName = packageName;
            this.application = application;
        }
    }

    private final Map<String, ClientRecord> clients = new ConcurrentHashMap<>();
    private final CommandRateLimiter transactLimiter =
            new CommandRateLimiter(TransactGate.MAX_PER_MINUTE, 60_000L);

    public ShizukuServer() {
    }

    private static String key(int uid, int pid) {
        return uid + ":" + pid;
    }

    private ClientRecord findCaller() {
        return clients.get(key(Binder.getCallingUid(), Binder.getCallingPid()));
    }

    private ClientRecord requireClient(String func) {
        ClientRecord record = findCaller();
        if (record == null) {
            throw new SecurityException("Permission Denial: " + func
                    + " from pid=" + Binder.getCallingPid()
                    + " is not an attached client");
        }
        return record;
    }

    private ClientRecord requireAllowed(String func) {
        ClientRecord record = requireClient(func);
        if (!ApprovalClient.isAllowed(record.packageName, record.uid)) {
            throw new SecurityException("Permission Denial: " + func
                    + " from package " + record.packageName
                    + " requires permission");
        }
        return record;
    }

    @Override
    public void attachApplication(IShizukuApplication application, Bundle args) {
        if (application == null || args == null) {
            return;
        }
        String packageName = AttachProtocol.packageName(args);
        if (packageName == null || packageName.isEmpty()) {
            throw new SecurityException("attachApplication has no package name");
        }
        int uid = Binder.getCallingUid();
        int pid = Binder.getCallingPid();
        if (!PackageUidVerifier.belongsToUid(uid, packageName)) {
            ServerLog.w("attach rejected: " + packageName + " does not belong to uid " + uid);
            throw new SecurityException("Request package " + packageName
                    + " does not belong to uid " + uid);
        }
        final String key = key(uid, pid);
        final ClientRecord record = new ClientRecord(uid, pid, packageName, application);
        clients.put(key, record);
        try {
            application.asBinder().linkToDeath(() -> clients.remove(key, record), 0);
        } catch (RemoteException ignored) {
            // A dead binder is removed on the next attach.
        }
        boolean granted = ApprovalClient.isAllowed(packageName, uid);
        Bundle reply = AttachProtocol.buildReply(granted);
        try {
            application.bindApplication(reply);
        } catch (Throwable e) {
            ServerLog.w("bindApplication failed: " + e);
        }
        ServerLog.i("attach package=" + packageName + " uid=" + uid + " pid=" + pid
                + " api=" + AttachProtocol.apiVersion(args)
                + " granted=" + granted);
    }

    @Override
    public boolean onTransact(int code, Parcel data, Parcel reply, int flags)
            throws RemoteException {
        if (code == ShizukuProtocol.TRANSACTION_TRANSACT_REMOTE) {
            data.enforceInterface(ShizukuProtocol.DESCRIPTOR);
            ClientRecord record = requireClient("transactRemote");
            IBinder target = data.readStrongBinder();
            int targetCode = data.readInt();
            // This server reports version 12, so the client sends the pre-13
            // form: no flags in the parcel, and the transaction flags carry
            // the original ones (FLAG_ONEWAY is the only bit that matters).
            int targetFlags = flags;
            callTarget(record, target, targetCode, data, reply, targetFlags);
            return true;
        }
        if (code == ShizukuProtocol.TRANSACTION_ATTACH_V13) {
            try {
                AttachProtocol.AttachRequest request = AttachProtocol.readV13(data);
                attachApplication(request.application, request.args);
                reply.writeNoException();
            } catch (Exception e) {
                reply.writeException(e);
            }
            return true;
        }
        if (code == ShizukuProtocol.TRANSACTION_ATTACH_LEGACY) {
            try {
                AttachProtocol.AttachRequest request = AttachProtocol.readLegacy(data);
                attachApplication(request.application, request.args);
                reply.writeNoException();
            } catch (Exception e) {
                reply.writeException(e);
            }
            return true;
        }
        return super.onTransact(code, data, reply, flags);
    }

    @Override
    public int getVersion() {
        requireClient("getVersion");
        return ShizukuProtocol.SERVER_VERSION;
    }

    @Override
    public int getUid() {
        requireClient("getUid");
        return Process.myUid();
    }

    @Override
    public int checkPermission(String permission) {
        requireAllowed("checkPermission");
        if (permission == null || permission.isEmpty()) {
            return PackageManager.PERMISSION_DENIED;
        }
        String out = run("pm", "check-permission", permission, "com.android.shell");
        String lower = out.toLowerCase(Locale.ROOT);
        boolean granted = lower.contains("granted") && !lower.contains("not granted")
                && !lower.contains("denied");
        return granted ? PackageManager.PERMISSION_GRANTED : PackageManager.PERMISSION_DENIED;
    }

    @Override
    public boolean checkSelfPermission() {
        ClientRecord record = requireClient("checkSelfPermission");
        boolean allowed = ApprovalClient.isAllowed(record.packageName, record.uid);
        ServerLog.i("checkSelfPermission " + record.packageName + " = " + allowed);
        return allowed;
    }

    @Override
    public void requestPermission(int requestCode) {
        ClientRecord record = requireClient("requestPermission");
        ApprovalRecords.Decision decision =
                ApprovalClient.decisionFor(record.packageName, record.uid);
        if (decision == ApprovalRecords.Decision.ALLOW) {
            dispatch(record, requestCode, true);
            return;
        }
        if (decision == ApprovalRecords.Decision.DENY_FOREVER) {
            ServerLog.i("requestPermission " + record.packageName + " is denied forever");
            dispatch(record, requestCode, false);
            return;
        }
        showPrompt(record);
        watchForAnswer(record, requestCode);
    }

    private void showPrompt(ClientRecord record) {
        try {
            new ProcessBuilder("/system/bin/am", "start", "--activity-single-top",
                    "-n", ShizukuProtocol.APPROVAL_ACTIVITY,
                    "--es", ShizukuProtocol.EXTRA_APPROVAL_PACKAGE, record.packageName,
                    "--ei", ShizukuProtocol.EXTRA_APPROVAL_UID, String.valueOf(record.uid))
                    .redirectErrorStream(true)
                    .start()
                    .waitFor();
            ServerLog.i("prompt opened for " + record.packageName);
        } catch (Throwable e) {
            ServerLog.w("prompt failed for " + record.packageName + ": " + e);
        }
    }

    private void watchForAnswer(ClientRecord record, int requestCode) {
        final long start = System.currentTimeMillis();
        Thread watcher = new Thread(() -> {
            while (System.currentTimeMillis() - start < APPROVAL_WAIT_MS) {
                try {
                    Thread.sleep(500L);
                } catch (InterruptedException e) {
                    return;
                }
                ApprovalRecords.Entry entry = ApprovalRecords.find(
                        ApprovalClient.read(true), record.packageName);
                if (entry != null && entry.uid == record.uid && entry.decidedAt >= start) {
                    boolean allowed = entry.decision == ApprovalRecords.Decision.ALLOW;
                    ServerLog.i("answer " + record.packageName + " = " + entry.decision.name());
                    dispatch(record, requestCode, allowed);
                    return;
                }
                IBinder binder = record.application.asBinder();
                if (binder != null && !binder.isBinderAlive()) {
                    ServerLog.i("requestPermission caller left: " + record.packageName);
                    return;
                }
            }
            ServerLog.i("requestPermission timed out for " + record.packageName);
        }, "zerowipe-approval");
        watcher.setDaemon(true);
        watcher.start();
    }

    private void dispatch(ClientRecord record, int requestCode, boolean allowed) {
        try {
            if (record.application != null) {
                Bundle result = new Bundle();
                result.putBoolean(ShizukuProtocol.KEY_PERMISSION_REPLY_ALLOWED, allowed);
                record.application.dispatchRequestPermissionResult(requestCode, result);
            }
        } catch (Throwable e) {
            ServerLog.w("dispatchRequestPermissionResult failed: " + e);
        }
    }

    @Override
    public boolean shouldShowRequestPermissionRationale() {
        ClientRecord record = requireClient("shouldShowRequestPermissionRationale");
        return ApprovalClient.decisionFor(record.packageName, record.uid)
                == ApprovalRecords.Decision.DENY;
    }

    @Override
    public IRemoteProcess newProcess(String[] cmd, String[] env, String dir) {
        ClientRecord record = requireAllowed("newProcess");
        CommandPolicy.Decision decision = CommandPolicy.checkArgv(cmd, env, dir);
        if (!decision.allowed) {
            ServerLog.w("newProcess refused for " + record.packageName + ": " + decision.reason);
            throw new SecurityException("Refused by ZeroWipe: " + decision.reason);
        }
        try {
            return RemoteProcess.start(record.packageName, cmd, env, dir,
                    new CommandExecutor.SystemExecutor());
        } catch (Exception e) {
            ServerLog.w("newProcess failed for " + record.packageName + ": " + e);
            throw new IllegalStateException("Could not start sh: " + e.getMessage());
        }
    }

    /**
     * The one path for transactRemote. AIDL cannot carry a Parcel, so the
     * client sends a raw transaction like Shizuku: [target binder][code]
     * [flags, api 13+][call data]. The target binder arrives as a proxy from
     * the app. It is called as is, exactly like the Shizuku server does.
     */
    private void callTarget(ClientRecord record, IBinder target, int code, Parcel data,
                            Parcel reply, int flags) throws RemoteException {
        TransactGate.Target info = target == null ? null
                : new TransactGate.Target(describeBinder(target), target instanceof Binder);
        boolean approved = ApprovalClient.isAllowed(record.packageName, record.uid);
        TransactGate.Refusal refusal = TransactGate.check(
                info, approved, ApprovalClient.transactEnabled(), transactLimiter,
                record.packageName, SystemClock.elapsedRealtime());
        if (refusal != TransactGate.Refusal.NONE) {
            ServerLog.w(TransactLog.line(record.packageName,
                    info == null ? null : info.descriptor, code, flags, 0,
                    "refused=" + refusal.name()));
            throw new SecurityException("Refused by ZeroWipe: "
                    + TransactGate.message(refusal, record.packageName));
        }

        TransactRunner.Result result;
        Parcel payload = Parcel.obtain();
        try {
            payload.appendFrom(data, data.dataPosition(), data.dataAvail());
            long identity = Binder.clearCallingIdentity();
            try {
                result = TransactRunner.run(new BinderTarget(target), payload, reply, code, flags);
            } finally {
                Binder.restoreCallingIdentity(identity);
            }
        } catch (Throwable e) {
            ServerLog.w(TransactLog.line(record.packageName, info.descriptor, code, flags, 0,
                    String.valueOf(e)));
            throw new IllegalStateException("The system service call failed: " + e);
        } finally {
            payload.recycle();
        }

        ServerLog.i(TransactLog.line(record.packageName, info.descriptor, code, flags,
                result.replyBytes, result.error));
        if (!result.ok) {
            throw new IllegalStateException("The system service call failed: " + result.error);
        }
    }

    private static String describeBinder(IBinder binder) {
        try {
            return binder.getInterfaceDescriptor();
        } catch (Throwable e) {
            return null;
        }
    }

    /** The real binder target. A local binder is refused by the gate. */
    private static final class BinderTarget implements TransactRunner.Target {
        private final IBinder binder;

        BinderTarget(IBinder binder) {
            this.binder = binder;
        }

        @Override
        public void transact(int code, Parcel data, Parcel reply, int flags) throws Exception {
            binder.transact(code, data, reply, flags);
        }
    }

    @Override
    public String getSELinuxContext() {
        requireClient("getSELinuxContext");
        return AttachProtocol.selinuxContext();
    }

    @Override
    public String getSystemProperty(String name, String defaultValue) {
        requireAllowed("getSystemProperty");
        if (name == null || name.isEmpty()) {
            return defaultValue;
        }
        String out = run("getprop", name).trim();
        return out.isEmpty() ? defaultValue : out;
    }

    @Override
    public void setSystemProperty(String name, String value) {
        requireAllowed("setSystemProperty");
        throw new SecurityException("setSystemProperty is not enabled");
    }

    @Override
    public int addUserService(IShizukuServiceConnection conn, Bundle args) {
        requireAllowed("addUserService");
        return -1;
    }

    @Override
    public int removeUserService(IShizukuServiceConnection conn, Bundle args) {
        requireAllowed("removeUserService");
        return -1;
    }

    @Override
    public void attachUserService(IBinder binder, Bundle options) {
        requireAllowed("attachUserService");
        throw new SecurityException("User services are not enabled");
    }

    @Override
    public void exit() {
        requireAllowed("exit");
        throw new SecurityException("exit is not allowed for client apps");
    }

    @Override
    public void dispatchPackageChanged(Intent intent) {
        // Sui only. No-op.
    }

    @Override
    public boolean isHidden(int uid) {
        return false;
    }

    @Override
    public void dispatchPermissionConfirmationResult(int requestUid, int requestPid,
                                                     int requestCode, Bundle data) {
        // Manager-only. The approval screen is a normal activity.
    }

    @Override
    public int getFlagsForUid(int uid, int mask) {
        return 0;
    }

    @Override
    public void updateFlagsForUid(int uid, int mask, int value) {
        // Manager-only. No-op.
    }

    private static String run(String... command) {
        try {
            java.lang.Process process = new ProcessBuilder(command)
                    .redirectErrorStream(true).start();
            StringBuilder out = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream()))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (out.length() > 0) {
                        out.append('\n');
                    }
                    out.append(line);
                }
            }
            process.waitFor();
            return out.toString();
        } catch (Throwable e) {
            ServerLog.w("command failed: " + e.getMessage());
            return "";
        }
    }
}
