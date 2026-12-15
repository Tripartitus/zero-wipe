package com.tripartitus.zerowipe.shell;

import android.content.ContentProvider;
import android.os.Build;
import android.os.Bundle;
import android.os.Process;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;

/**
 * Reads the approvals from the ZeroWipe app. The server runs as uid 2000 and
 * uses the same hidden content provider path that delivers the binder to
 * clients. The app is the only writer of that store.
 */
public final class ApprovalClient {

    private static final long CACHE_MS = 1_000L;
    private static List<ApprovalRecords.Entry> cache = ApprovalRecords.empty();
    private static boolean transactEnabled = true;
    private static long loadedAt;

    private ApprovalClient() {
    }

    public static synchronized List<ApprovalRecords.Entry> read(boolean fresh) {
        long now = System.currentTimeMillis();
        if (!fresh && now - loadedAt < CACHE_MS) {
            return cache;
        }
        Bundle reply = callProvider();
        if (reply != null) {
            cache = ApprovalRecords.parse(reply.getString(ShizukuProtocol.KEY_APPROVALS));
            transactEnabled = TransactGate.enabledFrom(
                    reply.getString(ShizukuProtocol.KEY_TRANSACT_ENABLED));
            loadedAt = now;
        }
        return cache;
    }

    /** The app's switch. It is on by default and the app is the only writer. */
    public static synchronized boolean transactEnabled() {
        read(false);
        return transactEnabled;
    }

    public static boolean isAllowed(String packageName, int uid) {
        return ApprovalRecords.isAllowed(read(false), packageName, uid);
    }

    public static ApprovalRecords.Decision decisionFor(String packageName, int uid) {
        return ApprovalRecords.decisionFor(read(true), packageName, uid);
    }

    public static synchronized void invalidate() {
        loadedAt = 0L;
    }

    private static Bundle callProvider() {
        Object activityManager = null;
        try {
            activityManager = activityManager();
            Object holder = getProviderHolder(activityManager,
                    ShizukuProtocol.APPROVAL_AUTHORITY, 0);
            if (holder == null) {
                ServerLog.w("approval provider is not available");
                return null;
            }
            Object provider = field(holder, "provider");
            if (provider == null) {
                return null;
            }
            return call(provider, ShizukuProtocol.APPROVAL_AUTHORITY);
        } catch (Throwable e) {
            ServerLog.w("approval provider call failed: " + e);
            return null;
        } finally {
            release(activityManager, ShizukuProtocol.APPROVAL_AUTHORITY);
        }
    }

    private static Object activityManager() throws Exception {
        Class<?> clazz = Class.forName("android.app.ActivityManager");
        Method method = clazz.getDeclaredMethod("getService");
        method.setAccessible(true);
        return method.invoke(null);
    }

    private static Object getProviderHolder(Object activityManager, String authority, int userId)
            throws Exception {
        Method four = method(activityManager.getClass(),
                "getContentProviderExternal", 4);
        if (four != null) {
            return four.invoke(activityManager, authority, userId, null, authority);
        }
        Method three = method(activityManager.getClass(),
                "getContentProviderExternal", 3);
        if (three != null) {
            return three.invoke(activityManager, authority, userId, null);
        }
        throw new NoSuchMethodException("getContentProviderExternal");
    }

    private static void release(Object activityManager, String authority) {
        if (activityManager == null) {
            return;
        }
        try {
            Method method = method(activityManager.getClass(),
                    "removeContentProviderExternal", 2);
            if (method != null) {
                method.invoke(activityManager, authority, null);
            }
        } catch (Throwable ignored) {
            // The system can release the provider later.
        }
    }

    private static Bundle call(Object provider, String authority) throws Exception {
        int sdk = Build.VERSION.SDK_INT;
        if (sdk >= 31) {
            Class<?> sourceClass = Class.forName("android.content.AttributionSource");
            Class<?> builderClass = Class.forName("android.content.AttributionSource$Builder");
            Object builder = builderClass.getConstructor(int.class)
                    .newInstance(Process.myUid());
            builderClass.getMethod("setPackageName", String.class)
                    .invoke(builder, "com.android.shell");
            Object source = builderClass.getMethod("build").invoke(builder);
            Method method = provider.getClass().getMethod("call",
                    sourceClass, String.class, String.class, String.class, Bundle.class);
            return (Bundle) method.invoke(provider, source, authority,
                    ShizukuProtocol.APPROVAL_METHOD, null, null);
        }
        if (sdk == 30) {
            Method method = provider.getClass().getMethod("call",
                    String.class, String.class, String.class, String.class,
                    String.class, Bundle.class);
            return (Bundle) method.invoke(provider, "com.android.shell", null,
                    authority, ShizukuProtocol.APPROVAL_METHOD, null, null);
        }
        if (sdk == 29) {
            Method method = provider.getClass().getMethod("call",
                    String.class, String.class, String.class, String.class, Bundle.class);
            return (Bundle) method.invoke(provider, "com.android.shell", authority,
                    ShizukuProtocol.APPROVAL_METHOD, null, null);
        }
        Method method = provider.getClass().getMethod("call",
                String.class, String.class, String.class, Bundle.class);
        return (Bundle) method.invoke(provider, "com.android.shell",
                ShizukuProtocol.APPROVAL_METHOD, null, null);
    }

    private static Method method(Class<?> clazz, String name, int paramCount) {
        for (Method method : clazz.getMethods()) {
            if (name.equals(method.getName())
                    && method.getParameterTypes().length == paramCount) {
                return method;
            }
        }
        return null;
    }

    private static Object field(Object target, String name) throws Exception {
        Class<?> clazz = target.getClass();
        while (clazz != null) {
            try {
                Field field = clazz.getDeclaredField(name);
                field.setAccessible(true);
                return field.get(target);
            } catch (NoSuchFieldException e) {
                clazz = clazz.getSuperclass();
            }
        }
        throw new NoSuchFieldException(name);
    }

    /** Kept for the tests: the provider type is the only Android part here. */
    static String readFromProviderObject(ContentProvider provider, String authority) throws Exception {
        Bundle reply = call(provider, authority);
        return reply == null ? null : reply.getString(ShizukuProtocol.KEY_APPROVALS);
    }

    /** Kept for the tests: the transact switch from a provider bundle. */
    static boolean transactEnabledFromProviderObject(ContentProvider provider, String authority)
            throws Exception {
        Bundle reply = call(provider, authority);
        return TransactGate.enabledFrom(
                reply == null ? null : reply.getString(ShizukuProtocol.KEY_TRANSACT_ENABLED));
    }
}
