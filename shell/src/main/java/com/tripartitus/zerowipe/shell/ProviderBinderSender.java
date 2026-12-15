package com.tripartitus.zerowipe.shell;

import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Process;

import java.lang.reflect.Field;
import java.lang.reflect.Method;

import moe.shizuku.api.BinderContainer;

/**
 * Calls {@code content://<package>.shizuku} method sendBinder with our Binder.
 * This is the hidden part of the contract; it runs as uid 2000.
 */
public final class ProviderBinderSender {

    private ProviderBinderSender() {
    }

    public static boolean send(String packageName, IBinder binder, int userId) {
        if (packageName == null || packageName.isEmpty() || binder == null) {
            return false;
        }
        String authority = packageName + ".shizuku";
        Object activityManager = null;
        try {
            activityManager = activityManager();
            Object holder = getProviderHolder(activityManager, authority, userId);
            if (holder == null) {
                ServerLog.w("provider holder is null for " + authority);
                return false;
            }
            Object provider = field(holder, "provider");
            if (provider == null) {
                ServerLog.w("provider is null for " + authority);
                return false;
            }
            Bundle extras = new Bundle();
            extras.putParcelable(ShizukuProtocol.EXTRA_BINDER, new BinderContainer(binder));
            Bundle reply = call(provider, authority, extras);
            if (reply == null) {
                ServerLog.w("sendBinder returned null for " + packageName);
                return false;
            }
            ServerLog.i("sent binder to " + packageName + " via " + authority);
            return true;
        } catch (Throwable e) {
            ServerLog.w("sendBinder failed for " + packageName + ": " + e);
            return false;
        } finally {
            release(activityManager, authority);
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
            // The provider can be released by the system later.
        }
    }

    private static Bundle call(Object provider, String authority, Bundle extras)
            throws Exception {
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
                    ShizukuProtocol.METHOD_SEND_BINDER, null, extras);
        }
        if (sdk == 30) {
            Method method = provider.getClass().getMethod("call",
                    String.class, String.class, String.class, String.class,
                    String.class, Bundle.class);
            return (Bundle) method.invoke(provider, "com.android.shell", null,
                    authority, ShizukuProtocol.METHOD_SEND_BINDER, null, extras);
        }
        if (sdk == 29) {
            Method method = provider.getClass().getMethod("call",
                    String.class, String.class, String.class, String.class, Bundle.class);
            return (Bundle) method.invoke(provider, "com.android.shell", authority,
                    ShizukuProtocol.METHOD_SEND_BINDER, null, extras);
        }
        Method method = provider.getClass().getMethod("call",
                String.class, String.class, String.class, Bundle.class);
        return (Bundle) method.invoke(provider, "com.android.shell",
                ShizukuProtocol.METHOD_SEND_BINDER, null, extras);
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
}
