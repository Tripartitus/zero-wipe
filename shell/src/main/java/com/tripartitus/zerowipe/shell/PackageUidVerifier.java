package com.tripartitus.zerowipe.shell;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Checks that the package in attachApplication belongs to the calling uid. */
public final class PackageUidVerifier {

    private static final long CACHE_MS = 60_000L;
    private static final Pattern LINE =
            Pattern.compile("^package:(\\S+)\\s+uid:(\\d+)\\s*$");

    private static Map<Integer, Set<String>> cache = new HashMap<>();
    private static long loadedAt;

    private PackageUidVerifier() {
    }

    public static synchronized boolean belongsToUid(int uid, String packageName) {
        if (packageName == null || packageName.isEmpty()) {
            return false;
        }
        long now = System.currentTimeMillis();
        if (now - loadedAt > CACHE_MS || cache.isEmpty()) {
            reload();
        }
        Set<String> packages = cache.get(uid);
        return packages != null && packages.contains(packageName);
    }

    public static synchronized void invalidate() {
        loadedAt = 0L;
        cache = new HashMap<>();
    }

    private static void reload() {
        Map<Integer, Set<String>> fresh = new HashMap<>();
        try {
            Process process = new ProcessBuilder("pm", "list", "packages", "-U")
                    .redirectErrorStream(true)
                    .start();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream()))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    Matcher match = LINE.matcher(line.trim());
                    if (!match.matches()) {
                        continue;
                    }
                    String pkg = match.group(1);
                    int uid;
                    try {
                        uid = Integer.parseInt(match.group(2));
                    } catch (NumberFormatException e) {
                        continue;
                    }
                    Set<String> set = fresh.get(uid);
                    if (set == null) {
                        set = new HashSet<>();
                        fresh.put(uid, set);
                    }
                    set.add(pkg);
                }
            }
            process.waitFor();
        } catch (Throwable e) {
            ServerLog.w("package list failed: " + e.getMessage());
        }
        cache = fresh;
        loadedAt = System.currentTimeMillis();
    }
}
