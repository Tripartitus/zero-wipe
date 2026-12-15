package com.tripartitus.zerowipe.shell;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * The saved answers for client apps. One line per package:
 * {@code package<TAB>uid<TAB>decision<TAB>decidedAt<TAB>installedAt}.
 * The app owns the store and the server reads it through the app's provider.
 */
public final class ApprovalRecords {

    public enum Decision {
        ALLOW,
        DENY,
        DENY_FOREVER;

        public static Decision from(String value) {
            if (value == null) {
                return null;
            }
            switch (value.trim().toUpperCase(Locale.ROOT)) {
                case "ALLOW":
                    return ALLOW;
                case "DENY":
                    return DENY;
                case "DENY_FOREVER":
                    return DENY_FOREVER;
                default:
                    return null;
            }
        }
    }

    public static final class Entry {
        public final String packageName;
        public final int uid;
        public final Decision decision;
        public final long decidedAt;
        public final long installedAt;

        public Entry(String packageName, int uid, Decision decision,
                     long decidedAt, long installedAt) {
            this.packageName = packageName;
            this.uid = uid;
            this.decision = decision;
            this.decidedAt = decidedAt;
            this.installedAt = installedAt;
        }
    }

    private ApprovalRecords() {
    }

    public static List<Entry> parse(String text) {
        List<Entry> out = new ArrayList<>();
        if (text == null) {
            return out;
        }
        for (String raw : text.split("\\r?\\n")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            String[] parts = line.split("\t");
            if (parts.length < 3) {
                continue;
            }
            String packageName = parts[0].trim();
            Decision decision = Decision.from(parts[2]);
            if (packageName.isEmpty() || decision == null) {
                continue;
            }
            int uid;
            long decidedAt = 0L;
            long installedAt = 0L;
            try {
                uid = Integer.parseInt(parts[1].trim());
                if (parts.length > 3) {
                    decidedAt = Long.parseLong(parts[3].trim());
                }
                if (parts.length > 4) {
                    installedAt = Long.parseLong(parts[4].trim());
                }
            } catch (NumberFormatException e) {
                continue;
            }
            out.add(new Entry(packageName, uid, decision, decidedAt, installedAt));
        }
        return out;
    }

    public static String serialize(List<Entry> entries) {
        StringBuilder out = new StringBuilder();
        if (entries == null) {
            return "";
        }
        for (Entry entry : entries) {
            out.append(entry.packageName).append('\t')
                    .append(entry.uid).append('\t')
                    .append(entry.decision.name()).append('\t')
                    .append(entry.decidedAt).append('\t')
                    .append(entry.installedAt).append('\n');
        }
        return out.toString();
    }

    public static Entry find(List<Entry> entries, String packageName) {
        if (entries == null || packageName == null) {
            return null;
        }
        for (Entry entry : entries) {
            if (entry.packageName.equals(packageName)) {
                return entry;
            }
        }
        return null;
    }

    /** Replaces the line for the package. A new uid drops the old line. */
    public static List<Entry> put(List<Entry> entries, String packageName, int uid,
                                  Decision decision, long now, long installedAt) {
        List<Entry> out = new ArrayList<>();
        if (entries != null) {
            out.addAll(entries);
        }
        out.removeIf(entry -> entry.packageName.equals(packageName));
        out.add(new Entry(packageName, uid, decision, now, installedAt));
        return out;
    }

    public static List<Entry> remove(List<Entry> entries, String packageName) {
        List<Entry> out = new ArrayList<>();
        if (entries != null) {
            out.addAll(entries);
        }
        out.removeIf(entry -> entry.packageName.equals(packageName));
        return out;
    }

    /** True when the package was installed again after the answer was saved. */
    public static boolean isStale(Entry entry, long installedAt) {
        return entry != null && entry.installedAt > 0 && installedAt > 0
                && entry.installedAt != installedAt;
    }

    /** The answer for this package and uid. Null means "ask the user". */
    public static Decision decisionFor(List<Entry> entries, String packageName, int uid) {
        Entry entry = find(entries, packageName);
        if (entry == null || entry.uid != uid) {
            return null;
        }
        return entry.decision;
    }

    public static boolean isAllowed(List<Entry> entries, String packageName, int uid) {
        return decisionFor(entries, packageName, uid) == Decision.ALLOW;
    }

    /** Drops lines whose install time no longer matches, so a reinstall asks again. */
    public static List<Entry> keepFresh(List<Entry> entries, InstallTimes times) {
        if (entries == null) {
            return new ArrayList<>();
        }
        List<Entry> out = new ArrayList<>();
        for (Entry entry : entries) {
            long installed = times.installedAt(entry.packageName);
            if (isStale(entry, installed)) {
                continue;
            }
            out.add(entry);
        }
        return out;
    }

    public interface InstallTimes {
        long installedAt(String packageName);
    }

    public static List<Entry> empty() {
        return Collections.emptyList();
    }
}
