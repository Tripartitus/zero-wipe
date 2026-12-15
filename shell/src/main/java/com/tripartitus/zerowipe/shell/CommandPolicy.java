package com.tripartitus.zerowipe.shell;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The server-side command policy for phase 1.
 *
 * Hail and other clients send "sh" with no arguments and write the command to
 * stdin. Every stdin line is checked here before it reaches the shell. A line is
 * allowed only when every simple command in it is on the short list below.
 * Everything else is refused, and a refused line is never written to the shell.
 */
public final class CommandPolicy {

    /** The exit code a refused stdin line gives back to the client. */
    public static final int REFUSED_EXIT_CODE = 126;

    private static final Set<String> ALLOWED = new LinkedHashSet<>(Arrays.asList(
            "pm", "am", "cmd", "id", "echo", "printenv", "cd", "exit"));

    private static final Set<String> SHELLS = new LinkedHashSet<>(Arrays.asList(
            "sh", "bash", "mksh", "/system/bin/sh", "/bin/sh", "/system/bin/bash"));

    private static final Map<String, Pattern> RULES = new LinkedHashMap<>();

    static {
        rule("pm clear is not allowed", "\\bpm\\s+clear\\b");
        rule("reboot and shutdown are not allowed",
                "\\b(reboot|shutdown|fastboot|master_clear|factory_reset|--wipe-data)\\b");
        rule("rm is not allowed", "(^|\\s)rm(\\s|$)");
        rule("mv is not allowed", "(^|\\s)mv(\\s|$)");
        rule("dd is not allowed", "(^|\\s)dd(\\s|$)");
        rule("formatting a file system is not allowed",
                "\\b(mkfs\\.[a-z0-9]+|mke2fs|wipefs)\\b");
        rule("svc is not allowed", "(^|\\s)svc(\\s|$)");
        rule("su and magisk are not allowed", "\\b(su|magisk|magiskd|ksud)\\b");
        rule("the shell server and ZeroWipe are protected",
                "zerowipe|com\\.tripartitus\\.zerowipe|/data/local/tmp/zerowipe/");
        rule("settings changes for lock screen, PIN, password or ADB are not allowed",
                "\\bsettings\\s+(put|delete)\\b[^;|&]*"
                        + "(lockscreen|lock_screen|pin|password|adb_enabled|adb_keys|"
                        + "device_provisioned|stay_on_while_plugged_in)");
        rule("installing apps is not allowed", "\\bpm\\s+install\\b(?!-existing)");
        rule("adb and radio disable are not allowed",
                "\\b(stop\\s+adbd|setprop\\s+service\\.adb\\.|svc\\s+(wifi|data)\\s+disable)\\b");
    }

    private static void rule(String reason, String regex) {
        RULES.put(reason, Pattern.compile(regex));
    }

    private CommandPolicy() {
    }

    public static final class Decision {
        public final boolean allowed;
        public final String reason;

        private Decision(boolean allowed, String reason) {
            this.allowed = allowed;
            this.reason = reason;
        }

        public static Decision allow() {
            return new Decision(true, "");
        }

        public static Decision deny(String reason) {
            return new Decision(false, reason == null || reason.isEmpty()
                    ? "the command is not allowed" : reason);
        }
    }

    /** Checks one stdin line or a "sh -c" script. */
    public static Decision checkLine(String line) {
        if (line == null) {
            return Decision.deny("empty command");
        }
        String text = line.trim();
        if (text.isEmpty()) {
            // A blank line runs nothing. It is safe to pass it on.
            return Decision.allow();
        }
        if (text.indexOf('\n') >= 0 || text.indexOf('\r') >= 0) {
            return Decision.deny("a command must be one line");
        }
        if (text.contains("$(") || text.contains("`")) {
            return Decision.deny("command substitution is not allowed");
        }
        for (String segment : splitSegments(text)) {
            Decision decision = checkSegment(segment);
            if (!decision.allowed) {
                return decision;
            }
        }
        return Decision.allow();
    }

    /** Checks the arguments of newProcess. Only "sh" and "sh -c <script>" pass. */
    public static Decision checkArgv(String[] cmd, String[] env, String dir) {
        Decision environment = checkEnvironment(env);
        if (!environment.allowed) {
            return environment;
        }
        if (cmd == null || cmd.length == 0) {
            return Decision.deny("empty command");
        }
        String first = cmd[0] == null ? "" : cmd[0].toLowerCase(Locale.ROOT);
        if (!SHELLS.contains(first)) {
            return Decision.deny("only sh is allowed in phase 1");
        }
        if (cmd.length == 1) {
            return Decision.allow();
        }
        if (cmd.length == 3 && "-c".equals(cmd[1])) {
            return checkLine(cmd[2]);
        }
        return Decision.deny("only sh is allowed in phase 1");
    }

    public static Decision checkEnvironment(String[] environment) {
        if (environment == null) {
            return Decision.allow();
        }
        for (String entry : environment) {
            if (entry == null) {
                continue;
            }
            int eq = entry.indexOf('=');
            String name = (eq >= 0 ? entry.substring(0, eq) : entry)
                    .trim().toUpperCase(Locale.ROOT);
            if ("LD_PRELOAD".equals(name) || "LD_LIBRARY_PATH".equals(name)) {
                return Decision.deny("environment variable " + name + " is not allowed");
            }
        }
        return Decision.allow();
    }

    /** Splits on ; | && || & but not inside quotes and not in a redirect like >&1. */
    static List<String> splitSegments(String text) {
        List<String> out = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        char quote = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quote != 0) {
                current.append(c);
                if (c == quote) {
                    quote = 0;
                }
                continue;
            }
            if (c == '\'' || c == '"') {
                quote = c;
                current.append(c);
                continue;
            }
            if (c == '\\' && i + 1 < text.length()) {
                current.append(c).append(text.charAt(++i));
                continue;
            }
            if (c == ';' || c == '|' || c == '&') {
                int end = current.length() - 1;
                while (end >= 0 && Character.isWhitespace(current.charAt(end))) {
                    end--;
                }
                boolean redirect = end >= 0
                        && (current.charAt(end) == '>' || current.charAt(end) == '<');
                if (redirect) {
                    current.append(c);
                    continue;
                }
                out.add(current.toString());
                current.setLength(0);
                if (c != ';' && i + 1 < text.length() && text.charAt(i + 1) == c) {
                    i++;
                }
                continue;
            }
            current.append(c);
        }
        out.add(current.toString());
        return out;
    }

    private static Decision checkSegment(String raw) {
        String segment = raw.trim();
        if (segment.isEmpty()) {
            return Decision.allow();
        }
        int redirectAt = -1;
        char quote = 0;
        for (int i = 0; i < segment.length(); i++) {
            char c = segment.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                }
                continue;
            }
            if (c == '\'' || c == '"') {
                quote = c;
                continue;
            }
            if (c == '>') {
                redirectAt = i;
                break;
            }
        }
        if (redirectAt >= 0) {
            String target = redirectTarget(segment.substring(redirectAt));
            if (!isAllowedTarget(target)) {
                return Decision.deny("writing outside /data/local/tmp is not allowed");
            }
            String head = segment.substring(0, redirectAt).trim();
            if (head.isEmpty() || head.matches("\\d+")) {
                // A bare redirect such as "> /data/local/tmp/x" runs nothing.
                return Decision.allow();
            }
            return checkSimple(head);
        }
        return checkSimple(segment);
    }

    private static String redirectTarget(String tail) {
        String rest = tail.startsWith(">>") ? tail.substring(2) : tail.substring(1);
        rest = rest.trim();
        if (rest.startsWith("&")) {
            return rest.split("\\s+")[0];
        }
        String target = rest.split("\\s+")[0];
        return target.replaceAll("^[\"']|[\"']$", "");
    }

    private static boolean isAllowedTarget(String target) {
        if (target == null || target.isEmpty()) {
            return false;
        }
        if (target.equals("/dev/null")) {
            return true;
        }
        if (target.matches("&\\d+")) {
            return true;
        }
        if (target.contains("..")) {
            return false;
        }
        return target.equals("/data/local/tmp") || target.startsWith("/data/local/tmp/");
    }

    private static Decision checkSimple(String segment) {
        List<String> tokens = tokenize(segment);
        if (tokens == null) {
            return Decision.deny("unbalanced quotes are not allowed");
        }
        if (tokens.isEmpty()) {
            return Decision.deny("the command is not on the allowed list");
        }
        String first = tokens.get(0).toLowerCase(Locale.ROOT);
        if (SHELLS.contains(first)) {
            if (tokens.size() == 1) {
                return Decision.allow();
            }
            if (tokens.size() == 3 && "-c".equals(tokens.get(1))) {
                return checkLine(tokens.get(2));
            }
            return Decision.deny("only sh -c is allowed");
        }
        String joined = String.join(" ", tokens).toLowerCase(Locale.ROOT)
                .replaceAll("\\s+", " ").trim();
        for (Map.Entry<String, Pattern> entry : RULES.entrySet()) {
            if (entry.getValue().matcher(joined).find()) {
                return Decision.deny(entry.getKey());
            }
        }
        if (!ALLOWED.contains(first)) {
            return Decision.deny("the command is not on the allowed list");
        }
        if ("pm".equals(first) || "am".equals(first)) {
            String sub = tokens.size() > 1 ? tokens.get(1).toLowerCase(Locale.ROOT) : "";
            boolean changesApp = ("pm".equals(first)
                    && ("uninstall".equals(sub) || "disable".equals(sub)
                    || "disable-user".equals(sub) || "suspend".equals(sub)
                    || "hide".equals(sub) || "enable".equals(sub)
                    || "unhide".equals(sub) || "unsuspend".equals(sub)))
                    || ("am".equals(first) && "force-stop".equals(sub));
            if (changesApp) {
                String protectedApp = ProtectedApps.firstProtected(tokens);
                if (protectedApp != null) {
                    return Decision.deny("protected app: " + protectedApp);
                }
            }
        }
        return Decision.allow();
    }

    /** Splits a line into words. Returns null when a quote has no end. */
    static List<String> tokenize(String text) {
        List<String> out = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean inToken = false;
        char quote = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                } else {
                    current.append(c);
                }
                continue;
            }
            if (c == '\'' || c == '"') {
                quote = c;
                inToken = true;
                continue;
            }
            if (Character.isWhitespace(c)) {
                if (inToken) {
                    out.add(current.toString());
                    current.setLength(0);
                    inToken = false;
                }
                continue;
            }
            current.append(c);
            inToken = true;
        }
        if (quote != 0) {
            return null;
        }
        if (inToken) {
            out.add(current.toString());
        }
        return out;
    }

    /** The refusal table, for the settings screen and the tests. */
    public static Map<String, String> rulesForDisplay() {
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<String, Pattern> entry : RULES.entrySet()) {
            out.put(entry.getKey(), entry.getValue().pattern());
        }
        return out;
    }

    public static Set<String> allowedCommands() {
        return new LinkedHashSet<>(ALLOWED);
    }
}
