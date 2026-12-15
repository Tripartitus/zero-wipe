package com.tripartitus.zerowipe.shell;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/** Reads one package name per line, ignoring comments, blanks and ourselves. */
public final class ClientListParser {

    private static final Pattern PACKAGE =
            Pattern.compile("[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+");

    private ClientListParser() {
    }

    public static List<String> parse(String text, String ownPackage, int max) {
        int limit = max <= 0 ? 100 : max;
        Set<String> out = new LinkedHashSet<>();
        if (text != null) {
            for (String raw : text.split("\\r?\\n")) {
                String line = raw.trim();
                int hash = line.indexOf('#');
                if (hash >= 0) {
                    line = line.substring(0, hash).trim();
                }
                if (line.isEmpty() || line.equals(ownPackage)) {
                    continue;
                }
                if (PACKAGE.matcher(line).matches()) {
                    out.add(line);
                    if (out.size() >= limit) {
                        break;
                    }
                }
            }
        }
        return new ArrayList<>(out);
    }
}
