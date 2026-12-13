package org.kost.nmap.android.networkmapper;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Built-in scan profiles with non-root-safe fallbacks and root-only labels.
 */
public final class ScanProfile {
    private final String name;
    private final String rootArgs;
    private final String nonRootArgs;
    private final boolean rootOnly;

    private ScanProfile(String name, String rootArgs, String nonRootArgs, boolean rootOnly) {
        this.name = name;
        this.rootArgs = rootArgs;
        this.nonRootArgs = nonRootArgs;
        this.rootOnly = rootOnly;
    }

    public String getName() {
        return name;
    }

    public boolean isRootOnly() {
        return rootOnly;
    }

    public String getDisplayLabel(boolean hasRoot) {
        if (rootOnly && !hasRoot) {
            return name + " (Root)";
        }
        return name;
    }

    public String getArgs(boolean hasRoot) {
        return hasRoot ? rootArgs : nonRootArgs;
    }

    public static final List<ScanProfile> ALL = Collections.unmodifiableList(Arrays.asList(
            new ScanProfile("Regular", "", "", false),
            new ScanProfile("Quick", "-T4 -F", "-T4 -F", false),
            new ScanProfile("Quick+", "-sS -sV -T4 -O -F --version-light", "-sT -sV -T4 -F --version-light", false),
            new ScanProfile("Intense", "-T4 -A -v", "-sT -T4 -sV -sC -v", false),
            new ScanProfile("Intense (All TCP)", "-p 1-65535 -T4 -A -v", "-sT -p 1-65535 -T4 -sV -sC -v", false),
            new ScanProfile("Intense (No Ping)", "-T4 -A -v -Pn", "-sT -T4 -sV -sC -v -Pn", false),
            new ScanProfile("Ping", "-sn", "-sn", false),
            new ScanProfile("Quick+Trace", "-sn --traceroute", "-sn --traceroute", true),
            new ScanProfile("Intense+UDP", "-sS -sU -T4 -A -v", "-sS -sU -T4 -A -v", true),
            new ScanProfile(
                    "Slow Comprehensive",
                    "-sS -sU -T4 -A -v -PE -PS80,443 -PA3389 -PP -PU40125 -PY --source-port 53 \"--script=default or (discovery and safe)\"",
                    "-sS -sU -T4 -A -v -PE -PS80,443 -PA3389 -PP -PU40125 -PY --source-port 53 \"--script=default or (discovery and safe)\"",
                    true)
    ));
}
