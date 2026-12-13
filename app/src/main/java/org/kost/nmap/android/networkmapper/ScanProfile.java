package org.kost.nmap.android.networkmapper;

import java.io.File;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Built-in presets for bundled Nmap, Nping, and Ncat tools with non-root-safe fallbacks.
 */
public final class ScanProfile {
    public static final String CA_BUNDLE_TOKEN = "$CA_BUNDLE";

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

    public String getResolvedArgs(boolean hasRoot, File dataDir) {
        String raw = getArgs(hasRoot);
        if (raw.contains(CA_BUNDLE_TOKEN) && dataDir != null) {
            File caBundle = new File(dataDir, "ca-bundle.crt");
            return raw.replace(CA_BUNDLE_TOKEN, NmapBinUtil.shellQuote(caBundle.getAbsolutePath()));
        }
        return raw;
    }

    public static final List<ScanProfile> NMAP_PROFILES = Collections.unmodifiableList(Arrays.asList(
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

    public static final List<ScanProfile> NPING_PROFILES = Collections.unmodifiableList(Arrays.asList(
            new ScanProfile("TCP Connect (c=4)", "--tcp-connect -c 4", "--tcp-connect -c 4", false),
            new ScanProfile("TCP Connect :80", "--tcp-connect -p 80 -c 4", "--tcp-connect -p 80 -c 4", false),
            new ScanProfile("TCP Connect :443", "--tcp-connect -p 443 -c 4", "--tcp-connect -p 443 -c 4", false),
            new ScanProfile("UDP Unprivileged", "--udp -c 4", "--udp -c 4", false),
            new ScanProfile("ICMP Echo", "--icmp -c 4", "--icmp -c 4", true),
            new ScanProfile("TCP SYN", "--tcp -c 4", "--tcp -c 4", true),
            new ScanProfile("Custom", "", "", false)
    ));

    public static final List<ScanProfile> NCAT_PROFILES = Collections.unmodifiableList(Arrays.asList(
            new ScanProfile("Connect (Verbose)", "-v -w 5 -i 5 --recv-only", "-v -w 5 -i 5 --recv-only", false),
            new ScanProfile("SSL/TLS Connect", "-v -w 5 -i 5 --ssl --recv-only", "-v -w 5 -i 5 --ssl --recv-only", false),
            new ScanProfile("SSL/TLS Verify CA", "-v -w 5 -i 5 --ssl --ssl-verify --ssl-trustfile " + CA_BUNDLE_TOKEN + " --recv-only",
                    "-v -w 5 -i 5 --ssl --ssl-verify --ssl-trustfile " + CA_BUNDLE_TOKEN + " --recv-only", false),
            new ScanProfile("UDP Connect", "-v -u -w 5 -i 5", "-v -u -w 5 -i 5", false),
            new ScanProfile("Zero-I/O Port Check", "-v -z -w 3", "-v -z -w 3", false),
            new ScanProfile("Custom", "", "", false)
    ));

    public static List<ScanProfile> forTool(ScanTool tool) {
        switch (tool) {
            case NPING:
                return NPING_PROFILES;
            case NCAT:
                return NCAT_PROFILES;
            case NMAP:
            default:
                return NMAP_PROFILES;
        }
    }
}
