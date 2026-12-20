package org.kost.nmap.android.networkmapper;

import android.content.Context;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Built-in and user-defined presets for bundled Nmap, Nping, and Ncat tools
 * with non-root-safe fallbacks.
 */
public final class ScanProfile {
    public static final String CA_BUNDLE_TOKEN = "$CA_BUNDLE";

    private final String customId;
    private final String name;
    private final String rootArgs;
    private final String nonRootArgs;
    private final boolean rootOnly;

    private ScanProfile(String customId, String name, String rootArgs, String nonRootArgs, boolean rootOnly) {
        this.customId = customId;
        this.name = name;
        this.rootArgs = rootArgs;
        this.nonRootArgs = nonRootArgs;
        this.rootOnly = rootOnly;
    }

    public static ScanProfile custom(String id, String name, String args, boolean rootOnly) {
        return new ScanProfile(id, name, args, args, rootOnly);
    }

    public String getCustomId() {
        return customId;
    }

    public boolean isCustom() {
        return customId != null;
    }

    public String getName() {
        return name;
    }

    public boolean isRootOnly() {
        return rootOnly;
    }

    public String getDisplayLabel(boolean hasRoot) {
        String label = isCustom() ? "★ " + name : name;
        if (rootOnly && !hasRoot) {
            return label + " (Root)";
        }
        return label;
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
            new ScanProfile(null, "Regular", "", "", false),
            new ScanProfile(null, "Quick", "-T4 -F", "-T4 -F", false),
            new ScanProfile(null, "Quick+", "-sS -sV -T4 -O -F --version-light", "-sT -sV -T4 -F --version-light", false),
            new ScanProfile(null, "Intense", "-T4 -A -v", "-sT -T4 -sV -sC -v", false),
            new ScanProfile(null, "Intense (All TCP)", "-p 1-65535 -T4 -A -v", "-sT -p 1-65535 -T4 -sV -sC -v", false),
            new ScanProfile(null, "Intense (No Ping)", "-T4 -A -v -Pn", "-sT -T4 -sV -sC -v -Pn", false),
            new ScanProfile(null, "Ping", "-sn", "-sn", false),
            new ScanProfile(null, "Quick+Trace", "-sn --traceroute", "-sn --traceroute", true),
            new ScanProfile(null, "Intense+UDP", "-sS -sU -T4 -A -v", "-sS -sU -T4 -A -v", true),
            new ScanProfile(
                    null,
                    "Slow Comprehensive",
                    "-sS -sU -T4 -A -v -PE -PS80,443 -PA3389 -PP -PU40125 -PY --source-port 53 \"--script=default or (discovery and safe)\"",
                    "-sS -sU -T4 -A -v -PE -PS80,443 -PA3389 -PP -PU40125 -PY --source-port 53 \"--script=default or (discovery and safe)\"",
                    true)
    ));

    public static final List<ScanProfile> NPING_PROFILES = Collections.unmodifiableList(Arrays.asList(
            new ScanProfile(null, "TCP Connect (c=4)", "--tcp-connect -c 4", "--tcp-connect -c 4", false),
            new ScanProfile(null, "TCP Connect :80", "--tcp-connect -p 80 -c 4", "--tcp-connect -p 80 -c 4", false),
            new ScanProfile(null, "TCP Connect :443", "--tcp-connect -p 443 -c 4", "--tcp-connect -p 443 -c 4", false),
            new ScanProfile(null, "UDP Unprivileged", "--udp -c 4", "--udp -c 4", false),
            new ScanProfile(null, "ICMP Echo", "--icmp -c 4", "--icmp -c 4", true),
            new ScanProfile(null, "TCP SYN", "--tcp -c 4", "--tcp -c 4", true),
            new ScanProfile(null, "Custom", "", "", false)
    ));

    public static final List<ScanProfile> NCAT_PROFILES = Collections.unmodifiableList(Arrays.asList(
            new ScanProfile(null, "Connect (Banner)", "-v -w 5 -i 5 --recv-only", "-v -w 5 -i 5 --recv-only", false),
            new ScanProfile(null, "Interactive Connect", "-v -w 5", "-v -w 5", false),
            new ScanProfile(null, "Interactive SSL/TLS", "-v -w 5 --ssl", "-v -w 5 --ssl", false),
            new ScanProfile(null, "SSL/TLS Banner", "-v -w 5 -i 5 --ssl --recv-only", "-v -w 5 -i 5 --ssl --recv-only", false),
            new ScanProfile(null, "SSL/TLS Verify CA", "-v -w 5 -i 5 --ssl --ssl-verify --ssl-trustfile " + CA_BUNDLE_TOKEN + " --recv-only",
                    "-v -w 5 -i 5 --ssl --ssl-verify --ssl-trustfile " + CA_BUNDLE_TOKEN + " --recv-only", false),
            new ScanProfile(null, "UDP Connect", "-v -u -w 5 -i 5", "-v -u -w 5 -i 5", false),
            new ScanProfile(null, "Zero-I/O Port Check", "-v -z -w 3", "-v -z -w 3", false),
            new ScanProfile(null, "Custom", "", "", false)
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

    public static List<ScanProfile> forTool(Context context, ScanTool tool) {
        List<ScanProfile> merged = new ArrayList<>(forTool(tool));
        if (context != null) {
            for (CustomProfileStore.CustomProfile cp : CustomProfileStore.loadForTool(context, tool)) {
                merged.add(cp.toScanProfile());
            }
        }
        return merged;
    }
}
