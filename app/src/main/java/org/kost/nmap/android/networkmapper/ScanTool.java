package org.kost.nmap.android.networkmapper;

import android.content.Context;

/**
 * Bundled native tools packaged in nativeLibraryDir.
 */
public enum ScanTool {
    NMAP("Nmap", "nmap", R.string.hint_targets_nmap),
    NPING("Nping", "nping", R.string.hint_targets_nping),
    NCAT("Ncat", "ncat", R.string.hint_targets_ncat);

    private final String displayName;
    private final String cliName;
    private final int targetHintRes;

    ScanTool(String displayName, String cliName, int targetHintRes) {
        this.displayName = displayName;
        this.cliName = cliName;
        this.targetHintRes = targetHintRes;
    }

    public String getDisplayName() {
        return displayName;
    }

    public String getCliName() {
        return cliName;
    }

    public int getTargetHintRes() {
        return targetHintRes;
    }

    public String getBinaryPath(Context context) {
        switch (this) {
            case NPING:
                return NmapBinUtil.getNpingBinLocation(context);
            case NCAT:
                return NmapBinUtil.getNcatBinLocation(context);
            case NMAP:
            default:
                return NmapBinUtil.determineNmapBinLocation(context);
        }
    }

    public static ScanTool fromName(String name) {
        if (name != null) {
            for (ScanTool tool : values()) {
                if (tool.name().equalsIgnoreCase(name) || tool.displayName.equalsIgnoreCase(name)) {
                    return tool;
                }
            }
        }
        return NMAP;
    }
}
