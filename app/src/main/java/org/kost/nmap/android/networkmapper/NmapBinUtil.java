package org.kost.nmap.android.networkmapper;

import android.content.Context;

import java.io.File;

/**
 * Resolves bundled native Nmap binaries (in nativeLibraryDir) and data directory (in filesDir).
 */
public class NmapBinUtil {
    public static final String LIB_NMAP = "libnmap.so";
    public static final String LIB_NCAT = "libncat.so";
    public static final String LIB_NPING = "libnping.so";

    public static String determineNmapBinLocation(Context context) {
        return getBundledBinaryLocation(context, LIB_NMAP);
    }

    public static String getNcatBinLocation(Context context) {
        return getBundledBinaryLocation(context, LIB_NCAT);
    }

    public static String getNpingBinLocation(Context context) {
        return getBundledBinaryLocation(context, LIB_NPING);
    }

    private static String getBundledBinaryLocation(Context context, String libName) {
        return new File(context.getApplicationInfo().nativeLibraryDir, libName).getAbsolutePath();
    }

    public static File getDataDir(Context context) {
        return new File(context.getFilesDir(), "nmap");
    }

    public static String shellQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }
}
