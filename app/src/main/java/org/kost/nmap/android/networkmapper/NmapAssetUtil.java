package org.kost.nmap.android.networkmapper;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.res.AssetManager;
import android.util.Log;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Extracts bundled Nmap data files (nmap-services, scripts, nselib, ca-bundle.crt, etc.)
 * from APK asset nmap/nmap-data.zip into Context.getFilesDir()/nmap so they can be
 * passed via --datadir. Packing into a single zip asset avoids Google Play / AAPT
 * stripping individual files such as .class payloads from raw assets/.
 */
public class NmapAssetUtil {
    private static final String TAG = "NetworkMapper";
    private static final String ASSET_ROOT = "nmap";
    private static final String DATA_ZIP_ASSET = ASSET_ROOT + "/nmap-data.zip";
    private static final String VERSION_ASSET = ASSET_ROOT + "/nmap-version.txt";
    private static final String FILE_COUNT_ASSET = ASSET_ROOT + "/file-count.txt";
    private static final String STAMP_FILE = ".extracted_version";
    private static final Object EXTRACT_LOCK = new Object();

    public interface ProgressListener {
        void onProgress(int extracted, int total);
    }

    public static boolean isDataUpToDate(Context context) {
        File dataDir = NmapBinUtil.getDataDir(context);
        File stamp = new File(dataDir, STAMP_FILE);
        File services = new File(dataDir, "nmap-services");
        if (!stamp.isFile() || !services.isFile()) {
            return false;
        }
        String expected = computeExpectedStamp(context);
        String actual = readSmallFile(stamp);
        return expected != null && expected.equals(actual);
    }

    public static File ensureDataExtracted(Context context, ProgressListener listener) throws IOException {
        synchronized (EXTRACT_LOCK) {
            File dataDir = NmapBinUtil.getDataDir(context);
            if (isDataUpToDate(context)) {
                return dataDir;
            }

            AssetManager assets = context.getAssets();
            int expectedTotal = readExpectedFileCount(assets);

            File tmpDir = new File(context.getFilesDir(), "nmap.tmp");
            FileUtil.DeleteRecursive(tmpDir);
            if (!tmpDir.mkdirs()) {
                throw new IOException("Failed to create temporary data directory: " + tmpDir);
            }

            String canonicalTmp = tmpDir.getCanonicalPath() + File.separator;
            byte[] buffer = new byte[16384];
            int count = 0;

            try {
                try (InputStream rawIn = assets.open(DATA_ZIP_ASSET);
                     ZipInputStream zin = new ZipInputStream(new BufferedInputStream(rawIn, 32768))) {
                    ZipEntry entry;
                    while ((entry = zin.getNextEntry()) != null) {
                        String entryName = entry.getName();
                        File dest = new File(tmpDir, entryName);
                        String canonicalDest = dest.getCanonicalPath();
                        if (!canonicalDest.startsWith(canonicalTmp)) {
                            throw new SecurityException("Blocked zip path traversal entry: " + entryName);
                        }

                        if (entry.isDirectory()) {
                            if (!dest.isDirectory() && !dest.mkdirs()) {
                                throw new IOException("Failed to create directory: " + dest);
                            }
                        } else {
                            File parent = dest.getParentFile();
                            if (parent != null && !parent.isDirectory() && !parent.mkdirs()) {
                                throw new IOException("Failed to create directory: " + parent);
                            }
                            try (FileOutputStream out = new FileOutputStream(dest)) {
                                int read;
                                while ((read = zin.read(buffer)) != -1) {
                                    out.write(buffer, 0, read);
                                }
                            }
                            count++;
                            if (listener != null && (count % 25 == 0 || count == expectedTotal)) {
                                listener.onProgress(count, expectedTotal);
                            }
                        }
                        zin.closeEntry();
                    }
                }

                if (count == 0) {
                    throw new IOException("Bundled Nmap archive is empty: " + DATA_ZIP_ASSET);
                }

                if (listener != null) {
                    listener.onProgress(count, Math.max(count, expectedTotal));
                }

                String stampValue = computeExpectedStamp(context);
                if (stampValue != null) {
                    writeSmallFile(new File(tmpDir, STAMP_FILE), stampValue);
                }

                FileUtil.DeleteRecursive(dataDir);
                if (!tmpDir.renameTo(dataDir)) {
                    throw new IOException("Failed to move extracted data directory into place: " + dataDir);
                }

                Log.i(TAG, "Extracted " + count + " Nmap data files to " + dataDir.getAbsolutePath());
                return dataDir;
            } catch (IOException | RuntimeException e) {
                FileUtil.DeleteRecursive(tmpDir);
                throw e;
            }
        }
    }

    public static String getBundledNmapVersion(Context context) {
        try (InputStream in = context.getAssets().open(VERSION_ASSET);
             BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line = reader.readLine();
            return line != null ? line.trim() : "unknown";
        } catch (IOException e) {
            return "unknown";
        }
    }

    private static int readExpectedFileCount(AssetManager assets) {
        try (InputStream in = assets.open(FILE_COUNT_ASSET);
             BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line = reader.readLine();
            if (line != null) {
                return Integer.parseInt(line.trim());
            }
        } catch (IOException | NumberFormatException ignored) {
        }
        return 0;
    }

    private static String computeExpectedStamp(Context context) {
        String nmapVer = getBundledNmapVersion(context);
        long lastUpdate = 0L;
        try {
            PackageInfo info = context.getPackageManager().getPackageInfo(context.getPackageName(), 0);
            lastUpdate = info.lastUpdateTime;
        } catch (PackageManager.NameNotFoundException ignored) {
        }
        return nmapVer + "@" + lastUpdate;
    }

    private static String readSmallFile(File file) {
        try (InputStream in = new FileInputStream(file);
             BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line = reader.readLine();
            return line != null ? line.trim() : null;
        } catch (IOException e) {
            return null;
        }
    }

    private static void writeSmallFile(File file, String content) throws IOException {
        try (FileOutputStream out = new FileOutputStream(file)) {
            out.write((content + "\n").getBytes(StandardCharsets.UTF_8));
        }
    }
}
