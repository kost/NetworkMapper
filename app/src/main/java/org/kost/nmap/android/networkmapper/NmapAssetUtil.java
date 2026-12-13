package org.kost.nmap.android.networkmapper;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.res.AssetManager;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Extracts bundled Nmap data files (nmap-services, scripts, nselib, etc.) from APK assets
 * into Context.getFilesDir()/nmap so they can be passed via --datadir.
 */
public class NmapAssetUtil {
    private static final String TAG = "NetworkMapper";
    private static final String ASSET_ROOT = "nmap";
    private static final String VERSION_ASSET = ASSET_ROOT + "/nmap-version.txt";
    private static final String MANIFEST_ASSET = ASSET_ROOT + "/manifest.txt";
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
            List<String> files = readManifest(assets);
            if (files.isEmpty()) {
                collectAssetsRecursively(assets, ASSET_ROOT, "", files);
            }
            if (files.isEmpty()) {
                throw new IOException("No bundled Nmap data files found in APK assets/" + ASSET_ROOT);
            }

            File tmpDir = new File(context.getFilesDir(), "nmap.tmp");
            FileUtil.DeleteRecursive(tmpDir);
            if (!tmpDir.mkdirs()) {
                throw new IOException("Failed to create temporary data directory: " + tmpDir);
            }

            String canonicalTmp = tmpDir.getCanonicalPath() + File.separator;
            byte[] buffer = new byte[8192];
            int total = files.size();
            int count = 0;

            try {
                for (String relPath : files) {
                    File dest = new File(tmpDir, relPath);
                    String canonicalDest = dest.getCanonicalPath();
                    if (!canonicalDest.startsWith(canonicalTmp)) {
                        throw new IOException("Invalid asset path: " + relPath);
                    }
                    File parent = dest.getParentFile();
                    if (parent != null && !parent.isDirectory() && !parent.mkdirs()) {
                        throw new IOException("Failed to create directory: " + parent);
                    }

                    try (InputStream in = assets.open(ASSET_ROOT + "/" + relPath);
                         FileOutputStream out = new FileOutputStream(dest)) {
                        int read;
                        while ((read = in.read(buffer)) != -1) {
                            out.write(buffer, 0, read);
                        }
                    }

                    count++;
                    if (listener != null && (count % 25 == 0 || count == total)) {
                        listener.onProgress(count, total);
                    }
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
            } catch (IOException e) {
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

    private static List<String> readManifest(AssetManager assets) {
        List<String> entries = new ArrayList<>();
        try (InputStream in = assets.open(MANIFEST_ASSET);
             BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String trimmed = line.trim();
                if (!trimmed.isEmpty()) {
                    entries.add(trimmed);
                }
            }
        } catch (IOException ignored) {
            // Fall back to recursive AssetManager.list()
        }
        return entries;
    }

    private static void collectAssetsRecursively(AssetManager assets, String assetDir, String relPrefix, List<String> out) throws IOException {
        String[] children = assets.list(assetDir);
        if (children == null || children.length == 0) {
            return;
        }
        for (String child : children) {
            if ("manifest.txt".equals(child) || "nmap-version.txt".equals(child)) {
                if (relPrefix.isEmpty()) {
                    continue;
                }
            }
            String childAssetPath = assetDir + "/" + child;
            String childRelPath = relPrefix.isEmpty() ? child : relPrefix + "/" + child;
            String[] grandChildren = assets.list(childAssetPath);
            if (grandChildren != null && grandChildren.length > 0) {
                collectAssetsRecursively(assets, childAssetPath, childRelPath, out);
            } else {
                out.add(childRelPath);
            }
        }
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
