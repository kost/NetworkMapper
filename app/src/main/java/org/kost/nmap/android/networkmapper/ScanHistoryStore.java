package org.kost.nmap.android.networkmapper;

import android.content.Context;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Persists recent scan runs in private internal storage (filesDir/scan_history.json).
 */
public final class ScanHistoryStore {
    private static final String TAG = "NetworkMapper";
    private static final String FILE_NAME = "scan_history.json";
    private static final int MAX_ENTRIES = 50;
    private static final int MAX_ENTRY_OUTPUT_CHARS = 256 * 1024;
    private static final Object LOCK = new Object();

    public static final class Entry {
        public final String id;
        public final long timestampMs;
        public final ScanTool tool;
        public final String profileName;
        public final String target;
        public final String command;
        public final String output;
        public final long durationMs;
        public final boolean cancelled;

        public Entry(String id, long timestampMs, ScanTool tool, String profileName,
                     String target, String command, String output,
                     long durationMs, boolean cancelled) {
            this.id = id;
            this.timestampMs = timestampMs;
            this.tool = tool;
            this.profileName = profileName != null ? profileName : "";
            this.target = target != null ? target : "";
            this.command = command != null ? command : "";
            this.output = output != null ? output : "";
            this.durationMs = durationMs;
            this.cancelled = cancelled;
        }
    }

    public static File getLastScanBaseFile(Context context) {
        return new File(context.getFilesDir(), "last_scan");
    }

    public static File getLastXmlFile(Context context) {
        return new File(context.getFilesDir(), "last_scan.xml");
    }

    public static File getLastNormalFile(Context context) {
        return new File(context.getFilesDir(), "last_scan.nmap");
    }

    public static File getLastGrepableFile(Context context) {
        return new File(context.getFilesDir(), "last_scan.gnmap");
    }

    public static void deleteNonXmlLastFiles(Context context) {
        File nmap = getLastNormalFile(context);
        if (nmap.exists()) {
            //noinspection ResultOfMethodCallIgnored
            nmap.delete();
        }
        File gnmap = getLastGrepableFile(context);
        if (gnmap.exists()) {
            //noinspection ResultOfMethodCallIgnored
            gnmap.delete();
        }
    }

    public static boolean hasAllFormatsOutput(Context context) {
        return isNonEmptyFile(getLastXmlFile(context))
                && isNonEmptyFile(getLastNormalFile(context))
                && isNonEmptyFile(getLastGrepableFile(context));
    }

    /**
     * Packages the last -oA Nmap output files (.xml, .nmap, .gnmap) into a ZIP stream.
     *
     * @return number of files written to the archive
     */
    public static int writeAllFormatsZip(Context context, OutputStream dest) throws IOException {
        File[] files = new File[]{
                getLastXmlFile(context),
                getLastNormalFile(context),
                getLastGrepableFile(context)
        };
        String[] entryNames = new String[]{
                "nmap-scan.xml",
                "nmap-scan.nmap",
                "nmap-scan.gnmap"
        };
        int count = 0;
        byte[] buf = new byte[8192];
        try (ZipOutputStream zos = new ZipOutputStream(dest)) {
            for (int i = 0; i < files.length; i++) {
                File f = files[i];
                if (!isNonEmptyFile(f)) {
                    continue;
                }
                zos.putNextEntry(new ZipEntry(entryNames[i]));
                try (FileInputStream in = new FileInputStream(f)) {
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        zos.write(buf, 0, n);
                    }
                }
                zos.closeEntry();
                count++;
            }
            zos.finish();
            zos.flush();
        }
        return count;
    }

    private static boolean isNonEmptyFile(File f) {
        return f != null && f.isFile() && f.length() > 0;
    }

    public static void add(Context context, ScanTool tool, String profileName, String target,
                           String command, String output, long durationMs, boolean cancelled) {
        String trimmedOutput = output != null ? output : "";
        if (trimmedOutput.length() > MAX_ENTRY_OUTPUT_CHARS) {
            trimmedOutput = trimmedOutput.substring(0, MAX_ENTRY_OUTPUT_CHARS)
                    + "\n[... output truncated in history ...]\n";
        }
        Entry entry = new Entry(
                UUID.randomUUID().toString(),
                System.currentTimeMillis(),
                tool,
                profileName,
                target,
                command,
                trimmedOutput,
                durationMs,
                cancelled);

        synchronized (LOCK) {
            List<Entry> list = loadLocked(context);
            list.add(0, entry);
            while (list.size() > MAX_ENTRIES) {
                list.remove(list.size() - 1);
            }
            saveLocked(context, list);
        }
    }

    public static List<Entry> loadAll(Context context) {
        synchronized (LOCK) {
            return loadLocked(context);
        }
    }

    public static void deleteById(Context context, String id) {
        if (id == null) {
            return;
        }
        synchronized (LOCK) {
            List<Entry> list = loadLocked(context);
            for (int i = 0; i < list.size(); i++) {
                if (id.equals(list.get(i).id)) {
                    list.remove(i);
                    break;
                }
            }
            saveLocked(context, list);
        }
    }

    public static void clearAll(Context context) {
        synchronized (LOCK) {
            File f = new File(context.getFilesDir(), FILE_NAME);
            if (f.exists()) {
                f.delete();
            }
        }
    }

    private static List<Entry> loadLocked(Context context) {
        List<Entry> result = new ArrayList<>();
        File file = new File(context.getFilesDir(), FILE_NAME);
        if (!file.isFile()) {
            return result;
        }
        try {
            String json = readFileUtf8(file);
            JSONArray array = new JSONArray(json);
            for (int i = 0; i < array.length(); i++) {
                JSONObject obj = array.optJSONObject(i);
                if (obj == null) {
                    continue;
                }
                result.add(new Entry(
                        obj.optString("id", UUID.randomUUID().toString()),
                        obj.optLong("timestampMs", 0L),
                        ScanTool.fromName(obj.optString("tool", "NMAP")),
                        obj.optString("profileName", ""),
                        obj.optString("target", ""),
                        obj.optString("command", ""),
                        obj.optString("output", ""),
                        obj.optLong("durationMs", 0L),
                        obj.optBoolean("cancelled", false)
                ));
            }
        } catch (IOException | JSONException e) {
            Log.w(TAG, "Failed to read scan history", e);
        }
        return result;
    }

    private static void saveLocked(Context context, List<Entry> entries) {
        JSONArray array = new JSONArray();
        try {
            for (Entry e : entries) {
                JSONObject obj = new JSONObject();
                obj.put("id", e.id);
                obj.put("timestampMs", e.timestampMs);
                obj.put("tool", e.tool.name());
                obj.put("profileName", e.profileName);
                obj.put("target", e.target);
                obj.put("command", e.command);
                obj.put("output", e.output);
                obj.put("durationMs", e.durationMs);
                obj.put("cancelled", e.cancelled);
                array.put(obj);
            }
        } catch (JSONException e) {
            Log.e(TAG, "Failed to serialize scan history", e);
            return;
        }

        File dest = new File(context.getFilesDir(), FILE_NAME);
        File tmp = new File(context.getFilesDir(), FILE_NAME + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(array.toString().getBytes(StandardCharsets.UTF_8));
            out.flush();
        } catch (IOException e) {
            Log.e(TAG, "Failed to write scan history", e);
            tmp.delete();
            return;
        }
        if (!tmp.renameTo(dest)) {
            tmp.delete();
        }
    }

    private static String readFileUtf8(File file) throws IOException {
        try (FileInputStream in = new FileInputStream(file);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
    }
}
