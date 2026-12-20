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
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Persists user-defined custom scan profiles in private storage (filesDir/custom_profiles.json).
 */
public final class CustomProfileStore {
    private static final String TAG = "NetworkMapper";
    private static final String FILE_NAME = "custom_profiles.json";
    private static final Object LOCK = new Object();

    public static final class CustomProfile {
        public final String id;
        public final ScanTool tool;
        public final String name;
        public final String args;
        public final boolean rootOnly;

        public CustomProfile(String id, ScanTool tool, String name, String args, boolean rootOnly) {
            this.id = (id != null && !id.isEmpty()) ? id : UUID.randomUUID().toString();
            this.tool = tool != null ? tool : ScanTool.NMAP;
            this.name = name != null ? name.trim() : "";
            this.args = args != null ? args.trim() : "";
            this.rootOnly = rootOnly;
        }

        public ScanProfile toScanProfile() {
            return ScanProfile.custom(id, name, args, rootOnly);
        }
    }

    private CustomProfileStore() {
    }

    public static List<CustomProfile> loadAll(Context context) {
        synchronized (LOCK) {
            return loadLocked(context);
        }
    }

    public static List<CustomProfile> loadForTool(Context context, ScanTool tool) {
        List<CustomProfile> all = loadAll(context);
        List<CustomProfile> filtered = new ArrayList<>();
        for (CustomProfile p : all) {
            if (p.tool == tool) {
                filtered.add(p);
            }
        }
        return filtered;
    }

    public static CustomProfile upsert(Context context, CustomProfile profile) {
        synchronized (LOCK) {
            List<CustomProfile> all = loadLocked(context);
            boolean replaced = false;
            for (int i = 0; i < all.size(); i++) {
                if (all.get(i).id.equals(profile.id)) {
                    all.set(i, profile);
                    replaced = true;
                    break;
                }
            }
            if (!replaced) {
                all.add(profile);
            }
            saveLocked(context, all);
            return profile;
        }
    }

    public static void deleteById(Context context, String id) {
        if (id == null) {
            return;
        }
        synchronized (LOCK) {
            List<CustomProfile> all = loadLocked(context);
            for (int i = 0; i < all.size(); i++) {
                if (id.equals(all.get(i).id)) {
                    all.remove(i);
                    break;
                }
            }
            saveLocked(context, all);
        }
    }

    private static List<CustomProfile> loadLocked(Context context) {
        List<CustomProfile> result = new ArrayList<>();
        File file = new File(context.getFilesDir(), FILE_NAME);
        if (!file.isFile()) {
            return result;
        }
        try {
            String json = readFileUtf8(file);
            JSONArray array = new JSONArray(json);
            for (int i = 0; i < array.length(); i++) {
                JSONObject obj = array.optJSONObject(i);
                if (obj == null) continue;
                String name = obj.optString("name", "").trim();
                if (name.isEmpty()) continue;
                result.add(new CustomProfile(
                        obj.optString("id", UUID.randomUUID().toString()),
                        ScanTool.fromName(obj.optString("tool", "NMAP")),
                        name,
                        obj.optString("args", ""),
                        obj.optBoolean("rootOnly", false)));
            }
        } catch (IOException | JSONException e) {
            Log.w(TAG, "Failed to read custom profiles", e);
        }
        return result;
    }

    private static void saveLocked(Context context, List<CustomProfile> profiles) {
        JSONArray array = new JSONArray();
        try {
            for (CustomProfile p : profiles) {
                JSONObject obj = new JSONObject();
                obj.put("id", p.id);
                obj.put("tool", p.tool.name());
                obj.put("name", p.name);
                obj.put("args", p.args);
                obj.put("rootOnly", p.rootOnly);
                array.put(obj);
            }
        } catch (JSONException e) {
            Log.e(TAG, "Failed to serialize custom profiles", e);
            return;
        }

        File dest = new File(context.getFilesDir(), FILE_NAME);
        File tmp = new File(context.getFilesDir(), FILE_NAME + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(array.toString().getBytes(StandardCharsets.UTF_8));
            out.flush();
        } catch (IOException e) {
            Log.e(TAG, "Failed to write custom profiles", e);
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
