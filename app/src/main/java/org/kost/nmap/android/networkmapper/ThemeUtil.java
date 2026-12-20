package org.kost.nmap.android.networkmapper;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.appcompat.app.AppCompatDelegate;
import androidx.preference.PreferenceManager;

/**
 * Shared settings helpers for app theme, terminal font size, and root usage toggle.
 */
public final class ThemeUtil {
    public static final String KEY_THEME = "pref_theme";
    public static final String KEY_FONT_SIZE = "pref_font_size";
    public static final String KEY_USE_ROOT = "pref_use_root";
    public static final String KEY_RECHECK_ROOT = "pref_recheck_root";
    public static final String KEY_COMPACT_MODE = "pref_compact_mode";
    public static final String KEY_AUTO_COMPACT_LANDSCAPE = "pref_auto_compact_landscape";
    public static final String KEY_SAVE_LAST_FORMAT = "pref_save_last_format";

    public static final String SAVE_FORMAT_XML = "xml";
    public static final String SAVE_FORMAT_ALL = "all";

    public static final String THEME_SYSTEM = "system";
    public static final String THEME_LIGHT = "light";
    public static final String THEME_DARK = "dark";

    private ThemeUtil() {
    }

    public static void applySavedTheme(Context context) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        applyTheme(prefs.getString(KEY_THEME, THEME_SYSTEM));
    }

    public static void applyTheme(String mode) {
        int nightMode;
        if (THEME_LIGHT.equals(mode)) {
            nightMode = AppCompatDelegate.MODE_NIGHT_NO;
        } else if (THEME_DARK.equals(mode)) {
            nightMode = AppCompatDelegate.MODE_NIGHT_YES;
        } else {
            nightMode = AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM;
        }
        AppCompatDelegate.setDefaultNightMode(nightMode);
    }

    public static float getTerminalFontSizeSp(SharedPreferences prefs) {
        String raw = prefs.getString(KEY_FONT_SIZE, "12");
        try {
            float sp = Float.parseFloat(raw);
            if (sp >= 8f && sp <= 24f) {
                return sp;
            }
        } catch (NumberFormatException ignored) {
        }
        return 12f;
    }

    public static boolean isUseRootEnabled(Context context) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        return prefs.getBoolean(KEY_USE_ROOT, true);
    }

    public static boolean isCompactModeSaved(SharedPreferences prefs) {
        return prefs.getBoolean(KEY_COMPACT_MODE, false);
    }

    public static void setCompactModeSaved(SharedPreferences prefs, boolean compact) {
        prefs.edit().putBoolean(KEY_COMPACT_MODE, compact).apply();
    }

    public static boolean isAutoCompactLandscapeEnabled(SharedPreferences prefs) {
        return prefs.getBoolean(KEY_AUTO_COMPACT_LANDSCAPE, true);
    }

    public static boolean isSaveAllFormatsEnabled(SharedPreferences prefs) {
        return SAVE_FORMAT_ALL.equals(prefs.getString(KEY_SAVE_LAST_FORMAT, SAVE_FORMAT_XML));
    }
}
