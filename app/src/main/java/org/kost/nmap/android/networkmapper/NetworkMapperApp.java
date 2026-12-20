package org.kost.nmap.android.networkmapper;

import android.app.Application;

/**
 * Applies the user's saved DayNight theme before the first Activity renders.
 */
public class NetworkMapperApp extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        ThemeUtil.applySavedTheme(this);
    }
}
