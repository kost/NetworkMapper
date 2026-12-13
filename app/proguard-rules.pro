# NetworkMapper R8 / ProGuard rules

# Keep Fragment and ViewModel classes instantiated via reflection on recreation
-keep public class org.kost.nmap.android.networkmapper.SettingsActivity$SettingsFragment {
    public <init>();
}
-keep public class org.kost.nmap.android.networkmapper.ScanViewModel {
    public <init>(android.app.Application);
}

# Strip verbose debug/info logging in release builds
-assumenosideeffects class android.util.Log {
    public static *** v(...);
    public static *** d(...);
    public static *** i(...);
}
