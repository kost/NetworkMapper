package org.kost.nmap.android.networkmapper;

import android.os.Bundle;
import android.view.MenuItem;
import android.view.View;
import android.widget.Toast;

import androidx.activity.EdgeToEdge;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.preference.EditTextPreference;
import androidx.preference.ListPreference;
import androidx.preference.Preference;
import androidx.preference.PreferenceFragmentCompat;
import androidx.preference.SwitchPreferenceCompat;

import com.google.android.material.appbar.MaterialToolbar;

/**
 * Application settings.
 */
public class SettingsActivity extends AppCompatActivity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        EdgeToEdge.enable(this);
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_settings);

        MaterialToolbar toolbar = findViewById(R.id.settingsToolbar);
        setSupportActionBar(toolbar);
        if (getSupportActionBar() != null) {
            getSupportActionBar().setDisplayHomeAsUpEnabled(true);
        }

        View appBar = findViewById(R.id.settingsAppBar);
        View container = findViewById(R.id.settings_container);
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.settingsRoot), (v, windowInsets) -> {
            Insets bars = windowInsets.getInsets(WindowInsetsCompat.Type.systemBars()
                    | WindowInsetsCompat.Type.displayCutout() | WindowInsetsCompat.Type.ime());
            appBar.setPadding(bars.left, bars.top, bars.right, 0);
            container.setPadding(bars.left, 0, bars.right, bars.bottom);
            return WindowInsetsCompat.CONSUMED;
        });

        if (savedInstanceState == null) {
            getSupportFragmentManager()
                    .beginTransaction()
                    .replace(R.id.settings_container, new SettingsFragment())
                    .commit();
        }
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            getOnBackPressedDispatcher().onBackPressed();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    public static class SettingsFragment extends PreferenceFragmentCompat {
        @Override
        public void onCreatePreferences(Bundle savedInstanceState, String rootKey) {
            setPreferencesFromResource(R.xml.pref_general, rootKey);
            bindSummary("pref_defaultopts");

            ListPreference themePref = findPreference(ThemeUtil.KEY_THEME);
            if (themePref != null) {
                themePref.setOnPreferenceChangeListener((pref, newValue) -> {
                    ThemeUtil.applyTheme(String.valueOf(newValue));
                    return true;
                });
            }

            SwitchPreferenceCompat useRootPref = findPreference(ThemeUtil.KEY_USE_ROOT);
            if (useRootPref != null) {
                useRootPref.setOnPreferenceChangeListener((pref, newValue) -> {
                    boolean enabled = Boolean.TRUE.equals(newValue);
                    ScanSession.getInstance().setRootPreferenceEnabled(enabled);
                    return true;
                });
            }

            Preference recheckPref = findPreference(ThemeUtil.KEY_RECHECK_ROOT);
            if (recheckPref != null) {
                updateRootSummary(recheckPref, ScanSession.getInstance().isRootDetected());
                recheckPref.setOnPreferenceClickListener(pref -> {
                    pref.setSummary(R.string.pref_summary_root_checking);
                    ScanSession.getInstance().recheckRoot(requireContext(), gotRoot -> {
                        if (isAdded()) {
                            updateRootSummary(pref, gotRoot);
                            Toast.makeText(
                                    requireContext(),
                                    gotRoot ? R.string.info_gotroot : R.string.info_noroot,
                                    Toast.LENGTH_SHORT).show();
                        }
                    });
                    return true;
                });
            }
        }

        private void updateRootSummary(Preference pref, boolean detected) {
            pref.setSummary(detected
                    ? R.string.pref_summary_root_detected
                    : R.string.pref_summary_root_not_detected);
        }

        private void bindSummary(String key) {
            EditTextPreference pref = findPreference(key);
            if (pref != null) {
                pref.setIconSpaceReserved(false);
                pref.setSummaryProvider(EditTextPreference.SimpleSummaryProvider.getInstance());
            }
        }
    }
}
