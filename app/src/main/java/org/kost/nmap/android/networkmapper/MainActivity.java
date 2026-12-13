package org.kost.nmap.android.networkmapper;

import android.Manifest;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;
import androidx.core.app.ActivityCompat;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.lifecycle.ViewModelProvider;
import androidx.preference.PreferenceManager;

import java.io.File;
import java.util.ArrayList;
import java.util.List;


public class MainActivity extends AppCompatActivity {
    private static final int REQ_POST_NOTIFICATIONS = 101;

    private TextView outputView;
    private EditText editText;
    private ScrollView scrollView;
    private Spinner spinner;
    private Button scanButton;
    private ProgressBar progressBar;

    private SharedPreferences sharedPrefs;
    private ScanViewModel viewModel;
    private boolean notificationPermissionRequested;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        sharedPrefs = PreferenceManager.getDefaultSharedPreferences(this);
        setContentView(R.layout.activity_main);

        // Android 15+ (targetSdk 35+) always draws edge-to-edge: keep content clear of system bars and IME
        final View rootView = findViewById(R.id.rootLayout);
        final int basePadL = rootView.getPaddingLeft(), basePadT = rootView.getPaddingTop();
        final int basePadR = rootView.getPaddingRight(), basePadB = rootView.getPaddingBottom();
        ViewCompat.setOnApplyWindowInsetsListener(rootView, (v, windowInsets) -> {
            Insets bars = windowInsets.getInsets(WindowInsetsCompat.Type.systemBars()
                    | WindowInsetsCompat.Type.displayCutout() | WindowInsetsCompat.Type.ime());
            v.setPadding(basePadL + bars.left, basePadT + bars.top, basePadR + bars.right, basePadB + bars.bottom);
            return WindowInsetsCompat.CONSUMED;
        });

        outputView = findViewById(R.id.outputView);
        editText = findViewById(R.id.editText);
        scrollView = findViewById(R.id.scrollView);
        spinner = findViewById(R.id.spinner);
        scanButton = findViewById(R.id.scanButton);
        progressBar = findViewById(R.id.progressBar);

        if (savedInstanceState != null) {
            notificationPermissionRequested = savedInstanceState.getBoolean("notifPermRequested", false);
        }

        viewModel = new ViewModelProvider(this).get(ScanViewModel.class);
        observeViewModel();
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        outState.putBoolean("notifPermRequested", notificationPermissionRequested);
        super.onSaveInstanceState(outState);
    }

    private void observeViewModel() {
        viewModel.getOutput().observe(this, text -> {
            outputView.setText(text != null ? text : "");
            scrollToBottom();
        });

        viewModel.isScanning().observe(this, scanning -> updateControls());
        viewModel.isCanceling().observe(this, canceling -> updateControls());
        viewModel.isDataReady().observe(this, ready -> updateControls());
        viewModel.getExtractProgress().observe(this, progress -> updateControls());

        viewModel.getEventMessageRes().observe(this, msgRes -> {
            if (msgRes != null) {
                Toast.makeText(this, getString(msgRes), Toast.LENGTH_SHORT).show();
                viewModel.consumeEvent();
            }
        });
    }

    private void updateControls() {
        boolean scanning = Boolean.TRUE.equals(viewModel.isScanning().getValue());
        boolean canceling = Boolean.TRUE.equals(viewModel.isCanceling().getValue());
        boolean dataReady = Boolean.TRUE.equals(viewModel.isDataReady().getValue());
        int[] extractProgress = viewModel.getExtractProgress().getValue();

        if (extractProgress != null) {
            progressBar.setVisibility(View.VISIBLE);
            if (extractProgress[1] > 0) {
                progressBar.setIndeterminate(false);
                progressBar.setMax(extractProgress[1]);
                progressBar.setProgress(extractProgress[0]);
            } else {
                progressBar.setIndeterminate(true);
            }
        } else if (scanning || canceling) {
            progressBar.setVisibility(View.VISIBLE);
            progressBar.setIndeterminate(true);
        } else {
            progressBar.setVisibility(View.GONE);
        }

        if (canceling) {
            scanButton.setText(getString(R.string.scanbutton_stopping));
            scanButton.setEnabled(false);
        } else if (scanning) {
            scanButton.setText(getString(R.string.scanbutton_stop));
            scanButton.setEnabled(true);
        } else {
            scanButton.setText(getString(R.string.scanbtn));
            scanButton.setEnabled(dataReady);
        }
    }

    private void requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                && !notificationPermissionRequested
                && ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            notificationPermissionRequested = true;
            ActivityCompat.requestPermissions(
                    this,
                    new String[]{Manifest.permission.POST_NOTIFICATIONS},
                    REQ_POST_NOTIFICATIONS);
        }
    }

    public void onScanButtonClick(View v) {
        if (viewModel.isScanActive()) {
            viewModel.cancelScan();
            return;
        }

        if (!viewModel.isAssetsReady()) {
            Toast.makeText(this, getString(R.string.dlg_progress_title_extraction), Toast.LENGTH_SHORT).show();
            return;
        }

        String nmapbin = NmapBinUtil.determineNmapBinLocation(this);
        if (!new File(nmapbin).canExecute()) {
            viewModel.appendOutput(getString(R.string.info_binary_notok) + nmapbin + "\n");
            return;
        }

        requestNotificationPermissionIfNeeded();

        File dataDir = NmapBinUtil.getDataDir(this);

        String[] scanSwitches = getResources().getStringArray(R.array.scan_values_array);
        String profileopt = scanSwitches[spinner.getSelectedItemPosition()];
        String defaultopts = sharedPrefs.getString("pref_defaultopts", getString(R.string.pref_default_defaultopts));
        boolean autoDns = sharedPrefs.getBoolean("pref_auto_dns", true);
        String targetInput = editText.getText().toString();

        List<String> defaultArgList = ProcessUtil.splitArgs(defaultopts);
        List<String> profileArgList = ProcessUtil.splitArgs(profileopt);
        List<String> userArgList = ProcessUtil.splitArgs(targetInput);

        List<String> argv = new ArrayList<>();
        argv.add(nmapbin);
        argv.add("--datadir");
        argv.add(dataDir.getAbsolutePath());

        if (autoDns && !NetUtil.hasExplicitDnsOption(defaultArgList, profileArgList, userArgList)) {
            argv.addAll(NetUtil.buildDnsArgs(this));
        }

        argv.addAll(defaultArgList);
        argv.addAll(profileArgList);
        argv.addAll(userArgList);

        String displayCmd = ProcessUtil.formatCommandForDisplay(argv);
        viewModel.startScan(this, argv, targetInput.trim(), displayCmd);
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        getMenuInflater().inflate(R.menu.menu_main, menu);
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        int id = item.getItemId();

        if (id == R.id.action_settings) {
            Intent i = new Intent(getApplicationContext(), SettingsActivity.class);
            startActivity(i);
        } else if (id == R.id.action_clear) {
            viewModel.clearOutput();
        } else if (id == R.id.action_share) {
            Intent sendIntent = new Intent();
            sendIntent.setAction(Intent.ACTION_SEND);
            sendIntent.putExtra(Intent.EXTRA_TEXT, outputView.getText());
            sendIntent.setType("text/plain");
            startActivity(Intent.createChooser(sendIntent, getText(R.string.share_to)));
        } else if (id == R.id.action_copy2clipboard) {
            ClipboardManager clipboard = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (clipboard != null) {
                ClipData clip = ClipData.newPlainText(getString(R.string.clipboard_title), outputView.getText());
                clipboard.setPrimaryClip(clip);
                Toast.makeText(getApplicationContext(), getString(R.string.toast_copy2cliboard), Toast.LENGTH_SHORT).show();
            }
        } else if (id == R.id.action_displayip) {
            viewModel.appendOutput(NetUtil.getIPs());
        } else if (id == R.id.action_about) {
            String aboutText = getString(R.string.aboutdlg_text) +
                    "\nBundled Nmap: " + NmapAssetUtil.getBundledNmapVersion(this);
            AlertDialog.Builder aboutbuilder = new AlertDialog.Builder(this);
            AlertDialog aboutdlg = aboutbuilder.setTitle(getString(R.string.aboutdlg_title))
                    .setMessage(aboutText).create();
            aboutdlg.show();
        }
        return super.onOptionsItemSelected(item);
    }

    private void scrollToBottom() {
        scrollView.post(() -> scrollView.smoothScrollTo(0, outputView.getBottom()));
    }
}
