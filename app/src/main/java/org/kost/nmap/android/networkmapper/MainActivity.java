package org.kost.nmap.android.networkmapper;

import android.Manifest;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.os.Build;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.KeyEvent;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.ArrayAdapter;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.EdgeToEdge;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.app.ActivityCompat;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.lifecycle.ViewModelProvider;
import androidx.preference.PreferenceManager;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.progressindicator.LinearProgressIndicator;
import com.google.android.material.textfield.MaterialAutoCompleteTextView;
import com.google.android.material.textfield.TextInputEditText;

import java.io.File;
import java.util.ArrayList;
import java.util.List;


public class MainActivity extends AppCompatActivity {
    private static final int REQ_POST_NOTIFICATIONS = 101;
    private static final int AUTO_SCROLL_THRESHOLD_PX = 64;
    private static final String STATE_PROFILE_INDEX = "selectedProfileIndex";
    private static final String STATE_NOTIF_REQUESTED = "notifPermRequested";

    private TextView outputView;
    private TextView commandPreview;
    private TextInputEditText editText;
    private ScrollView scrollView;
    private MaterialAutoCompleteTextView profileDropdown;
    private MaterialButton scanButton;
    private LinearProgressIndicator progressBar;

    private SharedPreferences sharedPrefs;
    private ScanViewModel viewModel;
    private int selectedProfileIndex = 0;
    private boolean notificationPermissionRequested;
    private boolean autoScroll = true;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        EdgeToEdge.enable(this);
        super.onCreate(savedInstanceState);

        sharedPrefs = PreferenceManager.getDefaultSharedPreferences(this);
        setContentView(R.layout.activity_main);

        MaterialToolbar toolbar = findViewById(R.id.toolbar);
        setSupportActionBar(toolbar);

        final View appBar = findViewById(R.id.appBar);
        final View contentContainer = findViewById(R.id.contentContainer);
        final int basePadL = contentContainer.getPaddingLeft();
        final int basePadT = contentContainer.getPaddingTop();
        final int basePadR = contentContainer.getPaddingRight();
        final int basePadB = contentContainer.getPaddingBottom();
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.rootLayout), (v, windowInsets) -> {
            Insets bars = windowInsets.getInsets(WindowInsetsCompat.Type.systemBars()
                    | WindowInsetsCompat.Type.displayCutout() | WindowInsetsCompat.Type.ime());
            appBar.setPadding(bars.left, bars.top, bars.right, 0);
            contentContainer.setPadding(
                    basePadL + bars.left,
                    basePadT,
                    basePadR + bars.right,
                    basePadB + bars.bottom);
            return WindowInsetsCompat.CONSUMED;
        });

        outputView = findViewById(R.id.outputView);
        commandPreview = findViewById(R.id.commandPreview);
        editText = findViewById(R.id.editText);
        scrollView = findViewById(R.id.scrollView);
        profileDropdown = findViewById(R.id.profileDropdown);
        scanButton = findViewById(R.id.scanButton);
        progressBar = findViewById(R.id.progressBar);

        if (savedInstanceState != null) {
            selectedProfileIndex = savedInstanceState.getInt(STATE_PROFILE_INDEX, 0);
            if (selectedProfileIndex < 0 || selectedProfileIndex >= ScanProfile.ALL.size()) {
                selectedProfileIndex = 0;
            }
            notificationPermissionRequested = savedInstanceState.getBoolean(STATE_NOTIF_REQUESTED, false);
        }

        viewModel = new ViewModelProvider(this).get(ScanViewModel.class);

        setupInputs();
        setupAutoScroll();
        observeViewModel();
        refreshProfileDropdown(viewModel.isRootAvailable());
        updateCommandPreview();
    }

    @Override
    protected void onResume() {
        super.onResume();
        updateCommandPreview();
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        outState.putInt(STATE_PROFILE_INDEX, selectedProfileIndex);
        outState.putBoolean(STATE_NOTIF_REQUESTED, notificationPermissionRequested);
        super.onSaveInstanceState(outState);
    }

    private void setupInputs() {
        scanButton.setOnClickListener(this::onScanButtonClick);

        profileDropdown.setOnItemClickListener((parent, view, position, id) -> {
            selectedProfileIndex = position;
            updateCommandPreview();
        });

        editText.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                updateCommandPreview();
            }
        });

        editText.setOnEditorActionListener((v, actionId, event) -> {
            boolean isGo = actionId == EditorInfo.IME_ACTION_GO
                    || actionId == EditorInfo.IME_ACTION_DONE
                    || (event != null
                        && event.getKeyCode() == KeyEvent.KEYCODE_ENTER
                        && event.getAction() == KeyEvent.ACTION_DOWN);
            if (isGo && !viewModel.isScanActive()) {
                hideKeyboard();
                onScanButtonClick(scanButton);
                return true;
            }
            return false;
        });
    }

    private void setupAutoScroll() {
        scrollView.setOnScrollChangeListener((v, scrollX, scrollY, oldScrollX, oldScrollY) -> {
            View child = scrollView.getChildAt(0);
            if (child != null) {
                int distanceFromBottom = child.getBottom() - (scrollView.getHeight() + scrollY);
                autoScroll = distanceFromBottom <= AUTO_SCROLL_THRESHOLD_PX;
            }
        });
    }

    private void refreshProfileDropdown(boolean hasRoot) {
        List<String> labels = new ArrayList<>(ScanProfile.ALL.size());
        for (ScanProfile profile : ScanProfile.ALL) {
            labels.add(profile.getDisplayLabel(hasRoot));
        }
        ArrayAdapter<String> adapter = new ArrayAdapter<>(
                this, android.R.layout.simple_list_item_1, labels);
        profileDropdown.setAdapter(adapter);
        profileDropdown.setText(labels.get(selectedProfileIndex), false);
    }

    private void observeViewModel() {
        viewModel.getOutput().observe(this, text -> {
            outputView.setText(text != null ? text : "");
            if (autoScroll) {
                scrollToBottom();
            }
        });

        viewModel.hasRoot().observe(this, hasRoot -> {
            refreshProfileDropdown(Boolean.TRUE.equals(hasRoot));
            updateCommandPreview();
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
                progressBar.setProgressCompat(extractProgress[0], false);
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
            applyButtonColors(com.google.android.material.R.attr.colorError,
                    com.google.android.material.R.attr.colorOnError);
        } else if (scanning) {
            scanButton.setText(getString(R.string.scanbutton_stop));
            scanButton.setEnabled(true);
            applyButtonColors(com.google.android.material.R.attr.colorError,
                    com.google.android.material.R.attr.colorOnError);
        } else {
            scanButton.setText(getString(R.string.scanbtn));
            scanButton.setEnabled(dataReady);
            applyButtonColors(androidx.appcompat.R.attr.colorPrimary,
                    com.google.android.material.R.attr.colorOnPrimary);
        }
    }

    private void applyButtonColors(int bgAttr, int fgAttr) {
        int bgColor = MaterialColors.getColor(scanButton, bgAttr);
        int fgColor = MaterialColors.getColor(scanButton, fgAttr);
        scanButton.setBackgroundTintList(ColorStateList.valueOf(bgColor));
        scanButton.setTextColor(fgColor);
    }

    private void updateCommandPreview() {
        boolean hasRoot = viewModel != null && viewModel.isRootAvailable();
        ScanProfile profile = ScanProfile.ALL.get(selectedProfileIndex);
        String defaultopts = sharedPrefs.getString("pref_defaultopts", getString(R.string.pref_default_defaultopts));
        Editable editable = editText.getText();
        String targetInput = editable != null ? editable.toString() : "";

        List<String> previewArgs = new ArrayList<>();
        previewArgs.add(hasRoot ? "su -c nmap" : "nmap");
        previewArgs.addAll(ProcessUtil.splitArgs(defaultopts));
        previewArgs.addAll(ProcessUtil.splitArgs(profile.getArgs(hasRoot)));
        previewArgs.addAll(ProcessUtil.splitArgs(targetInput));
        commandPreview.setText(ProcessUtil.formatCommandForDisplay(previewArgs));
    }

    private void hideKeyboard() {
        InputMethodManager imm = (InputMethodManager) getSystemService(INPUT_METHOD_SERVICE);
        if (imm != null) {
            imm.hideSoftInputFromWindow(editText.getWindowToken(), 0);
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

        hideKeyboard();
        requestNotificationPermissionIfNeeded();
        autoScroll = true;

        File dataDir = NmapBinUtil.getDataDir(this);
        boolean hasRoot = viewModel.isRootAvailable();
        ScanProfile profile = ScanProfile.ALL.get(selectedProfileIndex);
        if (profile.isRootOnly() && !hasRoot) {
            viewModel.appendOutput(getString(R.string.info_root_required_profile));
        }

        String defaultopts = sharedPrefs.getString("pref_defaultopts", getString(R.string.pref_default_defaultopts));
        boolean autoDns = sharedPrefs.getBoolean("pref_auto_dns", true);
        Editable editable = editText.getText();
        String targetInput = editable != null ? editable.toString() : "";

        List<String> defaultArgList = ProcessUtil.splitArgs(defaultopts);
        List<String> profileArgList = ProcessUtil.splitArgs(profile.getArgs(hasRoot));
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
            startActivity(new Intent(getApplicationContext(), SettingsActivity.class));
        } else if (id == R.id.action_clear) {
            viewModel.clearOutput();
            autoScroll = true;
        } else if (id == R.id.action_share) {
            Intent sendIntent = new Intent(Intent.ACTION_SEND);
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
            autoScroll = true;
            viewModel.appendOutput(NetUtil.getIPs());
        } else if (id == R.id.action_about) {
            String aboutText = getString(R.string.aboutdlg_text) +
                    "\nBundled Nmap: " + NmapAssetUtil.getBundledNmapVersion(this);
            new MaterialAlertDialogBuilder(this)
                    .setTitle(R.string.aboutdlg_title)
                    .setMessage(aboutText)
                    .setPositiveButton(android.R.string.ok, null)
                    .show();
        }
        return super.onOptionsItemSelected(item);
    }

    private void scrollToBottom() {
        scrollView.post(() -> {
            View child = scrollView.getChildAt(0);
            if (child != null) {
                scrollView.smoothScrollTo(0, child.getBottom());
            }
        });
    }
}
