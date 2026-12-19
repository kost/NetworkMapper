package org.kost.nmap.android.networkmapper;

import android.Manifest;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.net.Uri;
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
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.app.ActivityCompat;
import androidx.core.content.ContextCompat;
import androidx.core.content.pm.PackageInfoCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.lifecycle.ViewModelProvider;
import androidx.preference.PreferenceManager;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.button.MaterialButtonToggleGroup;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.progressindicator.LinearProgressIndicator;
import com.google.android.material.textfield.MaterialAutoCompleteTextView;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;


public class MainActivity extends AppCompatActivity {
    private static final int REQ_POST_NOTIFICATIONS = 101;
    private static final int AUTO_SCROLL_THRESHOLD_PX = 64;
    private static final String STATE_TOOL = "selectedTool";
    private static final String STATE_PROFILE_INDEX = "selectedProfileIndex";
    private static final String STATE_NOTIF_REQUESTED = "notifPermRequested";

    private TextView outputView;
    private TextView commandPreview;
    private TextInputLayout targetInputLayout;
    private TextInputEditText editText;
    private ScrollView scrollView;
    private MaterialButtonToggleGroup toolToggleGroup;
    private MaterialAutoCompleteTextView profileDropdown;
    private MaterialButton scanButton;
    private LinearProgressIndicator progressBar;

    private SharedPreferences sharedPrefs;
    private ScanViewModel viewModel;
    private ScanTool selectedTool = ScanTool.NMAP;
    private int selectedProfileIndex = 0;
    private boolean notificationPermissionRequested;
    private boolean autoScroll = true;

    private final ActivityResultLauncher<String> exportTextLauncher =
            registerForActivityResult(new ActivityResultContracts.CreateDocument("text/plain"),
                    this::writeTextExport);

    private final ActivityResultLauncher<String> exportXmlLauncher =
            registerForActivityResult(new ActivityResultContracts.CreateDocument("application/xml"),
                    this::writeXmlExport);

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
        targetInputLayout = findViewById(R.id.targetInputLayout);
        editText = findViewById(R.id.editText);
        scrollView = findViewById(R.id.scrollView);
        toolToggleGroup = findViewById(R.id.toolToggleGroup);
        profileDropdown = findViewById(R.id.profileDropdown);
        scanButton = findViewById(R.id.scanButton);
        progressBar = findViewById(R.id.progressBar);

        if (savedInstanceState != null) {
            selectedTool = ScanTool.fromName(savedInstanceState.getString(STATE_TOOL, ScanTool.NMAP.name()));
            selectedProfileIndex = clampProfileIndex(selectedTool, savedInstanceState.getInt(STATE_PROFILE_INDEX, 0));
            notificationPermissionRequested = savedInstanceState.getBoolean(STATE_NOTIF_REQUESTED, false);
        }

        viewModel = new ViewModelProvider(this).get(ScanViewModel.class);

        setupInputs();
        setupAutoScroll();
        observeViewModel();
        syncToolSelectionUi();
        refreshProfileDropdown(viewModel.isRootAvailable());
        updateCommandPreview();
        updateControls();
    }

    @Override
    protected void onResume() {
        super.onResume();
        updateCommandPreview();
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        outState.putString(STATE_TOOL, selectedTool.name());
        outState.putInt(STATE_PROFILE_INDEX, selectedProfileIndex);
        outState.putBoolean(STATE_NOTIF_REQUESTED, notificationPermissionRequested);
        super.onSaveInstanceState(outState);
    }

    private int clampProfileIndex(ScanTool tool, int index) {
        int size = ScanProfile.forTool(tool).size();
        return (index >= 0 && index < size) ? index : 0;
    }

    private void syncToolSelectionUi() {
        int buttonId;
        switch (selectedTool) {
            case NPING:
                buttonId = R.id.btnToolNping;
                break;
            case NCAT:
                buttonId = R.id.btnToolNcat;
                break;
            case NMAP:
            default:
                buttonId = R.id.btnToolNmap;
                break;
        }
        if (toolToggleGroup.getCheckedButtonId() != buttonId) {
            toolToggleGroup.check(buttonId);
        }
        targetInputLayout.setHint(getString(selectedTool.getTargetHintRes()));
    }

    private void setupInputs() {
        toolToggleGroup.addOnButtonCheckedListener((group, checkedId, isChecked) -> {
            if (!isChecked) {
                return;
            }
            ScanTool nextTool;
            if (checkedId == R.id.btnToolNping) {
                nextTool = ScanTool.NPING;
            } else if (checkedId == R.id.btnToolNcat) {
                nextTool = ScanTool.NCAT;
            } else {
                nextTool = ScanTool.NMAP;
            }
            if (nextTool != selectedTool) {
                selectedTool = nextTool;
                selectedProfileIndex = 0;
                targetInputLayout.setHint(getString(selectedTool.getTargetHintRes()));
                refreshProfileDropdown(viewModel.isRootAvailable());
                updateCommandPreview();
                updateControls();
            }
        });

        scanButton.setOnClickListener(this::onScanButtonClick);

        profileDropdown.setOnItemClickListener((parent, view, position, id) -> {
            selectedProfileIndex = clampProfileIndex(selectedTool, position);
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

    private void fillLocalSubnet() {
        List<String> subnets = NetUtil.detectLocalSubnets(this);
        if (subnets.isEmpty()) {
            Toast.makeText(this, getString(R.string.toast_lan_not_found), Toast.LENGTH_SHORT).show();
            return;
        }
        if (subnets.size() == 1) {
            applySubnetTarget(subnets.get(0));
            return;
        }
        String[] items = subnets.toArray(new String[0]);
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.lan_picker_title)
                .setItems(items, (dialog, which) -> applySubnetTarget(items[which]))
                .show();
    }

    private void applySubnetTarget(String cidr) {
        editText.setText(cidr);
        Editable text = editText.getText();
        if (text != null) {
            editText.setSelection(text.length());
        }
        Toast.makeText(this, getString(R.string.toast_lan_filled, cidr), Toast.LENGTH_SHORT).show();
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
        List<ScanProfile> profiles = ScanProfile.forTool(selectedTool);
        selectedProfileIndex = clampProfileIndex(selectedTool, selectedProfileIndex);
        List<String> labels = new ArrayList<>(profiles.size());
        for (ScanProfile profile : profiles) {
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
            int idleLabel = selectedTool == ScanTool.NMAP ? R.string.scanbtn : R.string.runbtn;
            scanButton.setText(getString(idleLabel));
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
        List<ScanProfile> profiles = ScanProfile.forTool(selectedTool);
        ScanProfile profile = profiles.get(clampProfileIndex(selectedTool, selectedProfileIndex));
        Editable editable = editText.getText();
        String targetInput = editable != null ? editable.toString() : "";

        List<String> previewArgs = new ArrayList<>();
        previewArgs.add((hasRoot ? "su -c " : "") + selectedTool.getCliName());
        if (selectedTool == ScanTool.NMAP) {
            String defaultopts = sharedPrefs.getString("pref_defaultopts", getString(R.string.pref_default_defaultopts));
            previewArgs.addAll(ProcessUtil.splitArgs(defaultopts));
        }
        String profilePreviewArgs = profile.getArgs(hasRoot).replace(ScanProfile.CA_BUNDLE_TOKEN, "ca-bundle.crt");
        previewArgs.addAll(ProcessUtil.splitArgs(profilePreviewArgs));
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

        String binPath = selectedTool.getBinaryPath(this);
        if (!new File(binPath).canExecute()) {
            viewModel.appendOutput(getString(R.string.info_binary_notok) + binPath + "\n");
            return;
        }

        hideKeyboard();
        requestNotificationPermissionIfNeeded();
        autoScroll = true;

        File dataDir = NmapBinUtil.getDataDir(this);
        boolean hasRoot = viewModel.isRootAvailable();
        List<ScanProfile> profiles = ScanProfile.forTool(selectedTool);
        ScanProfile profile = profiles.get(clampProfileIndex(selectedTool, selectedProfileIndex));
        if (profile.isRootOnly() && !hasRoot) {
            viewModel.appendOutput(getString(R.string.info_root_required_profile));
        }

        Editable editable = editText.getText();
        String targetInput = editable != null ? editable.toString() : "";
        List<String> profileArgList = ProcessUtil.splitArgs(profile.getResolvedArgs(hasRoot, dataDir));
        List<String> userArgList = ProcessUtil.splitArgs(targetInput);

        List<String> argv = new ArrayList<>();
        argv.add(binPath);

        if (selectedTool == ScanTool.NMAP) {
            String defaultopts = sharedPrefs.getString("pref_defaultopts", getString(R.string.pref_default_defaultopts));
            boolean autoDns = sharedPrefs.getBoolean("pref_auto_dns", true);
            List<String> defaultArgList = ProcessUtil.splitArgs(defaultopts);

            argv.add("--datadir");
            argv.add(dataDir.getAbsolutePath());

            if (autoDns && !NetUtil.hasExplicitDnsOption(defaultArgList, profileArgList, userArgList)) {
                argv.addAll(NetUtil.buildDnsArgs(this));
            }

            if (!NetUtil.hasExplicitXmlOutputOption(defaultArgList, profileArgList, userArgList)) {
                File xmlOut = ScanHistoryStore.getLastXmlFile(this);
                argv.add("-oX");
                argv.add(xmlOut.getAbsolutePath());
            }

            argv.addAll(defaultArgList);
        }

        argv.addAll(profileArgList);
        argv.addAll(userArgList);

        String displayCmd = ProcessUtil.formatCommandForDisplay(argv);
        viewModel.startScan(this, selectedTool, profile.getName(), argv, targetInput.trim(), displayCmd);
    }

    private void showHistoryDialog() {
        List<ScanHistoryStore.Entry> entries = ScanHistoryStore.loadAll(this);
        if (entries.isEmpty()) {
            new MaterialAlertDialogBuilder(this)
                    .setTitle(R.string.history_title)
                    .setMessage(R.string.history_empty)
                    .setPositiveButton(android.R.string.ok, null)
                    .show();
            return;
        }

        SimpleDateFormat fmt = new SimpleDateFormat("MMM d, HH:mm", Locale.getDefault());
        String[] labels = new String[entries.size()];
        for (int i = 0; i < entries.size(); i++) {
            ScanHistoryStore.Entry e = entries.get(i);
            String target = e.target.isEmpty() ? "(no target)" : e.target;
            String dur = String.format(Locale.US, "%.1fs", e.durationMs / 1000.0);
            String status = e.cancelled ? " • " + getString(R.string.history_status_canceled) : "";
            labels[i] = "[" + e.tool.getDisplayName() + "] " + target + "\n"
                    + fmt.format(new Date(e.timestampMs)) + "  (" + dur + status + ")";
        }

        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.history_title)
                .setItems(labels, (dialog, which) -> showHistoryEntryActions(entries.get(which)))
                .setNeutralButton(R.string.history_clear_all, (dialog, which) -> {
                    ScanHistoryStore.clearAll(this);
                    Toast.makeText(this, R.string.history_empty, Toast.LENGTH_SHORT).show();
                })
                .setPositiveButton(android.R.string.cancel, null)
                .show();
    }

    private void showHistoryEntryActions(ScanHistoryStore.Entry entry) {
        String title = "[" + entry.tool.getDisplayName() + "] "
                + (entry.target.isEmpty() ? entry.profileName : entry.target);
        String[] actions = new String[]{
                getString(R.string.history_action_view),
                getString(R.string.history_action_rerun),
                getString(R.string.history_action_delete)
        };
        new MaterialAlertDialogBuilder(this)
                .setTitle(title)
                .setItems(actions, (dialog, which) -> {
                    if (which == 0) {
                        autoScroll = false;
                        String header = getString(R.string.info_executing) + entry.command + "\n";
                        viewModel.setOutput(header + entry.output);
                    } else if (which == 1) {
                        restoreEntryInputs(entry);
                        if (!viewModel.isScanActive()) {
                            onScanButtonClick(scanButton);
                        }
                    } else if (which == 2) {
                        ScanHistoryStore.deleteById(this, entry.id);
                    }
                })
                .show();
    }

    private void restoreEntryInputs(ScanHistoryStore.Entry entry) {
        selectedTool = entry.tool;
        List<ScanProfile> profiles = ScanProfile.forTool(selectedTool);
        selectedProfileIndex = 0;
        for (int i = 0; i < profiles.size(); i++) {
            if (profiles.get(i).getName().equals(entry.profileName)) {
                selectedProfileIndex = i;
                break;
            }
        }
        syncToolSelectionUi();
        refreshProfileDropdown(viewModel.isRootAvailable());
        editText.setText(entry.target);
        updateCommandPreview();
        updateControls();
    }

    private void showExportDialog() {
        String[] options = new String[]{
                getString(R.string.export_text_option),
                getString(R.string.export_xml_option)
        };
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.export_title)
                .setItems(options, (dialog, which) -> {
                    String stamp = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date());
                    if (which == 0) {
                        CharSequence current = outputView.getText();
                        if (current == null || current.length() == 0) {
                            Toast.makeText(this, R.string.toast_export_empty, Toast.LENGTH_SHORT).show();
                            return;
                        }
                        exportTextLauncher.launch("networkmapper-" + stamp + ".txt");
                    } else {
                        File xmlFile = ScanHistoryStore.getLastXmlFile(this);
                        if (!xmlFile.isFile() || xmlFile.length() == 0) {
                            Toast.makeText(this, R.string.toast_export_no_xml, Toast.LENGTH_SHORT).show();
                            return;
                        }
                        exportXmlLauncher.launch("nmap-scan-" + stamp + ".xml");
                    }
                })
                .show();
    }

    private void writeTextExport(Uri uri) {
        if (uri == null) {
            return;
        }
        try (OutputStream out = getContentResolver().openOutputStream(uri)) {
            if (out == null) {
                throw new IOException("Unable to open destination");
            }
            out.write(outputView.getText().toString().getBytes(StandardCharsets.UTF_8));
            out.flush();
            Toast.makeText(this, R.string.toast_export_ok, Toast.LENGTH_SHORT).show();
        } catch (IOException e) {
            Toast.makeText(this, getString(R.string.toast_export_error, e.getMessage()), Toast.LENGTH_LONG).show();
        }
    }

    private void writeXmlExport(Uri uri) {
        if (uri == null) {
            return;
        }
        File xmlFile = ScanHistoryStore.getLastXmlFile(this);
        try (FileInputStream in = new FileInputStream(xmlFile);
             OutputStream out = getContentResolver().openOutputStream(uri)) {
            if (out == null) {
                throw new IOException("Unable to open destination");
            }
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            out.flush();
            Toast.makeText(this, R.string.toast_export_ok, Toast.LENGTH_SHORT).show();
        } catch (IOException e) {
            Toast.makeText(this, getString(R.string.toast_export_error, e.getMessage()), Toast.LENGTH_LONG).show();
        }
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        getMenuInflater().inflate(R.menu.menu_main, menu);
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        int id = item.getItemId();

        if (id == R.id.action_target_lan) {
            fillLocalSubnet();
        } else if (id == R.id.action_history) {
            showHistoryDialog();
        } else if (id == R.id.action_export) {
            showExportDialog();
        } else if (id == R.id.action_settings) {
            startActivity(new Intent(getApplicationContext(), SettingsActivity.class));
        } else if (id == R.id.action_clear) {
            viewModel.clearOutput();
            autoScroll = true;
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
            autoScroll = true;
            viewModel.appendOutput(NetUtil.getIPs(this));
        } else if (id == R.id.action_about) {
            showAboutDialog();
        }
        return super.onOptionsItemSelected(item);
    }

    private void showAboutDialog() {
        String versionName = "?";
        long versionCode = 0L;
        try {
            PackageInfo info = getPackageManager().getPackageInfo(getPackageName(), 0);
            if (info.versionName != null) {
                versionName = info.versionName;
            }
            versionCode = PackageInfoCompat.getLongVersionCode(info);
        } catch (PackageManager.NameNotFoundException ignored) {
        }

        String abi = (Build.SUPPORTED_ABIS != null && Build.SUPPORTED_ABIS.length > 0)
                ? Build.SUPPORTED_ABIS[0]
                : "unknown";
        String mode = getString(viewModel.isRootAvailable()
                ? R.string.aboutdlg_mode_root
                : R.string.aboutdlg_mode_nonroot);
        String body = getString(
                R.string.aboutdlg_body,
                versionName,
                versionCode,
                NmapAssetUtil.getBundledNmapVersion(this),
                abi,
                mode);

        new MaterialAlertDialogBuilder(this)
                .setIcon(R.mipmap.ic_launcher)
                .setTitle(R.string.aboutdlg_title)
                .setMessage(body)
                .setNeutralButton(R.string.aboutdlg_github,
                        (d, w) -> openUrl(getString(R.string.aboutdlg_github_url)))
                .setNegativeButton(R.string.aboutdlg_privacy,
                        (d, w) -> openUrl(getString(R.string.aboutdlg_privacy_url)))
                .setPositiveButton(android.R.string.ok, null)
                .show();
    }

    private void openUrl(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (Exception ignored) {
        }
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
