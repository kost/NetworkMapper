package org.kost.nmap.android.networkmapper;

import android.Manifest;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.text.Editable;
import android.text.Layout;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.KeyEvent;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.ArrayAdapter;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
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
    private static final String STATE_OUTPUT_VIEW_MODE = "outputViewMode";
    private static final String STATE_GRAPH_MODE = "graphMode";
    private static final String STATE_SEARCH_OPEN = "searchBarOpen";
    private static final String STATE_SEARCH_QUERY = "searchQuery";
    private static final String STATE_COMPACT_MODE = "compactMode";
    private static final String STATE_LAST_ORIENTATION = "lastOrientation";

    private static final int VIEW_RAW = 0;
    private static final int VIEW_HOSTS = 1;
    private static final int VIEW_GRAPH = 2;

    private MaterialToolbar toolbar;
    private LinearLayout targetRow;
    private LinearLayout profileRow;
    private View outputModeBar;
    private TextView outputView;
    private TextView commandPreview;
    private TextInputLayout targetInputLayout;
    private TextInputEditText editText;
    private ScrollView scrollView;
    private View rawOutputCard;
    private ScrollView hostsScrollView;
    private LinearLayout hostsContainer;
    private View graphOutputCard;
    private NetworkGraphView networkGraphView;
    private MaterialButtonToggleGroup graphLensGroup;
    private View btnGraphFit;
    private TextView graphSubtitle;
    private View graphInspectorCard;
    private TextView graphInspectorTitle;
    private TextView graphInspectorDetails;
    private View btnInspectorClose;
    private View btnInspectorCopy;
    private View btnInspectorFocus;
    private View btnInspectorHosts;
    private MaterialButtonToggleGroup toolToggleGroup;
    private MaterialButtonToggleGroup outputModeGroup;
    private MaterialButton btnViewHosts;
    private MaterialButton btnSearchToggle;
    private View searchBar;
    private EditText searchInput;
    private TextView searchCount;
    private View btnSearchPrev;
    private View btnSearchNext;
    private View btnSearchClose;
    private View ncatInputBar;
    private EditText ncatStdinInput;
    private CheckBox ncatCrlfCheck;
    private View btnNcatSend;
    private View btnNcatEof;
    private MaterialAutoCompleteTextView profileDropdown;
    private MaterialButton scanButton;
    private LinearProgressIndicator progressBar;

    private SharedPreferences sharedPrefs;
    private ScanViewModel viewModel;
    private ScanTool selectedTool = ScanTool.NMAP;
    private int selectedProfileIndex = 0;
    private boolean notificationPermissionRequested;
    private boolean autoScroll = true;
    private int outputViewMode = VIEW_RAW;
    private GraphModelBuilder.Mode graphMode = GraphModelBuilder.Mode.TOPOLOGY;
    private GraphModelBuilder.GraphNode inspectedNode;
    private boolean searchBarOpen = false;
    private boolean compactMode = false;
    private boolean lastAutoCompactLandscape = true;
    private String currentSearchQuery = "";
    private String lastRawOutput = "";
    private List<Integer> matchOffsets = new ArrayList<>();
    private int activeMatchIndex = 0;
    private NmapXmlParser.ScanReport latestReport;

    private final ActivityResultLauncher<String> exportTextLauncher =
            registerForActivityResult(new ActivityResultContracts.CreateDocument("text/plain"),
                    this::writeTextExport);

    private final ActivityResultLauncher<String> exportXmlLauncher =
            registerForActivityResult(new ActivityResultContracts.CreateDocument("application/xml"),
                    uri -> writeFileExport(uri, ScanHistoryStore.getLastXmlFile(this)));

    private final ActivityResultLauncher<String> exportNormalLauncher =
            registerForActivityResult(new ActivityResultContracts.CreateDocument("text/plain"),
                    uri -> writeFileExport(uri, ScanHistoryStore.getLastNormalFile(this)));

    private final ActivityResultLauncher<String> exportGrepableLauncher =
            registerForActivityResult(new ActivityResultContracts.CreateDocument("text/plain"),
                    uri -> writeFileExport(uri, ScanHistoryStore.getLastGrepableFile(this)));

    private final ActivityResultLauncher<String> exportAllZipLauncher =
            registerForActivityResult(new ActivityResultContracts.CreateDocument("application/zip"),
                    this::writeAllFormatsZipExport);

    private final ActivityResultLauncher<String> exportGraphPngLauncher =
            registerForActivityResult(new ActivityResultContracts.CreateDocument("image/png"),
                    this::writeGraphPngExport);

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        EdgeToEdge.enable(this);
        super.onCreate(savedInstanceState);

        sharedPrefs = PreferenceManager.getDefaultSharedPreferences(this);
        setContentView(R.layout.activity_main);

        toolbar = findViewById(R.id.toolbar);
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

        targetRow = findViewById(R.id.targetRow);
        profileRow = findViewById(R.id.profileRow);
        outputModeBar = findViewById(R.id.outputModeBar);
        outputView = findViewById(R.id.outputView);
        commandPreview = findViewById(R.id.commandPreview);
        targetInputLayout = findViewById(R.id.targetInputLayout);
        editText = findViewById(R.id.editText);
        scrollView = findViewById(R.id.scrollView);
        rawOutputCard = findViewById(R.id.rawOutputCard);
        hostsScrollView = findViewById(R.id.hostsScrollView);
        hostsContainer = findViewById(R.id.hostsContainer);
        graphOutputCard = findViewById(R.id.graphOutputCard);
        networkGraphView = findViewById(R.id.networkGraphView);
        graphLensGroup = findViewById(R.id.graphLensGroup);
        btnGraphFit = findViewById(R.id.btnGraphFit);
        graphSubtitle = findViewById(R.id.graphSubtitle);
        graphInspectorCard = findViewById(R.id.graphInspectorCard);
        graphInspectorTitle = findViewById(R.id.graphInspectorTitle);
        graphInspectorDetails = findViewById(R.id.graphInspectorDetails);
        btnInspectorClose = findViewById(R.id.btnInspectorClose);
        btnInspectorCopy = findViewById(R.id.btnInspectorCopy);
        btnInspectorFocus = findViewById(R.id.btnInspectorFocus);
        btnInspectorHosts = findViewById(R.id.btnInspectorHosts);
        toolToggleGroup = findViewById(R.id.toolToggleGroup);
        outputModeGroup = findViewById(R.id.outputModeGroup);
        btnViewHosts = findViewById(R.id.btnViewHosts);
        btnSearchToggle = findViewById(R.id.btnSearchToggle);
        searchBar = findViewById(R.id.searchBar);
        searchInput = findViewById(R.id.searchInput);
        searchCount = findViewById(R.id.searchCount);
        btnSearchPrev = findViewById(R.id.btnSearchPrev);
        btnSearchNext = findViewById(R.id.btnSearchNext);
        btnSearchClose = findViewById(R.id.btnSearchClose);
        ncatInputBar = findViewById(R.id.ncatInputBar);
        ncatStdinInput = findViewById(R.id.ncatStdinInput);
        ncatCrlfCheck = findViewById(R.id.ncatCrlfCheck);
        btnNcatSend = findViewById(R.id.btnNcatSend);
        btnNcatEof = findViewById(R.id.btnNcatEof);
        profileDropdown = findViewById(R.id.profileDropdown);
        scanButton = findViewById(R.id.scanButton);
        progressBar = findViewById(R.id.progressBar);

        int currentOrientation = getResources().getConfiguration().orientation;
        lastAutoCompactLandscape = ThemeUtil.isAutoCompactLandscapeEnabled(sharedPrefs);
        compactMode = computeDefaultCompactMode(currentOrientation);

        if (savedInstanceState != null) {
            selectedTool = ScanTool.fromName(savedInstanceState.getString(STATE_TOOL, ScanTool.NMAP.name()));
            selectedProfileIndex = clampProfileIndex(selectedTool, savedInstanceState.getInt(STATE_PROFILE_INDEX, 0));
            notificationPermissionRequested = savedInstanceState.getBoolean(STATE_NOTIF_REQUESTED, false);
            outputViewMode = savedInstanceState.getInt(STATE_OUTPUT_VIEW_MODE, VIEW_RAW);
            String gm = savedInstanceState.getString(STATE_GRAPH_MODE, GraphModelBuilder.Mode.TOPOLOGY.name());
            try {
                graphMode = GraphModelBuilder.Mode.valueOf(gm);
            } catch (IllegalArgumentException ignored) {
                graphMode = GraphModelBuilder.Mode.TOPOLOGY;
            }
            searchBarOpen = savedInstanceState.getBoolean(STATE_SEARCH_OPEN, false);
            currentSearchQuery = savedInstanceState.getString(STATE_SEARCH_QUERY, "");
            int savedOrientation = savedInstanceState.getInt(STATE_LAST_ORIENTATION, currentOrientation);
            if (savedOrientation == currentOrientation && savedInstanceState.containsKey(STATE_COMPACT_MODE)) {
                compactMode = savedInstanceState.getBoolean(STATE_COMPACT_MODE, compactMode);
            }
        }

        viewModel = new ViewModelProvider(this).get(ScanViewModel.class);

        applyTerminalFontSize();
        setupInputs();
        setupOutputModeAndSearch();
        setupGraphControls();
        setupNcatInputBar();
        setupAutoScroll();
        observeViewModel();
        syncToolSelectionUi();
        syncOutputModeAndSearchUi();
        applyCompactModeUi();
        refreshProfileDropdown(viewModel.isRootAvailable());
        updateCommandPreview();
        updateControls();
    }

    @Override
    protected void onResume() {
        super.onResume();
        applyTerminalFontSize();
        boolean autoLandscapeNow = ThemeUtil.isAutoCompactLandscapeEnabled(sharedPrefs);
        if (autoLandscapeNow != lastAutoCompactLandscape) {
            lastAutoCompactLandscape = autoLandscapeNow;
            if (isLandscape()) {
                compactMode = computeDefaultCompactMode(Configuration.ORIENTATION_LANDSCAPE);
                applyCompactModeUi();
            }
        }
        refreshProfileDropdown(viewModel.isRootAvailable());
        updateCommandPreview();
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        outState.putString(STATE_TOOL, selectedTool.name());
        outState.putInt(STATE_PROFILE_INDEX, selectedProfileIndex);
        outState.putBoolean(STATE_NOTIF_REQUESTED, notificationPermissionRequested);
        outState.putInt(STATE_OUTPUT_VIEW_MODE, outputViewMode);
        outState.putString(STATE_GRAPH_MODE, graphMode.name());
        outState.putBoolean(STATE_SEARCH_OPEN, searchBarOpen);
        outState.putString(STATE_SEARCH_QUERY, currentSearchQuery);
        outState.putBoolean(STATE_COMPACT_MODE, compactMode);
        outState.putInt(STATE_LAST_ORIENTATION, getResources().getConfiguration().orientation);
        super.onSaveInstanceState(outState);
    }

    private boolean isLandscape() {
        return getResources().getConfiguration().orientation == Configuration.ORIENTATION_LANDSCAPE;
    }

    private boolean computeDefaultCompactMode(int orientation) {
        boolean savedCompact = ThemeUtil.isCompactModeSaved(sharedPrefs);
        boolean autoLandscape = ThemeUtil.isAutoCompactLandscapeEnabled(sharedPrefs);
        return savedCompact || (autoLandscape && orientation == Configuration.ORIENTATION_LANDSCAPE);
    }

    private void toggleCompactMode() {
        compactMode = !compactMode;
        if (!isLandscape() || !ThemeUtil.isAutoCompactLandscapeEnabled(sharedPrefs)) {
            ThemeUtil.setCompactModeSaved(sharedPrefs, compactMode);
        }
        applyCompactModeUi();
    }

    private void applyCompactModeUi() {
        int extraVis = compactMode ? View.GONE : View.VISIBLE;
        toolToggleGroup.setVisibility(extraVis);
        profileRow.setVisibility(extraVis);
        commandPreview.setVisibility(extraVis);
        outputModeBar.setVisibility(extraVis);

        LinearLayout desiredParent = compactMode ? targetRow : profileRow;
        if (scanButton.getParent() != desiredParent) {
            if (scanButton.getParent() instanceof ViewGroup) {
                ((ViewGroup) scanButton.getParent()).removeView(scanButton);
            }
            LinearLayout.LayoutParams btnLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            btnLp.setMarginStart(compactMode ? dp(8) : 0);
            desiredParent.addView(scanButton, btnLp);
        }

        LinearLayout.LayoutParams rowLp = (LinearLayout.LayoutParams) targetRow.getLayoutParams();
        rowLp.topMargin = compactMode ? 0 : dp(6);
        rowLp.bottomMargin = compactMode ? dp(6) : 0;
        targetRow.setLayoutParams(rowLp);
        targetRow.requestLayout();

        updateCompactToolbarSubtitle();
        invalidateOptionsMenu();
    }

    private void updateCompactToolbarSubtitle() {
        if (toolbar == null) {
            return;
        }
        if (!compactMode) {
            toolbar.setSubtitle(null);
            return;
        }
        List<ScanProfile> profiles = ScanProfile.forTool(this, selectedTool);
        ScanProfile profile = profiles.get(clampProfileIndex(selectedTool, selectedProfileIndex));
        toolbar.setSubtitle(selectedTool.getDisplayName() + " • " + profile.getName());
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private void applyTerminalFontSize() {
        float sizeSp = ThemeUtil.getTerminalFontSizeSp(sharedPrefs);
        outputView.setTextSize(TypedValue.COMPLEX_UNIT_SP, sizeSp);
    }

    private int clampProfileIndex(ScanTool tool, int index) {
        int size = ScanProfile.forTool(this, tool).size();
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

    private void setupOutputModeAndSearch() {
        outputModeGroup.addOnButtonCheckedListener((group, checkedId, isChecked) -> {
            if (!isChecked) {
                return;
            }
            int nextMode;
            if (checkedId == R.id.btnViewHosts) {
                nextMode = VIEW_HOSTS;
            } else if (checkedId == R.id.btnViewGraph) {
                nextMode = VIEW_GRAPH;
            } else {
                nextMode = VIEW_RAW;
            }
            if (nextMode != outputViewMode) {
                setOutputViewMode(nextMode);
            }
        });

        btnSearchToggle.setOnClickListener(v -> {
            searchBarOpen = !searchBarOpen;
            if (!searchBarOpen) {
                clearSearch();
            } else {
                syncOutputModeAndSearchUi();
                searchInput.requestFocus();
            }
        });

        btnSearchClose.setOnClickListener(v -> {
            searchBarOpen = false;
            clearSearch();
        });

        btnSearchPrev.setOnClickListener(v -> navigateSearchMatch(-1));
        btnSearchNext.setOnClickListener(v -> navigateSearchMatch(1));

        searchInput.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                String nextQuery = s != null ? s.toString() : "";
                if (!nextQuery.equals(currentSearchQuery)) {
                    currentSearchQuery = nextQuery;
                    activeMatchIndex = 0;
                    if (outputViewMode == VIEW_HOSTS) {
                        renderHostsView();
                    } else if (outputViewMode == VIEW_GRAPH) {
                        networkGraphView.setSearchQuery(currentSearchQuery);
                    } else {
                        renderRawOutput(!currentSearchQuery.isEmpty());
                    }
                }
            }
        });

        searchInput.setOnEditorActionListener((v, actionId, event) -> {
            if (actionId == EditorInfo.IME_ACTION_SEARCH) {
                if (outputViewMode == VIEW_RAW) {
                    navigateSearchMatch(1);
                }
                hideKeyboardFrom(searchInput);
                return true;
            }
            return false;
        });
    }

    private void setOutputViewMode(int nextMode) {
        outputViewMode = nextMode;
        syncOutputModeAndSearchUi();
        if (outputViewMode == VIEW_HOSTS) {
            renderHostsView();
        } else if (outputViewMode == VIEW_GRAPH) {
            renderGraphView();
        } else {
            renderRawOutput(false);
        }
    }

    private void syncOutputModeAndSearchUi() {
        int desiredBtn;
        if (outputViewMode == VIEW_HOSTS) {
            desiredBtn = R.id.btnViewHosts;
        } else if (outputViewMode == VIEW_GRAPH) {
            desiredBtn = R.id.btnViewGraph;
        } else {
            desiredBtn = R.id.btnViewRaw;
        }
        if (outputModeGroup.getCheckedButtonId() != desiredBtn) {
            outputModeGroup.check(desiredBtn);
        }
        rawOutputCard.setVisibility(outputViewMode == VIEW_RAW ? View.VISIBLE : View.GONE);
        hostsScrollView.setVisibility(outputViewMode == VIEW_HOSTS ? View.VISIBLE : View.GONE);
        graphOutputCard.setVisibility(outputViewMode == VIEW_GRAPH ? View.VISIBLE : View.GONE);
        searchBar.setVisibility(searchBarOpen ? View.VISIBLE : View.GONE);

        int rawNavVisibility = (outputViewMode == VIEW_RAW) ? View.VISIBLE : View.GONE;
        searchCount.setVisibility(rawNavVisibility);
        btnSearchPrev.setVisibility(rawNavVisibility);
        btnSearchNext.setVisibility(rawNavVisibility);

        if (searchBarOpen && !currentSearchQuery.equals(searchInput.getText().toString())) {
            searchInput.setText(currentSearchQuery);
            searchInput.setSelection(currentSearchQuery.length());
        }
        invalidateOptionsMenu();
    }

    private void clearSearch() {
        currentSearchQuery = "";
        activeMatchIndex = 0;
        matchOffsets.clear();
        if (searchInput.length() > 0) {
            searchInput.setText("");
        }
        hideKeyboardFrom(searchInput);
        syncOutputModeAndSearchUi();
        renderRawOutput(false);
        renderHostsView();
        networkGraphView.setSearchQuery("");
    }

    private void setupGraphControls() {
        int desiredLens = (graphMode == GraphModelBuilder.Mode.SERVICES)
                ? R.id.btnGraphServices : R.id.btnGraphTopology;
        if (graphLensGroup.getCheckedButtonId() != desiredLens) {
            graphLensGroup.check(desiredLens);
        }

        graphLensGroup.addOnButtonCheckedListener((group, checkedId, isChecked) -> {
            if (!isChecked) {
                return;
            }
            GraphModelBuilder.Mode next = (checkedId == R.id.btnGraphServices)
                    ? GraphModelBuilder.Mode.SERVICES : GraphModelBuilder.Mode.TOPOLOGY;
            if (next != graphMode) {
                graphMode = next;
                renderGraphView();
            }
        });

        btnGraphFit.setOnClickListener(v -> networkGraphView.fitToScreen(true));

        networkGraphView.setOnNodeSelectedListener(this::showGraphInspector);

        btnInspectorClose.setOnClickListener(v -> {
            inspectedNode = null;
            graphInspectorCard.setVisibility(View.GONE);
            networkGraphView.clearSelection();
        });

        btnInspectorCopy.setOnClickListener(v -> {
            if (inspectedNode == null) {
                return;
            }
            String copyText = (inspectedNode.hostRef != null && !inspectedNode.hostRef.ip.isEmpty())
                    ? inspectedNode.hostRef.ip
                    : inspectedNode.label;
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (cm != null && !copyText.isEmpty()) {
                cm.setPrimaryClip(ClipData.newPlainText("Graph node", copyText));
                Toast.makeText(this, getString(R.string.toast_host_copied, copyText), Toast.LENGTH_SHORT).show();
            }
        });

        btnInspectorFocus.setOnClickListener(v -> {
            if (inspectedNode != null) {
                networkGraphView.focusOnNode(inspectedNode.id);
            }
        });

        btnInspectorHosts.setOnClickListener(v -> {
            if (inspectedNode == null) {
                return;
            }
            String filterQuery = "";
            if (inspectedNode.hostRef != null && !inspectedNode.hostRef.ip.isEmpty()) {
                filterQuery = inspectedNode.hostRef.ip;
            } else if (inspectedNode.portRef != null) {
                filterQuery = String.valueOf(inspectedNode.portRef.portId);
            } else if (inspectedNode.type == GraphModelBuilder.NodeType.SUBNET) {
                filterQuery = inspectedNode.label.replace(".0/24", ".");
            }
            if (!filterQuery.isEmpty()) {
                currentSearchQuery = filterQuery;
                searchBarOpen = true;
            }
            setOutputViewMode(VIEW_HOSTS);
        });
    }

    private void renderGraphView() {
        inspectedNode = null;
        graphInspectorCard.setVisibility(View.GONE);
        GraphModelBuilder.GraphModel model = GraphModelBuilder.build(latestReport, graphMode);
        networkGraphView.setGraphModel(model);
        networkGraphView.setSearchQuery(currentSearchQuery);
        graphSubtitle.setText(model != null ? model.subtitle : "");
    }

    private void showGraphInspector(GraphModelBuilder.GraphNode node) {
        inspectedNode = node;
        if (node == null) {
            graphInspectorCard.setVisibility(View.GONE);
            return;
        }
        String title = node.hostRef != null ? node.hostRef.getDisplayTitle()
                : (node.sublabel.isEmpty() ? node.label : node.label + " • " + node.sublabel);
        graphInspectorTitle.setText(title);

        StringBuilder details = new StringBuilder();
        if (node.hostRef != null) {
            NmapXmlParser.HostResult h = node.hostRef;
            details.append("Open: ").append(h.getOpenPortCount());
            if (h.latencyMs != null) {
                details.append(" • ").append(String.format(Locale.US, "%.2f ms", h.latencyMs));
            }
            if (h.distance != null) {
                details.append(" • ").append(h.distance).append(" hop(s)");
            }
            if (!h.mac.isEmpty()) {
                details.append("\nMAC: ").append(h.mac);
                if (!h.vendor.isEmpty()) {
                    details.append(" (").append(h.vendor).append(")");
                }
            }
            if (!h.osGuess.isEmpty()) {
                details.append("\nOS: ").append(h.osGuess);
            }
            StringBuilder openList = new StringBuilder();
            int shown = 0;
            for (NmapXmlParser.PortResult p : h.ports) {
                if (p.isOpen()) {
                    if (shown > 0) openList.append(", ");
                    openList.append(p.portId).append('/').append(p.serviceName.isEmpty() ? p.protocol : p.serviceName);
                    shown++;
                    if (shown >= 6) {
                        if (h.getOpenPortCount() > shown) {
                            openList.append(" +").append(h.getOpenPortCount() - shown);
                        }
                        break;
                    }
                }
            }
            if (openList.length() > 0) {
                details.append("\nPorts: ").append(openList);
            }
        } else if (node.type == GraphModelBuilder.NodeType.SERVICE) {
            if (node.portRef != null && !node.portRef.serviceDetail.isEmpty()) {
                details.append(node.portRef.serviceDetail).append("\n");
            }
            if (!node.relatedHosts.isEmpty()) {
                details.append("Exposed on ").append(node.relatedHosts.size()).append(" host(s): ");
                for (int i = 0; i < Math.min(4, node.relatedHosts.size()); i++) {
                    if (i > 0) details.append(", ");
                    details.append(node.relatedHosts.get(i).ip);
                }
                if (node.relatedHosts.size() > 4) {
                    details.append(" +").append(node.relatedHosts.size() - 4);
                }
            }
        } else if (node.type == GraphModelBuilder.NodeType.SUBNET) {
            details.append(node.relatedHosts.size()).append(" host(s) in subnet");
        } else if (node.type == GraphModelBuilder.NodeType.ROUTER) {
            details.append("Intermediate traceroute hop");
        } else if (node.type == GraphModelBuilder.NodeType.LOCAL) {
            details.append("Scanner origin (this Android device)");
        } else {
            details.append(node.sublabel);
        }

        graphInspectorDetails.setText(details.toString());
        boolean canOpenHosts = node.hostRef != null
                || node.portRef != null
                || node.type == GraphModelBuilder.NodeType.SUBNET;
        btnInspectorHosts.setVisibility(canOpenHosts ? View.VISIBLE : View.GONE);
        graphInspectorCard.setVisibility(View.VISIBLE);
    }

    private void navigateSearchMatch(int delta) {
        if (matchOffsets.isEmpty()) {
            return;
        }
        int total = matchOffsets.size();
        activeMatchIndex = (activeMatchIndex + delta + total) % total;
        renderRawOutput(true);
    }

    private void renderRawOutput(boolean scrollToActiveMatch) {
        matchOffsets = TerminalHighlighter.findMatchOffsets(lastRawOutput, currentSearchQuery);
        if (matchOffsets.isEmpty()) {
            activeMatchIndex = 0;
        } else if (activeMatchIndex >= matchOffsets.size()) {
            activeMatchIndex = 0;
        }

        CharSequence formatted = TerminalHighlighter.format(
                lastRawOutput, currentSearchQuery, activeMatchIndex, matchOffsets);
        outputView.setText(formatted);

        if (currentSearchQuery.isEmpty()) {
            searchCount.setText("");
        } else if (matchOffsets.isEmpty()) {
            searchCount.setText(getString(R.string.search_match_count, 0, 0));
        } else {
            searchCount.setText(getString(R.string.search_match_count,
                    activeMatchIndex + 1, matchOffsets.size()));
        }

        if (scrollToActiveMatch && !matchOffsets.isEmpty()) {
            scrollToMatchOffset(matchOffsets.get(activeMatchIndex));
        } else if (autoScroll) {
            scrollToBottom();
        }
    }

    private void scrollToMatchOffset(int offset) {
        autoScroll = false;
        outputView.post(() -> {
            Layout layout = outputView.getLayout();
            if (layout != null && offset >= 0 && offset <= outputView.length()) {
                int line = layout.getLineForOffset(offset);
                int y = layout.getLineTop(line);
                scrollView.smoothScrollTo(0, Math.max(0, y - scrollView.getHeight() / 4));
            }
        });
    }

    private void renderHostsView() {
        HostViewRenderer.render(this, hostsContainer, latestReport, currentSearchQuery);
    }

    private void setupNcatInputBar() {
        Runnable sendLine = () -> {
            Editable ed = ncatStdinInput.getText();
            String line = ed != null ? ed.toString() : "";
            autoScroll = true;
            viewModel.sendInteractiveInput(line, ncatCrlfCheck.isChecked());
            ncatStdinInput.setText("");
        };

        btnNcatSend.setOnClickListener(v -> sendLine.run());
        ncatStdinInput.setOnEditorActionListener((v, actionId, event) -> {
            boolean isSend = actionId == EditorInfo.IME_ACTION_SEND
                    || actionId == EditorInfo.IME_ACTION_DONE
                    || (event != null
                        && event.getKeyCode() == KeyEvent.KEYCODE_ENTER
                        && event.getAction() == KeyEvent.ACTION_DOWN);
            if (isSend) {
                sendLine.run();
                return true;
            }
            return false;
        });

        btnNcatEof.setOnClickListener(v -> viewModel.sendInteractiveEof());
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
        List<ScanProfile> profiles = ScanProfile.forTool(this, selectedTool);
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
            lastRawOutput = text != null ? text : "";
            renderRawOutput(false);
        });

        viewModel.getLatestReport().observe(this, report -> {
            latestReport = report;
            if (report != null && report.hostsUp > 0) {
                btnViewHosts.setText(getString(R.string.view_hosts_count, report.hostsUp));
            } else {
                btnViewHosts.setText(R.string.view_hosts);
            }
            renderHostsView();
            renderGraphView();
        });

        viewModel.isInteractiveInputActive().observe(this, active -> {
            boolean show = Boolean.TRUE.equals(active);
            ncatInputBar.setVisibility(show ? View.VISIBLE : View.GONE);
            if (!show) {
                hideKeyboardFrom(ncatStdinInput);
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
        List<ScanProfile> profiles = ScanProfile.forTool(this, selectedTool);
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
        updateCompactToolbarSubtitle();
    }

    private void hideKeyboard() {
        hideKeyboardFrom(editText);
    }

    private void hideKeyboardFrom(View view) {
        if (view == null) {
            return;
        }
        InputMethodManager imm = (InputMethodManager) getSystemService(INPUT_METHOD_SERVICE);
        if (imm != null) {
            imm.hideSoftInputFromWindow(view.getWindowToken(), 0);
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
        if (selectedTool != ScanTool.NMAP && outputViewMode != VIEW_RAW) {
            setOutputViewMode(VIEW_RAW);
        }

        File dataDir = NmapBinUtil.getDataDir(this);
        boolean hasRoot = viewModel.isRootAvailable();
        List<ScanProfile> profiles = ScanProfile.forTool(this, selectedTool);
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

            boolean saveAllFormats = ThemeUtil.isSaveAllFormatsEnabled(sharedPrefs);
            if (saveAllFormats && !NetUtil.hasExplicitOutputOption(defaultArgList, profileArgList, userArgList)) {
                File baseOut = ScanHistoryStore.getLastScanBaseFile(this);
                argv.add("-oA");
                argv.add(baseOut.getAbsolutePath());
            } else if (!NetUtil.hasExplicitXmlOutputOption(defaultArgList, profileArgList, userArgList)) {
                ScanHistoryStore.deleteNonXmlLastFiles(this);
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
        List<ScanProfile> profiles = ScanProfile.forTool(this, selectedTool);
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
        boolean showAllFormats = ThemeUtil.isSaveAllFormatsEnabled(sharedPrefs)
                || ScanHistoryStore.getLastNormalFile(this).isFile()
                || ScanHistoryStore.getLastGrepableFile(this).isFile();

        List<String> optionList = new ArrayList<>();
        List<String> optionKinds = new ArrayList<>();
        optionList.add(getString(R.string.export_text_option));
        optionKinds.add("txt");
        if (showAllFormats) {
            optionList.add(getString(R.string.export_all_zip_option));
            optionKinds.add("zip");
        }
        optionList.add(getString(R.string.export_xml_option));
        optionKinds.add("xml");
        if (showAllFormats) {
            optionList.add(getString(R.string.export_nmap_option));
            optionKinds.add("nmap");
            optionList.add(getString(R.string.export_gnmap_option));
            optionKinds.add("gnmap");
        }
        optionList.add(getString(R.string.export_graph_png_option));
        optionKinds.add("png");
        String[] options = optionList.toArray(new String[0]);

        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.export_title)
                .setItems(options, (dialog, which) -> {
                    String stamp = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date());
                    String kind = optionKinds.get(which);
                    if ("txt".equals(kind)) {
                        if (lastRawOutput.isEmpty()) {
                            Toast.makeText(this, R.string.toast_export_empty, Toast.LENGTH_SHORT).show();
                            return;
                        }
                        exportTextLauncher.launch("networkmapper-" + stamp + ".txt");
                    } else if ("zip".equals(kind)) {
                        if (!ScanHistoryStore.hasAllFormatsOutput(this)) {
                            Toast.makeText(this, R.string.toast_export_no_all_format, Toast.LENGTH_SHORT).show();
                            return;
                        }
                        exportAllZipLauncher.launch("nmap-scan-" + stamp + ".zip");
                    } else if ("xml".equals(kind)) {
                        File xmlFile = ScanHistoryStore.getLastXmlFile(this);
                        if (!xmlFile.isFile() || xmlFile.length() == 0) {
                            Toast.makeText(this, R.string.toast_export_no_xml, Toast.LENGTH_SHORT).show();
                            return;
                        }
                        exportXmlLauncher.launch("nmap-scan-" + stamp + ".xml");
                    } else if ("nmap".equals(kind)) {
                        File nmapFile = ScanHistoryStore.getLastNormalFile(this);
                        if (!nmapFile.isFile() || nmapFile.length() == 0) {
                            Toast.makeText(this, R.string.toast_export_no_all_format, Toast.LENGTH_SHORT).show();
                            return;
                        }
                        exportNormalLauncher.launch("nmap-scan-" + stamp + ".nmap");
                    } else if ("gnmap".equals(kind)) {
                        File gnmapFile = ScanHistoryStore.getLastGrepableFile(this);
                        if (!gnmapFile.isFile() || gnmapFile.length() == 0) {
                            Toast.makeText(this, R.string.toast_export_no_all_format, Toast.LENGTH_SHORT).show();
                            return;
                        }
                        exportGrepableLauncher.launch("nmap-scan-" + stamp + ".gnmap");
                    } else if ("png".equals(kind)) {
                        if (latestReport == null || latestReport.hosts.isEmpty()) {
                            Toast.makeText(this, R.string.toast_export_no_graph, Toast.LENGTH_SHORT).show();
                            return;
                        }
                        if (networkGraphView.getGraphModel() == null) {
                            renderGraphView();
                        }
                        exportGraphPngLauncher.launch("networkmapper-graph-" + stamp + ".png");
                    }
                })
                .show();
    }

    private void writeAllFormatsZipExport(Uri uri) {
        if (uri == null) {
            return;
        }
        try (OutputStream out = getContentResolver().openOutputStream(uri)) {
            if (out == null) {
                throw new IOException("Unable to open destination");
            }
            int count = ScanHistoryStore.writeAllFormatsZip(this, out);
            if (count == 0) {
                Toast.makeText(this, R.string.toast_export_no_all_format, Toast.LENGTH_SHORT).show();
            } else {
                Toast.makeText(this, R.string.toast_export_ok, Toast.LENGTH_SHORT).show();
            }
        } catch (IOException e) {
            Toast.makeText(this, getString(R.string.toast_export_error, e.getMessage()), Toast.LENGTH_LONG).show();
        }
    }

    private void writeGraphPngExport(Uri uri) {
        if (uri == null) {
            return;
        }
        Bitmap bmp = networkGraphView.renderToBitmap(1600);
        if (bmp == null) {
            Toast.makeText(this, R.string.toast_export_no_graph, Toast.LENGTH_SHORT).show();
            return;
        }
        try (OutputStream out = getContentResolver().openOutputStream(uri)) {
            if (out == null) {
                throw new IOException("Unable to open destination");
            }
            bmp.compress(Bitmap.CompressFormat.PNG, 100, out);
            out.flush();
            Toast.makeText(this, R.string.toast_export_ok, Toast.LENGTH_SHORT).show();
        } catch (IOException e) {
            Toast.makeText(this, getString(R.string.toast_export_error, e.getMessage()), Toast.LENGTH_LONG).show();
        } finally {
            bmp.recycle();
        }
    }

    private void writeTextExport(Uri uri) {
        if (uri == null) {
            return;
        }
        try (OutputStream out = getContentResolver().openOutputStream(uri)) {
            if (out == null) {
                throw new IOException("Unable to open destination");
            }
            out.write(lastRawOutput.getBytes(StandardCharsets.UTF_8));
            out.flush();
            Toast.makeText(this, R.string.toast_export_ok, Toast.LENGTH_SHORT).show();
        } catch (IOException e) {
            Toast.makeText(this, getString(R.string.toast_export_error, e.getMessage()), Toast.LENGTH_LONG).show();
        }
    }

    private void writeFileExport(Uri uri, File sourceFile) {
        if (uri == null || sourceFile == null) {
            return;
        }
        try (FileInputStream in = new FileInputStream(sourceFile);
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
    public boolean onPrepareOptionsMenu(Menu menu) {
        MenuItem compactItem = menu.findItem(R.id.action_compact_mode);
        if (compactItem != null) {
            compactItem.setIcon(compactMode ? R.drawable.ic_compact_expand : R.drawable.ic_compact_collapse);
            compactItem.setTitle(compactMode ? R.string.action_compact_exit : R.string.action_compact_enter);
        }
        MenuItem viewModeItem = menu.findItem(R.id.action_toggle_view_mode);
        if (viewModeItem != null) {
            viewModeItem.setVisible(compactMode);
            if (outputViewMode == VIEW_RAW) {
                viewModeItem.setIcon(R.drawable.ic_view_hosts);
                viewModeItem.setTitle(R.string.action_switch_hosts);
            } else if (outputViewMode == VIEW_HOSTS) {
                viewModeItem.setIcon(R.drawable.ic_view_graph);
                viewModeItem.setTitle(R.string.action_switch_graph);
            } else {
                viewModeItem.setIcon(R.drawable.ic_view_terminal);
                viewModeItem.setTitle(R.string.action_switch_raw);
            }
        }
        return super.onPrepareOptionsMenu(menu);
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        int id = item.getItemId();

        if (id == R.id.action_compact_mode) {
            toggleCompactMode();
            return true;
        } else if (id == R.id.action_toggle_view_mode) {
            int nextMode = (outputViewMode + 1) % 3;
            setOutputViewMode(nextMode);
            return true;
        } else if (id == R.id.action_find) {
            searchBarOpen = true;
            syncOutputModeAndSearchUi();
            searchInput.requestFocus();
            return true;
        } else if (id == R.id.action_target_lan) {
            fillLocalSubnet();
        } else if (id == R.id.action_nse_scripts) {
            openNseScriptPicker();
        } else if (id == R.id.action_manage_profiles) {
            openCustomProfileManager();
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
            sendIntent.putExtra(Intent.EXTRA_TEXT, lastRawOutput);
            sendIntent.setType("text/plain");
            startActivity(Intent.createChooser(sendIntent, getText(R.string.share_to)));
        } else if (id == R.id.action_copy2clipboard) {
            ClipboardManager clipboard = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (clipboard != null) {
                ClipData clip = ClipData.newPlainText(getString(R.string.clipboard_title), lastRawOutput);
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

    private void openNseScriptPicker() {
        if (selectedTool != ScanTool.NMAP) {
            selectedTool = ScanTool.NMAP;
            selectedProfileIndex = 0;
            syncToolSelectionUi();
            refreshProfileDropdown(viewModel.isRootAvailable());
            updateCommandPreview();
            updateControls();
        }
        Editable ed = editText.getText();
        String currentInput = ed != null ? ed.toString() : "";
        NseScriptPickerDialog.show(this, currentInput, scripts -> {
            String updated = NseScriptCatalog.applyScriptSelection(currentInput, scripts);
            editText.setText(updated);
            Editable newEd = editText.getText();
            if (newEd != null) {
                editText.setSelection(newEd.length());
            }
            updateCommandPreview();
        });
    }

    private void openCustomProfileManager() {
        boolean hasRoot = viewModel.isRootAvailable();
        List<ScanProfile> profiles = ScanProfile.forTool(this, selectedTool);
        ScanProfile current = profiles.get(clampProfileIndex(selectedTool, selectedProfileIndex));
        String prefill = current.getArgs(hasRoot);
        if (prefill.isEmpty()) {
            Editable ed = editText.getText();
            prefill = ed != null ? ed.toString().trim() : "";
        }
        CustomProfileDialog.showManager(this, selectedTool, prefill, () -> {
            refreshProfileDropdown(viewModel.isRootAvailable());
            updateCommandPreview();
        });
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
