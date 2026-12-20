package org.kost.nmap.android.networkmapper;

import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import androidx.core.content.ContextCompat;
import androidx.lifecycle.LiveData;
import androidx.lifecycle.MutableLiveData;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Process-wide state holder for Nmap startup (root check & asset extraction),
 * structured XML report parsing, interactive Ncat stdin, and active scan execution.
 */
public final class ScanSession {
    private static final String TAG = "NetworkMapper";
    private static final int MAX_OUTPUT_CHARS = 2 * 1024 * 1024;
    private static final ScanSession INSTANCE = new ScanSession();

    public interface RootCheckCallback {
        void onResult(boolean rootDetected);
    }

    private final ExecutorService initExecutor = Executors.newCachedThreadPool();
    private final ExecutorService scanExecutor = Executors.newSingleThreadExecutor();
    private final ExecutorService stdinExecutor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final AtomicBoolean initialized = new AtomicBoolean(false);
    private final Object outputLock = new Object();
    private final StringBuilder outputBuffer = new StringBuilder();

    private final MutableLiveData<String> output = new MutableLiveData<>("");
    private final MutableLiveData<Boolean> scanning = new MutableLiveData<>(false);
    private final MutableLiveData<Boolean> canceling = new MutableLiveData<>(false);
    private final MutableLiveData<Boolean> dataReady = new MutableLiveData<>(false);
    private final MutableLiveData<int[]> extractProgress = new MutableLiveData<>(null);
    private final MutableLiveData<Boolean> hasRoot = new MutableLiveData<>(false);
    private final MutableLiveData<Boolean> interactiveInputActive = new MutableLiveData<>(false);
    private final MutableLiveData<NmapXmlParser.ScanReport> latestReport = new MutableLiveData<>(null);
    private final MutableLiveData<Integer> eventMessageRes = new MutableLiveData<>(null);

    private volatile boolean rootDetected = false;
    private volatile boolean rootPrefEnabled = true;
    private volatile boolean assetsReady = false;
    private volatile boolean scanActive = false;
    private volatile ProcessUtil.RunningProcess runningProcess;

    private final Object pendingLock = new Object();
    private Context appContextRef;
    private List<String> pendingArgv;
    private boolean pendingAsRoot;
    private ScanTool pendingTool = ScanTool.NMAP;
    private String pendingProfileName = "";
    private String pendingTargetSummary = "";
    private String pendingDisplayCmd = "";

    private ScanSession() {
    }

    public static ScanSession getInstance() {
        return INSTANCE;
    }

    public LiveData<String> getOutput() {
        return output;
    }

    public LiveData<Boolean> isScanning() {
        return scanning;
    }

    public LiveData<Boolean> isCanceling() {
        return canceling;
    }

    public LiveData<Boolean> isDataReady() {
        return dataReady;
    }

    public LiveData<int[]> getExtractProgress() {
        return extractProgress;
    }

    public LiveData<Boolean> hasRoot() {
        return hasRoot;
    }

    public LiveData<Boolean> isInteractiveInputActive() {
        return interactiveInputActive;
    }

    public LiveData<NmapXmlParser.ScanReport> getLatestReport() {
        return latestReport;
    }

    public LiveData<Integer> getEventMessageRes() {
        return eventMessageRes;
    }

    public void consumeEvent() {
        eventMessageRes.setValue(null);
    }

    public boolean isRootDetected() {
        return rootDetected;
    }

    public boolean isRootAvailable() {
        return rootDetected && rootPrefEnabled;
    }

    public void setRootPreferenceEnabled(boolean enabled) {
        rootPrefEnabled = enabled;
        hasRoot.postValue(isRootAvailable());
    }

    public void recheckRoot(Context context, RootCheckCallback callback) {
        final Context appContext = context.getApplicationContext();
        rootPrefEnabled = ThemeUtil.isUseRootEnabled(appContext);
        initExecutor.execute(() -> {
            boolean gotRoot = ProcessUtil.canRunRootCommands();
            rootDetected = gotRoot;
            hasRoot.postValue(isRootAvailable());
            Log.i(TAG, "Re-checked root access: detected=" + gotRoot + ", effective=" + isRootAvailable());
            if (callback != null) {
                mainHandler.post(() -> callback.onResult(gotRoot));
            }
        });
    }

    public boolean isAssetsReady() {
        return assetsReady;
    }

    public boolean isScanActive() {
        return scanActive;
    }

    public String getCurrentTargetSummary() {
        synchronized (pendingLock) {
            return pendingTargetSummary;
        }
    }

    public ScanTool getCurrentTool() {
        synchronized (pendingLock) {
            return pendingTool;
        }
    }

    public void initOnce(Context context) {
        if (!initialized.compareAndSet(false, true)) {
            return;
        }
        final Context appContext = context.getApplicationContext();
        synchronized (pendingLock) {
            appContextRef = appContext;
        }
        rootPrefEnabled = ThemeUtil.isUseRootEnabled(appContext);
        final String nmapBin = NmapBinUtil.determineNmapBinLocation(appContext);
        Log.i(TAG, "nmapbin: " + nmapBin);

        initExecutor.execute(() -> {
            boolean gotRoot = ProcessUtil.canRunRootCommands();
            rootDetected = gotRoot;
            boolean effective = isRootAvailable();
            hasRoot.postValue(effective);
            Log.i(TAG, "Root access: detected=" + gotRoot + ", effective=" + effective);
            appendOutput(appContext.getString(effective ? R.string.info_gotroot : R.string.info_noroot));
        });

        initExecutor.execute(() -> {
            NmapXmlParser.ScanReport existing = NmapXmlParser.parse(ScanHistoryStore.getLastXmlFile(appContext));
            if (existing != null) {
                latestReport.postValue(existing);
            }
        });

        if (NmapAssetUtil.isDataUpToDate(appContext)) {
            assetsReady = true;
            dataReady.postValue(true);
            checkBinaryWarning(appContext, nmapBin);
            return;
        }

        assetsReady = false;
        dataReady.postValue(false);
        extractProgress.postValue(new int[]{0, 0});
        appendOutput(appContext.getString(R.string.info_extracting_data));

        initExecutor.execute(() -> {
            try {
                NmapAssetUtil.ensureDataExtracted(appContext, (extracted, total) ->
                        extractProgress.postValue(new int[]{extracted, total}));
                assetsReady = true;
                dataReady.postValue(true);
                extractProgress.postValue(null);
                appendOutput(appContext.getString(R.string.info_data_ready));
                checkBinaryWarning(appContext, nmapBin);
            } catch (IOException e) {
                Log.e(TAG, "Failed to extract bundled Nmap data files", e);
                extractProgress.postValue(null);
                appendOutput(appContext.getString(R.string.info_data_error) + e.getMessage() + "\n");
            }
        });
    }

    private void checkBinaryWarning(Context appContext, String nmapBin) {
        if (!new File(nmapBin).canExecute()) {
            appendOutput(appContext.getString(R.string.info_binary_notok) + nmapBin + "\n");
        }
    }

    public void appendOutput(String text) {
        if (text == null || text.isEmpty()) {
            return;
        }
        String snapshot;
        synchronized (outputLock) {
            outputBuffer.append(text);
            if (outputBuffer.length() > MAX_OUTPUT_CHARS) {
                int excess = outputBuffer.length() - MAX_OUTPUT_CHARS;
                outputBuffer.delete(0, excess);
            }
            snapshot = outputBuffer.toString();
        }
        output.postValue(snapshot);
    }

    public void setOutput(String text) {
        String safe = text != null ? text : "";
        synchronized (outputLock) {
            outputBuffer.setLength(0);
            outputBuffer.append(safe);
        }
        output.postValue(safe);
    }

    public void clearOutput() {
        setOutput("");
    }

    public String getOutputText() {
        synchronized (outputLock) {
            return outputBuffer.toString();
        }
    }

    public void startScan(Context context, ScanTool tool, String profileName,
                          List<String> argv, String targetSummary, String displayCmd) {
        final Context appContext = context.getApplicationContext();
        rootPrefEnabled = ThemeUtil.isUseRootEnabled(appContext);
        final boolean effectiveRoot = isRootAvailable();
        synchronized (pendingLock) {
            if (scanActive) {
                return;
            }
            scanActive = true;
            appContextRef = appContext;
            pendingArgv = new ArrayList<>(argv);
            pendingAsRoot = effectiveRoot;
            pendingTool = tool != null ? tool : ScanTool.NMAP;
            pendingProfileName = profileName != null ? profileName : "";
            pendingTargetSummary = targetSummary != null ? targetSummary : "";
            pendingDisplayCmd = displayCmd != null ? displayCmd : "";
        }

        Log.i(TAG, "Executing " + pendingTool.getDisplayName() + " (root=" + effectiveRoot + "): " + displayCmd);
        appendOutput(context.getString(R.string.info_executing) + displayCmd + "\n");
        scanning.postValue(true);
        canceling.postValue(false);
        interactiveInputActive.postValue(pendingTool == ScanTool.NCAT);
        eventMessageRes.postValue(R.string.toast_scan_started);

        Intent serviceIntent = new Intent(context, ScanService.class);
        serviceIntent.setAction(ScanService.ACTION_START);
        serviceIntent.putExtra(ScanService.EXTRA_TARGET_SUMMARY, targetSummary);
        serviceIntent.putExtra(ScanService.EXTRA_TOOL_NAME, pendingTool.getDisplayName());
        try {
            ContextCompat.startForegroundService(context, serviceIntent);
        } catch (IllegalStateException e) {
            Log.w(TAG, "Unable to start foreground ScanService; running in-process fallback", e);
            executePendingScan(null);
        }
    }

    public void executePendingScan(Runnable onFinished) {
        final Context appContext;
        final List<String> argv;
        final boolean asRoot;
        final ScanTool tool;
        final String profileName;
        final String targetSummary;
        final String displayCmd;
        synchronized (pendingLock) {
            appContext = appContextRef;
            argv = pendingArgv;
            asRoot = pendingAsRoot;
            tool = pendingTool;
            profileName = pendingProfileName;
            targetSummary = pendingTargetSummary;
            displayCmd = pendingDisplayCmd;
            pendingArgv = null;
        }

        if (argv == null || argv.isEmpty()) {
            finishScanState(false, onFinished);
            return;
        }

        final boolean keepStdin = (tool == ScanTool.NCAT);
        scanExecutor.execute(() -> {
            long startMs = System.currentTimeMillis();
            StringBuilder runOutput = new StringBuilder();
            ProcessUtil.RunningProcess proc = null;
            boolean wasCancelled = false;
            try {
                proc = ProcessUtil.RunningProcess.start(argv, asRoot, keepStdin);
                runningProcess = proc;

                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(proc.getProcess().getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        if (proc.isCancelled()) {
                            break;
                        }
                        if (proc.consumeSentinelLine(line)) {
                            continue;
                        }
                        String outLine = line + "\n";
                        Log.i(TAG, "Stdout: " + outLine);
                        runOutput.append(outLine);
                        appendOutput(outLine);
                    }
                }

                if (!proc.isCancelled()) {
                    proc.getProcess().waitFor();
                }
                wasCancelled = proc.isCancelled();
            } catch (IOException e) {
                wasCancelled = proc != null && proc.isCancelled();
                if (!wasCancelled) {
                    String errLine = "Error running scan: " + e.getMessage() + "\n";
                    Log.e(TAG, errLine, e);
                    runOutput.append(errLine);
                    appendOutput(errLine);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                wasCancelled = true;
            } finally {
                if (proc != null) {
                    if (proc.isCancelled()) {
                        proc.cancel();
                    } else {
                        proc.closeStdin();
                    }
                }
                runningProcess = null;
                long durationMs = Math.max(0L, System.currentTimeMillis() - startMs);
                if (appContext != null) {
                    ScanHistoryStore.add(
                            appContext,
                            tool,
                            profileName,
                            targetSummary,
                            displayCmd,
                            runOutput.toString(),
                            durationMs,
                            wasCancelled);
                    if (tool == ScanTool.NMAP) {
                        NmapXmlParser.ScanReport report =
                                NmapXmlParser.parse(ScanHistoryStore.getLastXmlFile(appContext));
                        if (report != null) {
                            latestReport.postValue(report);
                        }
                    }
                }
                finishScanState(wasCancelled, onFinished);
            }
        });
    }

    public void sendInteractiveInput(String text, boolean crlf) {
        final ProcessUtil.RunningProcess proc = runningProcess;
        if (proc == null || !scanActive) {
            return;
        }
        final String line = text != null ? text : "";
        stdinExecutor.execute(() -> {
            try {
                proc.sendInput(line, crlf);
                appendOutput("> " + line + "\n");
            } catch (IOException e) {
                appendOutput("Error sending input: " + e.getMessage() + "\n");
            }
        });
    }

    public void sendInteractiveEof() {
        final ProcessUtil.RunningProcess proc = runningProcess;
        if (proc == null || !scanActive) {
            return;
        }
        stdinExecutor.execute(() -> {
            proc.closeStdin();
            interactiveInputActive.postValue(false);
            appendOutput("[EOF sent]\n");
        });
    }

    private void finishScanState(boolean wasCancelled, Runnable onFinished) {
        synchronized (pendingLock) {
            scanActive = false;
            pendingArgv = null;
        }
        scanning.postValue(false);
        canceling.postValue(false);
        interactiveInputActive.postValue(false);
        eventMessageRes.postValue(wasCancelled ? R.string.toast_scan_canceled : R.string.toast_scan_finished);
        if (onFinished != null) {
            onFinished.run();
        }
    }

    public void cancelScan() {
        if (!scanActive) {
            return;
        }
        Log.i(TAG, "Started Canceling scan!");
        canceling.postValue(true);
        final ProcessUtil.RunningProcess proc = runningProcess;
        if (proc != null) {
            initExecutor.execute(proc::cancel);
        }
    }
}
