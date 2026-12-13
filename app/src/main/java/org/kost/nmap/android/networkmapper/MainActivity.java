package org.kost.nmap.android.networkmapper;

import android.app.AlertDialog;
import android.app.ProgressDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.AsyncTask;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.util.Log;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.preference.PreferenceManager;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;


public class MainActivity extends AppCompatActivity {
    private static final String TAG = "NetworkMapper";
    private static final long SCAN_WAKELOCK_TIMEOUT_MS = 60L * 60L * 1000L; // 1 hour max

    private ProgressDialog extractProgressDialog;
    private ProgressDialog cancelDialog;

    private TextView outputView;
    private EditText editText;
    private ScrollView scrollView;
    private Spinner spinner;
    private Button scanButton;

    private SharedPreferences sharedPrefs;

    private String nmapbin;
    private volatile boolean useRoot;

    private boolean startedScan;
    private volatile boolean dataReady;
    private ExecuteTask executeTask;
    private final ExecutorService backgroundExecutor = Executors.newCachedThreadPool();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    private volatile ProcessUtil.RunningProcess runningProcess;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        startedScan = false;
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

        extractProgressDialog = new ProgressDialog(this);
        extractProgressDialog.setMessage(getString(R.string.dlg_progress_title_extraction));
        extractProgressDialog.setIndeterminate(true);
        extractProgressDialog.setProgressStyle(ProgressDialog.STYLE_HORIZONTAL);
        extractProgressDialog.setCancelable(false);

        cancelDialog = new ProgressDialog(this);
        cancelDialog.setMessage(getString(R.string.dlg_progress_cancel));
        cancelDialog.setIndeterminate(false);
        cancelDialog.setProgressStyle(ProgressDialog.STYLE_SPINNER);
        cancelDialog.setCancelable(false);

        outputView = findViewById(R.id.outputView);
        editText = findViewById(R.id.editText);
        scrollView = findViewById(R.id.scrollView);
        spinner = findViewById(R.id.spinner);
        scanButton = findViewById(R.id.scanButton);

        nmapbin = NmapBinUtil.determineNmapBinLocation(this);
        useRoot = false;
        Log.i(TAG, "nmapbin: " + nmapbin);

        if (savedInstanceState != null) {
            Log.i(TAG, "RestoreState()");
            outputView.setText(savedInstanceState.getString("outputView"));
            useRoot = savedInstanceState.getBoolean("useRoot", false);
        } else {
            outputView.setText("");
            checkRootAsync();
        }

        prepareBundledData();
    }

    @Override
    protected void onDestroy() {
        if (extractProgressDialog != null && extractProgressDialog.isShowing()) {
            extractProgressDialog.dismiss();
        }
        if (cancelDialog != null && cancelDialog.isShowing()) {
            cancelDialog.dismiss();
        }
        backgroundExecutor.shutdown();
        super.onDestroy();
    }

    private void checkRootAsync() {
        backgroundExecutor.execute(() -> {
            final boolean gotRoot = ProcessUtil.canRunRootCommands();
            useRoot = gotRoot;
            Log.i(TAG, "Root access: " + gotRoot);
            mainHandler.post(() -> {
                if (isFinishing() || isDestroyed()) {
                    return;
                }
                outputView.append(getString(gotRoot ? R.string.info_gotroot : R.string.info_noroot));
                scrollToBottom();
            });
        });
    }

    private void prepareBundledData() {
        if (NmapAssetUtil.isDataUpToDate(this)) {
            dataReady = true;
            if (!isBinaryHere(false)) {
                outputView.append(getString(R.string.info_binary_notok) + nmapbin + "\n");
            }
            return;
        }

        dataReady = false;
        scanButton.setEnabled(false);
        outputView.append(getString(R.string.info_extracting_data));
        extractProgressDialog.show();

        final Context appContext = getApplicationContext();
        backgroundExecutor.execute(() -> {
            try {
                NmapAssetUtil.ensureDataExtracted(appContext, (extracted, total) ->
                        mainHandler.post(() -> {
                            if (!isFinishing() && !isDestroyed()) {
                                extractProgressDialog.setIndeterminate(false);
                                extractProgressDialog.setMax(total);
                                extractProgressDialog.setProgress(extracted);
                            }
                        }));
                mainHandler.post(() -> {
                    dataReady = true;
                    if (isFinishing() || isDestroyed()) {
                        return;
                    }
                    if (extractProgressDialog.isShowing()) {
                        extractProgressDialog.dismiss();
                    }
                    scanButton.setEnabled(true);
                    outputView.append(getString(R.string.info_data_ready));
                    if (!isBinaryHere(false)) {
                        outputView.append(getString(R.string.info_binary_notok) + nmapbin + "\n");
                    }
                    scrollToBottom();
                });
            } catch (IOException e) {
                Log.e(TAG, "Failed to extract bundled Nmap data files", e);
                mainHandler.post(() -> {
                    if (isFinishing() || isDestroyed()) {
                        return;
                    }
                    if (extractProgressDialog.isShowing()) {
                        extractProgressDialog.dismiss();
                    }
                    scanButton.setEnabled(true);
                    outputView.append(getString(R.string.info_data_error) + e.getMessage() + "\n");
                    scrollToBottom();
                });
            }
        });
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        getMenuInflater().inflate(R.menu.menu_main, menu);
        return true;
    }

    @Override
    public void onSaveInstanceState(Bundle savedInstanceState) {
        savedInstanceState.putString("outputView", outputView.getText().toString());
        savedInstanceState.putBoolean("useRoot", useRoot);
        super.onSaveInstanceState(savedInstanceState);
    }

    public void cancelScan() {
        Log.i(TAG, "Started Canceling scan!");
        cancelDialog.show();
        if (executeTask != null) {
            executeTask.cancel(true);
        }
        final ProcessUtil.RunningProcess proc = runningProcess;
        if (proc != null) {
            backgroundExecutor.execute(proc::cancel);
        }
    }

    public void onScanButtonClick(View v) {
        if (startedScan) {
            cancelScan();
            return;
        }

        if (!dataReady) {
            Toast.makeText(this, getString(R.string.dlg_progress_title_extraction), Toast.LENGTH_SHORT).show();
            return;
        }

        nmapbin = NmapBinUtil.determineNmapBinLocation(this);
        if (!isBinaryHere(false)) {
            outputView.append(getString(R.string.info_binary_notok) + nmapbin + "\n");
            scrollToBottom();
            return;
        }

        File dataDir = NmapBinUtil.getDataDir(this);

        String[] scanSwitches = getResources().getStringArray(R.array.scan_values_array);
        String profileopt = scanSwitches[spinner.getSelectedItemPosition()];
        String defaultopts = sharedPrefs.getString("pref_defaultopts", getString(R.string.pref_default_defaultopts));
        boolean autoDns = sharedPrefs.getBoolean("pref_auto_dns", true);

        List<String> defaultArgList = ProcessUtil.splitArgs(defaultopts);
        List<String> profileArgList = ProcessUtil.splitArgs(profileopt);
        List<String> userArgList = ProcessUtil.splitArgs(editText.getText().toString());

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
        Log.i(TAG, "Executing (root=" + useRoot + "): " + displayCmd);
        outputView.append(getString(R.string.info_executing) + displayCmd + "\n");

        scanButton.setText(getString(R.string.scanbutton_stop));
        startedScan = true;

        executeTask = new ExecuteTask(this, argv, useRoot);
        executeTask.execute();
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        int id = item.getItemId();

        if (id == R.id.action_settings) {
            Intent i = new Intent(getApplicationContext(), SettingsActivity.class);
            startActivityForResult(i, 1);
        } else if (id == R.id.action_clear) {
            outputView.setText("");
        } else if (id == R.id.action_share) {
            Intent sendIntent = new Intent();
            sendIntent.setAction(Intent.ACTION_SEND);
            sendIntent.putExtra(Intent.EXTRA_TEXT, outputView.getText());
            sendIntent.setType("text/plain");
            startActivity(Intent.createChooser(sendIntent, getText(R.string.share_to)));
        } else if (id == R.id.action_copy2clipboard) {
            ClipboardManager clipboard = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            ClipData clip = ClipData.newPlainText(getString(R.string.clipboard_title), outputView.getText());
            clipboard.setPrimaryClip(clip);
            Toast.makeText(getApplicationContext(), getString(R.string.toast_copy2cliboard), Toast.LENGTH_SHORT).show();
        } else if (id == R.id.action_displayip) {
            outputView.append(NetUtil.getIPs());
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

    private boolean isBinaryHere(boolean displayOutput) {
        File nmapfile = new File(nmapbin);
        if (nmapfile.canExecute()) {
            if (displayOutput) {
                outputView.append(getString(R.string.info_binary_ok));
            }
            return true;
        } else {
            if (displayOutput) {
                outputView.append(getString(R.string.info_binary_notok) + nmapbin + "\n");
            }
            return false;
        }
    }

    private void scrollToBottom() {
        scrollView.post(() -> scrollView.smoothScrollTo(0, outputView.getBottom()));
    }

    private class ExecuteTask extends AsyncTask<Void, String, String> {
        final Context context;
        final List<String> argv;
        final boolean asRoot;
        PowerManager.WakeLock mWakeLock;

        public ExecuteTask(Context context, List<String> argv, boolean asRoot) {
            this.context = context;
            this.argv = argv;
            this.asRoot = asRoot;
        }

        @Override
        protected String doInBackground(Void... unused) {
            StringBuilder wholeoutput = new StringBuilder();
            ProcessUtil.RunningProcess proc = null;

            try {
                proc = ProcessUtil.RunningProcess.start(argv, asRoot);
                runningProcess = proc;

                try (BufferedReader inputStream = new BufferedReader(
                        new InputStreamReader(proc.getProcess().getInputStream(), StandardCharsets.UTF_8))) {
                    String pstdout;
                    while ((pstdout = inputStream.readLine()) != null) {
                        if (isCancelled() || proc.isCancelled()) {
                            break;
                        }
                        if (proc.consumeSentinelLine(pstdout)) {
                            continue;
                        }
                        String line = pstdout + "\n";
                        wholeoutput.append(line);
                        Log.i(TAG, "Stdout: " + line);
                        publishProgress(line);
                    }
                }

                if (!isCancelled() && !proc.isCancelled()) {
                    proc.getProcess().waitFor();
                }
            } catch (IOException e) {
                if (!isCancelled() && (proc == null || !proc.isCancelled())) {
                    String errLine = "Error running scan: " + e.getMessage() + "\n";
                    Log.e(TAG, errLine, e);
                    publishProgress(errLine);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                if (proc != null && (isCancelled() || proc.isCancelled())) {
                    proc.cancel();
                }
                runningProcess = null;
            }

            return wholeoutput.toString();
        }

        @Override
        protected void onPreExecute() {
            PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
            if (pm != null) {
                mWakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, getClass().getName());
                mWakeLock.acquire(SCAN_WAKELOCK_TIMEOUT_MS);
            }

            Toast.makeText(context, getString(R.string.toast_scan_started), Toast.LENGTH_SHORT).show();
        }

        @Override
        protected void onProgressUpdate(String... progress) {
            if (progress[0] != null) {
                outputView.append(progress[0]);
            }
            scrollToBottom();
        }

        protected void cleanupOnEnd() {
            if (mWakeLock != null && mWakeLock.isHeld()) {
                mWakeLock.release();
            }
            startedScan = false;
            scanButton.setText(getString(R.string.scanbtn));
            scrollToBottom();
        }

        @Override
        protected void onCancelled() {
            cleanupOnEnd();
            if (cancelDialog.isShowing()) {
                cancelDialog.dismiss();
            }
            Toast.makeText(context, getString(R.string.toast_scan_canceled), Toast.LENGTH_SHORT).show();
        }

        @Override
        protected void onPostExecute(String result) {
            cleanupOnEnd();
            if (cancelDialog.isShowing()) {
                cancelDialog.dismiss();
            }
            Toast.makeText(context, getString(R.string.toast_scan_finished), Toast.LENGTH_SHORT).show();
        }
    }
}
