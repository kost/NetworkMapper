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
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;


public class MainActivity extends AppCompatActivity {
    private static final String TAG = "NetworkMapper";

    private ProgressDialog extractProgressDialog;
    private ProgressDialog cancelDialog;

    private TextView outputView;
    private EditText editText;
    private ScrollView scrollView;
    private Spinner spinner;
    private Button scanButton;

    private SharedPreferences sharedPrefs;

    private String nmapbin;
    private String shellToRun;

    private boolean startedScan;
    private volatile boolean dataReady;
    private ExecuteTask executeTask;
    private final ExecutorService assetExecutor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    Process scanProcess;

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
        shellToRun = "sh";
        Log.i(TAG, "shell: " + shellToRun + " nmapbin: " + nmapbin);

        if (savedInstanceState != null) {
            Log.i(TAG, "RestoreState()");
            outputView.setText(savedInstanceState.getString("outputView"));
            shellToRun = savedInstanceState.getString("shellToRun", "sh");
        } else {
            outputView.setText("");
            displaySuInfo();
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
        assetExecutor.shutdown();
        super.onDestroy();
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
        assetExecutor.execute(() -> {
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

    private void displaySuInfo() {
        if (ProcessUtil.canRunRootCommands()) {
            outputView.append(getString(R.string.info_gotroot));
            shellToRun = "su";
        } else {
            outputView.append(getString(R.string.info_noroot));
        }
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        getMenuInflater().inflate(R.menu.menu_main, menu);
        return true;
    }

    @Override
    public void onSaveInstanceState(Bundle savedInstanceState) {
        savedInstanceState.putString("outputView", outputView.getText().toString());
        savedInstanceState.putString("shellToRun", shellToRun);
        super.onSaveInstanceState(savedInstanceState);
    }

    public void cancelScan() {
        Log.i(TAG, "Started Canceling scan!");
        cancelDialog.show();
        executeTask.cancel(true);
        Thread cancelThread = new Thread() {
            @Override
            public void run() {
                try {
                    if (scanProcess != null) {
                        Integer pid = ProcessUtil.getpid(scanProcess);
                        if (pid != null) {
                            Integer childPid = ProcessUtil.getppid(pid, shellToRun);
                            if (childPid != null) {
                                String killstr = "/system/bin/kill -9 " + childPid;
                                Log.i(TAG, "Executing kill: " + killstr);
                                Runtime.getRuntime().exec(killstr);
                            }
                        }
                        scanProcess.destroy();
                    }
                } catch (IOException e) {
                    Log.e(TAG, "Error killing process", e);
                }
            }
        };
        Log.i(TAG, "Starting canceling thread.");
        cancelThread.start();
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
        String profileopt = " " + scanSwitches[spinner.getSelectedItemPosition()] + " ";

        String defaultopts = sharedPrefs.getString("pref_defaultopts", getString(R.string.pref_default_defaultopts));
        String userArgs = SanitUtil.PoorManFilter(editText.getText().toString());
        String filteredDefaultOpts = SanitUtil.PoorManFilter(defaultopts);
        boolean autoDns = sharedPrefs.getBoolean("pref_auto_dns", true);

        StringBuilder sbcmdline = new StringBuilder();
        sbcmdline.append(NmapBinUtil.shellQuote(nmapbin));
        sbcmdline.append(" --datadir ");
        sbcmdline.append(NmapBinUtil.shellQuote(dataDir.getAbsolutePath()));

        if (autoDns && !NetUtil.hasExplicitDnsOption(filteredDefaultOpts, profileopt, userArgs)) {
            sbcmdline.append(" ");
            sbcmdline.append(NetUtil.buildDnsArgs(this));
        }

        if (filteredDefaultOpts.length() > 0) {
            sbcmdline.append(" ");
            sbcmdline.append(filteredDefaultOpts);
            sbcmdline.append(" ");
        }
        sbcmdline.append(profileopt);
        sbcmdline.append(" ");
        sbcmdline.append(userArgs);
        String cmdline = sbcmdline.toString();

        Log.i(TAG, "Executing: " + cmdline);
        outputView.append(getString(R.string.info_executing) + cmdline + "\n");

        scanButton.setText(getString(R.string.scanbutton_stop));
        startedScan = true;

        executeTask = new ExecuteTask(this);
        executeTask.execute(cmdline);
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

    private class ExecuteTask extends AsyncTask<String, String, String> {
        final Context context;
        PowerManager.WakeLock mWakeLock;

        public ExecuteTask(Context context) {
            this.context = context;
        }

        @Override
        protected String doInBackground(String... sParm) {
            String cmdline = sParm[0];
            String pstdout;
            StringBuilder wholeoutput = new StringBuilder();
            String[] commands = {cmdline};

            try {
                ProcessBuilder processBuilder = new ProcessBuilder(shellToRun);
                processBuilder.redirectErrorStream(true);
                scanProcess = processBuilder.start();

                DataOutputStream outputStream = new DataOutputStream(scanProcess.getOutputStream());
                BufferedReader inputStream = new BufferedReader(new InputStreamReader(scanProcess.getInputStream()));

                for (String single : commands) {
                    Log.i(TAG, "Single Executing: " + single);
                    outputStream.writeBytes(single + "\n");
                    outputStream.flush();
                }
                outputStream.writeBytes("exit\n");
                outputStream.flush();
                while ((pstdout = inputStream.readLine()) != null) {
                    if (isCancelled()) {
                        scanProcess.destroy();
                        break;
                    } else {
                        String line = pstdout + "\n";
                        wholeoutput.append(line);
                        Log.i(TAG, "Stdout: " + line);
                        publishProgress(line, null);
                    }
                }

                if (!isCancelled()) {
                    scanProcess.waitFor();
                }
            } catch (IOException | InterruptedException e) {
                throw new RuntimeException(e);
            }

            return wholeoutput.toString();
        }

        @Override
        protected void onPreExecute() {
            PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
            mWakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, getClass().getName());
            mWakeLock.acquire();

            Toast.makeText(context, getString(R.string.toast_scan_started), Toast.LENGTH_SHORT).show();
        }

        @Override
        protected void onProgressUpdate(String... progress) {
            if (progress[0] != null) outputView.append(progress[0]);
            if (progress[1] != null) outputView.append(progress[1]);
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
            Toast.makeText(context, getString(R.string.toast_scan_finished), Toast.LENGTH_SHORT).show();
        }
    }
}
