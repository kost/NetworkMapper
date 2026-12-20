package org.kost.nmap.android.networkmapper;

import android.app.Application;
import android.content.Context;

import androidx.annotation.NonNull;
import androidx.lifecycle.AndroidViewModel;
import androidx.lifecycle.LiveData;

import java.util.List;

/**
 * ViewModel exposing scan state and bundled-data readiness across configuration changes.
 */
public class ScanViewModel extends AndroidViewModel {
    private final ScanSession session = ScanSession.getInstance();

    public ScanViewModel(@NonNull Application application) {
        super(application);
        session.initOnce(application);
    }

    public LiveData<String> getOutput() {
        return session.getOutput();
    }

    public LiveData<Boolean> isScanning() {
        return session.isScanning();
    }

    public LiveData<Boolean> isCanceling() {
        return session.isCanceling();
    }

    public LiveData<Boolean> isDataReady() {
        return session.isDataReady();
    }

    public LiveData<int[]> getExtractProgress() {
        return session.getExtractProgress();
    }

    public LiveData<Integer> getEventMessageRes() {
        return session.getEventMessageRes();
    }

    public LiveData<Boolean> hasRoot() {
        return session.hasRoot();
    }

    public LiveData<Boolean> isInteractiveInputActive() {
        return session.isInteractiveInputActive();
    }

    public LiveData<NmapXmlParser.ScanReport> getLatestReport() {
        return session.getLatestReport();
    }

    public boolean isRootAvailable() {
        return session.isRootAvailable();
    }

    public void sendInteractiveInput(String text, boolean crlf) {
        session.sendInteractiveInput(text, crlf);
    }

    public void sendInteractiveEof() {
        session.sendInteractiveEof();
    }

    public void consumeEvent() {
        session.consumeEvent();
    }

    public boolean isAssetsReady() {
        return session.isAssetsReady();
    }

    public boolean isScanActive() {
        return session.isScanActive();
    }

    public void startScan(Context context, ScanTool tool, String profileName,
                          List<String> argv, String targetSummary, String displayCmd) {
        session.startScan(context, tool, profileName, argv, targetSummary, displayCmd);
    }

    public void cancelScan() {
        session.cancelScan();
    }

    public void clearOutput() {
        session.clearOutput();
    }

    public void setOutput(String text) {
        session.setOutput(text);
    }

    public void appendOutput(String text) {
        session.appendOutput(text);
    }
}
