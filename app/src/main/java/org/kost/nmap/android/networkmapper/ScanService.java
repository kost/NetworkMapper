package org.kost.nmap.android.networkmapper;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;
import android.util.Log;

import androidx.annotation.Nullable;
import androidx.core.app.NotificationCompat;
import androidx.core.app.ServiceCompat;

/**
 * Foreground service that keeps active Nmap scans alive when the user switches apps
 * or locks the screen, displaying an ongoing notification with a Stop action.
 */
public class ScanService extends Service {
    private static final String TAG = "NetworkMapper";

    public static final String ACTION_START = "org.kost.nmap.android.networkmapper.action.START_SCAN";
    public static final String ACTION_STOP = "org.kost.nmap.android.networkmapper.action.STOP_SCAN";
    public static final String EXTRA_TARGET_SUMMARY = "target_summary";
    public static final String EXTRA_TOOL_NAME = "tool_name";

    private static final String CHANNEL_ID = "networkmapper_scan";
    private static final int NOTIFICATION_ID = 1001;
    private static final long WAKELOCK_TIMEOUT_MS = 60L * 60L * 1000L; // 1 hour max

    private PowerManager.WakeLock wakeLock;

    @Override
    public void onCreate() {
        super.onCreate();
        ensureNotificationChannel();
    }

    @Override
    public int onStartCommand(@Nullable Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;

        if (ACTION_STOP.equals(action)) {
            updateNotification(
                    ScanSession.getInstance().getCurrentTool().getDisplayName(),
                    ScanSession.getInstance().getCurrentTargetSummary(),
                    true);
            ScanSession.getInstance().cancelScan();
            return START_NOT_STICKY;
        }

        String toolName = intent != null ? intent.getStringExtra(EXTRA_TOOL_NAME) : null;
        if (toolName == null || toolName.trim().isEmpty()) {
            toolName = ScanSession.getInstance().getCurrentTool().getDisplayName();
        }
        String targetSummary = intent != null ? intent.getStringExtra(EXTRA_TARGET_SUMMARY) : null;
        if (targetSummary == null || targetSummary.trim().isEmpty()) {
            targetSummary = ScanSession.getInstance().getCurrentTargetSummary();
        }

        Notification notification = buildNotification(toolName, targetSummary, false);
        int serviceType = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
                ? ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
                : 0;
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, serviceType);

        acquireWakeLock();
        ScanSession.getInstance().executePendingScan(this::stopServiceCleanly);
        return START_NOT_STICKY;
    }

    @Override
    public void onTimeout(int startId, int fgsType) {
        Log.w(TAG, "Foreground service timeout reached; canceling active scan");
        ScanSession.getInstance().cancelScan();
        stopServiceCleanly();
    }

    @Override
    public void onDestroy() {
        releaseWakeLock();
        super.onDestroy();
    }

    @Nullable
    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void stopServiceCleanly() {
        releaseWakeLock();
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    private synchronized void acquireWakeLock() {
        releaseWakeLock();
        PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
        if (pm != null) {
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "NetworkMapper:ScanWakeLock");
            wakeLock.acquire(WAKELOCK_TIMEOUT_MS);
        }
    }

    private synchronized void releaseWakeLock() {
        if (wakeLock != null && wakeLock.isHeld()) {
            wakeLock.release();
        }
        wakeLock = null;
    }

    private void ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null && nm.getNotificationChannel(CHANNEL_ID) == null) {
                NotificationChannel channel = new NotificationChannel(
                        CHANNEL_ID,
                        getString(R.string.notif_channel_scan_name),
                        NotificationManager.IMPORTANCE_LOW);
                channel.setDescription(getString(R.string.notif_channel_scan_desc));
                nm.createNotificationChannel(channel);
            }
        }
    }

    private void updateNotification(String toolName, String targetSummary, boolean canceling) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) {
            nm.notify(NOTIFICATION_ID, buildNotification(toolName, targetSummary, canceling));
        }
    }

    private Notification buildNotification(String toolName, String targetSummary, boolean canceling) {
        Intent openIntent = new Intent(this, MainActivity.class);
        openIntent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent contentPendingIntent = PendingIntent.getActivity(
                this, 0, openIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Intent stopIntent = new Intent(this, ScanService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPendingIntent = PendingIntent.getService(
                this, 1, stopIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        String title = getString(R.string.notif_scan_title, toolName != null ? toolName : "Nmap");
        String contentText;
        if (canceling) {
            contentText = getString(R.string.notif_scan_canceling);
        } else if (targetSummary != null && !targetSummary.trim().isEmpty()) {
            contentText = getString(R.string.notif_scan_running, targetSummary.trim());
        } else {
            contentText = title;
        }

        NotificationCompat.Builder builder = new NotificationCompat.Builder(this, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_stat_scan)
                .setContentTitle(title)
                .setContentText(contentText)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setProgress(0, 0, true)
                .setContentIntent(contentPendingIntent);

        if (!canceling) {
            builder.addAction(0, getString(R.string.notif_action_stop), stopPendingIntent);
        }

        return builder.build();
    }
}
