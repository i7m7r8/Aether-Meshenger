package org.aether;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;

/**
 * Foreground service for an active call.
 *
 * Started from Rust ({@code start_call_service} in
 * crates/aether-app/src/android.rs) via
 * {@code startForegroundService}; stopped the same way
 * ({@code stop_call_service}). The service holds a partial wake
 * lock and posts an ongoing call notification, so a call survives
 * the app being backgrounded.
 *
 * {@code startForeground} must be called within ~5 seconds of
 * {@code startForegroundService} or the system kills the app, so
 * {@link #onStartCommand} does it immediately. The
 * microphone|camera foreground service types (API 29+) match what
 * a call uses; on API 26-28 the untyped overload is used.
 *
 * Declared in android/AndroidManifest.xml with
 * {@code foregroundServiceType="microphone|camera"}.
 * {@code android:exported="false"}: only this app starts it.
 */
public class CallService extends Service {
    /** Notification channel id for the ongoing-call notification. */
    public static final String CHANNEL_ID = "aether-call";

    private static final int NOTIFICATION_ID = 1;

    private PowerManager.WakeLock wakeLock;

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannel();
        PowerManager powerManager =
                (PowerManager) getSystemService(POWER_SERVICE);
        if (powerManager != null) {
            wakeLock = powerManager.newWakeLock(
                    PowerManager.PARTIAL_WAKE_LOCK, "aether:call");
            wakeLock.setReferenceCounted(false);
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (wakeLock != null && !wakeLock.isHeld()) {
            wakeLock.acquire();
        }
        Notification notification = new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("aether call")
                .setContentText("Call in progress")
                .setSmallIcon(android.R.drawable.ic_menu_call)
                .setOngoing(true)
                .build();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            int type = ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
                    | ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA;
            startForeground(NOTIFICATION_ID, notification, type);
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
        return START_NOT_STICKY;
    }

    @Override
    public void onDestroy() {
        if (wakeLock != null && wakeLock.isHeld()) {
            wakeLock.release();
        }
        stopForeground(true);
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return;
        }
        NotificationChannel channel = new NotificationChannel(
                CHANNEL_ID, "Calls", NotificationManager.IMPORTANCE_LOW);
        channel.setDescription("Ongoing aether calls");
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager != null) {
            manager.createNotificationChannel(channel);
        }
    }
}
