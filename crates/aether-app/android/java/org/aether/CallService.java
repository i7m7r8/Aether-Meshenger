package org.aether;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;
import android.util.Log;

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
 * {@link #onStartCommand} does it immediately. The foreground
 * service type matches what the call actually uses: microphone
 * for an audio call, microphone|camera for a video call (the
 * {@link #EXTRA_VIDEO} extra from Rust). Claiming the camera
 * type for an audio call is not harmless on Android 14+: the
 * system verifies the runtime permission for every claimed
 * type and throws {@code SecurityException} when CAMERA was
 * never granted — exactly the state of a user who only ever
 * made audio calls. On API 26-28 the untyped overload is used.
 *
 * Declared in android/AndroidManifest.xml with
 * {@code foregroundServiceType="microphone|camera|mediaProjection"}:
 * the mediaProjection type is claimed only while screen
 * sharing (Android 14+ refuses to create a VirtualDisplay
 * unless a foreground service of that type is running).
 * {@code android:exported="false"}: only this app starts it.
 *
 * <p>Honesty: this is the ONLY foreground service the app runs,
 * and only for an active call. There is no messaging/node
 * foreground service keeping the P2P node alive in the
 * background — when the app is closed, delivery depends on a
 * UnifiedPush wake or the next app open, and the UI must not
 * claim otherwise.
 */
public class CallService extends Service {
    private static final String TAG = "aether-call";

    /** Notification channel id for the ongoing-call notification. */
    public static final String CHANNEL_ID = "aether-call";

    /** Start-intent extra: true when the call uses the camera. */
    public static final String EXTRA_VIDEO = "org.aether.CALL_VIDEO";

    /** Start-intent extra: true while screen sharing. */
    public static final String EXTRA_SCREEN = "org.aether.CALL_SCREEN";

    /**
     * True once {@link #promote} has actually claimed the
     * mediaProjection type. ScreenCaptureActivity polls this
     * before creating its VirtualDisplay: startForegroundService
     * is asynchronous, and Android 14+ throws if the projection
     * is created before the typed service is really running.
     */
    private static volatile boolean screenTypeActive;

    /** Last claimed video state, kept across screen-share starts. */
    private static volatile boolean lastVideo;

    /** Whether the mediaProjection foreground type is live. */
    public static boolean isScreenTypeActive() {
        return screenTypeActive;
    }

    private static final int NOTIFICATION_ID = 1;

    /**
     * Wake-lock leak bound: even if stop is never delivered, the
     * lock releases itself after 12 hours instead of draining
     * the battery forever. A call still running then keeps its
     * foreground-service importance; only the CPU wake lock
     * lapses.
     */
    private static final long WAKE_LOCK_TIMEOUT_MILLIS = 12L * 60L * 60L * 1000L;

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
        // startForeground FIRST: it has a ~5 second deadline, and
        // nothing (least of all the wake lock) may throw before it.
        // Tap returns to the call screen; before this the
        // ongoing notification was a dead end.
        Intent launch = getPackageManager().getLaunchIntentForPackage(getPackageName());
        PendingIntent contentIntent = launch == null ? null : PendingIntent.getActivity(
                this, NOTIFICATION_ID,
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                        | Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification.Builder builder = new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("AetherMesh call")
                .setContentText("Call in progress")
                .setSmallIcon(android.R.drawable.ic_menu_call)
                .setCategory(Notification.CATEGORY_CALL)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setOngoing(true)
                .setOnlyAlertOnce(true);
        if (contentIntent != null) {
            builder.setContentIntent(contentIntent);
        }
        Notification notification = builder.build();
        boolean video = intent != null && intent.hasExtra(EXTRA_VIDEO)
                ? intent.getBooleanExtra(EXTRA_VIDEO, false)
                : lastVideo;
        lastVideo = video;
        boolean screen = intent != null && intent.getBooleanExtra(EXTRA_SCREEN, false);
        if (!promote(notification, video, screen)) {
            // No type combination was accepted (permission
            // revoked mid-call, background-start refusal):
            // stop rather than crash the app or linger as a
            // started service that never promoted — Android
            // kills the process for the latter. The call
            // itself continues in-process; it just loses
            // foreground importance, which Rust's call
            // diagnostics already surface as a risk.
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        if (wakeLock != null) {
            try {
                // Bounded acquire, re-armed on every start: a
                // leaked lock can never drain the battery forever.
                if (wakeLock.isHeld()) {
                    wakeLock.release();
                }
                wakeLock.acquire(WAKE_LOCK_TIMEOUT_MILLIS);
            } catch (SecurityException e) {
                // WAKE_LOCK permission missing/revoked: the call
                // continues under foreground importance alone.
                // Never crash the service for the lock.
            }
        }
        return START_NOT_STICKY;
    }

    /**
     * Promote to foreground with the narrowest type set the
     * call needs. Android 14+ verifies the runtime
     * permission behind every claimed type, and a
     * while-in-use permission (mic/camera) does not count
     * while the app is backgrounded — answering from the
     * full-screen surface on a locked phone is exactly that
     * case. A refused camera claim retries microphone-only
     * (audio keeps flowing; video resumes when the app
     * comes forward) instead of crashing the process with
     * an uncaught SecurityException.
     */
    private boolean promote(Notification notification, boolean video, boolean screen) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            try {
                startForeground(NOTIFICATION_ID, notification);
                screenTypeActive = screen;
                return true;
            } catch (RuntimeException e) {
                Log.w(TAG, "startForeground refused", e);
                screenTypeActive = false;
                return false;
            }
        }
        int microphone = ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE;
        int wanted = microphone;
        if (video) {
            wanted |= ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA;
        }
        if (screen) {
            wanted |= ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION;
        }
        try {
            startForeground(NOTIFICATION_ID, notification, wanted);
            screenTypeActive = screen;
            return true;
        } catch (RuntimeException e) {
            Log.w(TAG, "startForeground refused for type " + wanted, e);
        }
        if (wanted == microphone) {
            screenTypeActive = false;
            return false;
        }
        // Drop the camera claim first (backgrounded answer),
        // but keep mediaProjection while sharing: without it
        // the VirtualDisplay cannot be created at all.
        int reduced = microphone;
        if (screen) {
            reduced |= ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION;
        }
        try {
            startForeground(NOTIFICATION_ID, notification, reduced);
            screenTypeActive = screen;
            return true;
        } catch (RuntimeException e) {
            Log.w(TAG, "startForeground refused for reduced type " + reduced, e);
        }
        try {
            startForeground(NOTIFICATION_ID, notification, microphone);
            screenTypeActive = false;
            return true;
        } catch (RuntimeException e) {
            Log.w(TAG, "startForeground refused for microphone type", e);
            screenTypeActive = false;
            return false;
        }
    }

    @Override
    public void onDestroy() {
        screenTypeActive = false;
        if (wakeLock != null && wakeLock.isHeld()) {
            wakeLock.release();
        }
        stopForeground(STOP_FOREGROUND_REMOVE);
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
