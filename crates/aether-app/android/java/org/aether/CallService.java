package org.aether;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;
import android.util.Log;

/**
 * Foreground service for a ringing or active call.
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
 * While ringing (before answer, {@link #EXTRA_RINGING}) the
 * service claims only the phoneCall type: no microphone or
 * camera runtime permission exists yet, and claiming those
 * types would throw on Android 14+ exactly when the call must
 * not be missed. The ringing service is START_STICKY with a
 * persisted deadline: if the process is killed mid-ring the
 * system restarts it, it re-promotes and holds the wake lock
 * until the ring deadline, and tapping its notification
 * relaunches the app, whose persisted ringing episode plus
 * the caller's offer retransmit re-rings the call. It stops
 * itself at the deadline so a dead ring never lingers.
 *
 * Declared in android/AndroidManifest.xml with
 * {@code foregroundServiceType="phoneCall|microphone|camera|mediaProjection"}:
 * the mediaProjection type is claimed only while screen
 * sharing (Android 14+ refuses to create a VirtualDisplay
 * unless a foreground service of that type is running).
 * {@code android:exported="false"}: only this app starts it.
 *
 * <p>Honesty: this is the ONLY foreground service the app runs,
 * and only for a ringing or active call. There is no messaging/node
 * foreground service keeping the P2P node alive in the
 * background — when the app is closed, delivery depends on a
 * UnifiedPush wake or the next app open, and the UI must not
 * claim otherwise.
 */
public class CallService extends Service {
    private static final String TAG = "aether-call";

    /** Notification channel id for the ongoing-call notification. */
    public static final String CHANNEL_ID = "aether-call-v3";

    /** Start-intent extra: true when the call uses the camera. */
    public static final String EXTRA_VIDEO = "org.aether.CALL_VIDEO";

    /** Start-intent extra: true while screen sharing. */
    public static final String EXTRA_SCREEN = "org.aether.CALL_SCREEN";

    /** Start-intent extra: true while an incoming call rings. */
    public static final String EXTRA_RINGING = "org.aether.CALL_RINGING";

    private static final String PREFS = "aether-call-service";
    private static final String PREF_RINGING_DEADLINE = "ringing_deadline_millis";

    /** Ring window (45 s in Rust) plus slack for the answer tap. */
    private static final long RINGING_WINDOW_MILLIS = 55_000L;

    /** Promote retries inside the ~5 s startForeground deadline. */
    private static final int MAX_PROMOTE_ATTEMPTS = 8;

    /**
     * Upgrade retries after a shortService fallback promotion:
     * the deadline is already satisfied, so these only try to
     * regain the proper call type (e.g. once the full-screen
     * surface grants the while-in-use exemption).
     */
    private static final int MAX_UPGRADE_ATTEMPTS = 40;
    private static final long PROMOTE_RETRY_MILLIS = 600L;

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

    // slice12: ongoing-call shade actions. Labels arrive
    // localised (EN/BN) from Rust with the mute state; the
    // defaults only cover the first start before Rust syncs.
    private static volatile CallService instance;
    private static volatile boolean callMuted;
    private static volatile String muteLabel = "Mute";
    private static volatile String unmuteLabel = "Unmute";
    private static volatile String hangupLabel = "End call";
    private static volatile String currentCallId = "";
    private boolean lastRinging;

    /**
     * Refresh the ongoing-call notification's mute/hangup
     * actions from Rust (mute state + localised labels).
     * Reposts in place when the service is running.
     */
    public static void updateCallNotification(Context context, boolean muted,
            String mute, String unmute, String hangup, String callId) {
        callMuted = muted;
        currentCallId = callId == null ? "" : callId;
        if (mute != null && !mute.isEmpty()) {
            muteLabel = mute;
        }
        if (unmute != null && !unmute.isEmpty()) {
            unmuteLabel = unmute;
        }
        if (hangup != null && !hangup.isEmpty()) {
            hangupLabel = hangup;
        }
        CallService service = instance;
        if (service != null && context != null) {
            NotificationManager manager =
                    context.getSystemService(NotificationManager.class);
            if (manager != null) {
                try {
                    manager.notify(NOTIFICATION_ID,
                            service.buildNotification(service.lastRinging));
                } catch (RuntimeException e) {
                    Log.w(TAG, "updating call notification failed", e);
                }
            }
        }
    }

    private final Handler handler = new Handler(Looper.getMainLooper());
    private Notification pendingNotification;
    private boolean pendingVideo;
    private boolean pendingScreen;
    private boolean pendingRinging;
    private int pendingStartId;
    private int promoteAttempts;
    /** Type set actually claimed by the last promotion, 0 = none. */
    private int promotedType;
    private final Runnable promoteRetry = this::retryPromote;
    private final Runnable ringingDeadlineStop = () -> {
        clearRingingDeadline();
        stopSelf();
    };

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        CallPlatform.ensureChannelGroups(this);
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
        boolean ringing;
        boolean video;
        boolean screen;
        if (intent == null) {
            // START_STICKY restart after the process was killed
            // mid-ring: only a persisted, unexpired ringing
            // deadline revives the service. Anything else is a
            // stale restart and stops at once.
            long deadline = ringingDeadline();
            if (deadline <= System.currentTimeMillis()) {
                clearRingingDeadline();
                stopSelf(startId);
                return START_NOT_STICKY;
            }
            ringing = true;
            video = lastVideo;
            screen = false;
        } else {
            ringing = intent.getBooleanExtra(EXTRA_RINGING, false);
            video = intent.hasExtra(EXTRA_VIDEO)
                    ? intent.getBooleanExtra(EXTRA_VIDEO, false)
                    : lastVideo;
            screen = intent.getBooleanExtra(EXTRA_SCREEN, false);
        }
        lastVideo = video;
        if (ringing) {
            persistRingingDeadline(
                    System.currentTimeMillis() + RINGING_WINDOW_MILLIS);
            handler.removeCallbacks(ringingDeadlineStop);
            handler.postDelayed(ringingDeadlineStop, RINGING_WINDOW_MILLIS);
        } else {
            // Answered / outgoing: the active call owns the
            // service now; the ring deadline no longer applies.
            clearRingingDeadline();
            handler.removeCallbacks(ringingDeadlineStop);
        }
        // startForeground FIRST: it has a ~5 second deadline, and
        // nothing (least of all the wake lock) may throw before it.
        // Tap returns to the call screen; before this the
        // ongoing notification was a dead end.
        Notification notification = buildNotification(ringing);
        pendingNotification = notification;
        pendingVideo = video;
        pendingScreen = screen;
        pendingRinging = ringing;
        pendingStartId = startId;
        promoteAttempts = 0;
        handler.removeCallbacks(promoteRetry);
        if (!tryPromote() || onlyShortService()) {
            // A refused type claim (permission revoked mid-ring,
            // background-start race) gets bounded retries inside
            // the startForeground deadline instead of one shot:
            // the refusal is often transient (the full-screen
            // surface coming forward grants the exemption).
            handler.postDelayed(promoteRetry, PROMOTE_RETRY_MILLIS);
        }
        return ringing ? START_STICKY : START_NOT_STICKY;
    }

    private PendingIntent actionPendingIntent(String action, int requestCode) {
        Intent intent = new Intent(this, NotificationActionReceiver.class)
                .setAction(action)
                .putExtra(NotificationActionReceiver.EXTRA_CALL_ID, currentCallId);
        return PendingIntent.getBroadcast(this, requestCode, intent,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    // Notification.Action.Builder(int,...) deprecated for
    // Icon overload (API 23+ type differs); int-resource form
    // is valid across minSdk 26+ and keeps action icons.
    @SuppressWarnings("deprecation")
    private Notification buildNotification(boolean ringing) {
        lastRinging = ringing;
        Intent launch = getPackageManager().getLaunchIntentForPackage(getPackageName());
        PendingIntent contentIntent = launch == null ? null : PendingIntent.getActivity(
                this, NOTIFICATION_ID,
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                        | Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification.Builder builder = new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle(ringing ? "Incoming AetherMesh call" : "AetherMesh call")
                .setContentText(ringing ? "Ringing" : "Call in progress")
                .setSmallIcon(PushNotifications.smallIcon(this))
                .setCategory(Notification.CATEGORY_CALL)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setOngoing(true)
                .setOnlyAlertOnce(true);
        if (contentIntent != null) {
            builder.setContentIntent(contentIntent);
        }
        if (!ringing) {
            // slice12: mute / hangup from the shade, wired to
            // the live call in Rust (NotificationActionReceiver
            // -> CallPlatform.emit). Ringing keeps Answer /
            // Decline on the incoming-call notification only.
            builder.addAction(new Notification.Action.Builder(
                    android.R.drawable.ic_lock_silent_mode,
                    callMuted ? unmuteLabel : muteLabel,
                    actionPendingIntent(
                            NotificationActionReceiver.ACTION_CALL_MUTE_TOGGLE, 51))
                    .build());
            builder.addAction(new Notification.Action.Builder(
                    android.R.drawable.ic_menu_call,
                    hangupLabel,
                    actionPendingIntent(
                            NotificationActionReceiver.ACTION_CALL_HANGUP, 52))
                    .build());
        }
        return builder.build();
    }

    /** True when only the shortService fallback type is claimed. */
    private boolean onlyShortService() {
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE
                && promotedType == ServiceInfo.FOREGROUND_SERVICE_TYPE_SHORT_SERVICE;
    }

    private void retryPromote() {
        if (pendingNotification == null) {
            return;
        }
        if (tryPromote() && !onlyShortService()) {
            return;
        }
        if (promotedType != 0) {
            // Already promoted (shortService fallback): the
            // startForeground deadline is satisfied and the
            // process cannot be killed for it. Keep trying to
            // upgrade to the proper call type for a bounded
            // window, then stay on shortService until its
            // system timeout stops us cleanly.
            if (promoteAttempts < MAX_UPGRADE_ATTEMPTS) {
                handler.postDelayed(promoteRetry, PROMOTE_RETRY_MILLIS);
            }
            return;
        }
        if (promoteAttempts >= MAX_PROMOTE_ATTEMPTS) {
            // No type combination was accepted after retries
            // (shortService included, so this should be
            // unreachable): stop rather than linger as a
            // started service that never promoted. Rust's
            // poll retries the start with backoff while the
            // call still rings.
            stopSelf(pendingStartId);
            return;
        }
        handler.postDelayed(promoteRetry, PROMOTE_RETRY_MILLIS);
    }

    /**
     * shortService time budget exhausted (API 35+): the proper
     * call type was never regained, so stop cleanly instead
     * of letting the system kill the process.
     */
    @Override
    public void onTimeout(int startId) {
        Log.w(TAG, "shortService timeout, stopping call service");
        stopSelf(startId);
    }

    private boolean tryPromote() {
        promoteAttempts++;
        if (!promote(pendingNotification, pendingVideo, pendingScreen,
                pendingRinging)) {
            return false;
        }
        if (wakeLock != null) {
            try {
                // Bounded acquire, re-armed on every start: a
                // leaked lock can never drain the battery forever.
                // Ringing holds it only for the ring window.
                if (wakeLock.isHeld()) {
                    wakeLock.release();
                }
                wakeLock.acquire(pendingRinging
                        ? RINGING_WINDOW_MILLIS + 30_000L
                        : WAKE_LOCK_TIMEOUT_MILLIS);
            } catch (SecurityException e) {
                // WAKE_LOCK permission missing/revoked: the call
                // continues under foreground importance alone.
                // Never crash the service for the lock.
            }
        }
        return true;
    }

    private long ringingDeadline() {
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        return prefs.getLong(PREF_RINGING_DEADLINE, 0L);
    }

    private void persistRingingDeadline(long deadlineMillis) {
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putLong(PREF_RINGING_DEADLINE, deadlineMillis)
                .apply();
    }

    private void clearRingingDeadline() {
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .remove(PREF_RINGING_DEADLINE)
                .apply();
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
    private boolean promote(Notification notification, boolean video, boolean screen,
            boolean ringing) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            try {
                startForeground(NOTIFICATION_ID, notification);
                screenTypeActive = screen;
                promotedType = -1;
                return true;
            } catch (RuntimeException e) {
                Log.w(TAG, "startForeground refused", e);
                screenTypeActive = false;
                return false;
            }
        }
        int phoneCall = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                ? ServiceInfo.FOREGROUND_SERVICE_TYPE_PHONE_CALL : 0;
        int microphone = ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE;
        if (ringing) {
            // PhoneCall only: no mic/camera claim exists to
            // refuse before answer. Pre-API-30 has no phoneCall
            // type, so microphone is the fallback claim there.
            int ringingType = phoneCall != 0 ? phoneCall : microphone;
            try {
                startForeground(NOTIFICATION_ID, notification, ringingType);
                screenTypeActive = false;
                promotedType = ringingType;
                return true;
            } catch (RuntimeException e) {
                Log.w(TAG, "startForeground refused for ringing type "
                        + ringingType, e);
            }
            // phoneCall refused (no self-managed Telecom
            // registration on some builds): fall through to
            // the shortService last resort below instead of
            // never promoting — a startForegroundService that
            // never promotes gets the whole process killed
            // (ForegroundServiceDidNotStartInTimeException),
            // which is the call-tap-to-home-screen crash.
            return promoteShortService(notification);
        }
        int wanted = phoneCall | microphone;
        if (video) {
            wanted |= ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA;
        }
        if (screen) {
            wanted |= ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION;
        }
        try {
            startForeground(NOTIFICATION_ID, notification, wanted);
            screenTypeActive = screen;
            promotedType = wanted;
            return true;
        } catch (RuntimeException e) {
            Log.w(TAG, "startForeground refused for type " + wanted, e);
        }
        // Drop the camera claim first (backgrounded answer),
        // but keep mediaProjection while sharing: without it
        // the VirtualDisplay cannot be created at all.
        int reduced = phoneCall | microphone;
        if (screen) {
            reduced |= ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION;
        }
        if (reduced != wanted) {
            try {
                startForeground(NOTIFICATION_ID, notification, reduced);
                screenTypeActive = screen;
                promotedType = reduced;
                return true;
            } catch (RuntimeException e) {
                Log.w(TAG, "startForeground refused for reduced type " + reduced, e);
            }
        }
        // Mic claim refused too (revoked / while-in-use in the
        // background): phoneCall alone keeps foreground
        // importance and the wake lock, so the call is not
        // killed; audio resumes when permission returns.
        if (phoneCall != 0) {
            try {
                startForeground(NOTIFICATION_ID, notification, phoneCall);
                screenTypeActive = false;
                promotedType = phoneCall;
                return true;
            } catch (RuntimeException e) {
                Log.w(TAG, "startForeground refused for phoneCall type", e);
            }
        }
        try {
            startForeground(NOTIFICATION_ID, notification, microphone);
            screenTypeActive = false;
            promotedType = microphone;
            return true;
        } catch (RuntimeException e) {
            Log.w(TAG, "startForeground refused for microphone type", e);
        }
        return promoteShortService(notification);
    }

    /**
     * Last-resort promotion: shortService needs no runtime
     * permission and no while-in-use exemption, so it is
     * accepted whenever the proper call types are refused
     * (permission revoked, backgrounded answer, phoneCall
     * without Telecom registration). Claiming it satisfies
     * the startForeground deadline — without it Android
     * kills the whole process ~5 s after
     * startForegroundService, dumping the user on the home
     * screen mid-call-tap. The retry loop keeps trying to
     * upgrade to the proper type; if that never succeeds
     * the system shortService budget (~3 min) ends in
     * {@link #onTimeout}, a clean stop, not a kill.
     */
    private boolean promoteShortService(Notification notification) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            screenTypeActive = false;
            return false;
        }
        try {
            startForeground(NOTIFICATION_ID, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SHORT_SERVICE);
            screenTypeActive = false;
            promotedType = ServiceInfo.FOREGROUND_SERVICE_TYPE_SHORT_SERVICE;
            Log.w(TAG, "promoted as shortService fallback; "
                    + "retrying proper call type");
            return true;
        } catch (RuntimeException e) {
            Log.w(TAG, "startForeground refused for shortService", e);
            screenTypeActive = false;
            return false;
        }
    }

    @Override
    public void onDestroy() {
        if (instance == this) {
            instance = null;
        }
        handler.removeCallbacks(promoteRetry);
        handler.removeCallbacks(ringingDeadlineStop);
        pendingNotification = null;
        promotedType = 0;
        // A normal stop (settle / answer upgrade handled by a
        // fresh start) clears the persisted ring deadline; a
        // process kill never reaches onDestroy, so the sticky
        // restart still finds it.
        clearRingingDeadline();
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
        channel.setGroup(CallPlatform.GROUP_CALLS);
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager != null) {
            manager.createNotificationChannel(channel);
        }
    }
}
