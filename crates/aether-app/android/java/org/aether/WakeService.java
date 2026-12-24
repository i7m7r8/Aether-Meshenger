package org.aether;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;
import android.util.Log;

/**
 * Foreground service started by {@link PushReceiver} on a
 * call wake ping, before any Rust code runs.
 *
 * <p>Why it exists: a frozen or killed callee cannot ring.
 * The UnifiedPush {@code MESSAGE} broadcast creates the
 * process, but the native library is not loaded and no node
 * is running, so the receiver could only queue the ping for
 * the next manual app open — the 45 s ring window expired
 * long before. This service closes that gap:
 *
 * <ol>
 *   <li>promotes to foreground at once (shortService on
 *       API 34+, dataSync before), so the process is neither
 *       refrozen nor killed while it fetches;</li>
 *   <li>holds a bounded partial wake lock;</li>
 *   <li>launches the main activity, which loads Rust, starts
 *       the node, replays the queued ping, polls the DHT
 *       mailbox (where the caller deposited the sealed
 *       offer) and rings through the normal verified path.</li>
 * </ol>
 *
 * <p>Nothing rings from here: the ping is unauthenticated,
 * so this service only raises the app — the verified offer
 * fetched over P2P/DHT is what rings, exactly as when the
 * app was already open. The notification is a generic
 * "checking" notice with a tap target, replaced by the real
 * incoming-call notification once the offer verifies.
 * Background activity launch may be refused on some builds;
 * then the heads-up notification is the fallback and the
 * foreground hold still keeps the process alive for the
 * tap. The service stops itself after
 * {@link #HOLD_MILLIS} (ring window plus fetch slack) so a
 * forged/stale ping can never hold the phone awake.
 *
 * <p>Declared in {@code android/AndroidManifest.xml} with
 * {@code foregroundServiceType="dataSync|shortService"} and
 * {@code android:exported="false"}: only this app starts it.
 */
public class WakeService extends Service {
    private static final String TAG = "aether-wake";

    /** Notification channel id for the call-wake notice. */
    public static final String CHANNEL_ID = "aether-wake-v3";

    /**
     * Fetch-wake (first-contact / transfer / message) holds
     * ride the existing low-importance sync channel, not the
     * HIGH call-wake channel in the Calls group: a contact
     * request fetch is not a call, and two HIGH heads-ups
     * (this hold + the persistent generic fallback) for one
     * wake trained users to swipe both away. The generic
     * fallback is the alerting surface; this hold is the
     * quiet foreground-importance notice.
     */
    static final String FETCH_CHANNEL_ID = "aether-push-watch-v3";

    private static final int NOTIFICATION_ID = 7;

    /** Ring window (45 s in Rust) plus cold-start fetch slack. */
    private static final long HOLD_MILLIS = 90_000L;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable stop = () -> stopSelf();
    private PowerManager.WakeLock wakeLock;

    /** Intent extra: true = call wake, false = fetch wake. */
    static final String EXTRA_CALL_WAKE = "aether_call_wake";

    /** Start the wake hold for a call; safe from a receiver. */
    public static boolean start(Context context) {
        return start(context, true);
    }

    /**
     * Start the wake hold. slice10 completion: first-contact
     * and transfer wakes also raise a killed app (to fetch,
     * not to ring) — {@code callWake=false} shows a generic
     * checking notice with no full-screen intent, so a
     * fetch wake never looks or behaves like a call.
     *
     * <p>True when the system accepted the start. Callers must
     * not consume their raise rate-limit, and must fall back
     * to a user-visible notification, when this is false —
     * otherwise a refused FGS start (API 31+ background
     * restrictions, vendor policy) silently swallows the
     * wake and suppresses every retry in the interval.
     */
    public static boolean start(Context context, boolean callWake) {
        Intent intent = new Intent(context, WakeService.class);
        intent.putExtra(EXTRA_CALL_WAKE, callWake);
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent);
            } else {
                context.startService(intent);
            }
            return true;
        } catch (RuntimeException e) {
            // ForegroundServiceStartNotAllowedException (API 31+)
            // or a vendor restriction: the queued ping still
            // replays on next open, and the caller's DHT mailbox
            // copy outlives the ring as a missed call. Never
            // crash the receiver for this.
            Log.w(TAG, "wake service start refused", e);
            return false;
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannel();
        PowerManager powerManager =
                (PowerManager) getSystemService(POWER_SERVICE);
        if (powerManager != null) {
            wakeLock = powerManager.newWakeLock(
                    PowerManager.PARTIAL_WAKE_LOCK, "aether:wake");
            wakeLock.setReferenceCounted(false);
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        // startForeground FIRST: ~5 s deadline, nothing may
        // throw before it.
        boolean callWake = intent == null
                || intent.getBooleanExtra(EXTRA_CALL_WAKE, true);
        Notification notification = buildNotification(callWake);
        if (!promote(notification)) {
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        if (wakeLock != null) {
            try {
                if (wakeLock.isHeld()) {
                    wakeLock.release();
                }
                wakeLock.acquire(HOLD_MILLIS + 30_000L);
            } catch (SecurityException e) {
                // WAKE_LOCK revoked: foreground importance alone
                // still holds the process.
            }
        }
        handler.removeCallbacks(stop);
        handler.postDelayed(stop, HOLD_MILLIS);
        boolean rustAlive = PushNotifications.isRustAlive();
        if (!callWake && !rustAlive) {
            // Persistent accept surface for a killed /
            // background receiver: background activity launch
            // is silently refused on many builds (no
            // exception to catch), and this hold's own
            // notification is removed when it stops after
            // HOLD_MILLIS — so a first-contact wake could
            // leave no trace at all and PendingIncoming was
            // never even created until a manual open. The
            // generic notification stays in the shade until
            // tapped (replay + pending banner) or Rust
            // cancels it once a verified ping starts the
            // fetch and the real notification takes over.
            // Warm process (Rust alive) skips this: Rust
            // already took the ping and posts the real
            // notification, so a generic beside it would
            // only duplicate the Accept surface.
            GmsPushReceiver.postGenericNotification(this);
        }
        // Hold decoupled from launch: warm Rust already took
        // the ping via natives; launching would only yank UI
        // forward on an unauthenticated ping. Cold launch is
        // how Rust starts (sole entry is the activity).
        if (!rustAlive) {
            launchApp();
        }
        return START_NOT_STICKY;
    }

    /**
     * Bring the main activity up so Rust/node start and the
     * queued ping replays. Refused background launches are
     * logged, not fatal: the notification tap is the fallback.
     */
    private void launchApp() {
        Intent launch = getPackageManager().getLaunchIntentForPackage(getPackageName());
        if (launch == null) {
            return;
        }
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        try {
            startActivity(launch);
        } catch (RuntimeException e) {
            Log.w(TAG, "background activity launch refused; "
                    + "notification tap is the fallback", e);
        }
    }

    private Notification buildNotification(boolean callWake) {
        Intent launch = getPackageManager().getLaunchIntentForPackage(getPackageName());
        PendingIntent contentIntent = launch == null ? null : PendingIntent.getActivity(
                this, NOTIFICATION_ID,
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                        | Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification.Builder builder = new Notification.Builder(
                        this, callWake ? CHANNEL_ID : FETCH_CHANNEL_ID)
                .setContentTitle("AetherMesh")
                .setContentText(callWake
                        ? "Checking for an incoming call…"
                        : "Checking for new activity…")
                .setSmallIcon(PushNotifications.smallIcon(this))
                .setCategory(callWake
                        ? Notification.CATEGORY_CALL
                        : Notification.CATEGORY_STATUS)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setOngoing(true)
                .setOnlyAlertOnce(true);
        if (contentIntent != null) {
            builder.setContentIntent(contentIntent);
            // Full-screen intent: on a locked/dark screen this
            // is what actually brings the app up to fetch and
            // ring. It only launches the app — ringing still
            // needs the verified offer. Where the permission
            // is not granted (Android 14+ calling-app policy)
            // this degrades to a heads-up notification.
            if (callWake) {
                builder.setFullScreenIntent(contentIntent, true);
            }
        }
        return builder.build();
    }

    private boolean promote(Notification notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            try {
                startForeground(NOTIFICATION_ID, notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SHORT_SERVICE);
                return true;
            } catch (RuntimeException e) {
                Log.w(TAG, "shortService promotion refused", e);
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                startForeground(NOTIFICATION_ID, notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
                return true;
            } catch (RuntimeException e) {
                Log.w(TAG, "dataSync promotion refused", e);
                return false;
            }
        }
        try {
            startForeground(NOTIFICATION_ID, notification);
            return true;
        } catch (RuntimeException e) {
            Log.w(TAG, "foreground promotion refused", e);
            return false;
        }
    }

    /** shortService budget exhausted: stop cleanly, never killed. */
    @Override
    public void onTimeout(int startId) {
        Log.w(TAG, "wake service timeout, stopping");
        stopSelf(startId);
    }

    @Override
    public void onDestroy() {
        handler.removeCallbacks(stop);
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
        // Cold push can start this service before Rust (the
        // usual ensureChannelGroups caller) ever ran: a
        // channel naming a nonexistent group makes
        // createNotificationChannel throw, crashing the wake
        // before startForeground. Ensure first; if that
        // fails, post ungrouped rather than not at all.
        boolean grouped = CallPlatform.ensureChannelGroups(this);
        NotificationChannel channel = new NotificationChannel(
                CHANNEL_ID, "Call wake", NotificationManager.IMPORTANCE_HIGH);
        channel.setDescription("Waking AetherMesh for an incoming call");
        if (grouped) {
            channel.setGroup(CallPlatform.GROUP_CALLS);
        }
        // Fetch hold channel: same id/name/importance/group
        // PushWatchService creates, so whichever runs first
        // on a cold process creates the one sync channel.
        boolean bengali = "bn".equals(java.util.Locale.getDefault().getLanguage());
        NotificationChannel fetchChannel = new NotificationChannel(
                FETCH_CHANNEL_ID,
                bengali ? "বার্তার সংযোগ" : "Message connection",
                NotificationManager.IMPORTANCE_LOW);
        fetchChannel.setShowBadge(false);
        if (grouped) {
            fetchChannel.setGroup(CallPlatform.GROUP_SYNC);
        }
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager != null) {
            try {
                manager.createNotificationChannel(channel);
                manager.createNotificationChannel(fetchChannel);
            } catch (RuntimeException e) {
                Log.w(TAG, "wake channel creation failed", e);
            }
        }
    }
}
