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
import android.os.IBinder;
import android.util.Log;

import java.util.Locale;

/**
 * Foreground hold for the built-in push auto-registration.
 *
 * <p>When no UnifiedPush distributor app is installed, aether
 * auto-registers a topic on the public FOSS push instance
 * (ntfy.sh) and holds the subscription itself from Rust
 * ({@code crates/aether-push/src/embedded.rs}). A backgrounded
 * cached process is frozen/killed by Android within minutes, so
 * the subscription — and with it message/call wake pings — only
 * survives in the background under a foreground service, the
 * same trade Signal's websocket mode makes on builds without
 * FCM. This service is that hold: a low-importance persistent
 * notification, no wake lock, no work of its own. Rust starts
 * it only while the embedded registration is current and stops
 * it when a real distributor takes over or notifications are
 * turned off.
 *
 * <p>Type {@code specialUse} (API 34+; the manifest declares the
 * subtype property Android requires): the dataSync type is
 * time-boxed on API 35+ and would be stopped mid-day, while a
 * push subscription is exactly the long-lived connection
 * specialUse exists for. Below API 34 the untyped start is used
 * (the manifest type is ignored there).
 *
 * <p>{@code START_STICKY} alone would be a lie: if Android kills
 * the process it restarts this service with a null intent, but
 * the Rust subscription died with the old process and nothing
 * would ever resubscribe — a "Connected" notification over a
 * dead subscription. So a sticky restart (null intent) launches
 * the app like {@link WakeService} does, which restarts Rust;
 * the supervisor then re-runs the embedded registration and
 * calls {@link #start} again (non-null intent). Until that
 * happens the notification honestly says "Reconnecting", and
 * its tap target is the fallback when the background launch
 * is refused.
 */
public class PushWatchService extends Service {
    private static final String TAG = "aether-push";
    private static final String CHANNEL_ID = "aether-push-watch-v3";
    private static final int NOTIFICATION_ID = 0xAEE7;

    /** Extra: started by BootReceiver after reboot. */
    public static final String EXTRA_FROM_BOOT = "org.aether.FROM_BOOT";

    /**
     * Route A: re-hold after reboot (BootReceiver). Same
     * foreground start; the boot extra makes onStartCommand
     * treat it like a sticky restart (Rust is not running,
     * so the subscription must be re-held, not claimed).
     */
    public static void startFromBoot(Context context) {
        Intent intent = new Intent(context, PushWatchService.class);
        intent.putExtra(EXTRA_FROM_BOOT, true);
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent);
            } else {
                context.startService(intent);
            }
        } catch (Exception e) {
            // FGS start from boot refused on this OEM/Android
            // version: GMS/distributor wakes still work; the
            // embedded subscription resumes on next launch.
            Log.w(TAG, "push watch boot start refused", e);
        }
    }

    /** Start the hold. Safe to call when already running. */
    public static void start(Context context) {
        Intent intent = new Intent(context, PushWatchService.class);
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent);
            } else {
                context.startService(intent);
            }
        } catch (Exception e) {
            // Background FGS start refused (app not foreground
            // when Rust asked): the subscription still runs
            // while the process lives; the next foreground
            // launch retries. Never crash for a push hold.
            Log.w(TAG, "push watch foreground start refused", e);
        }
    }

    /** Stop the hold. Safe to call when not running. */
    public static void stop(Context context) {
        try {
            context.stopService(new Intent(context, PushWatchService.class));
        } catch (Exception e) {
            Log.w(TAG, "push watch stop failed", e);
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        // Null intent = START_STICKY restart after the process
        // was killed: this service came back but Rust (and its
        // subscription) did not. A non-null intent is Rust
        // itself asking for the hold, i.e. it is alive.
        boolean stickyRestart = intent == null
                || intent.getBooleanExtra(EXTRA_FROM_BOOT, false);
        NotificationManager manager =
                (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        boolean bengali = "bn".equals(Locale.getDefault().getLanguage());
        if (manager != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            // START_STICKY restart reaches here with no Rust
            // (hence no ensureChannelGroups) yet: naming a
            // nonexistent group throws and kills the hold
            // before startForeground. Ensure first; fall
            // back to ungrouped if that fails.
            boolean grouped = CallPlatform.ensureChannelGroups(this);
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    bengali ? "বার্তার সংযোগ" : "Message connection",
                    NotificationManager.IMPORTANCE_LOW);
            channel.setShowBadge(false);
            if (grouped) {
                channel.setGroup(CallPlatform.GROUP_SYNC);
            }
            try {
                manager.createNotificationChannel(channel);
            } catch (RuntimeException e) {
                Log.w(TAG, "push watch channel creation failed", e);
            }
        }
        Intent open = new Intent(this, NotificationOpenActivity.class);
        PendingIntent contentIntent = PendingIntent.getActivity(
                this, 0, open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        // minSdk 26: the channel builder always exists.
        Notification.Builder builder = new Notification.Builder(this, CHANNEL_ID);
        Notification notification = builder
                .setContentTitle("AetherMesh")
                .setContentText(stickyRestart
                        ? (bengali
                                ? "বার্তা ও কলের জন্য আবার সংযোগ হচ্ছে…"
                                : "Reconnecting for messages and calls…")
                        : (bengali
                                ? "বার্তা ও কলের জন্য সংযুক্ত"
                                : "Connected for messages and calls"))
                .setSmallIcon(PushNotifications.smallIcon(this))
                .setContentIntent(contentIntent)
                .setOngoing(true)
                .setCategory(Notification.CATEGORY_SERVICE)
                .build();
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIFICATION_ID, notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } else {
                startForeground(NOTIFICATION_ID, notification);
            }
        } catch (Exception e) {
            Log.w(TAG, "push watch startForeground failed", e);
            stopSelf(startId);
            // Not sticky: promotion was refused, so a sticky
            // restart would only loop re-claiming a hold (and
            // a subscription) that does not exist. The next
            // Rust supervisor round / launch retries start().
            return START_NOT_STICKY;
        }
        if (stickyRestart) {
            // Bring Rust back so it resubscribes; without this
            // the restarted hold guards nothing. Rust calling
            // start() again flips the notice back to
            // "Connected" (see class doc).
            launchApp();
        }
        // If Android kills us anyway, come back: the whole point
        // is staying subscribed. Rust stops us explicitly when
        // the embedded registration ends.
        return START_STICKY;
    }

    /**
     * Bring the main activity up so Rust/node restart and the
     * embedded subscription is re-held, mirroring
     * {@link WakeService}'s launch. Refused background launches
     * are logged, not fatal: the "Reconnecting" notification
     * tap is the fallback.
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
            Log.w(TAG, "push watch sticky-restart launch refused; "
                    + "notification tap is the fallback", e);
        }
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
