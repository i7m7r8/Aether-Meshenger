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
 */
public class PushWatchService extends Service {
    private static final String TAG = "aether-push";
    private static final String CHANNEL_ID = "aether-push-watch-v3";
    private static final int NOTIFICATION_ID = 0xAEE7;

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
        NotificationManager manager =
                (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        boolean bengali = "bn".equals(Locale.getDefault().getLanguage());
        if (manager != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    bengali ? "বার্তার সংযোগ" : "Message connection",
                    NotificationManager.IMPORTANCE_LOW);
            channel.setShowBadge(false);
            channel.setGroup(CallPlatform.GROUP_SYNC);
            manager.createNotificationChannel(channel);
        }
        Intent open = new Intent(this, NotificationOpenActivity.class);
        PendingIntent contentIntent = PendingIntent.getActivity(
                this, 0, open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        // minSdk 26: the channel builder always exists.
        Notification.Builder builder = new Notification.Builder(this, CHANNEL_ID);
        Notification notification = builder
                .setContentTitle("AetherMesh")
                .setContentText(bengali
                        ? "বার্তা ও কলের জন্য সংযুক্ত"
                        : "Connected for messages and calls")
                .setSmallIcon(android.R.drawable.stat_notify_chat)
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
            stopSelf();
        }
        // If Android kills us anyway, come back: the whole point
        // is staying subscribed. Rust stops us explicitly when
        // the embedded registration ends.
        return START_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
