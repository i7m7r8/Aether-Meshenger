package org.aether;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.util.Log;

/**
 * GMS WebPush receiver: Play services delivers registration
 * answers and push messages here, including when the app
 * process is dead — a manifest receiver is what makes a GMS
 * push wake a killed app, exactly like FCM.
 *
 * <p>Declared in {@code android/AndroidManifest.xml} exported
 * with {@code android:permission=
 * "com.google.android.c2dm.permission.SEND"}, so only Play
 * services (holder of that signature permission) can deliver
 * to it.
 *
 * <ul>
 *   <li>{@code REGISTRATION}: extras {@code registration_id}
 *       (the token), {@code error}, or {@code unregistered}.
 *       Forwarded to Rust natives; queued for replay when the
 *       process is cold (natives unregistered).
 *   <li>{@code RECEIVE}: extra {@code rawData} (byte[]) is the
 *       RFC 8291-encrypted wake ping. Java cannot decrypt it
 *       (keys live in the encrypted Rust store), so: forward to
 *       Rust when alive; when cold, queue it, post a generic
 *       notification (tap opens the app, which replays the ping
 *       and fetches over P2P), and — when the sender marked the
 *       push as a call wake via the WebPush {@code Topic}
 *       header, surfaced by GMS as {@code collapse_key} — raise
 *       the app through {@link WakeService} so the call can
 *       ring inside its window.
 * </ul>
 */
public class GmsPushReceiver extends BroadcastReceiver {
    private static final String TAG = "aether-push";

    public static final String ACTION_REGISTRATION =
            "com.google.android.c2dm.intent.REGISTRATION";
    public static final String ACTION_RECEIVE =
            "com.google.android.c2dm.intent.RECEIVE";

    /** WebPush Topic values the Rust sender sets (see gms.rs). */
    static final String TOPIC_CALL = "aether-call";
    static final String TOPIC_MESSAGE = "aether-msg";
    /** slice10 completion: fetch-wake topics (gms.rs). */
    static final String TOPIC_FIRST_CONTACT = "aether-fc";
    static final String TOPIC_TRANSFER = "aether-transfer";

    private static final String CHANNEL_ID = "aether-gms-wake-v3";
    private static final int NOTIFICATION_ID = 8;

    private static final String WAKE_PREFS = "aether-wake";
    private static final String PREF_LAST_GMS_CALL_WAKE = "last_gms_call_wake_millis";
    private static final long CALL_WAKE_MIN_INTERVAL_MILLIS = 15_000L;
    private static final String PREF_LAST_GMS_FETCH_WAKE = "last_gms_fetch_wake_millis";
    private static final long FETCH_WAKE_MIN_INTERVAL_MILLIS = 60_000L;

    private static native void nativeOnGmsToken(String token);
    private static native void nativeOnGmsError(String error);
    private static native void nativeOnGmsMessage(byte[] rawData);

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || intent.getAction() == null) {
            return;
        }
        String action = intent.getAction();
        if (ACTION_REGISTRATION.equals(action)) {
            String token = intent.getStringExtra("registration_id");
            String error = intent.getStringExtra("error");
            if (token != null && !token.isEmpty()) {
                try {
                    nativeOnGmsToken(token);
                } catch (UnsatisfiedLinkError e) {
                    PushNotifications.queuePendingAction(
                            context, "gms_token", "", token);
                }
            } else {
                String reason = error != null
                        ? error
                        : (intent.hasExtra("unregistered") ? "unregistered" : "unknown");
                Log.w(TAG, "GMS registration failed: " + reason);
                try {
                    nativeOnGmsError(reason);
                } catch (UnsatisfiedLinkError e) {
                    PushNotifications.queuePendingAction(
                            context, "gms_error", "", reason);
                }
            }
            return;
        }
        if (ACTION_RECEIVE.equals(action)) {
            byte[] rawData = intent.getByteArrayExtra("rawData");
            if (rawData == null) {
                return;
            }
            boolean callWake = isCallWake(intent);
            boolean fetchWake = !callWake && isFetchWake(intent);
            boolean deliveredToRust = false;
            try {
                nativeOnGmsMessage(rawData);
                deliveredToRust = true;
            } catch (UnsatisfiedLinkError e) {
                PushNotifications.queuePendingAction(
                        context, "gms_message", "",
                        android.util.Base64.encodeToString(
                                rawData, android.util.Base64.NO_WRAP));
            }
            if (callWake) {
                // Frozen/killed callee: raise now so Rust starts,
                // replays the ping, polls the DHT mailbox for the
                // deposited offer and rings only after
                // verification. Rate-limited like the UnifiedPush
                // call wake; a forged push can raise the app at
                // most once per interval and never rings by itself
                // (the payload still has to decrypt in Rust).
                raiseForCallWake(context);
            } else if (fetchWake) {
                // slice10 completion: killed-app
                // first-contact / transfer wake: raise
                // (generic notice, no ring) so Rust starts,
                // decrypts, replays and fetches now.
                // Separate rate limit from the call raise.
                raiseForFetchWake(context);
            } else if (!deliveredToRust) {
                // Cold process, message wake: nothing fetches
                // until the user opens the app, so say so with a
                // generic notification. No content, no sender —
                // the payload is encrypted and stays that way.
                postGenericNotification(context);
            }
        }
    }

    /**
     * True when the sender marked this push as a call wake.
     * The Rust sender sets the RFC 8030 {@code Topic} header;
     * GMS surfaces it as {@code collapse_key} (and some builds
     * as {@code topic}). When neither extra is present this is
     * false and a cold call wake degrades to the generic
     * notification + mailbox missed-call path.
     */
    private static boolean isCallWake(Intent intent) {
        return TOPIC_CALL.equals(intent.getStringExtra("collapse_key"))
                || TOPIC_CALL.equals(intent.getStringExtra("topic"));
    }

    /** True for a first-contact / transfer fetch wake. */
    private static boolean isFetchWake(Intent intent) {
        String collapse = intent.getStringExtra("collapse_key");
        String topic = intent.getStringExtra("topic");
        return TOPIC_FIRST_CONTACT.equals(collapse)
                || TOPIC_FIRST_CONTACT.equals(topic)
                || TOPIC_TRANSFER.equals(collapse)
                || TOPIC_TRANSFER.equals(topic);
    }

    private static void raiseForFetchWake(Context context) {
        long now = System.currentTimeMillis();
        SharedPreferences prefs =
                context.getSharedPreferences(WAKE_PREFS, Context.MODE_PRIVATE);
        long last = prefs.getLong(PREF_LAST_GMS_FETCH_WAKE, 0L);
        if (now - last < FETCH_WAKE_MIN_INTERVAL_MILLIS) {
            return;
        }
        prefs.edit().putLong(PREF_LAST_GMS_FETCH_WAKE, now).apply();
        WakeService.start(context, false);
    }

    private static void raiseForCallWake(Context context) {
        long now = System.currentTimeMillis();
        SharedPreferences prefs =
                context.getSharedPreferences(WAKE_PREFS, Context.MODE_PRIVATE);
        long last = prefs.getLong(PREF_LAST_GMS_CALL_WAKE, 0L);
        if (now - last < CALL_WAKE_MIN_INTERVAL_MILLIS) {
            return;
        }
        prefs.edit().putLong(PREF_LAST_GMS_CALL_WAKE, now).apply();
        WakeService.start(context);
    }

    private static void postGenericNotification(Context context) {
        NotificationManager manager =
                context.getSystemService(NotificationManager.class);
        if (manager == null) {
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID, "Messages", NotificationManager.IMPORTANCE_HIGH);
            channel.setDescription("New AetherMesh messages");
            channel.setGroup(CallPlatform.GROUP_SYNC);
            manager.createNotificationChannel(channel);
        }
        Intent launch = context.getPackageManager()
                .getLaunchIntentForPackage(context.getPackageName());
        PendingIntent contentIntent = launch == null ? null : PendingIntent.getActivity(
                context, NOTIFICATION_ID,
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                        | Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification.Builder builder = new Notification.Builder(context, CHANNEL_ID)
                .setContentTitle("AetherMesh")
                .setContentText("New message")
                .setSmallIcon(android.R.drawable.ic_dialog_email)
                .setCategory(Notification.CATEGORY_MESSAGE)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setAutoCancel(true)
                .setOnlyAlertOnce(true);
        if (contentIntent != null) {
            builder.setContentIntent(contentIntent);
        }
        try {
            manager.notify(NOTIFICATION_ID, builder.build());
        } catch (RuntimeException e) {
            Log.w(TAG, "GMS generic notification refused", e);
        }
    }

    /** Cancel the generic cold-wake notification (Rust fetched). */
    public static void cancelGenericNotification(Context context) {
        NotificationManager manager =
                context.getSystemService(NotificationManager.class);
        if (manager != null) {
            manager.cancel(NOTIFICATION_ID);
        }
    }
}
