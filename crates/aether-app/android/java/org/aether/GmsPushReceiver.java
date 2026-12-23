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
 *       Rust when alive; when cold, queue it and raise the app
 *       through {@link WakeService} by the wake kind the sender
 *       marked via the WebPush {@code Topic} header, surfaced
 *       by GMS as {@code collapse_key} — call wakes so the call
 *       can ring inside its window, first-contact/transfer and
 *       message wakes so Rust replays the ping and fetches over
 *       P2P now instead of on the next manual open. Only an
 *       unclassified cold push, or a message wake whose raise
 *       is rate-limited, falls back to a generic notification
 *       (tap opens the app, which replays the queued ping).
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
    /**
     * Cold message-wake raise: 60 s, in a bucket of its own
     * (separate from call/fetch, and from the UnifiedPush
     * message bucket) so a flood of one kind or transport
     * can never consume another kind's raise.
     */
    private static final String PREF_LAST_GMS_MESSAGE_WAKE = "last_gms_message_wake_millis";
    private static final long MESSAGE_WAKE_MIN_INTERVAL_MILLIS = 60_000L;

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
            String token = stripKidPrefix(intent.getStringExtra("registration_id"));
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
            boolean messageWake = !callWake && !fetchWake && isMessageWake(intent);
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
                // Cold + no raise (rate-limited, or the FGS start
                // was refused): never silent — generic
                // notification, tap replays the queued ping.
                if (!raiseForCallWake(context) && !deliveredToRust) {
                    postGenericNotification(context);
                }
            } else if (fetchWake) {
                // slice10 completion: killed-app
                // first-contact / transfer wake: raise
                // (generic notice, no ring) so Rust starts,
                // decrypts, replays and fetches now.
                // Separate rate limit from the call raise.
                // Same never-silent cold fallback as call.
                if (!raiseForFetchWake(context) && !deliveredToRust) {
                    postGenericNotification(context);
                }
            } else if (messageWake && !deliveredToRust) {
                // Cold message wake: the ping is queued but
                // no Rust/node is running to replay it, so
                // raise like a fetch wake (generic notice,
                // no ring) and the message is fetched now.
                // Warm process: Rust already took the ping
                // and fetches itself. If the raise is
                // rate-limited, fall back to the generic
                // notification so the wake is never silent.
                // No content, no sender either way — the
                // payload is encrypted and stays that way.
                if (!raiseForMessageWake(context)) {
                    postGenericNotification(context);
                }
            } else if (!deliveredToRust) {
                // Cold process, unclassified push (no Topic
                // surfaced): nothing fetches until the user
                // opens the app, so say so with a generic
                // notification.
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

    /**
     * True for a message wake. Under opaque wake-kind mode
     * every kind is sent with this topic, so this is also
     * what raises a killed app for those wakes.
     */
    private static boolean isMessageWake(Intent intent) {
        return TOPIC_MESSAGE.equals(intent.getStringExtra("collapse_key"))
                || TOPIC_MESSAGE.equals(intent.getStringExtra("topic"));
    }

    private static boolean raiseForFetchWake(Context context) {
        return raiseRateLimited(context, PREF_LAST_GMS_FETCH_WAKE,
                FETCH_WAKE_MIN_INTERVAL_MILLIS, false);
    }

    private static boolean raiseForCallWake(Context context) {
        return raiseRateLimited(context, PREF_LAST_GMS_CALL_WAKE,
                CALL_WAKE_MIN_INTERVAL_MILLIS, true);
    }

    /**
     * Play services echoes a {@code kid} request id back as a
     * {@code |ID|<id>|:} prefix on {@code registration_id}
     * when one was sent (Mastodon strips it the same way);
     * some GMS/microG builds prefix even without one. The
     * prefix is not part of the token: storing it verbatim
     * poisons the shared endpoint (the sender POSTs to
     * {@code fcm/send/|ID|…} and FCM 404s), so strip it here,
     * before Rust ever sees the token.
     */
    static String stripKidPrefix(String token) {
        if (token == null || !token.startsWith("|ID|")) {
            return token;
        }
        int separator = token.indexOf("|:", 4);
        if (separator < 0) {
            return token;
        }
        return token.substring(separator + 2);
    }

    /**
     * Raise for a cold message wake; false when rate-limited
     * (the caller then posts the generic notification).
     */
    private static boolean raiseForMessageWake(Context context) {
        return raiseRateLimited(context, PREF_LAST_GMS_MESSAGE_WAKE,
                MESSAGE_WAKE_MIN_INTERVAL_MILLIS, false);
    }

    /**
     * One raise per {@code minIntervalMillis} per bucket
     * ({@code prefKey}), persisted across process deaths;
     * true when {@link WakeService} was started. Each wake
     * kind has its own bucket, so a flood of one kind can
     * never consume another kind's raise.
     */
    private static boolean raiseRateLimited(Context context, String prefKey,
            long minIntervalMillis, boolean callWake) {
        long now = System.currentTimeMillis();
        SharedPreferences prefs =
                context.getSharedPreferences(WAKE_PREFS, Context.MODE_PRIVATE);
        long last = prefs.getLong(prefKey, 0L);
        if (now - last < minIntervalMillis) {
            return false;
        }
        // Stamp only on an accepted start: a refused FGS start
        // must not consume the interval and suppress the next
        // ping's raise (the caller posts the generic fallback
        // for this one, the retry can still raise).
        if (!WakeService.start(context, callWake)) {
            return false;
        }
        prefs.edit().putLong(prefKey, now).apply();
        return true;
    }

    /**
     * Generic never-silent fallback, shared with
     * {@link PushReceiver}: tap opens the app, which replays
     * the queued ping. No content, no sender.
     */
    static void postGenericNotification(Context context) {
        NotificationManager manager =
                context.getSystemService(NotificationManager.class);
        if (manager == null) {
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            // Cold push: Rust (the usual ensureChannelGroups
            // caller) may never have run, and a channel
            // naming a nonexistent group throws — losing
            // this fallback itself. Ensure first; fall back
            // to ungrouped if that fails.
            boolean grouped = CallPlatform.ensureChannelGroups(context);
            // Named for what it is: this channel also
            // carries first-contact wakes, and a second
            // "Messages" channel beside aether-messages-v3
            // made system Settings a guessing game (silencing
            // one did not silence the other).
            boolean bengali = "bn".equals(
                    java.util.Locale.getDefault().getLanguage());
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    bengali ? "নতুন কার্যকলাপ" : "New activity",
                    NotificationManager.IMPORTANCE_HIGH);
            channel.setDescription("AetherMesh activity waiting to be fetched");
            if (grouped) {
                channel.setGroup(CallPlatform.GROUP_SYNC);
            }
            try {
                manager.createNotificationChannel(channel);
            } catch (RuntimeException e) {
                Log.w(TAG, "GMS wake channel creation failed", e);
                return;
            }
        }
        Intent launch = context.getPackageManager()
                .getLaunchIntentForPackage(context.getPackageName());
        PendingIntent contentIntent = launch == null ? null : PendingIntent.getActivity(
                context, NOTIFICATION_ID,
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                        | Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        // "New activity", never "New message": a
        // first-contact wake is a contact request awaiting
        // Accept, and calling it a message sent the receiver
        // hunting through chats for a message that does not
        // exist yet. Tap opens the app, which replays the
        // queued ping and surfaces the pending request.
        boolean bengali = "bn".equals(java.util.Locale.getDefault().getLanguage());
        Notification.Builder builder = new Notification.Builder(context, CHANNEL_ID)
                .setContentTitle("AetherMesh")
                .setContentText(bengali
                        ? "নতুন কার্যকলাপ — খুলতে ট্যাপ করুন"
                        : "New activity — tap to open")
                .setSmallIcon(PushNotifications.smallIcon(context))
                .setCategory(Notification.CATEGORY_MESSAGE)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setWhen(System.currentTimeMillis())
                .setShowWhen(true)
                .setAutoCancel(true)
                .setOnlyAlertOnce(true);
        if (contentIntent != null) {
            builder.setContentIntent(contentIntent);
        }
        if (!PushNotifications.canPost(manager, CHANNEL_ID)) {
            // POST_NOTIFICATIONS denied / channel off: the
            // post would be silently dropped. Log it — the
            // queued ping still replays on manual open, and
            // Settings push status names the repair.
            Log.w(TAG, "generic notification not posted:"
                    + " permission/channel off");
            return;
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
