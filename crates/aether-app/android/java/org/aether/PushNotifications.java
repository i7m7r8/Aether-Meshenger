package org.aether;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Person;
import android.app.RemoteInput;
import android.content.Context;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.media.AudioAttributes;
import android.media.AudioManager;
import android.media.MediaPlayer;
import android.media.RingtoneManager;
import android.net.Uri;
import android.os.Build;
import android.os.VibrationEffect;
import android.provider.Settings;
import android.os.Vibrator;
import android.os.VibratorManager;
import android.service.notification.StatusBarNotification;
import android.util.Base64;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Local notifications and the incoming-call ringtone, called from
 * Rust ({@code crates/aether-app/src/push.rs}) over JNI.
 *
 * <p>Message notifications are Signal-style: one notification per
 * conversation (replaced in place as more messages arrive, never
 * stacked), grouped under one summary, {@code MessagingStyle}
 * with the sender as a {@link Person}, and Reply (RemoteInput) /
 * Mark-as-read actions handled by
 * {@link NotificationActionReceiver}. Tapping opens that exact
 * conversation via {@link NotificationOpenActivity}.
 *
 * <p>Privacy rule (unchanged): the body is the generic
 * "New message" line — never message content. The sender/group
 * name is shown, as in Signal's default. Visibility is
 * {@code VISIBILITY_PRIVATE}, so the lock screen shows the
 * system's redacted form unless the user opted into full
 * lock-screen notifications.
 *
 * <p>Ringtone: the system default ringtone, looped through
 * {@link MediaPlayer} (a {@code Ringtone} does not loop on its own).
 * It respects the ringer mode — silent mode never rings, vibrate
 * mode does not play sound — and {@link #stopRingtone} is
 * idempotent, so every call-end path can call it.
 */
public class PushNotifications {
    private static final String TAG = "aether-push";

    /** Legacy message channel (IMPORTANCE_DEFAULT: no heads-up). */
    public static final String MESSAGE_CHANNEL_ID = "aether-messages";
    /** Heads-up message channel; see {@link #messageChannelId}. */
    public static final String MESSAGE_CHANNEL_ID_V2 = "aether-messages-v3";
    /** Legacy contact-request channel (IMPORTANCE_DEFAULT: no heads-up). */
    public static final String CONTACT_CHANNEL_ID = "aether-contact-requests";
    /** Heads-up contact-request channel; see {@link #contactChannelId}. */
    public static final String CONTACT_CHANNEL_ID_V2 = "aether-contact-requests-v3";
    /** SOS channel: high importance, its own user control. */
    public static final String SOS_CHANNEL_ID = "aether-sos-v3";
    /** Geofence arrival/departure channel. */
    public static final String GEOFENCE_CHANNEL_ID = "aether-location-alerts-v3";
    /** Unread-chat reminder channel: its own user control,
     * so silencing reminders never silences messages. */
    public static final String REMINDER_CHANNEL_ID = "aether-reminders-v3";

    // Notification kinds, mirroring aether-push NotificationKind.
    public static final int KIND_MESSAGE = 0;
    public static final int KIND_CONTACT_REQUEST = 1;
    public static final int KIND_SOS = 2;
    public static final int KIND_GEOFENCE = 3;
    public static final int KIND_REMINDER = 4;

    /** Group key every conversation notification belongs to. */
    public static final String MESSAGE_GROUP_KEY = "aether-messages-group";

    /** Ringing incoming-call channel (CallStyle / full-screen). */
    public static final String INCOMING_CALL_CHANNEL_ID = "aether-incoming-calls-v3";

    /** Legacy missed-call channel (IMPORTANCE_DEFAULT). */
    public static final String CALL_CHANNEL_ID = "aether-calls";
    /** Heads-up missed-call channel; see {@link #callChannelId}. */
    public static final String CALL_CHANNEL_ID_V2 = "aether-calls-v3";

    /** Intent extra carrying the conversation id to open. */
    public static final String EXTRA_CONVERSATION_ID = "org.aether.CONVERSATION_ID";

    /** Intent extras for missed-call actions / tap. */
    public static final String EXTRA_PEER_ID = "org.aether.PEER_ID";
    public static final String EXTRA_GROUP_ID = "org.aether.GROUP_ID";
    public static final String EXTRA_VIDEO = "org.aether.VIDEO";
    public static final String EXTRA_OPEN_CALLS = "org.aether.OPEN_CALLS";
    /** Intent extra: tap opens Contacts (pending requests). */
    public static final String EXTRA_OPEN_CONTACTS = "org.aether.OPEN_CONTACTS";

    /** Tag prefix for missed-call notifications. */
    public static final String MISSED_TAG_PREFIX = "missed:";

    /** Intent extras for the incoming-call surface. */
    public static final String EXTRA_CALL_TITLE = "org.aether.CALL_TITLE";
    public static final String EXTRA_CALL_BODY = "org.aether.CALL_BODY";
    public static final String EXTRA_CALL_ALLOW_ACTIONS =
            "org.aether.CALL_ALLOW_ACTIONS";
    public static final String EXTRA_CALL_ANSWER_LABEL =
            "org.aether.CALL_ANSWER_LABEL";
    public static final String EXTRA_CALL_DECLINE_LABEL =
            "org.aether.CALL_DECLINE_LABEL";

    /** Tag / id of the one ringing incoming-call notification. */
    public static final String INCOMING_CALL_TAG = "incoming-call";
    private static final int INCOMING_CALL_NOTIFICATION_ID = 5;

    private static final int SUMMARY_NOTIFICATION_ID = 3;
    private static final String PENDING_ACTIONS_FILE = "pending-notification-actions.tsv";

    private static final Object PENDING_LOCK = new Object();
    /** Queued shade actions older than this are dropped, not
     * replayed: a reply typed days ago must not send itself
     * on a later launch without the user's review. */
    private static final long PENDING_ACTION_MAX_AGE_MILLIS = 24L * 60L * 60L * 1000L;

    private static MediaPlayer ringtonePlayer;
    /** App context of the last ring, for focus abandon. */
    private static Context ringtoneContext;
    private static Vibrator ringtoneVibrator;
    private static final Object RINGTONE_LOCK = new Object();

    private PushNotifications() {}

    /**
     * True once Rust `start_push` ran in this process.
     * Process death resets it, which is exactly the signal
     * {@link WakeService} needs: a fetch wake in a live
     * process is fetched by Rust and surfaces as the real
     * (contact-request) notification, while a cold process
     * whose background launch is refused needs the
     * persistent generic fallback or it leaves no trace.
     */
    private static volatile boolean rustAlive;

    /** Called from Rust at push startup (JNI). */
    public static void markRustAlive() {
        rustAlive = true;
    }

    /** Whether Rust push startup ran in this process. */
    public static boolean isRustAlive() {
        return rustAlive;
    }

    /** Stable notification id for one conversation. */
    public static int notificationIdFor(String conversationId) {
        return notificationIdFor(KIND_MESSAGE, conversationId);
    }

    /** Stable id per kind + conversation: kinds never replace
     * each other, even for the same (or empty) conversation. */
    public static int notificationIdFor(int kind, String conversationId) {
        String key = kind + ":" + (conversationId == null ? "" : conversationId);
        return 1000 + kind * 1_100_000 + (key.hashCode() & 0x3fffffff) % 1_000_000;
    }

    /** Tag per kind + conversation (message keeps the legacy
     * bare-conversation tag so cancel finds pre-kind posts). */
    public static String tagFor(int kind, String conversationId) {
        String conv = conversationId == null ? "" : conversationId;
        switch (kind) {
            case KIND_CONTACT_REQUEST:
                return "contact:" + conv;
            case KIND_SOS:
                return "sos:" + conv;
            case KIND_GEOFENCE:
                return "geofence:" + conv;
            case KIND_REMINDER:
                return "reminder:" + conv;
            default:
                return conv;
        }
    }

    /** Stable missed-call notification id for one caller/group key. */
    public static int missedNotificationIdFor(String key) {
        if (key == null) {
            return 4;
        }
        return 2_000_000 + (key.hashCode() & 0x3fffffff) % 1_000_000;
    }

    /** Missed-call key: group wins over peer, as in Rust. */
    public static String missedKey(String peerId, String groupId) {
        if (groupId != null && !groupId.isEmpty()) {
            return "group:" + groupId;
        }
        return "peer:" + (peerId == null ? "" : peerId);
    }

    /** EN/BN channel name by device locale (slice12). */
    static String channelName(Context context, String english, String bengali) {
        String language = context.getResources().getConfiguration()
                .getLocales().get(0).getLanguage();
        return "bn".equals(language) ? bengali : english;
    }

    /**
     * Channel migration to the grouped v3 ids (slice12):
     * Android ignores group/importance changes on an
     * existing channel, so regrouping in place is a no-op —
     * a new id is the only way. The predecessor's user
     * settings (importance, sound, vibration, badge,
     * lockscreen visibility) are copied verbatim, except a
     * legacy channel still at the app-chosen DEFAULT
     * importance gets the heads-up HIGH upgrade the v2
     * migration introduced. Predecessors are deleted after.
     */
    private static String migratedChannelId(
            Context context, String legacyId, String v3Id, String name, String description) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return legacyId;
        }
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        if (manager == null) {
            return legacyId;
        }
        String v2Id = v3Id.replace("-v3", "-v2");
        NotificationChannel predecessor = manager.getNotificationChannel(v2Id);
        boolean fromV2 = predecessor != null;
        if (predecessor == null) {
            predecessor = manager.getNotificationChannel(legacyId);
        }
        int importance = NotificationManager.IMPORTANCE_HIGH;
        if (predecessor != null
                && (fromV2
                        || predecessor.getImportance()
                                != NotificationManager.IMPORTANCE_DEFAULT)) {
            importance = predecessor.getImportance();
        }
        // A notification can be the first thing this
        // process does (cold push): ensure the groups exist
        // before naming one, or createNotificationChannel
        // throws. Ungrouped beats unposted if ensure fails.
        boolean grouped = CallPlatform.ensureChannelGroups(context);
        NotificationChannel channel = new NotificationChannel(v3Id, name, importance);
        channel.setDescription(description);
        channel.setShowBadge(true);
        if (grouped) {
            channel.setGroup(CALL_CHANNEL_ID_V2.equals(v3Id)
                    ? CallPlatform.GROUP_CALLS : CallPlatform.GROUP_MESSAGES);
        }
        if (predecessor != null
                && manager.getNotificationChannel(v3Id) == null) {
            // First migration only: copy user settings. On
            // later runs the v3 channel's own settings win.
            channel.setShowBadge(predecessor.canShowBadge());
            channel.setLockscreenVisibility(predecessor.getLockscreenVisibility());
            channel.setSound(predecessor.getSound(),
                    predecessor.getAudioAttributes());
            channel.enableVibration(predecessor.shouldVibrate());
            if (predecessor.getVibrationPattern() != null) {
                channel.setVibrationPattern(predecessor.getVibrationPattern());
            }
            channel.enableLights(predecessor.shouldShowLights());
        }
        manager.createNotificationChannel(channel);
        manager.deleteNotificationChannel(v2Id);
        manager.deleteNotificationChannel(legacyId);
        return v3Id;
    }

    private static String callChannelId(Context context) {
        return migratedChannelId(context, CALL_CHANNEL_ID, CALL_CHANNEL_ID_V2,
                channelName(context, "Missed calls", "মিসড কল"),
                "Missed aether calls");
    }

    private static String contactChannelId(Context context) {
        return migratedChannelId(context, CONTACT_CHANNEL_ID, CONTACT_CHANNEL_ID_V2,
                channelName(context, "Contact requests", "যোগাযোগের অনুরোধ"),
                "New aether contact requests");
    }

    private static String messageChannelId(Context context) {
        return migratedChannelId(context, MESSAGE_CHANNEL_ID, MESSAGE_CHANNEL_ID_V2,
                channelName(context, "Messages", "বার্তা"),
                "New aether messages");
    }

    private static void createKindChannel(
            Context context, String id, String name, String description, int importance) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return;
        }
        boolean grouped = CallPlatform.ensureChannelGroups(context);
        NotificationChannel channel = new NotificationChannel(id, name, importance);
        channel.setDescription(description);
        channel.setShowBadge(true);
        if (grouped) {
            channel.setGroup(CallPlatform.GROUP_MESSAGES);
        }
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        if (manager != null) {
            manager.createNotificationChannel(channel);
        }
    }

    private static String channelIdForKind(Context context, int kind) {
        switch (kind) {
            case KIND_CONTACT_REQUEST:
                return contactChannelId(context);
            case KIND_SOS:
                createKindChannel(context, SOS_CHANNEL_ID,
                        channelName(context, "SOS alerts", "SOS সতর্কতা"),
                        "Emergency SOS alerts from your trusted circle",
                        NotificationManager.IMPORTANCE_HIGH);
                return SOS_CHANNEL_ID;
            case KIND_GEOFENCE:
                createKindChannel(context, GEOFENCE_CHANNEL_ID,
                        channelName(context, "Location alerts", "অবস্থান সতর্কতা"),
                        "Live-location arrival and departure alerts",
                        NotificationManager.IMPORTANCE_DEFAULT);
                return GEOFENCE_CHANNEL_ID;
            case KIND_REMINDER:
                createKindChannel(context, REMINDER_CHANNEL_ID,
                        channelName(context, "Reminders", "রিমাইন্ডার"),
                        "Unread-chat reminder timers",
                        NotificationManager.IMPORTANCE_HIGH);
                return REMINDER_CHANNEL_ID;
            default:
                return messageChannelId(context);
        }
    }

    /**
     * Whether notifications can actually post: app permission
     * granted AND no aether channel switched off. Before this
     * the Java check existed but nothing called it, so Settings
     * reported push healthy while Android silently dropped
     * every notification.
     */
    public static boolean areNotificationsEnabled(Context context) {
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return false;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N
                && !manager.areNotificationsEnabled()) {
            return false;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            // Only the channels that will actually be posted
            // to. The legacy message/missed-call ids are
            // deleted by the v2 migration, but a user who
            // silenced a legacy channel before migrating (or
            // an OEM that keeps deleted channels listed) must
            // not make Settings report notifications off
            // while the active v2 channel alerts fine — and
            // the reverse: checking both hid which one the
            // user actually needs to fix.
            // Core channels only: silencing an optional SOS /
            // geofence channel must not report all notifications
            // off. contactChannelId also runs the heads-up
            // migration so Settings sees the active channel.
            String[] ids = {
                messageChannelId(context), callChannelId(context),
                contactChannelId(context), incomingCallChannelId(context),
            };
            for (String id : ids) {
                NotificationChannel channel = manager.getNotificationChannel(id);
                if (channel != null
                        && channel.getImportance() == NotificationManager.IMPORTANCE_NONE) {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * Route A Settings test notification: prove the local
     * permission/channel/shade path without a second phone.
     * Posts on the messages channel (the one real messages
     * use) and returns whether it could actually surface.
     * This does not prove a push wake arrived.
     */
    public static boolean showTestNotification(Context context) {
        if (context == null) {
            return false;
        }
        NotificationManager manager =
                (NotificationManager) context.getSystemService(
                        Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return false;
        }
        String channelId = messageChannelId(context);
        if (!canPost(manager, channelId)) {
            return false;
        }
        boolean bengali = "bn".equals(
                java.util.Locale.getDefault().getLanguage());
        Notification notification = new Notification.Builder(context, channelId)
                .setContentTitle("AetherMesh")
                .setContentText(bengali
                        ? "টেস্ট নোটিফিকেশন — স্থানীয় নোটিফিকেশন কাজ করছে। এটি push wake-এর প্রমাণ নয়।"
                        : "Test notification — local notifications work. This does not prove a push wake.")
                .setSmallIcon(smallIcon(context))
                .setAutoCancel(true)
                .build();
        try {
            manager.notify("aether-test-notification", 0xAEE8, notification);
            return true;
        } catch (RuntimeException e) {
            android.util.Log.w("aether-push", "test notification refused", e);
            return false;
        }
    }

    /**
     * Whether the incoming-call channel can still alert as a
     * heads-up / full-screen call. Below IMPORTANCE_HIGH
     * Android will not peek or take over the screen, so a
     * ringing call would sit silently in the shade even with
     * POST_NOTIFICATIONS and the full-screen grant both on.
     * A channel that does not exist yet is fine: it is
     * created at HIGH on the first ring.
     */
    public static boolean incomingCallChannelCanAlert(Context context) {
        if (context == null
                || Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return true;
        }
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return false;
        }
        NotificationChannel channel =
                manager.getNotificationChannel(INCOMING_CALL_CHANNEL_ID);
        return channel == null
                || channel.getImportance() >= NotificationManager.IMPORTANCE_HIGH;
    }

    /**
     * Whether the contact-request channel can still alert as
     * a heads-up. Below IMPORTANCE_HIGH a PendingIncoming
     * request posts silently into the shade: permission on,
     * channel on, and the receiver still never sees the
     * Accept surface unless they open the shade. A channel
     * that does not exist yet is fine: it is created at HIGH
     * on the first request.
     */
    public static boolean contactRequestChannelCanAlert(Context context) {
        if (context == null
                || Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return true;
        }
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return false;
        }
        NotificationChannel channel =
                manager.getNotificationChannel(CONTACT_CHANNEL_ID_V2);
        return channel == null
                || channel.getImportance() >= NotificationManager.IMPORTANCE_HIGH;
    }

    /**
     * Open this app's system notification settings — the
     * only place a permanently denied POST_NOTIFICATIONS
     * (Android 13+) or a silenced channel can be turned
     * back on; re-requesting the runtime permission after a
     * permanent denial shows no dialog at all.
     */
    public static boolean openNotificationSettings(Context context) {
        if (context == null) {
            return false;
        }
        Intent intent;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            intent = new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE, context.getPackageName());
        } else {
            intent = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                    .setData(Uri.parse("package:" + context.getPackageName()));
        }
        return startSettings(context, intent);
    }

    /**
     * Open the Android 14+ per-app full-screen-intent grant
     * page (Special app access → Manage full screen
     * intents) for this app. Before Android 14 the manifest
     * permission alone was enough, so this falls back to
     * the notification settings page.
     */
    public static boolean openFullScreenIntentSettings(Context context) {
        if (context == null) {
            return false;
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            return openNotificationSettings(context);
        }
        Intent intent = new Intent(Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT)
                .setData(Uri.parse("package:" + context.getPackageName()));
        if (startSettings(context, intent)) {
            return true;
        }
        // Some OEM builds do not resolve the per-app page;
        // the notification settings page is the closest
        // surface that always exists.
        return openNotificationSettings(context);
    }

    private static boolean startSettings(Context context, Intent intent) {
        try {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            context.startActivity(intent);
            return true;
        } catch (Exception e) {
            Log.w(TAG, "opening system settings failed", e);
            return false;
        }
    }

    private static Notification.Builder newBuilder(Context context, String channelId) {
        // minSdk 26 is Android O: the channel constructor is
        // always available, and channel importance (set at
        // channel creation) governs alerting — the deprecated
        // pre-O builder and setPriority are gone.
        return new Notification.Builder(context, channelId);
    }

    /** Redacted lock-screen form: no sender name, ever. */
    private static Notification publicVersion(Context context, String channelId, String body) {
        return newBuilder(context, channelId)
                .setContentTitle("AetherMesh")
                .setContentText(body)
                .setSmallIcon(smallIcon(context))
                .build();
    }

    /**
     * Require device authentication before a shade action
     * fires (API 31+): on a locked device, Reply / Mark as
     * read / Call back / Message prompt for the keyguard
     * first. Defense in depth only — the app PIN lock is
     * enforced in Rust ({@code handle_notification_action}),
     * which refuses every shade action while it is engaged,
     * including on an already-unlocked device.
     */
    private static Notification.Action.Builder authenticated(
            Notification.Action.Builder builder) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setAuthenticationRequired(true);
        }
        return builder;
    }

    private static volatile int statIconId;

    /**
     * Branded stat icon ({@code ic_stat_aether}: white æ
     * alpha silhouette). The adaptive launcher icon is not a
     * valid stat icon, and the old system
     * {@code stat_notify_chat} made every AetherMesh
     * notification look like a generic system chat. No app
     * {@code R} class is visible to this Java (cargo-apk2
     * compiles it without one), so resolve by name once and
     * fall back to the system icon if the resource is ever
     * missing — a generic icon beats a refused post.
     */
    public static int smallIcon(Context context) {
        int id = statIconId;
        if (id == 0 && context != null) {
            id = context.getResources().getIdentifier(
                    "ic_stat_aether", "drawable", context.getPackageName());
            statIconId = id;
        }
        return id != 0 ? id : android.R.drawable.stat_notify_chat;
    }

    /**
     * Whether {@code notify()} will actually surface on
     * {@code channelId}: app-level notifications on
     * (POST_NOTIFICATIONS granted on API 33+, app toggle on
     * below) and the channel not switched off. Android
     * silently drops the post otherwise while {@code notify}
     * returns normally, so callers reported success for a
     * contact request nobody ever saw.
     */
    static boolean canPost(NotificationManager manager, String channelId) {
        if (manager == null) {
            return false;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N
                && !manager.areNotificationsEnabled()) {
            return false;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = manager.getNotificationChannel(channelId);
            if (channel != null
                    && channel.getImportance()
                            == NotificationManager.IMPORTANCE_NONE) {
                return false;
            }
        }
        return true;
    }

    /**
     * Show an incoming-message notification (plain form, kept for
     * contact requests): no reply action, tapping opens the app.
     */
    public static boolean showMessageNotification(
            Context context, String title, String body) {
        return showConversationNotification(
                context, title, body, "", title, false, false, false, 1,
                "Reply", "Reply…", "Mark as read", "New messages", KIND_MESSAGE,
                "", "Accept", "Decline");
    }

    /**
     * Show the Signal-style notification for one conversation.
     * {@code body} is the generic "New message" line, never
     * message content. Labels arrive localised from Rust (EN/BN).
     * Returns false when the notification could not be posted.
     */
    // Pre-API-28 MessagingStyle fallback is deprecated but required at minSdk 26.
    @SuppressWarnings("deprecation")
    public static boolean showConversationNotification(
            Context context, String title, String body, String conversationId,
            String senderName, boolean isGroup, boolean allowReply, boolean silentUpdate,
            int unreadCount,
            String replyLabel, String replyHint, String markReadLabel, String summaryText,
            int kind, String peerId, String acceptLabel, String declineLabel) {
        if (context == null || title == null || body == null) {
            return false;
        }
        String channelId = channelIdForKind(context, kind);
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return false;
        }
        if (!canPost(manager, channelId)) {
            Log.w(TAG, "notification not posted: permission/channel off"
                    + " kind=" + kind);
            return false;
        }
        String convId = conversationId == null ? "" : conversationId;
        int notificationId = notificationIdFor(kind, convId);
        boolean isMessage = kind == KIND_MESSAGE;

        // Tap: open this exact conversation (NotificationOpenActivity
        // forwards to Rust, or cold-starts the app with the extra).
        // A contact request opens the app itself (accept lives in
        // Contacts, and the chat is not accepted yet).
        Intent open = new Intent(context, NotificationOpenActivity.class);
        // Contact request: carry the real conversation id (so
        // the tap can cancel this exact notification) plus the
        // open-contacts flag (accept lives in Contacts, the
        // chat is not accepted yet — never open it directly).
        open.putExtra(EXTRA_CONVERSATION_ID, convId);
        open.putExtra(EXTRA_OPEN_CONTACTS, kind == KIND_CONTACT_REQUEST);
        open.setData(Uri.parse("aether://chat/" + kind + "/" + Uri.encode(convId)));
        open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent contentIntent = PendingIntent.getActivity(
                context, notificationId, open,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        // Person/MessagingStyle(Person) are API 28+; minSdk 26.
        Notification.MessagingStyle style;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            Person sender = new Person.Builder()
                    .setName(senderName == null || senderName.isEmpty() ? title : senderName)
                    .setKey(convId)
                    .build();
            style = new Notification.MessagingStyle(sender)
                    .addMessage(body, System.currentTimeMillis(), sender)
                    .setGroupConversation(isGroup);
        } else {
            style = new Notification.MessagingStyle(
                    senderName == null || senderName.isEmpty() ? title : senderName)
                    .addMessage(body, System.currentTimeMillis(),
                            senderName == null || senderName.isEmpty() ? title : senderName);
        }
        if (isGroup) {
            style.setConversationTitle(title);
        }

        String category = kind == KIND_SOS
                ? Notification.CATEGORY_ALARM
                : kind == KIND_CONTACT_REQUEST
                        ? Notification.CATEGORY_SOCIAL
                        : kind == KIND_GEOFENCE
                                ? Notification.CATEGORY_STATUS
                                : kind == KIND_REMINDER
                                        ? Notification.CATEGORY_REMINDER
                                        : Notification.CATEGORY_MESSAGE;
        Notification.Builder builder = newBuilder(context, channelId)
                .setContentTitle(title)
                .setContentText(body)
                .setSmallIcon(smallIcon(context))
                .setStyle(style)
                .setCategory(category)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(publicVersion(context, channelId, body))
                .setWhen(System.currentTimeMillis())
                .setShowWhen(true)
                .setNumber(Math.max(1, unreadCount))
                // Not auto-cancel for a real conversation or
                // a contact request: while the PIN lock is
                // on, Rust refuses the tap-to-open (app opens
                // onto the pad) and the notification must
                // stay in the shade until the user unlocks
                // and taps again — auto-cancel made it vanish
                // with nothing opened, and for a contact
                // request that erased the only Accept surface
                // a background/killed receiver had. Rust
                // cancels it on every settle path (chat or
                // Contacts opened unlocked, marked read,
                // replied, accepted/declined, chat gone).
                // Swipe-dismiss still works.
                .setAutoCancel(kind != KIND_CONTACT_REQUEST
                        && (!isMessage || convId.isEmpty()))
                // Flood-coalesced updates refresh the count
                // without re-alerting (sound/vibration/heads-up).
                .setOnlyAlertOnce(silentUpdate)
                .setContentIntent(contentIntent);
        if (isMessage) {
            builder.setGroup(MESSAGE_GROUP_KEY);
            // Swipe-dismiss must clean the group summary too;
            // without a delete intent an orphan summary stayed
            // in the shade after the last child was swiped away.
            Intent dismissed = new Intent(context, NotificationActionReceiver.class)
                    .setAction(NotificationActionReceiver.ACTION_DISMISSED)
                    .putExtra(EXTRA_CONVERSATION_ID, convId)
                    .setData(Uri.parse("aether://dismissed/" + Uri.encode(convId)));
            builder.setDeleteIntent(PendingIntent.getBroadcast(
                    context, notificationId * 2 + 2, dismissed,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT));
        }

        if (allowReply && isMessage && !convId.isEmpty()) {
            RemoteInput remoteInput = new RemoteInput.Builder(
                    NotificationActionReceiver.KEY_REPLY_TEXT)
                    .setLabel(replyHint)
                    .build();
            Intent replyIntent = new Intent(context, NotificationActionReceiver.class)
                    .setAction(NotificationActionReceiver.ACTION_REPLY)
                    .putExtra(EXTRA_CONVERSATION_ID, convId)
                    .setData(Uri.parse("aether://reply/" + Uri.encode(convId)));
            // Mutable: RemoteInput fills the typed text into it.
            PendingIntent replyPending = PendingIntent.getBroadcast(
                    context, notificationId * 2, replyIntent,
                    PendingIntent.FLAG_MUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            builder.addAction(authenticated(new Notification.Action.Builder(
                    Icon.createWithResource(context, android.R.drawable.ic_menu_send),
                    replyLabel, replyPending)
                    .addRemoteInput(remoteInput)
                    .setAllowGeneratedReplies(false))
                    .build());

            Intent markReadIntent = new Intent(context, NotificationActionReceiver.class)
                    .setAction(NotificationActionReceiver.ACTION_MARK_READ)
                    .putExtra(EXTRA_CONVERSATION_ID, convId)
                    .setData(Uri.parse("aether://mark-read/" + Uri.encode(convId)));
            PendingIntent markReadPending = PendingIntent.getBroadcast(
                    context, notificationId * 2 + 1, markReadIntent,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            builder.addAction(authenticated(new Notification.Action.Builder(
                    Icon.createWithResource(context, android.R.drawable.ic_menu_view),
                    markReadLabel, markReadPending))
                    .build());
        }

        if (kind == KIND_CONTACT_REQUEST && peerId != null && !peerId.isEmpty()
                && !convId.isEmpty()) {
            // Accept / Decline right in the shade (Signal-style
            // message request). No Reply: replying before
            // accepting would bypass the accept flow. Rust
            // re-checks the PIN lock at tap time and cancels
            // this notification on the success paths, so the
            // receiver must not cancel it unconditionally.
            Intent acceptIntent = new Intent(context, NotificationActionReceiver.class)
                    .setAction(NotificationActionReceiver.ACTION_ACCEPT_CONTACT)
                    .putExtra(EXTRA_PEER_ID, peerId)
                    .putExtra(EXTRA_CONVERSATION_ID, convId)
                    .setData(Uri.parse("aether://accept-contact/" + Uri.encode(peerId)));
            PendingIntent acceptPending = PendingIntent.getBroadcast(
                    context, notificationId * 2, acceptIntent,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            builder.addAction(authenticated(new Notification.Action.Builder(
                    Icon.createWithResource(context, android.R.drawable.ic_menu_add),
                    acceptLabel, acceptPending))
                    .build());

            Intent declineIntent = new Intent(context, NotificationActionReceiver.class)
                    .setAction(NotificationActionReceiver.ACTION_DECLINE_CONTACT)
                    .putExtra(EXTRA_PEER_ID, peerId)
                    .putExtra(EXTRA_CONVERSATION_ID, convId)
                    .setData(Uri.parse("aether://decline-contact/" + Uri.encode(peerId)));
            PendingIntent declinePending = PendingIntent.getBroadcast(
                    context, notificationId * 2 + 1, declineIntent,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            builder.addAction(authenticated(new Notification.Action.Builder(
                    Icon.createWithResource(context, android.R.drawable.ic_menu_close_clear_cancel),
                    declineLabel, declinePending))
                    .build());
        }

        try {
            // Tag = kind + conversation: no hash collision and
            // no kind can merge/replace another notification.
            manager.notify(tagFor(kind, convId), notificationId, builder.build());
            if (isMessage) {
                postGroupSummary(context, manager, channelId, title, summaryText,
                        silentUpdate, contentIntent);
            }
            return true;
        } catch (Exception e) {
            Log.w(TAG, "posting message notification failed", e);
            return false;
        }
    }

    /**
     * Rebuild the group summary from the children actually in
     * the shade. The old summary only ever named the most
     * recent conversation, so with several unread chats the
     * collapsed entry lied about who had written.
     */
    private static void postGroupSummary(
            Context context, NotificationManager manager, String channelId,
            String latestTitle, String summaryText, boolean silentUpdate,
            PendingIntent contentIntent) {
        java.util.LinkedHashSet<String> titles = new java.util.LinkedHashSet<>();
        int totalUnread = 0;
        try {
            for (StatusBarNotification active : manager.getActiveNotifications()) {
                Notification n = active.getNotification();
                if (MESSAGE_GROUP_KEY.equals(n.getGroup())
                        && (n.flags & Notification.FLAG_GROUP_SUMMARY) == 0) {
                    CharSequence childTitle =
                            n.extras.getCharSequence(Notification.EXTRA_TITLE);
                    if (childTitle != null) {
                        titles.add(childTitle.toString());
                    }
                    totalUnread += Math.max(1, n.number);
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "reading active notifications for summary failed", e);
        }
        titles.add(latestTitle);
        Notification.InboxStyle inbox = new Notification.InboxStyle();
        for (String childTitle : titles) {
            inbox.addLine(childTitle);
        }
        Intent summaryDismissed = new Intent(context, NotificationActionReceiver.class)
                .setAction(NotificationActionReceiver.ACTION_SUMMARY_DISMISSED)
                .setData(Uri.parse("aether://dismissed-summary"));
        Notification summary = newBuilder(context, channelId)
                .setContentTitle(summaryText)
                .setContentText(titles.size() == 1 ? latestTitle : summaryText)
                .setSmallIcon(smallIcon(context))
                .setStyle(inbox)
                .setGroup(MESSAGE_GROUP_KEY)
                .setGroupSummary(true)
                .setCategory(Notification.CATEGORY_MESSAGE)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(publicVersion(context, channelId, summaryText))
                .setNumber(Math.max(1, totalUnread))
                .setAutoCancel(false)
                .setOnlyAlertOnce(silentUpdate)
                .setContentIntent(contentIntent)
                .setDeleteIntent(PendingIntent.getBroadcast(
                        context, SUMMARY_NOTIFICATION_ID * 2 + 2, summaryDismissed,
                        PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT))
                .build();
        manager.notify(SUMMARY_NOTIFICATION_ID, summary);
    }

    /**
     * Show the Signal-style missed-call notification for one
     * caller / group: replaced in place as more calls are
     * missed, Call back (same media kind) + Message actions,
     * tap opens the Calls tab. Labels arrive localised from
     * Rust (EN/BN). Returns false when it could not be posted.
     *
     * <p>{@code allowActions} is false while the app PIN lock
     * is engaged (or due): the notification posts action-less
     * and tapping it opens the app onto the PIN pad, mirroring
     * message notifications without Reply. {@code silentUpdate}
     * replaces in place without re-alerting (the "unlock
     * first" repost after a locked action is refused).
     */
    public static boolean showMissedCallNotification(
            Context context, String title, String body, String peerId,
            String groupId, boolean video, int count,
            boolean allowActions, boolean silentUpdate,
            String callBackLabel, String messageLabel) {
        if (context == null || title == null || body == null) {
            return false;
        }
        String channelId = callChannelId(context);
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return false;
        }
        if (!canPost(manager, channelId)) {
            Log.w(TAG, "missed-call notification not posted:"
                    + " permission/channel off");
            return false;
        }
        String peer = peerId == null ? "" : peerId;
        String group = groupId == null ? "" : groupId;
        String key = missedKey(peer, group);
        int notificationId = missedNotificationIdFor(key);

        Intent open = new Intent(context, NotificationOpenActivity.class);
        open.putExtra(EXTRA_OPEN_CALLS, true);
        open.setData(Uri.parse("aether://calls/" + Uri.encode(key)));
        open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent contentIntent = PendingIntent.getActivity(
                context, notificationId, open,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        Notification.Builder builder = newBuilder(context, channelId)
                .setContentTitle(title)
                .setContentText(body)
                .setSmallIcon(smallIcon(context))
                .setCategory(Notification.CATEGORY_CALL)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(publicVersion(context, channelId, body))
                .setNumber(Math.max(1, count))
                .setWhen(System.currentTimeMillis())
                .setShowWhen(true)
                // Not auto-cancel: while the PIN lock is on, a
                // tap is refused (app opens onto the pad) and
                // the notification must stay in the shade.
                // Rust cancels it on every settle path — Calls
                // tab opened, call back, message, history
                // cleared, call completed. Swipe-dismiss
                // still works.
                .setAutoCancel(false)
                // Silent locked-refusal repost refreshes the
                // body without sound/vibration/heads-up.
                .setOnlyAlertOnce(silentUpdate)
                .setContentIntent(contentIntent);

        // Call back only when there is someone to dial: a group
        // id, or a peer id. Message likewise needs a chat. And
        // no actions at all while the PIN lock is on — Rust
        // would refuse them, so offering them only made the
        // shade entry vanish on tap.
        if (allowActions && (!group.isEmpty() || !peer.isEmpty())) {
            Intent callBack = new Intent(context, NotificationActionReceiver.class)
                    .setAction(NotificationActionReceiver.ACTION_CALL_BACK)
                    .putExtra(EXTRA_PEER_ID, peer)
                    .putExtra(EXTRA_GROUP_ID, group)
                    .putExtra(EXTRA_VIDEO, video)
                    .setData(Uri.parse("aether://call-back/" + Uri.encode(key)));
            PendingIntent callBackPending = PendingIntent.getBroadcast(
                    context, notificationId * 2, callBack,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            builder.addAction(authenticated(new Notification.Action.Builder(
                    Icon.createWithResource(context, video
                            ? android.R.drawable.presence_video_online
                            : android.R.drawable.sym_call_outgoing),
                    callBackLabel, callBackPending)).build());

            Intent message = new Intent(context, NotificationActionReceiver.class)
                    .setAction(NotificationActionReceiver.ACTION_MESSAGE)
                    .putExtra(EXTRA_PEER_ID, peer)
                    .putExtra(EXTRA_GROUP_ID, group)
                    .setData(Uri.parse("aether://message/" + Uri.encode(key)));
            PendingIntent messagePending = PendingIntent.getBroadcast(
                    context, notificationId * 2 + 1, message,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            builder.addAction(authenticated(new Notification.Action.Builder(
                    Icon.createWithResource(context, android.R.drawable.sym_action_chat),
                    messageLabel, messagePending)).build());
        }

        try {
            manager.notify(MISSED_TAG_PREFIX + key, notificationId, builder.build());
            return true;
        } catch (Exception e) {
            Log.w(TAG, "posting missed-call notification failed", e);
            return false;
        }
    }

    /**
     * Whether Android will honour a full-screen intent from
     * this app. Before Android 14 the permission alone was
     * enough; from Android 14 only calling / alarm apps get
     * it by default and everyone else must be granted it in
     * system Settings. When this is false the incoming-call
     * notification still posts as a heads-up CallStyle
     * notification with Answer / Decline — it just cannot
     * take over a locked / dark screen — and Settings push
     * status says so instead of promising a full screen.
     */
    public static boolean canUseFullScreenIntent(Context context) {
        if (context == null) {
            return false;
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            return true;
        }
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        return manager != null && manager.canUseFullScreenIntent();
    }

    private static String incomingCallChannelId(Context context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    INCOMING_CALL_CHANNEL_ID,
                    channelName(context, "Incoming calls", "আগত কল"),
                    NotificationManager.IMPORTANCE_HIGH);
            channel.setDescription("Ringing aether calls");
            // The ringtone / vibration is played by
            // playRingtone (it honours silent / vibrate ringer
            // modes); a channel sound or vibration pattern on
            // top would double-ring and ignore those modes.
            channel.setSound(null, null);
            channel.enableVibration(false);
            channel.setShowBadge(false);
            if (CallPlatform.ensureChannelGroups(context)) {
                channel.setGroup(CallPlatform.GROUP_CALLS);
            }
            NotificationManager manager =
                    context.getSystemService(NotificationManager.class);
            if (manager != null) {
                manager.createNotificationChannel(channel);
            }
        }
        return INCOMING_CALL_CHANNEL_ID;
    }

    /**
     * Show the ringing incoming-call notification: CallStyle
     * (API 31+) with Answer / Decline, a full-screen intent
     * to {@link IncomingCallActivity} for a locked / dark
     * screen, and the same intents as heads-up actions while
     * another app is in front. Before this, a backgrounded
     * incoming call only rang — the user had to find and
     * open the app to answer.
     *
     * <p>{@code allowActions} is false while the app PIN
     * lock is engaged (or due): the notification posts
     * action-less with the "unlock first" body Rust passed,
     * and tapping / the full screen opens the app onto the
     * PIN pad — the shade must never answer around it.
     * Answer / Decline deliberately do not require device
     * authentication: answering on a keyguard-locked phone
     * is the whole point, exactly like a system call; the
     * app PIN gate above is the app's own lock.
     *
     * <p>Visibility stays private with a generic public
     * version, so the lock screen never shows the caller
     * name (the full-screen activity applies the same rule
     * while the keyguard is locked).
     */
    public static boolean showIncomingCallNotification(
            Context context, String title, String body, String peerId,
            String groupId, boolean video, boolean allowActions,
            String answerLabel, String declineLabel) {
        if (context == null || title == null || body == null) {
            return false;
        }
        String channelId = incomingCallChannelId(context);
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return false;
        }
        if (!canPost(manager, channelId)) {
            Log.w(TAG, "incoming-call notification not posted:"
                    + " permission/channel off");
            return false;
        }
        String peer = peerId == null ? "" : peerId;
        String group = groupId == null ? "" : groupId;

        Intent fullScreen = new Intent(context, IncomingCallActivity.class);
        fullScreen.putExtra(EXTRA_CALL_TITLE, title);
        fullScreen.putExtra(EXTRA_CALL_BODY, body);
        fullScreen.putExtra(EXTRA_PEER_ID, peer);
        fullScreen.putExtra(EXTRA_GROUP_ID, group);
        fullScreen.putExtra(EXTRA_VIDEO, video);
        fullScreen.putExtra(EXTRA_CALL_ALLOW_ACTIONS, allowActions);
        fullScreen.putExtra(EXTRA_CALL_ANSWER_LABEL, answerLabel);
        fullScreen.putExtra(EXTRA_CALL_DECLINE_LABEL, declineLabel);
        fullScreen.setData(Uri.parse("aether://incoming-call/"
                + Uri.encode(peer) + "/" + Uri.encode(group)));
        fullScreen.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent fullScreenPending = PendingIntent.getActivity(
                context, INCOMING_CALL_NOTIFICATION_ID, fullScreen,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        Notification.Builder builder = newBuilder(context, channelId)
                .setContentTitle(title)
                .setContentText(body)
                .setSmallIcon(smallIcon(context))
                .setCategory(Notification.CATEGORY_CALL)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(publicVersion(context, channelId, body))
                .setOngoing(true)
                .setAutoCancel(false)
                // Alert once: reposts (lock state flipped,
                // caller refreshed) replace in place without
                // a second heads-up over the ringing call.
                .setOnlyAlertOnce(true)
                // The ring itself times out at 45 s in Rust
                // and Rust cancels this on every settle path;
                // the timeout is the backstop so a lost cancel
                // can never leave a ringing notification (or
                // its full screen) up forever.
                .setTimeoutAfter(45_000L)
                .setContentIntent(fullScreenPending)
                .setFullScreenIntent(fullScreenPending, true);

        if (allowActions) {
            Intent answer = new Intent(context, NotificationActionReceiver.class)
                    .setAction(NotificationActionReceiver.ACTION_ANSWER_CALL)
                    .putExtra(EXTRA_PEER_ID, peer)
                    .putExtra(EXTRA_GROUP_ID, group)
                    .putExtra(EXTRA_VIDEO, video)
                    .setData(Uri.parse("aether://answer-call/"
                            + Uri.encode(peer) + "/" + Uri.encode(group)));
            PendingIntent answerPending = PendingIntent.getBroadcast(
                    context, INCOMING_CALL_NOTIFICATION_ID * 2, answer,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            Intent decline = new Intent(context, NotificationActionReceiver.class)
                    .setAction(NotificationActionReceiver.ACTION_DECLINE_CALL)
                    .putExtra(EXTRA_PEER_ID, peer)
                    .putExtra(EXTRA_GROUP_ID, group)
                    .putExtra(EXTRA_VIDEO, video)
                    .setData(Uri.parse("aether://decline-call/"
                            + Uri.encode(peer) + "/" + Uri.encode(group)));
            PendingIntent declinePending = PendingIntent.getBroadcast(
                    context, INCOMING_CALL_NOTIFICATION_ID * 2 + 1, decline,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                Person caller = new Person.Builder()
                        .setName(title)
                        .setKey(peer.isEmpty() ? group : peer)
                        .setImportant(true)
                        .build();
                builder.setStyle(Notification.CallStyle.forIncomingCall(
                        caller, declinePending, answerPending));
            } else {
                // Pre-CallStyle Android: the same two actions
                // as plain notification buttons.
                builder.addAction(new Notification.Action.Builder(
                        Icon.createWithResource(context, video
                                ? android.R.drawable.presence_video_online
                                : android.R.drawable.sym_call_incoming),
                        answerLabel, answerPending).build());
                builder.addAction(new Notification.Action.Builder(
                        Icon.createWithResource(context, android.R.drawable.sym_call_missed),
                        declineLabel, declinePending).build());
            }
        }

        try {
            manager.notify(INCOMING_CALL_TAG, INCOMING_CALL_NOTIFICATION_ID,
                    builder.build());
            return true;
        } catch (Exception e) {
            Log.w(TAG, "posting incoming-call notification failed", e);
            return false;
        }
    }

    /**
     * Cancel the ringing incoming-call notification and take
     * its full-screen activity down with it (the call
     * settled somewhere else: answered / declined in-app,
     * caller hung up, ring expired).
     */
    public static boolean cancelIncomingCallNotification(Context context) {
        IncomingCallActivity.finishIfShowing();
        if (context == null) {
            return false;
        }
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return false;
        }
        manager.cancel(INCOMING_CALL_TAG, INCOMING_CALL_NOTIFICATION_ID);
        return true;
    }

    /** Cancel one caller / group's missed-call notification. */
    public static boolean cancelMissedCallNotification(Context context, String key) {
        if (context == null || key == null) {
            return false;
        }
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return false;
        }
        manager.cancel(MISSED_TAG_PREFIX + key, missedNotificationIdFor(key));
        return true;
    }

    /** Cancel every missed-call notification (Calls tab seen). */
    public static boolean cancelAllMissedCallNotifications(Context context) {
        if (context == null) {
            return false;
        }
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return false;
        }
        try {
            for (StatusBarNotification active : manager.getActiveNotifications()) {
                String tag = active.getTag();
                if (tag != null && tag.startsWith(MISSED_TAG_PREFIX)) {
                    manager.cancel(tag, active.getId());
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "cancelling missed-call notifications failed", e);
            return false;
        }
        return true;
    }

    /**
     * Cancel one contact-request notification (its tap was
     * taken; the request itself stays pending in Contacts
     * until accepted or declined there).
     */
    public static boolean cancelContactRequestNotification(
            Context context, String conversationId) {
        if (context == null || conversationId == null) {
            return false;
        }
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return false;
        }
        manager.cancel(tagFor(KIND_CONTACT_REQUEST, conversationId),
                notificationIdFor(KIND_CONTACT_REQUEST, conversationId));
        return true;
    }

    /**
     * Whether the launch intent asked for Contacts (cold
     * start from a contact-request tap), consuming the extra.
     */
    public static boolean consumeLaunchOpenContacts(android.app.Activity activity) {
        if (activity == null || activity.getIntent() == null) {
            return false;
        }
        boolean open = activity.getIntent().getBooleanExtra(EXTRA_OPEN_CONTACTS, false);
        activity.getIntent().removeExtra(EXTRA_OPEN_CONTACTS);
        return open;
    }

    /**
     * Whether the launch intent asked for the Calls tab (cold
     * start from a missed-call tap), consuming the extra.
     */
    public static boolean consumeLaunchOpenCalls(android.app.Activity activity) {
        if (activity == null || activity.getIntent() == null) {
            return false;
        }
        boolean open = activity.getIntent().getBooleanExtra(EXTRA_OPEN_CALLS, false);
        activity.getIntent().removeExtra(EXTRA_OPEN_CALLS);
        return open;
    }

    /**
     * Cancel one conversation's notification (chat opened, marked
     * read, replied to). The group summary goes too when no
     * conversation notification remains.
     */
    public static boolean cancelConversationNotification(
            Context context, String conversationId) {
        if (context == null || conversationId == null) {
            return false;
        }
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return false;
        }
        manager.cancel(conversationId, notificationIdFor(conversationId));
        // The chat was opened / read: its fired reminder
        // (if still in the shade) is settled too.
        manager.cancel(tagFor(KIND_REMINDER, conversationId),
                notificationIdFor(KIND_REMINDER, conversationId));
        try {
            boolean anyChildLeft = false;
            for (StatusBarNotification active : manager.getActiveNotifications()) {
                Notification n = active.getNotification();
                if (MESSAGE_GROUP_KEY.equals(n.getGroup())
                        && (n.flags & Notification.FLAG_GROUP_SUMMARY) == 0) {
                    anyChildLeft = true;
                    break;
                }
            }
            if (!anyChildLeft) {
                manager.cancel(SUMMARY_NOTIFICATION_ID);
            }
        } catch (Exception e) {
            Log.w(TAG, "checking group summary failed", e);
        }
        return true;
    }

    /** Cancel every message child + the summary (summary swiped). */
    public static boolean cancelAllConversationNotifications(Context context) {
        if (context == null) {
            return false;
        }
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return false;
        }
        try {
            for (StatusBarNotification active : manager.getActiveNotifications()) {
                Notification n = active.getNotification();
                if (MESSAGE_GROUP_KEY.equals(n.getGroup())) {
                    manager.cancel(active.getTag(), active.getId());
                }
            }
            manager.cancel(SUMMARY_NOTIFICATION_ID);
        } catch (Exception e) {
            Log.w(TAG, "cancelling conversation notifications failed", e);
            return false;
        }
        return true;
    }

    // -----------------------------------------------------------------
    // Pending actions (app process was dead when the user acted)
    // -----------------------------------------------------------------

    /**
     * Queue a notification action the Rust core could not take
     * yet (process dead / natives unregistered / store locked).
     * App-private file, one TSV line per action:
     * {@code type \t conversationId \t base64(text)}. Rust
     * consumes and deletes it on the next start; if the app
     * PIN lock is engaged then, the replayed action is
     * refused like any shade action (see
     * {@link NotificationActionReceiver}). The text sits in
     * app-private storage only until that next start (the same
     * exposure as the notification shade itself, which held it).
     */
    public static void queuePendingAction(
            Context context, String type, String conversationId, String text) {
        synchronized (PENDING_LOCK) {
            try {
                File file = new File(context.getFilesDir(), PENDING_ACTIONS_FILE);
                String encoded = text == null ? "" : Base64.encodeToString(
                        text.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
                String line = type + "\t" + conversationId + "\t" + encoded
                        + "\t" + System.currentTimeMillis()
                        + "\t" + UUID.randomUUID() + "\n";
                try (FileOutputStream out = new FileOutputStream(file, true)) {
                    out.write(line.getBytes(StandardCharsets.UTF_8));
                    out.getFD().sync();
                }
            } catch (Exception e) {
                Log.w(TAG, "queueing pending notification action failed", e);
            }
        }
    }

    /**
     * Read and delete every queued pending action. Returns
     * {@code type \t conversationId \t text} lines (text decoded).
     */
    public static String[] consumePendingActions(Context context) {
        synchronized (PENDING_LOCK) {
            return consumePendingActionsLocked(context, true);
        }
    }

    /** Peek queued actions without deleting: id, type, conv, text. */
    public static String[] peekPendingActions(Context context) {
        synchronized (PENDING_LOCK) {
            return consumePendingActionsLocked(context, false);
        }
    }

    /** Ack one peeked action by id: remove only its line. */
    public static boolean ackPendingAction(Context context, String id) {
        synchronized (PENDING_LOCK) {
            File file = new File(context.getFilesDir(), PENDING_ACTIONS_FILE);
            if (!file.exists() || id == null || id.isEmpty()) {
                return false;
            }
            List<String> kept = new ArrayList<>();
            boolean removed = false;
            long now = System.currentTimeMillis();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                    new FileInputStream(file), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String[] parts = line.split("\t", 6);
                    if (!removed && parts.length >= 5 && id.equals(parts[4])) {
                        removed = true;
                        continue;
                    }
                    // Prune expired/legacy/malformed lines on
                    // every rewrite instead of carrying them
                    // forever (legacy no-id lines replayed on
                    // every launch indefinitely).
                    if (parts.length < 5 || parts[4].isEmpty()) {
                        continue;
                    }
                    try {
                        long age = now - Long.parseLong(parts[3]);
                        if (age > PENDING_ACTION_MAX_AGE_MILLIS || age < -5L * 60L * 1000L) {
                            continue;
                        }
                    } catch (NumberFormatException e) {
                        continue;
                    }
                    kept.add(line);
                }
            } catch (Exception e) {
                Log.w(TAG, "acking pending notification action failed", e);
                return false;
            }
            if (!removed) {
                return false;
            }
            return rewritePendingActionsLocked(file, kept);
        }
    }

    /** Atomic rewrite: temp file + fsync + rename, so a
     * crash mid-ack cannot truncate the whole queue. */
    private static boolean rewritePendingActionsLocked(File file, List<String> kept) {
        File tmp = new File(file.getParentFile(), PENDING_ACTIONS_FILE + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp, false)) {
            for (String line : kept) {
                out.write((line + "\n").getBytes(StandardCharsets.UTF_8));
            }
            out.getFD().sync();
        } catch (Exception e) {
            Log.w(TAG, "rewriting pending notification actions failed", e);
            tmp.delete();
            return false;
        }
        if (!tmp.renameTo(file)) {
            Log.w(TAG, "renaming pending notification actions failed");
            tmp.delete();
            return false;
        }
        return true;
    }

    private static String[] consumePendingActionsLocked(Context context, boolean delete) {
        File file = new File(context.getFilesDir(), PENDING_ACTIONS_FILE);
        if (!file.exists()) {
            return new String[0];
        }
        List<String> actions = new ArrayList<>();
        List<String> kept = new ArrayList<>();
        boolean pruned = false;
        boolean readOk = false;
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new FileInputStream(file), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String[] parts = line.split("\t", 6);
                if (parts.length < 5 || parts[4].isEmpty()) {
                    // Legacy/torn line: no id to ack, no
                    // timestamp to expire — it replayed on
                    // every launch forever. Prune it.
                    pruned = true;
                    continue;
                }
                try {
                    long queuedAt = Long.parseLong(parts[3]);
                    long age = System.currentTimeMillis() - queuedAt;
                    if (age > PENDING_ACTION_MAX_AGE_MILLIS || age < -5L * 60L * 1000L) {
                        pruned = true;
                        continue;
                    }
                } catch (NumberFormatException e) {
                    pruned = true;
                    continue;
                }
                String text = "";
                if (parts.length >= 3 && !parts[2].isEmpty()) {
                    try {
                        text = new String(
                                Base64.decode(parts[2], Base64.NO_WRAP),
                                StandardCharsets.UTF_8);
                    } catch (IllegalArgumentException e) {
                        // One malformed line must not lose
                        // every other queued action.
                        pruned = true;
                        continue;
                    }
                }
                kept.add(line);
                actions.add(parts[4] + "\t" + parts[0] + "\t" + parts[1] + "\t" + text);
            }
            readOk = true;
        } catch (Exception e) {
            Log.w(TAG, "reading pending notification actions failed", e);
        }
        // Delete only after a fully successful read: a
        // failed read keeps the queue for the next start
        // instead of silently dropping shade actions.
        if (delete && readOk && !file.delete()) {
            Log.w(TAG, "deleting pending notification actions failed");
        }
        if (!delete && readOk && pruned) {
            rewritePendingActionsLocked(file, kept);
        }
        return actions.toArray(new String[0]);
    }

    /**
     * The conversation id the launch intent carried (cold start
     * from a notification tap), consuming the extra so a later
     * resume does not re-open it. Null when there was none.
     */
    public static String consumeLaunchConversationId(android.app.Activity activity) {
        if (activity == null || activity.getIntent() == null) {
            return null;
        }
        String conversationId =
                activity.getIntent().getStringExtra(EXTRA_CONVERSATION_ID);
        activity.getIntent().removeExtra(EXTRA_CONVERSATION_ID);
        return conversationId;
    }

    /**
     * Start the incoming-call ringtone: the system default ringtone,
     * looped. Returns false when the device must stay quiet (silent
     * mode, vibrate mode, or no ringtone configured) — the
     * incoming-call screen still shows, so the call is not missed
     * silently by the app, only unheard.
     */
    // VIBRATOR_SERVICE is deprecated but is the only way to
    // reach the vibrator below API 31 (VibratorManager).
    @SuppressWarnings("deprecation")
    public static boolean playRingtone(Context context) {
        if (context == null) {
            return false;
        }
        // slice12: transient may-duck focus while ringing
        // (requested in each ringing branch below, after the
        // stopRingtoneLocked that abandons any prior ring), so
        // other apps' media ducks under the ring instead of
        // competing with it. Answering upgrades to call focus.
        ringtoneContext = context.getApplicationContext();
        AudioManager audio =
                (AudioManager) context.getSystemService(Context.AUDIO_SERVICE);
        if (audio != null && audio.getRingerMode() == AudioManager.RINGER_MODE_SILENT) {
            return false;
        }
        if (audio != null && audio.getRingerMode() == AudioManager.RINGER_MODE_VIBRATE) {
            // Vibrate mode used to mean no alert at all: the
            // ringtone refused and nothing vibrated, so a
            // background incoming call was silently missed.
            synchronized (RINGTONE_LOCK) {
                stopRingtoneLocked();
                CallPlatform.requestRingtoneAudioFocus(context);
                try {
                    Vibrator vibrator;
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                        VibratorManager manager = (VibratorManager) context
                                .getSystemService(Context.VIBRATOR_MANAGER_SERVICE);
                        vibrator = manager == null ? null : manager.getDefaultVibrator();
                    } else {
                        vibrator = (Vibrator) context
                                .getSystemService(Context.VIBRATOR_SERVICE);
                    }
                    if (vibrator == null || !vibrator.hasVibrator()) {
                        CallPlatform.abandonRingtoneAudioFocus(context);
                        return false;
                    }
                    long[] pattern = {0, 700, 500, 700, 1000};
                    // minSdk 26: VibrationEffect always exists.
                    vibrator.vibrate(VibrationEffect.createWaveform(pattern, 0));
                    ringtoneVibrator = vibrator;
                    return true;
                } catch (Exception e) {
                    Log.w(TAG, "starting ring vibration failed", e);
                    CallPlatform.abandonRingtoneAudioFocus(context);
                    return false;
                }
            }
        }
        Uri uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE);
        if (uri == null) {
            uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION);
        }
        if (uri == null) {
            return false;
        }
        synchronized (RINGTONE_LOCK) {
            stopRingtoneLocked();
            CallPlatform.requestRingtoneAudioFocus(context);
            try {
                MediaPlayer player = new MediaPlayer();
                player.setDataSource(context, uri);
                player.setAudioAttributes(new AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                        .build());
                player.setLooping(true);
                player.prepare();
                player.start();
                ringtonePlayer = player;
                return true;
            } catch (Exception e) {
                Log.w(TAG, "starting ringtone failed", e);
                // Focus was requested above: a failed play
                // must not leak it (music stays ducked).
                CallPlatform.abandonRingtoneAudioFocus(context);
                return false;
            }
        }
    }

    /** Stop the ringtone. Safe to call when not ringing. */
    public static void stopRingtone() {
        synchronized (RINGTONE_LOCK) {
            stopRingtoneLocked();
        }
    }

    private static void stopRingtoneLocked() {
        // Abandon via the stored application context;
        // CallAudioFocus also falls back to its last manager
        // if this is null, so the request never leaks.
        CallPlatform.abandonRingtoneAudioFocus(ringtoneContext);
        if (ringtoneVibrator != null) {
            try {
                ringtoneVibrator.cancel();
            } catch (Exception ignored) {
                // Already cancelled: nothing to do.
            }
            ringtoneVibrator = null;
        }
        if (ringtonePlayer != null) {
            try {
                if (ringtonePlayer.isPlaying()) {
                    ringtonePlayer.stop();
                }
            } catch (Exception ignored) {
                // Already stopped / released: nothing to do.
            }
            try {
                ringtonePlayer.release();
            } catch (Exception ignored) {
                // Already released: nothing to do.
            }
            ringtonePlayer = null;
        }
    }
}
