package org.aether;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Person;
import android.app.RemoteInput;
import android.content.Context;
import android.content.Intent;
import android.media.AudioAttributes;
import android.media.AudioManager;
import android.media.MediaPlayer;
import android.media.RingtoneManager;
import android.net.Uri;
import android.os.Build;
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

    /** Notification channel id for incoming-message notifications. */
    public static final String MESSAGE_CHANNEL_ID = "aether-messages";

    /** Group key every conversation notification belongs to. */
    public static final String MESSAGE_GROUP_KEY = "aether-messages-group";

    /** Notification channel id for missed-call notifications. */
    public static final String CALL_CHANNEL_ID = "aether-calls";

    /** Intent extra carrying the conversation id to open. */
    public static final String EXTRA_CONVERSATION_ID = "org.aether.CONVERSATION_ID";

    /** Intent extras for missed-call actions / tap. */
    public static final String EXTRA_PEER_ID = "org.aether.PEER_ID";
    public static final String EXTRA_GROUP_ID = "org.aether.GROUP_ID";
    public static final String EXTRA_VIDEO = "org.aether.VIDEO";
    public static final String EXTRA_OPEN_CALLS = "org.aether.OPEN_CALLS";

    /** Tag prefix for missed-call notifications. */
    public static final String MISSED_TAG_PREFIX = "missed:";

    private static final int SUMMARY_NOTIFICATION_ID = 3;
    private static final String PENDING_ACTIONS_FILE = "pending-notification-actions.tsv";

    private static MediaPlayer ringtonePlayer;
    private static final Object RINGTONE_LOCK = new Object();

    private PushNotifications() {}

    /** Stable notification id for one conversation. */
    public static int notificationIdFor(String conversationId) {
        if (conversationId == null) {
            return 2;
        }
        return 1000 + (conversationId.hashCode() & 0x3fffffff) % 1_000_000;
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

    private static void createCallChannel(Context context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return;
        }
        NotificationChannel channel = new NotificationChannel(
                CALL_CHANNEL_ID, "Missed calls",
                NotificationManager.IMPORTANCE_DEFAULT);
        channel.setDescription("Missed aether calls");
        channel.setShowBadge(true);
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        if (manager != null) {
            manager.createNotificationChannel(channel);
        }
    }

    private static void createMessageChannel(Context context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return;
        }
        NotificationChannel channel = new NotificationChannel(
                MESSAGE_CHANNEL_ID, "Messages", NotificationManager.IMPORTANCE_DEFAULT);
        channel.setDescription("New aether messages");
        channel.setShowBadge(true);
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        if (manager != null) {
            manager.createNotificationChannel(channel);
        }
    }

    /** Whether the user allows this app to post notifications. */
    public static boolean areNotificationsEnabled(Context context) {
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return false;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            return manager.areNotificationsEnabled();
        }
        return true;
    }

    private static Notification.Builder newBuilder(Context context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            return new Notification.Builder(context, MESSAGE_CHANNEL_ID);
        }
        return new Notification.Builder(context);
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

    private static int smallIcon(Context context) {
        int icon = context.getApplicationInfo().icon;
        return icon == 0 ? android.R.drawable.ic_dialog_info : icon;
    }

    /**
     * Show an incoming-message notification (plain form, kept for
     * contact requests): no reply action, tapping opens the app.
     */
    public static boolean showMessageNotification(
            Context context, String title, String body) {
        return showConversationNotification(
                context, title, body, "", title, false, false, false, 1,
                "Reply", "Reply…", "Mark as read", "New messages");
    }

    /**
     * Show the Signal-style notification for one conversation.
     * {@code body} is the generic "New message" line, never
     * message content. Labels arrive localised from Rust (EN/BN).
     * Returns false when the notification could not be posted.
     */
    public static boolean showConversationNotification(
            Context context, String title, String body, String conversationId,
            String senderName, boolean isGroup, boolean allowReply, boolean silentUpdate,
            int unreadCount,
            String replyLabel, String replyHint, String markReadLabel, String summaryText) {
        if (context == null || title == null || body == null) {
            return false;
        }
        createMessageChannel(context);
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return false;
        }
        String convId = conversationId == null ? "" : conversationId;
        int notificationId = notificationIdFor(convId);

        // Tap: open this exact conversation (NotificationOpenActivity
        // forwards to Rust, or cold-starts the app with the extra).
        Intent open = new Intent(context, NotificationOpenActivity.class);
        open.putExtra(EXTRA_CONVERSATION_ID, convId);
        open.setData(Uri.parse("aether://chat/" + Uri.encode(convId)));
        open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent contentIntent = PendingIntent.getActivity(
                context, notificationId, open,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        Person sender = new Person.Builder()
                .setName(senderName == null || senderName.isEmpty() ? title : senderName)
                .setKey(convId)
                .build();
        Notification.MessagingStyle style = new Notification.MessagingStyle(sender)
                .addMessage(body, System.currentTimeMillis(), sender)
                .setGroupConversation(isGroup);
        if (isGroup) {
            style.setConversationTitle(title);
        }

        Notification.Builder builder = newBuilder(context)
                .setContentTitle(title)
                .setContentText(body)
                .setSmallIcon(smallIcon(context))
                .setStyle(style)
                .setGroup(MESSAGE_GROUP_KEY)
                .setCategory(Notification.CATEGORY_MESSAGE)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setNumber(Math.max(1, unreadCount))
                // Not auto-cancel for a real conversation:
                // while the PIN lock is on, Rust refuses the
                // tap-to-open (app opens onto the pad) and the
                // notification must stay in the shade until
                // the user unlocks and taps again — auto-cancel
                // made it vanish with nothing opened. Rust
                // cancels it on every settle path (chat
                // opened, marked read, replied, chat gone).
                // Swipe-dismiss still works. The plain
                // no-conversation form (contact requests)
                // keeps auto-cancel: there is no chat for
                // Rust to settle.
                .setAutoCancel(convId.isEmpty())
                // Flood-coalesced updates refresh the count
                // without re-alerting (sound/vibration/heads-up).
                .setOnlyAlertOnce(silentUpdate)
                .setContentIntent(contentIntent);

        if (allowReply && !convId.isEmpty()) {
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
                    android.R.drawable.ic_menu_send, replyLabel, replyPending)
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
                    android.R.drawable.ic_menu_view, markReadLabel, markReadPending))
                    .build());
        }

        try {
            // Tag = conversation id: no hash collision can merge
            // two chats into one notification.
            manager.notify(convId, notificationId, builder.build());
            // Group summary (Signal/Android collapses the group
            // under it; on its own it is the shade entry).
            Notification summary = newBuilder(context)
                    .setContentTitle(title)
                    .setContentText(summaryText)
                    .setSmallIcon(smallIcon(context))
                    .setStyle(new Notification.InboxStyle().addLine(title))
                    .setGroup(MESSAGE_GROUP_KEY)
                    .setGroupSummary(true)
                    .setCategory(Notification.CATEGORY_MESSAGE)
                    .setVisibility(Notification.VISIBILITY_PRIVATE)
                    // Same rule as the child above: a locked
                    // tap must not make the summary vanish
                    // either; Rust cancels it once no
                    // conversation notification remains.
                    .setAutoCancel(convId.isEmpty())
                    .setOnlyAlertOnce(silentUpdate)
                    .setContentIntent(contentIntent)
                    .build();
            manager.notify(SUMMARY_NOTIFICATION_ID, summary);
            return true;
        } catch (Exception e) {
            Log.w(TAG, "posting message notification failed", e);
            return false;
        }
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
        createCallChannel(context);
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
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

        Notification.Builder builder = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                        ? new Notification.Builder(context, CALL_CHANNEL_ID)
                        : new Notification.Builder(context))
                .setContentTitle(title)
                .setContentText(body)
                .setSmallIcon(smallIcon(context))
                .setCategory(Notification.CATEGORY_CALL)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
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
                    video ? android.R.drawable.presence_video_online
                            : android.R.drawable.sym_call_outgoing,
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
                    android.R.drawable.sym_action_chat,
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
        try {
            File file = new File(context.getFilesDir(), PENDING_ACTIONS_FILE);
            String encoded = text == null ? "" : Base64.encodeToString(
                    text.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
            String line = type + "\t" + conversationId + "\t" + encoded + "\n";
            try (FileOutputStream out = new FileOutputStream(file, true)) {
                out.write(line.getBytes(StandardCharsets.UTF_8));
            }
        } catch (Exception e) {
            Log.w(TAG, "queueing pending notification action failed", e);
        }
    }

    /**
     * Read and delete every queued pending action. Returns
     * {@code type \t conversationId \t text} lines (text decoded).
     */
    public static String[] consumePendingActions(Context context) {
        File file = new File(context.getFilesDir(), PENDING_ACTIONS_FILE);
        if (!file.exists()) {
            return new String[0];
        }
        List<String> actions = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new FileInputStream(file), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String[] parts = line.split("\t", 3);
                if (parts.length < 2) {
                    continue;
                }
                String text = "";
                if (parts.length == 3 && !parts[2].isEmpty()) {
                    text = new String(
                            Base64.decode(parts[2], Base64.NO_WRAP),
                            StandardCharsets.UTF_8);
                }
                actions.add(parts[0] + "\t" + parts[1] + "\t" + text);
            }
        } catch (Exception e) {
            Log.w(TAG, "reading pending notification actions failed", e);
        }
        if (!file.delete()) {
            Log.w(TAG, "deleting pending notification actions failed");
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
    public static boolean playRingtone(Context context) {
        if (context == null) {
            return false;
        }
        AudioManager audio =
                (AudioManager) context.getSystemService(Context.AUDIO_SERVICE);
        if (audio != null && audio.getRingerMode() != AudioManager.RINGER_MODE_NORMAL) {
            return false;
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
