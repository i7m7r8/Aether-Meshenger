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

    /** Intent extra carrying the conversation id to open. */
    public static final String EXTRA_CONVERSATION_ID = "org.aether.CONVERSATION_ID";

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
                context, title, body, "", title, false, false, 1,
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
            String senderName, boolean isGroup, boolean allowReply, int unreadCount,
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
                .setAutoCancel(true)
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
            builder.addAction(new Notification.Action.Builder(
                    android.R.drawable.ic_menu_send, replyLabel, replyPending)
                    .addRemoteInput(remoteInput)
                    .setAllowGeneratedReplies(false)
                    .build());

            Intent markReadIntent = new Intent(context, NotificationActionReceiver.class)
                    .setAction(NotificationActionReceiver.ACTION_MARK_READ)
                    .putExtra(EXTRA_CONVERSATION_ID, convId)
                    .setData(Uri.parse("aether://mark-read/" + Uri.encode(convId)));
            PendingIntent markReadPending = PendingIntent.getBroadcast(
                    context, notificationId * 2 + 1, markReadIntent,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            builder.addAction(new Notification.Action.Builder(
                    android.R.drawable.ic_menu_view, markReadLabel, markReadPending)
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
                    .setAutoCancel(true)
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
     * consumes and deletes it on the next start — a reply typed
     * in the shade is never silently lost. The text sits in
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
