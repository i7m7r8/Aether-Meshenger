package org.aether;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.media.AudioAttributes;
import android.media.AudioManager;
import android.media.MediaPlayer;
import android.media.RingtoneManager;
import android.net.Uri;
import android.os.Build;
import android.util.Log;

/**
 * Local notifications and the incoming-call ringtone, called from
 * Rust ({@code crates/aether-app/src/push.rs}) over JNI.
 *
 * <p>Two channels, both created lazily:
 * <ul>
 *   <li>{@code aether-messages} (default importance): incoming chat
 *       messages. The notification carries the sender's display name
 *       and the generic line "New message" — never message content
 *       (see the push layer's privacy rule in
 *       {@code crates/aether-push/src/sender.rs}).
 *   <li>The call service's own {@code aether-call} channel (in
 *       {@link CallService}) is untouched: the ringtone here is only
 *       the sound, played while the incoming-call screen is up.
 * </ul>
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

    private static final int MESSAGE_NOTIFICATION_ID = 2;

    private static MediaPlayer ringtonePlayer;
    private static final Object RINGTONE_LOCK = new Object();

    private PushNotifications() {}

    private static void createMessageChannel(Context context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return;
        }
        NotificationChannel channel = new NotificationChannel(
                MESSAGE_CHANNEL_ID, "Messages", NotificationManager.IMPORTANCE_DEFAULT);
        channel.setDescription("New aether messages");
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

    /**
     * Show an incoming-message notification. {@code title} is the
     * sender's display name (or the group title); {@code body} is the
     * generic "New message" line, never message content. Tapping it
     * opens the app. Returns false when the notification could not
     * be posted (notifications disabled, no manager).
     */
    public static boolean showMessageNotification(
            Context context, String title, String body) {
        if (context == null || title == null || body == null) {
            return false;
        }
        createMessageChannel(context);
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) {
            return false;
        }
        Intent launch = context.getPackageManager()
                .getLaunchIntentForPackage(context.getPackageName());
        PendingIntent contentIntent = null;
        if (launch != null) {
            launch.addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            contentIntent = PendingIntent.getActivity(
                    context, 0, launch,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        }
        int smallIcon = context.getApplicationInfo().icon;
        if (smallIcon == 0) {
            smallIcon = android.R.drawable.ic_dialog_info;
        }
        Notification.Builder builder;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            builder = new Notification.Builder(context, MESSAGE_CHANNEL_ID);
        } else {
            builder = new Notification.Builder(context);
        }
        builder.setContentTitle(title)
                .setContentText(body)
                .setSmallIcon(smallIcon)
                .setAutoCancel(true);
        if (contentIntent != null) {
            builder.setContentIntent(contentIntent);
        }
        try {
            manager.notify(MESSAGE_NOTIFICATION_ID, builder.build());
            return true;
        } catch (Exception e) {
            Log.w(TAG, "posting message notification failed", e);
            return false;
        }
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
