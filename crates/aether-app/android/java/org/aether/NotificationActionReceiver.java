package org.aether;

import android.app.RemoteInput;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;

/**
 * Notification actions: Reply (RemoteInput) and Mark as read,
 * Signal-style. Declared {@code exported=false} — only this
 * app's own notification PendingIntents can reach it.
 *
 * <p>When the Rust core is running, the native callbacks
 * (registered from {@code crates/aether-app/src/push.rs}) take
 * the action immediately: a reply is sent into that conversation
 * (queued in the encrypted store if the peer is unreachable),
 * mark-read clears the unread badge. When the process was dead
 * (natives unregistered, {@link UnsatisfiedLinkError}), the
 * action is queued in app-private storage and Rust consumes it
 * on the next start — for a reply the app is also launched so
 * the send happens now, not whenever the user next opens it.
 * A typed reply is never silently dropped.
 */
public class NotificationActionReceiver extends BroadcastReceiver {
    private static final String TAG = "aether-push";

    public static final String ACTION_REPLY = "org.aether.NOTIFICATION_REPLY";
    public static final String ACTION_MARK_READ = "org.aether.NOTIFICATION_MARK_READ";
    public static final String KEY_REPLY_TEXT = "org.aether.REPLY_TEXT";

    private static native void nativeOnNotificationReply(
            String conversationId, String text);
    private static native void nativeOnNotificationMarkRead(String conversationId);

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || intent.getAction() == null) {
            return;
        }
        String conversationId =
                intent.getStringExtra(PushNotifications.EXTRA_CONVERSATION_ID);
        if (conversationId == null || conversationId.isEmpty()) {
            return;
        }
        if (ACTION_REPLY.equals(intent.getAction())) {
            Bundle results = RemoteInput.getResultsFromIntent(intent);
            CharSequence typed = results == null ? null : results.getCharSequence(KEY_REPLY_TEXT);
            String text = typed == null ? "" : typed.toString().trim();
            if (text.isEmpty()) {
                return;
            }
            try {
                nativeOnNotificationReply(conversationId, text);
            } catch (UnsatisfiedLinkError e) {
                // Rust core not running: queue + launch so the
                // reply sends on startup instead of being lost.
                PushNotifications.queuePendingAction(
                        context, "reply", conversationId, text);
                launchApp(context, conversationId);
            }
            PushNotifications.cancelConversationNotification(context, conversationId);
        } else if (ACTION_MARK_READ.equals(intent.getAction())) {
            try {
                nativeOnNotificationMarkRead(conversationId);
            } catch (UnsatisfiedLinkError e) {
                PushNotifications.queuePendingAction(
                        context, "mark_read", conversationId, "");
            }
            PushNotifications.cancelConversationNotification(context, conversationId);
        }
    }

    private static void launchApp(Context context, String conversationId) {
        try {
            Intent launch = context.getPackageManager()
                    .getLaunchIntentForPackage(context.getPackageName());
            if (launch != null) {
                launch.putExtra(PushNotifications.EXTRA_CONVERSATION_ID, conversationId);
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                        | Intent.FLAG_ACTIVITY_SINGLE_TOP);
                context.startActivity(launch);
            }
        } catch (Exception e) {
            // Background-activity-start refusal: the queued reply
            // still sends on the next manual open.
            Log.w(TAG, "launching app for pending reply failed", e);
        }
    }
}
