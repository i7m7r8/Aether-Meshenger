package org.aether;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;

/**
 * Notification tap target: opens the exact conversation the
 * notification was for, Signal-style. A transparent activity
 * (not a broadcast/service trampoline, which Android 12+
 * forbids for notification clicks).
 *
 * <p>Warm app: the native callback tells Rust to switch to that
 * conversation, then the main activity is brought forward.
 * Cold app (natives unregistered): the main activity is launched
 * with the conversation extra, which Rust consumes at startup
 * ({@code PushNotifications.consumeLaunchConversationId}).
 *
 * <p>Conversation and missed-call notifications are not
 * cancelled here: Rust cancels them when the chat / Calls
 * tab opens, but while the PIN lock is engaged it refuses
 * the tap (the app still comes forward onto the PIN pad)
 * and the notifications must stay in the shade until the
 * user unlocks and taps again. Cancelling here made a
 * locked conversation tap vanish with nothing opened.
 */
public class NotificationOpenActivity extends Activity {
    private static final String TAG = "aether-push";

    private static native void nativeOnNotificationOpen(String conversationId);
    private static native void nativeOnNotificationOpenCalls();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        handle(getIntent());
        finish();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handle(intent);
        finish();
    }

    private void handle(Intent intent) {
        String conversationId = intent == null
                ? null
                : intent.getStringExtra(PushNotifications.EXTRA_CONVERSATION_ID);
        boolean openCalls = intent != null
                && intent.getBooleanExtra(PushNotifications.EXTRA_OPEN_CALLS, false);
        boolean rustTookIt = false;
        if (openCalls) {
            try {
                nativeOnNotificationOpenCalls();
                rustTookIt = true;
            } catch (UnsatisfiedLinkError e) {
                Log.i(TAG, "missed-call open before Rust init; using launch extra");
            }
            // No cancelAllMissedCallNotifications here — see
            // the class doc: a locked tap must leave the
            // missed-call notifications in the shade.
        }
        if (conversationId != null && !conversationId.isEmpty()) {
            try {
                nativeOnNotificationOpen(conversationId);
                rustTookIt = true;
            } catch (UnsatisfiedLinkError e) {
                // Cold start: fall through to the launch extra.
                Log.i(TAG, "notification open before Rust init; using launch extra");
            }
            // No cancelConversationNotification here — see
            // the class doc: a locked tap must leave the
            // conversation notification in the shade. Rust
            // cancels it when the chat actually opens (or
            // the chat no longer exists).
        } else if (conversationId != null) {
            // Plain no-conversation notice (contact request):
            // nothing for Rust to settle, so clear it (and
            // the group summary, when no child remains).
            PushNotifications.cancelConversationNotification(this, conversationId);
        }
        Intent launch = getPackageManager()
                .getLaunchIntentForPackage(getPackageName());
        if (launch != null) {
            if (!rustTookIt && conversationId != null) {
                launch.putExtra(PushNotifications.EXTRA_CONVERSATION_ID, conversationId);
            }
            if (!rustTookIt && openCalls) {
                launch.putExtra(PushNotifications.EXTRA_OPEN_CALLS, true);
            }
            launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                    | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            startActivity(launch);
        }
    }
}
