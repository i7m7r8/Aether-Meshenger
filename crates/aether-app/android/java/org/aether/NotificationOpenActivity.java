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
 */
public class NotificationOpenActivity extends Activity {
    private static final String TAG = "aether-push";

    private static native void nativeOnNotificationOpen(String conversationId);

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
        boolean rustTookIt = false;
        if (conversationId != null && !conversationId.isEmpty()) {
            try {
                nativeOnNotificationOpen(conversationId);
                rustTookIt = true;
            } catch (UnsatisfiedLinkError e) {
                // Cold start: fall through to the launch extra.
                Log.i(TAG, "notification open before Rust init; using launch extra");
            }
            PushNotifications.cancelConversationNotification(this, conversationId);
        }
        Intent launch = getPackageManager()
                .getLaunchIntentForPackage(getPackageName());
        if (launch != null) {
            if (!rustTookIt && conversationId != null) {
                launch.putExtra(PushNotifications.EXTRA_CONVERSATION_ID, conversationId);
            }
            launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                    | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            startActivity(launch);
        }
    }
}
