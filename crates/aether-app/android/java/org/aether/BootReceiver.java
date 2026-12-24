package org.aether;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

/**
 * Route A BOOT_COMPLETED receiver for the embedded push
 * subscription.
 *
 * <p>What survives a reboot without us: GMS WebPush (Play
 * services re-delivers to GmsPushReceiver) and a real
 * UnifiedPush distributor (its own app restarts). What does
 * not: the built-in embedded subscription, which is an
 * HTTPS stream held by Rust under PushWatchService — after
 * reboot nothing re-holds it until the user next opens the
 * app, so wake pings to the embedded endpoint go nowhere
 * meanwhile.
 *
 * <p>This receiver starts PushWatchService with the boot
 * extra. The service treats it like a START_STICKY restart:
 * honest "Reconnecting" notification, tries to bring Rust
 * back so the supervisor resubscribes, and the notification
 * tap is the fallback when Android refuses the background
 * launch (the usual case on modern Android — this receiver
 * does not claim otherwise). It reads no store, no keys and
 * no message data; whether notifications are even on is
 * decided by Rust when it next runs (it stops the hold if
 * they are off).
 */
public class BootReceiver extends BroadcastReceiver {
    private static final String TAG = "aether-push";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) {
            return;
        }
        String action = intent.getAction();
        if (!Intent.ACTION_BOOT_COMPLETED.equals(action)
                && !"android.intent.action.QUICKBOOT_POWERON".equals(action)
                && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) {
            return;
        }
        Log.i(TAG, "boot completed; re-holding embedded push subscription");
        PushWatchService.startFromBoot(context);
    }
}
