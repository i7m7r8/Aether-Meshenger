package org.aether;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;

/**
 * Deep-link / share-target trampoline (slice11).
 *
 * <p>The main activity is a singleTask NativeActivity: a warm
 * VIEW/SEND intent would arrive via onNewIntent, which the
 * native glue does not surface (getIntent() keeps returning
 * the launch intent), so links tapped while the app was
 * running were silently lost. This exported trampoline owns
 * the VIEW (aether://chat|invite) and SEND (text/plain)
 * filters instead, stages the payload in a bounded FIFO
 * queue (8 entries; oldest dropped beyond that — a flood of
 * link taps cannot grow memory, and rapid successive links
 * no longer overwrite each other), and brings the main
 * activity forward. Rust polls
 * {@link #takePending()} — cold (queue set before Rust init,
 * same process) and warm alike — and the slot is cleared on
 * take, so tapping the same link twice routes twice.
 *
 * <p>Nothing here sends anything: an invite link only ever
 * reaches the in-app preview, shared text only the share
 * preview. Confirmation is the user's explicit tap in Rust UI.
 */
public class DeepLinkActivity extends Activity {
    private static final int MAX_PENDING = 8;
    private static final java.util.ArrayDeque<String[]> PENDING =
            new java.util.ArrayDeque<>();

    /** Take the oldest staged {kind, payload}, or null. */
    public static synchronized String[] takePending() {
        return PENDING.pollFirst();
    }

    private static synchronized void stage(String kind, String payload) {
        while (PENDING.size() >= MAX_PENDING) {
            PENDING.pollFirst();
        }
        PENDING.addLast(new String[] {kind, payload});
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        handle(getIntent());
        finish();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handle(intent);
        finish();
    }

    private void handle(Intent intent) {
        if (intent != null) {
            String action = intent.getAction();
            if (Intent.ACTION_VIEW.equals(action)) {
                Uri data = intent.getData();
                if (data != null) {
                    stage("view", data.toString());
                }
            } else if (Intent.ACTION_SEND.equals(action)) {
                String text = intent.getStringExtra(Intent.EXTRA_TEXT);
                if (text != null) {
                    stage("send", text);
                }
            }
        }
        Intent launch = getPackageManager()
                .getLaunchIntentForPackage(getPackageName());
        if (launch != null) {
            launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                    | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            startActivity(launch);
        }
    }
}
