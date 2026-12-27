package org.aether;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.lang.ref.WeakReference;

/**
 * Full-screen incoming-call surface: the target of the
 * incoming-call notification's full-screen intent
 * ({@link PushNotifications#showIncomingCallNotification}).
 * Android launches it over the keyguard / a dark screen when
 * a call rings while the app is backgrounded; while another
 * app is in front the same call shows as a heads-up
 * CallStyle notification instead and this activity is only
 * reached by tapping it.
 *
 * <p>Deliberately not the main activity: the main Slint
 * activity must never show over the keyguard (that would put
 * every chat behind one lock-screen tap), so this surface
 * shows only the ringing call — caller, kind, Answer /
 * Decline — and nothing else. While the keyguard is locked
 * the caller name is withheld (generic body only), matching
 * the notification's redacted public version; Answer /
 * Decline still work without unlocking, like a system call.
 * When the app PIN lock is engaged Rust posts the
 * notification action-less and this surface offers only
 * "open the app" onto the PIN pad — answering from here
 * must never bypass that lock.
 *
 * <p>Answer / Decline go through
 * {@link NotificationActionReceiver} broadcasts, the same
 * path as the notification buttons, so the Rust handler
 * (stale-call check, PIN re-check, settle) is shared. The
 * activity finishes itself when the call settles elsewhere
 * ({@link #finishIfShowing}, called from the notification
 * cancel) and after the ring timeout as a backstop.
 */
public class IncomingCallActivity extends Activity {
    private static final String TAG = "aether-push";

    /** Ring timeout (45 s in Rust) plus slack. */
    private static final long FINISH_AFTER_MILLIS = 50_000L;

    private static WeakReference<IncomingCallActivity> showing;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable finishRunnable = this::finish;

    // FLAG_SHOW_WHEN_LOCKED / FLAG_TURN_SCREEN_ON are
    // deprecated but are the only spelling on API 26;
    // API 27+ uses setShowWhenLocked/setTurnScreenOn.
    @SuppressWarnings("deprecation")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true);
            setTurnScreenOn(true);
        } else {
            getWindow().addFlags(
                    WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED
                            | WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON);
        }
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        showing = new WeakReference<>(this);
        render(getIntent());
        startRingingService(getIntent());
        handler.postDelayed(finishRunnable, FINISH_AFTER_MILLIS);
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        showing = new WeakReference<>(this);
        render(intent);
        startRingingService(intent);
        handler.removeCallbacks(finishRunnable);
        handler.postDelayed(finishRunnable, FINISH_AFTER_MILLIS);
    }

    @Override
    protected void onDestroy() {
        handler.removeCallbacks(finishRunnable);
        if (showing != null && showing.get() == this) {
            showing = null;
        }
        super.onDestroy();
    }

    /** Take this surface down when the call settles elsewhere. */
    public static void finishIfShowing() {
        WeakReference<IncomingCallActivity> ref = showing;
        IncomingCallActivity activity = ref == null ? null : ref.get();
        if (activity != null && !activity.isFinishing()) {
            activity.runOnUiThread(activity::finish);
        }
    }

    /**
     * Hold foreground importance + wake lock for the ring
     * window. Rust starts the same service when the offer
     * arrives, but a background start can be refused on
     * Android 12+; this activity coming forward is the
     * exemption that makes the retry succeed, so it starts
     * the ringing service itself instead of hoping the next
     * Rust poll lands in time.
     */
    private void startRingingService(Intent intent) {
        boolean video = intent != null
                && intent.getBooleanExtra(PushNotifications.EXTRA_VIDEO, false);
        Intent service = new Intent(this, CallService.class)
                .putExtra(CallService.EXTRA_RINGING, true)
                .putExtra(CallService.EXTRA_VIDEO, video);
        try {
            startForegroundService(service);
        } catch (Exception e) {
            Log.w(TAG, "starting ringing call service failed", e);
        }
    }

    private void render(Intent intent) {
        String title = intent == null
                ? null : intent.getStringExtra(PushNotifications.EXTRA_CALL_TITLE);
        String body = intent == null
                ? null : intent.getStringExtra(PushNotifications.EXTRA_CALL_BODY);
        String peerId = intent == null
                ? "" : nullToEmpty(intent.getStringExtra(PushNotifications.EXTRA_PEER_ID));
        String groupId = intent == null
                ? "" : nullToEmpty(intent.getStringExtra(PushNotifications.EXTRA_GROUP_ID));
        boolean video = intent != null
                && intent.getBooleanExtra(PushNotifications.EXTRA_VIDEO, false);
        boolean allowActions = intent != null && intent.getBooleanExtra(
                PushNotifications.EXTRA_CALL_ALLOW_ACTIONS, false);
        // Telecom's onShowIncomingCallUi path carries the
        // connection's call id instead of peer/group ids:
        // Answer / Decline are reported back to Rust as
        // platform call events for that exact call.
        String telecomCallId = intent == null
                ? "" : nullToEmpty(intent.getStringExtra(AetherConnectionService.EXTRA_CALL_ID));
        String answerLabel = intent == null ? null
                : intent.getStringExtra(PushNotifications.EXTRA_CALL_ANSWER_LABEL);
        String declineLabel = intent == null ? null
                : intent.getStringExtra(PushNotifications.EXTRA_CALL_DECLINE_LABEL);
        if (body == null || body.isEmpty()) {
            body = "Incoming call";
        }
        if (answerLabel == null || answerLabel.isEmpty()) {
            answerLabel = "Answer";
        }
        if (declineLabel == null || declineLabel.isEmpty()) {
            declineLabel = "Decline";
        }

        // Caller name only when the device itself is unlocked:
        // on a locked keyguard this surface is visible to
        // whoever holds the phone, and the app's lock-screen
        // rule is generic bodies, never names.
        KeyguardManager keyguard =
                (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
        boolean keyguardLocked = keyguard != null && keyguard.isKeyguardLocked();
        String headline = !keyguardLocked && title != null && !title.isEmpty()
                ? title : body;
        String subline = headline.equals(body) ? "" : body;

        int padding = dp(32);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER);
        root.setPadding(padding, padding, padding, padding);
        root.setBackgroundColor(Color.rgb(13, 27, 46));

        TextView headlineView = new TextView(this);
        headlineView.setText(headline);
        headlineView.setTextColor(Color.WHITE);
        headlineView.setTextSize(32);
        headlineView.setGravity(Gravity.CENTER);
        root.addView(headlineView, matchWrap());

        if (!subline.isEmpty()) {
            TextView sublineView = new TextView(this);
            sublineView.setText(subline);
            sublineView.setTextColor(Color.rgb(190, 205, 225));
            sublineView.setTextSize(18);
            sublineView.setGravity(Gravity.CENTER);
            LinearLayout.LayoutParams subParams = matchWrap();
            subParams.topMargin = dp(12);
            root.addView(sublineView, subParams);
        }

        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        buttons.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams buttonRowParams = matchWrap();
        buttonRowParams.topMargin = dp(56);
        root.addView(buttons, buttonRowParams);

        if (allowActions) {
            Button decline = callButton(declineLabel, Color.rgb(198, 40, 40));
            decline.setOnClickListener(view -> {
                if (!telecomCallId.isEmpty()) {
                    CallPlatform.emit("decline", telecomCallId);
                } else {
                    sendCallAction(NotificationActionReceiver.ACTION_DECLINE_CALL,
                            peerId, groupId, video);
                }
                finish();
            });
            buttons.addView(decline, buttonParams());
            Button answer = callButton(answerLabel, Color.rgb(27, 140, 60));
            answer.setOnClickListener(view -> {
                if (!telecomCallId.isEmpty()) {
                    CallPlatform.emit("answer", telecomCallId);
                } else {
                    sendCallAction(NotificationActionReceiver.ACTION_ANSWER_CALL,
                            peerId, groupId, video);
                }
                // Answered: bring the app forward so the user
                // lands on the call screen. On a locked
                // keyguard Android keeps the main activity
                // behind it until unlock; the call audio
                // runs either way.
                launchApp();
                finish();
            });
            buttons.addView(answer, buttonParams());
        } else {
            // App PIN lock engaged: no Answer / Decline here.
            // The body already says to unlock first; the one
            // button opens the app onto the PIN pad, where
            // the still-ringing call waits after unlock.
            Button open = callButton("AetherMesh", Color.rgb(44, 107, 237));
            open.setContentDescription(body);
            open.setOnClickListener(view -> {
                launchApp();
                finish();
            });
            buttons.addView(open, buttonParams());
        }

        setContentView(root);
    }

    private void sendCallAction(String action, String peerId, String groupId,
            boolean video) {
        Intent intent = new Intent(this, NotificationActionReceiver.class)
                .setAction(action)
                .putExtra(PushNotifications.EXTRA_PEER_ID, peerId)
                .putExtra(PushNotifications.EXTRA_GROUP_ID, groupId)
                .putExtra(PushNotifications.EXTRA_VIDEO, video);
        sendBroadcast(intent);
    }

    private void launchApp() {
        try {
            Intent launch = getPackageManager()
                    .getLaunchIntentForPackage(getPackageName());
            if (launch != null) {
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                        | Intent.FLAG_ACTIVITY_SINGLE_TOP);
                startActivity(launch);
            }
        } catch (Exception e) {
            Log.w(TAG, "launching app from incoming-call screen failed", e);
        }
    }

    private Button callButton(String label, int background) {
        Button button = new Button(this);
        button.setText(label);
        button.setTextColor(Color.WHITE);
        button.setTextSize(18);
        button.setAllCaps(false);
        button.setBackgroundColor(background);
        button.setContentDescription(label);
        button.setMinHeight(dp(56));
        return button;
    }

    private LinearLayout.LayoutParams matchWrap() {
        return new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
    }

    private LinearLayout.LayoutParams buttonParams() {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        params.leftMargin = dp(12);
        params.rightMargin = dp(12);
        return params;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }
}
