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
 * One exception: while the app PIN lock is engaged (or due
 * past its relock timeout) Rust refuses every shade action —
 * reply, mark-read, call-back, message — so the shade cannot
 * bypass the PIN pad; a refused action reposts an action-less
 * "unlock first" notification instead of sending, emitting
 * read receipts, or dialling. Missed-call notifications are
 * therefore not cancelled here: Rust cancels them on the
 * success paths and reposts the unlock notice on refusal, so
 * a locked tap never makes the shade entry silently vanish.
 */
public class NotificationActionReceiver extends BroadcastReceiver {
    private static final String TAG = "aether-push";

    public static final String ACTION_REPLY = "org.aether.NOTIFICATION_REPLY";
    public static final String ACTION_MARK_READ = "org.aether.NOTIFICATION_MARK_READ";
    public static final String ACTION_CALL_BACK = "org.aether.NOTIFICATION_CALL_BACK";
    public static final String ACTION_ANSWER_CALL = "org.aether.NOTIFICATION_ANSWER_CALL";
    public static final String ACTION_DECLINE_CALL = "org.aether.NOTIFICATION_DECLINE_CALL";
    public static final String ACTION_MESSAGE = "org.aether.NOTIFICATION_MESSAGE";
    public static final String ACTION_ACCEPT_CONTACT =
            "org.aether.NOTIFICATION_ACCEPT_CONTACT";
    public static final String ACTION_DECLINE_CONTACT =
            "org.aether.NOTIFICATION_DECLINE_CONTACT";
    public static final String ACTION_DISMISSED = "org.aether.NOTIFICATION_DISMISSED";
    public static final String ACTION_SUMMARY_DISMISSED =
            "org.aether.NOTIFICATION_SUMMARY_DISMISSED";
    // Ongoing-call shade / PiP actions (slice12): forwarded to
    // Rust through CallPlatform.emit, which owns the live call.
    public static final String ACTION_CALL_MUTE_TOGGLE =
            "org.aether.CALL_MUTE_TOGGLE";
    public static final String ACTION_CALL_HANGUP =
            "org.aether.CALL_HANGUP";
    /** Call id a shade/PiP action was posted for (verified in Rust). */
    public static final String EXTRA_CALL_ID = "org.aether.CALL_ID";
    public static final String KEY_REPLY_TEXT = "org.aether.REPLY_TEXT";

    private static native void nativeOnNotificationReply(
            String conversationId, String text);
    private static native void nativeOnNotificationMarkRead(String conversationId);
    private static native void nativeOnNotificationCallBack(
            String peerId, String groupId, boolean video);
    private static native void nativeOnNotificationMessage(
            String peerId, String groupId);
    private static native void nativeOnNotificationAnswerCall(
            String peerId, String groupId);
    private static native void nativeOnNotificationDeclineCall(
            String peerId, String groupId);
    private static native void nativeOnNotificationAcceptContact(
            String peerId, String conversationId);
    private static native void nativeOnNotificationDeclineContact(
            String peerId, String conversationId);

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || intent.getAction() == null) {
            return;
        }
        if (ACTION_CALL_MUTE_TOGGLE.equals(intent.getAction())) {
            String callId = intent.getStringExtra(EXTRA_CALL_ID);
            CallPlatform.emit("mute-toggle", callId == null ? "" : callId);
            return;
        }
        if (ACTION_CALL_HANGUP.equals(intent.getAction())) {
            String callId = intent.getStringExtra(EXTRA_CALL_ID);
            CallPlatform.emit("hangup", callId == null ? "" : callId);
            return;
        }
        if (ACTION_DISMISSED.equals(intent.getAction())) {
            // Child swiped away: clean the group summary if it
            // was the last one (unread state itself is untouched;
            // dismissing is not marking read).
            String dismissedId =
                    intent.getStringExtra(PushNotifications.EXTRA_CONVERSATION_ID);
            if (dismissedId != null) {
                PushNotifications.cancelConversationNotification(context, dismissedId);
            }
            return;
        }
        if (ACTION_SUMMARY_DISMISSED.equals(intent.getAction())) {
            PushNotifications.cancelAllConversationNotifications(context);
            return;
        }
        if (ACTION_ANSWER_CALL.equals(intent.getAction())
                || ACTION_DECLINE_CALL.equals(intent.getAction())) {
            String peerId = intent.getStringExtra(PushNotifications.EXTRA_PEER_ID);
            String groupId = intent.getStringExtra(PushNotifications.EXTRA_GROUP_ID);
            peerId = peerId == null ? "" : peerId;
            groupId = groupId == null ? "" : groupId;
            boolean answer = ACTION_ANSWER_CALL.equals(intent.getAction());
            // The ringing surface settles with the tap either
            // way: notification + full-screen activity down
            // now, not whenever Rust next polls. Rust still
            // re-checks the PIN lock and that this exact call
            // is the one ringing before it answers / declines.
            PushNotifications.cancelIncomingCallNotification(context);
            try {
                if (answer) {
                    nativeOnNotificationAnswerCall(peerId, groupId);
                } else {
                    nativeOnNotificationDeclineCall(peerId, groupId);
                }
            } catch (UnsatisfiedLinkError e) {
                // Rust core not running: the ringing offer is
                // gone with the process, so there is nothing
                // to answer. Never queued — a queued answer
                // replayed at next launch would answer a
                // different, later call.
                Log.w(TAG, "incoming-call action before Rust init; launching app");
                if (answer) {
                    launchApp(context, "");
                }
                return;
            }
            if (answer) {
                // Land on the call screen. Behind a locked
                // keyguard Android holds the main activity
                // until unlock; the call runs either way.
                launchApp(context, "");
            }
            return;
        }
        if (ACTION_CALL_BACK.equals(intent.getAction())
                || ACTION_MESSAGE.equals(intent.getAction())) {
            String peerId = intent.getStringExtra(PushNotifications.EXTRA_PEER_ID);
            String groupId = intent.getStringExtra(PushNotifications.EXTRA_GROUP_ID);
            peerId = peerId == null ? "" : peerId;
            groupId = groupId == null ? "" : groupId;
            if (peerId.isEmpty() && groupId.isEmpty()) {
                return;
            }
            boolean video = intent.getBooleanExtra(PushNotifications.EXTRA_VIDEO, false);
            boolean callBack = ACTION_CALL_BACK.equals(intent.getAction());
            try {
                if (callBack) {
                    nativeOnNotificationCallBack(peerId, groupId, video);
                } else {
                    nativeOnNotificationMessage(peerId, groupId);
                }
            } catch (UnsatisfiedLinkError e) {
                // Rust core not running: queue + launch so the
                // callback / chat open happens on startup. The
                // group id and video flag ride in the queued
                // text field (base64 in the pending file).
                PushNotifications.queuePendingAction(
                        context, callBack ? "call_back" : "message", peerId,
                        groupId + "\n" + (video ? "1" : "0"));
                launchApp(context, "");
            }
            // No cancel here: Rust cancels the missed-call
            // notification when the action runs, and reposts
            // an action-less "unlock first" notice when the
            // PIN lock refuses it. Cancelling unconditionally
            // made a locked Call back / Message tap silently
            // erase the notification and do nothing.
            return;
        }
        if (ACTION_ACCEPT_CONTACT.equals(intent.getAction())
                || ACTION_DECLINE_CONTACT.equals(intent.getAction())) {
            String peerId = intent.getStringExtra(PushNotifications.EXTRA_PEER_ID);
            String convId =
                    intent.getStringExtra(PushNotifications.EXTRA_CONVERSATION_ID);
            peerId = peerId == null ? "" : peerId;
            convId = convId == null ? "" : convId;
            if (peerId.isEmpty() || convId.isEmpty()) {
                // Malformed action (no requester / conversation
                // to settle): Rust can never act on it, so take
                // the dead buttons out of the shade instead of
                // leaving a notification whose Accept / Decline
                // silently do nothing on every tap.
                if (!convId.isEmpty()) {
                    PushNotifications.cancelContactRequestNotification(
                            context, convId);
                }
                Log.w(TAG, "contact action without peer/conversation; dropped");
                return;
            }
            boolean accept = ACTION_ACCEPT_CONTACT.equals(intent.getAction());
            try {
                if (accept) {
                    nativeOnNotificationAcceptContact(peerId, convId);
                } else {
                    nativeOnNotificationDeclineContact(peerId, convId);
                }
            } catch (UnsatisfiedLinkError e) {
                // Rust core not running: queue + launch so the
                // decision lands on startup (the id field
                // carries the peer, text the conversation).
                PushNotifications.queuePendingAction(
                        context, accept ? "accept_contact" : "decline_contact",
                        peerId, convId);
                // Land on Contacts: if the PIN lock refuses
                // the replayed decision, the pending request
                // is right there after unlock instead of the
                // user hunting for where Accept lives.
                launchApp(context, "", true);
            }
            // No cancel here: Rust cancels on success and
            // reposts an action-less "unlock first" notice
            // when the PIN lock refuses the tap.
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
        launchApp(context, conversationId, false);
    }

    private static void launchApp(
            Context context, String conversationId, boolean openContacts) {
        try {
            Intent launch = context.getPackageManager()
                    .getLaunchIntentForPackage(context.getPackageName());
            if (launch != null) {
                if (conversationId != null && !conversationId.isEmpty()) {
                    launch.putExtra(PushNotifications.EXTRA_CONVERSATION_ID, conversationId);
                }
                if (openContacts) {
                    launch.putExtra(PushNotifications.EXTRA_OPEN_CONTACTS, true);
                }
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
