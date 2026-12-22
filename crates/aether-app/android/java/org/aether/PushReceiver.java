package org.aether;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.util.Log;

/**
 * UnifiedPush messaging broadcast receiver (spec AND_3.1.0).
 *
 * <p>Declared in {@code android/AndroidManifest.xml} with
 * {@code android:exported="true"} and intent filters for the five
 * connector actions, so the distributor can deliver to this app even
 * when its process is not running — that is the whole point of push:
 * a manifest receiver wakes the process, a dynamically registered one
 * would not.
 *
 * <p>Every broadcast is checked against the stored connection token
 * (spec: a connector ignores any request whose token it does not
 * know). Verified events are forwarded to Rust through the native
 * methods below, registered from {@code crates/aether-app/src/push.rs}
 * ({@code register_push_natives}, same pattern as the screen-capture
 * {@code onFrame} native). The native side owns the state machine:
 * it stores the endpoint, triggers the P2P fetch on a wake ping, and
 * sends the node a republish request.
 *
 * <p>ACKs for broadcasts that carry an {@code id} extra are sent
 * from here, immediately, through {@link PushConnector#sendAck} —
 * the distributor may drop the endpoint if the ACK takes more than
 * 30 s, so the ACK never waits for Rust.
 */
public class PushReceiver extends BroadcastReceiver {
    private static final String TAG = "aether-push";

    public static final String ACTION_NEW_ENDPOINT =
            "org.unifiedpush.android.connector.NEW_ENDPOINT";
    public static final String ACTION_REGISTRATION_FAILED =
            "org.unifiedpush.android.connector.REGISTRATION_FAILED";
    public static final String ACTION_MESSAGE =
            "org.unifiedpush.android.connector.MESSAGE";
    public static final String ACTION_UNREGISTERED =
            "org.unifiedpush.android.connector.UNREGISTERED";
    public static final String ACTION_TEMP_UNAVAILABLE =
            "org.unifiedpush.android.connector.TEMP_UNAVAILABLE";

    /**
     * Call wake ping prefix, kept in sync with
     * {@code WakePing.CALL_PREFIX} in
     * {@code crates/aether-push/src/unifiedpush.rs}. Checked
     * here, without loading the native library, so a
     * frozen/killed callee can be raised before Rust runs.
     */
    static final String CALL_WAKE_PREFIX = "aether-call-wake-v1:";
    /**
     * First-contact / transfer wake prefixes (slice10),
     * kept in sync with {@code WakePing.FIRST_CONTACT_PREFIX}
     * / {@code TRANSFER_PREFIX}. A killed app must be raised
     * for these too or the queued ping only replays on the
     * next manual open and the deposit/transfer stalls.
     */
    static final String FIRST_CONTACT_WAKE_PREFIX = "aether-fc-wake-v1:";
    static final String TRANSFER_WAKE_PREFIX = "aether-transfer-wake-v1:";
    /**
     * Message wake prefix, kept in sync with
     * {@code WakePing.PREFIX}. A cold process (natives not
     * registered) can only queue this ping, so without a
     * raise nothing fetches until the next manual open —
     * the same stall the fetch wake already fixes. Under
     * opaque wake-kind mode every kind collapses to this
     * prefix, so this raise is also what fetches those.
     */
    static final String MESSAGE_WAKE_PREFIX = "aether-wake-v1:";

    private static final String WAKE_PREFS = "aether-wake";
    private static final String PREF_LAST_CALL_WAKE = "last_call_wake_millis";
    private static final String PREF_LAST_FETCH_WAKE = "last_fetch_wake_millis";
    private static final String PREF_LAST_MESSAGE_WAKE = "last_message_wake_millis";
    /** Fetch raises are cheaper to forge-flood: 1/minute. */
    private static final long FETCH_WAKE_MIN_INTERVAL_MILLIS = 60_000L;
    /**
     * Message raises: 1/minute, in a bucket of their own so a
     * message-ping flood can never consume the call or fetch
     * raise (and a fetch flood cannot starve message fetch).
     */
    private static final long MESSAGE_WAKE_MIN_INTERVAL_MILLIS = 60_000L;
    /** One app-raise per ring burst; forged pings stay cheap. */
    private static final long CALL_WAKE_MIN_INTERVAL_MILLIS = 15_000L;

    private static native void nativeOnNewEndpoint(
            String token, String endpoint, String id);
    private static native void nativeOnMessage(
            String token, byte[] bytes, String id);
    private static native void nativeOnRegistrationFailed(
            String token, String reason);
    private static native void nativeOnUnregistered(String token);
    private static native void nativeOnTempUnavailable(
            String token, String useDistributor);

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || intent.getAction() == null) {
            return;
        }
        String action = intent.getAction();
        String token = intent.getStringExtra(PushConnector.EXTRA_TOKEN);
        String storedToken = PushConnector.storedToken(context);
        if (token == null || storedToken == null || !token.equals(storedToken)) {
            // Unknown token: ignore, per spec. This also drops
            // broadcasts that arrive before any registration.
            Log.w(TAG, "UnifiedPush broadcast with unknown token ignored: " + action);
            return;
        }
        String id = intent.getStringExtra(PushConnector.EXTRA_ID);
        switch (action) {
            case ACTION_NEW_ENDPOINT: {
                String endpoint = intent.getStringExtra(PushConnector.EXTRA_ENDPOINT);
                if (endpoint == null) {
                    return;
                }
                if (id != null) {
                    PushConnector.sendAck(context, token, id);
                }
                try {
                    nativeOnNewEndpoint(token, endpoint, id);
                } catch (UnsatisfiedLinkError e) {
                    // Cold process: Rust natives not registered yet.
                    // Queue for replay at next start instead of
                    // crashing (the ACK above already went out).
                    PushNotifications.queuePendingAction(
                            context, "push_endpoint", token, endpoint);
                }
                break;
            }
            case ACTION_MESSAGE: {
                byte[] bytes = intent.getByteArrayExtra(PushConnector.EXTRA_BYTES_MESSAGE);
                if (bytes == null) {
                    // Pre-3.0 distributors send the message as a
                    // String extra; accept it too.
                    String text = intent.getStringExtra(PushConnector.EXTRA_MESSAGE);
                    if (text == null) {
                        return;
                    }
                    bytes = text.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                }
                if (id != null) {
                    PushConnector.sendAck(context, token, id);
                }
                boolean callWake = isCallWake(bytes);
                boolean fetchWake = !callWake && isFetchWake(bytes);
                boolean messageWake = !callWake && !fetchWake && isMessageWake(bytes);
                boolean deliveredToRust = false;
                try {
                    nativeOnMessage(token, bytes, id);
                    deliveredToRust = true;
                } catch (UnsatisfiedLinkError e) {
                    PushNotifications.queuePendingAction(context, "push_message", token,
                            android.util.Base64.encodeToString(
                                    bytes, android.util.Base64.NO_WRAP));
                }
                if (callWake) {
                    // Frozen/killed callee: the queued ping alone
                    // never rings — nothing starts the app/node.
                    // Raise it now (foreground hold + activity
                    // launch); Rust replays the ping, polls the
                    // DHT mailbox for the deposited offer and
                    // rings only after verification. Also runs
                    // when the process was alive, so it cannot
                    // refreeze mid-fetch.
                    if (!raiseForCallWake(context) && !deliveredToRust) {
                        // Cold + no raise (rate-limited, or
                        // the FGS start was refused): never
                        // silent — generic notification, tap
                        // replays the queued ping (as GMS).
                        GmsPushReceiver.postGenericNotification(context);
                    }
                } else if (fetchWake) {
                    // slice10 completion: killed-app
                    // first-contact / transfer wake: raise
                    // (generic notice, no ring) so Rust
                    // replays the ping and fetches now.
                    // Separate rate limit: a fetch-wake flood
                    // can never consume the call raise.
                    if (!raiseForFetchWake(context) && !deliveredToRust) {
                        GmsPushReceiver.postGenericNotification(context);
                    }
                } else if (messageWake && !deliveredToRust) {
                    // Cold message wake: the ping is queued
                    // but no Rust/node is running to replay
                    // it, so raise like a fetch wake (generic
                    // notice, no ring) and the message is
                    // fetched now instead of on next manual
                    // open. Warm process: Rust already took
                    // the ping and fetches itself, so no
                    // activity yank for every message.
                    // Separate 60 s bucket (see above).
                    if (!raiseForMessageWake(context)) {
                        GmsPushReceiver.postGenericNotification(context);
                    }
                }
                break;
            }
            case ACTION_REGISTRATION_FAILED: {
                String reason = intent.getStringExtra(PushConnector.EXTRA_REASON);
                try {
                    nativeOnRegistrationFailed(token, reason);
                } catch (UnsatisfiedLinkError e) {
                    PushNotifications.queuePendingAction(
                            context, "push_failed", token, reason == null ? "" : reason);
                }
                break;
            }
            case ACTION_UNREGISTERED: {
                try {
                    nativeOnUnregistered(token);
                } catch (UnsatisfiedLinkError e) {
                    PushNotifications.queuePendingAction(
                            context, "push_unregistered", token, "");
                }
                break;
            }
            case ACTION_TEMP_UNAVAILABLE: {
                String useDistributor =
                        intent.getStringExtra(PushConnector.EXTRA_USE_DISTRIBUTOR);
                try {
                    nativeOnTempUnavailable(token, useDistributor);
                } catch (UnsatisfiedLinkError e) {
                    PushNotifications.queuePendingAction(context, "push_temp", token,
                            useDistributor == null ? "" : useDistributor);
                }
                break;
            }
            default:
                Log.w(TAG, "UnifiedPush unknown action ignored: " + action);
                break;
        }
    }

    /**
     * True for a well-formed call wake ping:
     * {@code aether-call-wake-v1:<64 hex>}. Malformed bytes
     * (spam POSTs to the endpoint) never raise the app.
     */
    static boolean isCallWake(byte[] bytes) {
        return isWakeWithPrefix(bytes, CALL_WAKE_PREFIX);
    }

    /** True for a well-formed first-contact/transfer ping. */
    static boolean isFetchWake(byte[] bytes) {
        return isWakeWithPrefix(bytes, FIRST_CONTACT_WAKE_PREFIX)
                || isWakeWithPrefix(bytes, TRANSFER_WAKE_PREFIX);
    }

    /** True for a well-formed message wake ping. */
    static boolean isMessageWake(byte[] bytes) {
        return isWakeWithPrefix(bytes, MESSAGE_WAKE_PREFIX);
    }

    private static boolean isWakeWithPrefix(byte[] bytes, String prefix) {
        if (bytes == null || bytes.length != prefix.length() + 64) {
            return false;
        }
        String text = new String(bytes, java.nio.charset.StandardCharsets.US_ASCII);
        if (!text.startsWith(prefix)) {
            return false;
        }
        for (int i = prefix.length(); i < text.length(); i++) {
            char c = text.charAt(i);
            boolean hex = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    /**
     * Start {@link WakeService}, rate-limited across process
     * deaths (the timestamp is persisted): offer retransmits
     * re-ping every ~15 s and one raise covers the ring, while
     * a forged-ping flood can raise the app at most once per
     * interval and never rings anything by itself.
     */
    private static boolean raiseForCallWake(Context context) {
        return raiseRateLimited(context, PREF_LAST_CALL_WAKE,
                CALL_WAKE_MIN_INTERVAL_MILLIS, true);
    }

    /** Raise for a fetch wake, rate-limited separately. */
    private static boolean raiseForFetchWake(Context context) {
        return raiseRateLimited(context, PREF_LAST_FETCH_WAKE,
                FETCH_WAKE_MIN_INTERVAL_MILLIS, false);
    }

    /** Raise for a cold message wake, rate-limited separately. */
    private static boolean raiseForMessageWake(Context context) {
        return raiseRateLimited(context, PREF_LAST_MESSAGE_WAKE,
                MESSAGE_WAKE_MIN_INTERVAL_MILLIS, false);
    }

    /**
     * One raise per {@code minIntervalMillis} per bucket
     * ({@code prefKey}), persisted across process deaths;
     * true when {@link WakeService} was started. Each wake
     * kind has its own bucket, so a flood of one kind can
     * never consume another kind's raise.
     */
    private static boolean raiseRateLimited(Context context, String prefKey,
            long minIntervalMillis, boolean callWake) {
        long now = System.currentTimeMillis();
        SharedPreferences prefs =
                context.getSharedPreferences(WAKE_PREFS, Context.MODE_PRIVATE);
        long last = prefs.getLong(prefKey, 0L);
        if (now - last < minIntervalMillis) {
            return false;
        }
        // Stamp only on an accepted start (see
        // GmsPushReceiver): a refused FGS start must not
        // consume the interval and suppress the next raise.
        if (!WakeService.start(context, callWake)) {
            return false;
        }
        prefs.edit().putLong(prefKey, now).apply();
        return true;
    }
}
