package org.aether;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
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
                nativeOnNewEndpoint(token, endpoint, id);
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
                nativeOnMessage(token, bytes, id);
                break;
            }
            case ACTION_REGISTRATION_FAILED: {
                String reason = intent.getStringExtra(PushConnector.EXTRA_REASON);
                nativeOnRegistrationFailed(token, reason);
                break;
            }
            case ACTION_UNREGISTERED: {
                nativeOnUnregistered(token);
                break;
            }
            case ACTION_TEMP_UNAVAILABLE: {
                String useDistributor =
                        intent.getStringExtra(PushConnector.EXTRA_USE_DISTRIBUTOR);
                nativeOnTempUnavailable(token, useDistributor);
                break;
            }
            default:
                Log.w(TAG, "UnifiedPush unknown action ignored: " + action);
                break;
        }
    }
}
