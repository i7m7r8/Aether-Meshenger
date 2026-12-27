package org.aether;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.telecom.CallAudioState;
import android.telecom.Connection;
import android.telecom.ConnectionRequest;
import android.telecom.ConnectionService;
import android.telecom.DisconnectCause;
import android.telecom.PhoneAccount;
import android.telecom.PhoneAccountHandle;
import android.telecom.TelecomManager;
import android.telecom.VideoProfile;
import android.util.Log;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Self-managed Telecom integration (slice12): the platform
 * subclass Android requires before it will treat a VoIP call
 * as a real call. Registering a {@code CAPABILITY_SELF_MANAGED}
 * {@link PhoneAccount} is what makes {@code MANAGE_OWN_CALLS}
 * real: the system then arbitrates with cellular/other VoIP
 * calls, routes call audio (earpiece / speaker / wired /
 * Bluetooth) through {@link CallAudioState}, and lets the
 * phoneCall foreground-service type promote without the
 * shortService fallback.
 *
 * <p>All decisions live in Rust
 * ({@code crates/aether-app/src/android.rs} slice12 section):
 * Rust computes the call snapshot (dialing / ringing / active
 * / hold / disconnected+cause) from the real call state
 * machine and calls {@link #sync}; this class only builds the
 * platform objects and forwards system callbacks (answer /
 * reject / disconnect / hold / audio-route) back to Rust via
 * {@link CallPlatform#emit}. It never invents call state: a
 * connection exists only while Rust says a call exists, and
 * every terminal snapshot disconnects it with the real cause.
 *
 * <p>Privacy disclosure: the connection address is an opaque
 * per-call id ({@code aether:<call-id>}), never the peer
 * fingerprint. The caller display name IS disclosed to the
 * Telecom framework (system call log / other call apps with
 * telecom access can see it) — it is the same contact label
 * already shown on the call screen and in notifications, and
 * PRESENTATION_ALLOWED is required for the system UI to show
 * who is calling. No peer id, fingerprint or message content
 * crosses into Telecom.
 */
public class AetherConnectionService extends ConnectionService {
    private static final String TAG = "aether-telecom";

    /** PhoneAccount id; stable so re-registration updates in place. */
    private static final String ACCOUNT_ID = "aether-self-managed";

    /** Extras keys carrying the Rust snapshot into connection creation. */
    static final String EXTRA_CALL_ID = "org.aether.TELECOM_CALL_ID";
    static final String EXTRA_LABEL = "org.aether.TELECOM_LABEL";
    static final String EXTRA_VIDEO = "org.aether.TELECOM_VIDEO";
    static final String EXTRA_INCOMING = "org.aether.TELECOM_INCOMING";

    // Snapshot state codes, mirroring android.rs TelecomCallState.
    static final int SNAP_NONE = 0;
    static final int SNAP_DIALING = 1;
    static final int SNAP_RINGING = 2;
    static final int SNAP_ACTIVE = 3;
    static final int SNAP_HOLD = 4;
    static final int SNAP_DISCONNECTED = 5;

    /**
     * Live connections by Rust call id. Mutated from the JNI
     * thread (sync/setAudioRoute) and Telecom binder threads
     * (onCreate*), so concurrent maps + atomic claims.
     */
    private static final Map<String, AetherConnection> CONNECTIONS =
            new ConcurrentHashMap<>();
    /** Snapshot waiting for its async connection creation, by call id. */
    private static final Map<String, Pending> PENDING = new ConcurrentHashMap<>();
    /**
     * Call ids disconnected while creation was in flight: a
     * late onCreate* for a tombstoned id is disconnected and
     * destroyed instead of orphaning a ringing connection.
     * Cleared when Rust syncs that id live again. Bounded to
     * the newest 32: call ids are per-call UUIDs that never
     * recur, so an unbounded tombstone set leaked one entry
     * per call for the process lifetime; a creation callback
     * delayed past 32 later calls is not a real case.
     */
    private static final int MAX_DISCONNECTED_IDS = 32;
    private static final Set<String> DISCONNECTED_IDS =
            java.util.Collections.synchronizedSet(
                    new java.util.LinkedHashSet<>());

    private static void tombstone(String callId) {
        synchronized (DISCONNECTED_IDS) {
            DISCONNECTED_IDS.remove(callId);
            DISCONNECTED_IDS.add(callId);
            while (DISCONNECTED_IDS.size() > MAX_DISCONNECTED_IDS) {
                java.util.Iterator<String> oldest =
                        DISCONNECTED_IDS.iterator();
                oldest.next();
                oldest.remove();
            }
        }
    }

    private static final class Pending {
        int state;
        int cause;
        boolean video;
        String label;
    }

    private static PhoneAccountHandle handle(Context context) {
        return new PhoneAccountHandle(
                new ComponentName(context, AetherConnectionService.class), ACCOUNT_ID);
    }

    /**
     * Register (or refresh) the self-managed phone account.
     * Idempotent; safe on every app start and before every call.
     * Returns false when Telecom is unavailable/refuses — the
     * call then continues on the foreground service alone,
     * exactly as before this integration existed.
     */
    // API 37 deprecates this existing path; keep it until the Core-Telecom migration is scoped.
    @SuppressWarnings("deprecation")
    public static boolean ensurePhoneAccount(Context context) {
        if (context == null) {
            return false;
        }
        try {
            TelecomManager telecom =
                    (TelecomManager) context.getSystemService(Context.TELECOM_SERVICE);
            if (telecom == null) {
                return false;
            }
            PhoneAccount account = PhoneAccount.builder(handle(context), "AetherMesh")
                    .setCapabilities(PhoneAccount.CAPABILITY_SELF_MANAGED)
                    .setShortDescription("AetherMesh peer-to-peer calls")
                    .addSupportedUriScheme("aether")
                    .build();
            telecom.registerPhoneAccount(account);
            return telecom.getPhoneAccount(handle(context)) != null;
        } catch (Exception e) {
            Log.w(TAG, "registering self-managed phone account failed", e);
            return false;
        }
    }

    /**
     * Apply one Rust call snapshot. Creates the connection via
     * Telecom ({@code placeCall} outgoing,
     * {@code addNewIncomingCall} incoming) the first time a
     * call id is seen, then drives the existing connection's
     * state. {@code SNAP_NONE} / {@code SNAP_DISCONNECTED}
     * disconnect with {@code cause} (a {@link DisconnectCause}
     * code computed in Rust) and destroy the connection.
     */
    public static boolean sync(Context context, String callId, String label,
            int state, int cause, boolean video, boolean incoming) {
        if (context == null || callId == null || callId.isEmpty()) {
            return false;
        }
        try {
            if (state == SNAP_NONE || state == SNAP_DISCONNECTED) {
                tombstone(callId);
                PENDING.remove(callId);
                AetherConnection connection = CONNECTIONS.remove(callId);
                if (connection != null) {
                    connection.setDisconnected(new DisconnectCause(
                            cause == 0 ? DisconnectCause.LOCAL : cause));
                    connection.destroy();
                }
                return true;
            }
            DISCONNECTED_IDS.remove(callId);
            AetherConnection connection = CONNECTIONS.get(callId);
            if (connection != null) {
                connection.applySnapshot(state, video, label);
                return true;
            }
            Pending pending = new Pending();
            pending.state = state;
            pending.cause = cause;
            pending.video = video;
            pending.label = label == null ? "" : label;
            boolean first = PENDING.putIfAbsent(callId, pending) == null;
            if (!first) {
                PENDING.put(callId, pending);
                // Creation already in flight; the pending
                // snapshot above is what onCreate* applies.
                return true;
            }
            if (!ensurePhoneAccount(context)) {
                PENDING.remove(callId);
                return false;
            }
            TelecomManager telecom =
                    (TelecomManager) context.getSystemService(Context.TELECOM_SERVICE);
            if (telecom == null) {
                PENDING.remove(callId);
                return false;
            }
            Bundle callExtras = new Bundle();
            callExtras.putString(EXTRA_CALL_ID, callId);
            callExtras.putString(EXTRA_LABEL, pending.label);
            callExtras.putBoolean(EXTRA_VIDEO, video);
            callExtras.putBoolean(EXTRA_INCOMING, incoming);
            if (incoming) {
                Bundle extras = new Bundle();
                extras.putBundle(TelecomManager.EXTRA_INCOMING_CALL_EXTRAS, callExtras);
                telecom.addNewIncomingCall(handle(context), extras);
            } else {
                Bundle extras = new Bundle();
                extras.putParcelable(
                        TelecomManager.EXTRA_PHONE_ACCOUNT_HANDLE, handle(context));
                extras.putBundle(TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS, callExtras);
                extras.putInt(TelecomManager.EXTRA_START_CALL_WITH_VIDEO_STATE,
                        video ? VideoProfile.STATE_BIDIRECTIONAL
                                : VideoProfile.STATE_AUDIO_ONLY);
                telecom.placeCall(Uri.fromParts("aether", callId, null), extras);
            }
            return true;
        } catch (Exception e) {
            // MANAGE_OWN_CALLS refused / OEM Telecom quirk: the
            // call itself must never fail because Telecom did.
            Log.w(TAG, "telecom sync failed for state " + state, e);
            PENDING.remove(callId);
            return false;
        }
    }

    /**
     * Ask Telecom to route the live call's audio
     * ({@link CallAudioState} ROUTE_* mask). This is the same
     * route the system call UI / Bluetooth headset buttons
     * drive, so the in-app speaker toggle and the system stay
     * in agreement instead of fighting over AudioManager.
     */
    // Connection.setAudioRoute is deprecated in favour of
    // setAudioRoute(CallEndpoint) on API 34+, but the mask
    // API is the only one covering minSdk 26..33; Telecom
    // still honours it on newer releases.
    @SuppressWarnings("deprecation")
    public static boolean setAudioRoute(String callId, int routeMask) {
        AetherConnection connection =
                callId == null ? null : CONNECTIONS.get(callId);
        if (connection == null) {
            return false;
        }
        try {
            connection.setAudioRoute(routeMask);
            return true;
        } catch (Exception e) {
            Log.w(TAG, "setAudioRoute failed", e);
            return false;
        }
    }

    /** Whether a Telecom connection currently exists for any call. */
    public static boolean hasConnection() {
        return !CONNECTIONS.isEmpty();
    }

    @Override
    public Connection onCreateOutgoingConnection(
            PhoneAccountHandle account, ConnectionRequest request) {
        return createConnection(request, false);
    }

    @Override
    public Connection onCreateIncomingConnection(
            PhoneAccountHandle account, ConnectionRequest request) {
        return createConnection(request, true);
    }

    @Override
    public void onCreateOutgoingConnectionFailed(
            PhoneAccountHandle account, ConnectionRequest request) {
        Log.w(TAG, "outgoing telecom connection creation failed");
        String callId = callIdFrom(request);
        PENDING.remove(callId);
        CallPlatform.emit("telecom-failed", callId);
    }

    @Override
    public void onCreateIncomingConnectionFailed(
            PhoneAccountHandle account, ConnectionRequest request) {
        Log.w(TAG, "incoming telecom connection creation failed");
        String callId = callIdFrom(request);
        PENDING.remove(callId);
        CallPlatform.emit("telecom-failed", callId);
    }

    private static Bundle callExtras(ConnectionRequest request) {
        Bundle extras = request == null ? null : request.getExtras();
        if (extras == null) {
            return new Bundle();
        }
        Bundle nested = extras.getBundle(TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS);
        if (nested == null) {
            nested = extras.getBundle(TelecomManager.EXTRA_INCOMING_CALL_EXTRAS);
        }
        return nested == null ? extras : nested;
    }

    private static String callIdFrom(ConnectionRequest request) {
        String callId = callExtras(request).getString(EXTRA_CALL_ID);
        return callId == null ? "" : callId;
    }

    private Connection createConnection(ConnectionRequest request, boolean incoming) {
        Bundle extras = callExtras(request);
        String callId = extras.getString(EXTRA_CALL_ID);
        if (callId == null || callId.isEmpty()) {
            // Not a call Rust asked for (stale system replay):
            // hand back a disconnected connection rather than
            // a phantom live one.
            Connection refused = new Connection() {};
            refused.setDisconnected(new DisconnectCause(DisconnectCause.ERROR));
            refused.destroy();
            return refused;
        }
        Pending pending = PENDING.remove(callId);
        if (DISCONNECTED_IDS.remove(callId)) {
            // Disconnected while creation was in flight.
            Connection refused = new Connection() {};
            refused.setDisconnected(new DisconnectCause(DisconnectCause.LOCAL));
            refused.destroy();
            return refused;
        }
        String label = extras.getString(EXTRA_LABEL);
        boolean video = extras.getBoolean(EXTRA_VIDEO, false);
        if (pending != null) {
            label = pending.label;
            video = pending.video;
        }
        AetherConnection connection = new AetherConnection(callId, getApplicationContext());
        connection.setAddress(
                Uri.fromParts("aether", callId, null), TelecomManager.PRESENTATION_ALLOWED);
        connection.setCallerDisplayName(
                label == null ? "" : label, TelecomManager.PRESENTATION_ALLOWED);
        connection.setConnectionCapabilities(
                Connection.CAPABILITY_MUTE
                        | Connection.CAPABILITY_HOLD
                        | Connection.CAPABILITY_SUPPORT_HOLD);
        connection.setAudioModeIsVoip(true);
        connection.setVideoState(video
                ? VideoProfile.STATE_BIDIRECTIONAL : VideoProfile.STATE_AUDIO_ONLY);
        AetherConnection previous = CONNECTIONS.put(callId, connection);
        if (previous != null && previous != connection) {
            // Duplicate creation for one call: destroy the
            // superseded connection instead of leaking it.
            try {
                previous.setDisconnected(
                        new DisconnectCause(DisconnectCause.LOCAL));
                previous.destroy();
            } catch (Exception e) {
                Log.w(TAG, "destroying duplicate connection failed", e);
            }
        }
        int state = pending == null
                ? (incoming ? SNAP_RINGING : SNAP_DIALING) : pending.state;
        connection.applySnapshot(state, video, label);
        return connection;
    }

    /**
     * One Telecom connection for one Rust call. System actions
     * forward to Rust; Rust owns the real call and answers with
     * the next snapshot (which is what actually moves this
     * connection's state), so a refused answer/hold can never
     * leave Telecom showing a state the call is not in.
     */
    static final class AetherConnection extends Connection {
        private final String callId;
        private final Context appContext;
        private volatile String callerLabel = "";
        private volatile boolean videoCall;

        AetherConnection(String callId, Context appContext) {
            this.callId = callId;
            this.appContext = appContext;
        }

        void applySnapshot(int state, boolean video, String label) {
            if (label != null && !label.isEmpty()) {
                callerLabel = label;
                setCallerDisplayName(label, TelecomManager.PRESENTATION_ALLOWED);
            }
            videoCall = video;
            setVideoState(video
                    ? VideoProfile.STATE_BIDIRECTIONAL : VideoProfile.STATE_AUDIO_ONLY);
            switch (state) {
                case SNAP_DIALING:
                    setDialing();
                    break;
                case SNAP_RINGING:
                    setRinging();
                    break;
                case SNAP_ACTIVE:
                    setActive();
                    break;
                case SNAP_HOLD:
                    setOnHold();
                    break;
                default:
                    break;
            }
        }

        @Override
        public void onAnswer() {
            CallPlatform.emit("answer", callId);
        }

        @Override
        public void onAnswer(int videoState) {
            CallPlatform.emit("answer", callId);
        }

        @Override
        public void onReject() {
            CallPlatform.emit("decline", callId);
        }

        @Override
        public void onDisconnect() {
            CallPlatform.emit("hangup", callId);
        }

        @Override
        public void onAbort() {
            CallPlatform.emit("hangup", callId);
        }

        @Override
        public void onHold() {
            CallPlatform.emit("hold", callId);
        }

        @Override
        public void onUnhold() {
            CallPlatform.emit("unhold", callId);
        }

        // CallAudioState.getRoute deprecated API 34+ for
        // CallEndpoint; mask form covers minSdk 26..33.
        @SuppressWarnings("deprecation")
        @Override
        public void onCallAudioStateChanged(CallAudioState state) {
            if (state == null) {
                return;
            }
            // Route mask + mute, e.g. "8:0" (speaker, unmuted).
            // Rust mirrors this into the call UI instead of
            // re-routing, so system/BT route changes show up
            // in-app instead of being fought.
            CallPlatform.emit("audio-route",
                    state.getRoute() + ":" + (state.isMuted() ? "1" : "0"));
        }

        @Override
        public void onShowIncomingCallUi() {
            // Self-managed: Android asks us for the incoming UI
            // when a call rings in the background. Open the
            // dedicated full-screen ringing surface directly
            // (over the keyguard, screen on). The notification
            // full-screen intent needs the Android 14+ grant;
            // this callback is the system call path and works
            // without it, so a ringing call is never ringtone
            // only.
            try {
                Context context = appContext;
                if (context == null) {
                    return;
                }
                Intent ui = new Intent(context, IncomingCallActivity.class);
                ui.putExtra(AetherConnectionService.EXTRA_CALL_ID, callId);
                ui.putExtra(PushNotifications.EXTRA_CALL_TITLE, callerLabel);
                ui.putExtra(PushNotifications.EXTRA_CALL_BODY,
                        videoCall ? "Incoming video call" : "Incoming audio call");
                ui.putExtra(PushNotifications.EXTRA_VIDEO, videoCall);
                ui.putExtra(PushNotifications.EXTRA_CALL_ALLOW_ACTIONS, true);
                ui.setData(Uri.parse("aether://incoming-call/telecom/"
                        + Uri.encode(callId)));
                ui.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                        | Intent.FLAG_ACTIVITY_SINGLE_TOP
                        | Intent.FLAG_ACTIVITY_CLEAR_TOP);
                context.startActivity(ui);
            } catch (Exception e) {
                Log.w(TAG, "showing incoming call UI failed", e);
            }
        }
    }
}
