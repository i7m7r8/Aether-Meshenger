package org.aether;

import android.content.Context;
import android.media.AudioAttributes;
import android.media.AudioDeviceCallback;
import android.media.AudioDeviceInfo;
import android.media.AudioFocusRequest;
import android.media.AudioManager;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import java.util.concurrent.Executor;

/**
 * Call audio focus + audio-route change watching, as one
 * self-contained unit (extra sub-slice C). Written from the
 * Android platform API contract only; no third-party code.
 *
 * <p>Why this exists next to {@code CallPlatform}: slice12's
 * focus handling there is fire-and-forget — a delayed focus
 * grant is reported as a plain refusal and then arrives
 * unowned, a permanently lost focus still counts as "held"
 * (the stale request object short-circuits re-requests),
 * ringtone and call focus can both be held after answering,
 * and the device callback can never be unregistered (its
 * registered flag is set before registration, so one throw
 * disables route watching for the process lifetime). This
 * class is the corrected state machine slice12/coordinator
 * should delegate to; see
 * {@code docs/audit/telecom-pip-integration.md} for the exact
 * wiring. Do NOT run both focus owners at once: two
 * {@link AudioFocusRequest}s from one app fight, and the
 * loser's listener reports losses nobody acted on.
 *
 * <p>Policy stays with the caller (Rust, via CallPlatform's
 * event bridge): this class only requests/abandons focus,
 * tracks duck/transient/permanent-loss state honestly, and
 * reports route changes. It never hangs up, mutes, or
 * changes volume itself — {@link Listener#onDuckChanged} is
 * the signal for the caller to lower/restore peer or ringtone
 * volume.
 *
 * <p>API levels: the app's minSdk is 26, so
 * {@link AudioFocusRequest} (API 26) and
 * {@link AudioDeviceCallback} (API 23) are always present;
 * the guards below still keep every post-minSdk call behind
 * its level check (communication-device listener is API 31),
 * and a legacy pre-26 focus path is kept so the class stays
 * correct if minSdk ever drops. API-26+/31+ types are only
 * touched inside the {@code Modern*} holders / guarded
 * branches, never in this class's own field or method
 * signatures (requests/callbacks are stored as
 * {@link Object}).
 *
 * <p>Threading: all public entry points are safe from any
 * thread. Listener callbacks run on the main looper (focus
 * and device callbacks are registered with a main-looper
 * handler/executor) and are invoked outside the internal
 * lock, so a listener may call back into this class.
 * Listeners are held statically: pass a bridge that does not
 * capture an Activity (e.g. one forwarding to
 * {@code CallPlatform.emit}), or unregister symmetrically.
 */
public final class CallAudioFocus {
    private static final String TAG = "aether-call-focus";

    /** Focus kind: live call ({@code AUDIOFOCUS_GAIN}). */
    public static final int KIND_CALL = 1;
    /** Focus kind: ringing ({@code GAIN_TRANSIENT_MAY_DUCK}). */
    public static final int KIND_RINGTONE = 2;

    // Request results mirror AudioManager.AUDIOFOCUS_REQUEST_*.
    public static final int RESULT_REFUSED = 0;
    public static final int RESULT_GRANTED = 1;
    /** Granted later via {@link Listener} AUDIOFOCUS_GAIN. */
    public static final int RESULT_DELAYED = 2;

    // Per-kind focus state, see focusState(int).
    public static final int STATE_NONE = 0;
    public static final int STATE_PENDING = 1;
    public static final int STATE_GRANTED = 2;
    public static final int STATE_DUCKED = 3;
    public static final int STATE_TRANSIENT_LOSS = 4;

    /** Focus events; {@code change} is an AUDIOFOCUS_* value. */
    public interface Listener {
        void onFocusChange(int kind, int change);

        /** True: lower volume now. False: restore it. */
        void onDuckChanged(int kind, boolean ducked);
    }

    /** Audio-route (device set / selected device) events. */
    public interface RouteListener {
        /**
         * Sink devices were added/removed; {@code deviceTypes}
         * holds their {@code AudioDeviceInfo.TYPE_*} values.
         * Re-read the route list; do not trust a cached one.
         */
        void onRoutesChanged(boolean added, int[] deviceTypes);

        /**
         * API 31+: the system's selected communication device
         * changed ({@code TYPE_*}, or -1 for none). This is
         * the authoritative "route actually switched" signal;
         * below API 31 only {@link #onRoutesChanged} fires.
         */
        void onCommunicationDeviceChanged(int deviceType);
    }

    private static final Object LOCK = new Object();

    // Guarded by LOCK. Request objects are AudioFocusRequest
    // on API 26+, null on the legacy path (listener identity
    // is the handle there).
    private static Object callRequest;
    private static Object ringtoneRequest;
    private static int callState = STATE_NONE;
    private static int ringtoneState = STATE_NONE;
    private static Listener listener;
    // Per-kind request generation: each new request (and each
    // abandon) bumps it, and the platform listener captures
    // its generation. A stale callback from a superseded
    // request is dropped instead of ducking/restoring the
    // wrong call.
    private static int callGeneration;
    private static int ringtoneGeneration;
    private static AudioManager.OnAudioFocusChangeListener callChangeListener;
    private static AudioManager.OnAudioFocusChangeListener ringtoneChangeListener;

    private static Object deviceCallback;
    private static Object communicationListener;
    private static RouteListener routeListener;
    /** Last manager seen; lets a permanent-loss callback
     *  release its request even if route watching is off. */
    private static AudioManager lastAudioManager;

    private CallAudioFocus() {}

    private static AudioManager audioManager(Context context) {
        if (context == null) {
            return null;
        }
        // Application context: never pin an Activity through
        // the statically held manager/callbacks below.
        Context app = context.getApplicationContext();
        return (AudioManager) (app == null ? context : app)
                .getSystemService(Context.AUDIO_SERVICE);
    }

    private static Handler mainHandler() {
        return new Handler(Looper.getMainLooper());
    }

    // ------------------------------------------------------------------
    // Focus request / abandon
    // ------------------------------------------------------------------

    /**
     * Request live-call focus: {@code AUDIOFOCUS_GAIN},
     * voice-communication/speech attributes, delayed gain
     * accepted (a cellular call ending a second later should
     * hand focus over, not fail the answer). Answering while
     * ringtone focus is held abandons the ringtone request
     * first, so the app never holds both. Idempotent while
     * granted/ducked/transiently lost; re-requests for real
     * after a permanent loss.
     *
     * @return {@link #RESULT_GRANTED}, {@link #RESULT_DELAYED}
     *         (grant arrives as AUDIOFOCUS_GAIN), or
     *         {@link #RESULT_REFUSED}
     */
    public static int requestCallAudioFocus(Context context, Listener focusListener) {
        return requestFocus(context, KIND_CALL, focusListener);
    }

    /**
     * Request ringing focus: transient + may-duck, ringtone
     * attributes, so music ducks instead of pausing and focus
     * returns the moment ringing stops. Delayed gain is NOT
     * accepted — a ringtone that starts after the caller gave
     * up is worse than a silent ring — so a delayed verdict
     * is abandoned and reported as refused. Refused outright
     * while call focus is held (call-waiting must not steal
     * focus from the live call; the caller decides policy).
     */
    public static int requestRingtoneAudioFocus(Context context, Listener focusListener) {
        return requestFocus(context, KIND_RINGTONE, focusListener);
    }

    private static int requestFocus(Context context, int kind, Listener focusListener) {
        AudioManager audio = audioManager(context);
        if (audio == null) {
            return RESULT_REFUSED;
        }
        synchronized (LOCK) {
            lastAudioManager = audio;
            if (focusListener != null) {
                listener = focusListener;
            }
            int state = stateLocked(kind);
            if (state == STATE_GRANTED || state == STATE_DUCKED) {
                return RESULT_GRANTED;
            }
            if (state == STATE_TRANSIENT_LOSS) {
                // Held but not currently granted: focus
                // returns via GAIN. Reporting GRANTED would
                // lie to the caller about audibility.
                return RESULT_DELAYED;
            }
            if (state == STATE_PENDING) {
                return RESULT_DELAYED;
            }
            if (kind == KIND_RINGTONE && callState != STATE_NONE) {
                Log.w(TAG, "ringtone focus refused: call focus held");
                return RESULT_REFUSED;
            }
            if (kind == KIND_CALL && ringtoneState != STATE_NONE) {
                // Exclusivity abandon: if the ringtone was
                // ducked, its duck-restore must still fire or
                // the ringer volume stays ducked forever.
                boolean ringtoneDucked = ringtoneState == STATE_DUCKED;
                Listener duckTarget = listener;
                abandonLocked(audio, KIND_RINGTONE);
                if (ringtoneDucked && duckTarget != null) {
                    // Posted, not inline: still under LOCK.
                    mainHandler().post(
                            () -> notifyDuck(duckTarget, KIND_RINGTONE, false));
                }
            }
            try {
                int result;
                Object request = null;
                AudioManager.OnAudioFocusChangeListener changeListener =
                        newChangeListenerLocked(kind);
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    request = ModernFocus.build(kind, changeListener);
                    result = audio.requestAudioFocus((AudioFocusRequest) request);
                } else {
                    result = requestLegacy(audio, kind, changeListener);
                }
                if (result == AudioManager.AUDIOFOCUS_REQUEST_GRANTED) {
                    setRequestLocked(kind, request);
                    setStateLocked(kind, STATE_GRANTED);
                    return RESULT_GRANTED;
                }
                if (result == AudioManager.AUDIOFOCUS_REQUEST_DELAYED
                        && kind == KIND_CALL) {
                    setRequestLocked(kind, request);
                    setStateLocked(kind, STATE_PENDING);
                    return RESULT_DELAYED;
                }
                if (result == AudioManager.AUDIOFOCUS_REQUEST_DELAYED) {
                    // Ringtone delayed gain: release it now so a
                    // late grant cannot duck music after ringing
                    // already stopped.
                    abandonRequestObject(audio, kind, request);
                }
                Log.w(TAG, "audio focus refused kind=" + kind + " result=" + result);
                return RESULT_REFUSED;
            } catch (Exception e) {
                Log.w(TAG, "requesting audio focus failed kind=" + kind, e);
                setRequestLocked(kind, null);
                setStateLocked(kind, STATE_NONE);
                return RESULT_REFUSED;
            }
        }
    }

    /** Abandon call focus (call ended / audio mode restored). */
    public static void abandonCallAudioFocus(Context context) {
        abandonFocus(context, KIND_CALL);
    }

    /** Abandon ringtone focus (ringing stopped, any reason). */
    public static void abandonRingtoneAudioFocus(Context context) {
        abandonFocus(context, KIND_RINGTONE);
    }

    /** Abandon both kinds; safe to call unconditionally. */
    public static void abandonAllAudioFocus(Context context) {
        abandonFocus(context, KIND_CALL);
        abandonFocus(context, KIND_RINGTONE);
    }

    private static void abandonFocus(Context context, int kind) {
        AudioManager audio = audioManager(context);
        if (audio == null) {
            // Null context must not leak the held request.
            synchronized (LOCK) {
                audio = lastAudioManager;
            }
        }
        Listener toNotify;
        boolean wasDucked;
        synchronized (LOCK) {
            if (audio != null) {
                lastAudioManager = audio;
            }
            wasDucked = stateLocked(kind) == STATE_DUCKED;
            abandonLocked(audio, kind);
            toNotify = listener;
        }
        if (wasDucked && toNotify != null) {
            notifyDuck(toNotify, kind, false);
        }
    }

    /** Caller holds LOCK. */
    private static void abandonLocked(AudioManager audio, int kind) {
        bumpGenerationLocked(kind);
        Object request = kind == KIND_CALL ? callRequest : ringtoneRequest;
        if (audio != null && stateLocked(kind) != STATE_NONE) {
            abandonRequestObject(audio, kind, request);
        }
        setRequestLocked(kind, null);
        setStateLocked(kind, STATE_NONE);
    }

    private static void abandonRequestObject(AudioManager audio, int kind, Object request) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && request != null) {
                audio.abandonAudioFocusRequest((AudioFocusRequest) request);
            } else if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
                abandonLegacy(audio, kind);
            }
        } catch (Exception e) {
            Log.w(TAG, "abandoning audio focus failed kind=" + kind, e);
        }
    }

    // ------------------------------------------------------------------
    // Focus state queries
    // ------------------------------------------------------------------

    /** One of the {@code STATE_*} values for {@code kind}. */
    public static int focusState(int kind) {
        synchronized (LOCK) {
            return stateLocked(kind);
        }
    }

    /** Call focus is held (granted, ducked, or transiently lost). */
    public static boolean hasCallAudioFocus() {
        int state = focusState(KIND_CALL);
        return state == STATE_GRANTED || state == STATE_DUCKED
                || state == STATE_TRANSIENT_LOSS;
    }

    /** The caller should currently be ducking {@code kind}. */
    public static boolean isDucked(int kind) {
        return focusState(kind) == STATE_DUCKED;
    }

    private static int stateLocked(int kind) {
        return kind == KIND_CALL ? callState : ringtoneState;
    }

    private static void setStateLocked(int kind, int state) {
        if (kind == KIND_CALL) {
            callState = state;
        } else {
            ringtoneState = state;
        }
    }

    private static void setRequestLocked(int kind, Object request) {
        if (kind == KIND_CALL) {
            callRequest = request;
        } else {
            ringtoneRequest = request;
        }
    }

    // ------------------------------------------------------------------
    // Focus change handling
    // ------------------------------------------------------------------

    /** Caller holds LOCK. Fresh listener per request. */
    private static AudioManager.OnAudioFocusChangeListener newChangeListenerLocked(
            int kind) {
        int generation = bumpGenerationLocked(kind);
        AudioManager.OnAudioFocusChangeListener changeListener =
                change -> onFocusChange(kind, generation, change);
        if (kind == KIND_CALL) {
            callChangeListener = changeListener;
        } else {
            ringtoneChangeListener = changeListener;
        }
        return changeListener;
    }

    private static int bumpGenerationLocked(int kind) {
        return kind == KIND_CALL ? ++callGeneration : ++ringtoneGeneration;
    }

    private static int generationLocked(int kind) {
        return kind == KIND_CALL ? callGeneration : ringtoneGeneration;
    }

    private static void onFocusChange(int kind, int generation, int change) {
        Listener toNotify;
        boolean duckChanged = false;
        boolean ducked = false;
        synchronized (LOCK) {
            if (generation != generationLocked(kind)) {
                // Stale callback from a superseded/abandoned
                // request: never act on the current call.
                return;
            }
            int state = stateLocked(kind);
            if (state == STATE_NONE) {
                return;
            }
            switch (change) {
                case AudioManager.AUDIOFOCUS_GAIN:
                    duckChanged = state == STATE_DUCKED;
                    ducked = false;
                    setStateLocked(kind, STATE_GRANTED);
                    break;
                case AudioManager.AUDIOFOCUS_LOSS_TRANSIENT_CAN_DUCK:
                    duckChanged = state != STATE_DUCKED;
                    ducked = true;
                    setStateLocked(kind, STATE_DUCKED);
                    break;
                case AudioManager.AUDIOFOCUS_LOSS_TRANSIENT:
                    duckChanged = state == STATE_DUCKED;
                    ducked = false;
                    setStateLocked(kind, STATE_TRANSIENT_LOSS);
                    break;
                case AudioManager.AUDIOFOCUS_LOSS:
                    duckChanged = state == STATE_DUCKED;
                    ducked = false;
                    Object request = kind == KIND_CALL ? callRequest : ringtoneRequest;
                    bumpGenerationLocked(kind);
                    setRequestLocked(kind, null);
                    setStateLocked(kind, STATE_NONE);
                    if (lastAudioManager != null) {
                        abandonRequestObject(lastAudioManager, kind, request);
                    }
                    break;
                default:
                    break;
            }
            toNotify = listener;
        }
        if (toNotify == null) {
            return;
        }
        try {
            toNotify.onFocusChange(kind, change);
        } catch (Exception e) {
            Log.w(TAG, "focus listener threw", e);
        }
        if (duckChanged) {
            notifyDuck(toNotify, kind, ducked);
        }
    }

    private static void notifyDuck(Listener target, int kind, boolean ducked) {
        try {
            target.onDuckChanged(kind, ducked);
        } catch (Exception e) {
            Log.w(TAG, "duck listener threw", e);
        }
    }

    // ------------------------------------------------------------------
    // Route watching: device set + selected communication device
    // ------------------------------------------------------------------

    /**
     * Start watching audio-route changes, or replace the
     * listener if already watching. Registers an
     * {@link AudioDeviceCallback} (API 23+) filtered to sink
     * devices — a mic-only USB gadget appearing is not a call
     * route change — plus, on API 31+, the communication-
     * device listener that reports the route the system
     * actually selected (Bluetooth connect/disconnect, wired
     * plug, Telecom route switch). Registration failure
     * leaves nothing half-registered and returns false, so a
     * later retry can succeed.
     */
    public static boolean registerRouteListener(Context context, RouteListener newListener) {
        AudioManager audio = audioManager(context);
        if (audio == null || newListener == null
                || Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            return false;
        }
        synchronized (LOCK) {
            routeListener = newListener;
            lastAudioManager = audio;
            if (deviceCallback != null) {
                return true;
            }
            AudioDeviceCallback callback = new AudioDeviceCallback() {
                @Override
                public void onAudioDevicesAdded(AudioDeviceInfo[] addedDevices) {
                    notifyRoutes(true, addedDevices);
                }

                @Override
                public void onAudioDevicesRemoved(AudioDeviceInfo[] removedDevices) {
                    notifyRoutes(false, removedDevices);
                }
            };
            Object commListener = null;
            try {
                audio.registerAudioDeviceCallback(callback, mainHandler());
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    commListener = ModernRoutes.registerCommunicationListener(audio);
                }
            } catch (Exception e) {
                Log.w(TAG, "registering route listener failed", e);
                try {
                    audio.unregisterAudioDeviceCallback(callback);
                } catch (Exception ignored) {
                    // Best-effort rollback; nothing else to do.
                }
                if (commListener != null
                        && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    ModernRoutes.unregisterCommunicationListener(audio, commListener);
                }
                routeListener = null;
                return false;
            }
            deviceCallback = callback;
            communicationListener = commListener;
            return true;
        }
    }

    /**
     * Stop watching route changes and release both callbacks.
     * Idempotent. Call when no call/ringing session can exist
     * (or keep registered for the process lifetime with a
     * non-Activity-capturing listener — either is correct,
     * mixing them per-call is churn).
     */
    public static void unregisterRouteListener(Context context) {
        AudioManager audio = audioManager(context);
        synchronized (LOCK) {
            AudioManager manager = audio != null ? audio : lastAudioManager;
            if (manager != null && deviceCallback != null) {
                try {
                    manager.unregisterAudioDeviceCallback(
                            (AudioDeviceCallback) deviceCallback);
                } catch (Exception e) {
                    Log.w(TAG, "unregistering device callback failed", e);
                }
            }
            if (manager != null && communicationListener != null
                    && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                ModernRoutes.unregisterCommunicationListener(
                        manager, communicationListener);
            }
            deviceCallback = null;
            communicationListener = null;
            routeListener = null;
        }
    }

    /**
     * {@code AudioDeviceInfo.TYPE_*} of the system's selected
     * communication device, or -1 below API 31 / when none is
     * selected / on error. Below API 31 the caller falls back
     * to speakerphone/SCO state (CallPlatform's route list).
     */
    public static int currentCommunicationDeviceType(Context context) {
        AudioManager audio = audioManager(context);
        if (audio == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return -1;
        }
        try {
            return ModernRoutes.currentDeviceType(audio);
        } catch (Exception e) {
            Log.w(TAG, "reading communication device failed", e);
            return -1;
        }
    }

    private static void notifyRoutes(boolean added, AudioDeviceInfo[] devices) {
        if (devices == null || devices.length == 0) {
            return;
        }
        int[] types = new int[devices.length];
        int count = 0;
        for (AudioDeviceInfo device : devices) {
            if (device != null && device.isSink()) {
                types[count++] = device.getType();
            }
        }
        if (count == 0) {
            return;
        }
        int[] sinkTypes = new int[count];
        System.arraycopy(types, 0, sinkTypes, 0, count);
        RouteListener target;
        synchronized (LOCK) {
            target = routeListener;
        }
        if (target == null) {
            return;
        }
        try {
            target.onRoutesChanged(added, sinkTypes);
        } catch (Exception e) {
            Log.w(TAG, "route listener threw", e);
        }
    }

    private static void notifyCommunicationDevice(int deviceType) {
        RouteListener target;
        synchronized (LOCK) {
            target = routeListener;
        }
        if (target == null) {
            return;
        }
        try {
            target.onCommunicationDeviceChanged(deviceType);
        } catch (Exception e) {
            Log.w(TAG, "communication-device listener threw", e);
        }
    }

    // ------------------------------------------------------------------
    // Legacy (pre-API-26) focus path
    // ------------------------------------------------------------------

    @SuppressWarnings("deprecation")
    private static int requestLegacy(AudioManager audio, int kind,
            AudioManager.OnAudioFocusChangeListener changeListener) {
        if (kind == KIND_CALL) {
            return audio.requestAudioFocus(changeListener,
                    AudioManager.STREAM_VOICE_CALL,
                    AudioManager.AUDIOFOCUS_GAIN);
        }
        return audio.requestAudioFocus(changeListener,
                AudioManager.STREAM_RING,
                AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_MAY_DUCK);
    }

    @SuppressWarnings("deprecation")
    private static void abandonLegacy(AudioManager audio, int kind) {
        // Legacy abandon is by listener identity: the exact
        // per-request listener stored at request time.
        AudioManager.OnAudioFocusChangeListener changeListener =
                kind == KIND_CALL ? callChangeListener : ringtoneChangeListener;
        if (changeListener != null) {
            audio.abandonAudioFocus(changeListener);
        }
    }

    // ------------------------------------------------------------------
    // API-gated holders: loading these classes is what pulls in
    // the newer platform types, and that only happens behind
    // the SDK_INT checks above.
    // ------------------------------------------------------------------

    /** API 26+ focus request construction. */
    private static final class ModernFocus {
        static AudioFocusRequest build(
                int kind, AudioManager.OnAudioFocusChangeListener changeListener) {
            boolean call = kind == KIND_CALL;
            AudioAttributes attributes = new AudioAttributes.Builder()
                    .setUsage(call
                            ? AudioAttributes.USAGE_VOICE_COMMUNICATION
                            : AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                    .setContentType(call
                            ? AudioAttributes.CONTENT_TYPE_SPEECH
                            : AudioAttributes.CONTENT_TYPE_SONIFICATION)
                    .build();
            return new AudioFocusRequest.Builder(call
                    ? AudioManager.AUDIOFOCUS_GAIN
                    : AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_MAY_DUCK)
                    .setAudioAttributes(attributes)
                    .setOnAudioFocusChangeListener(changeListener, mainHandler())
                    // We duck ourselves on CAN_DUCK (peer/ringtone
                    // volume), so the system must send that
                    // callback instead of assuming we pause.
                    .setWillPauseWhenDucked(false)
                    .setAcceptsDelayedFocusGain(call)
                    .build();
        }
    }

    /** API 31+ communication-device watching. */
    private static final class ModernRoutes {
        static Object registerCommunicationListener(AudioManager audio) {
            AudioManager.OnCommunicationDeviceChangedListener commListener =
                    device -> notifyCommunicationDevice(
                            device == null ? -1 : device.getType());
            Executor mainExecutor = command -> mainHandler().post(command);
            audio.addOnCommunicationDeviceChangedListener(mainExecutor, commListener);
            return commListener;
        }

        static void unregisterCommunicationListener(AudioManager audio, Object commListener) {
            try {
                audio.removeOnCommunicationDeviceChangedListener(
                        (AudioManager.OnCommunicationDeviceChangedListener) commListener);
            } catch (Exception e) {
                Log.w(TAG, "unregistering communication listener failed", e);
            }
        }

        static int currentDeviceType(AudioManager audio) {
            AudioDeviceInfo device = audio.getCommunicationDevice();
            return device == null ? -1 : device.getType();
        }
    }
}
