package org.aether;

import android.Manifest;
import android.app.Activity;
import android.app.NotificationChannel;
import android.app.NotificationChannelGroup;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.PictureInPictureParams;
import android.app.RemoteAction;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.drawable.Icon;
import android.media.AudioDeviceInfo;
import android.media.AudioManager;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.provider.Settings;
import android.util.Log;
import android.util.Rational;

import java.util.ArrayList;
import java.util.List;

/**
 * Android call-platform glue (slice12): only the pieces that
 * need a platform subclass or listener object live here —
 * audio-focus listener, {@link AudioDeviceCallback},
 * picture-in-picture params/actions, proximity wake lock —
 * plus thin entry points Rust drives over JNI
 * ({@code crates/aether-app/src/android.rs}). Every decision
 * (when to request focus, whether proximity/PiP applies,
 * which route, channel-group assignment) is computed in
 * Rust; this class executes and reports events back through
 * {@link #nativeOnCallPlatformEvent}.
 *
 * <p>Events are fire-and-forget into Rust's queue: if the
 * Rust core is not running (natives unregistered) the event
 * is dropped with a log line, never queued — a replayed
 * hangup/mute at next launch would act on a different call.
 */
public final class CallPlatform {
    private static final String TAG = "aether-call-platform";

    // Notification channel groups (slice12): calls / messages
    // / sync, so system Settings shows the three families the
    // user actually reasons about instead of a flat list.
    public static final String GROUP_CALLS = "aether-group-calls";
    public static final String GROUP_MESSAGES = "aether-group-messages";
    public static final String GROUP_SYNC = "aether-group-sync";

    /**
     * Pre-v3 channel id -> {v3 id, group}. Android ignores
     * group changes on an existing channel (regrouping in
     * place is a no-op), so existing channels migrate to
     * new grouped v3 ids with user settings copied.
     */
    private static final String[][] CHANNEL_MIGRATIONS = {
        {"aether-call", "aether-call-v3", GROUP_CALLS},
        {"aether-incoming-calls", "aether-incoming-calls-v3", GROUP_CALLS},
        {"aether-wake", "aether-wake-v3", GROUP_CALLS},
        {"aether-sos", "aether-sos-v3", GROUP_MESSAGES},
        {"aether-location-alerts", "aether-location-alerts-v3", GROUP_MESSAGES},
        {"aether-reminders", "aether-reminders-v3", GROUP_MESSAGES},
        {"aether_push_watch", "aether-push-watch-v3", GROUP_SYNC},
        {"aether-gms-wake", "aether-gms-wake-v3", GROUP_SYNC},
    };

    /** Latched after the first successful ensure in this process. */
    private static volatile boolean channelGroupsEnsured;

    private static final String PREFS = "aether-call-platform";
    private static final String PREF_BATTERY_DISMISSED = "battery_repair_dismissed";

    /** Bounded proximity hold: a leaked lock self-releases. */
    private static final long PROXIMITY_TIMEOUT_MILLIS = 12L * 60L * 60L * 1000L;

    private static native void nativeOnCallPlatformEvent(String kind, String arg);

    private CallPlatform() {}

    /** Forward one platform event to Rust (dropped if Rust is down). */
    static void emit(String kind, String arg) {
        try {
            nativeOnCallPlatformEvent(kind, arg == null ? "" : arg);
        } catch (UnsatisfiedLinkError e) {
            Log.w(TAG, "call-platform event before Rust init; dropped: " + kind);
        }
    }

    // ------------------------------------------------------------------
    // Notification channel groups
    // ------------------------------------------------------------------

    /**
     * Create the calls/messages/sync channel groups (EN/BN
     * names) and migrate pre-v3 channels to grouped v3 ids,
     * copying the user's importance/sound/vibration/badge/
     * lockscreen settings, then deleting the old id.
     * Message/contact/missed-call channels migrate in
     * PushNotifications (heads-up importance logic lives
     * there). Idempotent; a v3 channel that already exists
     * keeps its own settings.
     */
    public static boolean ensureChannelGroups(Context context) {
        if (channelGroupsEnsured) {
            return true;
        }
        if (context == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return false;
        }
        try {
            NotificationManager manager =
                    context.getSystemService(NotificationManager.class);
            if (manager == null) {
                return false;
            }
            manager.createNotificationChannelGroup(new NotificationChannelGroup(
                    GROUP_CALLS,
                    PushNotifications.channelName(context, "Calls", "কল")));
            manager.createNotificationChannelGroup(new NotificationChannelGroup(
                    GROUP_MESSAGES,
                    PushNotifications.channelName(context, "Messages", "বার্তা")));
            manager.createNotificationChannelGroup(new NotificationChannelGroup(
                    GROUP_SYNC,
                    PushNotifications.channelName(context, "Sync", "সিঙ্ক")));
            for (String[] entry : CHANNEL_MIGRATIONS) {
                NotificationChannel old = manager.getNotificationChannel(entry[0]);
                if (old == null) {
                    continue;
                }
                if (manager.getNotificationChannel(entry[1]) == null) {
                    NotificationChannel migrated = new NotificationChannel(
                            entry[1], old.getName(), old.getImportance());
                    migrated.setDescription(old.getDescription());
                    migrated.setGroup(entry[2]);
                    migrated.setShowBadge(old.canShowBadge());
                    migrated.setLockscreenVisibility(old.getLockscreenVisibility());
                    migrated.setSound(old.getSound(), old.getAudioAttributes());
                    migrated.enableVibration(old.shouldVibrate());
                    if (old.getVibrationPattern() != null) {
                        migrated.setVibrationPattern(old.getVibrationPattern());
                    }
                    migrated.enableLights(old.shouldShowLights());
                    manager.createNotificationChannel(migrated);
                }
                manager.deleteNotificationChannel(entry[0]);
            }
            channelGroupsEnsured = true;
            return true;
        } catch (Exception e) {
            Log.w(TAG, "creating notification channel groups failed", e);
            return false;
        }
    }

    // ------------------------------------------------------------------
    // Audio focus: ringtone (transient, may duck) vs call (gain)
    // ------------------------------------------------------------------

    // slice12/sub-slice C: CallAudioFocus is the ONE focus
    // owner (per-kind state machine: delayed grant owned,
    // permanent loss releases, answering abandons ringtone,
    // kind-tagged events). These entry points keep the exact
    // signatures Rust calls over JNI and only delegate.
    private static final CallAudioFocus.Listener FOCUS_BRIDGE =
            new CallAudioFocus.Listener() {
                @Override
                public void onFocusChange(int kind, int change) {
                    // kind:change so Rust can tell a ringtone
                    // duck from a call duck.
                    emit("audio-focus", kind + ":" + change);
                }

                @Override
                public void onDuckChanged(int kind, boolean ducked) {
                    emit("audio-duck", kind + ":" + (ducked ? "1" : "0"));
                }
            };

    private static AudioManager audioManager(Context context) {
        return context == null ? null
                : (AudioManager) context.getSystemService(Context.AUDIO_SERVICE);
    }

    /**
     * Call focus: {@code AUDIOFOCUS_GAIN} voice-communication,
     * held for the whole call. A delayed grant (another call
     * in progress) counts as success here: the grant arrives
     * as an {@code audio-focus} GAIN event and answering must
     * not block on it. Requesting call focus abandons any
     * ringtone focus first (never both held).
     */
    public static boolean requestCallAudioFocus(Context context) {
        return CallAudioFocus.requestCallAudioFocus(context, FOCUS_BRIDGE)
                != CallAudioFocus.RESULT_REFUSED;
    }

    /** Abandon call focus (call ended / audio mode restored). */
    public static void abandonCallAudioFocus(Context context) {
        CallAudioFocus.abandonCallAudioFocus(context);
    }

    /**
     * Ringtone focus: transient + may-duck. Delayed grants
     * are refused-and-released for ringtone (a ring that
     * starts after the caller gave up is worse than none).
     */
    public static boolean requestRingtoneAudioFocus(Context context) {
        return CallAudioFocus.requestRingtoneAudioFocus(context, FOCUS_BRIDGE)
                == CallAudioFocus.RESULT_GRANTED;
    }

    /** Abandon ringtone focus (ringing stopped for any reason). */
    public static void abandonRingtoneAudioFocus(Context context) {
        CallAudioFocus.abandonRingtoneAudioFocus(context);
    }

    // ------------------------------------------------------------------
    // Proximity screen-off (audio calls at the ear)
    // ------------------------------------------------------------------

    private static PowerManager.WakeLock proximityLock;

    // Platform verdicts distinguishing permanent
    // unsupported (never retry) from transient failure
    // (Rust snapshot retry re-pushes).
    public static final int VERDICT_UNSUPPORTED = 0;
    public static final int VERDICT_OK = 1;
    public static final int VERDICT_TRANSIENT = 2;

    /**
     * Hold/release the proximity screen-off wake lock. Rust
     * asks for it only during a live audio call routed to the
     * earpiece (never speaker/Bluetooth/wired/video, where
     * blanking the screen would be wrong). Returns a
     * VERDICT_*: unsupported devices never retry, transient
     * failures do.
     */
    public static int setProximityWakeLock(Context context, boolean hold) {
        if (context == null) {
            return VERDICT_TRANSIENT;
        }
        try {
            synchronized (CallPlatform.class) {
                if (!hold) {
                    if (proximityLock != null && proximityLock.isHeld()) {
                        proximityLock.release();
                    }
                    return VERDICT_OK;
                }
                PowerManager power =
                        (PowerManager) context.getSystemService(Context.POWER_SERVICE);
                if (power == null || !power.isWakeLockLevelSupported(
                        PowerManager.PROXIMITY_SCREEN_OFF_WAKE_LOCK)) {
                    return VERDICT_UNSUPPORTED;
                }
                if (proximityLock == null) {
                    proximityLock = power.newWakeLock(
                            PowerManager.PROXIMITY_SCREEN_OFF_WAKE_LOCK,
                            "aether:call-proximity");
                    proximityLock.setReferenceCounted(false);
                }
                if (!proximityLock.isHeld()) {
                    proximityLock.acquire(PROXIMITY_TIMEOUT_MILLIS);
                }
                return proximityLock.isHeld() ? VERDICT_OK : VERDICT_TRANSIENT;
            }
        } catch (Exception e) {
            Log.w(TAG, "proximity wake lock failed", e);
            return VERDICT_TRANSIENT;
        }
    }

    // ------------------------------------------------------------------
    // Audio routes: list / select / device-change callback
    // ------------------------------------------------------------------

    /**
     * Watch wired/Bluetooth device changes + the selected
     * communication device (API 31+) for the process
     * lifetime, via CallAudioFocus's retained, sink-filtered,
     * rollback-safe registration. Rust re-reads the route
     * list on each event. The listener captures no Activity.
     */
    public static boolean registerAudioDeviceCallback(Context context) {
        // Verdict propagates: a failed registration is not
        // latched as success; ensure_call_platform retries.
        return CallAudioFocus.registerRouteListener(context,
                new CallAudioFocus.RouteListener() {
                    @Override
                    public void onRoutesChanged(boolean added, int[] deviceTypes) {
                        emit("routes-changed", "");
                    }

                    @Override
                    public void onCommunicationDeviceChanged(int deviceType) {
                        // Selected route actually switched:
                        // Rust re-reads listAudioRoutes.
                        emit("routes-changed", "");
                    }
                });
    }

    /**
     * The selectable call-audio routes as
     * {@code "id|type|selected|name"} lines. API 31+ reads
     * the real communication-device list (the same list
     * {@code setCommunicationDevice} selects from); below
     * that, output devices filtered to call-relevant types.
     * Names are the system's own (Bluetooth device name etc.);
     * Rust localises the kind label and only falls back to
     * the name for Bluetooth/wired.
     */
    // Pre-API-31 selected-route state only exists via the
    // deprecated isSpeakerphoneOn/isBluetoothScoOn flags;
    // API 31+ uses getCommunicationDevice above.
    @SuppressWarnings("deprecation")
    public static String[] listAudioRoutes(Context context) {
        AudioManager audio = audioManager(context);
        if (audio == null) {
            return new String[0];
        }
        List<String> routes = new ArrayList<>();
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                AudioDeviceInfo selected = audio.getCommunicationDevice();
                int selectedId = selected == null ? -1 : selected.getId();
                for (AudioDeviceInfo device : audio.getAvailableCommunicationDevices()) {
                    routes.add(encodeRoute(device, device.getId() == selectedId));
                }
            } else {
                boolean scoOn = audio.isBluetoothScoOn();
                boolean speakerOn = audio.isSpeakerphoneOn();
                boolean wiredPresent = false;
                for (AudioDeviceInfo device
                        : audio.getDevices(AudioManager.GET_DEVICES_OUTPUTS)) {
                    if (device.getType() == AudioDeviceInfo.TYPE_WIRED_HEADSET
                            || device.getType()
                                    == AudioDeviceInfo.TYPE_WIRED_HEADPHONES
                            || device.getType() == AudioDeviceInfo.TYPE_USB_HEADSET) {
                        wiredPresent = true;
                    }
                }
                for (AudioDeviceInfo device
                        : audio.getDevices(AudioManager.GET_DEVICES_OUTPUTS)) {
                    if (!isCallRouteType(device.getType())) {
                        continue;
                    }
                    boolean selected;
                    switch (device.getType()) {
                        case AudioDeviceInfo.TYPE_BLUETOOTH_SCO:
                            selected = scoOn;
                            break;
                        case AudioDeviceInfo.TYPE_BUILTIN_SPEAKER:
                            selected = speakerOn && !scoOn;
                            break;
                        case AudioDeviceInfo.TYPE_BUILTIN_EARPIECE:
                            selected = !speakerOn && !scoOn && !wiredPresent;
                            break;
                        default:
                            // Wired/USB: system routes to it
                            // when neither speaker nor SCO owns.
                            selected = !speakerOn && !scoOn;
                            break;
                    }
                    routes.add(encodeRoute(device, selected));
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "listing audio routes failed", e);
        }
        return routes.toArray(new String[0]);
    }

    private static String encodeRoute(AudioDeviceInfo device, boolean selected) {
        // getProductName throws SecurityException for a
        // Bluetooth device without BLUETOOTH_CONNECT: that
        // must cost the name, not the whole route list.
        String label = "";
        try {
            CharSequence name = device.getProductName();
            label = name == null ? "" : name.toString().replace('|', ' ').trim();
        } catch (SecurityException e) {
            label = "";
        }
        return device.getId() + "|" + device.getType() + "|"
                + (selected ? "1" : "0") + "|" + label;
    }

    private static boolean isCallRouteType(int type) {
        switch (type) {
            case AudioDeviceInfo.TYPE_BUILTIN_EARPIECE:
            case AudioDeviceInfo.TYPE_BUILTIN_SPEAKER:
            case AudioDeviceInfo.TYPE_WIRED_HEADSET:
            case AudioDeviceInfo.TYPE_WIRED_HEADPHONES:
            case AudioDeviceInfo.TYPE_BLUETOOTH_SCO:
            case AudioDeviceInfo.TYPE_USB_HEADSET:
                return true;
            default:
                // BLE headset/speaker (API 31+ constants).
                return type == 26 || type == 27;
        }
    }

    /**
     * Select one route by device id. ROUTE OWNERSHIP
     * (slice12 decision): when a Telecom connection is live,
     * Rust routes through Telecom
     * ({@code AetherConnectionService.setAudioRoute}) and
     * this method is NOT called; this setCommunicationDevice
     * path owns routing only in the no-Telecom fallback.
     * Running both fights Telecom. API 31+:
     * {@code setCommunicationDevice}. Below: speaker/earpiece
     * via the legacy speakerphone flag, Bluetooth via SCO.
     * Returns the platform's own verdict — Rust shows an
     * error instead of a route that is not live.
     */
    @SuppressWarnings("deprecation")
    public static boolean selectAudioRoute(Context context, int deviceId) {
        AudioManager audio = audioManager(context);
        if (audio == null) {
            return false;
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                for (AudioDeviceInfo device : audio.getAvailableCommunicationDevices()) {
                    if (device.getId() == deviceId) {
                        return audio.setCommunicationDevice(device);
                    }
                }
                return false;
            }
            for (AudioDeviceInfo device
                    : audio.getDevices(AudioManager.GET_DEVICES_OUTPUTS)) {
                if (device.getId() != deviceId) {
                    continue;
                }
                switch (device.getType()) {
                    case AudioDeviceInfo.TYPE_BUILTIN_SPEAKER:
                        audio.setSpeakerphoneOn(true);
                        return audio.isSpeakerphoneOn();
                    case AudioDeviceInfo.TYPE_BLUETOOTH_SCO:
                        audio.setSpeakerphoneOn(false);
                        audio.startBluetoothSco();
                        audio.setBluetoothScoOn(true);
                        // SCO connects asynchronously; confirm
                        // before reporting success (bounded).
                        for (int attempt = 0; attempt < 10; attempt++) {
                            if (audio.isBluetoothScoOn()) {
                                return true;
                            }
                            try {
                                Thread.sleep(50);
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                                return false;
                            }
                        }
                        return audio.isBluetoothScoOn();
                    default:
                        audio.setSpeakerphoneOn(false);
                        if (audio.isBluetoothScoOn()) {
                            audio.setBluetoothScoOn(false);
                            audio.stopBluetoothSco();
                        }
                        return !audio.isSpeakerphoneOn()
                                && !audio.isBluetoothScoOn();
                }
            }
            return false;
        } catch (Exception e) {
            Log.w(TAG, "selecting audio route failed", e);
            return false;
        }
    }

    /**
     * Whether Bluetooth call routing may use device names /
     * SCO: {@code BLUETOOTH_CONNECT} is a runtime permission
     * on API 31+; below that the install-time BLUETOOTH
     * permission covers it.
     */
    public static boolean bluetoothConnectGranted(Context context) {
        if (context == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return true;
        }
        return context.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT)
                == PackageManager.PERMISSION_GRANTED;
    }

    // ------------------------------------------------------------------
    // Picture-in-picture (video calls)
    // ------------------------------------------------------------------

    /**
     * Whether this device supports picture-in-picture at
     * all. Checked before arming auto-enter: without the
     * feature, Home simply backgrounds the call (audio +
     * foreground service keep it alive).
     */
    private static boolean pipSupported(Activity activity) {
        return activity != null
                && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                && activity.getPackageManager().hasSystemFeature(
                        android.content.pm.PackageManager.FEATURE_PICTURE_IN_PICTURE);
    }

    /**
     * Refresh PiP params: auto-enter on Home (API 31+) only
     * while a video call is live, aspect from the real
     * remote video clamped to the platform 1:2.39–2.39:1
     * range (16:9 when unknown), source-rect hint from the
     * visible window for a jump-free enter, mute/hangup
     * remote actions (labels localised by Rust).
     */
    public static int updatePictureInPicture(Activity activity, boolean videoActive,
            boolean muted, String muteLabel, String unmuteLabel, String hangupLabel,
            int aspectWidth, int aspectHeight, String callId) {
        if (!pipSupported(activity)) {
            return VERDICT_UNSUPPORTED;
        }
        try {
            activity.setPictureInPictureParams(pipParams(
                    activity, videoActive, muted, muteLabel, unmuteLabel, hangupLabel,
                    aspectWidth, aspectHeight, callId));
            return VERDICT_OK;
        } catch (Exception e) {
            Log.w(TAG, "updating PiP params failed", e);
            return VERDICT_TRANSIENT;
        }
    }

    /**
     * Enter PiP now (pre-API-31 Home press). NativeActivity
     * exposes no onUserLeaveHint through android-activity,
     * so Rust drives this from the pause lifecycle event
     * gated to SDK < 31 + live video call; API 31+ uses
     * auto-enter and never calls this.
     */
    public static boolean enterPictureInPicture(Activity activity, boolean muted,
            String muteLabel, String unmuteLabel, String hangupLabel,
            int aspectWidth, int aspectHeight, String callId) {
        if (!pipSupported(activity) || activity.isInPictureInPictureMode()) {
            return false;
        }
        try {
            return activity.enterPictureInPictureMode(pipParams(
                    activity, true, muted, muteLabel, unmuteLabel, hangupLabel,
                    aspectWidth, aspectHeight, callId));
        } catch (Exception e) {
            Log.w(TAG, "entering PiP failed", e);
            return false;
        }
    }

    /** Clamp an aspect to the platform PiP range. */
    private static Rational pipAspect(int width, int height) {
        if (width <= 0 || height <= 0) {
            return new Rational(16, 9);
        }
        // Platform bounds: 1:2.39 .. 2.39:1.
        double ratio = (double) width / (double) height;
        if (ratio > 2.39) {
            return new Rational(239, 100);
        }
        if (ratio < 1.0 / 2.39) {
            return new Rational(100, 239);
        }
        return new Rational(width, height);
    }

    private static PictureInPictureParams pipParams(Activity activity,
            boolean videoActive, boolean muted, String muteLabel, String unmuteLabel,
            String hangupLabel, int aspectWidth, int aspectHeight, String callId) {
        PictureInPictureParams.Builder builder = new PictureInPictureParams.Builder()
                .setAspectRatio(pipAspect(aspectWidth, aspectHeight));
        // Source-rect hint: the visible call surface (the
        // Slint window). The remote video fills it in a 1:1
        // video call, so this is its on-screen bounds.
        try {
            android.graphics.Rect hint = new android.graphics.Rect();
            if (activity.getWindow().getDecorView().getGlobalVisibleRect(hint)
                    && !hint.isEmpty()) {
                builder.setSourceRectHint(hint);
            }
        } catch (Exception e) {
            Log.w(TAG, "PiP source rect hint failed", e);
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setAutoEnterEnabled(videoActive);
            builder.setSeamlessResizeEnabled(true);
        }
        // Mute action label reflects the action it performs:
        // Unmute while muted, Mute while live. Both actions
        // carry the call id so Rust verifies identity.
        String toggleLabel = muted
                ? (unmuteLabel == null ? "Unmute" : unmuteLabel)
                : (muteLabel == null ? "Mute" : muteLabel);
        List<RemoteAction> actions = new ArrayList<>();
        actions.add(new RemoteAction(
                Icon.createWithResource(activity,
                        muted ? android.R.drawable.ic_lock_silent_mode_off
                                : android.R.drawable.ic_lock_silent_mode),
                toggleLabel, toggleLabel,
                actionPendingIntent(activity,
                        NotificationActionReceiver.ACTION_CALL_MUTE_TOGGLE, 41, callId)));
        actions.add(new RemoteAction(
                Icon.createWithResource(activity, android.R.drawable.ic_menu_call),
                hangupLabel == null ? "End call" : hangupLabel,
                hangupLabel == null ? "End call" : hangupLabel,
                actionPendingIntent(activity,
                        NotificationActionReceiver.ACTION_CALL_HANGUP, 42, callId)));
        builder.setActions(actions);
        return builder.build();
    }

    private static PendingIntent actionPendingIntent(
            Context context, String action, int requestCode, String callId) {
        Intent intent = new Intent(context, NotificationActionReceiver.class)
                .setAction(action)
                .putExtra(NotificationActionReceiver.EXTRA_CALL_ID,
                        callId == null ? "" : callId);
        return PendingIntent.getBroadcast(context, requestCode, intent,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    // ------------------------------------------------------------------
    // Background / battery repair (one-time, honest)
    // ------------------------------------------------------------------

    /**
     * 0 = battery optimisation already off for this app (or
     * unreadable — never nag on a guess), 1 = optimisation on
     * and the repair row should show, 2 = user dismissed it.
     * The row exists because aggressive battery optimisation
     * is a real cause of missed call wakes; it is shown once
     * and dismissing it is final.
     */
    public static int batteryRepairState(Context context) {
        if (context == null) {
            return 0;
        }
        try {
            SharedPreferences prefs =
                    context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            if (prefs.getBoolean(PREF_BATTERY_DISMISSED, false)) {
                return 2;
            }
            PowerManager power =
                    (PowerManager) context.getSystemService(Context.POWER_SERVICE);
            if (power == null
                    || power.isIgnoringBatteryOptimizations(context.getPackageName())) {
                return 0;
            }
            return 1;
        } catch (Exception e) {
            Log.w(TAG, "reading battery optimisation state failed", e);
            return 0;
        }
    }

    /** Dismiss the battery repair row for good. */
    public static void dismissBatteryRepair(Context context) {
        if (context == null) {
            return;
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putBoolean(PREF_BATTERY_DISMISSED, true).apply();
    }

    /**
     * Open the system battery-optimisation list so the user
     * can exempt AetherMesh. Deliberately the list page, not
     * {@code ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS}:
     * no extra permission, and the user sees exactly what
     * they are changing.
     */
    public static boolean openBatteryOptimizationSettings(Context context) {
        if (context == null) {
            return false;
        }
        try {
            Intent intent = new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            context.startActivity(intent);
            return true;
        } catch (Exception e) {
            try {
                Intent fallback = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                        .setData(Uri.parse("package:" + context.getPackageName()))
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                context.startActivity(fallback);
                return true;
            } catch (Exception fallbackError) {
                Log.w(TAG, "opening battery settings failed", fallbackError);
                return false;
            }
        }
    }
}
