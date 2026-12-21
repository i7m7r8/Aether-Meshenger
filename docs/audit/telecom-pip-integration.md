# Telecom / PiP / audio-focus integration (extra sub-slice C)

Scope of this slice: **new file only** —
`crates/aether-app/android/java/org/aether/CallAudioFocus.java`
(audio-focus state machine + route watcher, written from the
Android platform API contract, no third-party/GPL code) — plus
this wiring note. Slice12's `AetherConnectionService.java`,
`CallPlatform.java`, `AndroidManifest.xml` and
`PushNotifications.java` were read, not edited. Nothing here is
wired yet: `CallAudioFocus` compiles into the DEX automatically
(`java_sources = "android/java"` in `crates/aether-app/Cargo.toml`)
but has no caller until the coordinator applies §2. Until then
behaviour is exactly slice12's.

## 1. Review findings in the slice12 code (read-only)

Audio focus (`CallPlatform.requestCallAudioFocus` /
`requestRingtoneAudioFocus`):

1. **Delayed grant unowned.** `AUDIOFOCUS_REQUEST_DELAYED` is
   treated as refusal and the request object is dropped, so the
   later `AUDIOFOCUS_GAIN` arrives for a request nobody tracks.
2. **Permanent loss still counts as held.** After
   `AUDIOFOCUS_LOSS` the stale `callFocusRequest` stays non-null,
   so every later `requestCallAudioFocus` returns `true` without
   re-requesting — focus is never regained for the process.
3. **Ringtone + call focus can both be held** after answering if
   the ringtone abandon is missed; two requests from one app
   fight and generate loss callbacks nobody acts on.
4. **One shared listener** for both kinds: Rust receives a raw
   `audio-focus` change int with no kind, so a ringtone duck and
   a call duck are indistinguishable.
5. **Route callback is one-way.** `deviceCallbackRegistered` is
   set *before* `registerAudioDeviceCallback`, the callback
   object is anonymous and never unregistered: one throw during
   registration disables route watching for the process lifetime,
   and there is no unregister path at all. It also fires for
   source-only devices (mic gadgets) that are not call routes.
6. **No selected-route signal below Telecom.** Nothing watches
   `AudioManager.OnCommunicationDeviceChangedListener` (API 31+),
   the authoritative "route actually switched" callback when
   `setCommunicationDevice` (not Telecom) owns routing.

PiP (`CallPlatform.pipParams`) and proximity
(`CallPlatform.setProximityWakeLock`): basically sound —
auto-enter API 31+, seamless resize, mute/hangup `RemoteAction`s,
proximity gated in Rust to live audio calls on earpiece, bounded
12 h acquire, unsupported-device check. Gaps for the coordinator:
fixed 16:9 aspect regardless of the remote video's real aspect
(clamp to the platform's 1:2.39–2.39:1 range), no
`setSourceRectHint` (visible jump on enter), no
`FEATURE_PICTURE_IN_PICTURE` check before arming, and pre-API-31
explicit entry must be driven from the user-leave-hint lifecycle
event, not generic pause (pause also fires for dialogs and for
PiP entry itself).

`CallAudioFocus` fixes 1–6: per-kind state machine
(`STATE_NONE/PENDING/GRANTED/DUCKED/TRANSIENT_LOSS`), delayed
gain accepted for calls and refused-and-released for ringtone,
permanent loss releases the request so re-request is real,
answering abandons ringtone focus first, duck callbacks are
explicit (`Listener.onDuckChanged`), the device callback is
retained/unregisterable/sink-filtered with rollback on
registration failure, and the API-31 communication-device
listener is included. All post-minSdk calls are `SDK_INT`-guarded
(minSdk is 26; a legacy pre-26 focus path is kept), listeners are
invoked outside the internal lock on the main looper, and stale
callbacks for abandoned requests are dropped.

## 2. Exact wiring for slice12 / coordinator

**One focus owner.** Do not run `CallPlatform`'s focus requests
and `CallAudioFocus` side by side. Replace the bodies, keep the
signatures Rust already calls over JNI
(`src/android.rs`: `requestCallAudioFocus` /
`abandonCallAudioFocus`), so no Rust change is needed for the
first step:

```java
// CallPlatform: delete FOCUS_LOCK, callFocusRequest,
// ringtoneFocusRequest, FOCUS_LISTENER; delegate instead.
private static final CallAudioFocus.Listener FOCUS_BRIDGE =
        new CallAudioFocus.Listener() {
            @Override public void onFocusChange(int kind, int change) {
                // Same event Rust already parses
                // (parse_call_platform_event "audio-focus").
                emit("audio-focus", Integer.toString(change));
            }
            @Override public void onDuckChanged(int kind, boolean ducked) {
                // CAN_DUCK (-3) / GAIN (1) already reach Rust via
                // onFocusChange; add a distinct "audio-duck" event
                // + parser arm only if Rust wants kind + duck in
                // one message. Unknown kinds are dropped by the
                // parser, so emitting early is safe but lossy.
            }
        };

public static boolean requestCallAudioFocus(Context context) {
    int r = CallAudioFocus.requestCallAudioFocus(context, FOCUS_BRIDGE);
    return r != CallAudioFocus.RESULT_REFUSED; // granted or delayed
}
public static void abandonCallAudioFocus(Context context) {
    CallAudioFocus.abandonCallAudioFocus(context);
}
public static boolean requestRingtoneAudioFocus(Context context) {
    return CallAudioFocus.requestRingtoneAudioFocus(context, FOCUS_BRIDGE)
            == CallAudioFocus.RESULT_GRANTED;
}
public static void abandonRingtoneAudioFocus(Context context) {
    CallAudioFocus.abandonRingtoneAudioFocus(context);
}
```

Route watching, same pattern — replace the body of
`CallPlatform.registerAudioDeviceCallback` (keep the name Rust
calls); the listener must not capture an Activity:

```java
public static void registerAudioDeviceCallback(Context context) {
    CallAudioFocus.registerRouteListener(context,
            new CallAudioFocus.RouteListener() {
                @Override public void onRoutesChanged(
                        boolean added, int[] deviceTypes) {
                    emit("routes-changed", "");
                }
                @Override public void onCommunicationDeviceChanged(
                        int deviceType) {
                    // Selected route switched (API 31+): Rust
                    // re-reads listAudioRoutes, same as above.
                    emit("routes-changed", "");
                }
            });
}
```

Keep it registered for the process lifetime (current behaviour)
or pair with `CallAudioFocus.unregisterRouteListener(context)`
when no call session can exist — either is correct, per-call
register/unregister churn is not.

**Call sequence** (whoever owns the snapshot sync in Rust):

- Incoming: `AetherConnectionService.ensurePhoneAccount` →
  `sync(SNAP_RINGING)` → ringtone focus → full-screen/CallStyle
  notification. Decline/timeout: abandon ringtone focus,
  `sync(SNAP_DISCONNECTED)`.
- Answer / outgoing connect: request call focus (this abandons
  ringtone focus itself), `AudioManager.setMode(MODE_IN_COMMUNICATION)`,
  Telecom `SNAP_ACTIVE`, proximity lock only if Rust's
  `proximity_wanted` (live, audio-only, earpiece). A
  `RESULT_DELAYED` answer proceeds; the grant arrives as
  `audio-focus` GAIN — do not block answering on it.
- End (any cause): `CallAudioFocus.abandonAllAudioFocus`,
  `setMode(MODE_NORMAL)`, clear communication device
  (API 31+ `clearCommunicationDevice`), release proximity,
  PiP params with `videoActive=false` (auto-enter off),
  Telecom `SNAP_DISCONNECTED`. Idempotent throughout, so the
  hangup path and the service-destroy path may both run it.

**Route ownership — pick one.** If a Telecom `Connection` is
live, route changes go through
`AetherConnectionService.setAudioRoute(CallAudioState.ROUTE_*)`
and `onCallAudioStateChanged` is the truth; calling
`CallPlatform.selectAudioRoute` (`setCommunicationDevice` /
speakerphone / SCO) at the same time fights Telecom. If Telecom
registration failed (the documented fallback), `selectAudioRoute`
+ `CallAudioFocus` route events own it. Coordinator decision;
the code supports both, running both does not work. Note a
self-managed `PhoneAccount` does **not** take over audio focus —
the app still requests/abandons it, which is what
`CallAudioFocus` is for.

## 3. Manifest: already present, nothing to add for this slice

Verified in `crates/aether-app/android/AndroidManifest.xml`
(slice12): `MANAGE_OWN_CALLS`, `FOREGROUND_SERVICE_PHONE_CALL`
(+ microphone/camera/mediaProjection), `MODIFY_AUDIO_SETTINGS`,
`WAKE_LOCK`, `USE_FULL_SCREEN_INTENT`, `BLUETOOTH_CONNECT`
(+ `BLUETOOTH` capped at API 30); `AetherConnectionService`
exported with `android.permission.BIND_TELECOM_CONNECTION_SERVICE`
and the `android.telecom.ConnectionService` intent-filter;
`CallService` foreground type
`phoneCall|microphone|camera|mediaProjection|shortService`;
`NativeActivity` with `supportsPictureInPicture="true"`,
`resizeableActivity="true"` and `configChanges` including
`screenSize|smallestScreenSize|screenLayout` (required so PiP
resize does not recreate the activity). `CallAudioFocus` needs
**no** manifest entry, permission, or `uses-feature`. Keep the
Cargo.toml mirror in sync per the manifest header comment if any
of the above ever changes.

## 4. PiP params checklist (coordinator, in `CallPlatform`)

- Arm only for a live video call (`pip_wanted` in Rust);
  `updatePictureInPicture` on every mute/video/route-relevant
  change and once with `videoActive=false` at call end, so
  auto-enter (API 31+ `setAutoEnterEnabled`) never fires for an
  audio call or after hangup.
- Aspect ratio from the remote video, clamped to
  `Rational(100, 239)` … `Rational(239, 100)`; 16:9 only as the
  unknown-size fallback.
- `setSourceRectHint` (API 26+) to the remote-video bounds for a
  jump-free enter; `setSeamlessResizeEnabled(true)` (API 31+)
  already set.
- Actions: mute toggle + hangup already wired to
  `NotificationActionReceiver` actions with immutable
  `PendingIntent`s; labels localised by Rust. Max 3 actions.
- Pre-API-31: enter from user-leave-hint, not pause.
- Check `PackageManager.FEATURE_PICTURE_IN_PICTURE` before
  arming; on devices without it, Home simply backgrounds the
  call (audio + foreground service keep it alive).

## 5. Proximity checklist (already mostly done)

Hold only when Rust `proximity_wanted` is true (live, audio-only,
earpiece — never speaker/Bluetooth/wired/video/PiP). Release on
route change away from earpiece, video upgrade, and call end;
the current bounded acquire + `isWakeLockLevelSupported` check +
non-reference-counted lock are correct. `WAKE_LOCK` permission is
already declared. One nit: re-acquire while held is skipped, so
the 12 h timeout runs from the first acquire — fine for calls,
do not "fix" it into an unbounded hold.

## 6. Verification

Done in this slice: `javac 21.0.13.1 -Xlint:all` against
`android-36/android.jar` compiles `CallAudioFocus.java` alone
with no warnings, and the whole `android/java/org/aether/*.java`
set compiles together (45 classes; only the pre-existing
deprecation note from other files). Not done: no device/emulator
run, no DEX/APK build, no push/CI — focus/duck/route behaviour
is code-reviewed only. Device checks owed after wiring: music
ducks on ring and restores on decline; answer during a cellular
call (delayed grant); permanent focus loss then next call
regains focus; Bluetooth connect/disconnect mid-call updates
the route list and selected route; PiP auto-enter on Home
(API 31+) and manual enter (API 26–30), mute/hangup from PiP;
proximity blanks only at the ear on an audio call.
