# Android permission audit — all features, repair paths

Date: 2026-12-19. Tree: `~/workspace/aether-rust`. Integrator pushes
this slice immediately after it lands (owner order: instant commit
+ push after every slice; parallel uncommitted slices overwrote
each other all day and no CI went green).

## Feature → permission map (verified in tree)

| Feature | Permission / consent | Request path | Denied behaviour |
|---|---|---|---|
| P2P/DHT networking | INTERNET, ACCESS_NETWORK_STATE, ACCESS_WIFI_STATE (normal) | install-time | n/a |
| LAN discovery (mDNS) | CHANGE_WIFI_MULTICAST_STATE (normal) + ACCESS_LOCAL_NETWORK (API 37+ runtime) | startup, API 37+ only | LAN off, DHT keeps working; EN/BN status names the Settings path |
| Audio call / voice note | RECORD_AUDIO | on demand at tap | call/note refused with EN/BN text; repair below |
| Video call / QR scan / story camera | CAMERA (+RECORD_AUDIO for calls) | on demand at tap | refused with EN/BN text; repair below |
| Screen share | MediaProjection consent dialog + FOREGROUND_SERVICE_MEDIA_PROJECTION | system dialog per session | no frames, Rust times out honestly |
| Call foreground service | FOREGROUND_SERVICE + typed MIC/CAMERA/MEDIA_PROJECTION, WAKE_LOCK | install-time; type claimed per actual use | promote() falls back mic-only, never crashes |
| Notifications | POST_NOTIFICATIONS (API 33+) | startup | Settings push status + open-notification-settings button |
| Full-screen incoming call | USE_FULL_SCREEN_INTENT (normal, Android 14+ gated) | system grant | heads-up CallStyle + Settings button |
| Live location / SOS fix | ACCESS_FINE/COARSE_LOCATION | on demand ("Use my location") | manual/paste path keeps working |
| File/photo/video/audio picking | none — system document picker (SAF) | picker grants the one chosen file | cancel is silent |
| Save to Downloads | none (MediaStore API 29+, app external dir below) | — | honest error text |
| Delta update install | REQUEST_INSTALL_PACKAGES | system installer confirmation | install does not happen |
| Biometric app lock | USE_BIOMETRIC (normal) | system prompt is the consent | PIN fallback |
| Mesh VPN | VpnService.prepare() consent | system dialog | TUN never comes up |
| Vibration / audio routing | VIBRATE, MODIFY_AUDIO_SETTINGS (normal) | install-time | n/a |

No contacts, SMS, call-log, Bluetooth, exact-alarm or background
location permission is declared or needed.

## Gaps found and fixed in this slice

1. **Screen share would fail on Android 14+.** `CallService` was
   declared `microphone|camera` only, and
   `ScreenCaptureActivity` created the VirtualDisplay with no
   mediaProjection foreground service running and no
   `MediaProjection.Callback` registered — both are hard
   requirements on Android 14+ (SecurityException /
   IllegalStateException). Fixed: manifest type now
   `microphone|camera|mediaProjection`; `CallService` claims the
   mediaProjection type only while sharing (`EXTRA_SCREEN`,
   camera claim dropped first on refusal, screen claim kept);
   `ScreenCaptureActivity` starts the typed service after consent
   and polls `CallService.isScreenTypeActive()` (non-blocking,
   ~3 s bound) before creating the projection, registers the
   callback first, and `onStop` (system stop button) releases
   everything.
2. **Over-privileged media permissions.** `READ_MEDIA_IMAGES/
   VIDEO/AUDIO` and legacy `READ_EXTERNAL_STORAGE` were declared
   in the manifest, Cargo metadata and the Rust list but never
   requested or used — picking is SAF. Removed from all three
   places; a unit test now asserts they stay undeclared.
3. **POST_NOTIFICATIONS requested on API < 33**, where it does
   not exist and reads as denied forever. `runtime_permissions_
   for_sdk` now filters it to API 33+ (local-network stays
   API 37+); below 33 the startup request list is empty.
4. **No repair path for permanently denied permissions.**
   Camera/mic/location/local-network denial text said "turn it
   on in Android Settings" but nothing opened Settings, and
   after permanent denial `requestPermissions` shows no dialog,
   so re-tapping could never fix it. Added
   `android::open_app_permission_settings()` (JNI
   `ACTION_APPLICATION_DETAILS_SETTINGS`) and an always-available
   Android-only Settings button "App permissions (camera, mic,
   location)" EN+BN with an explanatory note. Notification and
   full-screen repair buttons already existed.

## Honest limits

- Compile/test not locally proven for the Rust/Slint parts
  (parallel-agent build-lock contention all day); Java compiled
  with `javac -Xlint:all` against android-36 `android.jar`.
  Integrated fmt/clippy `-D warnings`/workspace test + manual CI
  is the verdict, especially `on_open_app_permissions` generated
  name and the JNI settings intent.
- The mediaProjection type stays claimed until the call ends
  (dropping it mid-call would need the current video state;
  `lastVideo` is preserved for the next start instead).
- Device proof owed: Android 14+ screen share end-to-end,
  system stop button, permanently-denied camera → Settings
  button → grant → call works, API 32 device first launch asks
  for nothing, BN 360px Settings button.

## Push include

`crates/aether-app/android/AndroidManifest.xml`,
`crates/aether-app/Cargo.toml`, `crates/aether-app/src/android.rs`,
`crates/aether-app/src/lib.rs`, `crates/aether-app/ui/app.slint`,
`crates/aether-app/ui/strings.slint`,
`crates/aether-app/android/java/org/aether/CallService.java`,
`crates/aether-app/android/java/org/aether/ScreenCaptureActivity.java`,
`docs/audit/android-permissions.md`.

## 2026-12-21 re-audit (device: "camera/gallery permission not working, mic maybe")

Root causes found in tree, all fixed in this slice (no push):

1. **Video note never requested CAMERA at all** — first use died
   in `create_camera_back` with no dialog. Now request-and-wait
   (`wait_for_camera_permission`) then start the same recording.
2. **Voice note fired the async mic request and opened the
   capture device immediately** — first use always failed before
   the dialog could be answered, grant never retried. Now
   request-and-wait (`wait_for_mic_permission`), auto-start.
3. **QR scan** requested camera then demanded a second tap (and
   its comment falsely said "requested at startup"). Now
   request-and-wait, auto-start scan on grant.
4. **Location**: fine-only grant check looped Android 12+
   approximate-only (coarse) users through the dialog forever;
   now fine OR coarse counts (network fix, labelled honestly),
   and grant auto-runs the same fix.
5. **Manifest drift**: `FOREGROUND_SERVICE_DATA_SYNC` and
   `FOREGROUND_SERVICE_SPECIAL_USE` were in AndroidManifest.xml
   + Cargo metadata but missing from `MANIFEST_PERMISSIONS` /
   `INSTALL_TIME_PERMISSIONS`, invisible to every sync test.
   Added, plus a test parsing XML + Cargo and asserting exact
   set equality with the Rust list.

Verified consistent, no change needed:

- Notifications: POST_NOTIFICATIONS startup (API 33+ only),
  re-requested when the Settings toggle turns on, repair
  buttons for permanent denial + full-screen intent. Toggle is
  real (register/unregister + endpoint clear).
- Gallery/media/storage: no READ_MEDIA_*/READ_EXTERNAL_STORAGE
  by design — photo picker/SAF grants the chosen files;
  save-to-Downloads via MediaStore (API 29+) / app external dir.
  A gallery failure is a picker bug, not a permission bug.
- Bluetooth/nearby: no BLUETOOTH_*/NEARBY_* declared and none
  needed — no BT device picker (speaker/earpiece via
  MODIFY_AUDIO_SETTINGS, system default keeps BT routing), LAN
  discovery removed so no NEARBY_WIFI_DEVICES/local-network.
- Calls (1:1, group, answer) already request-and-wait
  mic/camera; screen share = MediaProjection consent;
  VPN = VpnService.prepare consent; biometric = prompt;
  install = REQUEST_INSTALL_PACKAGES + system confirmation.
- Settings UI: no dummy permission toggles; the only
  permission controls are the real notifications toggle and
  the system-Settings repair buttons (EN/BN).

Honest limits: Android-cfg paths compile-verdict is CI APK job;
device proof owed — fresh install, first tap on Voice / Note /
Scan QR / Use my location each shows the system dialog and
granting starts the action without a second tap; approximate
location grant produces a network-labelled fix.
