# Android Java / manifest / permissions / JNI audit (2026-12-19, reaudit 2026-12-20)

Scope: 17 Java files, AndroidManifest.xml, Cargo android metadata,
Rust JNI in android.rs / push.rs / talkback_bridge_app.rs.

## Reaudit 2026-12-20 — blockers found and fixed
1. UnifiedPush distributor discovery always empty on API 30+:
   `PushConnector.discoverDistributors` queries broadcast
   receivers for `org.unifiedpush.android.distributor.REGISTER`,
   but the manifest had no `<queries>` declaration, so package
   visibility hid every distributor and push registration could
   never start. Added the `<queries>` intent to the manifest
   plus a manifest regression assertion in android.rs tests.
2. ScreenCaptureActivity process-death crash: recreated after
   process death, the static width/height are 0 and the
   `onFrame` native is unregistered — the consent dialog
   relaunched, then a zero-size ImageReader / UnsatisfiedLinkError
   crashed capture. onCreate now finishes immediately when the
   size statics are unset, and the frame listener catches
   UnsatisfiedLinkError and stops capture instead of crashing
   every frame.

## Reaudit 2026-12-20 — verified clean
- Manifest permissions == Cargo uses_permission ==
  MANIFEST_PERMISSIONS in android.rs (20, exact set).
- 12 manifest components, all Java classes exist; exported only
  NativeActivity, PushReceiver (token-checked), MeshVpnService
  (BIND_VPN_SERVICE), RaiseToForegroundService (UnifiedPush spec).
- All 15 Java native methods registered with exact signatures
  (PushReceiver 5, NotificationActionReceiver 6,
  NotificationOpenActivity 2, ScreenCaptureActivity onFrame,
  TalkBackBridgeView nativeAction); scripted cross-check of
  every Rust->Java static call signature against the Java
  declarations: no mismatches (framework calls excluded).
- Runtime permissions: startup POST_NOTIFICATIONS (API 33+) +
  ACCESS_LOCAL_NETWORK (API 37+) only; camera/mic/location
  on demand; no READ_MEDIA/storage (SAF picker only).
- CallService claims the narrowest FGS type set with
  SecurityException fallback (mic-only retry), so an audio-only
  user without CAMERA granted does not crash on Android 14+.
- AetherFileProvider: canonical-path + servable-dir allowlist,
  read-only, exported=false.
- javac -Xlint:all -Werror (JDK 21, android-36 jar): zero
  warnings after the fixes; manifest XML well-formed;
  rustfmt --check clean on touched Rust.

## Blockers found and fixed (2026-12-19)
1. Cold-process UnifiedPush crash + loss: PushReceiver called
   natives unguarded; a broadcast waking a dead process hit
   UnsatisfiedLinkError after the ACK was sent. Now all five
   events queue via PushNotifications.queuePendingAction
   (push_endpoint/push_message/push_failed/push_unregistered/
   push_temp) and Rust replays them in start_push.
2. Pending-action text never decoded: consumePendingActions
   only decoded base64 text for 3-field lines, but the writer
   emits 4 fields (with timestamp) — queued reply text and
   call-back group/video were silently empty. Fixed to >=3.
3. Mesh VPN consent never requested: VpnService.prepare was
   called nowhere, so establish() always returned null first
   use. start_mesh_vpn_service now launches the consent intent
   and returns false; caller retries after approval.

## Limits
- Local jar android-36, CI android-37.2 javac step is verdict.
- Cold-process push replay, VPN consent, distributor discovery
  with a real distributor installed, and screen-share process
  death need device proof.
