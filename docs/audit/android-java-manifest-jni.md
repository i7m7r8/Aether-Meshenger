# Android Java / manifest / permissions / JNI audit (2026-12-19)

Scope: 17 Java files, AndroidManifest.xml, Cargo android metadata,
Rust JNI in android.rs / push.rs / talkback_bridge_app.rs.

## Blockers found and fixed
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

## Verified clean
- Manifest permissions == Cargo uses_permission (21, exact set).
- 11 manifest components, all Java files exist; exported only
  NativeActivity, PushReceiver (token-checked), MeshVpnService
  (BIND_VPN_SERVICE), RaiseToForegroundService (UnifiedPush spec).
- All 15 Java native methods registered with exact signatures;
  all Rust->Java static calls match Java declarations.
- javac -Xlint:all -Werror (JDK21, android-36 jar): zero warnings.
- No READ_MEDIA/storage permission; SAF picker only.

## Limits
- Local jar android-36, CI android-37.2 javac step is verdict.
- Cold-process push replay and VPN consent need device proof.
- Prepush guard at audit time blocked only on parallel
  channels_v2 manifest drift, not these files.
