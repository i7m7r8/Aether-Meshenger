# Android API 37 (Android 17) audit — targetSdk 37

Date: 2026-12-19. Scope: `ACCESS_LOCAL_NETWORK` for LAN/mDNS,
targetSdk 37 behaviour changes, manifest + runtime request flow
EN+BN. No solo push — integrator owns push/CI.

## The blocker (fixed in tree)

targetSdk was bumped 34 → 37 (latest-2026 slice) in
`AndroidManifest.xml` + `Cargo.toml` metadata, but
`ACCESS_LOCAL_NETWORK` was neither declared nor requested, and
`TARGET_SDK_VERSION` in `crates/aether-app/src/android.rs` still
said 34.

Per Android Developers ("Local network permission", crawled
2026-12-19): starting Android 17 (API 37), local-network
protection is enforced for apps targeting 37+. LAN traffic —
outgoing/incoming TCP, UDP unicast/multicast/broadcast, raw-socket
mDNS/SSDP, `NsdManager`, `.local` resolution — is blocked by
default until the user grants the `ACCESS_LOCAL_NETWORK` runtime
permission (NEARBY_DEVICES group; a prior nearby-devices grant
pre-grants it). TCP typically times out, UDP gets `EPERM`.
Internet/mobile traffic and LAN DNS (port 53) are unaffected.
Apps targeting <37 keep an implicit grant via `INTERNET`; Google
says not to request the permission before targeting 37.

That is exactly Aether's same-WiFi path: mDNS discovery
(mdns-sd raw sockets + multicast lock), LAN peer sockets
(canonical 42420), LAN broadcast/NSD-style discovery. Without
this fix, an Android 17 device would silently lose LAN
discovery and direct LAN routes while internet P2P kept working
— the same "online but nothing arrives on WiFi" shape as the
Kotlin frag-cap/endpoint bugs, this time OS-enforced.

Path A (system pickers: NsdManager `FLAG_SHOW_PICKER`, Cast
output switcher) does not fit: Aether needs broad, persistent,
bidirectional LAN access to arbitrary peers, not one
user-picked device. Path B (broad runtime permission) is the
correct path.

## Changes made

1. **Manifest** (`crates/aether-app/android/AndroidManifest.xml`):
   declares `android.permission.ACCESS_LOCAL_NETWORK` with an
   explanatory comment. Mirrored in `crates/aether-app/Cargo.toml`
   `[[package.metadata.android.uses_permission]]` (the two must
   stay in sync; manifest wins at package time).
2. **Runtime flow** (`crates/aether-app/src/android.rs`):
   - `TARGET_SDK_VERSION` 34 → 37 (was stale; also the JNI
     SDK-read fallback).
   - `LOCAL_NETWORK_PERMISSION` + `LOCAL_NETWORK_PERMISSION_SDK = 37`
     constants; permission added to `MANIFEST_PERMISSIONS`
     (plus the previously missing `REQUEST_INSTALL_PACKAGES`)
     and to `RUNTIME_PERMISSIONS`.
   - `runtime_permissions_for_sdk(sdk)` includes it **only on
     API 37+**; below 37 it is never requested (implicit grant,
     per Google guidance). Startup `request_runtime_permissions`
     therefore asks on Android 17+ only, in the same dialog batch
     as camera/mic/notifications/media. Note: Android may not
     re-prompt if NEARBY_DEVICES was already granted, and the
     platform reset-counter gives extra re-ask chances after a
     denial once rationale is shown.
   - `local_network_access_granted()`: true on desktop and
     API <37; on 37+ reflects the real grant. Denial/revocation
     must be handled gracefully — LAN blocked, internet fine.
   - Tests updated: SDK 33–36 exclude it, 37–38 include it,
     declared-and-unique sweep now covers 36/37,
     `sdk_levels_match_the_manifest` expects 37.
3. **EN+BN rationale/status**:
   - `ui/strings.slint`: `local-network-rationale`,
     `local-network-denied` (EN+BN).
   - `src/lib.rs`: `local_network_denied_text(state)` overrides
     the mDNS status (both `set_mdns_status_from_snapshot` and
     `refresh_mdns_status`) with the honest EN/BN denied text
     (Settings → Apps → AetherMesh → Permissions → Nearby
     devices, or invite instead) instead of claiming LAN
     discovery works. Status refreshes on the existing 30 s
     cadence, so granting in Settings is picked up without
     restart; the next launch re-requests if still missing.

## Other targetSdk 37 behaviour changes — applicability

Checked against Android Developers "Behavior changes: Apps
targeting Android 17 or higher" + "all apps" (crawled
2026-12-19) and grepped the tree:

| Change | Applies? | Evidence / action |
|---|---|---|
| Local network permission | **Yes — fixed above** | mDNS + LAN sockets |
| Large-screen (sw≥600dp) orientation/resizability/aspect-ratio restrictions ignored, opt-out removed | No code change; **device test owed** | Manifest sets none of `screenOrientation`/`resizeableActivity`/`min|maxAspectRatio`; no `setRequestedOrientation` anywhere. Slint UI must still be eyeballed on tablet/foldable/desktop-mode landscape — Signal UI at 360px was the design target. |
| Lock-free `MessageQueue` | No | No reflection on `MessageQueue` internals. |
| `static final` fields unmodifiable (reflection throws, JNI `SetStatic*Field` crashes) | No | No `set_static_field`/SetStatic usage; Java helpers' `static final` constants are only read. |
| RemoteViews/widget + custom notification view memory limits | No | No widgets/RemoteViews; notifications are standard. |
| ECH for TLS (target 37+) | No action | Platform TLS only; Aether traffic is QUIC/iroh + pinned update downloads. No `networkSecurityConfig`/`domainEncryption` present. |
| Per-app keystore key limit (50k, target 37+) | No | One store key in Android Keystore; nowhere near limit. |
| Background audio hardening (all apps) | Watch | Call audio goes through foreground `CallService` (microphone\|camera) + `setCommunicationDevice` (API 31+) / `setSpeakerphoneOn` below; no background playback/focus abuse. Verify call audio on Android 17 device. |
| App memory limits (all apps, QPR2 reason code) | Watch | Rust+Slint footprint; nothing to change pre-emptively. Crash-capture/diagnostics should note `REASON_MEMORY_LIMITER` if seen. |
| SMS OTP delay, cross-profile loopback block | No | No SMS; loopback is same-profile only. |
| Config-change recreation defaults | No | Manifest `configChanges` already lists orientation/keyboard/screenSize/uiMode etc.; activity not recreated for those. |

## Remaining gaps / integrator checklist

- **Compile/test not locally proven** (parallel-agent VM
  saturation, as with sibling slices): run integrated
  `cargo fmt --check`, clippy `-D warnings`,
  `cargo test -p aether-app android::` (permission tests),
  Android cross-check. `local_network_access_granted` is
  cfg-split Android/desktop like `location_permission_granted`.
- **CI platform still android-34** (`.github/workflows/rust-ci.yml`
  + `docs/rust-ci-workflow.yml`: `platforms;android-34`,
  build-tools/NDK pins from latest-2026 report). The permission
  is a manifest string + runtime `requestPermissions` by name,
  so no compileSdk 37 API surface is used and the APK builds
  against platform 34 — but for a true API 37 build, integrator
  should bump platform to android-37.0 + build-tools 37.0.0 via
  browser workflow edit (snapshot push cannot do workflows),
  then verify aapt2 accepts `ACCESS_LOCAL_NETWORK` and the
  packaged manifest shows targetSdk 37 + the permission
  (`aapt2 dump permissions`).
- **Device test owed (Android 17, target 37)**: fresh install →
  permission dialog includes Nearby devices/local network →
  grant → same-WiFi mDNS finds peer, message/call over LAN;
  deny → EN/BN denied status in Settings, internet P2P still
  works, invite path works; grant later in system Settings →
  status clears within ~30 s; revoke → LAN stops, no crash.
  Also Android ≤16 device: no local-network prompt, LAN works.
- **Play policy**: from 2026-08-25 (per Play announcement
  reported 2026-10-29) apps targeting 37+ using this permission
  need a Play Console declaration. Aether distributes via
  GitHub Releases today; only relevant if Play listing happens.
- Rationale UI: strings exist; a pre-prompt rationale sheet
  (Signal-style) before the system dialog is not wired — the
  startup batch request fires directly. Acceptable v1; revisit
  if denial rates hurt LAN discovery.
