# TalkBack bridge — feasibility implementation (2026-12-19)

Solo push: none — integrator includes these files. Device proof
still owed (Gate 0 in `talkback-device-checklist.md` is the
acceptance test); nothing here claims TalkBack is operable on a
phone until that run is recorded.

## The gap

Slint 1.19.1's Android backend
(`i-slint-backend-android-activity`) contains no accessibility
code at all. The UI renders into one native surface; every
`accessible-*` property in `ui/*.slint` (208+ labelled controls,
EN+BN) is inert on Android, while desktop exposes the same tree
through AccessKit. TalkBack found one unlabelled surface.

## What was built

Three parts, no fake layer:

1. **Snapshot** — `crates/aether-app/src/talkback_bridge_app.rs`
   walks Slint's accessible tree through the public
   `ElementHandle` API of `i-slint-backend-testing` 1.19.1
   (pinned to the Slint version; only element traversal is used,
   never its testing backend). Each visible accessible element
   becomes a flat node: physical-pixel bounds clipped to the
   window, Android class name mapped from the Slint role
   (Button/Switch/CheckBox/EditText/SeekBar/… — this is what
   TalkBack speaks as the role), label, value,
   checked/selected/enabled, range info, supported actions.
   Decorative `accessible-role: none` elements never appear;
   same-label/same-rect duplicates collapse to one stop.
   Traversal needs Slint debug info in generated code, so
   `build.rs` enables it for Android targets (any profile) and
   host debug builds (the integration test), not desktop
   release.
2. **Java virtual hierarchy** —
   `crates/aether-app/android/java/org/aether/TalkBackBridgeView.java`:
   a transparent, touch-transparent overlay in the decor view
   (not clickable, `onTouchEvent` returns false, not alpha-0 —
   an invisible host's virtual tree is skipped) whose
   `AccessibilityNodeProvider` serves the snapshot as virtual
   views. Swipe order is snapshot order = Slint tree order.
   Virtual accessibility focus is tracked in Java and dropped
   when its node vanishes.
3. **Actions back** — TalkBack click, scroll forward/backward
   (slider increment/decrement), expand and set-text forward
   through a RegisterNatives JNI callback (same pattern as the
   push natives) into a bounded queue; a 300 ms timer on the
   Slint event-loop thread drains it and invokes the element's
   own `accessible-action-*` callback. Java never calls Slint
   directly. Stale node ids are dropped, never guessed.

Live regions: label changes announce (polite queues, assertive
interrupts); a newly appearing polite region only records its
baseline so opening a screen does not read every status line.
Password fields carry `accessible-id: "aether-password"` (14
inputs in `app.slint`); the bridge marks them password and
never puts their value in the snapshot — `ElementHandle`
exposes no input type, so the marker is the reliable signal.

Cost when TalkBack is off: the timer checks
`AccessibilityManager.isEnabled()` and does nothing else — no
tree walk, no snapshot. Turning TalkBack off clears the Java
tree. A periodic (~3 s) forced re-push plus install retry
covers the asynchronous Java view install dropping an early
push.

## Verification done here

- Java: `javac -Xlint:all` clean against android-36 `android.jar`
  (deprecated `obtain()`/`addAction(int)` forms are the
  minSdk-26 spellings, suppressed with a comment).
- Rust unit tests in the module: role→class mapping, bounds
  clipping/offscreen drop, live-region announce rules, JSON
  wire format, action queue bounds/stale-id drop.
- Host integration test `tests/talkback_snapshot.rs`: real
  `AppWindow` headless, snapshot has >10 labelled bounded
  nodes, chats tab activatable, no password value, JSON parses.
- Integrated compile/CI + device TalkBack run: **owed**.
  In particular `i-slint-backend-testing` as a production
  dependency on the Android target is unproven until CI
  cross-compiles it, and the overlay's touch fall-through and
  explore-by-touch behaviour need a phone.

## Honest limits / next slices

- **Flat hierarchy**: no container nesting, headings or
  landmarks; swipe walks every materialised element. Slint
  landmark roles exist but the UI does not declare them yet.
- **Polling, not events**: 300 ms while an accessibility
  service is enabled. The Android backend has no repaint hook
  to subscribe to; bounds can lag one poll during scroll.
- **Scroll containers** expose no scroll actions; TalkBack
  swipe reaches materialised rows only, two-finger scroll is
  not wired to Flickable/ListView.
- **Text fields**: set-text works; cursor/selection actions,
  hint text and input-type (password via marker only) are not
  exposed. Double-tap on a field does not focus the Slint
  input yet — typing still needs a touch tap first. This is
  the biggest remaining operability gap.
- **Long-press actions** (message options, chat-row menu) have
  no TalkBack custom-action mapping yet.
- **Focus survival**: virtual focus is by snapshot id; a
  reordered tree can move focus. Stable ids need an identity
  the accessible tree does not currently expose.
- Upstream check still applies: if a Slint newer than 1.19.1
  ships Android accessibility, prefer it and delete this
  bridge (latest-everything rule).

## Files for the integrator

- `crates/aether-app/src/talkback_bridge_app.rs` (new)
- `crates/aether-app/android/java/org/aether/TalkBackBridgeView.java` (new)
- `crates/aether-app/tests/talkback_snapshot.rs` (new)
- `crates/aether-app/src/lib.rs` (module + `install` in `run_app`)
- `crates/aether-app/Cargo.toml` (`i-slint-backend-testing`
  production dependency; `Cargo.lock` edge refresh needed)
- `crates/aether-app/build.rs` (debug info Android/host-debug)
- `crates/aether-app/ui/app.slint` (14 password markers)
- this doc; `talkback-device-checklist.md` Gate 0 updated
