# Slice 1/10 — CI geometry test fix + workspace test audit

## CI run #6 failure (raw log)
Only Test job failed: `call_screen_video_fills_narrow_phone_and_controls_visible`
at `crates/aether-app/tests/call_screen_geometry.rs:126`:
"bottom controls should reach the left edge, leftmost painted x is 60".
Format/Clippy/Android cross-check passed.

## Root cause
Signal-style call controls are centred pills over a translucent
scrim — by design they do not paint edge-to-edge at 360px. The old
assertion required left-edge reach, contradicting the Signal UI
redesign. Leftmost painted x=60, rightmost symmetric.

## Exact fix (already present in tree, verified by reading file)
`assert_controls_visible` in
`crates/aether-app/tests/call_screen_geometry.rs` now asserts:
- red End-call pixels > 500 in bottom strip
- `counts.min_x <= 80` ("start near the left", actual 60)
- `counts.max_x >= 280` ("reach near the right")
with comment explaining centred-pill design. This guards controls
visible + roughly symmetric + spanning most of 360px, without
requiring edge-to-edge paint.

## Workspace test audit
Full `cargo test --workspace --all-targets` running locally
(shared VM, 10 parallel slices, RAM-tight). Result appended below
when complete. CI run #5 evidence: 1107 passed / 1 failed (the
geometry assertion above, since fixed); run #6: aether-app lib
98 passed, same single geometry failure, remaining binaries
stopped by fail-fast.

## Integration note
Do not push alone — main coordinator integrates. No other files
changed by this slice.

## Local run note (2026-12-19)
Full workspace test in shared target dir blocked 37min on cargo
file lock (3s CPU) — 10 parallel slices contending. Killed and
reran geometry test alone with CARGO_TARGET_DIR=.aether-geo-target.
Coordinator: use ONE cargo invocation / separate target dirs per
slice; CI is the authoritative full-suite verdict.

## Local geometry rerun result
Failed to compile locally: `rustc-LLVM ERROR: IO failure on
output stream: Disk quota exceeded` (bindgen, read-fonts) in
.aether-geo-target — VM disk quota, not a code/test failure.
Geometry fix itself verified in-tree; CI remains authoritative.
Coordinator: clean separate target dirs (.aether-*-target, several
GB each) to recover quota before local builds.
