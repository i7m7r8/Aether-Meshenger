# Slint compile — zero warnings audit (2026-12-19)

Scope: `crates/aether-app/ui/` — `app.slint` (10,406 lines, the file
`build.rs` compiles) plus its import graph `components.slint`,
`icons.slint`, `strings.slint`, `theme.slint`. Slint 1.19.1.

## Method

Compiled `ui/app.slint` with the real Slint compiler via a minimal
`slint-build = "=1.19.1"` harness (same call `crates/aether-app/build.rs`
makes), with `SLINT_COMPILER_DENY_WARNINGS=1` so any Slint diagnostic —
warning or error — fails the build. This is stricter than the app build,
where Slint warnings surface only as `cargo:warning` lines.

## Finding fixed

The tree did not compile at all:

- `app.slint:9542` — whiteboard text label used
  `font-size: label.size * parent.parent.width / 10000;`
  Slint elements have no `parent` property, so this was two errors
  ("Element 'Rectangle' does not have a property 'parent'" and the
  resulting float-to-length conversion failure).
- Fix: the board `Rectangle` now has id `canvas-board`, and the label
  reads `font-size: label.size * canvas-board.width / 10000;`
  (`label.size` is float, board width is length, product is length).
  No other `parent.parent` exists in `ui/`.

Earlier layout-stretch warnings seen in a previous harness log
(`x: 20px` inside stretching layouts, around old lines 8964–9150) are
gone from the current tree — fixed by parallel slices before this audit.

## Result

Re-ran the harness with `SLINT_COMPILER_DENY_WARNINGS=1` after the fix:
exit 0, no diagnostics. **Zero Slint warnings, zero errors** in
`app.slint` and its import graph at audit time
(app.slint md5 `0ceee8740af50a5c30decf0a1f498917`).

## Honest limits

- `ui/main.slint` is an unimported 8-line stale-file-overwrite stub
  (Window + title only); a separate compile attempt timed out on the
  shared cargo package-cache lock, so it was inspected, not compiled.
- This proves Slint compilation only. Rust-side use of the generated
  API (property/callback names in `lib.rs`) is the integrated
  fmt/clippy/test + CI verdict, as with every parallel slice.
- Parallel agents edit `app.slint` continuously; re-run the deny-warnings
  harness at integration time.

## CI wiring (2026-12-19, follow-up slice)

Done — `SLINT_COMPILER_DENY_WARNINGS: "1"` is now in the global `env:`
block of `.github/workflows/rust-ci.yml` (and its identical mirror
`docs/rust-ci-workflow.yml`), next to `RUSTFLAGS: "-D warnings"`, so the
zero-warnings rule covers the Slint compiler in every job that compiles
`ui/app.slint` through `crates/aether-app/build.rs` (clippy, test,
android-check, android-apk). The fmt and release jobs never invoke
slint-build, so the variable is inert there.

Semantics verified against the vendored `slint-build` 1.19.1 source
(`lib.rs`, `compile_resolved`): info diagnostics are stripped first,
then any remaining diagnostic fails compilation if the variable is
merely present — any value counts, including `"0"`; unset it to opt
out locally. Without it, Slint warnings only print as `cargo:warning`
lines and the build passes, which is how layout warnings previously
slipped through.

One cache trap closed in the same slice: slint-build does **not** emit
`cargo:rerun-if-env-changed=SLINT_COMPILER_DENY_WARNINGS`, so a cached
build-script output (warm `target/`, restored rust-cache) would skip
the check when the variable toggles. `crates/aether-app/build.rs` now
emits that line itself before calling `slint_build::compile`.

Integrator notes: workflow-file changes cannot go through the GitHub
App snapshot push (no workflows permission) — this env block needs the
signed-in browser route, same as previous `rust-ci.yml` edits; the
`docs/rust-ci-workflow.yml` mirror and `build.rs` ride the normal push.
First CI run after landing is the proof: expect clippy/test/android
jobs to fail on any Slint warning exactly like a rustc warning. Local
reproduction: `SLINT_COMPILER_DENY_WARNINGS=1 cargo clippy --workspace
--all-targets -- -D warnings` (see README quick start).
