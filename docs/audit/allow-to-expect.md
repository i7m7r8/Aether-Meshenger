# allow → expect stale-suppression audit

`#[allow(...)]` hides a lint forever, even after the code that
triggered it is gone. `#[expect(...)]` (stable since Rust 1.81)
warns with `unfulfilled_lint_expectations` when the lint no longer
fires, so stale suppressions surface in the zero-warnings CI
(`cargo clippy --workspace --all-targets -- -D warnings`) instead
of rotting silently.

## What changed

Starting point: 222 `allow` attributes (plus 7 more that landed in the restored DHT mailbox/storage-check files during the audit, converted the same way) across `crates/`.

- **209 clippy allows → `expect`**: every `#[allow(clippy::…)]`
  and `#![allow(clippy::…)]` (cast_possible_truncation ×62,
  cast_precision_loss ×40, too_many_lines ×29,
  too_many_arguments ×34, cast_sign_loss ×27, large_futures ×24,
  needless_pass_by_value ×11, cast_possible_wrap ×8,
  struct_excessive_bools ×7, many_single_char_names ×3,
  manual_is_multiple_of ×2, case_sensitive_file_extension_comparisons
  ×2, result_large_err ×2 crate-wide, fn_params_excessive_bools,
  await_holding_lock, trivially_copy_pass_by_ref). All of these
  lints are in the workspace-enabled groups (`clippy::all` +
  `clippy::pedantic` warn; `large_futures` is pedantic, verified
  against clippy 1.100's lint list — it is *not* nursery, so the
  workspace `nursery = allow` does not suppress it and the
  expectation can be fulfilled).
- **3 `cfg_attr(…, allow(dead_code))` → `expect(dead_code)`**
  (stories_app, app lib, crypto persist): the cfg already scopes
  the suppression to exactly the configuration where the item is
  dead, so the expectation is fulfilled there and absent elsewhere.
- **3 field-level `allow(dead_code)` → `expect(dead_code)`**
  (push.rs `id` fields ×2, store.rs `path`): never read on any
  target where they exist, so dead_code always fires.
- **2 stale allows deleted outright**: audio_quality.rs had
  `#[allow(cast_possible_truncation, cast_sign_loss)]` on
  `(next & 0xFFFF) as u16`. Clippy proves the mask fits in u16 and
  emits neither lint (verified standalone with clippy-driver
  1.100), so the suppression was already dead weight; converting
  it to `expect` would have failed CI, correctly revealing it as
  stale. Deleted instead.

Result: 215 `expect` attributes, 12 `allow` attributes remain.

## Deliberately kept as `allow` (12)

Module-declaration suppressions whose fulfilment depends on target
or test configuration — `expect` would warn `unfulfilled` on the
configuration where the item is used / the unsafe code is cfg'd
out, breaking the other target's zero-warnings build:

- app lib.rs: `mod android`, `mod invite_qr`, `mod qr_scan`,
  `mod libcxx_hash_memory`, `mod push` (dead_code / unsafe_code —
  live on Android or in host tests, dead on the other side),
  `mod mesh_vpn_app` (unsafe_code, Android TUN fd path).
- media lib.rs: `android_vp8`, `android_audio`, `android_camera`,
  `android_player` (unsafe_code FFI boundaries, Android-gated).
- call_screen_geometry.rs: `#![allow(dead_code)]` (items used by
  different test/app configurations).

## Honest limits

- Local clippy verification was blocked by parallel-agent
  build-directory/package-cache locks (220 s timeout, no compiler
  output), the usual contention in this tree. Standalone
  clippy-driver checks confirmed the two behaviours the conversion
  relies on: float→unsigned casts fire both
  cast_possible_truncation and cast_sign_loss (so the multi-lint
  cast combos are fulfilled), and the masked `as u16` casts fire
  neither (stale, deleted). The integrated CI clippy job is the
  verdict for the remaining 215 expectations — any other stale
  suppression will now fail that job by name instead of hiding,
  which is the point; fix by deleting the attribute, not by
  reverting to `allow`.
- Attributes inside `cfg(target_os = "android")` code are not seen
  by host clippy; plain rustc does not emit
  unfulfilled_lint_expectations for clippy tool lints, so the
  Android check job is unaffected either way.
- No solo push; integrator includes the 53 touched .rs files plus
  this doc, and re-runs fmt at push time (parallel slices were
  editing some of the same files; pre-existing fmt diffs in e.g.
  store.rs are not from this slice — the rename itself is
  fmt-neutral).
