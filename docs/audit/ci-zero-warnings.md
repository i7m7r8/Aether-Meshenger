# CI zero-warnings audit — all jobs (2026-12-19)

Scope: `.github/workflows/rust-ci.yml` (6 jobs), workspace lint config,
`crates/*/Cargo.toml`, build scripts, Java glue, Python tools.
No push from this slice; workflow edits need the signed-in browser
(GitHub App lacks workflows permission), so recommendations below are
for the coordinator/owner to apply there.

## Enforcement already in place (verified in tree)

- Global env `RUSTFLAGS: "-D warnings"` — every job that compiles Rust
  (clippy, test, android-check, android-apk incl. `cargo ndk build`
  and `cargo apk2 build`) fails on any rustc warning in workspace code.
- Global env `SLINT_COMPILER_DENY_WARNINGS: "1"` — Slint diagnostics
  fail the build in every job compiling `ui/app.slint`
  (see `slint-compile-zero-warnings.md`).
- Clippy job: `cargo clippy --workspace --all-targets -- -D warnings`.
- Workspace lints inherited by all 8 crates (`[lints] workspace = true`
  in every `crates/*/Cargo.toml`): `unsafe_code = warn`,
  `clippy::all = warn`, `clippy::pedantic = warn` — all promoted to
  errors by `-D warnings`.
- Only one `build.rs` (aether-app); it emits no `cargo:warning`.
- `cargo metadata --no-deps` is clean (no manifest warnings, no
  `[patch]`/`[replace]` sections).
- No crate declares `[features]`, so `--all-features` would currently
  be a no-op (see gap 2).

## Per-job verdict

| Job | Rust warnings denied | Other warning surfaces NOT denied |
|---|---|---|
| Format | n/a (fmt `--check` fails on diff) | Slint files not format-checked |
| Clippy | yes, `--all-targets`, pedantic | doctests not linted; nursery allowed |
| Test | yes via RUSTFLAGS, `--all-targets` | **doctests not run** (`--all-targets` excludes them); test-binary runtime warnings (e.g. libtest) not denied |
| Android cross-check | yes via RUSTFLAGS | **no `--all-targets`**: cfg(test)/bench/example code for Android never checked; desktop excluded |
| Android APK | yes via RUSTFLAGS (lib build + apk2) | **javac warnings** in 13 Java glue files (no `-Werror`); aapt2/apksigner/linker warnings pass; `cargo install cargo-ndk/cargo-apk2` inherits RUSTFLAGS (deps are cap-lints=allow, so safe but slow/fragile) |
| Release | n/a | Python tools run without `-W error`; shell steps not shellchecked; `gh` warnings pass |

## Update 2026-12-19: rustdoc links

Intra-doc links were a ninth hole of the same class: only rustdoc
resolves them and no job ran `cargo doc`. Audit found 25
broken/private links in public docs, all fixed in tree, and the
test job gained
`RUSTDOCFLAGS="-D warnings" cargo doc --workspace --lib --no-deps`
(`--lib` avoids the `aether` bin/lib output-filename collision).
See `rustdoc-intra-doc-links.md`. Workflow push still needs the
signed-in browser.

## Gaps, in priority order

1. **Doctests escape both clippy and test.** Several crates carry
   fenced code blocks in doc comments (aether-crypto identity/noise/
   persist, aether-media voice/video/sframe, aether-app qr_scan/
   backup_stream). `cargo test --workspace --all-targets` does not
   run doctests, so a warning (or failure) there is invisible.
   Fix: add `cargo test --workspace --doc` step to the test job
   (RUSTFLAGS already denies warnings in doctest builds).
   **Applied in tree 2026-12-19** (`.github/workflows/rust-ci.yml`
   + `docs/rust-ci-workflow.yml` copy; workflow push still needs the
   signed-in browser). Static audit same day: all 15 opening fenced
   blocks in doc comments across the 8 crates are `text`/`json`
   (14 + 1), zero Rust doctest examples, no indented-code doctests,
   no `include_str!` doc includes — so no doctest example can emit a
   compile warning today; the new step guards future examples and
   lib compilation under `--doc`. Local `cargo doc`/`--doc` run was
   blocked on the shared target-dir lock (parallel agents), so
   integrated CI is the verdict.
2. **Android cfg(test) code unchecked.** android-check runs plain
   `cargo check` (lib+bins only). Android-only test code can rot with
   warnings/errors no job sees. Fix: add `--all-targets` to the
   android-check command (still `--exclude aether-desktop`).
3. **Java glue warnings pass.** ~~13 files under
   `crates/aether-app/android/java/org/aether/` compile via
   cargo-apk2 without `-Werror`.~~ Fixed 2026-12-19: android-check
   runs `javac -Xlint:all -Werror` against the API 37.2
   android.jar (workflow mirror + browser landing), and the
   deprecation sweep modernised TalkBackBridgeView (constructors
   API 30+, AccessibilityAction constants, setChecked(int)
   API 36+); remaining deprecated calls are pre-API fallbacks
   inside narrowly-scoped `@SuppressWarnings` helpers only.
   Local proof: `-Xlint:all -Werror` clean vs android-36 jar;
   underlying suppressed deprecations 32 -> 16.
4. **Nursery lints allowed** (`nursery = allow` in workspace lints).
   Deliberate (nursery lints are unstable-quality), but it means
   "zero warnings" excludes that group. Keep, but say so — or promote
   selected nursery lints individually.
   Update 2026-12-19: 21 nursery lints promoted individually to
   `warn` (grep-provable clean or sites fixed); the rest stays
   allowed pending full app/media/messaging counts. See
   `nursery-lints.md`.
5. **216 `#[allow(...)]` attributes** in tree, 0 `#[expect(...)]`.
   Allows never warn when the lint stops firing, so stale allows
   accumulate silently. Converting to `#[expect]` makes stale
   suppressions fail CI (`unfulfilled_lint_expectations` is warn by
   default, denied by RUSTFLAGS). Mechanical, do crate by crate;
   `allow(dead_code)` sites (push.rs, call_screen_geometry.rs,
   lib.rs JNI entries, store.rs) deserve first look — dead code
   should be wired or deleted, not allowed, per production rule.
6. **Dependency warnings are capped** (cargo cap-lints=allow for
   non-path deps) — `-D warnings` cannot see them. Nothing to do;
   note as honest limit. Same for proc-macro-generated code outside
   workspace crates.
7. **Non-Rust tool warnings**: apt-get/sdkmanager output, GitHub
   Actions deprecation annotations (checkout v7 / upload-artifact v7 /
   download-artifact v8 / rust-cache v2 are current), Python
   `DeprecationWarning` in tools/make_delta.py +
   make_update_manifest.py (release job), linker warnings in the
   APK job. Cheap hardening: `PYTHONWARNINGS=error` on the two
   release-job python calls; leave apt/sdkmanager (noise, not ours).
8. **Future features**: no `[features]` today; when one is added,
   clippy/test without `--all-features` will miss feature-gated
   warnings. Add `--all-features` to clippy + test now as a
   future-proof no-op.

## Current tree state at audit time

- `cargo fmt --all -- --check`: **one diff** —
  `crates/aether-push/src/notifier.rs:337` (parallel slice in
  flight). Coordinator must re-run fmt at push time, as before.
- Integrated clippy/test/Android compile not locally proven (shared
  target-dir lock contention from parallel agents); CI is the verdict.

## Recommended workflow diff (browser edit, one commit)

- clippy: `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- test: `cargo test --workspace --all-targets --all-features` plus
  new step `cargo test --workspace --doc`
- android-check: `cargo check --workspace --exclude aether-desktop
  --all-targets --target aarch64-linux-android`
- release job python calls: prefix `PYTHONWARNINGS=error`
- Optional: javac `-Werror` check step for the Java glue.

None of these weaken anything; each closes a hole where a warning
currently passes green.
