# Latest-everything audit — late Dec 2026 (2026-12-19)

Owner rule: most latest Rust/deps/libs, no backdated piece, no 2021 format.
Sources: crates.io max_stable_version per direct dep (queried 2026-12-19),
local rustc 1.100.1, web check for Rust/Android/Actions latest.

## Applied in tree (manifests only, no solo push)
- Edition 2021 -> 2024, resolver 2 -> 3, rust-version 1.80 -> 1.100,
  rustfmt edition 2024, new rust-toolchain.toml pinning 1.100.1
  (+rustfmt/clippy, aarch64+armv7 android targets).
- targetSdk 34 -> 37 (Cargo.toml metadata + AndroidManifest).
  WARNING: API 37 LAN/mDNS needs ACCESS_LOCAL_NETWORK runtime
  permission audit before release; behaviour-change test owed.
- Requirement bumps to latest stable lines:
  rand 0.8->0.10, sha2 0.10->0.11, hkdf 0.12->0.13,
  chacha20poly1305 0.10->0.11, x25519-dalek 2->3, ed25519-dalek 2->3,
  blake3 1.5->1.8, zeroize 1.7->1.9, subtle 2.5->2.6,
  tokio 1->1.54, uuid 1.8->1.29, iroh/iroh-dns 1.5->1.7,
  mdns-sd 0.22->0.23, if-addrs 0.15->0.16, webrtc/rtc 0.21->0.21.4,
  xcap 0.9->0.10, rqrr 0.10->0.11, base64 0.22->0.23,
  android-native-keyring-store 1->2, slint/slint-build/testing 1.19->1.19.1.
- Cargo.lock NOT regenerated here (parallel slices thrash target/lock);
  coordinator must run `cargo update` then fmt/clippy/test/android-check.
  Patch-level lock updates then available: android-activity 0.6.2,
  blake3 1.8.9, jni 0.22.5, ml-kem 0.3.8, serde 1.0.230,
  serde_json 1.0.157, tokio 1.54.2, tracing 0.1.45,
  tracing-subscriber 0.3.24, sha2 0.11.3, rand 0.10.5, xcap 0.10.2,
  mdns-sd 0.23.1.

## Already latest (locked == crates.io max stable)
anyhow 1.0.105, arboard 3.7.0, argon2 0.6.0, async-trait 0.1.92,
bytes 1.12.2, cpal 0.18.2, dirs 7.0.0, flate2 1.1.11, futures 0.3.34,
image 0.25.10, keyring 4.2.0, keyring-core 1.1.0, mainline 8.0.1,
ml-dsa 0.1.3, n0-future 0.3.2, nokhwa 0.10.11, opus 0.4.0,
pkarr 9.0.0, png 0.18.1, qrcode 0.15.0, reqwest 0.13.5,
robius-file-picker 0.3.1, rsa 0.10.0, slint 1.19.1, tempfile 3.27.0,
thiserror 2.0.21, url 2.5.9, uuid 1.29.3, vp8-encoder/decoder 0.1.3,
zeroize 1.9.2. Slint 1.19.1 IS latest (2026-11-24).
Old-looking but latest upstream: ndk 0.9.0 / ndk-sys 0.6.0 (2024),
subtle 2.6.1 (2024) — no newer release exists; not backdated pins.

## NOT upgraded — needs dedicated migration slice
- redb 2.6.4 -> 5.0.1 (latest): three majors. Store format/API risk;
  must audit on-disk compatibility + migration test before bump.
  This is the single biggest backdated piece remaining.
- rand 0.10 / dalek 3 / chacha 0.11 / hkdf 0.13 / sha2 0.11 /
  iroh 1.7 / xcap 0.10 / rqrr 0.11 / keyring-store 2: reqs bumped,
  compile fixes may be needed (rand API, dalek rand_core, iroh API).

## Workflow report only (not edited, per instructions)
.github/workflows/rust-ci.yml + docs/rust-ci-workflow.yml:
- actions/checkout v5 -> v7 (v7.0.1)
- actions/upload-artifact v6 -> v7 (v7.0.2)
- actions/download-artifact v6 -> v8 (v8.0.2, digest mismatch = fail)
- Swatinem/rust-cache v2: current major, keep. dtolnay/rust-toolchain@stable:
  pin 1.100.1 to match rust-toolchain.toml. ubuntu-latest: keep.
- NDK_VERSION 27.2.12479018 -> 30.0.16248370 (r30 LTS latest stable;
  r31 is beta). NOTE libc++ __hash_memory shim + staged libc++_shared
  must be re-verified against r30; clang wrappers currently
  aarch64-linux-android33-clang while minSdk=26 — align deliberately.
- BUILD_TOOLS 35.0.0 -> 37.0.0; platforms;android-34 ->
  platforms;android-37.0 (API 37 packages carry minor version);
  ANDROID_JAR/ANDROID_PLATFORM paths follow.
- cargo install cargo-ndk cargo-apk2 unpinned: pin
  cargo-ndk 4.1.2 + cargo-apk2 1.6.0 (crates.io latest) or accept
  floating-latest deliberately.
- Two misplaced `with: fetch-depth` blocks still in local copy
  (android-apk + release jobs) — branch copy already fixed via browser;
  sync local docs/rust-ci-workflow.yml when workflow is next touched.

## Re-audit 2026-12-19 16:41 +06 (same day, fresh crates.io query)
- All 64 direct crates (workspace + per-crate + target + dev/build):
  requirement line admits crates.io max_stable_version AND Cargo.lock
  already pins that exact max stable. No manifest bump needed.
  Spot latest: tokio 1.54.2, iroh/iroh-dns/noq-proto 1.7.0,
  slint 1.19.1, webrtc/rtc 0.21.4, redb 5.0.1 (shipped),
  rand 0.10.5, xcap 0.10.2 (published 2026-12-19), mdns-sd 0.23.1,
  android-activity 0.6.2, jni 0.22.5, ml-kem 0.3.8, ml-dsa 0.1.3.
  ndk 0.9.0 / ndk-sys 0.6.0 remain upstream-latest (2024).
- `cargo update --dry-run --verbose` (isolated manifest+lock copy,
  Rust 1.100.1): exactly one update available in the whole
  981-package lock — smallvec 1.16.6 -> 1.16.7. Applied to
  Cargo.lock (version+checksum only).
- 3 unchanged behind latest, all upstream-constrained transitive:
  generic-array 0.14.7 (avail 0.14.9, via rtc-crypto old crypto
  stack), target-lexicon 0.13.5 (avail 0.13.6, via cfg-expr/
  system-deps under xcap), redb 2.6.4 (avail 5.0.1 — intentional
  dev-only legacy-format test fixture; shipped redb is 5.0.1).
  None can move without an upstream release or dropping the fixture.
- Rust 1.100.1 is current stable; edition 2024 / resolver 3 /
  rust-version 1.100 already in tree. No solo push; coordinator
  integrates Cargo.lock + this doc and runs fmt/clippy/test/CI.

## Android SDK/NDK applied 2026-12-19 (see android-sdk-ndk-dec2026.md)
- Workflow report above is now APPLIED in tree: NDK 30.0.16248370,
  build-tools 37.0.0, platform android-37.2 (latest API 37 minor),
  checkout v7 / upload v7 / download v8, rust-toolchain @1.100.1,
  cargo-ndk 4.1.2 + cargo-apk2 1.6.0 pinned, cc-rs clang wrapper
  aligned API 33 -> 26 (= minSdk), misplaced fetch-depth fixed,
  android-37 -> android-37.2 symlink guard for cargo-apk2.
  Workflow landing on branch still needs the browser route.

## Re-audit 2026-12-19 17:42 +06 (fresh crates.io query, all crates)
- 66 direct crates now (workspace + per-crate + target + dev/build;
  +2 since 16:41: unicode-segmentation 1.14.0, i-slint-backend-testing
  1.19.1). Fresh crates.io `max_stable_version` per crate compared
  against manifest requirement AND Cargo.lock pin.
- One behind: rfd — crates.io max stable moved 0.17.2 -> 0.18.0.
  Bumped: crates/aether-app/Cargo.toml `rfd = "0.18"` (desktop-only
  backup save dialog; sole use `FileDialog::new().set_title()
  .set_file_name().add_filter().set_directory().save_file()` in
  backup_save_app.rs) + `cargo update -p rfd` (lock adds rfd 0.18.0;
  rfd 0.17.2 remains in lock as robius-file-picker 0.3.1's transitive
  pin — upstream-constrained, not ours to move).
- Other 65 direct: requirement admits max stable and lock pins it
  exactly. Spot: tokio 1.54.2, iroh/iroh-dns/noq-proto 1.7.0,
  slint/slint-build/i-slint-backend-testing 1.19.1, webrtc/rtc
  0.21.4, redb 5.0.1 shipped, rand 0.10.5, xcap 0.10.2,
  mdns-sd 0.23.1, pkarr 9.0.0, mainline 8.0.1, ml-kem 0.3.8,
  ml-dsa 0.1.3, jni 0.22.5, android-activity 0.6.2.
  libc max is 1.0.0-alpha.5 (prerelease); stable 0.2.191 pinned.
  Older duplicate lock entries (android-activity 0.5.2, base64
  0.22.1, if-addrs 0.15.0, jni 0.21.1, ndk 0.8.0, thiserror
  1.0.69, rfd 0.17.2) are transitive pins of other crates.
- `cargo update --dry-run --verbose` after the bump: 0 packages to
  move; same 3 unchanged behind latest as 16:41 (generic-array
  0.14.7 avail 0.14.9, target-lexicon 0.13.5 avail 0.13.6,
  redb 2.6.4 dev-only legacy fixture avail 5.0.1).
- Compile of rfd 0.18 API not locally proven (parallel-agent
  build-lock contention); integrator fmt/clippy -D warnings/
  workspace test + CI is the verdict, desktop target especially.
  No solo push; push include: crates/aether-app/Cargo.toml,
  Cargo.lock, this doc — crate chunk together with manifests+lock.

## CI265 bindgen/prettyplease syn mismatch (2026-12-20)
- Android chain: skia-bindings 0.157 -> bindgen 0.73.2 (latest;
  `cargo update -p bindgen` moves 0). bindgen allows
  prettyplease `>=0.2.7, <0.4` but its code uses syn 2
  `ParseQuote`; prettyplease 0.3.0 switched to syn 3, so the
  pair does not compile (CI265 Android).
- Fix: `cargo update -p prettyplease@0.3.0 --precise 0.2.37`
  (latest syn-2-compatible prettyplease). Lock now has one
  prettyplease 0.2.37 shared by bindgen 0.65.1 + 0.73.2.
  syn 3.0.10 remains elsewhere (async-trait/zbus 5) — separate
  proc-macro graph, harmless.
- WARNING: plain `cargo update` will re-select prettyplease
  0.3.0 and re-break Android until bindgen moves to syn 3.
  Re-apply the precise pin after any blanket update.

## CI516 bindgen syn edge flipped to 3 (2026-12-21)
- Same pair, other direction: prettyplease stayed pinned
  0.2.37 (syn 2), but the lock re-resolution for the new
  aether-push deps (p256/aes-gcm/hkdf/rand; windows-sys
  also moved to 0.61.2) flipped bindgen 0.73.2's own syn
  edge `2.0.119 -> 3.0.10` (its range is `>=2, <4`, so
  the resolver may pick either major; data-encoding-
  macro-internal flipped the same way, harmlessly).
  bindgen syn-3 types vs prettyplease syn-2 `ParseQuote`
  = CI516 Android compile failure. No manifest declares
  prettyplease/bindgen/syn — all transitive via
  skia-bindings 0.157, so no manifest pin can express it.
- Fix: Cargo.lock bindgen 0.73.2 syn edge back to
  `syn 2.0.119` (one line; inside its declared range,
  cargo accepts the lock as-is). prettyplease 0.2.37
  unchanged. `tools/prepush_guard.py` now checks both
  pins (prettyplease == 0.2.37; every bindgen using
  prettyplease resolves syn 2.x) and blocks the push on
  drift, since any blanket `cargo update` can re-flip
  either edge until bindgen moves to syn 3 for real.
