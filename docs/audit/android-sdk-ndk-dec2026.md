# Android SDK / NDK latest audit — Dec 2026 (2026-12-19)

Owner rule: most latest everything, no backdated piece. No solo push;
coordinator integrates. Workflow files need the signed-in browser
route to land on the branch (snapshot push cannot edit workflows) —
the branch copy must not be regressed by pushing the old local file.

## Latest stable (checked 2026-12-19)

| Piece | Was in tree | Latest stable Dec 2026 | Now in tree |
|---|---|---|---|
| NDK | 27.2.12479018 (r27c) | **30.0.16248370 (r30 LTS)**; r31.0.16996043-beta1 is pre-release, not used | 30.0.16248370 |
| SDK platform (compile) | platforms;android-34 | **platforms;android-37.2** (API 37 minor 2; there is no `platforms;android-37` package) | android-37.2 |
| Build-tools | 35.0.0 | **37.0.0** | 37.0.0 |
| targetSdk / minSdk | 37 / 26 | 37 / 26 (unchanged, deliberate) | 37 / 26 |
| cc-rs clang wrapper | aarch64-linux-android**33**-clang | align with minSdk | aarch64-linux-android**26**-clang |
| cargo-ndk | unpinned | 4.1.2 | pinned 4.1.2 |
| cargo-apk2 | unpinned | 1.6.0 (crates.io, per latest-2026 audit) | pinned 1.6.0 |
| `ndk` / `ndk-sys` crates | 0.9 / 0.6 | still upstream-latest (2024) | unchanged |
| actions/checkout, upload/download-artifact | v5 / v6 / v6 | v7 / v7 / v8 | v7 / v7 / v8 |
| dtolnay/rust-toolchain | @stable (floating) | pin to rust-toolchain.toml | @1.100.1 |

Sources: developer.android.com NDK downloads (r30 LTS
30.0.16248370, r31 beta1 pre-release), Android 17 SDK setup page
(compileSdk/targetSdk 37, build-tools 37.x), SDK repository package
names (`platforms;android-37.2`, `build-tools;37.0.0`).

## Applied in tree

- `.github/workflows/rust-ci.yml` + `docs/rust-ci-workflow.yml`
  (kept byte-identical): all pins above; `ANDROID_PLATFORM_PACKAGE`
  env is the single source for the sdkmanager package + jar path;
  two misplaced `with: fetch-depth` blocks moved onto the checkout
  steps; badging guard now also greps `targetSdkVersion:'37'` and
  `sdkVersion:'26'`.
- Minor-version platform trap: cargo-apk2/ndk-build2 may derive
  `platforms/android-37/android.jar` from integer targetSdkVersion
  37, but sdkmanager only installs `platforms/android-37.2/`. CI now
  symlinks `android-37 -> android-37.2` when absent and asserts the
  jar resolves through both paths. `ANDROID_PLATFORM=android-37`
  (integer form for tools), `ANDROID_JAR` points at the real
  37.2 jar.
- clang wrapper API 33 -> 26: C/C++ compiled by cc-rs was targeting
  API 33 while minSdk is 26 and `cargo ndk --platform 26` builds the
  Rust side — a latent "symbol only exists on API 33+" launch risk
  on API 26–32 devices. Now everything targets API 26.
- Docs/comments synced: `README.md`,
  `crates/aether-app/android/README.md`, runtime-libs `.gitkeep`,
  `crates/aether-app/Cargo.toml` comment, `PushConnector.java`
  comment (compiles against android-37.2 now; pi-extra path kept for
  pre-35 UnifiedPush distributors), `docs/audit/packaging.md`,
  `docs/audit/android-api37.md`. README also had stale
  package/targetSdk/ci.yml names — fixed.

## Deliberately NOT changed

- **libc++ `__hash_memory` shim retained.** It was proven necessary
  under NDK 27.2 (run #136). Whether r30's libc++ exports the symbol
  again is unproven from here; the existing CI `llvm-nm -D` checks
  (shim defined in libaether.so, no undefined `__ndk1` symbols
  against the staged r30 `libc++_shared.so`) are the verdict. Remove
  the shim only after a green r30 run shows it is redundant.
  Historical 27.2 references in `libcxx_hash_memory.rs` / android
  README "C++ runtime" section are the run #132/#136 record, kept.
- **r31 beta not used** — production APK builds on stable/LTS only.
- **platform-tools / cmdline-tools not pinned** — runner-provided;
  CI only needs sdkmanager + aapt2/apksigner from build-tools.
  Pinning them would need a setup-android-style install step.
- minSdk stays 26, targetSdk stays 37.

## Honest limits / coordinator checklist

- No local NDK r30 / platform 37.2 on this VM (local SDK is
  platform 36 / build-tools 36), so nothing here is locally
  compile-proven. YAML parses; the two workflow copies are
  identical. First CI run is the proof, especially:
  sdkmanager accepting `platforms;android-37.2`, cargo-apk2 1.6.0
  packaging against the 37.2 jar + symlink, aapt2 37.0.0 accepting
  the manifest (ACCESS_LOCAL_NETWORK), and the `__ndk1` symbol
  audit against r30 libc++.
- Push set: `.github/workflows/rust-ci.yml` (browser route),
  `docs/rust-ci-workflow.yml`, this doc, `README.md`,
  `crates/aether-app/android/README.md`,
  `crates/aether-app/android/runtime-libs/arm64-v8a/.gitkeep`,
  `crates/aether-app/Cargo.toml`,
  `crates/aether-app/android/java/org/aether/PushConnector.java`,
  `docs/audit/packaging.md`, `docs/audit/android-api37.md`,
  `docs/audit/latest-2026.md`.
- Device proof owed after first green APK: install-over, launch
  (libc++ load), LAN/mDNS permission flow on Android 17.
