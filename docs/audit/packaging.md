# Aether-Meshenger pure-Rust rewrite — Android packaging / CI / release

Slice owner report, 2026-12-19. Base read: `~/workspace/aether-rust`
(yzchat-rewrite tree, renamed live by sibling slices during this audit:
crates are now `aether-*`, lib `libaether.so`, package currently
`org.aether`), its `.github/workflows/ci.yml` (31 KB, proven),
`crates/aether-app/{Cargo.toml,build.rs,android/}`, and the Kotlin
side in `~/workspace/aether-v121` (`app/build.gradle.kts`,
`.github/workflows/{build-apk,release}.yml`, `tools/make_delta.py`,
`tools/make_update_manifest.py`, `update/{DeltaPatch,UpdateManager}.kt`).
Nothing in the shared tree was edited; nothing pushed.

Deliverable: **`rust-ci.yml`** in this folder — ready to land as
`.github/workflows/rust-ci.yml` on branch `rewrite/pure-rust`.

## 1. What already exists and is proven (reuse, don't reinvent)

The yzchat CI already solves the hard Android/Rust packaging problems;
the ready workflow is that pipeline adapted, not a new design:

- **No Gradle/Kotlin.** `cargo-apk2` packages the cdylib
  (`[lib] crate-type = ["cdylib","rlib"]`, no `[[bin]]` in the app
  crate — a bin artifact panics cargo-apk2, runs #119/#125; desktop
  bin is the separate `aether-desktop` crate). Java helpers in
  `android/java/org/aether/` compile to DEX via `java_sources`.
  `build.rs` only compiles the Slint UI — no packaging role.
- **NDK pinned** `30.0.16248370` (r30 LTS, latest stable
  Dec 2026) via direct `sdkmanager` (not setup-android),
  build-tools 37.0.0, platform android-37.2,
  `cargo ndk --platform 26` (cpal/AAudio needs API 26 = minSdk).
- **libc++ trap already handled**: prebuilt Skia references
  `std::__ndk1::__hash_memory`, absent from NDK 27.2 libc++ (shim retained
  under r30 until CI proves otherwise); the app
  defines it (`src/libcxx_hash_memory.rs`), CI stages
  `libc++_shared.so` into `android/runtime-libs/arm64-v8a/` and
  verifies the shim + `DT_NEEDED libcamera2ndk/libmediandk` +
  no unresolved `__ndk1` symbols, in the `.so` and again in the APK.
- **Release profile** is already size-tuned (`opt-level="z"`, fat
  LTO, `codegen-units=1`, strip) and manifest is non-debuggable
  (debuggable release APK fails signature check, run #157).
- **Zero warnings**: clippy job already runs
  `cargo clippy --workspace --all-targets -- -D warnings` with
  workspace lints `clippy::all + pedantic = warn`. Gaps in the old
  CI: `test`/`build`/`android-check` jobs did **not** deny warnings,
  and triggers named `rewrite/pure-rust-slint`. The ready workflow
  adds global `RUSTFLAGS="-D warnings"` (cargo caps lints for
  dependencies, so this only bites workspace code) and retargets
  triggers to `rewrite/pure-rust` + `main` + tags `v2.*`.
  Not verified locally: no cargo toolchain on this VM's PATH, so
  "zero warnings" is a CI gate, not a locally proven fact. The
  rename slices may surface warnings (dead yzchat-named code);
  first CI run is the proof. Recommend also pinning the toolchain
  (`rust-toolchain.toml`) so a future stable release can't turn CI
  red with new lints overnight — `dtolnay/rust-toolchain@stable`
  is currently unpinned.

## 2. Branch layout: `rewrite/pure-rust` in i7m7r8/Aether-Meshenger

Two layouts possible; **recommend (A)**:

- **(A) Rust tree replaces repo root on the branch** (Kotlin `app/`,
  Gradle files deleted on that branch only). Carry over exactly:
  `debug.keystore.base64`, `tools/make_delta.py`,
  `tools/make_update_manifest.py`, `docs/releases/`, README/LICENSE.
  Old Kotlin workflows (`build-apk.yml`, `release.yml`) are removed
  on the branch so tags can't double-publish. Merge to `main` when
  the Rust build passes the two-phone test; Kotlin history stays in
  git. Clean, one CI, one release path.
- (B) Rust tree in a `rust/` subdir beside Kotlin. Both CIs run,
  tag `v*` triggers both release workflows, version confusion.
  Only useful if Kotlin must keep shipping fixes in parallel —
  if so, gate Kotlin `release.yml` to `v1.*` tags and Rust to
  `v2.*` (the ready workflow already only releases on `v2.*`).

Note: workflow-file edits via the GitHub App may hit the same
`workflows` permission wall seen on yzchat (`ci.yml` edits went
through the signed-in browser there). Plan the first push of
`.github/workflows/rust-ci.yml` accordingly.

## 3. Install-over-Kotlin identity (the critical decision)

Android installs an update over an existing app iff **same
applicationId + same signing cert + versionCode not lower**.
Current Rust tree fails all three; fixes:

| Field | Kotlin (installed) | Rust tree now | Required |
|---|---|---|---|
| applicationId | `com.aethermesh.p2p.qzkxvm` | `org.aether` | `com.aethermesh.p2p.qzkxvm` |
| versionCode | 13 (v1.2.1, newest tree) | 1 | **> 13** (suggest 100, then +1/release) |
| versionName | 1.2.1 | 0.1.0 | 2.0.0 for first Rust release |
| minSdk / targetSdk | 24 / 36 | 26 / 34 | see below |
| label | AetherMesh | `aether` | `AetherMesh` |

Change applicationId in **both** places that must stay in sync:
`android/AndroidManifest.xml` `package=` (authoritative,
`manifest_override`) and `crates/aether-app/Cargo.toml`
`[package.metadata.android] package`. The internal Java package
`org.aether` and `PACKAGE_NAME` const can stay — applicationId
need not equal the Java package — but every manifest component
name, FileProvider authority and JNI class path must then keep
using `org.aether.*` consistently (verify no code builds class
names from the applicationId). The ready workflow hard-fails if
APK badging ≠ `com.aethermesh.p2p.qzkxvm` / manifest version, or
versionCode ≤ 13.

- **minSdk 26 vs Kotlin 24**: API 24–25 devices can't take the
  update (install fails, old app remains). cpal/AAudio forces 26
  unless audio falls back to OpenSL ES. Accept and state it, or
  do the OpenSL work — owner's call; phones in use are far newer.
- **targetSdk 34 vs Kotlin 36**: installing over with a *lower*
  targetSdk is allowed, but FGS types, exact-alarm, photo-picker
  and notification behaviour revert to API-34 rules, and Play
  would reject it (not relevant — GitHub distribution). Bump to
  35/36 only with device testing of FGS call service + MediaProjection;
  don't bump blind in the same release as the rewrite.
- **Permissions/services regression risk**: Kotlin manifest declares
  things the Rust manifest lacks — `BIND_VPN_SERVICE` +
  `AetherMeshVpnService`, `RECEIVE_BOOT_COMPLETED`,
  `REQUEST_INSTALL_PACKAGES` (delta updater!), `USE_FULL_SCREEN_INTENT`,
  `MANAGE_OWN_CALLS`, `FOREGROUND_SERVICE_{PHONE_CALL,DATA_SYNC,SPECIAL_USE}`,
  `WAKE_LOCK`, `VIBRATE`, `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`.
  Each feature slice must add its manifest entries; packaging CI
  can't catch a missing permission — it fails silently on device.
  `REQUEST_INSTALL_PACKAGES` + a FileProvider are mandatory for
  the delta updater (§5).
- **Data migration is not packaging's to solve, but blocks the
  promise**: install-over keeps the Kotlin app's private data
  (Room DB, Keystore-wrapped identity), which the Rust store
  cannot read. Without an importer (identity export from Kotlin /
  Rust-side Room reader), users keep the icon but lose identity
  and history. Flagged for the store/identity slice; do not claim
  "seamless upgrade" until that exists.

## 4. Signing — options (yzchat keystore is out)

`~/workspace/yzchat-release-keystore` must **not** sign Aether:
it would couple two products to one key (compromise/rotation of
one breaks the other), cert CN is `yzchat`, and it buys nothing —
it doesn't match the installed Kotlin cert either.

1. **Reuse the committed Aether debug key (recommended for the
   transition).** Kotlin debug+release both sign with
   `debug.keystore.base64` in repo root (alias `androiddebugkey`,
   passwords `android`). Carry the file onto the branch; CI decodes
   it and sets `CARGO_APK_RELEASE_KEYSTORE` /
   `CARGO_APK_RELEASE_KEYSTORE_PASSWORD=android` for cargo-apk2 —
   exactly the ready workflow. Result: Rust APK installs over
   Kotlin, delta chain (§5) works, zero new secrets, same trust
   posture as today. Cost, already true today: the key is public,
   anyone can sign a malicious "update" — mitigated only by
   users fetching from the real GitHub releases and the updater's
   SHA-256 manifest check. One unverified detail: cargo-apk2's
   alias selection with a debug keystore (yzchat's had a single
   alias too, so it likely just works; if it demands a specific
   alias, `keytool -changealias` in CI renames the alias without
   changing the cert — install-over unaffected).
2. **New private Aether release keystore** (generate once, store
   base64+password as GitHub secrets, owner keeps the file —
   yzchat pattern). Correct end-state for public distribution,
   but the first such APK **cannot install over** Kotlin or
   option-1 builds: one uninstall/reinstall, identity/data loss
   unless exported first, delta chain breaks. Do it as a
   deliberate, announced migration, not silently in the rewrite.
3. Ship unsigned/debug-signed ad hoc — rejected: breaks updates.

Recommendation: option 1 for v2.0.0 (proves rewrite on real
phones with painless upgrade), option 2 before any public push,
with the uninstall warning in release notes. Either way, pin the
expected cert SHA-256 in CI (`apksigner verify --print-certs`,
placeholder marked in the workflow) so a wrong keystore fails the
build instead of users' phones.

## 5. Delta update design (keep the Kotlin format)

Kotlin already ships a working system; the Rust era should reuse
it byte-for-byte so **the installed Kotlin app can update itself
into the Rust app**:

- Format: `.aedelta` = gzip(`AEDLT001` + BE i64 new-size +
  SHA-256(new APK) + copy/insert ops), content-defined chunking
  (gear hash) in `tools/make_delta.py`; apply+verify in
  `DeltaPatch.kt`, full-download fallback on any mismatch.
- Manifest: `aether-update.json` per release (versionCode/Name,
  per-ABI file/size/sha256/url, delta file/size/url/fromVersionCode/
  fromSha256) via `tools/make_update_manifest.py`; asset names
  `AetherMesh-v<ver>-arm64-v8a.apk` (+`.aedelta`, `-sha256sums.txt`).
- CI (in ready workflow, tag `v2.*` only): download previous
  release's arm64 APK + manifest, `make_delta.py OLD NEW PATCH`,
  keep delta only if smaller than full APK, emit manifest with
  `DELTA_FROM_*` env, publish GitHub Release. First Rust release:
  delta vs last Kotlin APK ≈ full size (different binary entirely)
  → dropped by the size guard; full APK + manifest still publish,
  and Kotlin's updater offers it as a normal full update. From
  the second Rust release on, deltas shrink to the usual ~12%
  (Kotlin-era proof: ~5.8 MB on ~47.5 MB).
- **Rust app must implement the client half** (cross-slice
  dependency, not in this packaging slice): poll latest release,
  parse `aether-update.json`, prefer delta when
  `deltaFromSha256` matches the installed APK, apply AEDLT001,
  verify SHA-256 + signing cert equals installed cert, install via
  `PackageInstaller`/intent with user confirmation (silent install
  impossible without device-owner/root — same limit as Kotlin).
  Needs `REQUEST_INSTALL_PACKAGES` + FileProvider in manifest.
  Until that lands, Rust users update manually from GitHub —
  state it in v2.0.0 notes.
- arm64-only: Kotlin also shipped armeabi-v7a/x86_64 splits. The
  Rust tree can build armv7 (old CI had the job) but the directive
  is arm64 release; armeabi-v7a users simply get no update offer
  (manifest has no entry for their ABI — verify Kotlin updater
  handles a missing ABI gracefully rather than error-looping).

## 6. What the ready workflow does / doesn't do

Does: fmt check; clippy `-D warnings` plus global
`SLINT_COMPILER_DENY_WARNINGS=1` (Slint diagnostics fail every job
that compiles the UI, not just print `cargo:warning` — see
`slint-compile-zero-warnings.md`); workspace tests (ubuntu —
macOS/Windows matrix dropped for speed; re-add if desktop becomes
a release target); arm64 Android cross-check; signed arm64 release
APK with symbol/DT_NEEDED/libc++ checks, badging identity guard,
non-debuggable check, artifact `AetherMesh-rust-arm64-apk`; on
`v2.*` tags, delta + update manifest + GitHub Release.
Doesn't: push anything, create the branch, bump version fields,
add missing permissions, implement the in-app updater, or prove
the APK runs — device two-phone test remains the verdict, as with
every Aether release so far. APK size is unknown until first build
(Slint+Skia+iroh; expect materially smaller than Kotlin's 47.5 MB
arm64, but don't promise a number).

## 7. Checklist to land it (in order)

1. Create branch `rewrite/pure-rust` from `main`; replace root with
   Rust tree + carry-overs (§2A); delete Kotlin workflows on branch.
2. Set applicationId/versionCode 100/versionName 2.0.0/label (§3)
   in manifest + Cargo metadata, in sync.
3. Add `rust-ci.yml` as `.github/workflows/rust-ci.yml` (browser
   push if the GitHub App lacks workflows permission).
4. First CI run: fix rename-slice warnings until clippy/test/
   android jobs are green with zero warnings; confirm cargo-apk2
   accepts the debug keystore alias (§4.1); read cert SHA-256 from
   `apksigner` output and pin it in the workflow.
5. Install the artifact APK over Kotlin v1.2.1 on a real phone
   (same cert/appId, data retained); two-phone test.
6. Tag `v2.0.0` with `docs/releases/v2.0.0.md` → release job
   publishes full APK + `aether-update.json`; verify a Kotlin
   phone offers and completes the update.
7. Later, deliberately: private release key (option 2) + updater
   client in Rust + targetSdk bump, each its own tested change.

## 8. Delta client glue landed (slice 10, 2026-12-19)

- Client core `aether_push::update` (already present): GitHub latest-release
  check, manifest validation (appId/tag/ABI/URL pinning, no downgrade),
  AEDLT001 apply with full-download fallback, fail-closed size+SHA-256+
  signing-cert-set verification, atomic `.part` write. Rate limit = stop.
- App glue `crates/aether-app/src/update.rs` (this slice): `UpdateService`
  with 6h auto-check throttle + manual force, UI state machine
  (Idle/Checking/UpToDate/Available/ReadyToInstall/Failed), download into
  `data_dir/updates/` (file-provider root), `install_verified_apk`
  ACTION_VIEW hand-off with APK MIME type. `REQUEST_INSTALL_PACKAGES`
  added to manifest + Cargo metadata (kept in sync).
- Remaining gaps, honestly: settings UI does not yet render
  `UpdateService` state or trigger check/download/install (needs the
  InstalledApp facts from PackageManager: versionCode, sourceDir APK
  bytes+hash, cert fingerprints, ABI); local `.github/workflows/rust-ci.yml`
  copy still has the misplaced `with: fetch-depth` blocks the browser
  fix corrected on the branch — do not snapshot-push the local workflow;
  cert SHA-256 pin in CI still a placeholder comment; `docs/releases/`
  absent (release job falls back to generated notes); arm64-only update
  asset (armeabi-v7a/x86_64 users get no offer, by design).
