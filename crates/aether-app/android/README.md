# aether Android packaging

This directory holds everything needed to package the real aether Slint
app as an Android APK — no Gradle. The Java glue and the vendored
rustls Android Kotlin bridge are compiled to DEX by `cargo-apk2` itself.
The packager is
[cargo-apk2](https://crates.io/crates/cargo-apk2), which builds the Rust
cdylib with the NDK toolchain and assembles the APK with `aapt2`.

## Layout

```text
crates/aether-app/android/
├── AndroidManifest.xml        # authoritative manifest (com.aethermesh.p2p.qzkxvm, 2.0.1/101)
├── README.md                  # this file
├── ic_launcher.svg            # icon source: geometric æ + 3 teal mesh nodes on navy
├── ic_launcher_512.png        # 512px store/listing raster of the same artwork
├── make_icon.py               # regenerates the PNG rasters from the icon geometry
├── java/org/aether/           # Java sources cargo-apk2 compiles into DEX
│   ├── CallService.java       # foreground service for active calls
│   ├── IncomingCallActivity.java # full-screen ringing-call surface
│   ├── GpsFixHelper.java      # real GPS fix for live location sharing
│   ├── VideoTranscoder.java    # MediaCodec video send-quality transcode
│   ├── ScreenCaptureActivity.java  # MediaProjection permission flow + frames
│   └── org/rustls/platformverifier/BuildConfig.java # release TEST=false constant
├── kotlin/org/rustls/platformverifier/CertificateVerifier.kt # upstream bridge
├── third_party/rustls-platform-verifier-android/ # upstream license + provenance
└── res/
    ├── drawable/ic_launcher_{background,foreground,monochrome}.xml
    ├── mipmap-anydpi-v26/ic_launcher.xml   # adaptive icon (API 26+)
    ├── mipmap-{mdpi,hdpi,xhdpi,xxhdpi,xxxhdpi}/
    │   └── ic_launcher.png    # legacy launcher raster, 48-192 px
    └── xml/network_security_config.xml # upstream revocation-host allowlist
```

## Android TLS trust

Android uses `rustls-platform-verifier` 0.7.1 and its 0.2.0 Android
companion. The Kotlin bridge is vendored from upstream commit
`252e25161a91af476cbea620e29d277592d27ec7`; MIT and Apache-2.0 license
texts and provenance are in `third_party/rustls-platform-verifier-android/`.
`src/android.rs` initializes it with the process `Application` context
before the app starts any networking and exits on initialization failure.

`network_security_config.xml` is the matching upstream resource: cleartext
is denied by its base config and permitted only for its enumerated CRL
hosts, so Android can fetch certificate revocation lists. The manifest
references it and retains `usesCleartextTraffic=false`; do not remove the
resource or replace it with a global cleartext exception. This verifier
uses Android's trust manager while rustls continues to check TLS names,
validity, and certificate-chain constraints.

`cargo-apk2` 1.6.0 compiles Kotlin when `kotlin_sources` and `KOTLIN_HOME`
are set; it requires the JDK `jar` tool and adds `kotlin-stdlib.jar` to the
APK DEX. Android CI pins the standalone Kotlin compiler to 2.2.10 and checks
the packaged verifier, Kotlin runtime, and network security XML.

The sticker and GIF packs shipped in the APK come from
`crates/aether-app/assets/` (referenced as `assets = "assets"` in
`[package.metadata.android]` in the crate's `Cargo.toml`).

## Wiring — landed

The packaging files are complete and the app crate exposes its
Android entry point as a library:

1. `crates/aether-app/src/lib.rs`: `mod android;` (no `cfg` on the
   declaration — `src/android.rs` gates its Android-only items itself,
   and its host-visible helpers and tests compile on desktop too).
   The library holds the whole app, including the shared entry
   point `run_app()`; the desktop binary
   (`crates/aether-desktop/src/main.rs`) is only a thin shim
   calling it, and `android_main` calls it on Android. The binary
   lives in its own package on purpose: `cargo apk2 build` iterates
   every artifact in the app package and resolves each one as a
   cdylib, so a `[[bin]]` in this package panics with "Bin is not
   compatible with Cdylib" (runs #119 and #125).
2. `crates/aether-app/Cargo.toml`: the cdylib library target
   cargo-apk2 requires:

   ```toml
   [lib]
   name = "aether"
   path = "src/lib.rs"
   crate-type = ["cdylib", "rlib"]
   ```

   The `rlib` is there only so the separate `aether-desktop`
   binary crate can link the library as an ordinary Rust crate;
   cargo-apk2 still packages the cdylib, and the rlib is never shipped.

   The library name must stay `aether`: the manifest's
   `android.app.lib_name` metadata (`"aether"`) makes NativeActivity
   load `libaether.so`.

`cargo apk2 build` builds the APK from this wiring; the CI job
(`android-apk`) runs it on every push to the rewrite branch.

## Building locally

Prerequisites: Rust stable with the `aarch64-linux-android` target, an
Android SDK with platform android-37.2, build-tools 37.0.0 and
NDK r30 LTS (30.0.16248370, latest stable Dec 2026; r31 is beta),
a JDK with `javac`/`jar`, standalone Kotlin compiler 2.2.10, plus
`cargo-ndk` 4.1.2 + `cargo-apk2` 1.6.0:

```bash
rustup target add aarch64-linux-android
cargo install cargo-ndk --version 4.1.2 --locked
cargo install cargo-apk2 --version 1.6.0 --locked
export ANDROID_HOME="$HOME/Android/Sdk"          # your SDK location
export ANDROID_NDK_ROOT="$ANDROID_HOME/ndk/30.0.16248370"
# point cc-rs at the NDK clang (same as CI):
export CC_aarch64_linux_android="$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang"
export AR_aarch64_linux_android="$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"

cd crates/aether-app
# Prove the shared library builds (produces libaether.so).
# `--platform 26` is required, not optional: cpal links AAudio
# (`-laaudio`), which only exists in the NDK from API 26, while
# cargo-ndk defaults to platform 21 and the link fails there.
cargo ndk --platform 26 -t aarch64-linux-android build --lib
# Package the debug APK (signed with the debug keystore):
cargo apk2 build --target aarch64-linux-android
```

The APK lands under `target/<profile>/apk/` named after `apk_name`
in `[package.metadata.android]` (`AetherMesh.apk`; cargo-apk2 prints
the exact path — CI finds the one signed APK there instead of
hard-coding a name); install it with `adb install <apk>` and watch
logs with `adb logcat | grep aether`.

CI builds arm64-v8a only (`android-apk` job, artifact
`AetherMesh-rust-arm64-apk`, signed release APK). `build_targets` in
`[package.metadata.android]` also lists armv7
(`armv7-linux-androideabi`), but CI passes `--target
aarch64-linux-android`, which restricts cargo-apk2 to that one
target; no armv7 APK is built or proven. Locally: `rustup target add
armv7-linux-androideabi`, then `cargo ndk --platform 26 -t
armv7-linux-androideabi build --lib` (needs the NDK; see above).

## What the APK contains

- The actual aether app: `src/android.rs` (`android_main`) prepares
  the Android environment and then runs the crate's `main`, so the APK
  runs the same store, identity, P2P node and Slint UI
  (`ui/app.slint`) as the desktop binary. There is no separate
  Android app and no hello-world activity.
- `libaether.so` (aarch64) with the Slint UI, crypto, messaging, P2P,
  store and media layers.
- The sticker pack (8 PNGs) and GIF pack (2 GIFs) under `assets/`,
  readable on device through the NDK `AssetManager`
  (`android::read_asset`).
- The launcher icon (`@mipmap/ic_launcher`): a geometric æ with
  three teal mesh nodes on deep navy (own artwork, `ic_launcher.svg`).
  API 26+ launchers render the adaptive vector layers in
  `res/drawable/` (plus a monochrome themed-icon layer); the
  per-density PNGs are the legacy raster, regenerated by
  `make_icon.py` (their base64 mirrors live in `tools/assets-b64/`).
- `libc++_shared.so` (aarch64) — the NDK r30 C++ runtime, in
  `lib/arm64-v8a/` next to `libaether.so`. See "C++ runtime" below;
  without it the app dies at load.

## C++ runtime (libc++_shared.so) — required, bundled

The Slint Android renderer is Skia, which is C++. Any crate that
compiles C++ for Android with the `cc` crate links `c++_shared` by
default (`cc` 1.12, `get_cpp_link_stdlib`), so `libaether.so` has a
dynamic dependency on `libc++_shared.so`. libc++ is **not** a system
library: the copy the NDK links against is not the copy the OS ships,
and the OS copy must never be relied on — on run #132's device
(Android 16) the app crashed instantly at load:

```
java.lang.UnsatisfiedLinkError: dlopen failed: cannot locate symbol
"_ZNSt6__ndk113__hash_memoryEPKvm" referenced by ".../lib/arm64/libaether.so"
```

The fix is **not** the bundled libc++ — run #136 proved NDK 27.2's
`libc++_shared.so` does not export `__hash_memory` at all. The
prebuilt Skia binary (`skia-bindings` 0.157.0 `binary-cache`) was
compiled with AOSP clang 21 against 2026-era libc++ headers, in which
`std::hash` calls the external `std::__ndk1::__hash_memory`, while
NDK 27.2's libc++ (LLVM 18) has no such symbol: it left libc++ years
before LLVM 17 and only came back in LLVM 21/AOSP, which no released
NDK ships. No NDK's libc++ can satisfy the reference, and neither can
the platform's `libc++.so` (it mangles the symbol under `std::__1`,
not `std::__ndk1`). So the app defines the symbol itself:
`src/libcxx_hash_memory.rs` exports
`_ZNSt6__ndk113__hash_memoryEPKvm` from `libaether.so` on Android,
implemented as CityHash64 — the algorithm libc++'s `__hash_memory`
computes. See that file for the full mechanism, the rejected
alternatives (from-source Skia build, older NDK, dropping Skia) and
the removal condition.

The bundled libc++ is still shipped, because the library may need the
shared runtime:

- `[package.metadata.android]` sets `runtime_libs =
  "android/runtime-libs"`: cargo-apk2 copies
  `runtime_libs/<android-abi>/*.so` into `lib/<abi>/` of the APK.
- The CI `android-apk` job stages the exact NDK r30 copy
  (`$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/sysroot/
  usr/lib/aarch64-linux-android/libc++_shared.so`) into
  `android/runtime-libs/arm64-v8a/` before packaging.
- A CI step then checks with `llvm-nm -D` that the built
  `libaether.so` **defines** `__hash_memory` (the shim) and has no
  undefined reference to it, and audits every other undefined
  `std::__ndk1` symbol against `libaether.so` itself and the staged
  `libc++_shared.so` — that is what proves the library can load.
- A second CI step lists the finished APK and fails the job if
  `lib/arm64-v8a/libc++_shared.so` is not in it, and re-checks the
  APK's own `libaether.so` for the defined shim symbol.

`android/runtime-libs/` is populated by CI and intentionally not
committed (a `.gitkeep` keeps the directory in the repo). Never
commit a `libc++_shared.so` from another NDK by hand: the bundled
copy must be the one from the NDK the library was linked against,
or the loader can fail on a missing symbol at launch. (cargo-apk2
also documents `include_cplusplus_shared = true` for the same
job; it is not used here because its NDK lookup path could not be
verified from its source, and the runner carries two NDKs — the
explicit `runtime_libs` staging above names the exact file.)

## Java sources (cargo-apk2 `java_sources`)

Pure Rust only — except for two things Android cannot do from
native code at all, which live in `android/java/org/aether/` and
are compiled into DEX by cargo-apk2 (`java_sources =
"android/java"` in `[package.metadata.android]`; cargo-apk2 runs
`javac` + `d8`, so the CI runner needs a JDK):

- `CallService.java` — a manifest-declared foreground `Service`
  for ringing and active calls. Started from Rust
  (`start_ringing_call_service` / `start_call_service` /
  `stop_call_service` in `src/android.rs`, via
  `startForegroundService`; the full-screen incoming-call
  activity also starts the ringing form). Holds a partial wake
  lock and posts an ongoing call notification (channel
  `aether-call`), so a call survives the app being backgrounded
  from the first ring, not only after answer.
  `foregroundServiceType="phoneCall|microphone|camera|mediaProjection"`
  in the manifest: phoneCall only while ringing (no mic/camera
  permission needed before answer), the rest once active.
- `ScreenCaptureActivity.java` — a transparent activity for the
  MediaProjection permission flow. Started from Rust
  (`start_android_screen_capture`), it shows only the system
  capture dialog, then finishes; the capture lives on in its
  static `MediaProjection` / `VirtualDisplay` / `ImageReader`
  until Rust calls `stopCapture()`. Each frame is forwarded to the
  native `onFrame(int, int, byte[], byte[], byte[])` method that
  Rust registers with `register_native_methods` — the three byte
  arrays are the Y, U, V planes tightly packed (I420 layout), so
  Rust converts them with `aether_media::yuv420_to_rgba`.
- `GpsFixHelper.java` — the real GPS fix for live location
  sharing. Called from Rust (`request_gps_fix` in
  `src/android.rs`): it takes a fresh last-known GPS fix when one
  exists, otherwise registers a `LocationListener` and waits up
  to the timeout for a live fix, preferring GPS over the network
  provider and reporting which one produced the fix (with the
  receiver's accuracy). It returns `null` when there is no usable
  fix — location off, permission missing, or timeout — so Rust
  shows an error and falls back to manual entry instead of
  inventing a coordinate. Needs `ACCESS_FINE_LOCATION` /
  `ACCESS_COARSE_LOCATION`, requested on demand when the user
  taps "Use my location", never at startup.

- `VideoTranscoder.java` — Signal-style video send quality:
  `MediaExtractor` probe + hardware `MediaCodec`
  decode/GLES scale-rotate/H.264 encode + AAC re-encode
  into MP4, called from Rust (`probe_video_file` /
  `transcode_video_file` in `src/android.rs`) on the chat
  send path at Standard/High quality. Any failure returns
  `null`, deletes the partial output, and the original
  file is sent exactly as picked. No permission needed
  (app-private files only).

Both classes are `exported="false"`: only this app uses them. The
Java cannot be compiled on a machine without a JDK (there is none
here), so it is only proven by the CI APK build and a device run.

## Permissions

Declared in `AndroidManifest.xml` and mirrored in
`[package.metadata.android]` in `Cargo.toml`:

- Install-time: `INTERNET`, `ACCESS_NETWORK_STATE`,
  `ACCESS_WIFI_STATE`, `FOREGROUND_SERVICE` plus the typed
  `FOREGROUND_SERVICE_MICROPHONE` / `FOREGROUND_SERVICE_CAMERA` /
  `FOREGROUND_SERVICE_MEDIA_PROJECTION` /
  `FOREGROUND_SERVICE_PHONE_CALL` + `MANAGE_OWN_CALLS` (the
  ringing-call foreground type).
- Runtime (requested from Rust at startup, see `src/android.rs`):
  `CAMERA`, `RECORD_AUDIO` (calls), `POST_NOTIFICATIONS` (API 33+),
  `READ_MEDIA_IMAGES` / `READ_MEDIA_VIDEO` / `READ_MEDIA_AUDIO`
  (API 33+, picking existing media to send) and
  `READ_EXTERNAL_STORAGE` capped at API 32 as the pre-33 companion
  (only requested on API 32 and below — see
  `runtime_permissions_for_sdk` in `src/android.rs`).
- Location, on demand only (not at startup):
  `ACCESS_FINE_LOCATION` / `ACCESS_COARSE_LOCATION` for the live
  location GPS fix (`request_gps_fix` in `src/android.rs`,
  `GpsFixHelper.java`). Requested when the user taps "Use my
  location"; a denial only disables that button, and the
  manual/paste path keeps working.

The foreground call service is started from Rust for active calls
(`start_call_service` / `stop_call_service`). All
hardware features are `required="false"`: messaging works on
devices without a camera or microphone, and calls check the
runtime grants first (`call_permissions_granted`).

## Honest limits

- **Launch crash, run #132 — fixed by a libc++ symbol shim.**
  The first green APK (run #132) built, installed, and crashed
  instantly at load: the prebuilt Skia binary references
  `std::__ndk1::__hash_memory`, which neither NDK 27.2's libc++ nor
  any bundled copy provides. The fix (see "C++ runtime" above) is
  `src/libcxx_hash_memory.rs`, which defines the symbol in
  `libaether.so` itself as CityHash64; CI proves it with `llvm-nm -D`
  on the built library and on the APK's copy. It is only proven on a
  device by a run of the next green APK.
- **Store key on Android.** The Android Keystore is now the
  primary store-key backend: the app uses `keyring-core` +
  `android-native-keyring-store` directly (keyring 4.2's v1 API has
  no Android branch, so `keyring::Entry::new` can never succeed
  there) under service `aether` / account `store-key`. The
  encrypted-file fallback is kept and still works: a fresh random
  key in `store-key.bin` (0600) in the app-private internal data
  directory, and a key first loaded from the file is migrated into
  the Keystore best-effort. The Keystore path itself is exercised
  only by host tests against the `keyring-core` sample store — it
  has never run against a real device Keystore. See `src/lib.rs`
  (`keychain_entry`, `obtain_store_key_with`) and `src/android.rs`.
- **Received files: open / share / export.** Received files live
  in app-private storage (`data_dir/downloads/`), and the message
  row now has Open / Share / Save buttons on Android (desktop
  keeps its single Open button). Open and Share go through
  `AetherFileProvider.java` — a read-only `ContentProvider`
  (no androidx) serving `content://org.aether.files/...` URIs
  under the app files dir only, canonical-path checked — with
  `ACTION_VIEW` / `ACTION_SEND` intents and
  `FLAG_GRANT_READ_URI_PERMISSION`. Save exports to shared
  storage: MediaStore Downloads (`Download/aether/`) on Android
  10+, the app's external files dir below that. The MIME type
  comes from the stored record when there is one, otherwise from
  the file extension. None of this has run on a device: the Rust
  side is host-tested (`mime_type_for_path`,
  `content_uri_for_file`, lifecycle matrix), the Java compiles
  only in CI, and the intents are only proven by a real APK
  build / device run.
- **Stickers/GIFs in the UI.** The files are in the APK's `assets/`,
  and the app reads them on Android through the NDK `AssetManager`
  (`android::read_asset` / `list_asset_dir`, via `asset_bytes` /
  `asset_names` in `lib.rs`), so the sticker/GIF pickers list the
  8 stickers + 2 GIFs on a device; on desktop the same helpers read
  from the crate directory. The Android path itself is only proven
  by a real APK build / device run.
- **File picker.** Attaching files and backup export/import use the
  real system picker via `robius-file-picker`: the document picker
  (`ACTION_OPEN_DOCUMENT` / `ACTION_CREATE_DOCUMENT`) on Android 8/9,
  and the system Photo Picker / MediaStore Downloads save on Android
  10+. Picked files arrive as `content://` URIs and are staged into
  a temp copy in the app cache dir, which is deleted once the send
  or import has read it — so a sent attachment's stored `local_path`
  points at a temp copy that no longer exists afterwards. Album
  multi-pick is the exception: robius has no multi-select, so
  `MultiPickActivity.java` runs `ACTION_OPEN_DOCUMENT` with
  `EXTRA_ALLOW_MULTIPLE` itself, stream-copies every pick into the
  cache dir (sanitised display name kept), and Rust polls the
  result (`pick_multiple_files_blocking` in `src/android.rs`) and
  deletes the temp copies after staging. A native Android picker
  is proven only by running the APK on a device; it has not been
  exercised here.
- **Passphrase entry.** On Android there is no terminal, so the
  stdin passphrase prompt in `lib.rs` never fires. Instead the
  Settings page has an identity passphrase field (set/change; the
  current passphrase is verified before a change, a wrong one is an
  honest error and nothing is re-keyed), and a locked store shows an
  unlock screen in the app. Both feed the same Argon2id-wrapped
  store key (`key-wrap.bin`) the command-line prompt uses, so the
  identity, endpoint id and invite never change. The unlock screen
  itself is only proven by a real APK build / device run.
- **Camera/mic/screen capture.** The media layer now has real
  Android backends, all pure Rust except the MediaProjection
  activity above: AAudio mic/speaker (`aether-media`
  `android_audio.rs`, API-26 calls only — the `VoiceCommunication`
  preset and usage/content-type setters are API 28 and are
  deliberately not requested, so the stream opens from API 26),
  native Camera2 (`android_camera.rs`, `ACameraManager` +
  `AImageReader`, YUV_420_888 → RGBA in Rust), and a MediaProjection
  bridge (`start_android_screen_capture` in `src/android.rs` +
  `ScreenCaptureActivity.java`). The call pipeline
  (`MediaPipeline`) drives them: mic → Opus → audio track, remote
  audio → Opus decode → speaker, camera/screen → local preview.
  What is still missing, honestly: there is no VP8 encoder/decoder
  in pure Rust in this tree, so camera frames are captured and
  previewed but not VP8-encoded onto the video track, and remote
  VP8 payloads are received and counted but not decoded. And none
  of the Android backends has run on a device: the Rust modules
  are type-checked for `aarch64-linux-android` against the vendored
  `ndk` 0.9 / `ndk-sys` 0.6 APIs (scratch crate in `/tmp`, not in
  the repo), the Java compiles only in CI, and the whole flow is
  only proven by a real APK build / device run.
- **Release manifest + signing.** `AndroidManifest.xml` sets
  `android:debuggable="false"` and CI builds only the signed release
  APK, signed with the committed Kotlin-era debug keystore
  (`debug.keystore.base64`, cert SHA-256 pinned in the workflow) so
  it installs over the Kotlin app. Rotating to a private release key
  is a deliberate one-time reinstall decision, not yet taken.
- **Single ABI in CI.** Only arm64-v8a is built in CI (the
  `android-apk` job, artifact `AetherMesh-rust-arm64-apk`).
  armv7/x86_64 are not built.
- **Live location GPS fix.** The fix itself is real
  (`LocationManager` via `GpsFixHelper.java`, Rust JNI call
  shapes type-checked against the jni 0.22.4 source in a scratch
  crate), and the source/accuracy labelling is unit-tested — but
  no part of it has run on a device: the Java compiles only in
  CI, the JNI path needs a real Android activity, and a live fix
  needs a device with GPS on and a sky view. Until a device run
  proves it, the button may surface "No GPS fix in 20 s" on
  real phones for reasons the host tests cannot see (e.g. the
  main-looper listener never firing). The manual path is the
  proven fallback, and the UI never presents it as GPS.
