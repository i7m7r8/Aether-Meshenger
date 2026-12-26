//! Android entry point and platform support for the aether Slint app.
//!
//! Wiring: `mod android;` is declared in `src/lib.rs` (no `cfg` on
//! the declaration: this module gates its Android-only items itself,
//! and its host-visible helpers and tests compile and run on desktop
//! too), and `crates/aether-app/Cargo.toml` declares the cdylib
//! library target (name `aether`, so the produced library is
//! `libaether.so` and matches `android.app.lib_name` in
//! `android/AndroidManifest.xml`). This package is library-only
//! (`autobins = false`); the desktop binary lives in
//! `crates/aether-desktop`. `android_main` below is the activity
//! entry point and the app that runs is the real aether app:
//! `android_main` prepares the Android environment and then calls
//! the crate's `run_app`, which starts the store, identity, P2P node
//! and the Slint UI from `ui/app.slint` exactly as on desktop.
//!
//! What this module does, in order:
//! 1. Resolves the data directory to the app's private internal data
//!    directory (`AndroidApp::internal_data_path`) and publishes it as
//!    `AETHER_DATA_DIR`, which `src/lib.rs` reads first when resolving its
//!    data directory. Nothing is stored on shared storage.
//! 2. Initialises the Slint Android backend
//!    (`slint::android::init`, `backend-android-activity-06` feature)
//!    before any Slint call. A second call (the activity can be
//!    re-created, see below) is tolerated: an already-installed
//!    backend is logged, not fatal.
//! 3. Requests the runtime permissions the app needs (camera,
//!    microphone, notifications, media) through the Java activity.
//!    `android_main` runs on android-activity's dedicated main-loop
//!    thread, not the Java UI thread, so the actual
//!    `requestPermissions` call is posted to the Java main thread
//!    with `AndroidApp::run_on_java_main_thread`; the grant check itself
//!    (`checkSelfPermission`) is a plain binder call and runs on any
//!    thread. The permission dialog is asynchronous and its result is
//!    delivered to the activity's `onRequestPermissionsResult`, which
//!    NativeActivity does not forward to Rust, so callers must re-check
//!    with `granted_runtime_permissions` when a call starts or media is
//!    picked — `call_permissions_granted` is the call-site check.
//!    `request_runtime_permissions` returns the permissions it
//!    asked for, so the app knows what is still undecided. The
//!    No media/storage permission is declared at all: picking
//!    uses the system document picker (SAF), which needs none.
//! 4. Reads files shipped in the APK (`assets/`, e.g. the sticker and
//!    GIF packs) through the NDK `AssetManager` (`read_asset`). The
//!    desktop code paths that read those files from the crate directory
//!    cannot work on a device, so the app layer uses this helper on
//!    Android.
//! 5. Platform services the call flow needs, all over JNI from Rust
//!    (no Kotlin/Gradle layer): the system clipboard
//!    (`copy_text_to_clipboard`, for the invite link), the
//!    foreground call service (`start_call_service` /
//!    `stop_call_service`, backed by the Java
//!    `org.aether.CallService` declared in the manifest), and
//!    the MediaProjection screen-share bridge
//!    (`start_android_screen_capture` /
//!    `stop_android_screen_capture`, backed by the Java
//!    `org.aether.ScreenCaptureActivity`). Received files are
//!    opened, shared and exported through Android intents
//!    (`open_received_file` / `share_received_file` /
//!    `export_received_file`): the system viewer and share sheet
//!    get the file through the app's file provider
//!    (`org.aether.AetherFileProvider`, `content://com.aethermesh.p2p.qzkxvm.files/...`), and export writes it to shared storage
//!    through MediaStore (API 29+) or the app's external files
//!    directory below that. The JNI helpers that do the work take
//!    a `&JavaVM` and an activity pointer, so they can be
//!    type-checked for the Android target without an activity
//!    (see the scratch check in `android/README.md`). Live
//!    location's real GPS fix is the same shape
//!    ([`request_gps_fix`], backed by the Java
//!    `org.aether.GpsFixHelper`): it returns the fix with its
//!    measured accuracy and honest source (GPS preferred,
//!    network as fallback), or an error — never a fabricated
//!    coordinate. Desktop has no GPS source and keeps the
//!    manual/paste path only.
//!
//! Store key and the OS keychain: the app's store key handling lives in
//! `src/lib.rs` (`obtain_store_key`). The OS keychain is the primary
//! backend there: on Android it is the Android Keystore, wired
//! through `keyring-core` + `android-native-keyring-store`
//! (`keychain_entry` in `lib.rs` — the `keyring` v1 API has no
//! Android branch at all, so the app talks to the store through
//! `keyring-core`'s `Entry` directly; `ndk-context` is initialised
//! by android-activity before `android_main` runs, so no Java-side
//! initialisation is needed). The encrypted-file fallback is kept
//! and is still the guaranteed path: when the Keystore cannot be
//! reached, `obtain_store_key` writes a fresh random 32-byte key
//! to `store-key.bin` with owner-only (0600) permissions and logs
//! a clear warning, and an existing file key is migrated into the
//! Keystore on load when it becomes available. On Android that
//! file lives in the app-private internal data directory resolved
//! in step 1, never on shared storage. The store itself, the identity file
//! and backups stay ChaCha20-Poly1305 encrypted under keys derived
//! from that store key, exactly as on desktop.
//!
//! Lifecycle: the Slint backend is installed with an event
//! listener (`slint::android::init_with_event_listener`) that
//! tracks foreground/background ([`on_android_lifecycle_event`]).
//! The Slint platform can be installed only once per process and
//! its window adapter is bound to the first activity, so an
//! activity destroy (recents swipe, finish, unlisted config
//! change) can never be followed by a working second
//! `android_main` in the same process — the relaunch sits on the
//! system splash forever with no first frame. Therefore
//! `android_main` exits the process when `run_app` returns (the
//! event loop only ends on destroy/quit/startup failure), and a
//! defensive second entry exits immediately: the next launcher /
//! recents tap then starts a fresh process with a fresh backend,
//! exactly like a system process kill. Backgrounding (pause/stop
//! without destroy) is unaffected — the node keeps running.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
#[cfg(target_os = "android")]
use std::sync::atomic::Ordering;

/// Android package name, matching `android/AndroidManifest.xml`.
/// Test-only parity pin: production code reads the package
/// name from the activity over JNI, never from this constant.
#[cfg(test)]
pub const PACKAGE_NAME: &str = "com.aethermesh.p2p.qzkxvm";
/// Minimum Android API level (Android 8.0). Test-only parity
/// pin against the manifest; production SDK gates compare
/// against the live `sdk_int`, not this floor.
#[cfg(test)]
pub const MIN_SDK_VERSION: i32 = 26;
/// Target Android API level, matching `android/AndroidManifest.xml`.
pub const TARGET_SDK_VERSION: i32 = 37;
/// Request code passed to `Activity.requestPermissions`, so the result
/// can be told apart from other requests.
pub const PERMISSION_REQUEST_CODE: i32 = 0x797a;
/// Every permission declared in `android/AndroidManifest.xml`.
/// Test-only: the parity tests compare this list against the
/// manifest and `Cargo.toml`; production requests use the
/// per-permission constants below.
#[cfg(test)]
pub const MANIFEST_PERMISSIONS: &[&str] = &[
    "android.permission.INTERNET",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.ACCESS_WIFI_STATE",
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.FOREGROUND_SERVICE_MICROPHONE",
    "android.permission.FOREGROUND_SERVICE_CAMERA",
    "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
    "android.permission.FOREGROUND_SERVICE_PHONE_CALL",
    "android.permission.MANAGE_OWN_CALLS",
    "android.permission.FOREGROUND_SERVICE_DATA_SYNC",
    "android.permission.FOREGROUND_SERVICE_SPECIAL_USE",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.WAKE_LOCK",
    "android.permission.VIBRATE",
    "android.permission.USE_FULL_SCREEN_INTENT",
    "android.permission.MODIFY_AUDIO_SETTINGS",
    "android.permission.USE_BIOMETRIC",
    // slice12 Bluetooth call-audio routing: CONNECT is
    // runtime on API 31+ (on demand only, never startup);
    // legacy BLUETOOTH is install-time, capped at API 30.
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.BLUETOOTH",
];
/// Fine location: the precise GPS fix live location sharing uses.
/// Declared in the manifest, but deliberately NOT in
/// [`RUNTIME_PERMISSIONS`]: it is requested on demand when the
/// user taps "Use my location", never at startup — messaging
/// works fine without it, and a location prompt on first launch
/// would be intrusive.
pub const LOCATION_FINE_PERMISSION: &str = "android.permission.ACCESS_FINE_LOCATION";
/// Coarse location: the network-provider fallback for a fix when
/// GPS cannot produce one. Requested together with
/// [`LOCATION_FINE_PERMISSION`], on demand only, like it.
pub const LOCATION_COARSE_PERMISSION: &str = "android.permission.ACCESS_COARSE_LOCATION";
/// How long a GPS fix request waits for a live fix, in
/// milliseconds (see [`request_gps_fix`]).
pub const GPS_FIX_TIMEOUT_MILLIS: u64 = 20_000;
/// Notification runtime permission; only exists on API 33+.
/// Below that, notifications are governed by the channel and
/// the app-level toggle, and requesting an unknown permission
/// would report denied forever.
pub const POST_NOTIFICATIONS_PERMISSION: &str = "android.permission.POST_NOTIFICATIONS";
/// First API level with the notification runtime permission.
pub const POST_NOTIFICATIONS_PERMISSION_SDK: i32 = 33;
/// Runtime ("dangerous") permissions: declared in the manifest, but
/// Android only grants them after the user accepts a system dialog.
/// These are the permissions the app requests at startup; a denied one
/// disables only the feature that needs it (calls, notifications,
/// picking existing media), never messaging itself.
pub const RUNTIME_PERMISSIONS: &[&str] = &[
    // Startup only (external-handoffs audit): notifications are
    // core messaging. Camera/mic are requested
    // on demand at call time ([`request_call_permissions`]);
    // media-library permissions are never requested — picking
    // uses the system document picker (SAF), which needs no
    // library access at all.
    "android.permission.POST_NOTIFICATIONS",
];
/// Camera, requested on demand for a video call / screen share.
pub const CAMERA_PERMISSION: &str = "android.permission.CAMERA";
/// Microphone, requested on demand for any call / voice note.
pub const RECORD_AUDIO_PERMISSION: &str = "android.permission.RECORD_AUDIO";
/// Permissions granted at install time; the app can rely on them from
/// first launch. Test-only parity pin (see
/// `MANIFEST_PERMISSIONS`); nothing requests these at runtime.
#[cfg(test)]
pub const INSTALL_TIME_PERMISSIONS: &[&str] = &[
    "android.permission.INTERNET",
    // BootReceiver re-hold after reboot (Route A).
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.ACCESS_WIFI_STATE",
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.FOREGROUND_SERVICE_MICROPHONE",
    "android.permission.FOREGROUND_SERVICE_CAMERA",
    "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
    // Ringing-call foreground service type (phoneCall): lets
    // CallService hold wake importance while a call rings,
    // before any mic/camera permission exists. MANAGE_OWN_CALLS
    // is the normal permission Android requires for that type.
    "android.permission.FOREGROUND_SERVICE_PHONE_CALL",
    "android.permission.MANAGE_OWN_CALLS",
    // WakeService dataSync type on API 29-33 (shortService on
    // API 34+ needs no typed permission).
    "android.permission.FOREGROUND_SERVICE_DATA_SYNC",
    "android.permission.FOREGROUND_SERVICE_SPECIAL_USE",
    // CallService's bounded partial wake lock (ringing + active calls).
    "android.permission.WAKE_LOCK",
    // Incoming-call vibration in vibrate ringer mode.
    "android.permission.VIBRATE",
    // Full-screen incoming-call notification. Normal
    // permission; Android 14+ additionally gates it behind
    // a per-app grant for non-calling apps, checked through
    // `PushNotifications.canUseFullScreenIntent`.
    "android.permission.USE_FULL_SCREEN_INTENT",
    // Call audio routing (AudioManager mode / speakerphone).
    "android.permission.MODIFY_AUDIO_SETTINGS",
    // Screen-lock biometric prompt; the prompt is the consent.
    "android.permission.USE_BIOMETRIC",
    // Legacy Bluetooth (API <= 30 SCO routing); the API 31+
    // BLUETOOTH_CONNECT is runtime/on-demand, not install-time.
    "android.permission.BLUETOOTH",
];
/// File name of the encrypted-file fallback for the store key.
/// Test-only pin: `obtain_store_key` in `src/lib.rs` currently
/// spells the name literally instead of using this constant.
#[cfg(test)]
pub const STORE_KEY_FILE_NAME: &str = "store-key.bin";

/// Path of the encrypted-file fallback for the store key inside the
/// given data directory. On Android the data directory is the
/// app-private internal data directory, so this file is never on
/// shared storage. Test-only for the same reason as
/// `STORE_KEY_FILE_NAME` above.
#[cfg(test)]
#[must_use]
pub fn store_key_fallback_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STORE_KEY_FILE_NAME)
}

/// The Android data directory: the app's private internal data
/// directory itself, with no extra subdirectory. `dirs::data_dir`
/// cannot be relied on under Android, so `android_main` publishes
/// this path as `AETHER_DATA_DIR` and the shared `resolve_data_dir`
/// in `src/lib.rs` picks it up. Returns `None` when the activity reports
/// no internal data path, in which case the caller leaves the
/// environment unset and the desktop fallback applies.
#[must_use]
pub fn android_data_dir(internal_data_path: Option<&Path>) -> Option<PathBuf> {
    internal_data_path.map(Path::to_path_buf)
}

/// Resolve the Android data directory from the activity.
#[cfg(target_os = "android")]
#[must_use]
pub fn resolve_android_data_dir(app: &slint::android::AndroidApp) -> Option<PathBuf> {
    android_data_dir(app.internal_data_path().as_deref())
}

/// Read a file shipped in the APK under `assets/` (for example
/// `"stickers/rocket.png"`), through the NDK `AssetManager`. Returns
/// `None` when the asset does not exist or cannot be read.
#[cfg(target_os = "android")]
#[must_use]
pub fn read_asset(app: &slint::android::AndroidApp, relative_path: &str) -> Option<Vec<u8>> {
    let path = std::ffi::CString::new(relative_path).ok()?;
    let manager = app.asset_manager();
    let mut asset = manager.open(&path)?;
    asset.buffer().ok().map(<[u8]>::to_vec)
}

/// The `AndroidApp` of the running activity, published by
/// `android_main` so code that runs after startup — for example the
/// sticker/GIF pickers, which run from the Slint UI thread, not from
/// `android_main` — can read APK assets. Replaced on every
/// `android_main` entry: a `OnceLock` kept the first (destroyed)
/// activity forever, so every later JNI helper talked to a dead
/// activity.
#[cfg(target_os = "android")]
static ANDROID_APP: std::sync::RwLock<Option<slint::android::AndroidApp>> =
    std::sync::RwLock::new(None);

/// Publish the activity's `AndroidApp` for later asset reads,
/// replacing any previous (destroyed) activity.
#[cfg(target_os = "android")]
pub fn set_android_app(app: slint::android::AndroidApp) {
    if let Ok(mut guard) = ANDROID_APP.write() {
        *guard = Some(app);
    }
}

/// The published `AndroidApp`, if `android_main` has run.
#[cfg(target_os = "android")]
#[must_use]
pub fn android_app() -> Option<slint::android::AndroidApp> {
    ANDROID_APP.read().ok().and_then(|guard| guard.clone())
}

/// List the file names in an APK `assets/` directory (for example
/// `"stickers"`), sorted. Returns `None` when the activity has not
/// been published yet or the directory cannot be opened — callers
/// fall back to the on-disk listing, which reports nothing on a
/// device instead of failing.
#[cfg(target_os = "android")]
#[must_use]
pub fn list_asset_dir(dir: &str) -> Option<Vec<String>> {
    let app = android_app()?;
    let path = std::ffi::CString::new(dir).ok()?;
    let manager = app.asset_manager();
    let asset_dir = manager.open_dir(&path)?;
    let mut names: Vec<String> = asset_dir
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    names.sort();
    Some(names)
}

/// Read a file shipped in the APK under `assets/` through the
/// published `AndroidApp` (the per-call form is [`read_asset`]).
/// Returns `None` when the activity has not been published yet or
/// the asset cannot be read.
#[cfg(target_os = "android")]
#[must_use]
pub fn read_asset_bytes(relative_path: &str) -> Option<Vec<u8>> {
    let app = android_app()?;
    read_asset(&app, relative_path)
}

/// `PackageManager.PERMISSION_GRANTED`, the value
/// `Activity.checkSelfPermission` returns for a granted permission.
#[cfg(target_os = "android")]
const PERMISSION_GRANTED: i32 = 0;

/// Runtime permissions to request on a device at this SDK level:
/// [`RUNTIME_PERMISSIONS`], filtered to the permissions that
/// exist there — `POST_NOTIFICATIONS` only on API 33+. Asking for a
/// permission the device does not know is ignored by the
/// system and would read as denied forever.
#[must_use]
pub fn runtime_permissions_for_sdk(sdk_int: i32) -> Vec<&'static str> {
    RUNTIME_PERMISSIONS
        .iter()
        .copied()
        .filter(|permission| {
            *permission != POST_NOTIFICATIONS_PERMISSION
                || sdk_int >= POST_NOTIFICATIONS_PERMISSION_SDK
        })
        .collect()
}

/// The device's SDK level (`android.os.Build.VERSION.SDK_INT`),
/// read over JNI. Falls back to [`TARGET_SDK_VERSION`] when the
/// read fails, so a failure never asks for a permission the
/// device does not have by mistake.
#[cfg(target_os = "android")]
#[must_use]
pub fn android_sdk_int(app: &slint::android::AndroidApp) -> i32 {
    let Some(vm) = java_vm(app) else {
        return TARGET_SDK_VERSION;
    };
    sdk_int_via_vm(&vm)
}

/// Installed-package facts the in-app updater needs, read from
/// `PackageManager` over JNI: application id, `versionCode`, and
/// the installed APK path (`ApplicationInfo.sourceDir`, the delta
/// base + signing-cert source). `None` on desktop or when any
/// read fails — the updater then reports honestly instead of
/// guessing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageFacts {
    /// Android application id, e.g. `com.aethermesh.p2p.qzkxvm`.
    pub application_id: String,
    /// Installed `versionCode`.
    pub version_code: i64,
    /// Path of the installed APK file.
    pub source_dir: String,
}

/// Read [`PackageFacts`] for this app over JNI.
#[cfg(target_os = "android")]
#[must_use]
pub fn installed_package_facts() -> Option<PackageFacts> {
    let app = android_app()?;
    let vm = java_vm(&app)?;
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<PackageFacts> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this JNI
        // frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let name_obj = env
            .call_method(
                &activity,
                jni::jni_str!("getPackageName"),
                jni::jni_sig!("()Ljava/lang/String;"),
                &[],
            )?
            .l()?;
        let application_id: String = env
            .cast_local::<jni::objects::JString>(name_obj)?
            .try_to_string(env)?;
        let manager = env
            .call_method(
                &activity,
                jni::jni_str!("getPackageManager"),
                jni::jni_sig!("()Landroid/content/pm/PackageManager;"),
                &[],
            )?
            .l()?;
        let name_arg = env.new_string(&application_id)?;
        let info = env
            .call_method(
                &manager,
                jni::jni_str!("getPackageInfo"),
                jni::jni_sig!("(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;"),
                &[
                    jni::objects::JValue::Object(name_arg.as_ref()),
                    jni::objects::JValue::Int(0),
                ],
            )?
            .l()?;
        // `PackageInfo.versionCode` (int field; present on every
        // API level we support, unlike `getLongVersionCode`).
        // Safety: the signature "I" and the `Int` type agree.
        let int_sig = unsafe {
            jni::signature::FieldSignature::from_raw_parts(
                jni::jni_str!("I"),
                jni::signature::JavaType::Primitive(jni::signature::Primitive::Int),
            )
        };
        let version_code = i64::from(
            env.get_field(&info, jni::jni_str!("versionCode"), int_sig)?
                .i()?,
        );
        // Safety: the signature and the `Object` type agree
        // (`applicationInfo` is an `ApplicationInfo`).
        let app_info_sig = unsafe {
            jni::signature::FieldSignature::from_raw_parts(
                jni::jni_str!("Landroid/content/pm/ApplicationInfo;"),
                jni::signature::JavaType::Object,
            )
        };
        let app_info = env
            .get_field(&info, jni::jni_str!("applicationInfo"), app_info_sig)?
            .l()?;
        // Safety: the signature and the `Object` type agree
        // (`sourceDir` is a `String`).
        let string_sig = unsafe {
            jni::signature::FieldSignature::from_raw_parts(
                jni::jni_str!("Ljava/lang/String;"),
                jni::signature::JavaType::Object,
            )
        };
        let source_obj = env
            .get_field(&app_info, jni::jni_str!("sourceDir"), string_sig)?
            .l()?;
        let source_dir: String = env
            .cast_local::<jni::objects::JString>(source_obj)?
            .try_to_string(env)?;
        Ok(PackageFacts {
            application_id,
            version_code,
            source_dir,
        })
    });
    outcome.ok()
}

/// Desktop builds have no installed APK to update.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn installed_package_facts() -> Option<PackageFacts> {
    None
}

/// Platform facts the adaptive call-quality controller needs,
/// read fresh on each call tick: battery level/charging/
/// power-saver and the active network's kind + metered flag.
/// Every field is honest-unknown when unreadable (`None` /
/// code 0), never a guessed default that would cap or
/// uncap quality on fiction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallPlatformFacts {
    /// Battery charge percent, when a battery exists.
    pub battery_percent: Option<u8>,
    /// Whether the device is charging.
    pub charging: bool,
    /// Whether OS battery-saver mode is on.
    pub power_saver: bool,
    /// Network kind code: 0 unknown, 1 Wi-Fi, 2 cellular,
    /// 3 ethernet, 4 offline.
    pub network_kind_code: u8,
    /// Whether the active network is metered.
    pub metered: bool,
}

/// Read [`CallPlatformFacts`] over JNI (`BatteryManager`,
/// `PowerManager`, `ConnectivityManager`).
#[cfg(target_os = "android")]
#[must_use]
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub fn call_platform_facts() -> CallPlatformFacts {
    let Some(app) = android_app() else {
        return CallPlatformFacts::default();
    };
    let Some(vm) = java_vm(&app) else {
        return CallPlatformFacts::default();
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<CallPlatformFacts> {
        fn service<'local>(
            env: &mut jni::Env<'local>,
            activity: &jni::objects::JObject<'local>,
            name: &str,
        ) -> jni::errors::Result<jni::objects::JObject<'local>> {
            let name_arg = env.new_string(name)?;
            env.call_method(
                activity,
                jni::jni_str!("getSystemService"),
                jni::jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                &[jni::objects::JValue::Object(name_arg.as_ref())],
            )?
            .l()
        }
        // Safety: live activity reference, non-owning borrow
        // tied to this JNI frame (as elsewhere in this file).
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let mut facts = CallPlatformFacts::default();
        if let Ok(battery) = service(env, &activity, "batterymanager") {
            // BATTERY_PROPERTY_CAPACITY = 4.
            if let Ok(level) = env
                .call_method(
                    &battery,
                    jni::jni_str!("getIntProperty"),
                    jni::jni_sig!("(I)I"),
                    &[jni::objects::JValue::Int(4)],
                )
                .and_then(|value| value.i())
            {
                // -1 means "no battery / unknown": report
                // unknown, never a fake 0% critical battery.
                facts.battery_percent = u8::try_from(level).ok().filter(|level| *level <= 100);
            }
            facts.charging = env
                .call_method(
                    &battery,
                    jni::jni_str!("isCharging"),
                    jni::jni_sig!("()Z"),
                    &[],
                )
                .and_then(|value| value.z())
                .unwrap_or(false);
        }
        if let Ok(power) = service(env, &activity, "power") {
            facts.power_saver = env
                .call_method(
                    &power,
                    jni::jni_str!("isPowerSaveMode"),
                    jni::jni_sig!("()Z"),
                    &[],
                )
                .and_then(|value| value.z())
                .unwrap_or(false);
        }
        if let Ok(connectivity) = service(env, &activity, "connectivity") {
            facts.metered = env
                .call_method(
                    &connectivity,
                    jni::jni_str!("isActiveNetworkMetered"),
                    jni::jni_sig!("()Z"),
                    &[],
                )
                .and_then(|value| value.z())
                .unwrap_or(false);
            let network = env
                .call_method(
                    &connectivity,
                    jni::jni_str!("getActiveNetwork"),
                    jni::jni_sig!("()Landroid/net/Network;"),
                    &[],
                )
                .and_then(|value| value.l());
            match network {
                Ok(network) if !network.is_null() => {
                    if let Ok(capabilities) = env
                        .call_method(
                            &connectivity,
                            jni::jni_str!("getNetworkCapabilities"),
                            jni::jni_sig!(
                                "(Landroid/net/Network;)Landroid/net/NetworkCapabilities;"
                            ),
                            &[jni::objects::JValue::Object(&network)],
                        )
                        .and_then(|value| value.l())
                        && !capabilities.is_null()
                    {
                        // TRANSPORT_CELLULAR=0, WIFI=1, ETHERNET=3.
                        let has_transport = |env: &mut jni::Env<'_>, transport: i32| {
                            env.call_method(
                                &capabilities,
                                jni::jni_str!("hasTransport"),
                                jni::jni_sig!("(I)Z"),
                                &[jni::objects::JValue::Int(transport)],
                            )
                            .and_then(|value| value.z())
                            .unwrap_or(false)
                        };
                        facts.network_kind_code = if has_transport(env, 1) {
                            1
                        } else if has_transport(env, 0) {
                            2
                        } else if has_transport(env, 3) {
                            3
                        } else {
                            0
                        };
                    }
                }
                _ => facts.network_kind_code = 4,
            }
        }
        Ok(facts)
    });
    outcome.unwrap_or_default()
}

/// Desktop: no battery/network platform source wired yet —
/// unknown network, no battery constraint claimed.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn call_platform_facts() -> CallPlatformFacts {
    CallPlatformFacts {
        battery_percent: None,
        charging: true,
        power_saver: false,
        network_kind_code: 0,
        metered: false,
    }
}

/// Read `Build.VERSION.SDK_INT` over JNI.
#[cfg(target_os = "android")]
fn sdk_int_via_vm(vm: &jni::JavaVM) -> i32 {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<i32> {
        let version_class = env.find_class(jni::jni_str!("android/os/Build$VERSION"))?;
        // `get_static_field` needs a `FieldSignature`, not a bare
        // string: "I" with the `Int` primitive type.
        // Safety: the signature string "I" and the `Int` type
        // agree (SDK_INT is an `int` field).
        let sig = unsafe {
            jni::signature::FieldSignature::from_raw_parts(
                jni::jni_str!("I"),
                jni::signature::JavaType::Primitive(jni::signature::Primitive::Int),
            )
        };
        let value = env.get_static_field(version_class, jni::jni_str!("SDK_INT"), sig)?;
        value.i()
    });
    outcome.unwrap_or(TARGET_SDK_VERSION)
}

/// Cached device SDK level for slice12 gates.
#[cfg(target_os = "android")]
fn sdk_int() -> i32 {
    static SDK: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    *SDK.get_or_init(|| {
        android_app()
            .and_then(|app| java_vm(&app))
            .map_or(TARGET_SDK_VERSION, |vm| sdk_int_via_vm(&vm))
    })
}

/// Device local UTC offset in minutes (east positive, DST
/// included) right now, from `java.util.TimeZone.getDefault()`
/// — the timezone Android itself is using at this moment.
/// Read fresh on every call: after the user travels or
/// changes the system timezone, the very next notification
/// decision uses the new zone, with no process restart and
/// no cached zone to go stale. `None` before `android_main`
/// publishes the activity or if the JNI call fails; the
/// caller falls back to chrono then.
#[cfg(target_os = "android")]
#[must_use]
pub fn local_utc_offset_minutes() -> Option<i32> {
    local_utc_offset_minutes_at(crate::now_millis())
}

/// Device local UTC offset in minutes at a given instant
/// (east positive), from `java.util.TimeZone.getDefault()`
/// `.getOffset(instant)` — the zone rules Android applies
/// *at that instant*, so a scheduled-send label for a time
/// after a DST transition shows the clock the device will
/// actually read then, not today's offset. `None` before
/// `android_main` publishes the activity or if JNI fails.
#[cfg(target_os = "android")]
#[must_use]
pub fn local_utc_offset_minutes_at(millis: u64) -> Option<i32> {
    let app = android_app()?;
    let vm = java_vm(&app)?;
    let now_millis = i64::try_from(millis).unwrap_or(i64::MAX);
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<i32> {
        let zone_class = env.find_class(jni::jni_str!("java/util/TimeZone"))?;
        let zone = env
            .call_static_method(
                zone_class,
                jni::jni_str!("getDefault"),
                jni::jni_sig!("()Ljava/util/TimeZone;"),
                &[],
            )?
            .l()?;
        let offset_millis = env
            .call_method(
                &zone,
                jni::jni_str!("getOffset"),
                jni::jni_sig!("(J)I"),
                &[jni::objects::JValue::Long(now_millis)],
            )?
            .i()?;
        Ok(offset_millis / 60_000)
    });
    outcome.ok()
}

/// Desktop has no `java.util.TimeZone`; the caller uses
/// chrono's local offset there.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn local_utc_offset_minutes() -> Option<i32> {
    None
}

/// Desktop counterpart of the Android instant-offset read;
/// the caller uses chrono's zone rules there.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn local_utc_offset_minutes_at(_millis: u64) -> Option<i32> {
    None
}

/// slice15 first-run seed: system language from
/// `java.util.Locale.getDefault().getLanguage()` and font
/// scale from `Configuration.fontScale`
/// (`activity.getResources().getConfiguration().fontScale`),
/// read over JNI. `None` before `android_main` publishes the
/// activity or if any JNI step fails — the caller then keeps
/// the stored/default values, never a guessed seed. The seed
/// is only applied where the user has made no in-app choice
/// (`ui_error_app::resolve_seed`).
#[cfg(target_os = "android")]
#[must_use]
pub fn system_locale_seed() -> Option<crate::ui_error_app::SystemSeed> {
    let app = android_app()?;
    let vm = java_vm(&app)?;
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let outcome = vm.attach_current_thread(
        |env| -> jni::errors::Result<crate::ui_error_app::SystemSeed> {
            // Safety: live activity reference, non-owning
            // borrow tied to this JNI frame (as elsewhere).
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let locale_class = env.find_class(jni::jni_str!("java/util/Locale"))?;
            let locale = env
                .call_static_method(
                    locale_class,
                    jni::jni_str!("getDefault"),
                    jni::jni_sig!("()Ljava/util/Locale;"),
                    &[],
                )?
                .l()?;
            let language_obj = env
                .call_method(
                    &locale,
                    jni::jni_str!("getLanguage"),
                    jni::jni_sig!("()Ljava/lang/String;"),
                    &[],
                )?
                .l()?;
            let language_tag: String = env
                .cast_local::<jni::objects::JString>(language_obj)?
                .try_to_string(env)?;
            let resources = env
                .call_method(
                    &activity,
                    jni::jni_str!("getResources"),
                    jni::jni_sig!("()Landroid/content/res/Resources;"),
                    &[],
                )?
                .l()?;
            let configuration = env
                .call_method(
                    &resources,
                    jni::jni_str!("getConfiguration"),
                    jni::jni_sig!("()Landroid/content/res/Configuration;"),
                    &[],
                )?
                .l()?;
            // Safety: signature "F" and the Float type agree
            // (Configuration.fontScale is a float field).
            let sig = unsafe {
                jni::signature::FieldSignature::from_raw_parts(
                    jni::jni_str!("F"),
                    jni::signature::JavaType::Primitive(jni::signature::Primitive::Float),
                )
            };
            let font_scale = env
                .get_field(&configuration, jni::jni_str!("fontScale"), sig)?
                .f()?;
            Ok(crate::ui_error_app::SystemSeed {
                language_tag,
                font_scale,
            })
        },
    );
    outcome.ok()
}

/// Desktop: no Android Locale/Configuration; first run keeps
/// the defaults until the user chooses in Settings.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn system_locale_seed() -> Option<crate::ui_error_app::SystemSeed> {
    None
}

/// The subset of runtime permissions (for this device's SDK level)
/// the user has already granted, checked synchronously through
/// `Activity.checkSelfPermission` over JNI. This is a plain binder
/// call, so it runs on any thread.
#[cfg(target_os = "android")]
#[must_use]
pub fn granted_runtime_permissions(app: &slint::android::AndroidApp) -> Vec<&'static str> {
    let Some(vm) = java_vm(app) else {
        return Vec::new();
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let sdk = android_sdk_int(app);
    runtime_permissions_for_sdk(sdk)
        .into_iter()
        .filter(|permission| permission_granted(&vm, activity_raw, permission))
        .collect()
}

/// Request the startup runtime permissions for this device's
/// SDK level ([`runtime_permissions_for_sdk`]: notifications)
/// that are not granted yet,
/// and return the permissions asked for — the ones still
/// undecided when `android_main` continues. Camera/mic and
/// location are deliberately not startup permissions; they
/// are requested on demand ([`request_call_permissions`],
/// [`request_location_permission`]). The system dialog is
/// asynchronous and its result is not forwarded to Rust, so
/// callers re-check with [`granted_runtime_permissions`].
/// The actual `requestPermissions` call is posted to the
/// Java main thread, as it shows the system dialog.
#[cfg(target_os = "android")]
#[must_use]
pub fn request_runtime_permissions(app: &slint::android::AndroidApp) -> Vec<&'static str> {
    let granted = granted_runtime_permissions(app);
    let missing: Vec<&'static str> = runtime_permissions_for_sdk(android_sdk_int(app))
        .into_iter()
        .filter(|permission| !granted.contains(permission))
        .collect();
    if missing.is_empty() {
        return missing;
    }
    let vm = java_vm(app);
    let app_for_request = app.clone();
    let requested = missing.clone();
    app.run_on_java_main_thread(Box::new(move || {
        let Some(vm) = vm else {
            return;
        };
        let activity_raw = app_for_request.activity_as_ptr() as jni::sys::jobject;
        request_permissions_on_ui_thread(&vm, activity_raw, &requested);
    }));
    missing
}

/// Check whether one runtime permission is granted right now (for
/// a call or a media pick), without requesting anything. Returns
/// `false` when the activity is not published yet or the JNI call
/// fails: callers treat that as "not granted" and surface a clear
/// error instead of starting the call.
#[cfg(target_os = "android")]
#[must_use]
pub fn runtime_permission_granted(app: &slint::android::AndroidApp, permission: &str) -> bool {
    let Some(vm) = java_vm(app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    permission_granted(&vm, activity_raw, permission)
}

/// The runtime permissions an audio-only call needs, and whether
/// they are all granted right now: only the microphone. An audio
/// call must not demand the camera — a user who granted the mic
/// but not the camera could otherwise never call at all. (Video
/// calls use [`call_permissions_granted`], which needs both.)
#[cfg(target_os = "android")]
#[must_use]
pub fn audio_permissions_granted(app: &slint::android::AndroidApp) -> bool {
    runtime_permission_granted(app, RECORD_AUDIO_PERMISSION)
}

/// The runtime permissions a call needs, and whether they are all
/// granted right now. The app calls this before starting a call
/// (or a screen share) and refuses with a clear error when one is
/// missing, instead of starting a call that cannot capture.
#[cfg(target_os = "android")]
#[must_use]
pub fn call_permissions_granted(app: &slint::android::AndroidApp) -> bool {
    runtime_permission_granted(app, CAMERA_PERMISSION)
        && runtime_permission_granted(app, RECORD_AUDIO_PERMISSION)
}

/// Request permissions on demand, once per process per
/// permission set: startup no longer asks for camera/mic
/// (external-handoffs audit). The system dialog is
/// asynchronous; the caller refuses this attempt honestly and
/// the user retries after granting.
#[cfg(target_os = "android")]
fn request_permissions_on_demand(wanted: &[&'static str]) {
    let Some(app) = android_app() else {
        return;
    };
    let missing: Vec<&'static str> = wanted
        .iter()
        .copied()
        .filter(|permission| !runtime_permission_granted(&app, permission))
        .collect();
    if missing.is_empty() {
        return;
    }
    let vm = java_vm(&app);
    let app_for_request = app.clone();
    app.run_on_java_main_thread(Box::new(move || {
        let Some(vm) = vm else {
            return;
        };
        let activity_raw = app_for_request.activity_as_ptr() as jni::sys::jobject;
        request_permissions_on_ui_thread(&vm, activity_raw, &missing);
    }));
}

/// Request camera/mic on demand (call tap).
#[cfg(target_os = "android")]
pub fn request_call_permissions(video: bool) {
    if video {
        request_permissions_on_demand(&[CAMERA_PERMISSION, RECORD_AUDIO_PERMISSION]);
    } else {
        request_permissions_on_demand(&[RECORD_AUDIO_PERMISSION]);
    }
}

/// Desktop: no runtime permission model, nothing to request.
#[cfg(not(target_os = "android"))]
pub fn request_call_permissions(_video: bool) {}

/// Lock the activity to portrait while the QR scanner runs, or
/// release the lock (`SCREEN_ORIENTATION_UNSPECIFIED`, the
/// app's normal state — the manifest sets no orientation).
/// The scanner preview is rotated upright for portrait from
/// the sensor orientation; without the lock, tilting the phone
/// rotates the UI while the camera frame stays sensor-fixed,
/// so the preview flips sideways mid-scan. Signal locks its
/// scanner the same way. Posted to the Java main thread, as
/// `setRequestedOrientation` is an activity call.
#[cfg(target_os = "android")]
pub fn set_portrait_orientation_lock(locked: bool) {
    let Some(app) = android_app() else {
        return;
    };
    let vm = java_vm(&app);
    let app_for_lock = app.clone();
    app.run_on_java_main_thread(Box::new(move || {
        let Some(vm) = vm else {
            return;
        };
        let activity_raw = app_for_lock.activity_as_ptr() as jni::sys::jobject;
        let _ = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
            // Safety: `activity_raw` is the live activity the
            // AndroidApp publishes; the local ref wraps it for
            // this call only.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            // ActivityInfo.SCREEN_ORIENTATION_PORTRAIT = 1,
            // SCREEN_ORIENTATION_UNSPECIFIED = -1.
            env.call_method(
                &activity,
                jni::jni_str!("setRequestedOrientation"),
                jni::jni_sig!("(I)V"),
                &[jni::objects::JValue::Int(if locked { 1 } else { -1 })],
            )?;
            Ok(())
        });
    }));
}

/// Desktop: no activity orientation to lock.
#[cfg(not(target_os = "android"))]
pub fn set_portrait_orientation_lock(_locked: bool) {}

/// Re-request `POST_NOTIFICATIONS` when the user turns
/// notifications on in Settings (API 33+ only). Startup asks
/// once; a plain denial there meant no dialog ever again and
/// contact/message/call notifications silently dropped until
/// the user found the system Settings button. A permanent
/// denial still shows no dialog — that path stays the
/// Settings repair button.
#[cfg(target_os = "android")]
pub fn request_notification_permission() {
    let Some(app) = android_app() else {
        return;
    };
    if android_sdk_int(&app) >= POST_NOTIFICATIONS_PERMISSION_SDK {
        request_permissions_on_demand(&[POST_NOTIFICATIONS_PERMISSION]);
    }
}

/// Desktop: no notification runtime permission.
#[cfg(not(target_os = "android"))]
pub fn request_notification_permission() {}

/// Whether Android says a rationale should be shown for
/// `permission`: true only after a plain denial (not before
/// the first ask, not after a permanent denial).
#[cfg(target_os = "android")]
fn permission_rationale(permission: &str) -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
        // Safety: live activity reference, non-owning borrow.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let name = env.new_string(permission)?;
        env.call_method(
            &activity,
            jni::jni_str!("shouldShowRequestPermissionRationale"),
            jni::jni_sig!("(Ljava/lang/String;)Z"),
            &[jni::objects::JValue::Object(name.as_ref())],
        )?
        .z()
    })
    .unwrap_or(false)
}

/// Request the call permissions and wait for the user's
/// decision, so granting in the system dialog retries the
/// same call automatically instead of failing it first
/// (device report 2026-12-20: blocked-preflight with no
/// dialog ever shown — the request was never wired).
/// Returns true once every needed permission is granted.
/// A fresh plain denial (rationale flips false→true) ends
/// the wait early; a permanent denial shows no dialog, so
/// the wait is bounded and the caller then offers the
/// Settings deep link. Blocking: worker threads only,
/// never the UI thread.
#[cfg(target_os = "android")]
#[must_use]
pub fn wait_for_call_permissions(video: bool) -> bool {
    let wanted: &[&'static str] = if video {
        &[CAMERA_PERMISSION, RECORD_AUDIO_PERMISSION]
    } else {
        &[RECORD_AUDIO_PERMISSION]
    };
    wait_for_permissions(wanted, || request_call_permissions(video))
}

/// Request the microphone and wait for the decision (voice
/// note tap): granting in the system dialog starts the same
/// recording instead of failing it first. The old voice path
/// fired the async request and opened the capture device
/// immediately, so first use always errored before the user
/// could answer the dialog. Blocking: worker threads only.
#[cfg(target_os = "android")]
#[must_use]
pub fn wait_for_mic_permission() -> bool {
    wait_for_permissions(&[RECORD_AUDIO_PERMISSION], request_mic_permission)
}

/// Desktop: no runtime permission model, always allowed.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn wait_for_mic_permission() -> bool {
    request_mic_permission();
    true
}

/// Whether the microphone is granted right now, without
/// requesting anything (voice-note pre-check).
#[must_use]
pub fn mic_permission_granted() -> bool {
    #[cfg(target_os = "android")]
    {
        android_app().is_some_and(|app| runtime_permission_granted(&app, RECORD_AUDIO_PERMISSION))
    }
    #[cfg(not(target_os = "android"))]
    {
        true
    }
}

/// Request the camera and wait for the decision (video-note /
/// QR-scan tap): granting in the system dialog starts the
/// same capture instead of failing it first. Video notes
/// previously never requested CAMERA at all, so first use
/// always died in `create_camera_back`. Blocking: worker
/// threads only.
#[cfg(target_os = "android")]
#[must_use]
pub fn wait_for_camera_permission() -> bool {
    wait_for_permissions(&[CAMERA_PERMISSION], request_camera_permission)
}

/// Desktop: no runtime permission model, always allowed.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn wait_for_camera_permission() -> bool {
    request_camera_permission();
    true
}

/// Whether the camera is granted right now, without
/// requesting anything (video-note / QR-scan pre-check).
#[must_use]
pub fn camera_permission_granted() -> bool {
    #[cfg(target_os = "android")]
    {
        android_app().is_some_and(|app| runtime_permission_granted(&app, CAMERA_PERMISSION))
    }
    #[cfg(not(target_os = "android"))]
    {
        true
    }
}

#[cfg(target_os = "android")]
#[must_use]
fn wait_for_permissions(wanted: &[&'static str], request: impl FnOnce()) -> bool {
    // Serialize permission waits: concurrent requestPermissions
    // with same code coalesce and false-deny each other.
    static WAIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _wait_guard = WAIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(app) = android_app() else {
        return false;
    };
    if wanted
        .iter()
        .all(|permission| runtime_permission_granted(&app, permission))
    {
        return true;
    }
    let rationale_before: Vec<bool> = wanted
        .iter()
        .map(|permission| permission_rationale(permission))
        .collect();
    // The caller-supplied request fires exactly here, after
    // the rationale snapshot above and only when something is
    // actually missing (the early return): the fire-and-forget
    // `request_*_permission` entry points are this step.
    request();
    // The system permission dialog is a separate activity:
    // while it is up this activity loses window focus, and
    // focus returns when the user answers. That transition
    // is the only reliable denial signal for a repeat denial
    // (rationale was already true, so it never flips) and
    // for a permanent denial no dialog ever takes focus.
    // Without it both cases hung the full 30 s with nothing
    // on screen — read by the user as "permission not
    // working" (device report 2026-12-21).
    let focus_before = activity_has_window_focus();
    let mut dialog_seen = false;
    // 30 s: enough to read and answer the system dialog.
    for tick in 0..150 {
        std::thread::sleep(std::time::Duration::from_millis(200));
        if wanted
            .iter()
            .all(|permission| runtime_permission_granted(&app, permission))
        {
            // Grant lands before dialog activity finishes;
            // capture must not race resume/while-in-use.
            for _ in 0..15 {
                if activity_has_window_focus() {
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            return true;
        }
        // Fresh denial: rationale appeared for a permission
        // that had none before this request.
        if wanted
            .iter()
            .zip(&rationale_before)
            .any(|(permission, before)| {
                !before
                    && !runtime_permission_granted(&app, permission)
                    && permission_rationale(permission)
            })
        {
            return false;
        }
        if activity_has_window_focus() {
            if dialog_seen {
                // Dialog was up and is gone, still not
                // granted: the user denied (or dismissed).
                return false;
            }
            // No dialog within ~4 s of the request: a
            // permanent denial shows none at all, so stop
            // waiting and let the caller offer the Settings
            // repair path instead of hanging 30 s.
            if tick >= 50 {
                // ~10s: slow OEM dialog must not orphan
                return false;
            }
        } else if focus_before {
            dialog_seen = true;
        }
    }
    false
}

/// Whether this activity's window currently has focus.
/// The system permission dialog takes focus while shown,
/// so a focus loss followed by a regain is how a denial
/// is observed from Rust (the result callback belongs to
/// the Java activity and is never forwarded). `true` when
/// the activity is not published or the JNI call fails:
/// an unknown focus state must never fake a denial.
#[cfg(target_os = "android")]
fn activity_has_window_focus() -> bool {
    let Some(app) = android_app() else {
        return true;
    };
    let Some(vm) = java_vm(&app) else {
        return true;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
        // Safety: live activity reference, non-owning borrow.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        env.call_method(
            &activity,
            jni::jni_str!("hasWindowFocus"),
            jni::jni_sig!("()Z"),
            &[],
        )?
        .z()
    })
    .unwrap_or(true)
}

/// Desktop: no runtime permission model, always allowed.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn wait_for_call_permissions(video: bool) -> bool {
    request_call_permissions(video);
    true
}

/// Request the camera only, on demand (QR scan tap).
#[cfg(target_os = "android")]
pub fn request_camera_permission() {
    request_permissions_on_demand(&[CAMERA_PERMISSION]);
}

/// Desktop: nothing to request.
#[cfg(not(target_os = "android"))]
pub fn request_camera_permission() {}

/// Request the microphone only, on demand (voice-note tap).
#[cfg(target_os = "android")]
pub fn request_mic_permission() {
    request_permissions_on_demand(&[RECORD_AUDIO_PERMISSION]);
}

/// Desktop: nothing to request.
#[cfg(not(target_os = "android"))]
pub fn request_mic_permission() {}

/// Open this app's system Settings page — the repair path for
/// a permanently denied runtime permission (camera, mic,
/// location, local network, notifications). After "don't ask
/// again" / repeated denial, `requestPermissions` shows no
/// dialog at all, so re-requesting can never fix it; only the
/// Settings page can. Returns `false` on desktop or when the
/// intent could not be started.
#[cfg(target_os = "android")]
#[must_use]
pub fn open_app_permission_settings() -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this
        // JNI frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let package = env
            .call_method(
                &activity,
                jni::jni_str!("getPackageName"),
                jni::jni_sig!("()Ljava/lang/String;"),
                &[],
            )?
            .l()?;
        let package: String = env
            .cast_local::<jni::objects::JString>(package)?
            .try_to_string(env)?;
        let uri_class = env.find_class(jni::jni_str!("android/net/Uri"))?;
        let uri_text = env.new_string(format!("package:{package}"))?;
        let uri = env
            .call_static_method(
                &uri_class,
                jni::jni_str!("parse"),
                jni::jni_sig!("(Ljava/lang/String;)Landroid/net/Uri;"),
                &[jni::objects::JValue::Object(uri_text.as_ref())],
            )?
            .l()?;
        let action = env.new_string("android.settings.APPLICATION_DETAILS_SETTINGS")?;
        let intent = env.new_object(
            jni::jni_str!("android/content/Intent"),
            jni::jni_sig!("(Ljava/lang/String;Landroid/net/Uri;)V"),
            &[
                jni::objects::JValue::Object(action.as_ref()),
                jni::objects::JValue::Object(uri.as_ref()),
            ],
        )?;
        env.call_method(
            &activity,
            jni::jni_str!("startActivity"),
            jni::jni_sig!("(Landroid/content/Intent;)V"),
            &[jni::objects::JValue::Object(intent.as_ref())],
        )?
        .v()?;
        Ok(())
    });
    match outcome {
        Ok(()) => true,
        Err(error) => {
            eprintln!("aether: opening app permission settings failed: {error}");
            false
        }
    }
}

/// Desktop: no system permission page exists.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn open_app_permission_settings() -> bool {
    false
}

/// Wrap the activity's `JavaVM` pointer as a `jni::JavaVM`. The
/// pointer comes from android-activity and is valid while the
/// `AndroidApp` is alive; `JavaVM::from_raw` keeps a process-wide
/// singleton, so repeated calls return the same VM.
#[cfg(target_os = "android")]
pub(crate) fn java_vm(app: &slint::android::AndroidApp) -> Option<jni::JavaVM> {
    let ptr = app.vm_as_ptr().cast::<jni::sys::JavaVM>();
    if ptr.is_null() {
        return None;
    }
    // Safety: the pointer is the live JavaVM handed out by
    // android-activity for this activity, and it is non-null (checked
    // above). The VM outlives this call.
    Some(unsafe { jni::JavaVM::from_raw(ptr) })
}

/// Check one permission with `Activity.checkSelfPermission`.
///
/// # Safety
///
/// `activity_raw` must be the activity's JNI object reference from
/// `AndroidApp::activity_as_ptr`, valid on the calling thread for the
/// duration of the call. The reference is borrowed, never owned or
/// deleted here.
#[cfg(target_os = "android")]
fn permission_granted(vm: &jni::JavaVM, activity_raw: jni::sys::jobject, permission: &str) -> bool {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
        // Safety: `activity_raw` is the live activity reference, and
        // the wrapper is a non-owning borrow tied to this JNI frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let name = env.new_string(permission)?;
        let result = env.call_method(
            &activity,
            jni::jni_str!("checkSelfPermission"),
            jni::jni_sig!("(Ljava/lang/String;)I"),
            &[jni::objects::JValue::Object(name.as_ref())],
        )?;
        Ok(result.i()? == PERMISSION_GRANTED)
    });
    outcome.unwrap_or(false)
}

/// Call `Activity.requestPermissions` for the given permissions. This
/// must run on the Java UI thread: it shows the system permission
/// dialog. Errors are logged; the app keeps working with the
/// permissions it already has.
///
/// # Safety
///
/// `activity_raw` must be the activity's JNI object reference from
/// `AndroidApp::activity_as_ptr`, valid on the calling thread for the
/// duration of the call. The reference is borrowed, never owned or
/// deleted here.
#[cfg(target_os = "android")]
fn request_permissions_on_ui_thread(
    vm: &jni::JavaVM,
    activity_raw: jni::sys::jobject,
    permissions: &[&str],
) {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        // Safety: `activity_raw` is the live activity reference, and
        // the wrapper is a non-owning borrow tied to this JNI frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let string_class = env.find_class(jni::jni_str!("java/lang/String"))?;
        // Create the initial element first: `Env` cannot be borrowed
        // mutably twice, so it cannot be built inline as an argument
        // to `new_object_array`.
        let empty = env.new_string("")?;
        let names = env.new_object_array(
            i32::try_from(permissions.len()).unwrap_or(0),
            &string_class,
            empty,
        )?;
        for (index, permission) in permissions.iter().enumerate() {
            let name = env.new_string(permission)?;
            names.set_element(env, index, &name)?;
        }
        env.call_method(
            &activity,
            jni::jni_str!("requestPermissions"),
            jni::jni_sig!("([Ljava/lang/String;I)V"),
            &[
                jni::objects::JValue::Object(names.as_ref()),
                jni::objects::JValue::Int(PERMISSION_REQUEST_CODE),
            ],
        )?
        .v()?;
        Ok(())
    });
    if let Err(error) = outcome {
        eprintln!("aether: requesting Android permissions failed: {error}");
    }
}

// --- Live-location GPS fix -------------------------------------------
// A real fix for live location sharing, from the Android
// `LocationManager` through the Java helper
// `org.aether.GpsFixHelper` (`android/java/org/aether/
// GpsFixHelper.java`, compiled into DEX by cargo-apk2 like the
// other Java helpers). The helper takes a fresh last-known GPS
// fix when one exists, otherwise registers a listener and waits
// up to the timeout for a live fix, preferring GPS over the
// network provider and reporting which one produced the fix.
// Rust only labels a fix "GPS" when the provider really was GPS,
// and only with the accuracy the receiver reported — see
// `aether_messaging::location::LocationFix`.
//
// The request runs on a worker thread (the helper blocks up to
// the timeout), never on the Slint UI thread; `lib.rs` calls
// [`request_gps_fix`] through `run_in_background`. Desktop has
// no GPS source: the host versions below return
// [`LocationFixError::Unavailable`], so the UI falls back to
// pasted coordinates and labels them manual, never GPS.

/// Whether a location permission is granted right now: fine
/// (precise GPS) OR coarse (Android 12+ "approximate" —
/// network-provider fix only, labelled as such). Checking
/// fine alone looped approximate-only users through the
/// request dialog forever. Returns `false` when the activity
/// is not published yet.
#[must_use]
pub fn location_permission_granted() -> bool {
    #[cfg(target_os = "android")]
    {
        let Some(app) = android_app() else {
            return false;
        };
        runtime_permission_granted(&app, LOCATION_FINE_PERMISSION)
            || runtime_permission_granted(&app, LOCATION_COARSE_PERMISSION)
    }
    #[cfg(not(target_os = "android"))]
    {
        false
    }
}

/// Request location and wait for the decision ("Use my
/// location" tap): either precise or approximate grant
/// counts, and granting starts the same fix instead of
/// making the user tap again. Blocking: worker threads only.
#[cfg(target_os = "android")]
#[must_use]
pub fn wait_for_location_permission() -> bool {
    if location_permission_granted() {
        return true;
    }
    let rationale_before = permission_rationale(LOCATION_FINE_PERMISSION)
        || permission_rationale(LOCATION_COARSE_PERMISSION);
    request_location_permission();
    for _ in 0..150 {
        std::thread::sleep(std::time::Duration::from_millis(200));
        if location_permission_granted() {
            return true;
        }
        if !rationale_before
            && (permission_rationale(LOCATION_FINE_PERMISSION)
                || permission_rationale(LOCATION_COARSE_PERMISSION))
        {
            return false;
        }
    }
    false
}

/// Desktop: no GPS source; the fix itself reports
/// Unavailable, so never claim a grant here.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn wait_for_location_permission() -> bool {
    false
}

/// Request the location permissions (fine + coarse) for a fix.
/// The dialog is asynchronous and its result is not forwarded
/// to Rust (same as [`request_runtime_permissions`]), so the
/// caller asks the user to tap "Use my location" again after
/// allowing it. Does nothing on desktop (no permission model).
pub fn request_location_permission() {
    #[cfg(target_os = "android")]
    {
        let Some(app) = android_app() else {
            return;
        };
        let Some(vm) = java_vm(&app) else {
            return;
        };
        let app_for_request = app.clone();
        let permissions = [LOCATION_FINE_PERMISSION, LOCATION_COARSE_PERMISSION];
        app.run_on_java_main_thread(Box::new(move || {
            let activity_raw = app_for_request.activity_as_ptr() as jni::sys::jobject;
            request_permissions_on_ui_thread(&vm, activity_raw, &permissions);
        }));
    }
}

/// Whether the GPS and network location providers are enabled
/// right now, as `(gps, network)`. `(false, false)` on desktop
/// and when the activity is not published yet or the JNI call
/// fails — callers treat that as "location is off" and say so,
/// instead of waiting out a timeout for a fix that cannot come.
#[cfg(target_os = "android")]
#[must_use]
pub fn location_providers_enabled() -> (bool, bool) {
    let Some(app) = android_app() else {
        return (false, false);
    };
    let Some(vm) = java_vm(&app) else {
        return (false, false);
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    location_providers_enabled_via_vm(&vm, activity_raw)
}

/// Desktop: no location providers exist.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn location_providers_enabled() -> (bool, bool) {
    (false, false)
}

/// Read `LocationManager.isProviderEnabled` for the GPS and
/// network providers over JNI.
#[cfg(target_os = "android")]
fn location_providers_enabled_via_vm(
    vm: &jni::JavaVM,
    activity_raw: jni::sys::jobject,
) -> (bool, bool) {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<(bool, bool)> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this JNI
        // frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let service_name = env.new_string("location")?;
        let manager = env
            .call_method(
                &activity,
                jni::jni_str!("getSystemService"),
                jni::jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                &[jni::objects::JValue::Object(service_name.as_ref())],
            )?
            .l()?;
        let mut enabled = (false, false);
        for (provider, slot) in [("gps", &mut enabled.0), ("network", &mut enabled.1)] {
            let name = env.new_string(provider)?;
            let value = env
                .call_method(
                    &manager,
                    jni::jni_str!("isProviderEnabled"),
                    jni::jni_sig!("(Ljava/lang/String;)Z"),
                    &[jni::objects::JValue::Object(name.as_ref())],
                )?
                .z()?;
            *slot = value;
        }
        Ok(enabled)
    });
    outcome.unwrap_or((false, false))
}

/// Request one real GPS fix, waiting up to `timeout_millis` for
/// a live fix. Returns the fix with its real accuracy and honest
/// source (GPS preferred, network as fallback), or a
/// [`aether_messaging::location::LocationFixError`]:
/// [`NoPermission`](aether_messaging::location::LocationFixError::NoPermission)
/// when the location permission is not granted,
/// [`LocationDisabled`](aether_messaging::location::LocationFixError::LocationDisabled)
/// when no provider is enabled,
/// [`Timeout`](aether_messaging::location::LocationFixError::Timeout)
/// when no fix arrived in time, and
/// [`Unavailable`](aether_messaging::location::LocationFixError::Unavailable)
/// on desktop, which has no GPS source. Never returns a
/// fabricated coordinate: every failure is an error the UI
/// reports, with manual entry as the fallback.
///
/// # Errors
/// Returns the
/// [`LocationFixError`](aether_messaging::location::LocationFixError)
/// variant naming the failure: no permission, location
/// disabled, timeout, or unavailable on this platform.
pub fn request_gps_fix(
    timeout_millis: u64,
) -> Result<aether_messaging::location::LocationFix, aether_messaging::location::LocationFixError> {
    use aether_messaging::location::LocationFixError;
    #[cfg(target_os = "android")]
    {
        if !location_permission_granted() {
            return Err(LocationFixError::NoPermission);
        }
        if location_providers_enabled() == (false, false) {
            return Err(LocationFixError::LocationDisabled);
        }
        let Some(app) = android_app() else {
            return Err(LocationFixError::NoFix);
        };
        let Some(vm) = java_vm(&app) else {
            return Err(LocationFixError::NoFix);
        };
        let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
        request_gps_fix_via_vm(&vm, activity_raw, timeout_millis)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = timeout_millis;
        Err(LocationFixError::Unavailable)
    }
}

/// The JNI half of [`request_gps_fix`]: call the static
/// `GpsFixHelper.getFix(Context, long)` and decode its
/// `double[] {lat, lon, accuracy, source, altitude,
/// fixTimeMillis}` (source 1 = GPS, 2 = network; altitude
/// metres above sea level, NaN when the fix has no height;
/// fixTimeMillis is the epoch millis the fix was measured,
/// so a last-known fix states its real age). A `null`
/// return means
/// the helper waited the
/// full timeout with no usable fix. Split out like
/// [`copy_text_to_clipboard_via_vm`] so the call shapes can be
/// type-checked without an activity (see the scratch check in
/// `android/README.md`).
#[cfg(target_os = "android")]
fn request_gps_fix_via_vm(
    vm: &jni::JavaVM,
    activity_raw: jni::sys::jobject,
    timeout_millis: u64,
) -> Result<aether_messaging::location::LocationFix, aether_messaging::location::LocationFixError> {
    use aether_messaging::location::{LocationFix, LocationFixError};
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<Option<LocationFix>> {
        // Safety: `activity_raw` is the live activity
        // reference, and the wrapper is a non-owning borrow
        // tied to this JNI frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let helper_class = load_app_class_current(env, "org.aether.GpsFixHelper")?;
        let result = env.call_static_method(
            helper_class,
            jni::jni_str!("getFix"),
            jni::jni_sig!("(Landroid/content/Context;J)[D"),
            &[
                jni::objects::JValue::Object(activity.as_ref()),
                jni::objects::JValue::Long(i64::try_from(timeout_millis).unwrap_or(0)),
            ],
        )?;
        // A null array is the helper's "no fix in time".
        if result.is_null() {
            return Ok(None);
        }
        let raw = result.l()?;
        let array = env.cast_local::<jni::objects::JDoubleArray>(raw)?;
        let length = array.len(env)?;
        // 6 with fix time; 5/4 tolerated so an older helper
        // class still yields a fix (height / fix time
        // unknown, never invented).
        if !(4..=6).contains(&length) {
            return Ok(None);
        }
        let mut values = [f64::NAN; 6];
        array.get_region(env, 0, &mut values[..length])?;
        let [lat, lon, accuracy, source, altitude, fix_time_millis] = values;
        let fix = match source {
            1.0 => LocationFix::gps(lat, lon, accuracy),
            2.0 => LocationFix::network(lat, lon, accuracy),
            _ => Err(aether_messaging::MessagingError::Invalid(format!(
                "unknown GPS fix source {source}"
            ))),
        }
        // NaN/implausible altitude drops to unknown inside
        // with_elevation; the fix itself stays usable. The
        // measurement time rides along the same way: absent
        // or non-finite is unknown, never "now".
        .map(|fix| {
            #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            // finite and positive checked; saturating float cast
            let fix_millis = (fix_time_millis.is_finite() && fix_time_millis > 0.0)
                .then_some(fix_time_millis as u64);
            fix.with_elevation(Some(altitude))
                .with_fix_millis(fix_millis)
        });
        // An invalid fix (out-of-range coordinates, unknown
        // accuracy) is no fix, never a shareable position.
        Ok(fix.ok())
    });
    match outcome {
        Ok(Some(fix)) => Ok(fix),
        Ok(None) => Err(LocationFixError::Timeout),
        Err(error) => {
            eprintln!("aether: GPS fix request failed: {error}");
            Err(LocationFixError::NoFix)
        }
    }
}

/// Probe a picked video file for the media send-quality
/// decision (`media_quality_app::plan_video_transcode`):
/// coded dimensions, rotation, duration, bitrate, frame
/// rate, audio shape and HDR flag, measured by
/// `MediaExtractor` in the Java `org.aether.VideoTranscoder`
/// helper. `None` on desktop (no file transcoder there, so
/// videos go as picked), when the file has no video track,
/// or when the JNI call fails — every `None` means the
/// original file is sent exactly as picked.
#[must_use]
pub fn probe_video_file(path: &Path) -> Option<crate::media_quality_app::VideoProbe> {
    #[cfg(target_os = "android")]
    {
        let app = android_app()?;
        let vm = java_vm(&app)?;
        probe_video_file_via_vm(&vm, path)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = path;
        None
    }
}

/// The JNI half of [`probe_video_file`]: call the static
/// `VideoTranscoder.probe(String)` and decode its
/// `long[] {width, height, rotation, durationUs,
/// bitrateBps, fpsMilli, hasAudio, audioChannels,
/// audioSampleRate, audioBitrateBps, hdr}`. Split out like
/// [`request_gps_fix_via_vm`] so the call shapes can be
/// type-checked without an activity.
#[cfg(target_os = "android")]
fn probe_video_file_via_vm(
    vm: &jni::JavaVM,
    path: &Path,
) -> Option<crate::media_quality_app::VideoProbe> {
    let path_text = path.to_string_lossy().into_owned();
    let outcome = vm.attach_current_thread(
        |env| -> jni::errors::Result<Option<crate::media_quality_app::VideoProbe>> {
            let helper_class = load_app_class_current(env, "org.aether.VideoTranscoder")?;
            let path_arg = env.new_string(&path_text)?;
            let result = env.call_static_method(
                helper_class,
                jni::jni_str!("probe"),
                jni::jni_sig!("(Ljava/lang/String;)[J"),
                &[jni::objects::JValue::Object(path_arg.as_ref())],
            )?;
            if result.is_null() {
                return Ok(None);
            }
            let raw = result.l()?;
            let array = env.cast_local::<jni::objects::JLongArray>(raw)?;
            if array.len(env)? != 11 {
                return Ok(None);
            }
            let mut values = [0i64; 11];
            array.get_region(env, 0, &mut values)?;
            let to_u32 = |value: i64| u32::try_from(value).unwrap_or(0);
            let to_u64 = |value: i64| u64::try_from(value).unwrap_or(0);
            Ok(Some(crate::media_quality_app::VideoProbe {
                width: to_u32(values[0]),
                height: to_u32(values[1]),
                rotation: to_u32(values[2]),
                duration_us: to_u64(values[3]),
                bitrate_bps: to_u64(values[4]),
                fps_milli: to_u32(values[5]),
                has_audio: values[6] != 0,
                audio_channels: to_u32(values[7]),
                audio_sample_rate: to_u32(values[8]),
                audio_bitrate_bps: to_u64(values[9]),
                hdr: values[10] != 0,
            }))
        },
    );
    match outcome {
        Ok(probe) => probe,
        Err(error) => {
            eprintln!("aether: video probe failed: {error}");
            None
        }
    }
}

/// Transcode a picked video to H.264/AAC MP4 at the planned
/// display dimensions through the Java
/// `org.aether.VideoTranscoder` helper (hardware
/// `MediaCodec` decode -> GLES scale/rotate -> hardware
/// encode -> `MediaMuxer`). Blocking: callers run it on a
/// worker thread, never the UI thread. Returns
/// `(frames_rendered, frames_dropped)` on success; `None`
/// on desktop, on any codec failure (the helper deletes
/// its partial output), on user cancel, or when the JNI
/// call fails — the caller tells cancel from failure by
/// its own `cancel` flag, sends the original exactly as
/// picked on failure, and keeps the output only when it
/// is smaller.
///
/// Progress + cancel: `job_id` keys the helper's per-job
/// state. While the blocking JNI call runs, a poller
/// thread reads the helper's measured permille every
/// 200 ms and reports whole percents through `on_progress`
/// (`-1` while the container states no duration), and
/// forwards `cancel` to the helper the moment the UI sets
/// it, so the codec loop stops cooperatively and deletes
/// its partial output. The poller is scoped and always
/// joined before this returns.
/// Test-only: production always goes through the trim-aware
/// `transcode_video_file_trim` (the UI plan carries trim
/// bounds, 0/0 when untrimmed); this untrimmed wrapper is
/// kept only as the desktop-`None` contract pin below.
#[cfg(test)]
#[must_use]
pub fn transcode_video_file(
    input: &Path,
    output: &Path,
    plan: &crate::media_quality_app::VideoTranscodePlan,
    job_id: u64,
    cancel: &AtomicBool,
    on_progress: &(dyn Fn(i32) + Sync),
) -> Option<(u64, u64)> {
    transcode_video_file_trim(input, output, plan, job_id, cancel, on_progress, 0, 0)
}

/// Transcode keeping only `[trim_start_us, trim_end_us)`
/// of the source (0 end = to the end); output timestamps
/// restart at zero.
#[must_use]
pub fn transcode_video_file_trim(
    input: &Path,
    output: &Path,
    plan: &crate::media_quality_app::VideoTranscodePlan,
    job_id: u64,
    cancel: &AtomicBool,
    on_progress: &(dyn Fn(i32) + Sync),
    trim_start_us: u64,
    trim_end_us: u64,
) -> Option<(u64, u64)> {
    #[cfg(target_os = "android")]
    {
        let app = android_app()?;
        let vm = java_vm(&app)?;
        let done = AtomicBool::new(false);
        let result = std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut cancel_sent = false;
                let mut last_percent = i32::MIN;
                while !done.load(Ordering::Relaxed) {
                    if cancel.load(Ordering::Relaxed) && !cancel_sent {
                        request_video_transcode_cancel(&vm, job_id);
                        cancel_sent = true;
                    }
                    let percent = video_transcode_progress_percent(&vm, job_id);
                    if percent != last_percent {
                        last_percent = percent;
                        on_progress(percent);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            });
            let result = transcode_video_file_via_vm(
                &vm,
                input,
                output,
                plan,
                job_id,
                trim_start_us,
                trim_end_us,
            );
            done.store(true, Ordering::Relaxed);
            result
        });
        result
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (
            input,
            output,
            plan,
            job_id,
            cancel,
            on_progress,
            trim_start_us,
            trim_end_us,
        );
        None
    }
}

/// Measured progress of a running transcode job as a whole
/// percent, `-1` while unknown or when no such job runs.
/// Desktop has no transcoder, so always `-1` there.
#[cfg(target_os = "android")]
fn video_transcode_progress_percent(vm: &jni::JavaVM, job_id: u64) -> i32 {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<i32> {
        let helper_class = load_app_class_current(env, "org.aether.VideoTranscoder")?;
        let result = env.call_static_method(
            helper_class,
            jni::jni_str!("progressPermille"),
            jni::jni_sig!("(J)I"),
            &[jni::objects::JValue::Long(
                i64::try_from(job_id).unwrap_or(0),
            )],
        )?;
        result.i()
    });
    match outcome {
        Ok(permille) if permille >= 0 => (permille / 10).min(100),
        Ok(_) => -1,
        Err(error) => {
            eprintln!("aether: video transcode progress failed: {error}");
            -1
        }
    }
}

/// Forward a user cancel to a running transcode job; the
/// Java codec loop stops cooperatively and deletes its
/// partial output. Unknown ids are a no-op in Java.
#[cfg(target_os = "android")]
fn request_video_transcode_cancel(vm: &jni::JavaVM, job_id: u64) {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        let helper_class = load_app_class_current(env, "org.aether.VideoTranscoder")?;
        env.call_static_method(
            helper_class,
            jni::jni_str!("requestCancel"),
            jni::jni_sig!("(J)V"),
            &[jni::objects::JValue::Long(
                i64::try_from(job_id).unwrap_or(0),
            )],
        )?;
        Ok(())
    });
    if let Err(error) = outcome {
        eprintln!("aether: video transcode cancel failed: {error}");
    }
}

/// The JNI half of `transcode_video_file_trim`: call the
/// static `VideoTranscoder.transcode(String, String, int,
/// int, int, int, int, long)` and decode its
/// `long[] {outWidth, outHeight, durationUs,
/// framesRendered, framesDropped}`.
#[cfg(target_os = "android")]
fn transcode_video_file_via_vm(
    vm: &jni::JavaVM,
    input: &Path,
    output: &Path,
    plan: &crate::media_quality_app::VideoTranscodePlan,
    job_id: u64,
    trim_start_us: u64,
    trim_end_us: u64,
) -> Option<(u64, u64)> {
    let input_text = input.to_string_lossy().into_owned();
    let output_text = output.to_string_lossy().into_owned();
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<Option<(u64, u64)>> {
        let helper_class = load_app_class_current(env, "org.aether.VideoTranscoder")?;
        let input_arg = env.new_string(&input_text)?;
        let output_arg = env.new_string(&output_text)?;
        let int_arg = |value: u32| jni::objects::JValue::Int(i32::try_from(value).unwrap_or(0));
        let result = env.call_static_method(
            helper_class,
            jni::jni_str!("transcode"),
            jni::jni_sig!("(Ljava/lang/String;Ljava/lang/String;IIIIIJJJ)[J"),
            &[
                jni::objects::JValue::Object(input_arg.as_ref()),
                jni::objects::JValue::Object(output_arg.as_ref()),
                int_arg(plan.width),
                int_arg(plan.height),
                int_arg(plan.fps),
                int_arg(plan.video_bitrate_bps),
                int_arg(plan.audio_bitrate_bps),
                jni::objects::JValue::Long(i64::try_from(job_id).unwrap_or(0)),
                jni::objects::JValue::Long(i64::try_from(trim_start_us).unwrap_or(0)),
                jni::objects::JValue::Long(i64::try_from(trim_end_us).unwrap_or(0)),
            ],
        )?;
        if result.is_null() {
            return Ok(None);
        }
        let raw = result.l()?;
        let array = env.cast_local::<jni::objects::JLongArray>(raw)?;
        if array.len(env)? != 5 {
            return Ok(None);
        }
        let mut values = [0i64; 5];
        array.get_region(env, 0, &mut values)?;
        // The helper must have produced exactly the planned
        // display dimensions; anything else is not the file
        // the send path thinks it is sending.
        if values[0] != i64::from(plan.width) || values[1] != i64::from(plan.height) {
            return Ok(None);
        }
        Ok(Some((
            u64::try_from(values[3]).unwrap_or(0),
            u64::try_from(values[4]).unwrap_or(0),
        )))
    });
    match outcome {
        Ok(frames) => frames,
        Err(error) => {
            eprintln!("aether: video transcode failed: {error}");
            None
        }
    }
}

/// `ClipDescription.EXTRA_IS_SENSITIVE` (API 33+): hides the
/// clipboard preview UI for sensitive copies. It does not stop
/// clipboard history, keyboards, or the paste target keeping
/// the text — the UI says so next to every QR copy button.
pub const CLIP_EXTRA_IS_SENSITIVE: &str = "android.content.extra.IS_SENSITIVE";

/// First SDK with the sensitive-clip extra (Android 13).
pub const CLIP_SENSITIVE_SDK: i32 = 33;

/// Whether a copy on this SDK gets the sensitive-clip extra.
#[must_use]
pub fn clip_is_marked_sensitive(sdk_int: i32) -> bool {
    sdk_int >= CLIP_SENSITIVE_SDK
}

/// Copy text to the system clipboard (`ClipboardManager`), for
/// example the invite link. Uses the published `AndroidApp`, so
/// the Slint UI thread can call it without threading the activity
/// through. Returns `false` when the activity is not published
/// yet or the JNI call fails; callers keep the status text as the
/// fallback and say the copy failed.
#[cfg(target_os = "android")]
#[must_use]
pub fn copy_text_to_clipboard(text: &str) -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    copy_text_to_clipboard_via_vm(&vm, activity_raw, text)
}

/// Copy text to the clipboard over JNI. Split out from
/// [`copy_text_to_clipboard`] so the JNI calls can be checked
/// without an activity (see the scratch typecheck in the
/// android README).
#[cfg(target_os = "android")]
fn copy_text_to_clipboard_via_vm(
    vm: &jni::JavaVM,
    activity_raw: jni::sys::jobject,
    text: &str,
) -> bool {
    // Read the SDK level before attaching (same shape as the
    // haptic helper): no nested attach inside the closure.
    let mark_sensitive = clip_is_marked_sensitive(sdk_int_via_vm(vm));
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this JNI
        // frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let service_name = env.new_string("clipboard")?;
        let manager = env
            .call_method(
                &activity,
                jni::jni_str!("getSystemService"),
                jni::jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                &[jni::objects::JValue::Object(service_name.as_ref())],
            )?
            .l()?;
        let label = env.new_string("aether")?;
        let body = env.new_string(text)?;
        let clip_data_class = env.find_class(jni::jni_str!("android/content/ClipData"))?;
        let clip = env
            .call_static_method(
                clip_data_class,
                jni::jni_str!("newPlainText"),
                jni::jni_sig!(
                    "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Landroid/content/ClipData;"
                ),
                &[
                    jni::objects::JValue::Object(label.as_ref()),
                    jni::objects::JValue::Object(body.as_ref()),
                ],
            )?
            .l()?;
        // Mark the clip sensitive on Android 13+ so the system
        // clipboard preview does not show the invite/safety
        // text. Failure is fatal to the copy: silently putting
        // an unmarked invite on the clipboard would break the
        // promise the UI makes. (History/keyboard/paste-target
        // copies remain possible — stated in the UI note.)
        if mark_sensitive {
            let description = env
                .call_method(
                    &clip,
                    jni::jni_str!("getDescription"),
                    jni::jni_sig!("()Landroid/content/ClipDescription;"),
                    &[],
                )?
                .l()?;
            let bundle_class = env.find_class(jni::jni_str!("android/os/PersistableBundle"))?;
            let extras = env.new_object(bundle_class, jni::jni_sig!("()V"), &[])?;
            let key = env.new_string(CLIP_EXTRA_IS_SENSITIVE)?;
            env.call_method(
                &extras,
                jni::jni_str!("putBoolean"),
                jni::jni_sig!("(Ljava/lang/String;Z)V"),
                &[
                    jni::objects::JValue::Object(key.as_ref()),
                    jni::objects::JValue::Bool(true),
                ],
            )?
            .v()?;
            env.call_method(
                &description,
                jni::jni_str!("setExtras"),
                jni::jni_sig!("(Landroid/os/PersistableBundle;)V"),
                &[jni::objects::JValue::Object(extras.as_ref())],
            )?
            .v()?;
        }
        env.call_method(
            &manager,
            jni::jni_str!("setPrimaryClip"),
            jni::jni_sig!("(Landroid/content/ClipData;)V"),
            &[jni::objects::JValue::Object(clip.as_ref())],
        )?
        .v()?;
        Ok(())
    });
    match outcome {
        Ok(()) => true,
        Err(error) => {
            eprintln!("aether: copy to clipboard failed: {error}");
            false
        }
    }
}

/// Current primary-clip text, for the sensitive-clipboard
/// auto-clear timer's clear-if-unchanged check
/// (`src/clipboard_app.rs`). `None` when there is no clip,
/// the clip holds no text, or Android refuses the read —
/// since Android 10 only the focused app (or the default
/// IME) may read the clipboard, so a backgrounded Aether
/// gets `None` and the timer retries instead of clearing
/// blind.
#[cfg(target_os = "android")]
#[must_use]
pub fn clipboard_text() -> Option<String> {
    let app = android_app()?;
    let vm = java_vm(&app)?;
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<Option<String>> {
        // Safety: `activity_raw` is the live activity
        // reference, and the wrapper is a non-owning borrow
        // tied to this JNI frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let service_name = env.new_string("clipboard")?;
        let manager = env
            .call_method(
                &activity,
                jni::jni_str!("getSystemService"),
                jni::jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                &[jni::objects::JValue::Object(service_name.as_ref())],
            )?
            .l()?;
        let clip = env
            .call_method(
                &manager,
                jni::jni_str!("getPrimaryClip"),
                jni::jni_sig!("()Landroid/content/ClipData;"),
                &[],
            )?
            .l()?;
        if clip.is_null() {
            return Ok(None);
        }
        let count = env
            .call_method(
                &clip,
                jni::jni_str!("getItemCount"),
                jni::jni_sig!("()I"),
                &[],
            )?
            .i()?;
        if count < 1 {
            return Ok(None);
        }
        let item = env
            .call_method(
                &clip,
                jni::jni_str!("getItemAt"),
                jni::jni_sig!("(I)Landroid/content/ClipData$Item;"),
                &[jni::objects::JValue::Int(0)],
            )?
            .l()?;
        if item.is_null() {
            return Ok(None);
        }
        let text = env
            .call_method(
                &item,
                jni::jni_str!("coerceToText"),
                jni::jni_sig!("(Landroid/content/Context;)Ljava/lang/CharSequence;"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?
            .l()?;
        if text.is_null() {
            return Ok(None);
        }
        let text = env
            .call_method(
                &text,
                jni::jni_str!("toString"),
                jni::jni_sig!("()Ljava/lang/String;"),
                &[],
            )?
            .l()?;
        let text: String = env
            .cast_local::<jni::objects::JString>(text)?
            .try_to_string(env)?;
        Ok(Some(text))
    });
    outcome.ok().flatten()
}

/// Clear the primary clip, for the auto-clear timer after
/// it verified the clip still holds Aether's copy.
/// `clearPrimaryClip` exists since API 28 (our minSdk is
/// 26), so older devices get an empty plain-text clip
/// instead — the secret is gone either way. Returns
/// `false` when the JNI call fails; the timer retries,
/// bounded.
#[cfg(target_os = "android")]
#[must_use]
pub fn clear_clipboard() -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let use_clear_primary = sdk_int_via_vm(&vm) >= 28;
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        // Safety: `activity_raw` is the live activity
        // reference, and the wrapper is a non-owning borrow
        // tied to this JNI frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let service_name = env.new_string("clipboard")?;
        let manager = env
            .call_method(
                &activity,
                jni::jni_str!("getSystemService"),
                jni::jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                &[jni::objects::JValue::Object(service_name.as_ref())],
            )?
            .l()?;
        if use_clear_primary {
            env.call_method(
                &manager,
                jni::jni_str!("clearPrimaryClip"),
                jni::jni_sig!("()V"),
                &[],
            )?
            .v()?;
        } else {
            let label = env.new_string("aether")?;
            let body = env.new_string("")?;
            let clip_data_class = env.find_class(jni::jni_str!("android/content/ClipData"))?;
            let clip = env
                .call_static_method(
                    clip_data_class,
                    jni::jni_str!("newPlainText"),
                    jni::jni_sig!(
                        "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Landroid/content/ClipData;"
                    ),
                    &[
                        jni::objects::JValue::Object(label.as_ref()),
                        jni::objects::JValue::Object(body.as_ref()),
                    ],
                )?
                .l()?;
            env.call_method(
                &manager,
                jni::jni_str!("setPrimaryClip"),
                jni::jni_sig!("(Landroid/content/ClipData;)V"),
                &[jni::objects::JValue::Object(clip.as_ref())],
            )?
            .v()?;
        }
        Ok(())
    });
    match outcome {
        Ok(()) => true,
        Err(error) => {
            eprintln!("aether: clear clipboard failed: {error}");
            false
        }
    }
}

/// A haptic-feedback kind the UI can ask for. Mapped to
/// `android.view.HapticFeedbackConstants` in
/// [`HapticKind::constant_for_sdk`]; performed through
/// `View.performHapticFeedback`, which honours the user's
/// system haptic setting and needs no `VIBRATE` permission —
/// the app never buzzes against the user's setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HapticKind {
    /// Long-press recognised (sheet opening).
    LongPress,
    /// A swipe crossed its fire threshold.
    Tick,
    /// Context action (menu/sheet affordance).
    Context,
    /// A confirming action completed (message sent).
    Confirm,
}

impl HapticKind {
    /// Parse the UI callback's kind string; unknown kinds are
    /// `None` (ignored, never a guessed buzz).
    #[must_use]
    pub fn from_ui_str(kind: &str) -> Option<Self> {
        match kind {
            "long-press" => Some(Self::LongPress),
            "tick" => Some(Self::Tick),
            "context" => Some(Self::Context),
            "confirm" => Some(Self::Confirm),
            _ => None,
        }
    }

    /// The `HapticFeedbackConstants` value for this kind on the
    /// given SDK level. `CONFIRM` (16) exists from API 30;
    /// below that it falls back to `VIRTUAL_KEY` (1), the
    /// closest pre-30 confirmation tick. The rest are API 26+
    /// (`LONG_PRESS` 0, `CLOCK_TICK` 4, `CONTEXT_CLICK` 6).
    #[must_use]
    pub const fn constant_for_sdk(self, sdk: i32) -> i32 {
        match self {
            Self::LongPress => 0,
            Self::Tick => 4,
            Self::Context => 6,
            Self::Confirm => {
                if sdk >= 30 {
                    16
                } else {
                    1
                }
            }
        }
    }
}

/// Perform haptic feedback on the activity's decor view.
/// Returns `false` when the activity is not published yet or
/// the JNI call fails; haptics are decoration, so callers
/// ignore failure. The one-argument `performHapticFeedback`
/// respects the system haptic-feedback setting.
#[cfg(target_os = "android")]
#[must_use]
pub fn perform_haptic(kind: HapticKind) -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    perform_haptic_via_vm(&vm, activity_raw, kind)
}

/// [`perform_haptic`] over JNI, split out so the calls can be
/// type-checked without an activity.
#[cfg(target_os = "android")]
fn perform_haptic_via_vm(
    vm: &jni::JavaVM,
    activity_raw: jni::sys::jobject,
    kind: HapticKind,
) -> bool {
    let constant = kind.constant_for_sdk(sdk_int_via_vm(vm));
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this
        // JNI frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let window = env
            .call_method(
                &activity,
                jni::jni_str!("getWindow"),
                jni::jni_sig!("()Landroid/view/Window;"),
                &[],
            )?
            .l()?;
        let decor = env
            .call_method(
                &window,
                jni::jni_str!("getDecorView"),
                jni::jni_sig!("()Landroid/view/View;"),
                &[],
            )?
            .l()?;
        env.call_method(
            &decor,
            jni::jni_str!("performHapticFeedback"),
            jni::jni_sig!("(I)Z"),
            &[jni::objects::JValue::Int(constant)],
        )?
        .z()
    });
    match outcome {
        Ok(performed) => performed,
        Err(error) => {
            eprintln!("aether: haptic feedback failed: {error}");
            false
        }
    }
}

/// `WindowManager.LayoutParams.FLAG_SECURE`: the window's
/// contents are treated as secure — screenshots and screen
/// recording are blocked and the recents thumbnail is blank.
/// This is Signal's "Screen security" toggle.
pub const FLAG_SECURE: i32 = 0x0000_2000;

/// Turn Signal-style screen security on or off by setting or
/// clearing `FLAG_SECURE` on the activity window. Returns
/// `false` when the activity is not published yet or the JNI
/// call fails; the setting still persists and is re-applied
/// at the next launch. Must be called on the UI thread
/// (window flags are not thread-safe to mutate elsewhere).
#[cfg(target_os = "android")]
#[must_use]
pub fn set_screen_security(enabled: bool) -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    set_screen_security_via_vm(&vm, activity_raw, enabled)
}

/// [`set_screen_security`] over JNI, split out so the calls
/// can be type-checked without an activity.
#[cfg(target_os = "android")]
fn set_screen_security_via_vm(
    vm: &jni::JavaVM,
    activity_raw: jni::sys::jobject,
    enabled: bool,
) -> bool {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this
        // JNI frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let window = env
            .call_method(
                &activity,
                jni::jni_str!("getWindow"),
                jni::jni_sig!("()Landroid/view/Window;"),
                &[],
            )?
            .l()?;
        // addFlags/clearFlags with the single FLAG_SECURE bit:
        // every other window flag (keep-screen-on during calls,
        // layout, dim) is left exactly as it was.
        if enabled {
            env.call_method(
                &window,
                jni::jni_str!("addFlags"),
                jni::jni_sig!("(I)V"),
                &[jni::objects::JValue::Int(FLAG_SECURE)],
            )?
            .v()
        } else {
            env.call_method(
                &window,
                jni::jni_str!("clearFlags"),
                jni::jni_sig!("(I)V"),
                &[jni::objects::JValue::Int(FLAG_SECURE)],
            )?
            .v()
        }
    });
    match outcome {
        Ok(()) => true,
        Err(error) => {
            eprintln!("aether: screen security flag failed: {error}");
            false
        }
    }
}

/// // white-default: `WindowInsetsController`
/// `APPEARANCE_LIGHT_STATUS_BARS` (API 30+).
pub const APPEARANCE_LIGHT_STATUS_BARS: i32 = 0x0000_0008;
/// // white-default: `WindowInsetsController`
/// `APPEARANCE_LIGHT_NAVIGATION_BARS` (API 30+).
pub const APPEARANCE_LIGHT_NAVIGATION_BARS: i32 = 0x0000_0010;
/// // white-default: `View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR`
/// (API 23+, pre-30 fallback).
pub const SYSTEM_UI_FLAG_LIGHT_STATUS_BAR: i32 = 0x0000_2000;
/// // white-default: `View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR`
/// (API 26+ = minSdk, pre-30 fallback).
pub const SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR: i32 = 0x0000_0010;

/// // white-default: bar appearance bits for a light (white)
/// surface — dark status/navigation icons. Pure so the
/// constants are host-testable.
#[must_use]
pub fn light_system_bars_appearance(light: bool) -> i32 {
    if light {
        APPEARANCE_LIGHT_STATUS_BARS | APPEARANCE_LIGHT_NAVIGATION_BARS
    } else {
        0
    }
}

/// // white-default: match status/navigation bar icon
/// contrast (and, pre-edge-to-edge, bar colour) to the app
/// theme instead of the system theme: `light = true` paints
/// dark icons for the white default, `false` light icons
/// for explicit dark / the black call surface. Returns
/// `false` when the activity is not published yet or JNI
/// fails; re-applied at next launch / theme change. UI
/// thread only.
#[cfg(target_os = "android")]
#[must_use]
pub fn set_light_system_bars(light: bool) -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    set_light_system_bars_via_vm(&vm, activity_raw, light, sdk_int())
}

/// [`set_light_system_bars`] over JNI, split out so the
/// calls can be type-checked without an activity.
#[cfg(target_os = "android")]
fn set_light_system_bars_via_vm(
    vm: &jni::JavaVM,
    activity_raw: jni::sys::jobject,
    light: bool,
    sdk: i32,
) -> bool {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        // Safety: `activity_raw` is the live activity
        // reference, non-owning borrow tied to this frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let window = env
            .call_method(
                &activity,
                jni::jni_str!("getWindow"),
                jni::jni_sig!("()Landroid/view/Window;"),
                &[],
            )?
            .l()?;
        // Bar colour for pre-API-35 (not yet enforced
        // edge-to-edge); ignored where bars are transparent.
        // White = 0xFFFFFFFF, black = 0xFF000000 as i32.
        let bar_color: i32 = if light { -1 } else { -16_777_216 };
        env.call_method(
            &window,
            jni::jni_str!("setStatusBarColor"),
            jni::jni_sig!("(I)V"),
            &[jni::objects::JValue::Int(bar_color)],
        )?
        .v()?;
        env.call_method(
            &window,
            jni::jni_str!("setNavigationBarColor"),
            jni::jni_sig!("(I)V"),
            &[jni::objects::JValue::Int(bar_color)],
        )?
        .v()?;
        if sdk >= 30 {
            let controller = env
                .call_method(
                    &window,
                    jni::jni_str!("getInsetsController"),
                    jni::jni_sig!("()Landroid/view/WindowInsetsController;"),
                    &[],
                )?
                .l()?;
            let mask = APPEARANCE_LIGHT_STATUS_BARS | APPEARANCE_LIGHT_NAVIGATION_BARS;
            env.call_method(
                &controller,
                jni::jni_str!("setSystemBarsAppearance"),
                jni::jni_sig!("(II)V"),
                &[
                    jni::objects::JValue::Int(light_system_bars_appearance(light)),
                    jni::objects::JValue::Int(mask),
                ],
            )?
            .v()
        } else {
            let decor = env
                .call_method(
                    &window,
                    jni::jni_str!("getDecorView"),
                    jni::jni_sig!("()Landroid/view/View;"),
                    &[],
                )?
                .l()?;
            let flags = env
                .call_method(
                    &decor,
                    jni::jni_str!("getSystemUiVisibility"),
                    jni::jni_sig!("()I"),
                    &[],
                )?
                .i()?;
            let bits = SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
            let flags = if light { flags | bits } else { flags & !bits };
            env.call_method(
                &decor,
                jni::jni_str!("setSystemUiVisibility"),
                jni::jni_sig!("(I)V"),
                &[jni::objects::JValue::Int(flags)],
            )?
            .v()
        }
    });
    match outcome {
        Ok(()) => true,
        Err(error) => {
            eprintln!("aether: light system bars failed: {error}");
            false
        }
    }
}

/// `EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING`: asks the
/// keyboard not to learn from what is typed in this app.
/// This is Signal's "Incognito keyboard" toggle. The flag
/// itself is set in Java (`org.aether.IncognitoInputView`);
/// the constant lives here so a test pins the value the Java
/// side must agree with.
#[cfg(test)]
pub const IME_FLAG_NO_PERSONALIZED_LEARNING: i32 = 0x0100_0000;

/// Turn Signal-style incognito keyboard on or off by
/// installing or removing the `org.aether.IncognitoInputView`
/// anchor in the decor view (see that class for why a view is
/// needed at all under NativeActivity, and why typing keeps
/// its raw key-event path). Returns `false` when the
/// activity is not published yet or the JNI call fails; the
/// setting still persists and is re-applied at the next
/// launch. Must be called on the UI thread (view hierarchy
/// mutation).
#[cfg(target_os = "android")]
#[must_use]
pub fn set_incognito_keyboard(enabled: bool) -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
        // Safety: `activity_raw` is the live activity
        // reference, and the wrapper is a non-owning borrow
        // tied to this JNI frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let class = load_app_class_current(env, "org.aether.IncognitoInputView")?;
        let result = env.call_static_method(
            class,
            jni::jni_str!("setEnabled"),
            jni::jni_sig!("(Landroid/app/Activity;Z)Z"),
            &[
                jni::objects::JValue::Object(activity.as_ref()),
                jni::objects::JValue::Bool(enabled),
            ],
        )?;
        result.z()
    });
    match outcome {
        Ok(applied) => applied,
        Err(error) => {
            eprintln!("aether: incognito keyboard toggle failed: {error}");
            false
        }
    }
}

/// Install the IME-inset helper (`org.aether.ImeInsetsHelper`)
/// that pads the content view by the keyboard height on
/// Android 15+. Targeting SDK 37 makes the platform enforce
/// edge-to-edge there, so `adjustResize` alone no longer
/// shrinks the window and the chat composer would sit hidden
/// behind the keyboard while typing; the helper applies the
/// IME inset itself (see that class for the full reasoning).
/// No-op success below API 35, where `adjustResize` still
/// works. Idempotent; must be called on the UI thread (view
/// hierarchy mutation), before the first keyboard session.
#[cfg(target_os = "android")]
#[must_use]
pub fn install_ime_insets() -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this
        // JNI frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let class = load_app_class_current(env, "org.aether.ImeInsetsHelper")?;
        let result = env.call_static_method(
            class,
            jni::jni_str!("install"),
            jni::jni_sig!("(Landroid/app/Activity;)Z"),
            &[jni::objects::JValue::Object(activity.as_ref())],
        )?;
        result.z()
    });
    match outcome {
        Ok(applied) => applied,
        Err(error) => {
            eprintln!("aether: IME insets install failed: {error}");
            false
        }
    }
}

/// Authority of the app's file provider: `content://` URIs of
/// this form are served by `org.aether.AetherFileProvider`
/// (`android/java/org/aether/AetherFileProvider.java`, declared
/// in `android/AndroidManifest.xml`). The provider only serves
/// files under the app's internal files directory, so a URI
/// handed to another app can never escape app-private storage.
pub const FILE_PROVIDER_AUTHORITY: &str = "com.aethermesh.p2p.qzkxvm.files";

/// Mirror of `SERVABLE_DIRS` in `AetherFileProvider.java`.
pub(crate) const FILE_PROVIDER_SERVABLE_DIRS: &[&str] = &[
    "media-shared",
    "media-sent",
    "downloads",
    "documents",
    "incoming",
    "outgoing-media",
    "voice-notes",
    "video-notes",
    "story-media",
    "story-cache",
    "updates",
    "proof-exports",
    "camera-capture",
    "whiteboard-exports",
    "trail-exports",
    "chat-exports",
    "call-history-exports",
    "share-exports",
];

/// Percent-encode one URI path segment (RFC 3986 unreserved
/// characters pass through; everything else, including spaces,
/// is `%XX`). The provider decodes segments with
/// `Uri.getPathSegments()`, so a file named e.g. `my photo.jpg`
/// round-trips.
fn percent_encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*byte as char);
            }
            _ => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

/// MIME type for a file path, from its extension. Unknown
/// extensions (and missing ones) map to `*/*`, so the viewer /
/// share sheet still opens and lets the user pick. Received
/// files carry no MIME type in the store (see the transfer
/// completion in `lib.rs`), so the extension is what the
/// intents below have to go on.
#[must_use]
pub fn mime_type_for_path(path: &Path) -> &'static str {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase);
    match extension.as_deref() {
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("bmp") => "image/bmp",
        Some("svg") => "image/svg+xml",
        Some("mp4") => "video/mp4",
        Some("mov") => "video/quicktime",
        Some("mkv") => "video/x-matroska",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("ogg" | "opus") => "audio/ogg",
        Some("wav") => "audio/wav",
        Some("m4a") => "audio/mp4",
        Some("flac") => "audio/flac",
        Some("pdf") => "application/pdf",
        Some("txt" | "md") => "text/plain",
        Some("html" | "htm") => "text/html",
        Some("json") => "application/json",
        Some("zip") => "application/zip",
        Some("apk") => "application/vnd.android.package-archive",
        _ => "*/*",
    }
}

/// `content://` URI for a file inside the app's data directory,
/// through the app's file provider. Returns `None` when the file
/// is outside the data directory (the provider only serves files
/// under it) or a path component is not valid UTF-8 — another
/// app must never get a URI for a file outside app storage.
#[must_use]
pub fn content_uri_for_file(data_dir: &Path, path: &Path) -> Option<String> {
    let relative = path.strip_prefix(data_dir).ok()?;
    let mut parts = Vec::new();
    for component in relative.components() {
        let std::path::Component::Normal(part) = component else {
            return None;
        };
        parts.push(part.to_str()?);
    }
    if parts.len() < 2 || !FILE_PROVIDER_SERVABLE_DIRS.contains(&parts[0]) {
        return None;
    }
    let mut uri = format!("content://{FILE_PROVIDER_AUTHORITY}");
    for part in parts {
        uri.push('/');
        uri.push_str(&percent_encode_segment(part));
    }
    Some(uri)
}

/// `Intent.FLAG_GRANT_READ_URI_PERMISSION` (1): the receiving
/// app may read the file behind the provider URI for this
/// intent only.
#[cfg(target_os = "android")]
const INTENT_FLAG_GRANT_READ_URI_PERMISSION: i32 = 1;
/// `Intent.FLAG_ACTIVITY_NEW_TASK` (0x10000000): the intent is
/// fired from the Slint UI thread, not the Java UI thread, so
/// the activity is started in a new task.
#[cfg(target_os = "android")]
const INTENT_FLAG_ACTIVITY_NEW_TASK: i32 = 0x1000_0000;

/// Open a received file with the system viewer
/// (`Intent.ACTION_VIEW` on the file provider's `content://`
/// URI). Returns `false` when the activity is not published yet
/// or the JNI call fails; a missing viewer app is reported as a
/// plain error string, so the caller can say so honestly
/// instead of pretending the file opened.
///
/// # Errors
/// Returns an error string when the file is outside the
/// provider-served storage, the activity/VM is not
/// published yet, or the JNI intent call fails (including
/// no viewer app for the type).
#[cfg(target_os = "android")]
pub fn open_received_file(data_dir: &Path, path: &Path, mime: &str) -> Result<(), String> {
    let uri = content_uri_for_file(data_dir, path)
        .ok_or_else(|| "file is outside the app storage the file provider serves".to_string())?;
    let Some(app) = android_app() else {
        return Err("Android app not published yet".to_string());
    };
    let Some(vm) = java_vm(&app) else {
        return Err("no JavaVM available".to_string());
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    open_file_intent_via_vm(&vm, activity_raw, &uri, mime, false)
}

/// Share a received file through the system share sheet
/// (`Intent.ACTION_SEND` + `Intent.createChooser`, with the
/// file provider's `content://` URI as `EXTRA_STREAM`).
/// Returns `false` when the activity is not published yet or
/// the JNI call fails.
///
/// # Errors
/// Returns an error string when the file is outside the
/// provider-served storage, the activity/VM is not
/// published yet, or the JNI intent call fails.
#[cfg(target_os = "android")]
pub fn share_received_file(data_dir: &Path, path: &Path, mime: &str) -> Result<(), String> {
    let uri = content_uri_for_file(data_dir, path)
        .ok_or_else(|| "file is outside the app storage the file provider serves".to_string())?;
    let Some(app) = android_app() else {
        return Err("Android app not published yet".to_string());
    };
    let Some(vm) = java_vm(&app) else {
        return Err("no JavaVM available".to_string());
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    open_file_intent_via_vm(&vm, activity_raw, &uri, mime, true)
}

/// Open / share a received file over JNI (see
/// [`copy_text_to_clipboard_via_vm`] for why this is split out).
/// `share` selects `ACTION_SEND` + chooser; otherwise
/// `ACTION_VIEW`. The action strings are the documented
/// `Intent` constant values, used as literals so no static
/// field read is needed.
#[cfg(target_os = "android")]
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn open_file_intent_via_vm(
    vm: &jni::JavaVM,
    activity_raw: jni::sys::jobject,
    uri: &str,
    mime: &str,
    share: bool,
) -> Result<(), String> {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this JNI
        // frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let uri_string = env.new_string(uri)?;
        let uri_class = env.find_class(jni::jni_str!("android/net/Uri"))?;
        let content_uri = env
            .call_static_method(
                uri_class,
                jni::jni_str!("parse"),
                jni::jni_sig!("(Ljava/lang/String;)Landroid/net/Uri;"),
                &[jni::objects::JValue::Object(uri_string.as_ref())],
            )?
            .l()?;
        let action = env.new_string(if share {
            "android.intent.action.SEND"
        } else {
            "android.intent.action.VIEW"
        })?;
        let intent_class = env.find_class(jni::jni_str!("android/content/Intent"))?;
        let mut intent = env.new_object(
            jni::jni_str!("android/content/Intent"),
            jni::jni_sig!("(Ljava/lang/String;)V"),
            &[jni::objects::JValue::Object(action.as_ref())],
        )?;
        let mime_string = env.new_string(mime)?;
        if share {
            intent = env
                .call_method(
                    &intent,
                    jni::jni_str!("setType"),
                    jni::jni_sig!("(Ljava/lang/String;)Landroid/content/Intent;"),
                    &[jni::objects::JValue::Object(mime_string.as_ref())],
                )?
                .l()?;
            let extra_stream = env.new_string("android.intent.extra.STREAM")?;
            intent = env
                .call_method(
                    &intent,
                    jni::jni_str!("putExtra"),
                    jni::jni_sig!(
                        "(Ljava/lang/String;Landroid/os/Parcelable;)Landroid/content/Intent;"
                    ),
                    &[
                        jni::objects::JValue::Object(extra_stream.as_ref()),
                        jni::objects::JValue::Object(content_uri.as_ref()),
                    ],
                )?
                .l()?;
        } else {
            intent = env
                .call_method(
                    &intent,
                    jni::jni_str!("setDataAndType"),
                    jni::jni_sig!("(Landroid/net/Uri;Ljava/lang/String;)Landroid/content/Intent;"),
                    &[
                        jni::objects::JValue::Object(content_uri.as_ref()),
                        jni::objects::JValue::Object(mime_string.as_ref()),
                    ],
                )?
                .l()?;
        }
        intent = env
            .call_method(
                &intent,
                jni::jni_str!("addFlags"),
                jni::jni_sig!("(I)Landroid/content/Intent;"),
                &[jni::objects::JValue::Int(
                    INTENT_FLAG_GRANT_READ_URI_PERMISSION | INTENT_FLAG_ACTIVITY_NEW_TASK,
                )],
            )?
            .l()?;
        // Grant flag covers data + ClipData URIs, not
        // EXTRA_STREAM: share recipients need ClipData.
        let clip_label = env.new_string("file")?;
        let clip_data_class = env.find_class(jni::jni_str!("android/content/ClipData"))?;
        let clip = env
            .call_static_method(
                clip_data_class,
                jni::jni_str!("newRawUri"),
                jni::jni_sig!(
                    "(Ljava/lang/CharSequence;Landroid/net/Uri;)Landroid/content/ClipData;"
                ),
                &[
                    jni::objects::JValue::Object(clip_label.as_ref()),
                    jni::objects::JValue::Object(content_uri.as_ref()),
                ],
            )?
            .l()?;
        env.call_method(
            &intent,
            jni::jni_str!("setClipData"),
            jni::jni_sig!("(Landroid/content/ClipData;)V"),
            &[jni::objects::JValue::Object(clip.as_ref())],
        )?
        .v()?;
        let to_start = if share {
            let title = env.new_string("Share file")?;
            env.call_static_method(
                intent_class,
                jni::jni_str!("createChooser"),
                jni::jni_sig!(
                    "(Landroid/content/Intent;Ljava/lang/CharSequence;)Landroid/content/Intent;"
                ),
                &[
                    jni::objects::JValue::Object(intent.as_ref()),
                    jni::objects::JValue::Object(title.as_ref()),
                ],
            )?
            .l()?
        } else {
            intent
        };
        env.call_method(
            &activity,
            jni::jni_str!("startActivity"),
            jni::jni_sig!("(Landroid/content/Intent;)V"),
            &[jni::objects::JValue::Object(to_start.as_ref())],
        )?
        .v()?;
        Ok(())
    });
    match outcome {
        Ok(()) => Ok(()),
        Err(error) => {
            let text = error.to_string();
            if text.contains("ActivityNotFoundException") {
                Err("no app installed can open this file".to_string())
            } else {
                Err(format!("could not open file: {text}"))
            }
        }
    }
}

/// Export (save) a received file to shared storage, so the user
/// can reach it outside the app. On API 29+ the file is written
/// to `Download/aether/` through MediaStore (no storage
/// permission needed); below API 29 it is copied to the app's
/// external files directory (`Android/data/com.aethermesh.p2p.qzkxvm/files/
/// aether/`, reachable through a file manager or USB, no
/// permission needed for the app's own directory). Returns the
/// location the user can find the file at, as shown in the UI.
/// Returns an error when the activity is not published yet, the
/// file cannot be read, or the `MediaStore` write fails.
///
/// # Errors
/// Returns an error string when the file has no name, the
/// activity/VM is not published yet, the file cannot be
/// read, or the `MediaStore`/copy write fails.
#[cfg(target_os = "android")]
pub fn export_received_file(path: &Path, mime: &str) -> Result<String, String> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "file has no name to export under".to_string())?
        .to_string();
    let Some(app) = android_app() else {
        return Err("Android app not published yet".to_string());
    };
    let Some(vm) = java_vm(&app) else {
        return Err("no JavaVM available".to_string());
    };
    let sdk = android_sdk_int(&app);
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    export_file_via_vm(&vm, activity_raw, path, &file_name, mime, sdk)
}

/// Export a received file over JNI (see
/// [`copy_text_to_clipboard_via_vm`] for why this is split out).
/// The MediaStore collection URI is the documented
/// `content://media/external/downloads` string, used as a
/// literal so no static field read is needed.
#[cfg(target_os = "android")]
fn export_file_via_vm(
    vm: &jni::JavaVM,
    activity_raw: jni::sys::jobject,
    path: &Path,
    file_name: &str,
    mime: &str,
    sdk: i32,
) -> Result<String, String> {
    if sdk < 29 {
        return export_file_to_external_files_dir(vm, activity_raw, path, file_name);
    }
    let bytes = std::fs::read(path).map_err(|e| format!("could not read file: {e}"))?;
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this JNI
        // frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let resolver = env
            .call_method(
                &activity,
                jni::jni_str!("getContentResolver"),
                jni::jni_sig!("()Landroid/content/ContentResolver;"),
                &[],
            )?
            .l()?;
        let values = env.new_object(
            jni::jni_str!("android/content/ContentValues"),
            jni::jni_sig!("()V"),
            &[],
        )?;
        // `MediaStore.MediaColumns` constant values, used as
        // literals: DISPLAY_NAME ("_display_name"), MIME_TYPE
        // ("mime_type"), RELATIVE_PATH ("relative_path").
        for (column, value) in [
            ("_display_name", file_name),
            ("mime_type", mime),
            ("relative_path", "Download/aether"),
        ] {
            let column_string = env.new_string(column)?;
            let value_string = env.new_string(value)?;
            env.call_method(
                &values,
                jni::jni_str!("put"),
                jni::jni_sig!("(Ljava/lang/String;Ljava/lang/String;)V"),
                &[
                    jni::objects::JValue::Object(column_string.as_ref()),
                    jni::objects::JValue::Object(value_string.as_ref()),
                ],
            )?
            .v()?;
        }
        let collection_string = env.new_string("content://media/external/downloads")?;
        let uri_class = env.find_class(jni::jni_str!("android/net/Uri"))?;
        let collection = env
            .call_static_method(
                uri_class,
                jni::jni_str!("parse"),
                jni::jni_sig!("(Ljava/lang/String;)Landroid/net/Uri;"),
                &[jni::objects::JValue::Object(collection_string.as_ref())],
            )?
            .l()?;
        let item_uri = env
            .call_method(
                &resolver,
                jni::jni_str!("insert"),
                jni::jni_sig!(
                    "(Landroid/net/Uri;Landroid/content/ContentValues;)Landroid/net/Uri;"
                ),
                &[
                    jni::objects::JValue::Object(collection.as_ref()),
                    jni::objects::JValue::Object(values.as_ref()),
                ],
            )?
            .l()?;
        let stream = env
            .call_method(
                &resolver,
                jni::jni_str!("openOutputStream"),
                jni::jni_sig!("(Landroid/net/Uri;)Ljava/io/OutputStream;"),
                &[jni::objects::JValue::Object(item_uri.as_ref())],
            )?
            .l()?;
        // Write in 64 KiB chunks: files are unlimited in size
        // and must not become one JNI byte array.
        for chunk in bytes.chunks(64 * 1024) {
            let array = env.byte_array_from_slice(chunk)?;
            env.call_method(
                &stream,
                jni::jni_str!("write"),
                jni::jni_sig!("([B)V"),
                &[jni::objects::JValue::Object(array.as_ref())],
            )?
            .v()?;
        }
        env.call_method(&stream, jni::jni_str!("close"), jni::jni_sig!("()V"), &[])?
            .v()?;
        Ok(())
    });
    match outcome {
        Ok(()) => Ok(format!("Downloads/aether/{file_name}")),
        Err(error) => Err(format!("could not save file to Downloads: {error}")),
    }
}

/// Export a received file on API 26-28 by copying it to the
/// app's external files directory (`getExternalFilesDir`), the
/// one shared-storage location the app can write without a
/// storage permission. The copy itself is plain Rust file I/O;
/// only the directory lookup goes over JNI.
#[cfg(target_os = "android")]
fn export_file_to_external_files_dir(
    vm: &jni::JavaVM,
    activity_raw: jni::sys::jobject,
    path: &Path,
    file_name: &str,
) -> Result<String, String> {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<String> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this JNI
        // frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let dir_name = env.new_string("aether")?;
        let dir = env
            .call_method(
                &activity,
                jni::jni_str!("getExternalFilesDir"),
                jni::jni_sig!("(Ljava/lang/String;)Ljava/io/File;"),
                &[jni::objects::JValue::Object(dir_name.as_ref())],
            )?
            .l()?;
        let absolute = env
            .call_method(
                &dir,
                jni::jni_str!("getAbsolutePath"),
                jni::jni_sig!("()Ljava/lang/String;"),
                &[],
            )?
            .l()?;
        let string = env.cast_local::<jni::objects::JString>(absolute)?;
        let path_string: String = string.try_to_string(env)?;
        Ok(path_string)
    });
    let dir = match outcome {
        Ok(dir) => dir,
        Err(error) => return Err(format!("could not find the export directory: {error}")),
    };
    let target = Path::new(&dir).join(file_name);
    std::fs::copy(path, &target).map_err(|e| format!("could not save file: {e}"))?;
    Ok(target.display().to_string())
}

/// Whether the activity is in the foreground, for the battery
/// node policy (foreground presence is fresher; background
/// cadence stretches). Starts true: the activity that launched
/// us is foreground until a pause/stop says otherwise.
#[cfg(target_os = "android")]
static APP_IN_FOREGROUND: AtomicBool = AtomicBool::new(true);

/// Whether the app is in the foreground. Desktop windows are
/// treated as foreground (mains power, no saver cadence).
#[cfg(target_os = "android")]
#[must_use]
pub fn app_in_foreground() -> bool {
    APP_IN_FOREGROUND.load(Ordering::SeqCst)
}

/// Desktop: always foreground (see Android version).
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn app_in_foreground() -> bool {
    true
}

/// An Android activity lifecycle transition, reduced to what
/// foreground tracking cares about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleEvent {
    /// Activity paused (no longer in the foreground).
    Pause,
    /// Activity stopped (no longer visible).
    Stop,
    /// Activity being destroyed.
    Destroy,
    /// Activity resumed (back in the foreground).
    Resume,
    /// Any other event (input, window, config change, ...).
    Other,
}

/// Handle one android-activity event from the Slint backend's
/// event listener (installed by [`android_main`]): track
/// foreground/background for the battery node policy. The listener
/// runs on the Slint event-loop thread; the JNI calls attach
/// that thread, like every other helper in this module.
#[cfg(target_os = "android")]
pub fn on_android_lifecycle_event(event: &slint::android::android_activity::PollEvent<'_>) {
    use slint::android::android_activity::{MainEvent, PollEvent};
    let event = match event {
        PollEvent::Main(MainEvent::Pause) => LifecycleEvent::Pause,
        PollEvent::Main(MainEvent::Stop) => LifecycleEvent::Stop,
        PollEvent::Main(MainEvent::Destroy) => LifecycleEvent::Destroy,
        PollEvent::Main(MainEvent::Resume { .. }) => LifecycleEvent::Resume,
        _ => LifecycleEvent::Other,
    };
    match event {
        LifecycleEvent::Pause => {
            APP_IN_FOREGROUND.store(false, Ordering::SeqCst);
            // slice12: Home during a video call enters PiP
            // (API 31+ auto-enter makes this a no-op there).
            enter_pip_on_pause();
        }
        LifecycleEvent::Stop | LifecycleEvent::Destroy => {
            APP_IN_FOREGROUND.store(false, Ordering::SeqCst);
        }
        LifecycleEvent::Resume => APP_IN_FOREGROUND.store(true, Ordering::SeqCst),
        LifecycleEvent::Other => {}
    }
}

/// Start the foreground service for an active call
/// (`org.aether.CallService`, declared in the manifest with
/// `foregroundServiceType="microphone|camera"`). The service
/// holds a partial wake lock and a call notification, so a call
/// survives the app being backgrounded. `video` must say
/// whether the call actually uses the camera: Android 14+
/// verifies the runtime permission behind every claimed
/// foreground-service type, so claiming the camera type for
/// an audio call throws in the service when CAMERA was never
/// granted. Returns `false` when the activity is not
/// published yet or the JNI call fails.
#[cfg(target_os = "android")]
#[must_use]
pub fn start_call_service(video: bool) -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    call_service_via_vm(&vm, activity_raw, true, video, false)
}

/// Start the foreground service for a *ringing* incoming call,
/// before answer: the phoneCall foreground type (no mic/camera
/// claim, so no runtime permission is needed) plus the bounded
/// partial wake lock keep the process at foreground importance
/// for the whole ring window, so Android cannot freeze or kill
/// it between offer and answer. Answering upgrades the same
/// service via [`start_call_service`]. Returns `false` when the
/// start is refused (background-start restriction, activity not
/// published yet); the caller retries with backoff — a refusal
/// while backgrounded usually succeeds once the full-screen
/// incoming-call surface or the app comes forward.
#[cfg(target_os = "android")]
#[must_use]
pub fn start_ringing_call_service(video: bool) -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    call_service_via_vm(&vm, activity_raw, true, video, true)
}

/// Stop the foreground call service. Returns `false` when the
/// activity is not published yet or the JNI call fails.
#[cfg(target_os = "android")]
#[must_use]
pub fn stop_call_service() -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    call_service_via_vm(&vm, activity_raw, false, false, false)
}

/// Start or stop `org.aether.CallService` over JNI (see
/// [`copy_text_to_clipboard_via_vm`] for why this is split out).
#[cfg(target_os = "android")]
fn call_service_via_vm(
    vm: &jni::JavaVM,
    activity_raw: jni::sys::jobject,
    start: bool,
    video: bool,
    ringing: bool,
) -> bool {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this JNI
        // frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let service_class = load_app_class_current(env, "org.aether.CallService")?;
        let intent = env.new_object(
            jni::jni_str!("android/content/Intent"),
            jni::jni_sig!("(Landroid/content/Context;Ljava/lang/Class;)V"),
            &[
                jni::objects::JValue::Object(activity.as_ref()),
                jni::objects::JValue::Object(service_class.as_ref()),
            ],
        )?;
        if start {
            // CallService.EXTRA_VIDEO: claim the camera
            // foreground-service type only for a video call
            // (see `start_call_service`).
            let extra_video = env.new_string("org.aether.CALL_VIDEO")?;
            env.call_method(
                &intent,
                jni::jni_str!("putExtra"),
                jni::jni_sig!("(Ljava/lang/String;Z)Landroid/content/Intent;"),
                &[
                    jni::objects::JValue::Object(extra_video.as_ref()),
                    jni::objects::JValue::Bool(video),
                ],
            )?
            .l()?;
            // CallService.EXTRA_RINGING: phoneCall type only,
            // no mic/camera claim before answer.
            let extra_ringing = env.new_string("org.aether.CALL_RINGING")?;
            env.call_method(
                &intent,
                jni::jni_str!("putExtra"),
                jni::jni_sig!("(Ljava/lang/String;Z)Landroid/content/Intent;"),
                &[
                    jni::objects::JValue::Object(extra_ringing.as_ref()),
                    jni::objects::JValue::Bool(ringing),
                ],
            )?
            .l()?;
            env.call_method(
                &activity,
                jni::jni_str!("startForegroundService"),
                jni::jni_sig!("(Landroid/content/Intent;)Landroid/content/ComponentName;"),
                &[jni::objects::JValue::Object(intent.as_ref())],
            )?
            .l()?;
            Ok(true)
        } else {
            let stopped = env
                .call_method(
                    &activity,
                    jni::jni_str!("stopService"),
                    jni::jni_sig!("(Landroid/content/Intent;)Z"),
                    &[jni::objects::JValue::Object(intent.as_ref())],
                )?
                .z()?;
            Ok(stopped)
        }
    });
    match outcome {
        Ok(done) => done,
        Err(error) => {
            eprintln!(
                "aether: {} call service failed: {error}",
                if start { "starting" } else { "stopping" }
            );
            false
        }
    }
}

/// Outcome of [`start_mesh_vpn_service`]. Consent and
/// failure used to share one `false`, so the settings UI
/// could not tell "approve the system dialog" from
/// "service unavailable" — they are distinct now.
#[cfg(target_os = "android")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeshVpnServiceStart {
    /// Service start requested; poll [`mesh_vpn_tun_fd`].
    Started,
    /// System consent dialog launched; poll
    /// [`mesh_vpn_consent_granted`], then call start again.
    ConsentRequested,
    /// Activity not published yet or the JNI call failed.
    Unavailable,
}

/// Start `org.aether.MeshVpnService` with the mesh virtual IP
/// and whether the TUN should route all IPv4 traffic (and
/// capture IPv6 fail-closed) through the mesh. Requests
/// `VpnService.prepare` consent first when needed:
/// [`MeshVpnServiceStart::ConsentRequested`] while the system
/// consent dialog is up; the caller polls
/// [`mesh_vpn_consent_granted`] and retries once the user
/// approves. Poll [`mesh_vpn_tun_fd`] for the established fd,
/// then hand it to `crate::start_mesh_vpn`.
#[cfg(target_os = "android")]
#[must_use]
pub fn start_mesh_vpn_service(virtual_ip: &str, exit_enabled: bool) -> MeshVpnServiceStart {
    let Some(app) = android_app() else {
        return MeshVpnServiceStart::Unavailable;
    };
    let Some(vm) = java_vm(&app) else {
        return MeshVpnServiceStart::Unavailable;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<MeshVpnServiceStart> {
        // Safety: live activity reference, non-owning borrow
        // tied to this JNI frame (see `call_service_via_vm`).
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        // VpnService consent: prepare() returns an intent when
        // the user has not approved this app as a VPN yet.
        // Launch it and report not-started; the caller retries
        // after consent. Without this establish() always
        // returned null on first use.
        let vpn_class = env.find_class(jni::jni_str!("android/net/VpnService"))?;
        let consent = env
            .call_static_method(
                &vpn_class,
                jni::jni_str!("prepare"),
                jni::jni_sig!("(Landroid/content/Context;)Landroid/content/Intent;"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?
            .l()?;
        if !consent.is_null() {
            env.call_method(
                &activity,
                jni::jni_str!("startActivity"),
                jni::jni_sig!("(Landroid/content/Intent;)V"),
                &[jni::objects::JValue::Object(consent.as_ref())],
            )?
            .v()?;
            return Ok(MeshVpnServiceStart::ConsentRequested);
        }
        let service_class = load_app_class_current(env, "org.aether.MeshVpnService")?;
        let intent = env.new_object(
            jni::jni_str!("android/content/Intent"),
            jni::jni_sig!("(Landroid/content/Context;Ljava/lang/Class;)V"),
            &[
                jni::objects::JValue::Object(activity.as_ref()),
                jni::objects::JValue::Object(service_class.as_ref()),
            ],
        )?;
        let vip = env.new_string(virtual_ip)?;
        let vip_key = env.new_string("virtual_ip")?;
        env.call_method(
            &intent,
            jni::jni_str!("putExtra"),
            jni::jni_sig!("(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;"),
            &[
                jni::objects::JValue::Object(vip_key.as_ref()),
                jni::objects::JValue::Object(vip.as_ref()),
            ],
        )?
        .l()?;
        let exit_key = env.new_string("exit_enabled")?;
        env.call_method(
            &intent,
            jni::jni_str!("putExtra"),
            jni::jni_sig!("(Ljava/lang/String;Z)Landroid/content/Intent;"),
            &[
                jni::objects::JValue::Object(exit_key.as_ref()),
                jni::objects::JValue::Bool(exit_enabled),
            ],
        )?
        .l()?;
        env.call_method(
            &activity,
            jni::jni_str!("startService"),
            jni::jni_sig!("(Landroid/content/Intent;)Landroid/content/ComponentName;"),
            &[jni::objects::JValue::Object(intent.as_ref())],
        )?
        .l()?;
        Ok(MeshVpnServiceStart::Started)
    });
    match outcome {
        Ok(done) => done,
        Err(error) => {
            eprintln!("aether: starting mesh VPN service failed: {error}");
            MeshVpnServiceStart::Unavailable
        }
    }
}

/// The established TUN fd from `MeshVpnService.tunFd()`, or
/// -1 when the VPN is not up. The fd stays owned by the
/// service; `crate::start_mesh_vpn` duplicates it.
#[cfg(target_os = "android")]
#[must_use]
pub fn mesh_vpn_tun_fd() -> i32 {
    let Some(app) = android_app() else {
        return -1;
    };
    let Some(vm) = java_vm(&app) else {
        return -1;
    };
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<i32> {
        let service_class = load_app_class_current(env, "org.aether.MeshVpnService")?;
        env.call_static_method(
            &service_class,
            jni::jni_str!("tunFd"),
            jni::jni_sig!("()I"),
            &[],
        )?
        .i()
    });
    outcome.unwrap_or(-1)
}

/// Whether `VpnService.prepare` consent is already granted
/// (`prepare` returns null), without launching the dialog.
/// `None` when the activity/JNI bridge is unavailable —
/// never read as consent. The settings start flow polls
/// this while the consent dialog from
/// [`start_mesh_vpn_service`] is up.
#[cfg(target_os = "android")]
#[must_use]
pub fn mesh_vpn_consent_granted() -> Option<bool> {
    let app = android_app()?;
    let vm = java_vm(&app)?;
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
        // Safety: live activity reference, non-owning borrow
        // tied to this JNI frame (see `call_service_via_vm`).
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let vpn_class = env.find_class(jni::jni_str!("android/net/VpnService"))?;
        let consent = env
            .call_static_method(
                &vpn_class,
                jni::jni_str!("prepare"),
                jni::jni_sig!("(Landroid/content/Context;)Landroid/content/Intent;"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?
            .l()?;
        Ok(consent.is_null())
    })
    .ok()
}

/// Stop `org.aether.MeshVpnService` (closes its TUN
/// descriptor in `onDestroy`). The Rust packet loop must be
/// stopped separately (`crate::stop_mesh_vpn`); stopping
/// only one side leaves the other holding a dead fd.
/// Returns `false` when the service was not running or the
/// JNI call failed.
#[cfg(target_os = "android")]
#[must_use]
pub fn stop_mesh_vpn_service() -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
        // Safety: live activity reference, non-owning borrow
        // tied to this JNI frame (see `call_service_via_vm`).
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let service_class = load_app_class_current(env, "org.aether.MeshVpnService")?;
        let intent = env.new_object(
            jni::jni_str!("android/content/Intent"),
            jni::jni_sig!("(Landroid/content/Context;Ljava/lang/Class;)V"),
            &[
                jni::objects::JValue::Object(activity.as_ref()),
                jni::objects::JValue::Object(service_class.as_ref()),
            ],
        )?;
        env.call_method(
            &activity,
            jni::jni_str!("stopService"),
            jni::jni_sig!("(Landroid/content/Intent;)Z"),
            &[jni::objects::JValue::Object(intent.as_ref())],
        )?
        .z()
    });
    match outcome {
        Ok(stopped) => stopped,
        Err(error) => {
            eprintln!("aether: stopping mesh VPN service failed: {error}");
            false
        }
    }
}

/// `AudioManager` modes (slice12): `MODE_NORMAL` = 0,
/// `MODE_IN_COMMUNICATION` = 3. The previous mode and
/// speakerphone state are saved on call start and restored
/// verbatim on call end — restoring a hardcoded mode left
/// the device in `MODE_IN_CALL` (2) after every call.
#[cfg(target_os = "android")]
const AUDIO_MODE_IN_COMMUNICATION: i32 = slice12::AUDIO_MODE_IN_COMMUNICATION;
#[cfg(target_os = "android")]
const AUDIO_MODE_NORMAL: i32 = slice12::AUDIO_MODE_NORMAL;

/// `(mode, speakerphone)` from before the call, saved by
/// the first `set_call_audio_mode` of a call and consumed
/// by `restore_audio_mode`.
#[cfg(target_os = "android")]
static SAVED_AUDIO_STATE: std::sync::Mutex<Option<(i32, bool)>> = std::sync::Mutex::new(None);

/// Whether reading the pre-call audio state failed. Kept separately
/// from `SAVED_AUDIO_STATE` so restore can avoid overwriting unknown
/// speaker state while still returning Android to normal call mode.
#[cfg(target_os = "android")]
static AUDIO_SAVE_FAILED: AtomicBool = AtomicBool::new(false);

/// `AudioDeviceInfo` types for the built-in earpiece and
/// loudspeaker (`TYPE_BUILTIN_EARPIECE` = 1,
/// `TYPE_BUILTIN_SPEAKER` = 2, API 23+), used by the API 31+
/// speakerphone path (`setCommunicationDevice`).
#[cfg(target_os = "android")]
const AUDIO_DEVICE_TYPE_BUILTIN_EARPIECE: i32 = 1;
#[cfg(target_os = "android")]
const AUDIO_DEVICE_TYPE_BUILTIN_SPEAKER: i32 = 2;

/// The SDK level at which `AudioManager.setSpeakerphoneOn` was
/// deprecated in favour of `setCommunicationDevice` (Android
/// 12). On API 31+ the legacy call is ignored on many devices,
/// so the speakerphone toggle uses the communication-device
/// API there and the legacy call below it.
#[cfg(target_os = "android")]
const COMMUNICATION_DEVICE_MIN_SDK: i32 = 31;

/// Put the device's audio stack into call mode
/// (`AudioManager.setMode(MODE_IN_COMMUNICATION)`) when a call
/// starts. Call mode routes the mic through the voice-call
/// path (echo cancellation, voice-call stream) instead of the
/// `AAudio` default (Media usage, loudspeaker, no echo
/// cancellation); the loudspeaker itself is set separately by
/// [`set_speakerphone`], because call mode alone routes output
/// to the earpiece. Needs `MODIFY_AUDIO_SETTINGS` (manifest).
/// Returns `false` when the activity is not published yet or
/// the JNI call fails; callers warn and keep the call going.
#[cfg(target_os = "android")]
#[must_use]
pub fn set_call_audio_mode() -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    // slice12: save the pre-call mode + speakerphone state
    // (first call-mode set only; a re-set mid-call must not
    // overwrite the saved state with call state), then call
    // audio focus (GAIN) with call mode.
    save_audio_state_via_vm(&vm, activity_raw);
    // Honour the focus verdict in the log: a refusal (another
    // call holds focus permanently) means our audio may be
    // ducked/muted by the system — the call still proceeds,
    // but never silently pretend focus was granted. A delayed
    // grant counts as success and arrives as a GAIN event.
    if !set_call_audio_focus(true) {
        eprintln!("aether: call audio focus refused; continuing without it");
    }
    set_audio_mode_via_vm(&vm, activity_raw, AUDIO_MODE_IN_COMMUNICATION)
}

/// Read `AudioManager.getMode` + `isSpeakerphoneOn` into
/// `SAVED_AUDIO_STATE` if nothing is saved yet.
#[cfg(target_os = "android")]
fn save_audio_state_via_vm(vm: &jni::JavaVM, activity_raw: jni::sys::jobject) {
    if SAVED_AUDIO_STATE.lock().is_ok_and(|guard| guard.is_some()) {
        return;
    }
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<(i32, bool)> {
        // Safety: live activity reference, non-owning borrow.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let service_name = env.new_string("audio")?;
        let manager = env
            .call_method(
                &activity,
                jni::jni_str!("getSystemService"),
                jni::jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                &[jni::objects::JValue::Object(service_name.as_ref())],
            )?
            .l()?;
        let mode = env
            .call_method(
                &manager,
                jni::jni_str!("getMode"),
                jni::jni_sig!("()I"),
                &[],
            )?
            .i()?;
        #[allow(deprecated)]
        let speaker = env
            .call_method(
                &manager,
                jni::jni_str!("isSpeakerphoneOn"),
                jni::jni_sig!("()Z"),
                &[],
            )?
            .z()?;
        Ok((mode, speaker))
    });
    match outcome {
        Ok(saved) => {
            if let Ok(mut guard) = SAVED_AUDIO_STATE.lock()
                && guard.is_none()
            {
                *guard = Some(saved);
                AUDIO_SAVE_FAILED.store(false, Ordering::SeqCst);
            }
        }
        Err(error) => {
            AUDIO_SAVE_FAILED.store(true, Ordering::SeqCst);
            eprintln!("aether: saving pre-call audio state failed: {error}");
        }
    }
}

/// Restore normal audio mode (`MODE_NORMAL`) when a call ends,
/// and clear any explicit communication device set by
/// [`set_speakerphone`] on API 31+, so the next media playback
/// (or the next call) starts from the system default instead of
/// inheriting the call's routing. Safe to call when no call
/// ever set the mode. Returns `false` when the activity is not
/// published yet or the JNI call fails.
#[cfg(target_os = "android")]
#[must_use]
pub fn restore_audio_mode() -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let sdk = android_sdk_int(&app);
    // slice12: abandon call focus, restore the saved
    // pre-call mode + speakerphone (MODE_NORMAL only when
    // nothing was saved).
    set_call_audio_focus(false);
    // slice7: route preference belongs to the call only.
    aether_media::set_preferred_output_device_id(None);
    aether_media::set_preferred_input_device_id(None);
    // Peek, do not take: if the JNI restore fails the saved
    // pre-call state is retained so a later restore retries
    // with the real values instead of defaults.
    let saved = SAVED_AUDIO_STATE.lock().ok().and_then(|guard| *guard);
    let done = restore_audio_mode_via_vm(&vm, activity_raw, sdk, saved);
    if done {
        if let Ok(mut guard) = SAVED_AUDIO_STATE.lock()
            && *guard == saved
        {
            *guard = None;
        }
        AUDIO_SAVE_FAILED.store(false, Ordering::SeqCst);
    } else {
        // Bounded retry: saved state is retained above, so
        // retries restore the real pre-call values.
        std::thread::spawn(|| {
            for _ in 0..3 {
                std::thread::sleep(std::time::Duration::from_millis(500));
                if restore_audio_mode_inner() {
                    break;
                }
            }
        });
    }
    done
}

/// Restore without spawning another retry thread.
#[cfg(target_os = "android")]
fn restore_audio_mode_inner() -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let saved = SAVED_AUDIO_STATE.lock().ok().and_then(|guard| *guard);
    let done = restore_audio_mode_via_vm(
        &vm,
        app.activity_as_ptr() as jni::sys::jobject,
        android_sdk_int(&app),
        saved,
    );
    if done
        && let Ok(mut guard) = SAVED_AUDIO_STATE.lock()
        && *guard == saved
    {
        *guard = None;
        AUDIO_SAVE_FAILED.store(false, Ordering::SeqCst);
    }
    done
}

/// Turn the loudspeaker route for the live call on or off. On
/// API 31+ this uses `AudioManager.setCommunicationDevice`
/// with the built-in speaker (on) or earpiece (off), because
/// `setSpeakerphoneOn` is deprecated there and ignored on many
/// devices; below API 31 it uses `setSpeakerphoneOn`. When no
/// matching communication device is listed on API 31+, it
/// falls back to the legacy call (on) or clears the explicit
/// device (off, returning routing to the system default).
/// Needs `MODIFY_AUDIO_SETTINGS` (manifest). Returns `false`
/// when the activity is not published yet or the JNI call
/// fails; callers keep the previous route.
#[cfg(target_os = "android")]
#[must_use]
pub fn set_speakerphone(on: bool) -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let sdk = android_sdk_int(&app);
    // slice12 ONE-OWNER routing: a live Telecom connection
    // owns the route (setAudioRoute); only with no Telecom
    // connection does setCommunicationDevice/legacy own it.
    // Driving both fights Telecom's route arbitration.
    let done = if telecom_connection_live() {
        set_telecom_audio_route(on)
    } else {
        set_speakerphone_via_vm(&vm, activity_raw, sdk, on)
    };
    if done {
        // slice7: AAudio preferred device follows the
        // speaker/earpiece selection; streams reopen.
        let kind = if on { "speaker" } else { "earpiece" };
        if let Some(route) = audio_routes().into_iter().find(|route| route.kind == kind) {
            note_preferred_output_device(route.id);
        }
    }
    done
}

/// Set the `AudioManager` mode over JNI (see
/// [`copy_text_to_clipboard_via_vm`] for why this is split out).
#[cfg(target_os = "android")]
fn set_audio_mode_via_vm(vm: &jni::JavaVM, activity_raw: jni::sys::jobject, mode: i32) -> bool {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this JNI
        // frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let service_name = env.new_string("audio")?;
        let manager = env
            .call_method(
                &activity,
                jni::jni_str!("getSystemService"),
                jni::jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                &[jni::objects::JValue::Object(service_name.as_ref())],
            )?
            .l()?;
        env.call_method(
            &manager,
            jni::jni_str!("setMode"),
            jni::jni_sig!("(I)V"),
            &[jni::objects::JValue::Int(mode)],
        )?
        .v()?;
        Ok(())
    });
    match outcome {
        Ok(()) => true,
        Err(error) => {
            eprintln!("aether: setting Android audio mode failed: {error}");
            false
        }
    }
}

/// Restore normal audio mode over JNI, clearing the explicit
/// communication device on API 31+ (see
/// [`copy_text_to_clipboard_via_vm`] for why this is split out).
/// slice7: the communication device is cleared first
/// (see below); a failure clearing it is logged, not
/// fatal, so the mode restore still runs.
#[cfg(target_os = "android")]
#[expect(clippy::too_many_lines)] // one cohesive JNI restore flow; splitting hurts locality
fn restore_audio_mode_via_vm(
    vm: &jni::JavaVM,
    activity_raw: jni::sys::jobject,
    sdk: i32,
    saved: Option<(i32, bool)>,
) -> bool {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
        // Safety: live activity reference, non-owning borrow.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let service_name = env.new_string("audio")?;
        let manager = env
            .call_method(
                &activity,
                jni::jni_str!("getSystemService"),
                jni::jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                &[jni::objects::JValue::Object(service_name.as_ref())],
            )?
            .l()?;
        let current_mode = env
            .call_method(
                &manager,
                jni::jni_str!("getMode"),
                jni::jni_sig!("()I"),
                &[],
            )?
            .i()?;
        let plan = slice12::audio_restore_plan(
            saved,
            AUDIO_SAVE_FAILED.load(Ordering::SeqCst),
            current_mode,
        );
        if plan.mode.is_none() {
            return Ok(true);
        }
        let mut ok = true;
        if sdk < COMMUNICATION_DEVICE_MIN_SDK {
            // Stop SCO and verify it actually stopped.
            env.call_method(
                &manager,
                jni::jni_str!("setBluetoothScoOn"),
                jni::jni_sig!("(Z)V"),
                &[jni::objects::JValue::Bool(false)],
            )?
            .v()?;
            env.call_method(
                &manager,
                jni::jni_str!("stopBluetoothSco"),
                jni::jni_sig!("()V"),
                &[],
            )?
            .v()?;
            let sco_on = env
                .call_method(
                    &manager,
                    jni::jni_str!("isBluetoothScoOn"),
                    jni::jni_sig!("()Z"),
                    &[],
                )?
                .z()?;
            ok &= !sco_on;
        }
        // Clear explicit device before leaving comm mode
        // (slice7 latch concern); verdict propagates now —
        // a refused clear is a failed restore, retried with
        // saved state retained, never reported done.
        if plan.clear_device && sdk >= COMMUNICATION_DEVICE_MIN_SDK {
            let cleared = env
                .call_method(
                    &manager,
                    jni::jni_str!("clearCommunicationDevice"),
                    jni::jni_sig!("()Z"),
                    &[],
                )?
                .z()?;
            ok &= cleared;
        }
        // Speaker restore BEFORE setMode on API 31+:
        // HYPOTHESIS (device-proof owed): setCommunicationDevice
        // outside MODE_IN_COMMUNICATION may be ignored by
        // some HALs, so select the saved speaker while still
        // in comm mode, then leave the mode. Verdict
        // propagates either way.
        if sdk >= COMMUNICATION_DEVICE_MIN_SDK && plan.speaker == Some(true) {
            drop(manager);
            ok &= set_speakerphone_via_vm(
                // SAFETY: same VM/activity; helper attaches
                // its own thread guard.
                unsafe { &*(&raw const *vm) },
                activity_raw,
                sdk,
                true,
            );
            // Re-acquire manager for setMode below.
            let service_name = env.new_string("audio")?;
            let manager = env
                .call_method(
                    &activity,
                    jni::jni_str!("getSystemService"),
                    jni::jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                    &[jni::objects::JValue::Object(service_name.as_ref())],
                )?
                .l()?;
            if let Some(mode) = plan.mode {
                env.call_method(
                    &manager,
                    jni::jni_str!("setMode"),
                    jni::jni_sig!("(I)V"),
                    &[jni::objects::JValue::Int(mode)],
                )?
                .v()?;
            }
            return Ok(ok);
        }
        if let Some(mode) = plan.mode {
            env.call_method(
                &manager,
                jni::jni_str!("setMode"),
                jni::jni_sig!("(I)V"),
                &[jni::objects::JValue::Int(mode)],
            )?
            .v()?;
        }
        if sdk < COMMUNICATION_DEVICE_MIN_SDK
            && let Some(speaker) = plan.speaker
        {
            env.call_method(
                &manager,
                jni::jni_str!("setSpeakerphoneOn"),
                jni::jni_sig!("(Z)V"),
                &[jni::objects::JValue::Bool(speaker)],
            )?
            .v()?;
            let actual = env
                .call_method(
                    &manager,
                    jni::jni_str!("isSpeakerphoneOn"),
                    jni::jni_sig!("()Z"),
                    &[],
                )?
                .z()?;
            ok &= actual == speaker;
        }
        Ok(ok)
    });
    match outcome {
        Ok(done) => done,
        Err(error) => {
            eprintln!("aether: restoring Android audio mode failed: {error}");
            false
        }
    }
}

/// Turn the loudspeaker route on or off over JNI (see
/// [`copy_text_to_clipboard_via_vm`] for why this is split out).
#[cfg(target_os = "android")]
fn set_speakerphone_via_vm(
    vm: &jni::JavaVM,
    activity_raw: jni::sys::jobject,
    sdk: i32,
    on: bool,
) -> bool {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this JNI
        // frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let service_name = env.new_string("audio")?;
        let manager = env
            .call_method(
                &activity,
                jni::jni_str!("getSystemService"),
                jni::jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                &[jni::objects::JValue::Object(service_name.as_ref())],
            )?
            .l()?;
        if sdk >= COMMUNICATION_DEVICE_MIN_SDK {
            // API 31+: pick the built-in speaker / earpiece from
            // the available communication devices and select it
            // explicitly.
            let target = if on {
                AUDIO_DEVICE_TYPE_BUILTIN_SPEAKER
            } else {
                AUDIO_DEVICE_TYPE_BUILTIN_EARPIECE
            };
            let devices = env
                .call_method(
                    &manager,
                    jni::jni_str!("getAvailableCommunicationDevices"),
                    jni::jni_sig!("()Ljava/util/List;"),
                    &[],
                )?
                .l()?;
            let count = env
                .call_method(&devices, jni::jni_str!("size"), jni::jni_sig!("()I"), &[])?
                .i()?;
            let mut chosen: Option<jni::objects::JObject<'_>> = None;
            let mut index = 0;
            while index < count {
                let device = env
                    .call_method(
                        &devices,
                        jni::jni_str!("get"),
                        jni::jni_sig!("(I)Ljava/lang/Object;"),
                        &[jni::objects::JValue::Int(index)],
                    )?
                    .l()?;
                let device_type = env
                    .call_method(&device, jni::jni_str!("getType"), jni::jni_sig!("()I"), &[])?
                    .i()?;
                if device_type == target {
                    chosen = Some(device);
                    break;
                }
                index += 1;
            }
            if let Some(device) = chosen {
                let selected = env
                    .call_method(
                        &manager,
                        jni::jni_str!("setCommunicationDevice"),
                        jni::jni_sig!("(Landroid/media/AudioDeviceInfo;)Z"),
                        &[jni::objects::JValue::Object(device.as_ref())],
                    )?
                    .z()?;
                return Ok(selected);
            }
            if !on {
                // No earpiece listed: clear the explicit device
                // and let the system pick its default route.
                let cleared = env
                    .call_method(
                        &manager,
                        jni::jni_str!("clearCommunicationDevice"),
                        jni::jni_sig!("()Z"),
                        &[],
                    )?
                    .z()?;
                return Ok(cleared);
            }
            // No speaker listed: fall through to the legacy call
            // below as a best effort.
        }
        env.call_method(
            &manager,
            jni::jni_str!("setSpeakerphoneOn"),
            jni::jni_sig!("(Z)V"),
            &[jni::objects::JValue::Bool(on)],
        )?
        .v()?;
        Ok(true)
    });
    match outcome {
        Ok(done) => done,
        Err(error) => {
            eprintln!("aether: setting Android speakerphone failed: {error}");
            false
        }
    }
}

/// slice12: Android call platform — self-managed Telecom,
/// picture-in-picture, proximity screen-off, audio focus,
/// audio-route selection (wired/Bluetooth), notification
/// channel groups and the battery-repair row.
///
/// Decisions are pure Rust in this section (state/cause/route
/// mapping, proximity/PiP/focus policy, event parsing — all
/// host-tested below); the Java side
/// (`org.aether.CallPlatform` + `org.aether.
/// AetherConnectionService`) is only the platform subclasses
/// and listener objects Android requires, driven over JNI.
/// Desktop stubs keep `lib.rs` marker hooks unconditional.
pub mod slice12 {
    use aether_media::{CallCause, CallDirection, CallState};

    /// Telecom snapshot state codes, mirroring
    /// `AetherConnectionService.SNAP_*`.
    pub const TELECOM_NONE: i32 = 0;
    /// Outgoing, not yet answered (dialing / peer ringing).
    pub const TELECOM_DIALING: i32 = 1;
    /// Incoming, ringing.
    pub const TELECOM_RINGING: i32 = 2;
    /// Answered / connected.
    pub const TELECOM_ACTIVE: i32 = 3;
    /// Connected but on hold.
    pub const TELECOM_HOLD: i32 = 4;
    /// Terminal; the cause code says why.
    pub const TELECOM_DISCONNECTED: i32 = 5;

    /// `android.telecom.DisconnectCause` code for a call
    /// cause: LOCAL=1, CANCELED=3, MISSED=4, REJECTED=5,
    /// BUSY=6, ERROR=7. The system call UI / Bluetooth
    /// headset shows the real outcome, never a generic one
    /// when the state machine knows better.
    #[must_use]
    pub fn disconnect_cause_code(cause: Option<CallCause>) -> i32 {
        match cause {
            Some(CallCause::Normal) | None => 1,
            Some(CallCause::Cancelled) => 3,
            Some(CallCause::NoAnswer) => 4,
            Some(CallCause::Declined) => 5,
            Some(CallCause::Busy) => 6,
            // slice6-compile-fix: MediaError/TransportLost
            // are ERROR (7), never a clean LOCAL hangup.
            Some(
                CallCause::Unavailable
                | CallCause::NotAcceptable
                | CallCause::Error
                | CallCause::MediaError
                | CallCause::TransportLost,
            ) => 7,
        }
    }

    /// Map the real call state machine onto a Telecom
    /// snapshot `(state_code, cause_code)`. Outgoing ringing
    /// stays DIALING (Telecom has no outgoing-ringing state;
    /// the peer-ringing ack is an in-app fact), an answered
    /// Connecting call is ACTIVE (the user answered; ICE
    /// finishing is not a Telecom state), hold only applies
    /// once connected, and terminal states disconnect with
    /// the exact cause.
    #[must_use]
    pub fn telecom_state_for(
        state: CallState,
        direction: CallDirection,
        answered: bool,
        on_hold: bool,
        cause: Option<CallCause>,
    ) -> (i32, i32) {
        match state {
            CallState::Idle => (TELECOM_NONE, 0),
            CallState::Ringing => match direction {
                CallDirection::Incoming => (TELECOM_RINGING, 0),
                CallDirection::Outgoing => (TELECOM_DIALING, 0),
            },
            CallState::Connecting => {
                if answered {
                    (TELECOM_ACTIVE, 0)
                } else {
                    (TELECOM_DIALING, 0)
                }
            }
            CallState::Connected => {
                if on_hold {
                    (TELECOM_HOLD, 0)
                } else {
                    (TELECOM_ACTIVE, 0)
                }
            }
            CallState::Ended | CallState::Failed => {
                (TELECOM_DISCONNECTED, disconnect_cause_code(cause))
            }
        }
    }

    /// One selectable call-audio route, as listed by
    /// `CallPlatform.listAudioRoutes`.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct AudioRoute {
        /// `AudioDeviceInfo` id (selection handle).
        pub id: i32,
        /// Route kind code: `earpiece` | `speaker` | `wired`
        /// | `bluetooth` | `other`. Logic keys off this,
        /// never the localised label.
        pub kind: &'static str,
        /// System device name (Bluetooth/wired product name),
        /// empty for built-ins.
        pub device_name: String,
        /// Whether this is the live communication device.
        pub selected: bool,
    }

    /// `AudioDeviceInfo` type -> route kind code. Types:
    /// earpiece 1, speaker 2, wired headset 3, wired
    /// headphones 4, Bluetooth SCO 7, USB headset 22,
    /// BLE headset 26, BLE speaker 27.
    #[must_use]
    pub fn route_kind_code(device_type: i32) -> &'static str {
        match device_type {
            1 => "earpiece",
            2 => "speaker",
            3 | 4 | 22 => "wired",
            7 | 26 | 27 => "bluetooth",
            _ => "other",
        }
    }

    /// Parse one `id|type|selected|name` route line from
    /// Java. Malformed lines are dropped, never guessed.
    #[must_use]
    pub fn parse_audio_route_line(line: &str) -> Option<AudioRoute> {
        let mut parts = line.splitn(4, '|');
        let id: i32 = parts.next()?.parse().ok()?;
        let device_type: i32 = parts.next()?.parse().ok()?;
        let selected = parts.next()? == "1";
        let device_name = parts.next().unwrap_or_default().trim().to_string();
        Some(AudioRoute {
            id,
            kind: route_kind_code(device_type),
            device_name,
            selected,
        })
    }

    /// Whether the proximity screen-off lock should be held:
    /// a live audio call at the earpiece only. Speaker,
    /// wired, Bluetooth and video calls keep the screen —
    /// blanking it there would hide controls the user is
    /// looking at. `selected_kind` empty (route list not
    /// readable) falls back to the speakerphone flag alone.
    #[must_use]
    pub fn proximity_wanted(
        video: bool,
        live: bool,
        speakerphone: bool,
        selected_kind: &str,
    ) -> bool {
        live && !video && !speakerphone && matches!(selected_kind, "" | "earpiece")
    }

    /// `AudioManager.MODE_NORMAL`. (`MODE_RINGTONE=1`,
    /// `MODE_IN_CALL=2`, `MODE_IN_COMMUNICATION=3` — restoring
    /// "normal" as 2 put the device in cellular-call mode
    /// after every aether call.)
    pub const AUDIO_MODE_NORMAL: i32 = 0;
    /// `AudioManager.MODE_IN_COMMUNICATION`.
    pub const AUDIO_MODE_IN_COMMUNICATION: i32 = 3;

    /// Audio-restore plan (pure, host-tested).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct AudioRestorePlan {
        /// Mode to set, or None to leave mode alone.
        pub mode: Option<i32>,
        /// Speaker to restore, or None to leave it (unknown
        /// pre-call state must not be stomped by a default).
        pub speaker: Option<bool>,
        /// Clear explicit communication device.
        pub clear_device: bool,
    }

    #[must_use]
    pub fn audio_restore_plan(
        saved: Option<(i32, bool)>,
        save_failed: bool,
        current_mode: i32,
    ) -> AudioRestorePlan {
        match saved {
            Some((mode, speaker)) => AudioRestorePlan {
                mode: Some(mode),
                speaker: Some(speaker),
                clear_device: true,
            },
            None if current_mode != AUDIO_MODE_IN_COMMUNICATION => AudioRestorePlan {
                mode: None,
                speaker: None,
                clear_device: false,
            },
            None => AudioRestorePlan {
                mode: Some(AUDIO_MODE_NORMAL),
                speaker: if save_failed { None } else { Some(false) },
                clear_device: true,
            },
        }
    }

    /// Default call route kind: a connected Bluetooth or
    /// wired headset wins (the user plugged/paired it to
    /// hear through it), else video calls use the speaker
    /// (screen is being watched) and audio calls the
    /// earpiece (held to the ear; also what makes the
    /// proximity screen-off lock correct). Forcing the
    /// loudspeaker for audio calls defeated proximity and
    /// blasted private calls aloud.
    #[must_use]
    pub fn default_route_kind(video: bool, present_kinds: &[&str]) -> &'static str {
        if present_kinds.contains(&"bluetooth") {
            "bluetooth"
        } else if present_kinds.contains(&"wired") {
            "wired"
        } else if video {
            "speaker"
        } else {
            "earpiece"
        }
    }

    /// Whether PiP auto-enter should be armed: a live video
    /// call only (audio calls have nothing to show in PiP;
    /// the ongoing-call notification is their surface).
    #[must_use]
    pub fn pip_wanted(video: bool, live: bool) -> bool {
        video && live
    }

    /// Notification channel group for a channel id
    /// (`calls` | `messages` | `sync`), mirroring
    /// `CallPlatform.CHANNEL_GROUPS`. `None` for unknown ids:
    /// an unlisted channel is left ungrouped rather than
    /// filed under a guess. Test-only parity pin: production
    /// grouping is done by the Java side
    /// (`CallPlatform.CHANNEL_GROUPS`); nothing in Rust
    /// assigns channels to groups.
    #[cfg(test)]
    #[must_use]
    pub fn channel_group_for(channel_id: &str) -> Option<&'static str> {
        match channel_id {
            "aether-call-v3"
            | "aether-incoming-calls-v3"
            | "aether-calls-v3"
            | "aether-wake-v3" => Some("calls"),
            "aether-messages-v3"
            | "aether-contact-requests-v3"
            | "aether-sos-v3"
            | "aether-location-alerts-v3"
            | "aether-reminders-v3" => Some("messages"),
            "aether-push-watch-v3" | "aether-gms-wake-v3" => Some("sync"),
            _ => None,
        }
    }

    /// A platform event forwarded from Java (Telecom system
    /// action, shade/PiP action, route/focus/device change).
    /// Action events carry the call id they were posted for;
    /// `lib.rs` verifies it against the current call before
    /// acting, so a stale shade/PiP/Telecom tap can never
    /// answer/hang up a different, later call.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum CallPlatformEvent {
        /// Answer the ringing call with this id.
        Answer {
            /// Call id the action was posted for.
            call_id: String,
        },
        /// Decline the ringing call with this id.
        Decline {
            /// Call id the action was posted for.
            call_id: String,
        },
        /// Hang up the live call with this id.
        Hangup {
            /// Call id the action was posted for.
            call_id: String,
        },
        /// Toggle mute for the call with this id.
        MuteToggle {
            /// Call id the action was posted for.
            call_id: String,
        },
        /// Put the call with this id on hold (Telecom).
        Hold {
            /// Call id the action was posted for.
            call_id: String,
        },
        /// Resume the held call with this id (Telecom).
        Unhold {
            /// Call id the action was posted for.
            call_id: String,
        },
        /// Telecom connection creation failed for this id;
        /// the snapshot dedup is cleared so the next sync
        /// retries creation.
        TelecomCreationFailed {
            /// Call id whose creation failed.
            call_id: String,
        },
        /// System changed the call audio route
        /// (`CallAudioState` ROUTE_* mask + mute flag).
        AudioRouteChanged {
            /// `ROUTE_EARPIECE=1`, `BLUETOOTH=2`, `WIRED=4`, `SPEAKER=8`.
            route_mask: i32,
            /// System mute state.
            muted: bool,
        },
        /// Audio-focus change, kind-tagged (1=call,
        /// 2=ringtone) so a ringtone duck never ducks call
        /// audio and vice versa.
        AudioFocusChanged {
            /// Focus kind: 1 call, 2 ringtone.
            kind: i32,
            /// `AUDIOFOCUS_*` change constant.
            change: i32,
        },
        /// Explicit duck on/off from the focus owner.
        AudioDuckChanged {
            /// Focus kind: 1 call, 2 ringtone.
            kind: i32,
            /// True: duck now. False: restore.
            ducked: bool,
        },
        /// Wired/Bluetooth devices added or removed, or the
        /// selected communication device changed; re-read
        /// the route list.
        RoutesChanged,
    }

    impl CallPlatformEvent {
        /// User/system action events are never dropped from
        /// the queue; only flap events (route/focus) may be.
        #[must_use]
        pub fn is_action(&self) -> bool {
            matches!(
                self,
                Self::Answer { .. }
                    | Self::Decline { .. }
                    | Self::Hangup { .. }
                    | Self::MuteToggle { .. }
                    | Self::Hold { .. }
                    | Self::Unhold { .. }
                    | Self::TelecomCreationFailed { .. }
            )
        }

        /// The call id an action was posted for, if any.
        #[must_use]
        pub fn call_id(&self) -> Option<&str> {
            match self {
                Self::Answer { call_id }
                | Self::Decline { call_id }
                | Self::Hangup { call_id }
                | Self::MuteToggle { call_id }
                | Self::Hold { call_id }
                | Self::Unhold { call_id }
                | Self::TelecomCreationFailed { call_id } => Some(call_id),
                _ => None,
            }
        }
    }

    /// Parse one `(kind, arg)` event from Java. Action args
    /// are the call id (empty id parses but `lib.rs` drops
    /// unverified actions). Unknown kinds are dropped.
    #[must_use]
    pub fn parse_call_platform_event(kind: &str, arg: &str) -> Option<CallPlatformEvent> {
        let call_id = || arg.trim().to_string();
        match kind {
            "answer" => Some(CallPlatformEvent::Answer { call_id: call_id() }),
            "decline" => Some(CallPlatformEvent::Decline { call_id: call_id() }),
            "hangup" => Some(CallPlatformEvent::Hangup { call_id: call_id() }),
            "mute-toggle" => Some(CallPlatformEvent::MuteToggle { call_id: call_id() }),
            "hold" => Some(CallPlatformEvent::Hold { call_id: call_id() }),
            "unhold" => Some(CallPlatformEvent::Unhold { call_id: call_id() }),
            "telecom-failed" => {
                Some(CallPlatformEvent::TelecomCreationFailed { call_id: call_id() })
            }
            "routes-changed" => Some(CallPlatformEvent::RoutesChanged),
            "audio-focus" => {
                // "kind:change"; bare change = call kind.
                let (kind, change) = match arg.split_once(':') {
                    Some((kind, change)) => (kind.parse().ok()?, change.parse().ok()?),
                    None => (1, arg.parse().ok()?),
                };
                Some(CallPlatformEvent::AudioFocusChanged { kind, change })
            }
            "audio-duck" => {
                let (kind, ducked) = arg.split_once(':')?;
                Some(CallPlatformEvent::AudioDuckChanged {
                    kind: kind.parse().ok()?,
                    ducked: ducked == "1",
                })
            }
            "audio-route" => {
                let (mask, muted) = arg.split_once(':')?;
                Some(CallPlatformEvent::AudioRouteChanged {
                    route_mask: mask.parse().ok()?,
                    muted: muted == "1",
                })
            }
            _ => None,
        }
    }

    /// Push one event onto the queue: actions are never
    /// dropped. When full, the oldest non-action flap is
    /// evicted; a queue of only actions grows (taps are
    /// finite) rather than losing a hangup.
    pub fn push_call_platform_event(queue: &mut Vec<CallPlatformEvent>, event: CallPlatformEvent) {
        const CAP: usize = 64;
        if queue.len() >= CAP
            && let Some(pos) = queue.iter().position(|queued| !queued.is_action())
        {
            queue.remove(pos);
        }
        // Coalesce route-list flaps: one pending is enough.
        if matches!(event, CallPlatformEvent::RoutesChanged)
            && queue
                .iter()
                .any(|queued| matches!(queued, CallPlatformEvent::RoutesChanged))
        {
            return;
        }
        queue.push(event);
    }

    /// The full call-platform snapshot `lib.rs` computes from
    /// live call state on every sync; `sync_call_platform`
    /// dedups it, so only real changes cross JNI.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[expect(clippy::struct_excessive_bools)] // independent call-platform snapshot flags
    pub struct CallPlatformSnapshot {
        /// Opaque per-call id (Telecom address; never the
        /// peer fingerprint).
        pub call_id: String,
        /// Caller/callee display label.
        pub label: String,
        /// `TELECOM_*` state code.
        pub state_code: i32,
        /// `DisconnectCause` code when disconnected.
        pub cause_code: i32,
        /// Video call.
        pub video: bool,
        /// Incoming direction (ringing snapshot).
        pub incoming: bool,
        /// Our mic is muted.
        pub muted: bool,
        /// Hold the proximity screen-off lock.
        pub proximity: bool,
        /// Arm PiP auto-enter (live video call).
        pub pip_video: bool,
        /// Localised mute label (PiP/shade actions).
        pub mute_label: String,
        /// Localised unmute label.
        pub unmute_label: String,
        /// Localised hangup label.
        pub hangup_label: String,
        /// Remote video width for the PiP aspect (0 unknown).
        pub pip_aspect_width: i32,
        /// Remote video height for the PiP aspect (0 unknown).
        pub pip_aspect_height: i32,
    }
}

pub use slice12::{AudioRoute, CallPlatformEvent, CallPlatformSnapshot};

/// Bluetooth call-routing runtime permission (API 31+).
/// Requested on demand only, when a Bluetooth route exists
/// or is picked — never at startup.
pub const BLUETOOTH_CONNECT_PERMISSION: &str = "android.permission.BLUETOOTH_CONNECT";
/// Legacy Bluetooth permission, install-time, capped at
/// API 30 in the manifest (SCO routing below API 31).
/// Test-only parity pin: install-time, so production never
/// requests or checks it (see `bluetooth_runtime_permission`).
#[cfg(test)]
pub const BLUETOOTH_PERMISSION: &str = "android.permission.BLUETOOTH";
/// First API level with the Bluetooth runtime permission.
pub const BLUETOOTH_CONNECT_PERMISSION_SDK: i32 = 31;

/// The Bluetooth runtime permission to request at this SDK
/// level, if any: `BLUETOOTH_CONNECT` on API 31+, nothing
/// below (install-time `BLUETOOTH` already covers it).
#[must_use]
pub fn bluetooth_runtime_permission(sdk_int: i32) -> Option<&'static str> {
    (sdk_int >= BLUETOOTH_CONNECT_PERMISSION_SDK).then_some(BLUETOOTH_CONNECT_PERMISSION)
}

/// Queued platform events from Java, drained by `lib.rs`.
static CALL_PLATFORM_EVENTS: std::sync::Mutex<Vec<CallPlatformEvent>> =
    std::sync::Mutex::new(Vec::new());

/// Drain queued call-platform events (Telecom/shade/PiP
/// actions, route/focus/device changes).
#[must_use]
pub fn take_call_platform_events() -> Vec<CallPlatformEvent> {
    let events = CALL_PLATFORM_EVENTS
        .lock()
        .map_or_default(|mut guard| std::mem::take(&mut *guard));
    if events
        .iter()
        .any(|event| matches!(event, CallPlatformEvent::RoutesChanged))
    {
        invalidate_audio_route_cache();
    }
    events
}

/// Route-list cache: `sync_call_ui` runs at video-refresh
/// cadence; the JNI route read is throttled to 1s and
/// invalidated immediately on a device/selected-route event.
static AUDIO_ROUTE_CACHE: std::sync::Mutex<Option<(std::time::Instant, Vec<AudioRoute>)>> =
    std::sync::Mutex::new(None);

fn invalidate_audio_route_cache() {
    if let Ok(mut guard) = AUDIO_ROUTE_CACHE.lock() {
        *guard = None;
    }
}

/// Whether platform events are waiting. The lib.rs wake
/// thread polls this so shade/PiP/Telecom actions act
/// promptly in the background, independent of the call-UI
/// repaint cadence.
#[must_use]
pub fn call_platform_events_pending() -> bool {
    CALL_PLATFORM_EVENTS
        .lock()
        .is_ok_and(|guard| !guard.is_empty())
}

/// Queue one platform event from the JNI callback. Actions
/// are never dropped (see `push_call_platform_event`).
#[cfg(target_os = "android")]
fn queue_call_platform_event(event: CallPlatformEvent) {
    if let Ok(mut guard) = CALL_PLATFORM_EVENTS.lock() {
        slice12::push_call_platform_event(&mut guard, event);
    }
}

/// A snapshot push failed / Telecom creation failed: the
/// next sync must retry even if the snapshot is unchanged.
static CALL_PLATFORM_RETRY: AtomicBool = AtomicBool::new(false);

/// Whether a snapshot retry is owed (wake thread checks).
#[must_use]
pub fn call_platform_retry_needed() -> bool {
    CALL_PLATFORM_RETRY.load(std::sync::atomic::Ordering::SeqCst)
}

/// Clear the committed snapshot dedup (Telecom creation
/// failed for the committed call): next sync re-pushes.
pub fn invalidate_call_platform_snapshot(call_id: &str) {
    if let Ok(mut guard) = LAST_CALL_PLATFORM_SNAPSHOT.lock()
        && guard
            .as_ref()
            .is_some_and(|snapshot| snapshot.call_id == call_id)
    {
        *guard = None;
    }
    CALL_PLATFORM_RETRY.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Last snapshot pushed to Java, for dedup: `sync_call_ui`
/// runs on every UI tick and only real changes may cross
/// JNI (a Telecom state re-assert per tick would fight the
/// system call UI).
static LAST_CALL_PLATFORM_SNAPSHOT: std::sync::Mutex<Option<CallPlatformSnapshot>> =
    std::sync::Mutex::new(None);

/// Whether the one-time platform setup (channel groups,
/// phone account, native registration, device callback)
/// already ran this process.
#[cfg(target_os = "android")]
static CALL_PLATFORM_READY: AtomicBool = AtomicBool::new(false);

/// Run a closure with the JNI env + live activity, the same
/// shape as the other helpers in this module.
#[cfg(target_os = "android")]
fn with_call_platform<T>(
    f: impl FnOnce(&mut jni::Env<'_>, &jni::objects::JObject<'_>) -> jni::errors::Result<T>,
) -> Option<T> {
    let app = android_app()?;
    let vm = java_vm(&app)?;
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    vm.attach_current_thread(|env| {
        // Safety: `activity_raw` is the live activity
        // reference; the wrapper is a non-owning borrow tied
        // to this JNI frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        f(env, &activity)
    })
    .ok()
}

/// One-time call-platform setup: notification channel
/// groups, self-managed phone account registration, native
/// event registration and the audio-device callback. Called
/// from `android_main` and lazily from the first snapshot
/// sync, so a ringing call that woke the process still gets
/// Telecom before it rings. Desktop: nothing to set up.
#[cfg(target_os = "android")]
pub fn ensure_call_platform() {
    if CALL_PLATFORM_READY.swap(true, Ordering::SeqCst) {
        return;
    }
    let outcome = with_call_platform(|env, activity| {
        let platform = load_app_class_current(env, "org.aether.CallPlatform")?;
        // Safety: the signature matches the Java declaration
        // `nativeOnCallPlatformEvent(String, String)` exactly.
        let methods = [unsafe {
            jni::NativeMethod::from_raw_parts(
                jni::jni_str!("nativeOnCallPlatformEvent"),
                jni::jni_str!("(Ljava/lang/String;Ljava/lang/String;)V"),
                call_platform_event_native as *mut std::ffi::c_void,
            )
        }];
        unsafe {
            env.register_native_methods(platform, &methods)?;
        }
        let platform = load_app_class_current(env, "org.aether.CallPlatform")?;
        let groups_ok = env
            .call_static_method(
                platform,
                jni::jni_str!("ensureChannelGroups"),
                jni::jni_sig!("(Landroid/content/Context;)Z"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?
            .z()?;
        let platform = load_app_class_current(env, "org.aether.CallPlatform")?;
        let routes_ok = env
            .call_static_method(
                platform,
                jni::jni_str!("registerAudioDeviceCallback"),
                jni::jni_sig!("(Landroid/content/Context;)Z"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?
            .z()?;
        let telecom = load_app_class_current(env, "org.aether.AetherConnectionService")?;
        let account_ok = env
            .call_static_method(
                telecom,
                jni::jni_str!("ensurePhoneAccount"),
                jni::jni_sig!("(Landroid/content/Context;)Z"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?
            .z()?;
        Ok(groups_ok && account_ok && routes_ok)
    });
    if outcome != Some(true) {
        // Activity not published yet / JNI failure / phone
        // account refused: allow a later sync to retry
        // instead of latching "ready" on a failure.
        CALL_PLATFORM_READY.store(false, Ordering::SeqCst);
        CALL_PLATFORM_RETRY.store(true, Ordering::SeqCst);
        eprintln!("aether: call-platform setup deferred (will retry)");
    }
}

/// Desktop: no Telecom/PiP/channel-group platform.
#[cfg(not(target_os = "android"))]
pub fn ensure_call_platform() {}

/// Native callback for
/// `CallPlatform.nativeOnCallPlatformEvent`.
#[cfg(target_os = "android")]
extern "system" fn call_platform_event_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    kind: jni::objects::JString<'_>,
    arg: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let kind: String = env
                .cast_local::<jni::objects::JString>(kind)?
                .try_to_string(env)?;
            let arg: String = env
                .cast_local::<jni::objects::JString>(arg)?
                .try_to_string(env)?;
            if let Some(event) = slice12::parse_call_platform_event(&kind, &arg) {
                queue_call_platform_event(event);
            }
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Push one call-platform snapshot to Android: Telecom
/// connection state, proximity lock, PiP params and the
/// ongoing-call notification actions. `None` means no call
/// at all: a remembered live connection is disconnected
/// (local cause), proximity/PiP are released. Dedup is
/// committed only after Java reports success, so a failed
/// push (Telecom creation refused, JNI error) retries on
/// the next sync instead of being remembered as delivered.
/// A call-id change (ringing `incoming-<hash>` -> answered
/// session UUID, group invite -> group session) disconnects
/// the old connection first: no orphan ringing connection.
/// Desktop: no-op bookkeeping.
pub fn sync_call_platform(snapshot: Option<&CallPlatformSnapshot>) {
    let previous = LAST_CALL_PLATFORM_SNAPSHOT
        .lock()
        .map_or_default(|guard| guard.clone());
    if previous.as_ref() == snapshot
        && !CALL_PLATFORM_RETRY.load(std::sync::atomic::Ordering::SeqCst)
    {
        return;
    }
    #[cfg(target_os = "android")]
    {
        ensure_call_platform();
        // ID transition: disconnect the previous call's
        // connection before creating the new one.
        if let (Some(prev), Some(next)) = (previous.as_ref(), snapshot)
            && prev.call_id != next.call_id
            && prev.state_code != slice12::TELECOM_DISCONNECTED
            && prev.state_code != slice12::TELECOM_NONE
        {
            let ended = CallPlatformSnapshot {
                state_code: slice12::TELECOM_DISCONNECTED,
                cause_code: slice12::disconnect_cause_code(None),
                proximity: false,
                pip_video: false,
                ..prev.clone()
            };
            let _ = push_call_platform_snapshot(&ended);
        }
        let effective;
        let target = match snapshot {
            Some(snapshot) => Some(snapshot),
            None => match previous.as_ref() {
                Some(prev) if prev.state_code != slice12::TELECOM_NONE => {
                    effective = CallPlatformSnapshot {
                        state_code: slice12::TELECOM_DISCONNECTED,
                        cause_code: slice12::disconnect_cause_code(None),
                        proximity: false,
                        pip_video: false,
                        ..prev.clone()
                    };
                    Some(&effective)
                }
                _ => None,
            },
        };
        let delivered = target.is_none_or(push_call_platform_snapshot);
        if delivered {
            if let Ok(mut guard) = LAST_CALL_PLATFORM_SNAPSHOT.lock() {
                *guard = snapshot.cloned();
            }
            CALL_PLATFORM_RETRY.store(false, std::sync::atomic::Ordering::SeqCst);
        } else {
            CALL_PLATFORM_RETRY.store(true, std::sync::atomic::Ordering::SeqCst);
            eprintln!("aether: call-platform snapshot not delivered; will retry");
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        if let Ok(mut guard) = LAST_CALL_PLATFORM_SNAPSHOT.lock() {
            *guard = snapshot.cloned();
        }
        let _ = previous;
    }
}

/// The JNI half of [`sync_call_platform`]. Returns the
/// Telecom verdict (the part that can refuse creation);
/// proximity/PiP/notification updates are best-effort.
#[cfg(target_os = "android")]
fn push_call_platform_snapshot(snapshot: &CallPlatformSnapshot) -> bool {
    let outcome = with_call_platform(|env, activity| {
        let telecom = load_app_class_current(env, "org.aether.AetherConnectionService")?;
        let call_id = env.new_string(&snapshot.call_id)?;
        let label = env.new_string(&snapshot.label)?;
        let telecom_ok = env
            .call_static_method(
                telecom,
                jni::jni_str!("sync"),
                jni::jni_sig!(
                    "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;IIZZ)Z"
                ),
                &[
                    jni::objects::JValue::Object(activity.as_ref()),
                    jni::objects::JValue::Object(call_id.as_ref()),
                    jni::objects::JValue::Object(label.as_ref()),
                    jni::objects::JValue::Int(snapshot.state_code),
                    jni::objects::JValue::Int(snapshot.cause_code),
                    jni::objects::JValue::Bool(snapshot.video),
                    jni::objects::JValue::Bool(snapshot.incoming),
                ],
            )?
            .z()?;
        // Verdicts: 0 unsupported (never retry), 1 ok,
        // 2 transient (snapshot retry re-pushes). Only a
        // transient proximity/PiP failure blocks dedup
        // commit; unsupported hardware must not retry-loop.
        let platform = load_app_class_current(env, "org.aether.CallPlatform")?;
        let proximity_verdict = env
            .call_static_method(
                platform,
                jni::jni_str!("setProximityWakeLock"),
                jni::jni_sig!("(Landroid/content/Context;Z)I"),
                &[
                    jni::objects::JValue::Object(activity.as_ref()),
                    jni::objects::JValue::Bool(snapshot.proximity),
                ],
            )?
            .i()?;
        let platform = load_app_class_current(env, "org.aether.CallPlatform")?;
        let mute = env.new_string(&snapshot.mute_label)?;
        let unmute = env.new_string(&snapshot.unmute_label)?;
        let hangup = env.new_string(&snapshot.hangup_label)?;
        let pip_call_id = env.new_string(&snapshot.call_id)?;
        let pip_verdict = env
            .call_static_method(
                platform,
                jni::jni_str!("updatePictureInPicture"),
                jni::jni_sig!(
                    "(Landroid/app/Activity;ZZLjava/lang/String;Ljava/lang/String;Ljava/lang/String;IILjava/lang/String;)I"
                ),
            &[
                jni::objects::JValue::Object(activity.as_ref()),
                jni::objects::JValue::Bool(snapshot.pip_video),
                jni::objects::JValue::Bool(snapshot.muted),
                jni::objects::JValue::Object(mute.as_ref()),
                jni::objects::JValue::Object(unmute.as_ref()),
                jni::objects::JValue::Object(hangup.as_ref()),
                jni::objects::JValue::Int(snapshot.pip_aspect_width),
                jni::objects::JValue::Int(snapshot.pip_aspect_height),
                    jni::objects::JValue::Object(pip_call_id.as_ref()),
                ],
            )?
            .i()?;
        let service = load_app_class_current(env, "org.aether.CallService")?;
        let mute = env.new_string(&snapshot.mute_label)?;
        let unmute = env.new_string(&snapshot.unmute_label)?;
        let hangup = env.new_string(&snapshot.hangup_label)?;
        let shade_call_id = env.new_string(&snapshot.call_id)?;
        env.call_static_method(
            service,
            jni::jni_str!("updateCallNotification"),
            jni::jni_sig!(
                "(Landroid/content/Context;ZLjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"
            ),
            &[
                jni::objects::JValue::Object(activity.as_ref()),
                jni::objects::JValue::Bool(snapshot.muted),
                jni::objects::JValue::Object(mute.as_ref()),
                jni::objects::JValue::Object(unmute.as_ref()),
                jni::objects::JValue::Object(hangup.as_ref()),
                jni::objects::JValue::Object(shade_call_id.as_ref()),
            ],
        )?
        .v()?;
        Ok(telecom_ok && proximity_verdict != 2 && pip_verdict != 2)
    });
    outcome.unwrap_or(false)
}

/// Enter PiP for a live video call when the activity
/// pauses (Home press) on API < 31, which has no
/// auto-enter. NativeActivity/android-activity exposes no
/// user-leave-hint event, so pause is the available signal;
/// gated to SDK < 31 + live video so dialogs on modern
/// Android never trigger it (auto-enter owns 31+).
#[cfg(target_os = "android")]
fn enter_pip_on_pause() {
    if sdk_int() >= 31 {
        return;
    }
    let snapshot = LAST_CALL_PLATFORM_SNAPSHOT
        .lock()
        .ok()
        .and_then(|guard| guard.clone());
    let Some(snapshot) = snapshot.filter(|snapshot| snapshot.pip_video) else {
        return;
    };
    let _ = with_call_platform(|env, activity| {
        let platform = load_app_class_current(env, "org.aether.CallPlatform")?;
        let mute = env.new_string(&snapshot.mute_label)?;
        let unmute = env.new_string(&snapshot.unmute_label)?;
        let hangup = env.new_string(&snapshot.hangup_label)?;
        let call_id = env.new_string(&snapshot.call_id)?;
        env.call_static_method(
            platform,
            jni::jni_str!("enterPictureInPicture"),
            jni::jni_sig!(
                "(Landroid/app/Activity;ZLjava/lang/String;Ljava/lang/String;Ljava/lang/String;IILjava/lang/String;)Z"
            ),
            &[
                jni::objects::JValue::Object(activity.as_ref()),
                jni::objects::JValue::Bool(snapshot.muted),
                jni::objects::JValue::Object(mute.as_ref()),
                jni::objects::JValue::Object(unmute.as_ref()),
                jni::objects::JValue::Object(hangup.as_ref()),
                jni::objects::JValue::Int(snapshot.pip_aspect_width),
                jni::objects::JValue::Int(snapshot.pip_aspect_height),
                jni::objects::JValue::Object(call_id.as_ref()),
            ],
        )?
        .z()
    });
}

/// The selectable call-audio routes right now (earpiece /
/// speaker / wired / Bluetooth), for the call-screen route
/// list. Empty on desktop or when Android cannot list them.
#[cfg(target_os = "android")]
#[must_use]
pub fn audio_routes() -> Vec<AudioRoute> {
    if let Ok(guard) = AUDIO_ROUTE_CACHE.lock()
        && let Some((at, routes)) = guard.as_ref()
        && at.elapsed() < std::time::Duration::from_secs(1)
    {
        return routes.clone();
    }
    let lines = with_call_platform(|env, activity| {
        let platform = load_app_class_current(env, "org.aether.CallPlatform")?;
        let result = env
            .call_static_method(
                platform,
                jni::jni_str!("listAudioRoutes"),
                jni::jni_sig!("(Landroid/content/Context;)[Ljava/lang/String;"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?
            .l()?;
        let array: jni::objects::JObjectArray<'_, jni::objects::JString<'_>> =
            env.cast_local::<jni::objects::JObjectArray<'_, jni::objects::JString<'_>>>(result)?;
        let len = array.len(env)?;
        let mut lines = Vec::with_capacity(len);
        for index in 0..len {
            let element = array.get_element(env, index)?;
            if !element.is_null() {
                lines.push(element.try_to_string(env)?);
            }
        }
        Ok(lines)
    })
    .unwrap_or_default();
    let routes: Vec<AudioRoute> = lines
        .iter()
        .filter_map(|line| slice12::parse_audio_route_line(line))
        .collect();
    if let Ok(mut guard) = AUDIO_ROUTE_CACHE.lock() {
        *guard = Some((std::time::Instant::now(), routes.clone()));
    }
    routes
}

/// Desktop: no Android audio routes.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn audio_routes() -> Vec<AudioRoute> {
    Vec::new()
}

/// Select one audio route by device id (call-screen route
/// list). ONE-OWNER rule: with a live Telecom connection
/// the route goes through Telecom `setAudioRoute` (mask by
/// kind, scoped to the current call); without one,
/// `setCommunicationDevice`/legacy owns it. Never both.
/// slice7: tell `AAudio` which device the route layer just
/// selected, so live streams reopen onto it (earpiece /
/// speaker / wired / Bluetooth). Output only: the route
/// list names communication (sink) devices; the mic keeps
/// system-default input routing rather than guessing a
/// source id from a sink id.
#[cfg(target_os = "android")]
fn note_preferred_output_device(device_id: i32) {
    aether_media::set_preferred_output_device_id(Some(device_id));
    aether_media::set_preferred_input_device_id(None);
}

#[cfg(target_os = "android")]
#[must_use]
pub fn select_audio_route(device_id: i32) -> bool {
    if telecom_connection_live()
        && let Some(route) = audio_routes()
            .into_iter()
            .find(|route| route.id == device_id)
    {
        let mask = match route.kind {
            "earpiece" => 1,
            "bluetooth" => 2,
            "wired" => 4,
            "speaker" => 8,
            _ => 0,
        };
        if mask != 0 {
            let done = set_telecom_route_mask(mask);
            if done {
                invalidate_audio_route_cache();
                note_preferred_output_device(device_id); // slice7:
            }
            return done;
        }
    }
    let done = with_call_platform(|env, activity| {
        let platform = load_app_class_current(env, "org.aether.CallPlatform")?;
        env.call_static_method(
            platform,
            jni::jni_str!("selectAudioRoute"),
            jni::jni_sig!("(Landroid/content/Context;I)Z"),
            &[
                jni::objects::JValue::Object(activity.as_ref()),
                jni::objects::JValue::Int(device_id),
            ],
        )?
        .z()
    })
    .unwrap_or(false);
    if done {
        invalidate_audio_route_cache();
        note_preferred_output_device(device_id); // slice7:
    }
    done
}

/// Desktop: no Android audio routes to select.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn select_audio_route(_device_id: i32) -> bool {
    false
}

/// Apply the default route for a starting call (slice12):
/// Bluetooth/wired headset if present, else speaker for
/// video and earpiece for audio
/// (`slice12::default_route_kind`). Returns the kind
/// actually selected, so the UI speakerphone flag mirrors
/// reality. Falls back to the speakerphone toggle when the
/// route list is unreadable.
#[cfg(target_os = "android")]
#[must_use]
pub fn apply_default_call_route(video: bool) -> Option<&'static str> {
    let routes = audio_routes();
    // Bluetooth is never auto-selected without the runtime
    // permission: skip it honestly instead of failing the
    // selection (the route row offers the grant).
    let bt_allowed = bluetooth_connect_granted();
    let present: Vec<&str> = routes
        .iter()
        .map(|route| route.kind)
        .filter(|kind| *kind != "bluetooth" || bt_allowed)
        .collect();
    let wanted = slice12::default_route_kind(video, &present);
    if let Some(route) = routes.iter().find(|route| route.kind == wanted)
        && select_audio_route(route.id)
    {
        return Some(wanted);
    }
    // Route list empty/refused: speakerphone toggle fallback,
    // reported only if it actually succeeded.
    if set_speakerphone(video) {
        Some(if video { "speaker" } else { "earpiece" })
    } else {
        eprintln!("aether: default call route could not be applied");
        None
    }
}

/// Desktop: no Android route to apply.
#[cfg(not(target_os = "android"))]
#[must_use]
#[expect(
    clippy::unnecessary_wraps,
    reason = "desktop stub must match the Android signature, where applying the route can fail and returns None"
)]
pub fn apply_default_call_route(video: bool) -> Option<&'static str> {
    Some(if video { "speaker" } else { "earpiece" })
}

/// Whether Bluetooth call routing is permitted right now
/// (`BLUETOOTH_CONNECT` on API 31+; always true below and
/// on desktop, where no such gate exists).
#[cfg(target_os = "android")]
#[must_use]
pub fn bluetooth_connect_granted() -> bool {
    with_call_platform(|env, activity| {
        let platform = load_app_class_current(env, "org.aether.CallPlatform")?;
        env.call_static_method(
            platform,
            jni::jni_str!("bluetoothConnectGranted"),
            jni::jni_sig!("(Landroid/content/Context;)Z"),
            &[jni::objects::JValue::Object(activity.as_ref())],
        )?
        .z()
    })
    .unwrap_or(false)
}

/// Desktop: no Bluetooth permission gate.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn bluetooth_connect_granted() -> bool {
    true
}

/// Request `BLUETOOTH_CONNECT` on demand (route list shows
/// a Bluetooth device / the user picked one). The dialog is
/// asynchronous; the route list re-reads on the next sync.
#[cfg(target_os = "android")]
pub fn request_bluetooth_permission() {
    let Some(app) = android_app() else {
        return;
    };
    if let Some(permission) = bluetooth_runtime_permission(android_sdk_int(&app)) {
        request_permissions_on_demand(&[permission]);
    }
}

/// Desktop: nothing to request.
#[cfg(not(target_os = "android"))]
pub fn request_bluetooth_permission() {}

/// Whether the one-time battery-optimisation repair row
/// should show: optimisation is on for this app and the
/// user has not dismissed the row. Desktop: never.
#[cfg(target_os = "android")]
#[must_use]
pub fn battery_repair_needed() -> bool {
    with_call_platform(|env, activity| {
        let platform = load_app_class_current(env, "org.aether.CallPlatform")?;
        env.call_static_method(
            platform,
            jni::jni_str!("batteryRepairState"),
            jni::jni_sig!("(Landroid/content/Context;)I"),
            &[jni::objects::JValue::Object(activity.as_ref())],
        )?
        .i()
    })
    .is_some_and(|state| state == 1)
}

/// Desktop: no battery optimisation to repair.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn battery_repair_needed() -> bool {
    false
}

/// Open the system battery-optimisation list (repair row).
#[cfg(target_os = "android")]
#[must_use]
pub fn open_battery_optimization_settings() -> bool {
    with_call_platform(|env, activity| {
        let platform = load_app_class_current(env, "org.aether.CallPlatform")?;
        env.call_static_method(
            platform,
            jni::jni_str!("openBatteryOptimizationSettings"),
            jni::jni_sig!("(Landroid/content/Context;)Z"),
            &[jni::objects::JValue::Object(activity.as_ref())],
        )?
        .z()
    })
    .unwrap_or(false)
}

/// Desktop: nothing to open.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn open_battery_optimization_settings() -> bool {
    false
}

/// Dismiss the battery repair row for good.
#[cfg(target_os = "android")]
pub fn dismiss_battery_repair() {
    let _ = with_call_platform(|env, activity| {
        let platform = load_app_class_current(env, "org.aether.CallPlatform")?;
        env.call_static_method(
            platform,
            jni::jni_str!("dismissBatteryRepair"),
            jni::jni_sig!("(Landroid/content/Context;)V"),
            &[jni::objects::JValue::Object(activity.as_ref())],
        )?
        .v()
    });
}

/// Desktop: no repair row to dismiss.
#[cfg(not(target_os = "android"))]
pub fn dismiss_battery_repair() {}

/// Request/abandon call audio focus (GAIN, voice-
/// communication) around the call audio mode. Ringtone
/// focus (transient may-duck) is requested by
/// `PushNotifications.playRingtone` itself.
#[cfg(target_os = "android")]
fn set_call_audio_focus(request: bool) -> bool {
    let method = if request {
        jni::jni_str!("requestCallAudioFocus")
    } else {
        jni::jni_str!("abandonCallAudioFocus")
    };
    with_call_platform(|env, activity| {
        let platform = load_app_class_current(env, "org.aether.CallPlatform")?;
        if request {
            env.call_static_method(
                platform,
                method,
                jni::jni_sig!("(Landroid/content/Context;)Z"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?
            .z()
        } else {
            env.call_static_method(
                platform,
                method,
                jni::jni_sig!("(Landroid/content/Context;)V"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?
            .v()?;
            Ok(true)
        }
    })
    .unwrap_or(false)
}

/// Whether a Telecom connection is live (route owner).
#[cfg(target_os = "android")]
fn telecom_connection_live() -> bool {
    with_call_platform(|env, _activity| {
        let telecom = load_app_class_current(env, "org.aether.AetherConnectionService")?;
        env.call_static_method(
            telecom,
            jni::jni_str!("hasConnection"),
            jni::jni_sig!("()Z"),
            &[],
        )?
        .z()
    })
    .unwrap_or(false)
}

/// Route the current call through Telecom
/// (`ROUTE_SPEAKER=8` / `ROUTE_EARPIECE=1`), scoped to the
/// committed snapshot's call id — never an arbitrary
/// connection from the registry.
#[cfg(target_os = "android")]
fn set_telecom_audio_route(speaker: bool) -> bool {
    set_telecom_route_mask(if speaker { 8 } else { 1 })
}

/// Telecom route by `CallAudioState` mask, current call only.
#[cfg(target_os = "android")]
fn set_telecom_route_mask(mask: i32) -> bool {
    let call_id = LAST_CALL_PLATFORM_SNAPSHOT
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(|snapshot| snapshot.call_id.clone()));
    let Some(call_id) = call_id else {
        return false;
    };
    with_call_platform(|env, _activity| {
        let telecom = load_app_class_current(env, "org.aether.AetherConnectionService")?;
        let call_id = env.new_string(&call_id)?;
        env.call_static_method(
            telecom,
            jni::jni_str!("setAudioRoute"),
            jni::jni_sig!("(Ljava/lang/String;I)Z"),
            &[
                jni::objects::JValue::Object(call_id.as_ref()),
                jni::objects::JValue::Int(mask),
            ],
        )?
        .z()
    })
    .unwrap_or(false)
}

/// Frames arriving from the MediaProjection screen capture
/// activity, as RGBA `VideoFrame`s. The sender is stored here so
/// the native `onFrame` callback (a static method on
/// `ScreenCaptureActivity`, registered by
/// [`start_android_screen_capture`]) can forward frames without
/// owning the channel. Newest-wins, bound 2: a slow consumer
/// drops frames instead of growing a queue.
#[cfg(target_os = "android")]
static SCREEN_TX: std::sync::Mutex<Option<std::sync::mpsc::SyncSender<aether_media::VideoFrame>>> =
    std::sync::Mutex::new(None);

/// Start screen capture through the MediaProjection permission
/// flow (`org.aether.ScreenCaptureActivity`, a transparent
/// activity declared in the manifest).
///
/// The activity asks the user for the capture permission
/// (`MediaProjectionManager.createScreenCaptureIntent`); once
/// granted it creates a `VirtualDisplay` backed by an
/// `ImageReader`, and forwards each frame to the native
/// `onFrame` method registered here as tightly-packed Y/U/V
/// planes (I420 layout). The native callback converts them to
/// RGBA with `aether_media::yuv420_to_rgba` and sends them on
/// the returned channel, which the call pipeline feeds into a
/// [`aether_media::ChannelScreenCapture`].
///
/// Returns the receiver on success; the error is a plain string
/// because the failure is reported to the user as status text.
/// Call [`stop_android_screen_capture`] when the share ends.
/// This only starts the flow: the user can still decline the
/// system dialog, in which case no frames ever arrive and the
/// caller times out on the receiver.
///
/// # Errors
/// Returns an error string when the Android app or Java VM
/// is not published yet, or registering the native callback
/// / requesting capture over JNI fails.
#[cfg(target_os = "android")]
pub fn start_android_screen_capture(
    width: u32,
    height: u32,
) -> std::result::Result<std::sync::mpsc::Receiver<aether_media::VideoFrame>, String> {
    let Some(app) = android_app() else {
        return Err("Android app not published yet".to_string());
    };
    let Some(vm) = java_vm(&app) else {
        return Err("no JavaVM available".to_string());
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    // Create the channel first, so no frame is lost between the
    // activity starting and the receiver being handed out.
    let (tx, rx) = std::sync::mpsc::sync_channel(2);
    if let Ok(mut guard) = SCREEN_TX.lock() {
        *guard = Some(tx);
    }
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        let class = load_app_class_current(env, "org.aether.ScreenCaptureActivity")?;
        // Safety: `screen_frame_native` matches the declared
        // signature `(II[B[B[B)V` exactly (see its docs), and
        // the method is registered on the class it belongs to.
        let methods = [unsafe {
            jni::NativeMethod::from_raw_parts(
                jni::jni_str!("onFrame"),
                jni::jni_str!("(II[B[B[B)V"),
                screen_frame_native as *mut std::ffi::c_void,
            )
        }];
        unsafe {
            env.register_native_methods(class, &methods)?;
        }
        let class = load_app_class_current(env, "org.aether.ScreenCaptureActivity")?;
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this JNI
        // frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        env.call_static_method(
            class,
            jni::jni_str!("requestCapture"),
            jni::jni_sig!("(Landroid/app/Activity;II)V"),
            &[
                jni::objects::JValue::Object(activity.as_ref()),
                jni::objects::JValue::Int(i32::try_from(width).unwrap_or(0)),
                jni::objects::JValue::Int(i32::try_from(height).unwrap_or(0)),
            ],
        )?
        .v()?;
        Ok(())
    });
    match outcome {
        Ok(()) => Ok(rx),
        Err(error) => {
            if let Ok(mut guard) = SCREEN_TX.lock() {
                *guard = None;
            }
            Err(format!("starting screen capture failed: {error}"))
        }
    }
}

/// Stop screen capture: drop the frame channel (later frames are
/// discarded by the native callback) and tell the capture
/// activity to release its `MediaProjection` / `VirtualDisplay`.
/// Safe to call when no capture is running.
#[cfg(target_os = "android")]
pub fn stop_android_screen_capture() {
    if let Ok(mut guard) = SCREEN_TX.lock() {
        *guard = None;
    }
    let Some(app) = android_app() else {
        return;
    };
    let Some(vm) = java_vm(&app) else {
        return;
    };
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        let class = load_app_class_current(env, "org.aether.ScreenCaptureActivity")?;
        env.call_static_method(
            class,
            jni::jni_str!("stopCapture"),
            jni::jni_sig!("()V"),
            &[],
        )?
        .v()?;
        Ok(())
    });
    if let Err(error) = outcome {
        eprintln!("aether: stopping screen capture failed: {error}");
    }
}

/// Native callback for `ScreenCaptureActivity.onFrame(int, int,
/// byte[], byte[], byte[])`: one screen frame as tightly-packed
/// Y, U and V planes (I420 layout, strides `width` and
/// `width / 2`). Converts to RGBA and forwards it to the
/// receiver from [`start_android_screen_capture`]; frames that
/// arrive with no receiver, or that fail conversion, are dropped
/// silently — screen sharing degrades to a frozen frame rather
/// than crashing the call.
///
/// This is a static native method, so the first two arguments are
/// the unowned `Env` and the class, not a `this` object. It must
/// never panic: `with_env` catches panics, and errors are logged
/// instead of thrown, because the caller is the Java capture
/// loop.
#[cfg(target_os = "android")]
extern "system" fn screen_frame_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    width: jni::sys::jint,
    height: jni::sys::jint,
    y: jni::objects::JByteArray<'_>,
    u: jni::objects::JByteArray<'_>,
    v: jni::objects::JByteArray<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let y_bytes = env.convert_byte_array(&y)?;
            let u_bytes = env.convert_byte_array(&u)?;
            let v_bytes = env.convert_byte_array(&v)?;
            let (Ok(width), Ok(height)) = (usize::try_from(width), usize::try_from(height)) else {
                return Ok(());
            };
            let Some(rgba) = aether_media::yuv420_to_rgba(
                aether_media::YuvPlane {
                    data: &y_bytes,
                    row_stride: width,
                    pixel_stride: 1,
                },
                aether_media::YuvPlane {
                    data: &u_bytes,
                    row_stride: width / 2,
                    pixel_stride: 1,
                },
                aether_media::YuvPlane {
                    data: &v_bytes,
                    row_stride: width / 2,
                    pixel_stride: 1,
                },
                width,
                height,
            ) else {
                return Ok(());
            };
            let frame = aether_media::VideoFrame {
                width: u32::try_from(width).unwrap_or(0),
                height: u32::try_from(height).unwrap_or(0),
                format: "RGBA".to_string(),
                data: rgba,
            };
            if let Ok(guard) = SCREEN_TX.lock()
                && let Some(tx) = guard.as_ref()
            {
                let _ = tx.try_send(frame);
            }
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Whether the device can show the biometric / device-
/// credential prompt for the screen lock right now (API 28+,
/// hardware present, something enrolled). Desktop: always
/// false — the app PIN is the unlock there.
#[cfg(target_os = "android")]
#[must_use]
pub fn biometric_available() -> bool {
    let (Some(app), Some(vm)) = (android_app(), android_app().and_then(|a| java_vm(&a))) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
        // Safety: live activity reference, borrowed for this frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let class = load_app_class_current(env, "org.aether.BiometricUnlockActivity")?;
        let result = env.call_static_method(
            class,
            jni::jni_str!("canAuthenticate"),
            jni::jni_sig!("(Landroid/content/Context;)Z"),
            &[jni::objects::JValue::Object(activity.as_ref())],
        )?;
        result.z()
    });
    outcome.unwrap_or(false)
}

/// Desktop: no biometric prompt; PIN only.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn biometric_available() -> bool {
    false
}

/// Show the system biometric prompt (device-credential
/// fallback included) via `org.aether.BiometricUnlockActivity`.
/// Returns false when the prompt could not be started; the
/// result is collected with [`poll_biometric_result`].
#[cfg(target_os = "android")]
#[must_use]
pub fn request_biometric_unlock(title: &str, subtitle: &str) -> bool {
    let (Some(app), Some(vm)) = (android_app(), android_app().and_then(|a| java_vm(&a))) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        // Safety: live activity reference, borrowed for this frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let title = env.new_string(title)?;
        let subtitle = env.new_string(subtitle)?;
        let class = load_app_class_current(env, "org.aether.BiometricUnlockActivity")?;
        env.call_static_method(
            class,
            jni::jni_str!("request"),
            jni::jni_sig!("(Landroid/app/Activity;Ljava/lang/String;Ljava/lang/String;)V"),
            &[
                jni::objects::JValue::Object(activity.as_ref()),
                jni::objects::JValue::Object(title.as_ref()),
                jni::objects::JValue::Object(subtitle.as_ref()),
            ],
        )?
        .v()?;
        Ok(())
    });
    match outcome {
        Ok(()) => true,
        Err(error) => {
            eprintln!("aether: starting biometric prompt failed: {error}");
            false
        }
    }
}

/// Desktop: no biometric prompt; PIN only.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn request_biometric_unlock(_title: &str, _subtitle: &str) -> bool {
    false
}

/// Poll the biometric prompt result: 0 pending/none,
/// 1 authenticated, 2 error/cancelled, 3 unavailable.
/// A terminal result is returned once.
#[cfg(target_os = "android")]
#[must_use]
pub fn poll_biometric_result() -> i32 {
    let Some(vm) = android_app().and_then(|a| java_vm(&a)) else {
        return 0;
    };
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<i32> {
        let class = load_app_class_current(env, "org.aether.BiometricUnlockActivity")?;
        let result = env.call_static_method(
            class,
            jni::jni_str!("pollResult"),
            jni::jni_sig!("()I"),
            &[],
        )?;
        result.i()
    });
    outcome.unwrap_or(0)
}

/// Desktop: no biometric prompt; PIN only.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn poll_biometric_result() -> i32 {
    0
}

/// Load an app class through the activity's *context* class
/// loader.
///
/// `FindClass` from a Rust worker thread uses the system
/// class loader, which cannot see `org.aether.*` in the
/// APK — that made every picker request fail before any
/// UI appeared ("file picker / image does nothing").
/// Loading through `activity.getClassLoader()` (the Context
/// method, `LoadedApk` `PathClassLoader`) is the route for
/// native threads. NEVER `activity.getClass().getClassLoader()`:
/// the activity is framework `NativeActivity`, whose class
/// loader is the boot loader and cannot see `org.aether.*`.
///
/// # Safety
/// `activity_raw` must be the live activity reference.
#[cfg(target_os = "android")]
unsafe fn load_app_class<'local>(
    env: &mut jni::Env<'local>,
    activity_raw: jni::sys::jobject,
    name: &str,
) -> jni::errors::Result<jni::objects::JClass<'local>> {
    // Safety: live activity reference, borrowed for this frame.
    let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
    let loader = env
        .call_method(
            &activity,
            jni::jni_str!("getClassLoader"),
            jni::jni_sig!("()Ljava/lang/ClassLoader;"),
            &[],
        )?
        .l()?;
    if loader.is_null() {
        return Err(jni::errors::Error::ClassNotFound {
            name: name.to_string(),
        });
    }
    let name_arg = env.new_string(name)?;
    let loaded = env
        .call_method(
            &loader,
            jni::jni_str!("loadClass"),
            jni::jni_sig!("(Ljava/lang/String;)Ljava/lang/Class;"),
            &[jni::objects::JValue::Object(name_arg.as_ref())],
        )?
        .l()?;
    env.cast_local::<jni::objects::JClass>(loaded)
}

/// [`load_app_class`] for call sites that do not already hold
/// the activity reference: resolves it from the published
/// `AndroidApp`. Every `org.aether.*` lookup must go through
/// one of these two helpers — a bare `env.find_class` from a
/// Rust worker thread uses the system class loader and cannot
/// see the app's own classes, so the feature silently never
/// starts (picker, screen capture, biometric prompt, call
/// service, VPN service, GPS helper, transcoder, incognito
/// keyboard all share this shape).
#[cfg(target_os = "android")]
pub(crate) fn load_app_class_current<'local>(
    env: &mut jni::Env<'local>,
    name: &str,
) -> jni::errors::Result<jni::objects::JClass<'local>> {
    let Some(app) = android_app() else {
        return Err(jni::errors::Error::ClassNotFound {
            name: name.to_string(),
        });
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    // Safety: the published AndroidApp holds the live activity.
    unsafe { load_app_class(env, activity_raw, name) }
}

/// Why a multi-pick could not start. The distinction is
/// load-bearing for the caller: `AlreadyOpen` must not
/// stack a fallback picker over the live one, while
/// `Unavailable` (VM/class/JNI failure) is exactly when
/// the single-file fallback should open instead. The old
/// `bool` collapsed both into the screenshot's generic
/// "could not open the file picker" with no recovery.
#[cfg(target_os = "android")]
enum MultiPickStart {
    /// Generation of the pick this caller owns. Every
    /// poll/take/cancel is scoped to it Java-side, so a
    /// stale poller can never observe, consume, or cancel
    /// a newer pick that replaced its own.
    Started(i64),
    AlreadyOpen,
    Unavailable(String),
}

/// Start `org.aether.MultiPickActivity`.
/// `gallery` selects the system photo picker (images and
/// videos); otherwise the document picker (any file).
/// The Java side reclaims a dead pick (result never
/// taken, activity never created) itself, so
/// `AlreadyOpen` means a picker is genuinely on screen
/// or copying.
#[cfg(target_os = "android")]
fn multi_pick_request(gallery: bool) -> MultiPickStart {
    multi_pick_request_mode(gallery, false)
}

/// Camera variant: `requestCamera` opens the system
/// camera app (`ACTION_IMAGE_CAPTURE`) instead of a picker.
#[cfg(target_os = "android")]
fn multi_pick_request_mode(gallery: bool, camera: bool) -> MultiPickStart {
    let (Some(app), Some(vm)) = (android_app(), android_app().and_then(|a| java_vm(&a))) else {
        return MultiPickStart::Unavailable("no Android activity or Java VM".to_string());
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<i64> {
        // Safety: live activity reference, borrowed for this frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        // Safety: same live activity reference as above.
        let class = unsafe { load_app_class(env, activity_raw, "org.aether.MultiPickActivity")? };
        if camera {
            env.call_static_method(
                class,
                jni::jni_str!("requestCamera"),
                jni::jni_sig!("(Landroid/app/Activity;)J"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?
            .j()
        } else {
            env.call_static_method(
                class,
                jni::jni_str!("request"),
                jni::jni_sig!("(Landroid/app/Activity;Z)J"),
                &[
                    jni::objects::JValue::Object(activity.as_ref()),
                    jni::objects::JValue::Bool(gallery),
                ],
            )?
            .j()
        }
    });
    match outcome {
        // Generation > 0 = started; START_ALREADY_OPEN = -1.
        Ok(generation) if generation > 0 => MultiPickStart::Started(generation),
        Ok(-1) => MultiPickStart::AlreadyOpen,
        Ok(other) => MultiPickStart::Unavailable(format!("unexpected picker start code {other}")),
        Err(error) => {
            eprintln!("aether: multi-pick request failed: {error}");
            MultiPickStart::Unavailable(error.to_string())
        }
    }
}

/// Poll `MultiPickActivity` state for `generation`:
/// 0 pending, 1 done, 2 cancelled, 3 error, 4 superseded
/// (a newer pick replaced this generation); -1 when the
/// VM is unreachable.
#[cfg(target_os = "android")]
fn multi_pick_state(generation: i64) -> i32 {
    let (Some(app), Some(vm)) = (android_app(), android_app().and_then(|a| java_vm(&a))) else {
        return -1;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<i32> {
        // Safety: live activity reference.
        let class = unsafe { load_app_class(env, activity_raw, "org.aether.MultiPickActivity")? };
        env.call_static_method(
            class,
            jni::jni_str!("pollState"),
            jni::jni_sig!("(J)I"),
            &[jni::objects::JValue::Long(generation)],
        )?
        .i()
    });
    outcome.unwrap_or(-1)
}

/// Take a `String` result from `MultiPickActivity`
/// (`takePathsJoined` / `takeError`) for `generation`,
/// clearing it Java-side. `None` when the generation was
/// superseded (Java returns null: the newer pick's result
/// is not this poller's to take) or JNI failed.
#[cfg(target_os = "android")]
fn multi_pick_take_string(
    method: &'static jni::strings::JNIStr,
    generation: i64,
) -> Option<String> {
    let app = android_app()?;
    let vm = java_vm(&app)?;
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<String> {
        // Safety: live activity reference.
        let class = unsafe { load_app_class(env, activity_raw, "org.aether.MultiPickActivity")? };
        let value = env
            .call_static_method(
                class,
                method,
                jni::jni_sig!("(J)Ljava/lang/String;"),
                &[jni::objects::JValue::Long(generation)],
            )?
            .l()?;
        env.cast_local::<jni::objects::JString>(value)?
            .try_to_string(env)
    });
    outcome.ok()
}

/// Phase + stall age of `generation`'s multi-pick, for
/// bounding no-progress phases. Phase -1 = superseded.
/// `None` when unreachable.
#[cfg(target_os = "android")]
fn multi_pick_phase_stall(generation: i64) -> Option<(i32, i64)> {
    let app = android_app()?;
    let vm = java_vm(&app)?;
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    vm.attach_current_thread(|env| -> jni::errors::Result<(i32, i64)> {
        // Safety: live activity reference.
        let class = unsafe { load_app_class(env, activity_raw, "org.aether.MultiPickActivity")? };
        let phase = env
            .call_static_method(
                &class,
                jni::jni_str!("pollPhase"),
                jni::jni_sig!("(J)I"),
                &[jni::objects::JValue::Long(generation)],
            )?
            .i()?;
        let stall = env
            .call_static_method(
                &class,
                jni::jni_str!("pollStallMillis"),
                jni::jni_sig!("(J)J"),
                &[jni::objects::JValue::Long(generation)],
            )?
            .j()?;
        Ok((phase, stall))
    })
    .ok()
}

/// Acknowledge `generation`'s cancelled multi-pick,
/// clearing it Java-side. No-op when superseded.
#[cfg(target_os = "android")]
fn multi_pick_take_cancelled(generation: i64) {
    multi_pick_generation_bool(jni::jni_str!("takeCancelled"), generation);
}

/// Abort `generation`'s stalled multi-pick: Java bumps
/// its generation so a late launch/copy result is
/// discarded, finishes the host activity, and clears
/// ACTIVE so the next pick can open. Scoped: cancelling
/// a superseded generation never kills the newer pick
/// (the old unscoped cancel could, stranding that pick's
/// poller on an idle phase forever).
#[cfg(target_os = "android")]
fn multi_pick_cancel(generation: i64) {
    multi_pick_generation_bool(jni::jni_str!("cancelPick"), generation);
}

#[cfg(target_os = "android")]
fn multi_pick_generation_bool(method: &'static jni::strings::JNIStr, generation: i64) -> bool {
    let (Some(app), Some(vm)) = (android_app(), android_app().and_then(|a| java_vm(&a))) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
        // Safety: live activity reference.
        let class = unsafe { load_app_class(env, activity_raw, "org.aether.MultiPickActivity")? };
        env.call_static_method(
            class,
            method,
            jni::jni_sig!("(J)Z"),
            &[jni::objects::JValue::Long(generation)],
        )?
        .z()
    });
    outcome.unwrap_or(false)
}

/// Open the Android system document picker with
/// `EXTRA_ALLOW_MULTIPLE` (via `org.aether.MultiPickActivity`)
/// and block until the user finishes, returning the picked
/// files as temp copies in the app cache dir — the caller
/// owns them and must delete them once staged. `Ok(None)`
/// means the user cancelled. Count and size are unlimited;
/// the Java side stream-copies in 64 KiB blocks. The picker
/// result arrives on the Java side, so blocking this worker
/// thread cannot deadlock the dialog (same shape as the
/// robius single-file bridge).
///
/// # Errors
/// Returns an error string when a picker is already open,
/// the picker cannot be started, its result cannot be
/// read, or it closes without answering. `Ok(None)` is a
/// user cancel, not an error.
#[cfg(target_os = "android")]
pub fn pick_multiple_files_blocking(gallery: bool) -> Result<Option<Vec<PathBuf>>, String> {
    multi_pick_blocking(gallery, false)
}

/// Take one photo with the system camera app
/// (`ACTION_IMAGE_CAPTURE` via `MultiPickActivity` camera
/// mode) and block until it returns. The JPEG lands in
/// app-private `camera-capture/` storage through the
/// provider write grant — never the shared gallery.
/// `Ok(None)` = user cancelled in the camera app.
///
/// # Errors
/// Camera already open, no camera app, capture failed, or
/// the camera closed without answering.
#[cfg(target_os = "android")]
pub fn capture_photo_blocking() -> Result<Option<PathBuf>, String> {
    Ok(multi_pick_blocking(false, true)?.and_then(|paths| paths.into_iter().next()))
}

#[cfg(target_os = "android")]
#[expect(clippy::too_many_lines)]
fn multi_pick_blocking(gallery: bool, camera: bool) -> Result<Option<Vec<PathBuf>>, String> {
    let generation = match multi_pick_request_mode(gallery, camera) {
        MultiPickStart::Started(generation) => generation,
        MultiPickStart::AlreadyOpen => {
            return Err(if camera {
                "the camera is already open".to_string()
            } else {
                "the file picker is already open".to_string()
            });
        }
        MultiPickStart::Unavailable(detail) => {
            return Err(if camera {
                format!("could not open the camera: {detail}")
            } else {
                format!("could not open the file picker: {detail}")
            });
        }
    };
    // Consecutive unreachable polls. One transient JNI
    // failure mid-pick must not abandon a picker the user
    // is looking at (and strand its result, which used to
    // wedge every later pick); ~5 s of them is a real
    // failure, reported honestly, never a fabricated
    // cancel.
    let mut unreachable_polls = 0_u32;
    loop {
        // 0 pending, 1 done, 2 cancelled, 3 error,
        // 4 superseded (see MultiPickActivity).
        match multi_pick_state(generation) {
            0 => {
                unreachable_polls = 0;
                // Bound no-progress phases, never the
                // user's browsing: activity create that
                // never lands (main thread wedged, so the
                // Java create-timeout posted to its looper
                // never runs either) 15 s; provider copy
                // with no chunk copied 120 s; picker-open
                // only as a 30 min lost-result guard.
                if let Some((phase, stall_ms)) = multi_pick_phase_stall(generation) {
                    if phase < 0 {
                        // Superseded between the state and
                        // phase polls: a newer pick owns the
                        // picker now. Never cancel or wait
                        // on it from this stale poller, and
                        // report already-open so the caller
                        // does not stack its single-file
                        // fallback over the newer picker.
                        return Err(if camera {
                            "the camera is already open".to_string()
                        } else {
                            "the file picker is already open".to_string()
                        });
                    }
                    let limit_ms = match phase {
                        1 => 15_000,
                        3 => 120_000,
                        2 => 30 * 60_000,
                        _ => i64::MAX,
                    };
                    if stall_ms > limit_ms {
                        multi_pick_cancel(generation);
                        return Err(
                            "the file picker stopped responding; please try again".to_string()
                        );
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            1 => {
                // Retry the read briefly: the result is
                // already terminal Java-side, so a transient
                // JNI failure here must not throw the picks
                // away. takePathsJoined clears on success
                // only from Rust's point of view — a failed
                // call leaves the paths in place to re-read.
                let mut joined = None;
                for _ in 0..5 {
                    joined = multi_pick_take_string(jni::jni_str!("takePathsJoined"), generation);
                    if joined.is_some() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                let Some(joined) = joined else {
                    if multi_pick_state(generation) == 4 {
                        // Superseded while taking: the newer
                        // pick owns the picker; already-open
                        // keeps the caller from stacking its
                        // fallback over it.
                        return Err(if camera {
                            "the camera is already open".to_string()
                        } else {
                            "the file picker is already open".to_string()
                        });
                    }
                    // Reset the Java side even though reading
                    // the result failed, or ACTIVE stays set
                    // and every later pick refuses to open.
                    multi_pick_take_cancelled(generation);
                    return Err("could not read the picked files".to_string());
                };
                let paths: Vec<PathBuf> = joined
                    .lines()
                    .filter(|line| !line.is_empty())
                    .map(PathBuf::from)
                    .collect();
                if paths.is_empty() {
                    // Done with no paths means the result was
                    // already taken/cleared by a failed read;
                    // report it instead of faking a cancel.
                    return Err("could not read the picked files".to_string());
                }
                return Ok(Some(paths));
            }
            2 => {
                multi_pick_take_cancelled(generation);
                return Ok(None);
            }
            4 => {
                // A newer pick replaced this generation
                // (reclaim after a stall, or a take by the
                // owning poller). Never touch the newer
                // pick, and report already-open (truthful:
                // the newer picker is open) so the caller
                // does not stack its single-file fallback
                // over it.
                return Err(if camera {
                    "the camera is already open".to_string()
                } else {
                    "the file picker is already open".to_string()
                });
            }
            3 => {
                let taken = multi_pick_take_string(jni::jni_str!("takeError"), generation);
                if taken.is_none() && multi_pick_state(generation) == 4 {
                    // Superseded while taking the error:
                    // same no-stack rule as state 4 above.
                    return Err(if camera {
                        "the camera is already open".to_string()
                    } else {
                        "the file picker is already open".to_string()
                    });
                }
                let message = taken
                    .filter(|text| !text.is_empty())
                    .unwrap_or_else(|| "file picker failed".to_string());
                return Err(message);
            }
            _ => {
                unreachable_polls += 1;
                if unreachable_polls >= 50 {
                    multi_pick_cancel(generation);
                    return Err("the file picker closed without answering".to_string());
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
}

/// Desktop: no Android picker; the native multi-select in
/// `pick_files_to_send` is the path there.
///
/// # Errors
/// Always returns an error: the multi-select picker is
/// Android-only.
#[cfg(not(target_os = "android"))]
pub fn pick_multiple_files_blocking(_gallery: bool) -> Result<Option<Vec<PathBuf>>, String> {
    Err("multi-select picker is Android-only".to_string())
}

/// Desktop: no delegated system camera; Gallery/File
/// picks are the path there.
///
/// # Errors
/// Always returns an error: photo capture is Android-only.
#[cfg(not(target_os = "android"))]
pub fn capture_photo_blocking() -> Result<Option<PathBuf>, String> {
    Err("photo capture is Android-only".to_string())
}

/// Android activity entry point.
///
/// Prepares the Android environment (data directory, Slint backend,
/// runtime permissions) and then runs the real aether app through the
/// crate's `main`, which starts the store, identity, P2P node and the
/// Slint UI from `ui/app.slint`. There is no separate Android app: the
/// APK contains this same app.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub fn android_main(app: slint::android::AndroidApp) {
    // FFI entry from the NativeActivity glue: a panic must
    // never unwind into the C glue (process abort, possibly
    // before the panic log is flushed). The inner body exits
    // the process itself on every normal path, so reaching
    // the guard's error arm means a genuine panic: log it
    // and exit non-zero so the next launch is a fresh
    // process, same as the destroy path below.
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        android_main_inner(app);
    }))
    .is_err()
    {
        eprintln!("aether: android_main panicked; exiting for a fresh relaunch");
        std::process::exit(1);
    }
}

#[cfg(target_os = "android")]
fn initialize_rustls_platform_verifier(app: &slint::android::AndroidApp) -> Result<(), String> {
    let vm = java_vm(app).ok_or_else(|| "Android JavaVM is unavailable".to_owned())?;
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        // AndroidApp exposes this as an unowned JNI global reference. Borrow
        // it as a checked Global wrapper, then create a local reference for
        // this JNI frame; neither wrapper takes ownership of AndroidApp's ref.
        // SAFETY: `app` remains borrowed for this synchronous closure, and
        // android-activity guarantees its activity_as_ptr global stays valid
        // while AndroidApp is alive. The global is not deleted here.
        let activity_global = unsafe {
            env.as_cast_raw::<jni::refs::Global<jni::objects::JObject<'static>>>(&activity_raw)?
        };
        let activity = env.new_local_ref(&activity_global)?;
        let application_context = env
            .call_method(
                &activity,
                jni::jni_str!("getApplicationContext"),
                jni::jni_sig!("()Landroid/content/Context;"),
                &[],
            )?
            .l()?;
        rustls_platform_verifier::android::init_with_env(env, application_context)
    })
    .map_err(|error| format!("Android JVM initialization failed: {error}"))
}

#[cfg(target_os = "android")]
fn android_main_inner(app: slint::android::AndroidApp) {
    // One UI per process (see the module lifecycle note): a second
    // entry means the first activity was destroyed but the process
    // survived. The Slint backend/window adapter still point at the
    // dead activity, so a second run_app would never paint — the
    // relaunch would hang on the system splash. Exit instead; the
    // next tap starts a fresh process.
    static ANDROID_MAIN_RAN: AtomicBool = AtomicBool::new(false);
    if ANDROID_MAIN_RAN.swap(true, Ordering::SeqCst) {
        eprintln!(
            "aether: android_main re-entered after activity destroy; \
             exiting so the next launch starts a fresh process"
        );
        std::process::exit(0);
    }
    // Initialize the JVM-backed system trust verifier before any app
    // setup can start peer, push, or other TLS networking. Never fall
    // back to bundled roots or a permissive verifier on failure.
    if let Err(error) = initialize_rustls_platform_verifier(&app) {
        eprintln!("aether: refusing Android startup without rustls verifier: {error}");
        std::process::exit(1);
    }
    // Publish the activity handle first: asset reads (sticker/GIF
    // pickers) run after startup, from the UI thread.
    set_android_app(app.clone());
    // slice12: channel groups + self-managed phone account +
    // platform event natives, before any call can ring.
    ensure_call_platform();
    match resolve_android_data_dir(&app) {
        Some(data_dir) => {
            // Safety: android_main runs before run_app spawns
            // any thread that could read the environment.
            unsafe { std::env::set_var("AETHER_DATA_DIR", &data_dir) };
            eprintln!("aether: Android data directory {}", data_dir.display());
        }
        None => {
            eprintln!(
                "aether: activity reported no internal data directory; \
                 falling back to the shared data directory resolution"
            );
        }
    }
    // The Slint backend must be installed before any Slint call. A
    // second entry (activity re-created) finds the backend already
    // installed; that is logged and tolerated, not fatal. The
    // event listener tracks foreground/background for the
    // battery node policy (see `on_android_lifecycle_event`).
    if let Err(error) = slint::android::init_with_event_listener(app.clone(), |event| {
        // Called from the android-activity glue: a panic here
        // (e.g. in the PiP JNI on Pause) must not unwind into
        // the glue and abort the process mid-lifecycle.
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            on_android_lifecycle_event(event);
        }))
        .is_err()
        {
            eprintln!("aether: lifecycle event handler panicked; continuing");
        }
    }) {
        eprintln!("aether: Slint Android backend already installed ({error}); continuing");
    }
    let missing = request_runtime_permissions(&app);
    if !missing.is_empty() {
        eprintln!(
            "aether: requested Android runtime permissions: {}",
            missing.join(", ")
        );
    }
    if let Err(error) = crate::run_app() {
        eprintln!("aether: app exited with error: {error:#}");
    }
    // The event loop only returns on activity destroy, quit, or
    // startup failure. The Slint platform cannot be reinstalled in
    // this process, so staying alive would make every relaunch hang
    // on the splash screen. Exit like a system process kill; the
    // next launcher/recents tap gets a fresh process and backend.
    eprintln!("aether: activity destroyed; exiting for a fresh relaunch");
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rustls_verifier_manifest_uses_restrictive_network_security_config() {
        let manifest = include_str!("../android/AndroidManifest.xml");
        let config = include_str!("../android/res/xml/network_security_config.xml");
        assert!(
            manifest.contains("android:networkSecurityConfig=\"@xml/network_security_config\"")
        );
        assert!(manifest.contains("android:usesCleartextTraffic=\"false\""));
        assert!(config.contains("<base-config cleartextTrafficPermitted=\"false\" />"));
        assert!(config.contains("<domain-config cleartextTrafficPermitted=\"true\">"));
    }

    #[test]
    fn runtime_permissions_are_all_declared_in_the_manifest() {
        for permission in RUNTIME_PERMISSIONS {
            assert!(
                MANIFEST_PERMISSIONS.contains(permission),
                "{permission} is requested at runtime but not declared in the manifest list"
            );
        }
    }

    #[test]
    fn install_time_permissions_are_all_declared_in_the_manifest() {
        for permission in INSTALL_TIME_PERMISSIONS {
            assert!(
                MANIFEST_PERMISSIONS.contains(permission),
                "{permission} is relied on at install time but not declared in the manifest list"
            );
        }
    }

    #[test]
    fn manifest_list_matches_manifest_xml_and_cargo_metadata() {
        // The three permission lists (this const, the XML
        // manifest cargo-apk2 copies verbatim, and the Cargo
        // metadata mirror) must never drift: FOREGROUND_
        // SERVICE_DATA_SYNC/SPECIAL_USE were declared in XML
        // + Cargo but missing here, so no test could see
        // them. Parse both files and compare exact sets.
        fn extract(text: &str, marker: &str) -> std::collections::HashSet<String> {
            text.lines()
                .filter(|line| line.contains(marker))
                .filter_map(|line| {
                    let start = line.find("android.permission.")?;
                    let rest = &line[start..];
                    let end = rest.find(['"', '\''])?;
                    Some(rest[..end].to_string())
                })
                .collect()
        }
        // XML entries may span lines (the legacy BLUETOOTH
        // entry carries `android:maxSdkVersion="30"` on its
        // own line), so a line-based extract misses them:
        // parse each `<uses-permission ... />` element as a
        // whole, bounded by its closing `/>`.
        fn extract_xml(text: &str) -> std::collections::HashSet<String> {
            text.match_indices("<uses-permission")
                .filter_map(|(start, _)| {
                    let rest = &text[start..];
                    let element = &rest[..rest.find("/>")?];
                    let permission_start = element.find("android.permission.")?;
                    let permission = &element[permission_start..];
                    let permission_end = permission.find(['"', '\''])?;
                    Some(permission[..permission_end].to_string())
                })
                .collect()
        }
        let xml = extract_xml(include_str!("../android/AndroidManifest.xml"));
        let cargo = extract(
            include_str!("../Cargo.toml"),
            "name = \"android.permission.",
        );
        let declared: std::collections::HashSet<String> = MANIFEST_PERMISSIONS
            .iter()
            .copied()
            .map(str::to_string)
            .collect();
        assert_eq!(declared, xml, "MANIFEST_PERMISSIONS vs AndroidManifest.xml");
        assert_eq!(declared, cargo, "MANIFEST_PERMISSIONS vs Cargo.toml");
    }

    #[test]
    fn manifest_permissions_have_no_duplicates() {
        let mut seen = std::collections::HashSet::new();
        for permission in MANIFEST_PERMISSIONS {
            assert!(seen.insert(permission), "duplicate permission {permission}");
        }
    }

    #[test]
    fn android_data_dir_is_the_internal_path_itself() {
        let internal = Path::new("/data/user/0/com.aethermesh.p2p.qzkxvm/files");
        assert_eq!(
            android_data_dir(Some(internal)),
            Some(PathBuf::from(
                "/data/user/0/com.aethermesh.p2p.qzkxvm/files"
            ))
        );
        assert_eq!(android_data_dir(None), None);
    }

    #[test]
    fn store_key_fallback_lives_in_the_data_dir() {
        let data_dir = Path::new("/data/user/0/com.aethermesh.p2p.qzkxvm/files");
        assert_eq!(
            store_key_fallback_path(data_dir),
            PathBuf::from("/data/user/0/com.aethermesh.p2p.qzkxvm/files/store-key.bin")
        );
    }

    /// Desktop has no transcoder: the untrimmed wrapper (and
    /// the trim path it delegates to) must report `None`,
    /// never a fabricated output size. Production calls the
    /// trim variant directly; this pins the wrapper contract.
    #[cfg(not(target_os = "android"))]
    #[test]
    fn transcode_video_file_is_none_on_desktop() {
        let plan = crate::media_quality_app::VideoTranscodePlan {
            width: 640,
            height: 360,
            fps: 30,
            video_bitrate_bps: 1_000_000,
            audio_bitrate_bps: 96_000,
        };
        let cancel = AtomicBool::new(false);
        assert_eq!(
            transcode_video_file(
                Path::new("in.mp4"),
                Path::new("out.mp4"),
                &plan,
                1,
                &cancel,
                &|_| {},
            ),
            None
        );
    }

    #[test]
    fn sdk_levels_match_the_manifest() {
        assert_eq!(MIN_SDK_VERSION, 26);
        assert_eq!(TARGET_SDK_VERSION, 37);
        assert_eq!(PACKAGE_NAME, "com.aethermesh.p2p.qzkxvm");
    }

    #[test]
    fn runtime_permissions_for_sdk_filters_by_api_level() {
        // Below API 33 there is no notification runtime
        // permission: asking for it would read as denied forever.
        // No LAN/local-network permission is ever requested:
        // discovery is online DHT only.
        for sdk in [26, 30, 32] {
            assert_eq!(
                runtime_permissions_for_sdk(sdk).len(),
                0,
                "SDK {sdk} must request no startup runtime permission"
            );
        }
        for sdk in [33, 34, 36, 37, 38] {
            assert!(
                runtime_permissions_for_sdk(sdk).contains(&POST_NOTIFICATIONS_PERMISSION),
                "SDK {sdk} must request notification permission"
            );
            assert_eq!(
                runtime_permissions_for_sdk(sdk).len(),
                RUNTIME_PERMISSIONS.len()
            );
        }
        assert!(MANIFEST_PERMISSIONS.contains(&POST_NOTIFICATIONS_PERMISSION));
        assert!(
            !MANIFEST_PERMISSIONS.contains(&"android.permission.ACCESS_LOCAL_NETWORK"),
            "LAN discovery is removed: no local-network permission"
        );
        assert!(
            !MANIFEST_PERMISSIONS.contains(&"android.permission.CHANGE_WIFI_MULTICAST_STATE"),
            "LAN discovery is removed: no multicast permission"
        );
    }

    #[test]
    fn no_unused_media_or_storage_permission_is_declared() {
        // Picking uses the system document picker (SAF), which
        // needs no library permission. Declaring broad media
        // access the app never uses would be over-privilege.
        for permission in [
            "android.permission.READ_MEDIA_IMAGES",
            "android.permission.READ_MEDIA_VIDEO",
            "android.permission.READ_MEDIA_AUDIO",
            "android.permission.READ_EXTERNAL_STORAGE",
        ] {
            assert!(
                !MANIFEST_PERMISSIONS.contains(&permission),
                "{permission} must not be declared: SAF picking needs no permission"
            );
        }
    }

    #[test]
    fn location_permissions_are_declared_but_on_demand_only() {
        // The GPS fix needs both location permissions declared
        // (manifest + Cargo metadata), but they must NOT be in
        // the startup runtime list: location is requested on
        // demand when the user taps "Use my location", never at
        // first launch.
        for permission in [LOCATION_FINE_PERMISSION, LOCATION_COARSE_PERMISSION] {
            assert!(
                MANIFEST_PERMISSIONS.contains(&permission),
                "{permission} must be declared in the manifest list"
            );
            assert!(
                !RUNTIME_PERMISSIONS.contains(&permission),
                "{permission} must not be requested at startup"
            );
        }
        const {
            assert!(GPS_FIX_TIMEOUT_MILLIS >= 5_000 && GPS_FIX_TIMEOUT_MILLIS <= 60_000);
        }
    }

    #[test]
    fn host_gps_fix_is_honestly_unavailable() {
        // On desktop there is no GPS source: the request fails
        // with Unavailable (never a fabricated coordinate), no
        // permission is ever granted, and no provider is enabled.
        assert_eq!(
            request_gps_fix(GPS_FIX_TIMEOUT_MILLIS),
            Err(aether_messaging::location::LocationFixError::Unavailable)
        );
        assert!(!location_permission_granted());
        assert_eq!(location_providers_enabled(), (false, false));
    }

    #[test]
    fn sdk_aware_permissions_are_all_declared_and_unique() {
        for sdk in [26, 32, 33, 34, 36, 37] {
            let permissions = runtime_permissions_for_sdk(sdk);
            let mut seen = std::collections::HashSet::new();
            for permission in permissions {
                assert!(
                    MANIFEST_PERMISSIONS.contains(&permission),
                    "{permission} (SDK {sdk}) is requested but not declared in the manifest list"
                );
                assert!(seen.insert(permission), "duplicate permission {permission}");
            }
        }
    }

    #[test]
    fn foreground_service_types_are_install_time() {
        for permission in [
            "android.permission.FOREGROUND_SERVICE_MICROPHONE",
            "android.permission.FOREGROUND_SERVICE_CAMERA",
            "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
            "android.permission.FOREGROUND_SERVICE_PHONE_CALL",
            "android.permission.MANAGE_OWN_CALLS",
        ] {
            assert!(
                INSTALL_TIME_PERMISSIONS.contains(&permission),
                "{permission} must be install-time so it is granted from first launch"
            );
        }
    }

    #[test]
    fn mime_type_for_path_known_extensions() {
        assert_eq!(mime_type_for_path(Path::new("photo.JPG")), "image/jpeg");
        assert_eq!(mime_type_for_path(Path::new("clip.mp4")), "video/mp4");
        assert_eq!(mime_type_for_path(Path::new("doc.pdf")), "application/pdf");
        assert_eq!(mime_type_for_path(Path::new("note.opus")), "audio/ogg");
        assert_eq!(
            mime_type_for_path(Path::new("a/b/c.zip")),
            "application/zip"
        );
    }

    #[test]
    fn mime_type_for_path_unknown_is_wildcard() {
        assert_eq!(mime_type_for_path(Path::new("file.unknownext")), "*/*");
        assert_eq!(mime_type_for_path(Path::new("noextension")), "*/*");
    }

    #[test]
    fn content_uri_for_file_is_inside_the_data_dir() {
        let data_dir = Path::new("/data/user/0/com.aethermesh.p2p.qzkxvm/files");
        assert_eq!(
            content_uri_for_file(
                data_dir,
                Path::new("/data/user/0/com.aethermesh.p2p.qzkxvm/files/downloads/my photo.jpg")
            ),
            Some("content://com.aethermesh.p2p.qzkxvm.files/downloads/my%20photo.jpg".to_string())
        );
        // Outside the data directory: no URI, so another app can
        // never be handed a file outside app storage.
        assert_eq!(
            content_uri_for_file(data_dir, Path::new("/sdcard/Download/evil.apk")),
            None
        );
        assert_eq!(
            content_uri_for_file(
                data_dir,
                Path::new("/data/user/0/com.aethermesh.p2p.qzkxvm/files/../shared/x")
            ),
            None
        );
        // Root files (store/keys) and non-servable dirs: no URI.
        assert_eq!(
            content_uri_for_file(
                data_dir,
                Path::new("/data/user/0/com.aethermesh.p2p.qzkxvm/files/store.db")
            ),
            None
        );
        assert_eq!(
            content_uri_for_file(
                data_dir,
                Path::new("/data/user/0/com.aethermesh.p2p.qzkxvm/files/identity-exports/key.json")
            ),
            None
        );
    }

    #[test]
    fn white_default_light_bar_constants_match_android() {
        // white-default: wrong bits = light icons on white.
        assert_eq!(APPEARANCE_LIGHT_STATUS_BARS, 8);
        assert_eq!(APPEARANCE_LIGHT_NAVIGATION_BARS, 16);
        assert_eq!(SYSTEM_UI_FLAG_LIGHT_STATUS_BAR, 8192);
        assert_eq!(SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR, 16);
        assert_eq!(light_system_bars_appearance(true), 24);
        assert_eq!(light_system_bars_appearance(false), 0);
        // Splash/first frame: application theme is the Light
        // variant (white window background, dark bar icons),
        // not system-following DeviceDefault.
        let manifest = std::fs::read_to_string(format!(
            "{}/android/AndroidManifest.xml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("AndroidManifest.xml must exist next to the crate");
        assert!(
            manifest
                .contains("android:theme=\"@android:style/Theme.DeviceDefault.Light.NoActionBar\""),
            "white-default: application theme must be DeviceDefault.Light"
        );
    }

    #[test]
    fn flag_secure_matches_android_constant() {
        // WindowManager.LayoutParams.FLAG_SECURE = 0x2000; a
        // wrong bit would silently fail to block screenshots.
        assert_eq!(FLAG_SECURE, 8192);
    }

    #[test]
    fn sensitive_clip_extra_matches_android_constant() {
        // ClipDescription.EXTRA_IS_SENSITIVE (API 33+); a wrong
        // key would silently leave the clipboard preview visible.
        assert_eq!(
            CLIP_EXTRA_IS_SENSITIVE,
            "android.content.extra.IS_SENSITIVE"
        );
        assert!(!clip_is_marked_sensitive(32));
        assert!(clip_is_marked_sensitive(33));
        assert!(clip_is_marked_sensitive(37));
    }

    #[test]
    fn ime_no_personalized_learning_matches_android_constant() {
        // EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING =
        // 0x01000000 (API 26+); a wrong bit would silently
        // leave keyboard learning on. The Java anchor view
        // sets the same flag by name.
        assert_eq!(IME_FLAG_NO_PERSONALIZED_LEARNING, 16_777_216);
    }

    #[test]
    fn haptic_kinds_parse_and_map_to_constants() {
        assert_eq!(
            HapticKind::from_ui_str("long-press"),
            Some(HapticKind::LongPress)
        );
        assert_eq!(HapticKind::from_ui_str("tick"), Some(HapticKind::Tick));
        assert_eq!(
            HapticKind::from_ui_str("context"),
            Some(HapticKind::Context)
        );
        assert_eq!(
            HapticKind::from_ui_str("confirm"),
            Some(HapticKind::Confirm)
        );
        assert_eq!(HapticKind::from_ui_str("buzz"), None);
        assert_eq!(HapticKind::LongPress.constant_for_sdk(26), 0);
        assert_eq!(HapticKind::Tick.constant_for_sdk(26), 4);
        assert_eq!(HapticKind::Context.constant_for_sdk(26), 6);
        // CONFIRM is API 30+; older devices get VIRTUAL_KEY.
        assert_eq!(HapticKind::Confirm.constant_for_sdk(29), 1);
        assert_eq!(HapticKind::Confirm.constant_for_sdk(30), 16);
        assert_eq!(HapticKind::Confirm.constant_for_sdk(37), 16);
    }

    #[test]
    fn manifest_sets_adjust_resize() {
        // The chat composer must not sit under the keyboard.
        // `adjustResize` shrinks the window on Android 14 and
        // below; on Android 15+ (edge-to-edge enforced at
        // targetSdk 37) it no longer does, so the IME inset is
        // applied by `org.aether.ImeInsetsHelper` instead —
        // both halves are pinned here so neither can silently
        // regress (device screenshot 2026-12-20: composer
        // hidden behind the keyboard while typing).
        let manifest = std::fs::read_to_string(format!(
            "{}/android/AndroidManifest.xml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("AndroidManifest.xml must exist next to the crate");
        assert!(
            manifest.contains("android:windowSoftInputMode=\"adjustResize\""),
            "AndroidManifest.xml must set android:windowSoftInputMode=\"adjustResize\" on the activity"
        );
        let ime_helper = std::fs::read_to_string(format!(
            "{}/android/java/org/aether/ImeInsetsHelper.java",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("ImeInsetsHelper.java must exist next to the crate");
        assert!(
            ime_helper.contains("WindowInsets.Type.ime()"),
            "ImeInsetsHelper must pad by the IME inset on Android 15+"
        );
        assert!(
            ime_helper.contains("SDK_INT < 35"),
            "ImeInsetsHelper must stay a no-op below API 35, where adjustResize already shrinks the window (padding there would double-count the keyboard)"
        );
        assert!(
            manifest.contains("org.aether.AetherFileProvider"),
            "AndroidManifest.xml must declare the file provider received files are shared through"
        );
        // Package visibility (API 30+): without this <queries>
        // declaration, UnifiedPush distributor discovery returns
        // nothing and push registration can never start.
        assert!(
            manifest.contains("org.unifiedpush.android.distributor.REGISTER"),
            "AndroidManifest.xml must declare the UnifiedPush distributor query"
        );
    }

    #[test]
    fn slice12_telecom_state_mapping_is_exact() {
        use aether_media::{CallCause, CallDirection, CallState};
        use slice12::*;
        // Incoming ring vs outgoing dialing (peer ringing is
        // still dialing to Telecom).
        assert_eq!(
            telecom_state_for(
                CallState::Ringing,
                CallDirection::Incoming,
                false,
                false,
                None
            ),
            (TELECOM_RINGING, 0)
        );
        assert_eq!(
            telecom_state_for(
                CallState::Ringing,
                CallDirection::Outgoing,
                false,
                false,
                None
            ),
            (TELECOM_DIALING, 0)
        );
        assert_eq!(
            telecom_state_for(
                CallState::Connecting,
                CallDirection::Outgoing,
                false,
                false,
                None
            ),
            (TELECOM_DIALING, 0)
        );
        // Answered but ICE still connecting: active.
        assert_eq!(
            telecom_state_for(
                CallState::Connecting,
                CallDirection::Incoming,
                true,
                false,
                None
            ),
            (TELECOM_ACTIVE, 0)
        );
        assert_eq!(
            telecom_state_for(
                CallState::Connected,
                CallDirection::Outgoing,
                true,
                false,
                None
            ),
            (TELECOM_ACTIVE, 0)
        );
        assert_eq!(
            telecom_state_for(
                CallState::Connected,
                CallDirection::Outgoing,
                true,
                true,
                None
            ),
            (TELECOM_HOLD, 0)
        );
        // Terminal causes stay exact (DisconnectCause codes).
        for (cause, code) in [
            (CallCause::Normal, 1),
            (CallCause::Cancelled, 3),
            (CallCause::NoAnswer, 4),
            (CallCause::Declined, 5),
            (CallCause::Busy, 6),
            (CallCause::Unavailable, 7),
            (CallCause::NotAcceptable, 7),
            (CallCause::Error, 7),
            // slice6-compile-fix: exhaustive cause table.
            (CallCause::MediaError, 7),
            (CallCause::TransportLost, 7),
        ] {
            assert_eq!(
                telecom_state_for(
                    CallState::Failed,
                    CallDirection::Outgoing,
                    false,
                    false,
                    Some(cause)
                ),
                (TELECOM_DISCONNECTED, code),
                "cause {cause:?}"
            );
        }
        assert_eq!(
            telecom_state_for(CallState::Idle, CallDirection::Outgoing, false, false, None),
            (TELECOM_NONE, 0)
        );
    }

    #[test]
    fn slice12_route_parsing_and_kinds() {
        use slice12::*;
        let route = parse_audio_route_line("7|7|1|Pixel Buds Pro").expect("bt route");
        assert_eq!(route.id, 7);
        assert_eq!(route.kind, "bluetooth");
        assert!(route.selected);
        assert_eq!(route.device_name, "Pixel Buds Pro");
        assert_eq!(
            parse_audio_route_line("1|1|0|").map(|r| r.kind),
            Some("earpiece")
        );
        assert_eq!(
            parse_audio_route_line("2|2|0|").map(|r| r.kind),
            Some("speaker")
        );
        assert_eq!(
            parse_audio_route_line("3|3|0|").map(|r| r.kind),
            Some("wired")
        );
        assert_eq!(
            parse_audio_route_line("9|26|0|Buds").map(|r| r.kind),
            Some("bluetooth")
        );
        // Malformed lines drop, never guess a route.
        assert!(parse_audio_route_line("").is_none());
        assert!(parse_audio_route_line("x|1|0|").is_none());
        assert!(parse_audio_route_line("1|x|0|").is_none());
    }

    #[test]
    fn slice12_audio_mode_and_default_route() {
        use slice12::*;
        // MODE_NORMAL is 0; 2 is MODE_IN_CALL (the old bug).
        assert_eq!(AUDIO_MODE_NORMAL, 0);
        assert_eq!(AUDIO_MODE_IN_COMMUNICATION, 3);
        // Headsets win, then video=speaker, audio=earpiece.
        assert_eq!(
            default_route_kind(false, &["earpiece", "speaker"]),
            "earpiece"
        );
        assert_eq!(
            default_route_kind(true, &["earpiece", "speaker"]),
            "speaker"
        );
        assert_eq!(
            default_route_kind(false, &["earpiece", "speaker", "wired"]),
            "wired"
        );
        assert_eq!(
            default_route_kind(true, &["speaker", "wired", "bluetooth"]),
            "bluetooth"
        );
        assert_eq!(default_route_kind(false, &[]), "earpiece");
    }

    #[test]
    fn slice12_proximity_and_pip_policy() {
        use slice12::*;
        // Proximity: live audio at the earpiece only.
        assert!(proximity_wanted(false, true, false, "earpiece"));
        assert!(proximity_wanted(false, true, false, ""));
        assert!(!proximity_wanted(false, true, true, "speaker"));
        assert!(!proximity_wanted(false, true, false, "bluetooth"));
        assert!(!proximity_wanted(false, true, false, "wired"));
        assert!(!proximity_wanted(true, true, false, "earpiece"));
        assert!(!proximity_wanted(false, false, false, "earpiece"));
        // PiP: live video only.
        assert!(pip_wanted(true, true));
        assert!(!pip_wanted(false, true));
        assert!(!pip_wanted(true, false));
    }

    #[test]
    fn slice12_event_parsing() {
        use slice12::*;
        // Actions carry call identity for stale verification.
        assert_eq!(
            parse_call_platform_event("answer", "call-1"),
            Some(CallPlatformEvent::Answer {
                call_id: "call-1".to_string()
            })
        );
        assert_eq!(
            parse_call_platform_event("hangup", "call-1")
                .and_then(|event| event.call_id().map(str::to_string)),
            Some("call-1".to_string())
        );
        assert_eq!(
            parse_call_platform_event("telecom-failed", "call-1"),
            Some(CallPlatformEvent::TelecomCreationFailed {
                call_id: "call-1".to_string()
            })
        );
        assert_eq!(
            parse_call_platform_event("audio-route", "8:1"),
            Some(CallPlatformEvent::AudioRouteChanged {
                route_mask: 8,
                muted: true
            })
        );
        // Kind-tagged focus + explicit duck.
        assert_eq!(
            parse_call_platform_event("audio-focus", "1:-3"),
            Some(CallPlatformEvent::AudioFocusChanged {
                kind: 1,
                change: -3
            })
        );
        assert_eq!(
            parse_call_platform_event("audio-focus", "2:1"),
            Some(CallPlatformEvent::AudioFocusChanged { kind: 2, change: 1 })
        );
        assert_eq!(
            parse_call_platform_event("audio-duck", "1:1"),
            Some(CallPlatformEvent::AudioDuckChanged {
                kind: 1,
                ducked: true
            })
        );
        assert_eq!(
            parse_call_platform_event("audio-duck", "2:0"),
            Some(CallPlatformEvent::AudioDuckChanged {
                kind: 2,
                ducked: false
            })
        );
        assert!(parse_call_platform_event("bogus", "").is_none());
        assert!(parse_call_platform_event("audio-route", "x").is_none());
        assert!(parse_call_platform_event("audio-focus", "x").is_none());
        assert!(parse_call_platform_event("audio-duck", "x").is_none());
    }

    #[test]
    fn slice12_event_queue_never_drops_actions() {
        use slice12::*;
        let mut queue = Vec::new();
        for _ in 0..80 {
            push_call_platform_event(&mut queue, CallPlatformEvent::RoutesChanged);
        }
        // RoutesChanged coalesces to one pending flap.
        assert_eq!(queue.len(), 1);
        for index in 0..80 {
            push_call_platform_event(
                &mut queue,
                CallPlatformEvent::AudioFocusChanged {
                    kind: 1,
                    change: index,
                },
            );
        }
        push_call_platform_event(
            &mut queue,
            CallPlatformEvent::Hangup {
                call_id: "call-1".to_string(),
            },
        );
        assert!(
            queue.iter().any(|event| matches!(
                event,
                CallPlatformEvent::Hangup { call_id } if call_id == "call-1"
            )),
            "hangup action must survive a flap flood"
        );
    }

    #[test]
    fn slice12_audio_restore_plan_never_stomps_unknown() {
        use slice12::*;
        // Saved state restores verbatim.
        assert_eq!(
            audio_restore_plan(Some((0, true)), false, 3),
            AudioRestorePlan {
                mode: Some(0),
                speaker: Some(true),
                clear_device: true
            }
        );
        // Save failed + our mode: leave call mode, clear
        // device, do NOT stomp speaker with a default.
        assert_eq!(
            audio_restore_plan(None, true, AUDIO_MODE_IN_COMMUNICATION),
            AudioRestorePlan {
                mode: Some(AUDIO_MODE_NORMAL),
                speaker: None,
                clear_device: true
            }
        );
        // Another app owns mode: touch nothing.
        assert_eq!(
            audio_restore_plan(None, false, 2),
            AudioRestorePlan {
                mode: None,
                speaker: None,
                clear_device: false
            }
        );
    }

    #[test]
    fn slice12_jni_contract_matches_java() {
        // Every Java method Rust calls by name+signature
        // exists with that exact declaration (a mismatch is
        // a runtime NoSuchMethodError, invisible to host
        // compile). Signatures are the JNI strings in this
        // file; declarations are checked in the Java sources.
        let platform = include_str!("../android/java/org/aether/CallPlatform.java");
        let telecom = include_str!("../android/java/org/aether/AetherConnectionService.java");
        let service = include_str!("../android/java/org/aether/CallService.java");
        for declaration in [
            "boolean ensureChannelGroups(Context",
            "boolean registerAudioDeviceCallback(Context",
            "boolean requestCallAudioFocus(Context",
            "void abandonCallAudioFocus(Context",
            "boolean requestRingtoneAudioFocus(Context",
            "void abandonRingtoneAudioFocus(Context",
            "int setProximityWakeLock(Context context, boolean",
            "String[] listAudioRoutes(Context",
            "boolean selectAudioRoute(Context context, int",
            "boolean bluetoothConnectGranted(Context",
            "int updatePictureInPicture(Activity activity, boolean videoActive,",
            "boolean enterPictureInPicture(Activity activity, boolean muted,",
            "int aspectWidth, int aspectHeight, String callId",
            "int batteryRepairState(Context",
            "void dismissBatteryRepair(Context",
            "boolean openBatteryOptimizationSettings(Context",
            "nativeOnCallPlatformEvent(String kind, String arg)",
            "CallAudioFocus.requestCallAudioFocus",
            "CallAudioFocus.registerRouteListener",
        ] {
            assert!(
                platform.contains(declaration),
                "CallPlatform: {declaration}"
            );
        }
        for declaration in [
            "boolean ensurePhoneAccount(Context",
            "boolean sync(Context context, String callId, String label,",
            "boolean setAudioRoute(String callId, int routeMask)",
            "boolean hasConnection()",
            "ConcurrentHashMap",
            "telecom-failed",
        ] {
            assert!(telecom.contains(declaration), "Telecom: {declaration}");
        }
        assert!(service.contains("void updateCallNotification(Context context, boolean muted,"));
        assert!(service.contains("String hangup, String callId"));
        // One focus owner: no direct focus requests outside
        // CallAudioFocus.
        assert!(!platform.contains("requestAudioFocus("));
        assert!(!platform.contains("abandonAudioFocusRequest"));
    }

    #[test]
    fn slice12_bluetooth_permission_is_on_demand_and_declared() {
        // Declared in manifest list (exact-set test above
        // pins XML + Cargo), never requested at startup, and
        // CONNECT is not install-time (runtime on API 31+).
        assert!(MANIFEST_PERMISSIONS.contains(&BLUETOOTH_CONNECT_PERMISSION));
        assert!(MANIFEST_PERMISSIONS.contains(&BLUETOOTH_PERMISSION));
        assert!(!RUNTIME_PERMISSIONS.contains(&BLUETOOTH_CONNECT_PERMISSION));
        assert!(!INSTALL_TIME_PERMISSIONS.contains(&BLUETOOTH_CONNECT_PERMISSION));
        assert!(INSTALL_TIME_PERMISSIONS.contains(&BLUETOOTH_PERMISSION));
        assert_eq!(bluetooth_runtime_permission(30), None);
        assert_eq!(
            bluetooth_runtime_permission(31),
            Some(BLUETOOTH_CONNECT_PERMISSION)
        );
        assert_eq!(
            bluetooth_runtime_permission(37),
            Some(BLUETOOTH_CONNECT_PERMISSION)
        );
        let manifest = include_str!("../android/AndroidManifest.xml");
        assert!(
            manifest.contains("android:maxSdkVersion=\"30\""),
            "legacy BLUETOOTH must be capped at API 30"
        );
        // PiP + self-managed Telecom declarations.
        assert!(manifest.contains("android:supportsPictureInPicture=\"true\""));
        assert!(manifest.contains("org.aether.AetherConnectionService"));
        assert!(manifest.contains("android.telecom.ConnectionService"));
        assert!(manifest.contains("android.permission.BIND_TELECOM_CONNECTION_SERVICE"));
    }

    #[test]
    fn slice12_channel_groups_match_java() {
        // v3 grouped ids: Rust table and Java migration
        // targets agree on family.
        let java = include_str!("../android/java/org/aether/CallPlatform.java");
        for (channel, group) in [
            ("aether-call-v3", "calls"),
            ("aether-incoming-calls-v3", "calls"),
            ("aether-calls-v3", "calls"),
            ("aether-wake-v3", "calls"),
            ("aether-messages-v3", "messages"),
            ("aether-contact-requests-v3", "messages"),
            ("aether-sos-v3", "messages"),
            ("aether-location-alerts-v3", "messages"),
            ("aether-reminders-v3", "messages"),
            ("aether-push-watch-v3", "sync"),
            ("aether-gms-wake-v3", "sync"),
        ] {
            assert_eq!(
                slice12::channel_group_for(channel),
                Some(group),
                "{channel}"
            );
        }
        for migrated in [
            "aether-call-v3",
            "aether-incoming-calls-v3",
            "aether-wake-v3",
            "aether-sos-v3",
            "aether-push-watch-v3",
            "aether-gms-wake-v3",
        ] {
            assert!(java.contains(migrated), "migration target {migrated}");
        }
        assert_eq!(slice12::channel_group_for("aether-call"), None);
        assert_eq!(slice12::channel_group_for("unknown"), None);
        for group in ["GROUP_CALLS", "GROUP_MESSAGES", "GROUP_SYNC"] {
            assert!(
                java.contains(group),
                "CallPlatform.java must define {group}"
            );
        }
    }

    #[test]
    fn manifest_declares_location_permissions_and_gps_feature() {
        let manifest = std::fs::read_to_string(format!(
            "{}/android/AndroidManifest.xml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("AndroidManifest.xml must exist next to the crate");
        for permission in [LOCATION_FINE_PERMISSION, LOCATION_COARSE_PERMISSION] {
            assert!(
                manifest.contains(permission),
                "AndroidManifest.xml must declare {permission}"
            );
        }
        assert!(
            manifest.contains("android.hardware.location.gps"),
            "AndroidManifest.xml must declare the GPS feature as not required"
        );
    }
}
