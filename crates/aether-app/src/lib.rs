//! aether app entry point: Slint UI + pure-Rust layers.
//!
//! Startup order:
//! 1. Resolve the data directory and open the encrypted store. The
//!    store key is derived with Argon2id from a passphrase, or a
//!    random key kept in the OS keychain with a local 0600 file as a
//!    clearly-logged fallback.
//! 2. Load or create the local identity and persist the full
//!    identity (secrets included) in an encrypted `identity.bin`
//!    using `Identity::to_bytes` / `from_bytes`. The fingerprint is
//!    stable across launches because the same secrets are restored.
//!    A version-1 file (public keys only) is replaced with a full
//!    identity on first load, and the fingerprint changes once.
//! 3. Bind the P2P node (local-only by default, no server), using a
//!    node secret derived from the store key so the endpoint id is
//!    stable across launches in local mode.
//! 4. Create the messaging session and wire Slint callbacks to it.
//! 5. Run the Slint event loop.
//!
//! The app never invents peer data: chats, messages and contacts
//! shown in the UI come from the encrypted store, and the sticker /
//! GIF pickers list real files shipped under `assets/`.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aether_crypto::aead::{decrypt, derive_key, encrypt};
use aether_crypto::{
    HybridKemPublicKey, HybridVerifyingKey, Identity, PublicIdentity, safety_number,
};
#[cfg(target_os = "android")]
use aether_media::ChannelScreenCapture;
#[cfg(test)]
use aether_media::webrtc::create_peer_connection;
use aether_media::webrtc::{
    OPT_IN_STUN_URL, add_audio_track, add_video_track, create_answer, create_offer,
    create_peer_connection_configured, handle_answer, handle_ice_candidate, run_adaptive_loop,
};
use aether_media::{
    AudioDevice, CallSession, CallSignaling, CallState, IceConfig, MediaKind, MediaPipeline,
    OpusAudio, PeerConnection, PipelineConfig, PipelineStats, RemoteTrackSink, TurnConfig,
    VideoCapture, VideoConfig, VideoFrame, VideoNotePlayer, VideoNotePlayerState, VideoQuality,
    create_camera_back, i420_to_rgba_frame, platform_video_caps, resolve_video_tier,
    ring_timeout_expired, tier_for_quality, video_config_for_tier,
};
use aether_media::{VideoNoteRecorder, bundled_gifs};
use aether_messaging::location::LiveLocationShare;
use aether_messaging::typing::{TYPING_ACTION_KIND, TypingAction, TypingFrame};
use aether_messaging::{
    Chunk, Conversation, DeliveryStatus, FileTransfer, Message, MessagingSession, Reassembler,
    Receipt, SEEN_EVENT_KIND, SeenBook, SeenEventFrame, SeenStatus, TypingIndicator,
};
use aether_p2p::{
    DHT_BOOTSTRAP_NODES, DhtStatus, HandshakeFrame, IncomingFrame, KnownPeerCache, MdnsDiscovery,
    MdnsStatus, Node, PeerInfo, advertise_port, safety_number_for_invite,
    safety_number_from_public_identity,
};
use aether_push::{PushEndpoint, PushManager, WakeOutcome};
use aether_store::Store;
use aether_store::records::{
    BUILTIN_EMOJI, BUILTIN_EMOJI_SET_ID, ContactRecord, ConversationRecord, GroupRecord,
    MediaRecord, MessageRecord, PendingGroupDeliveryRecord, PendingReactionRecord,
    ScheduledMessageRecord, SettingsRecord,
};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::{TryRng, rngs::SysRng};
use serde::{Deserialize, Serialize};
use slint::{Image, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, VecModel, Weak};
use tracing::{error, info, warn};
use uuid::Uuid;

/// Android entry point (`src/android.rs`, wired in per its header
/// and `android/README.md`). Its Android-only items are live on
/// Android and unused on host builds by design, so dead-code
/// warnings for the module are allowed on this declaration rather
/// than in that file.
#[allow(dead_code, unsafe_code)] // Android JNI entry points
mod android;

/// QR code PNG for the invite link (`src/invite_qr.rs`): pure-Rust
/// `qrcode` matrix + `png` encoding. Declared unconditionally so
/// its tests run on host; the UI fixer renders the bytes (see
/// [`invite_qr_png`]).
#[allow(dead_code)]
mod invite_qr;

/// Camera QR scanner (`src/qr_scan.rs`): pure-Rust `rqrr`
/// decoding of camera frames (RGBA -> grayscale -> invite text),
/// plus the PNG decode used by its round-trip tests. The scan
/// loop that owns the camera is [`wire_qr_scan`] below; this
/// module is only the frame-to-text step. Declared
/// unconditionally so its tests run on host; `decode_qr_png` is
/// test-only (no "scan from file" feature yet), so dead-code
/// warnings are allowed here as for `mod invite_qr` above.
#[allow(dead_code)]
mod qr_scan;

/// libc++ `__hash_memory` compatibility shim (`src/libcxx_hash_memory.rs`):
/// defines the one libc++ symbol the prebuilt Skia binary needs on
/// Android (`std::__ndk1::__hash_memory`, missing from NDK 27.2's
/// libc++) as CityHash64, exported from `libaether.so` itself. The
/// exported symbol is Android-gated inside the module; the hash
/// itself is platform-independent and unit-tested on host. Declared
/// unconditionally so those tests run, with dead-code warnings
/// allowed here as for `mod android` above.
#[allow(dead_code, unsafe_code)] // exported libc++ shim
mod libcxx_hash_memory;

/// Push notifications (`src/push.rs`): UnifiedPush distributor
/// registration + wake pings, FCM sender (SDK binding still
/// missing — see [`aether_push::FCM_GAP`]), the real
/// message-notification sender behind the notifications toggle,
/// and the incoming-call ringtone. Declared unconditionally so
/// its pure parts (distributor choice, wake throttle) are tested
/// on host; the JNI bridges are Android-gated inside the module.
#[allow(dead_code)]
#[allow(unsafe_code)] // JNI activity bridge
mod push;

/// Screen lock core (`src/app_lock.rs`): PIN verifier,
/// lockout, relock timeout policy.
mod app_lock;
/// Screen lock wiring (`src/app_lock_app.rs`): PIN pad,
/// settings card, biometric prompt, relock tick.
mod app_lock_app;
/// Battery-aware node policy (`src/battery_node.rs`): announce /
/// heartbeat / LAN-discovery cadence, dial concurrency,
/// peer-helping and bulk-transfer deferral as a pure function
/// of battery, charging, metered-ness and urgency. The announce
/// interval never exceeds half the DHT record TTL.
pub mod battery_node;
/// Calls tab + call history wiring (`src/calls_app.rs`):
/// Signal-style history, missed badge, call-back.
mod calls_app;
/// Contact-request + presence app wiring.
mod channel_app;
mod contact_presence;
/// Group-call app wiring (`src/group_call_app.rs`): manager,
/// invite fan-out frames, per-leg PeerConnection registry.
mod group_call_app;
/// Stories app wiring (`src/stories_app.rs`): 24-hour text
/// stories, viewer/composer, privacy + view receipts.
mod linked_devices_app;
/// Shared-media gallery (`src/media_gallery_app.rs`): Signal
/// "All media" per chat — Media / Files / Links tabs.
mod media_gallery_app;
/// Chat media viewer (`src/media_viewer_app.rs`): full-screen
/// photo/video, same in-app player as stories.
mod media_viewer_app;
/// Mesh VPN TUN fd loop (`src/mesh_vpn_app.rs`).
#[allow(unsafe_code)] // dup(2) of the service-owned TUN fd
mod mesh_vpn_app;
/// Registration lock core (`src/registration_lock.rs`):
/// Signal-style PIN + lock + reminders, serverless scope.
mod registration_lock;
/// Registration lock wiring (`src/registration_lock_app.rs`):
/// settings card, reminder overlay, restore gate helpers.
mod registration_lock_app;
/// Peer-relay + store-and-forward app wiring
/// (`src/relay_forward_app.rs`): frame dispatch, candidate
/// dial, consent, encounters, custody deposits.
mod relay_forward_app;
/// Read-receipt privacy (`src/read_receipts_app.rs`): Signal
/// toggle, reciprocity, receipts on open not on arrival.
mod read_receipts_app;
/// Rendezvous + signed-prekey lifecycle (`src/rendezvous_app.rs`).
mod rendezvous_app;
mod stories_app;
pub mod update;

slint::include_modules!();

/// Maximum text message size: 64 KiB.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// How long a DHT lookup triggered from the app (add-by-ID,
/// dial-by-ID, call-by-ID) may take before it reports "not found
/// right now". Shorter than the p2p crate's 20 s default: the
/// lookup runs while the user waits (a worker thread, never the
/// UI thread), and a cold DHT bootstrap can still be retried on
/// the next dial — the dial itself also resolves through iroh's
/// address lookup, so a record that propagates later still
/// connects.
const DHT_APP_LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a failed DHT lookup suppresses retries for the same
/// peer: the peer's record may simply not have propagated yet,
/// and re-asking on every send would stall the caller each time.
/// The dial itself is unaffected — it still resolves through
/// iroh's address lookup while connecting.
const DHT_LOOKUP_NEGATIVE_TTL: Duration = Duration::from_secs(60);
/// Maximum attached file size: 100 MiB.
pub const MAX_FILE_BYTES: u64 = 100 * 1024 * 1024;
/// File transfer chunk size: 64 KiB per frame.
pub const FILE_CHUNK_BYTES: usize = 64 * 1024;
/// Backup file format version.
pub const BACKUP_VERSION: u32 = 3;
/// Identity file format version.
const IDENTITY_FILE_VERSION: u32 = 2;
/// Retry budget for a pending reaction delivery or a pending
/// per-member group delivery: 6 attempts over ~25 minutes
/// (5 s, 15 s, 45 s, 2 min, 5 min, 15 min), then the row is
/// failed, never retried again, and surfaced honestly instead
/// of silently pretending the peer saw it.
const MAX_DELIVERY_ATTEMPTS: u32 = 6;
/// Backoff (millis) before attempt `n` (0-based) of a pending
/// reaction / group delivery.
const DELIVERY_BACKOFF_MILLIS: [u64; 6] = [5_000, 15_000, 45_000, 120_000, 300_000, 900_000];
/// How often the node task retries due pending reactions and
/// group deliveries (millis). The loop itself polls every ~50 ms;
/// this throttle keeps the retry scan cheap.
const RETRY_FLUSH_INTERVAL_MILLIS: u64 = 5_000;
/// How long a pending group delivery lives when its member never
/// gets a dialable address (millis): a day, then it is dropped.
/// Attempts only count dial failures; a member with no address
/// at all does not burn attempts, so without this cap the row
/// would live forever.
const PENDING_GROUP_DELIVERY_TTL_MILLIS: u64 = 24 * 60 * 60 * 1000;

/// Backoff (millis) before retry attempt `attempts` (0-based).
/// Past the table the last delay repeats, so a caller that keeps
/// retrying never spins.
#[must_use]
fn delivery_backoff_millis(attempts: u32) -> u64 {
    DELIVERY_BACKOFF_MILLIS
        .get(attempts as usize)
        .copied()
        .unwrap_or(*DELIVERY_BACKOFF_MILLIS.last().unwrap_or(&900_000))
}

/// Encode bytes as lowercase hex.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Decode lowercase (or uppercase) hex.
///
/// # Errors
///
/// Returns an error if the input is not valid hex.
pub fn hex_decode(text: &str) -> anyhow::Result<Vec<u8>> {
    let text = text.trim();
    if (text.len() & 1) != 0 {
        anyhow::bail!("hex string has odd length");
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let high = hex_nibble(bytes[index])?;
        let low = hex_nibble(bytes[index + 1])?;
        out.push((high << 4) | low);
        index += 2;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> anyhow::Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => anyhow::bail!("invalid hex character"),
    }
}

/// Current Unix time in milliseconds.
#[must_use]
pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Format Unix millis as `HH:MM` (UTC).
#[must_use]
pub fn format_time(millis: u64) -> String {
    let secs = millis / 1000;
    let hours = (secs / 3600) % 24;
    let minutes = (secs / 60) % 60;
    format!("{hours:02}:{minutes:02}")
}

/// UTC day number for Unix `millis` (days since 1970-01-01).
fn day_number(millis: u64) -> i64 {
    i64::try_from(millis / 86_400_000).unwrap_or(i64::MAX)
}

/// Civil (year, month, day) for a UTC day number — Howard
/// Hinnant's algorithm, no date crate needed.
fn civil_date(day_number: i64) -> (i64, u32, u32) {
    let z = day_number + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    // Both are provably in range (day 1..=31, month 1..=12);
    // the fallbacks are unreachable but keep clippy happy.
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Short month names for date-separator labels.
const MONTH_NAMES: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Date-separator label for a message, given the previous
/// message's UTC day (`None` for the first message). Empty when
/// the message falls on the same day as the previous one —
/// Slint shows the pill only for a non-empty label.
fn date_label_for(sent_millis: u64, prev_day: Option<i64>, now_millis: u64, bn: bool) -> String {
    let day = day_number(sent_millis);
    if prev_day == Some(day) {
        return String::new();
    }
    let today = day_number(now_millis);
    if day == today {
        return if bn { "আজ" } else { "Today" }.to_string();
    }
    if day == today - 1 {
        return if bn { "গতকাল" } else { "Yesterday" }.to_string();
    }
    let (year, month, d) = civil_date(day);
    format!("{} {} {}", d, MONTH_NAMES[(month - 1) as usize], year)
}

// ---------------------------------------------------------------------------
// Identity persistence
// ---------------------------------------------------------------------------

/// The persisted form of the local identity.
///
/// The full identity bytes (secrets included, as produced by
/// `Identity::to_bytes`) are stored encrypted on disk, so the
/// restored identity can sign and decapsulate exactly like the
/// original. The fingerprint is cached at construction so display
/// code never needs to parse secrets.
#[derive(Clone, Debug)]
pub struct PersistedIdentity {
    /// Full identity bytes (`Identity::to_bytes` format).
    identity_bytes: Vec<u8>,
    /// Fingerprint of the identity's public keys.
    fingerprint: String,
}

impl PersistedIdentity {
    /// Build from a freshly generated identity.
    #[must_use]
    pub fn from_identity(identity: &Identity) -> Self {
        Self {
            fingerprint: identity.fingerprint(),
            identity_bytes: identity.to_bytes(),
        }
    }

    /// Restore the full identity, with secrets intact.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored bytes are corrupt.
    pub fn identity(&self) -> anyhow::Result<Identity> {
        Identity::from_bytes(&self.identity_bytes)
            .map_err(|e| anyhow::anyhow!("stored identity is corrupt: {e}"))
    }

    /// Full identity bytes as hex (for backups).
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex_encode(&self.identity_bytes)
    }

    /// Build from hex-encoded full identity bytes (for backups).
    ///
    /// # Errors
    ///
    /// Returns an error if the hex or the identity bytes are invalid.
    pub fn from_hex(text: &str) -> anyhow::Result<Self> {
        let bytes = hex_decode(text)?;
        let identity = Identity::from_bytes(&bytes)
            .map_err(|e| anyhow::anyhow!("stored identity is corrupt: {e}"))?;
        Ok(Self::from_identity(&identity))
    }

    /// Fingerprint of the stored public keys.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    /// Safety number against a remote fingerprint.
    #[must_use]
    pub fn safety_number_against(&self, remote_fingerprint: &str) -> String {
        safety_number(&self.fingerprint, remote_fingerprint)
    }
}

/// On-disk identity file payload (hex-encoded full identity bytes,
/// versioned). Version 1 stored public keys only and is replaced
/// with a full identity on load.
#[derive(Serialize, Deserialize)]
struct IdentityFile {
    version: u32,
    identity: String,
}

fn identity_key(store_key: &[u8; 32]) -> [u8; 32] {
    derive_key(store_key, b"aether identity", b"aether identity key v1")
}

/// Save the identity, AEAD-encrypted with a key derived from the
/// store key, to `identity.bin` in the data directory.
///
/// # Errors
///
/// Returns an error if the file cannot be written.
pub fn save_identity(
    data_dir: &Path,
    store_key: &[u8; 32],
    identity: &PersistedIdentity,
) -> anyhow::Result<()> {
    let payload = IdentityFile {
        version: IDENTITY_FILE_VERSION,
        identity: hex_encode(&identity.identity_bytes),
    };
    let json = serde_json::to_vec(&payload)?;
    let key = identity_key(store_key);
    let ciphertext = encrypt(&key, &json, b"aether identity v1")
        .map_err(|e| anyhow::anyhow!("identity encryption failed: {e}"))?;
    std::fs::write(data_dir.join("identity.bin"), ciphertext)?;
    Ok(())
}

/// Load the identity from `identity.bin`, or `None` on first run.
/// A version-1 file (public keys only, no secrets) is treated as
/// absent: the caller creates a full identity and overwrites it,
/// because the secrets it never stored cannot be recovered.
///
/// # Errors
///
/// Returns an error if a present version-2 identity file cannot be
/// decrypted or parsed, or has an unsupported version.
pub fn load_identity(
    data_dir: &Path,
    store_key: &[u8; 32],
) -> anyhow::Result<Option<PersistedIdentity>> {
    let path = data_dir.join("identity.bin");
    if !path.exists() {
        return Ok(None);
    }
    let ciphertext = std::fs::read(&path)?;
    let key = identity_key(store_key);
    let json = decrypt(&key, &ciphertext, b"aether identity v1")
        .map_err(|e| anyhow::anyhow!("identity decryption failed: {e}"))?;
    let payload: IdentityFile = serde_json::from_slice(&json)?;
    if payload.version == 1 {
        warn!(
            "legacy public-only identity file found; replacing it with a full persisted identity"
        );
        return Ok(None);
    }
    if payload.version != IDENTITY_FILE_VERSION {
        anyhow::bail!("unsupported identity file version {}", payload.version);
    }
    let identity_bytes = hex_decode(&payload.identity)?;
    let identity = Identity::from_bytes(&identity_bytes)
        .map_err(|e| anyhow::anyhow!("stored identity is corrupt: {e}"))?;
    Ok(Some(PersistedIdentity::from_identity(&identity)))
}

// ---------------------------------------------------------------------------
// Data directory, passphrase, store key
// ---------------------------------------------------------------------------

/// Resolve the data directory: `$AETHER_DATA_DIR`, else the OS data
/// directory (`dirs::data_dir()/aether`), else `~/.aether`.
#[must_use]
pub fn resolve_data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("AETHER_DATA_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    if let Some(dir) = dirs::data_dir() {
        return dir.join("aether");
    }
    if let Some(home) = dirs::home_dir() {
        return home.join(".aether");
    }
    PathBuf::from(".aether-data")
}

/// Derive a 32-byte store key from a passphrase with Argon2id.
///
/// # Errors
///
/// Returns an error if the Argon2 parameters or hashing fail.
pub fn derive_store_key(passphrase: &str, salt: &[u8]) -> anyhow::Result<[u8; 32]> {
    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("argon2 parameters rejected: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut out)
        .map_err(|e| anyhow::anyhow!("argon2 hashing failed: {e}"))?;
    Ok(out)
}

/// Read a passphrase from stdin once (interactive runs only).
/// Returns `None` when stdin is not a terminal or the line is empty.
fn prompt_passphrase() -> anyhow::Result<Option<String>> {
    if !std::io::stdin().is_terminal() {
        return Ok(None);
    }
    eprint!("aether passphrase (leave empty to use a generated local key): ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let trimmed = line.trim().to_string();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed))
    }
}

/// Passphrase source: environment variable first, then one stdin prompt.
fn passphrase_source() -> anyhow::Result<Option<String>> {
    if let Ok(passphrase) = std::env::var("AETHER_PASSPHRASE") {
        if !passphrase.is_empty() {
            return Ok(Some(passphrase));
        }
    }
    prompt_passphrase()
}

/// Write bytes to a file readable only by the owner (0600 on Unix).
fn write_private_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)?;
        Ok(())
    }
}

/// The OS keychain entry holding the generated store key, if the
/// platform has a usable keychain.
///
/// This is the *primary* key backend: on Android it is the Android
/// Keystore (`SharedPreferences` encrypted under a Keystore key, via
/// `android-native-keyring-store`, initialised by android-activity
/// through `ndk-context` before `android_main` runs — see
/// [`android_keychain_entry`]); on desktop it is the `keyring` v1
/// entry (macOS Keychain / Windows Credential Manager / Linux
/// Secret Service). It returns `None` when the platform has no
/// usable keychain — notably on Android when the Keystore cannot
/// be reached, in which case the encrypted-file fallback below is
/// the guaranteed path.
///
/// Why `keyring_core::Entry` and not `keyring::Entry` on Android:
/// the `keyring` v1 API has no Android branch at all — its store
/// initialiser errors with "must be macOS, Windows, or a
/// non-iOS, non-Android *nix variant" on Android, so
/// `keyring::Entry::new` can never succeed there, and the app
/// silently fell back to `store-key.bin` on every Android launch.
/// The Android store is wired here through `keyring-core` (the
/// same `Entry` API the v1 wrapper wraps) plus the
/// `android-native-keyring-store` backend, exactly the
/// combination the keyring project documents for apps that need
/// to choose their store per platform.
fn keychain_entry() -> Option<keyring_core::Entry> {
    #[cfg(target_os = "android")]
    {
        return android_keychain_entry();
    }
    #[cfg(not(target_os = "android"))]
    {
        keyring::Entry::new("aether", "store-key")
            .ok()
            .map(|entry| entry.inner)
    }
}

/// The Android Keystore entry for the generated store key.
///
/// The store is created once (a named `keyring-core` store backed
/// by SharedPreferences + Android Keystore, default configuration)
/// and reused: creating it is the step that touches the Keystore,
/// and a second creation would re-read the same SharedPreferences
/// file. A `None` is cached too — when the Keystore is
/// unavailable the app must not retry the (failing) Keystore
/// setup on every key load; it falls back to the encrypted file
/// for the rest of the process instead.
///
/// The `ndk-context` the store needs is initialised by
/// android-activity's activity setup, before `android_main`
/// runs, so no Java-side initialisation is needed here.
#[cfg(target_os = "android")]
fn android_keychain_entry() -> Option<keyring_core::Entry> {
    // Stored as the trait object `Entry::new_in_store` takes:
    // `&Arc<Store>` does not coerce to `&Arc<dyn
    // CredentialStoreApi>` on its own, so the unsized coercion
    // happens here, once, when the store is created.
    static ANDROID_STORE: std::sync::OnceLock<
        Option<std::sync::Arc<keyring_core::CredentialStore>>,
    > = std::sync::OnceLock::new();
    let store = ANDROID_STORE.get_or_init(|| {
        match android_native_keyring_store::Store::new_with_configuration(
            &std::collections::HashMap::new(),
        ) {
            Ok(store) => {
                info!("Android Keystore initialised for the store key");
                Some(store as std::sync::Arc<keyring_core::CredentialStore>)
            }
            Err(error) => {
                warn!(
                    "Android Keystore unavailable ({error}); the store key falls back to the encrypted file"
                );
                None
            }
        }
    });
    let store = store.as_ref()?;
    keyring_core::Entry::new_in_store(store, "aether", "store-key").ok()
}

/// Load a previously generated random key from the OS keychain
/// through the given entry (see [`keychain_entry`]).
fn keychain_load_from(entry: &keyring_core::Entry) -> Option<[u8; 32]> {
    let hex = entry.get_password().ok()?;
    let bytes = hex_decode(&hex).ok()?;
    <[u8; 32]>::try_from(bytes).ok()
}

/// Store a generated random key in the OS keychain through the
/// given entry (see [`keychain_entry`]).
fn keychain_store_to(entry: &keyring_core::Entry, key: &[u8; 32]) -> bool {
    entry.set_password(&hex_encode(key)).is_ok()
}

/// Try to load a previously generated random key from the OS keychain.
fn keychain_load() -> Option<[u8; 32]> {
    keychain_entry().and_then(|entry| keychain_load_from(&entry))
}

/// Try to store a generated random key in the OS keychain.
fn keychain_store(key: &[u8; 32]) -> bool {
    keychain_entry().is_some_and(|entry| keychain_store_to(&entry, key))
}

/// Obtain the 32-byte store key.
///
/// Order: a passphrase-wrapped key (see [`wrap_store_key`]), the
/// OS keychain — the Android Keystore on Android, the platform
/// keychain on desktop — then a local 0600 key file (kept as the
/// guaranteed fallback when the keychain is absent, and migrated
/// into the keychain on load when the keychain becomes available),
/// a passphrase-derived key (Argon2id over a persisted salt,
/// legacy path), or — on first run with no passphrase available —
/// a fresh random key kept in the keychain, or in a 0600 file
/// with a clear warning when the keychain is absent.
///
/// # Errors
///
/// Returns an error when an existing passphrase-protected store
/// cannot be unlocked because no passphrase was supplied, or the
/// passphrase is wrong.
pub fn obtain_store_key(data_dir: &Path) -> anyhow::Result<[u8; 32]> {
    obtain_store_key_with(data_dir, None)
}

/// Same as [`obtain_store_key`], but the passphrase comes from the
/// caller — the unlock/settings UI on Android, where there is no
/// terminal for the stdin prompt — instead of the environment or
/// stdin. `None` means no passphrase was supplied, so a locked
/// store reports the locked error instead of prompting.
///
/// The passphrase is resolved lazily, only in the branches that
/// need one, so an existing key file or keychain key never triggers
/// a prompt.
///
/// # Errors
///
/// Returns an error when an existing passphrase-protected store
/// cannot be unlocked because no passphrase was supplied, or the
/// passphrase is wrong.
pub fn obtain_store_key_with(
    data_dir: &Path,
    explicit_passphrase: Option<&str>,
) -> anyhow::Result<[u8; 32]> {
    obtain_store_key_with_keychain(data_dir, explicit_passphrase, keychain_load, keychain_store)
}

/// [`obtain_store_key_with`] with the keychain access injected,
/// so tests can exercise the keychain-first ordering against a
/// working keychain (a `keyring-core` sample store) instead of
/// the host's real one. The production wrappers are
/// [`keychain_load`] / [`keychain_store`]; the ordering below is
/// the behaviour under test, not a test-only path.
fn obtain_store_key_with_keychain(
    data_dir: &Path,
    explicit_passphrase: Option<&str>,
    keychain_load: impl Fn() -> Option<[u8; 32]>,
    keychain_store: impl Fn(&[u8; 32]) -> bool,
) -> anyhow::Result<[u8; 32]> {
    let wrap_file = data_dir.join(STORE_KEY_WRAP_FILE);
    if wrap_file.exists() {
        let wrapped = std::fs::read(&wrap_file)?;
        let Some(passphrase) = resolve_passphrase(explicit_passphrase)? else {
            anyhow::bail!("store is locked: enter the passphrase to unlock it");
        };
        return unwrap_store_key(&wrapped, &passphrase);
    }
    // The keychain is the primary backend: a key stored there
    // (Android Keystore, platform keychain) wins over the file,
    // so a device that migrated keeps using the Keystore.
    if let Some(key) = keychain_load() {
        info!("store key loaded from the OS keychain");
        // Audit C5: once the keychain holds the key, a leftover raw
        // `store-key.bin` beside the encrypted DB defeats at-rest
        // encryption for anyone with a data-dir extraction. Remove
        // it on every launch where the keychain load succeeds.
        let _ = std::fs::remove_file(data_dir.join("store-key.bin"));
        return Ok(key);
    }
    let key_file = data_dir.join("store-key.bin");
    if key_file.exists() {
        let bytes = std::fs::read(&key_file)?;
        let key = <[u8; 32]>::try_from(bytes)
            .map_err(|_| anyhow::anyhow!("store-key.bin is not 32 bytes"))?;
        // Best-effort migration: the file was the only backend
        // before the Keystore was wired in, so copy the key into
        // the keychain when it becomes available. Audit C5: after
        // a successful migration the raw key file is deleted
        // immediately — leaving it beside the DB makes at-rest
        // encryption theatre. It only remains when no keychain
        // is available at all.
        if keychain_store(&key) {
            info!("store key migrated from the key file into the OS keychain");
            let _ = std::fs::remove_file(&key_file);
        }
        return Ok(key);
    }
    let salt_file = data_dir.join("key-salt.bin");
    if salt_file.exists() {
        let salt = std::fs::read(&salt_file)?;
        let Some(passphrase) = resolve_passphrase(explicit_passphrase)? else {
            anyhow::bail!(
                "store is locked: set AETHER_PASSPHRASE or run interactively to enter it"
            );
        };
        return derive_store_key(&passphrase, &salt);
    }
    // First run.
    if let Some(passphrase) = resolve_passphrase(explicit_passphrase)? {
        let mut salt = [0u8; 16];
        SysRng
            .try_fill_bytes(&mut salt)
            .expect("OS random source unavailable");
        std::fs::write(&salt_file, salt)?;
        info!("store key derived from passphrase with Argon2id");
        return derive_store_key(&passphrase, &salt);
    }
    let mut key = [0u8; 32];
    SysRng
        .try_fill_bytes(&mut key)
        .expect("OS random source unavailable");
    if keychain_store(&key) {
        info!("generated store key saved in the OS keychain");
    } else {
        write_private_file(&key_file, &key)?;
        warn!(
            "OS keychain unavailable: generated store key saved to {} with owner-only permissions. \
             This is a local-only fallback; anyone with read access to this file can open the store.",
            key_file.display()
        );
    }
    Ok(key)
}

/// Resolve the passphrase to use: the caller's explicit passphrase
/// (the unlock/settings UI) first, otherwise the environment
/// variable, otherwise one stdin prompt.
fn resolve_passphrase(explicit: Option<&str>) -> anyhow::Result<Option<String>> {
    if let Some(passphrase) = explicit.filter(|p| !p.is_empty()) {
        return Ok(Some(passphrase.to_string()));
    }
    passphrase_source()
}

/// Whether the store can only be opened with a passphrase: a
/// passphrase-wrapped key exists, or a legacy salt file exists with
/// no generated key (file or keychain) available. Used by `run_app` to
/// decide whether to show the unlock screen instead of failing at
/// startup.
fn store_needs_passphrase(data_dir: &Path) -> bool {
    if data_dir.join(STORE_KEY_WRAP_FILE).exists() {
        // A wrapped key is only created by an explicit "set
        // passphrase" action, and it shadows any generated key
        // material, so the passphrase is always required.
        return true;
    }
    let key_file = data_dir.join("store-key.bin");
    let salt_file = data_dir.join("key-salt.bin");
    salt_file.exists() && !key_file.exists() && keychain_load().is_none()
}

/// Whether the store is currently passphrase-protected (wrapped key
/// or legacy salt file), for the settings UI. Unlike
/// [`store_needs_passphrase`], this is also true when a generated
/// key still exists alongside the protection.
fn store_is_passphrase_protected(data_dir: &Path) -> bool {
    data_dir.join(STORE_KEY_WRAP_FILE).exists() || data_dir.join("key-salt.bin").exists()
}

/// Length of the salt in a store-key wrap file.
const STORE_KEY_SALT_LEN: usize = 16;
/// AAD for the store-key wrap AEAD.
const STORE_KEY_WRAP_AAD: &[u8] = b"aether store key wrap v1";
/// File holding the store key wrapped with a passphrase-derived key.
const STORE_KEY_WRAP_FILE: &str = "key-wrap.bin";

/// Wrap the store key with a passphrase-derived key (Argon2id over
/// a fresh salt) and write it to `key-wrap.bin` (via a temp file +
/// atomic rename, so a crash cannot leave a torn wrap behind).
/// The file layout is `salt (16 bytes) || AEAD(store key)`.
///
/// The wrapped key is the *same* store key the store and identity
/// are already encrypted with, so setting a passphrase never
/// re-encrypts any data and never changes the node endpoint id (the
/// node secret derives from the store key). The wrap file is as
/// essential as `identity.bin`: losing it and the generated-key
/// material loses the store, so it is covered by the encrypted
/// backup export like everything else in the data directory.
///
/// # Errors
///
/// Returns an error when the wrap cannot be written.
fn wrap_store_key(data_dir: &Path, store_key: &[u8; 32], passphrase: &str) -> anyhow::Result<()> {
    let mut salt = [0u8; STORE_KEY_SALT_LEN];
    SysRng
        .try_fill_bytes(&mut salt)
        .expect("OS random source unavailable");
    let kek = derive_store_key(passphrase, &salt)?;
    let ciphertext = encrypt(&kek, store_key, STORE_KEY_WRAP_AAD)
        .map_err(|e| anyhow::anyhow!("store key wrap failed: {e}"))?;
    let mut bytes = salt.to_vec();
    bytes.extend_from_slice(&ciphertext);
    let tmp = data_dir.join("key-wrap.bin.tmp");
    std::fs::write(&tmp, &bytes)?;
    std::fs::rename(&tmp, data_dir.join(STORE_KEY_WRAP_FILE))?;
    Ok(())
}

/// Unwrap the store key from a `key-wrap.bin` payload with a
/// passphrase.
///
/// # Errors
///
/// Returns an error when the file is malformed or the passphrase is
/// wrong (AEAD authentication fails).
fn unwrap_store_key(wrapped: &[u8], passphrase: &str) -> anyhow::Result<[u8; 32]> {
    if wrapped.len() <= STORE_KEY_SALT_LEN {
        anyhow::bail!("store key wrap is corrupt: too short");
    }
    let (salt, ciphertext) = wrapped.split_at(STORE_KEY_SALT_LEN);
    let kek = derive_store_key(passphrase, salt)?;
    let key = decrypt(&kek, ciphertext, STORE_KEY_WRAP_AAD).map_err(|_| {
        anyhow::anyhow!("wrong passphrase — the store is protected by a different passphrase")
    })?;
    <[u8; 32]>::try_from(key)
        .map_err(|_| anyhow::anyhow!("store key wrap is corrupt: wrong key length"))
}

/// Remove the generated store key from the OS keychain, if present.
/// Best effort: returns `false` when there was nothing to remove
/// or the removal failed, in which case the caller warns that the
/// passphrase may not be required on this device.
fn delete_keychain_store_key() -> bool {
    let Some(entry) = keychain_entry() else {
        return false;
    };
    match entry.delete_credential() {
        Ok(()) | Err(keyring_core::Error::NoEntry) => true,
        Err(_) => false,
    }
}

/// Set (or change) the passphrase protecting the store, from the
/// settings UI.
///
/// The store key itself never changes: the passphrase wraps it (see
/// [`wrap_store_key`]), so no message, identity or node key is
/// re-encrypted and the endpoint id — and the invite — stay the
/// same. When the store is already passphrase-protected, `current`
/// must be the existing passphrase; a wrong one returns an error
/// and nothing is changed, never a silent re-key. When the store
/// was created with a generated key, `current` is ignored.
///
/// After this returns, the generated-key material (file and
/// keychain entry) is removed, so the next launch asks for the
/// passphrase on the unlock screen.
///
/// # Errors
///
/// Returns an error when the new passphrase is too short, the
/// current passphrase is wrong, or the wrap cannot be written.
pub fn set_store_passphrase(
    state: &AppState,
    current: &str,
    new_passphrase: &str,
) -> anyhow::Result<()> {
    let new_passphrase = new_passphrase.trim();
    if new_passphrase.len() < 8 {
        anyhow::bail!("passphrase must be at least 8 characters");
    }
    let data_dir = &state.data_dir;
    let wrap_file = data_dir.join(STORE_KEY_WRAP_FILE);
    let salt_file = data_dir.join("key-salt.bin");
    let old_key = state.store_key;
    if wrap_file.exists() {
        let wrapped = std::fs::read(&wrap_file)?;
        let unwrapped = unwrap_store_key(&wrapped, current.trim())?;
        if unwrapped != old_key {
            anyhow::bail!("the stored passphrase does not match this identity");
        }
    } else if salt_file.exists() {
        let salt = std::fs::read(&salt_file)?;
        let derived = derive_store_key(current.trim(), &salt)?;
        if derived != old_key {
            anyhow::bail!("wrong passphrase — the identity is protected by a different passphrase");
        }
    }
    // Write the wrap first: if anything after it fails, the old key
    // material is still there and the store still opens.
    wrap_store_key(data_dir, &old_key, new_passphrase)?;
    let _ = std::fs::remove_file(data_dir.join("store-key.bin"));
    if !delete_keychain_store_key() {
        warn!(
            "could not remove the generated store key from the OS keychain; \
             the passphrase may not be required on this device"
        );
    }
    // The legacy salt file is redundant once the wrap exists (the
    // wrap carries its own salt); remove it best-effort.
    let _ = std::fs::remove_file(&salt_file);
    Ok(())
}

// ---------------------------------------------------------------------------
// Extra settings (fields the store record does not carry yet)
// ---------------------------------------------------------------------------

/// Settings kept in the encrypted store (app-state blob;
/// legacy `app-settings.json` is migrated and deleted):
/// notifications, the custom relay URL, the opt-in STUN toggle,
/// and the DHT discovery toggle (on by default). The other
/// settings live in the store `SettingsRecord`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
/// A settings struct is a bundle of independent toggles by
/// nature: four bools here is the honest shape, not a design
/// smell to split apart.
#[allow(clippy::struct_excessive_bools)]
pub struct ExtraSettings {
    /// Whether notifications are enabled.
    pub notifications: bool,
    /// Custom user-run relay URL (empty means none configured).
    pub relay_url: String,
    /// Whether the user opted into the public Google STUN server
    /// (`stun:stun.l.google.com:19302`) for calls. Off by default:
    /// with it off, calls gather host candidates only and contact
    /// no STUN server. `#[serde(default)]` so settings files
    /// saved before this toggle existed still parse (as off).
    #[serde(default)]
    pub use_stun: bool,
    /// Whether mainline DHT discovery is on
    /// (`NodeMode::WithDht`). On by default: with it on, the
    /// node publishes our direct IP addresses in a public signed
    /// pkarr record so peers can find us by endpoint id, and
    /// dialing by endpoint id resolves through the DHT — the
    /// trade-off is stated on the Settings page and in the
    /// first-run notice (see `dht_notice_pending`). With it off,
    /// the node binds local-only, publishes nothing anywhere, and
    /// contacts none of the DHT bootstrap nodes. The serde
    /// default makes a missing key parse as on; files saved
    /// before this toggle existed are additionally migrated by
    /// [`load_extra_settings`] (DHT on + notice pending), never
    /// silently left off.
    #[serde(default = "default_use_dht")]
    pub use_dht: bool,
    /// Whether the first-run DHT notice still needs showing (see
    /// [`DHT_NOTICE_TEXT`]). Set by the migration in
    /// [`load_extra_settings`] for settings saved before DHT
    /// discovery was on by default, and cleared when the user
    /// dismisses the notice in Settings. `#[serde(default)]` so
    /// older files parse (as no notice pending).
    #[serde(default)]
    pub dht_notice_pending: bool,
    /// UI language: "en" or "bn" (Settings → Appearance).
    /// Drives the Slint `S` string global and every
    /// Rust-generated UI string via [`tr`]. Serde-defaulted
    /// so older settings files parse as English.
    #[serde(default = "default_language")]
    pub language: String,
    /// Presence privacy: "everyone" | "contacts_only" |
    /// "hidden" (Signal reciprocity; see contact_presence).
    #[serde(default = "default_presence_privacy")]
    pub presence_privacy: String,
    /// Story privacy: "contacts" | "hidden" (Signal
    /// reciprocity; see stories_app).
    #[serde(default = "default_story_privacy")]
    pub story_privacy: String,
    /// Send view receipts when viewing others' stories
    /// (Signal default on; off = posters never learn).
    #[serde(default = "default_story_view_receipts")]
    pub story_view_receipts: bool,
    /// Volunteer as a peer relay for contacts stuck behind hard
    /// CGNAT (see relay_forward_app). Off by default; capped,
    /// contacts-only, revocable instantly.
    #[serde(default)]
    pub peer_relay_volunteer: bool,
    /// Carry sealed store-and-forward envelopes for nearby
    /// peers. Off by default; quota-capped, contents unreadable.
    #[serde(default)]
    pub custody_carry: bool,
    /// Use peer relay / custody deposit for our own queued mail
    /// when direct delivery fails. Off by default.
    #[serde(default)]
    pub use_peer_help: bool,
    /// When the last encrypted backup was exported (millis),
    /// 0 = never. Shown Signal-style under Backup & security.
    #[serde(default)]
    pub last_backup_at_millis: u64,
    /// Size of the last exported backup file in bytes.
    #[serde(default)]
    pub last_backup_bytes: u64,
    /// Accessibility font scale percent (Settings ->
    /// Appearance): 85 | 100 | 115 | 130. Multiplies every
    /// Slint font-size via `Theme.font-scale`.
    #[serde(default = "default_font_scale_percent")]
    pub font_scale_percent: u32,
    /// Accessibility reduced motion: zeroes animation
    /// durations and stills typing dots (`Theme` tokens).
    #[serde(default)]
    pub reduced_motion: bool,
    /// Signal-style username (`name.42`), empty = none set.
    /// A local claim only — no server registers it (see
    /// `aether_messaging::username` for the honest semantics).
    #[serde(default)]
    pub username: String,
    /// Username discovery privacy: "everyone" (DHT-published,
    /// a bare username resolves to us) | "contacts_only"
    /// (QR/link only, default) | "nobody".
    #[serde(default = "default_username_privacy")]
    pub username_privacy: String,
    /// Signal-style screen lock on/off. The PIN verifier lives
    /// separately in the encrypted store (`app_lock_pin`), never
    /// in settings/backup; enabling without a PIN is refused by
    /// the app-lock wiring. Off by default.
    #[serde(default)]
    pub app_lock_enabled: bool,
    /// Relock timeout seconds: 0 (immediate) | 60 | 300 |
    /// 900 | 1800 | 3600 (see `app_lock::LockTimeout`).
    #[serde(default = "default_app_lock_timeout_secs")]
    pub app_lock_timeout_secs: u64,
    /// Allow biometric / device-credential unlock (Android)
    /// in front of the PIN. On by default; only effective
    /// when the device can authenticate.
    #[serde(default = "default_app_lock_biometric")]
    pub app_lock_biometric: bool,
    /// Signal-style screen security: block screenshots and
    /// screen recording with Android `FLAG_SECURE` (also
    /// blanks the recents thumbnail). Off by default, like
    /// Signal; Android-only, desktop ignores it.
    #[serde(default)]
    pub screenshot_block: bool,
    /// Signal-style incognito keyboard: ask the Android
    /// keyboard not to learn from typed text
    /// (`IME_FLAG_NO_PERSONALIZED_LEARNING`, see
    /// `org.aether.IncognitoInputView`). Off by default, like
    /// Signal; Android-only, desktop ignores it. Keyboards
    /// that ignore the flag keep learning — the Settings
    /// note says so.
    #[serde(default)]
    pub incognito_keyboard: bool,
}

fn default_username_privacy() -> String {
    "contacts_only".to_string()
}

fn default_app_lock_timeout_secs() -> u64 {
    60
}

fn default_app_lock_biometric() -> bool {
    true
}

fn default_font_scale_percent() -> u32 {
    100
}

/// Snap a UI font-scale float to the stored percent bucket;
/// anything unexpected falls back to 100 (never a wild scale
/// that breaks the 360px layout).
fn font_scale_percent_of(scale: f32) -> u32 {
    match scale {
        s if (s - 0.85).abs() < 0.01 => 85,
        s if (s - 1.15).abs() < 0.01 => 115,
        s if (s - 1.3).abs() < 0.01 => 130,
        _ => 100,
    }
}

fn default_presence_privacy() -> String {
    "contacts_only".to_string()
}

fn default_story_privacy() -> String {
    "contacts".to_string()
}

fn default_story_view_receipts() -> bool {
    true
}

/// Default UI language (English; Bengali is one tap away in
/// Settings → Appearance and persists immediately).
fn default_language() -> String {
    "en".to_string()
}

/// True when the UI language is Bengali.
fn is_bn(state: &AppState) -> bool {
    let bn = state
        .extra_settings
        .lock()
        .is_ok_and(|guard| guard.language == "bn");
    UI_BN.store(bn, Ordering::Relaxed);
    bn
}

/// Process-wide mirror of the UI language for status/error
/// strings generated without an `AppState` handle (anyhow
/// messages, DHT/mDNS status text, busy lines). Kept in sync
/// by [`is_bn`], which every refresh path calls; the language
/// callback repaints after flipping it.
static UI_BN: AtomicBool = AtomicBool::new(false);

/// Weak handle to the live window, registered by `init_app`, so
/// notification actions (Reply / Mark as read / tap-to-open,
/// which arrive on Java binder threads with no UI handle) can
/// repaint the chat list. `None` before init / after the window
/// is gone — actions still apply to the store, only the repaint
/// is skipped.
static APP_WEAK: Mutex<Option<Weak<AppWindow>>> = Mutex::new(None);

/// Repaint chats + messages from any thread (notification
/// actions). No-op when no window is live.
pub(crate) fn refresh_ui_from_notification(state: &Arc<AppState>) {
    let weak = APP_WEAK.lock().ok().and_then(|guard| guard.clone());
    let Some(weak) = weak else { return };
    let state = state.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            refresh_chats(&app, &state);
            refresh_messages(&app, &state);
        }
    });
}

/// Mark one conversation read from a notification action: clear
/// the unread badge and cancel its notification. Marking read
/// is a read, so `clear_unread` also sends the read receipts
/// (when the Signal-style toggle is on).
pub(crate) fn mark_conversation_read(state: &Arc<AppState>, conversation_id: Uuid) {
    clear_unread(state, conversation_id);
    state.push.cancel_notification(conversation_id);
    refresh_ui_from_notification(state);
}

/// Open one conversation from a notification tap: make it the
/// current chat, clear unread, cancel its notification, and
/// switch the UI to it. Unknown conversation ids are ignored
/// (a stale notification after the chat was deleted).
pub(crate) fn open_conversation_from_notification(state: &Arc<AppState>, conversation_id: Uuid) {
    let Some(record) = conversation_record(state, conversation_id) else {
        return;
    };
    if let Ok(mut current) = state.current_conversation.lock() {
        *current = Some(conversation_id);
    }
    clear_unread(state, conversation_id);
    state.push.cancel_notification(conversation_id);
    let weak = APP_WEAK.lock().ok().and_then(|guard| guard.clone());
    let Some(weak) = weak else { return };
    let state = state.clone();
    let title = record.title;
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            app.set_current_chat(SharedString::from(title));
            app.set_current_page(SharedString::from("chats"));
            refresh_chats(&app, &state);
            refresh_messages(&app, &state);
        }
    });
}

/// Pick the UI string for the current language. Every
/// Rust-generated string that reaches the Slint UI goes
/// through here (or the `S` global in strings.slint) so BN
/// mode never leaks English on the main surfaces.
fn tr<'a>(state: &AppState, en: &'a str, bn: &'a str) -> &'a str {
    if is_bn(state) { bn } else { en }
}

/// Localise a Rust-generated status / typing / error / role
/// string for display. English mode returns the input
/// unchanged; BN mode maps every known user-facing string
/// (exact, then prefix/suffix patterns with dynamic detail
/// kept verbatim, then known fragments inside composite
/// status lines). Unknown text (peer names, file names,
/// diagnostics detail) passes through untouched rather than
/// being mangled. All status/error/busy setters route
/// through here, so no call site can leak English in BN mode.
fn localise_ui_text(message: &str) -> String {
    if !UI_BN.load(Ordering::Relaxed) {
        return message.to_string();
    }
    let exact = match message {
        "Sending…" => Some("পাঠানো হচ্ছে…"),
        "Starting…" => Some("শুরু হচ্ছে…"),
        "Picking sticker pack…" => Some("স্টিকার প্যাক বাছা হচ্ছে…"),
        "Picking file…" => Some("ফাইল বাছা হচ্ছে…"),
        "Setting up call…" => Some("কল সেট আপ হচ্ছে…"),
        "Answering call…" => Some("কলের উত্তর দেওয়া হচ্ছে…"),
        "Setting passphrase…" => Some("পাসফ্রেজ সেট হচ্ছে…"),
        "Exporting backup…" => Some("ব্যাকআপ রপ্তানি হচ্ছে…"),
        "Importing backup…" => Some("ব্যাকআপ আমদানি হচ্ছে…"),
        "Finishing voice note…" => Some("ভয়েস নোট শেষ হচ্ছে…"),
        "Finishing video note…" => Some("ভিডিও নোট শেষ হচ্ছে…"),
        "Recording… 0:00 / 10:00" => Some("রেকর্ড হচ্ছে… 0:00 / 10:00"),
        "Recording video note… 0:00 / 1:00" => Some("ভিডিও নোট রেকর্ড হচ্ছে… 0:00 / 1:00"),
        "Recording voice note — tap Voice again to stop & send" => {
            Some("ভয়েস নোট রেকর্ড হচ্ছে — থামাতে ও পাঠাতে আবার Voice ট্যাপ করুন")
        }
        "Recording video note — tap Note again to stop & send" => {
            Some("ভিডিও নোট রেকর্ড হচ্ছে — থামাতে ও পাঠাতে আবার Note ট্যাপ করুন")
        }
        "Searching the DHT…" => Some("DHT-তে খোঁজা হচ্ছে…"),
        "Getting GPS fix…" => Some("GPS অবস্থান নেওয়া হচ্ছে…"),
        "Replying…" => Some("উত্তর দেওয়া হচ্ছে…"),
        "invalid group id" => Some("অবৈধ গ্রুপ আইডি"),
        "invalid channel id" => Some("অবৈধ চ্যানেল আইডি"),
        "Passphrase set. It will be asked for on the next launch; your address and invite stay the same." => {
            Some("পাসফ্রেজ সেট হয়েছে। পরের launch-এ চাওয়া হবে; আপনার ঠিকানা ও invite একই থাকবে।")
        }
        "invalid message id for reaction" => Some("রিঅ্যাকশনের জন্য অবৈধ মেসেজ আইডি"),
        "invalid message id for reply" => Some("উত্তরের জন্য অবৈধ মেসেজ আইডি"),
        "invalid message id for edit" => Some("সম্পাদনার জন্য অবৈধ মেসেজ আইডি"),
        "invalid message id for delete" => Some("মুছে ফেলার জন্য অবৈধ মেসেজ আইডি"),
        "invalid message id for forward" => Some("ফরোয়ার্ডের জন্য অবৈধ মেসেজ আইডি"),
        "invalid message id for pin" => Some("পিনের জন্য অবৈধ মেসেজ আইডি"),
        "unknown message" => Some("অজানা মেসেজ"),
        "only your own messages can be edited" => Some("শুধু নিজের মেসেজ সম্পাদনা করা যায়"),
        "only text messages can be edited" => Some("শুধু টেক্সট মেসেজ সম্পাদনা করা যায়"),
        "only your own messages can be deleted" => Some("শুধু নিজের মেসেজ মুছে ফেলা যায়"),
        "this message was already deleted" => Some("এই মেসেজ ইতিমধ্যে মুছে ফেলা হয়েছে"),
        "no conversation open" => Some("কোনো চ্যাট খোলা নেই"),
        "select a chat first" => Some("আগে একটি চ্যাট বাছুন"),
        "select a chat first, then send a message" => Some("আগে একটি চ্যাট বাছুন, তারপর মেসেজ পাঠান"),
        "select a chat first, then record a voice note" => {
            Some("আগে একটি চ্যাট বাছুন, তারপর ভয়েস নোট রেকর্ড করুন")
        }
        "select a chat first, then record a video note" => {
            Some("আগে একটি চ্যাট বাছুন, তারপর ভিডিও নোট রেকর্ড করুন")
        }
        "select a chat first to verify its safety number" => {
            Some("সেফটি নম্বর যাচাই করতে আগে একটি চ্যাট বাছুন")
        }
        "invalid poll id" => Some("অবৈধ পোল আইডি"),
        "invalid poll option" => Some("অবৈধ পোল অপশন"),
        "unknown chat to forward to" => Some("ফরোয়ার্ডের জন্য অজানা চ্যাট"),
        "unknown chat to move" => Some("সরানোর জন্য অজানা চ্যাট"),
        "folder name must not be empty" => Some("ফোল্ডারের নাম খালি রাখা যাবে না"),
        "folder name must not contain control characters" => {
            Some("ফোল্ডারের নামে নিয়ন্ত্রণ অক্ষর থাকতে পারবে না")
        }
        "unknown chat to archive" => Some("আর্কাইভের জন্য অজানা চ্যাট"),
        "type a message first, then schedule it" => Some("আগে মেসেজ লিখুন, তারপর সময় নির্ধারণ করুন"),
        "enter a latitude, e.g. 23.8103" => Some("অক্ষাংশ দিন, যেমন 23.8103"),
        "enter a longitude, e.g. 90.4125" => Some("দ্রাঘিমাংশ দিন, যেমন 90.4125"),
        "could not encode live location" => Some("লাইভ লোকেশন এনকোড করা যায়নি"),
        "invalid share id" => Some("অবৈধ শেয়ার আইডি"),
        "unknown GIF" => Some("অজানা GIF"),
        "no microphone available for recording" => Some("রেকর্ডিংয়ের জন্য মাইক্রোফোন পাওয়া যাচ্ছে না"),
        "voice note was empty — nothing sent" => Some("ভয়েস নোট খালি ছিল — কিছু পাঠানো হয়নি"),
        "voice note not found" => Some("ভয়েস নোট পাওয়া যায়নি"),
        "voice note has no audio attached" => Some("ভয়েস নোটে অডিও নেই"),
        "voice note audio is missing from the store" => Some("স্টোরে ভয়েস নোটের অডিও নেই"),
        "voice note audio is not saved on this device yet" => {
            Some("ভয়েস নোটের অডিও এখনো এই ডিভাইসে সংরক্ষিত নয়")
        }
        "video note not found" => Some("ভিডিও নোট পাওয়া যায়নি"),
        "video note has no video attached" => Some("ভিডিও নোটে ভিডিও নেই"),
        "video note is missing from the store" => Some("স্টোরে ভিডিও নোট নেই"),
        "video note is not saved on this device yet" => Some("ভিডিও নোট এখনো এই ডিভাইসে সংরক্ষিত নয়"),
        "no incoming call to accept" => Some("উত্তর দেওয়ার মতো আসা কল নেই"),
        "That call expired before you answered — it is in your call history as missed." => {
            Some("উত্তর দেওয়ার আগেই কলটির সময় শেষ হয়ে গেছে — কল হিস্ট্রিতে এটি মিসড হিসেবে আছে।")
        }
        "That group call invite expired — it is in your call history as missed." => {
            Some("গ্রুপ কলের আমন্ত্রণটির সময় শেষ হয়ে গেছে — কল হিস্ট্রিতে এটি মিসড হিসেবে আছে।")
        }
        "no incoming call to decline" => Some("প্রত্যাখ্যানের মতো আসা কল নেই"),
        "Call media is not running — try calling again." => {
            Some("কল মিডিয়া চলছে না — আবার কল করার চেষ্টা করুন।")
        }
        "Couldn't switch the speaker — the call keeps its current audio route." => {
            Some("স্পিকার বদলানো যায়নি — কল বর্তমান অডিও রুটেই থাকবে।")
        }
        "enter a backup passphrase first" => Some("আগে ব্যাকআপ পাসফ্রেজ দিন"),
        "enter the backup passphrase first" => Some("ব্যাকআপ পাসফ্রেজ দিন"),
        "no invite text to copy yet" => Some("কপি করার মতো invite এখনো নেই"),
        "Backup exported." => Some("ব্যাকআপ রপ্তানি হয়েছে।"),
        "backup passphrase must be at least 8 characters" => {
            Some("ব্যাকআপ পাসফ্রেজ কমপক্ষে ৮ অক্ষরের হতে হবে")
        }
        "backup passphrases do not match" => Some("ব্যাকআপ পাসফ্রেজ দুটি মিলছে না"),
        "Verifying backup…" => Some("ব্যাকআপ যাচাই হচ্ছে…"),
        "Checking backup…" => Some("ব্যাকআপ পরীক্ষা হচ্ছে…"),
        "Restoring backup…" => Some("ব্যাকআপ ফিরিয়ে আনা হচ্ছে…"),
        "no backup is waiting to be restored" => Some("ফিরিয়ে আনার অপেক্ষায় কোনো ব্যাকআপ নেই"),
        "registration lock is on for this identity — enter the registration PIN to restore" => {
            Some("এই পরিচয়ে রেজিস্ট্রেশন লক চালু আছে — ফিরিয়ে আনতে রেজিস্ট্রেশন PIN দিন")
        }
        "wrong registration PIN — restore not applied" => {
            Some("রেজিস্ট্রেশন PIN ভুল — ফিরিয়ে আনা হয়নি")
        }
        "Restore cancelled." => Some("ফিরিয়ে আনা বাতিল হয়েছে।"),
        "Backup verified." => Some("ব্যাকআপ যাচাই হয়েছে।"),
        "Invite copied to clipboard." => Some("Invite ক্লিপবোর্ডে কপি হয়েছে।"),
        "Safety number copied to clipboard." => Some("সেফটি নম্বর ক্লিপবোর্ডে কপি হয়েছে।"),
        "Scanned safety number matches — this contact is verified." => {
            Some("স্ক্যান করা সেফটি নম্বর মিলেছে — এই যোগাযোগ যাচাইকৃত।")
        }
        "Scanned safety number does NOT match this contact — do not trust this chat until you compare again out of band." => {
            Some(
                "স্ক্যান করা সেফটি নম্বর এই যোগাযোগের সঙ্গে মেলেনি — আবার অন্য মাধ্যমে না মেলানো পর্যন্ত এই চ্যাটে বিশ্বাস করবেন না।",
            )
        }
        "Username saved. Share your link or QR so people can find you." => {
            Some("ব্যবহারকারীর নাম সংরক্ষিত। লিংক বা QR শেয়ার করুন যাতে সবাই আপনাকে খুঁজে পায়।")
        }
        "Username deleted. Old links still work as plain invites." => {
            Some("ব্যবহারকারীর নাম মুছে ফেলা হয়েছে। পুরনো লিংক সাধারণ invite হিসেবে কাজ করবে।")
        }
        "Username privacy updated." => Some("ব্যবহারকারীর নামের গোপনীয়তা হালনাগাদ হয়েছে।"),
        "Username link copied to clipboard." => Some("ব্যবহারকারীর নামের লিংক ক্লিপবোর্ডে কপি হয়েছে।"),
        "Set a username first, then copy your link." => {
            Some("আগে ব্যবহারকারীর নাম সেট করুন, তারপর লিংক কপি করুন।")
        }
        "Could not save the username — try again." => {
            Some("ব্যবহারকারীর নাম সংরক্ষণ করা যায়নি — আবার চেষ্টা করুন।")
        }
        "Username must be at least 3 characters." => Some("ব্যবহারকারীর নাম কমপক্ষে ৩ অক্ষরের হতে হবে।"),
        "Username must be at most 32 characters." => Some("ব্যবহারকারীর নাম সর্বোচ্চ ৩২ অক্ষরের হতে পারে।"),
        "Username can only use lowercase letters, numbers and underscores." => {
            Some("ব্যবহারকারীর নামে শুধু ছোট হাতের অক্ষর, সংখ্যা আর আন্ডারস্কোর চলবে।")
        }
        "Username must start with a letter or underscore." => {
            Some("ব্যবহারকারীর নাম অক্ষর বা আন্ডারস্কোর দিয়ে শুরু হতে হবে।")
        }
        "Username needs a discriminator like .42 (at least two digits)." => {
            Some("ব্যবহারকারীর নামে .42-এর মতো নম্বর লাগবে (কমপক্ষে দুই অঙ্ক)।")
        }
        "That is not a valid username or username link." => Some("এটা বৈধ ব্যবহারকারীর নাম বা লিংক নয়।"),
        "DHT discovery is off, so a username alone cannot be looked up — ask them for their username link or QR code, or turn DHT discovery on in Settings." => {
            Some(
                "DHT আবিষ্কার বন্ধ, তাই শুধু ব্যবহারকারীর নাম দিয়ে খোঁজা যাবে না — তাদের লিংক বা QR চান, অথবা Settings-এ DHT আবিষ্কার চালু করুন।",
            )
        }
        "Push endpoint copied to clipboard." => Some("Push endpoint ক্লিপবোর্ডে কপি হয়েছে।"),
        "Copy didn't work — share the QR code below instead." => {
            Some("কপি কাজ করেনি — বদলে নিচের QR কোড শেয়ার করুন।")
        }
        "Copy didn't work — select the invite text in the My QR panel and copy it manually." => {
            Some("কপি কাজ করেনি — My QR প্যানেলে invite টেক্সট বেছে নিজে কপি করুন।")
        }
        "Copy didn't work — select the endpoint text above and copy it manually." => {
            Some("কপি কাজ করেনি — উপরের endpoint টেক্সট বেছে নিজে কপি করুন।")
        }
        "no safety number to verify yet — exchange fingerprints with this peer first" => {
            Some("যাচাইয়ের সেফটি নম্বর এখনো নেই — আগে এই পিয়ারের সঙ্গে fingerprint বিনিময় করুন")
        }
        "could not save the verified flag — the contact could not be saved" => {
            Some("যাচাই চিহ্ন সংরক্ষণ করা যায়নি — কন্ট্যাক্ট সংরক্ষণ করা যায়নি")
        }
        "Stories are not available yet." => Some("স্টোরি এখনো উপলব্ধ নয়।"),
        "Settings saved. Relay and DHT changes apply after a restart." => {
            Some("সেটিংস সংরক্ষিত। Relay ও DHT পরিবর্তন restart-এর পর কার্যকর হবে।")
        }
        "Theme changed, but it could not be saved — it will reset on restart." => {
            Some("থিম বদলেছে, কিন্তু সংরক্ষণ করা যায়নি — restart-এ আগের মতো হয়ে যাবে।")
        }
        "Locked — enter your passphrase to unlock." => Some("লক করা — খুলতে পাসফ্রেজ দিন।"),
        "Add a peer to compare safety numbers out of band." => {
            Some("আলাদাভাবে সেফটি নম্বর মেলাতে পিয়ার যোগ করুন।")
        }
        "enter a group name" => Some("গ্রুপের নাম দিন"),
        "pick at least one contact for the group" => Some("গ্রুপের জন্য অন্তত একজন কন্ট্যাক্ট বাছুন"),
        "enter a channel name" => Some("চ্যানেলের নাম দিন"),
        "pick at least one contact for the channel" => Some("চ্যানেলের জন্য অন্তত একজন কন্ট্যাক্ট বাছুন"),
        "enter a name first" => Some("আগে নাম দিন"),
        "no such contact" => Some("এমন কন্ট্যাক্ট নেই"),
        "add a contact first, then send a message" => Some("আগে কন্ট্যাক্ট যোগ করুন, তারপর মেসেজ পাঠান"),
        "add a contact first, then send media" => Some("আগে কন্ট্যাক্ট যোগ করুন, তারপর মিডিয়া পাঠান"),
        "no peer for this conversation" => Some("এই চ্যাটের জন্য পিয়ার নেই"),
        "media messages in groups are not wired yet — send text, or share media in a 1:1 chat" => {
            Some("গ্রুপে মিডিয়া মেসেজ এখনো চালু নয় — টেক্সট পাঠান, অথবা 1:1 চ্যাটে মিডিয়া শেয়ার করুন")
        }
        "peer is not reachable right now" => Some("পিয়ারের কাছে এখন পৌঁছানো যাচ্ছে না"),
        "P2P node task is not running" => Some("P2P নোড চলছে না"),
        "P2P node task stopped while sending" => Some("পাঠানোর সময় P2P নোড থেমে গেছে"),
        "P2P send timed out after 10s — the message stays Queued and the queue flush retries it" => {
            Some("10 সেকেন্ডে P2P পাঠানো শেষ হয়নি — মেসেজ Queued থাকবে, queue আবার চেষ্টা করবে")
        }
        "relay URL must not contain spaces" => Some("relay URL-এ ফাঁকা জায়গা থাকতে পারবে না"),
        "relay URL must start with https:// or http://" => {
            Some("relay URL https:// বা http:// দিয়ে শুরু হতে হবে")
        }
        "relay URL has no host (expected https://relay.example.com)" => {
            Some("relay URL-এ host নেই (যেমন https://relay.example.com)")
        }
        "The custom relay failed at startup — running without a relay.              Check the URL and restart to retry it." => {
            Some("Custom relay শুরুতে ব্যর্থ — relay ছাড়াই চলছে। URL যাচাই করে restart করুন।")
        }
        "This relay URL is saved but the relay is off, so it will be ignored              until you turn the relay on." => {
            Some("এই relay URL সংরক্ষিত, কিন্তু relay বন্ধ — চালু না করা পর্যন্ত এটি উপেক্ষিত হবে।")
        }
        "open Android files through the file provider, not a raw path" => {
            Some("Android ফাইল file provider দিয়ে খুলুন, raw path দিয়ে নয়")
        }
        "restart the app from the launcher to use the restored identity" => {
            Some("ফিরিয়ে আনা identity ব্যবহার করতে launcher থেকে অ্যাপ restart করুন")
        }
        "not a aether voice-note file" => Some("এটি aether ভয়েস-নোট ফাইল নয়"),
        "voice-note frame header is truncated" => Some("ভয়েস-নোট frame header অসম্পূর্ণ"),
        "voice-note frame is truncated" => Some("ভয়েস-নোট frame অসম্পূর্ণ"),
        "not a WAV file" => Some("WAV ফাইল নয়"),
        "WAV chunk is truncated" => Some("WAV chunk অসম্পূর্ণ"),
        "WAV fmt chunk is too short" => Some("WAV fmt chunk খুব ছোট"),
        "WAV file has no audio format" => Some("WAV ফাইলে অডিও format নেই"),
        "WAV file has no audio data" => Some("WAV ফাইলে অডিও ডেটা নেই"),
        "sticker pack file is not UTF-8 text" => Some("স্টিকার প্যাক ফাইল UTF-8 টেক্সট নয়"),
        "the bundled aether classic pack cannot be uninstalled" => {
            Some("সঙ্গে থাকা aether classic প্যাক uninstall করা যায় না")
        }
        "sticker pack store is unavailable" => Some("স্টিকার প্যাক স্টোর পাওয়া যাচ্ছে না"),
        "sticker image is not on this device yet — ask the sender to send it first" => {
            Some("স্টিকার ছবি এখনো এই ডিভাইসে নেই — প্রেরককে আগে পাঠাতে বলুন")
        }
        "sharing is only available on Android" => Some("শেয়ার শুধু Android-এ পাওয়া যায়"),
        "export is only available on Android" => Some("রপ্তানি শুধু Android-এ পাওয়া যায়"),
        "message not found" => Some("মেসেজ পাওয়া যায়নি"),
        "this message has no file attached" => Some("এই মেসেজে ফাইল নেই"),
        "file record is missing from the store" => Some("স্টোরে ফাইলের রেকর্ড নেই"),
        "file is not saved on this device yet" => Some("ফাইল এখনো এই ডিভাইসে সংরক্ষিত নয়"),
        "no audio output device for playback" => Some("চালানোর জন্য অডিও output ডিভাইস নেই"),
        "this audio format can't be played in-app on this device yet — only recorded voice notes and WAV files play here" => {
            Some(
                "এই অডিও format এই ডিভাইসে অ্যাপের ভিতরে এখনো চলবে না — শুধু রেকর্ড করা ভয়েস নোট ও WAV ফাইল চলে",
            )
        }
        "passphrase must be at least 8 characters" => Some("পাসফ্রেজ অন্তত 8 অক্ষরের হতে হবে"),
        "wrong passphrase — the store is protected by a different passphrase" => {
            Some("ভুল পাসফ্রেজ — স্টোর অন্য পাসফ্রেজ দিয়ে সুরক্ষিত")
        }
        "wrong passphrase — the identity is protected by a different passphrase" => {
            Some("ভুল পাসফ্রেজ — identity অন্য পাসফ্রেজ দিয়ে সুরক্ষিত")
        }
        "the stored passphrase does not match this identity" => {
            Some("সংরক্ষিত পাসফ্রেজ এই identity-র সঙ্গে মেলে না")
        }
        "store is locked: enter the passphrase to unlock it" => Some("স্টোর লক করা: খুলতে পাসফ্রেজ দিন"),
        "backup file is too short to be valid" => Some("ব্যাকআপ ফাইল বৈধ হওয়ার মতো বড় নয়"),
        "backup decryption failed: wrong passphrase or corrupt file" => {
            Some("ব্যাকআপ খোলা যায়নি: ভুল পাসফ্রেজ বা নষ্ট ফাইল")
        }
        "Video quality must be 720p, 1080p, 4k or 4k60." => {
            Some("ভিডিও মান 720p, 1080p, 4k বা 4k60 হতে হবে।")
        }
        "not a valid endpoint ID — paste the 64-hex-character ID" => {
            Some("বৈধ endpoint ID নয় — 64-hex অক্ষরের ID paste করুন")
        }
        "DHT discovery is off — turn it on in Settings first" => {
            Some("DHT আবিষ্কার বন্ধ — আগে Settings থেকে চালু করুন")
        }
        "No peer with that ID on the DHT" => Some("ওই ID-র পিয়ার DHT-তে নেই"),
        "Online — direct P2P, no server" => Some("অনলাইন — সরাসরি P2P, সার্ভার নেই"),
        "Online — direct P2P via opt-in relay" => Some("অনলাইন — opt-in relay দিয়ে সরাসরি P2P"),
        "Offline — P2P bind failed, messages will queue" => {
            Some("অফলাইন — P2P bind ব্যর্থ, মেসেজ queue-তে থাকবে")
        }
        "Custom relay failed — running without a relay; check the URL" => {
            Some("Custom relay ব্যর্থ — relay ছাড়াই চলছে; URL যাচাই করুন")
        }
        "DHT: off" => Some("DHT: বন্ধ"),
        "DHT: starting" => Some("DHT: শুরু হচ্ছে"),
        "DHT: working" => Some("DHT: চলছে"),
        "LAN discovery is starting…" => Some("LAN আবিষ্কার শুরু হচ্ছে…"),
        "LAN discovery is unavailable on this device — add peers with an invite instead." => {
            Some("এই ডিভাইসে LAN আবিষ্কার পাওয়া যাচ্ছে না — বদলে invite দিয়ে পিয়ার যোগ করুন।")
        }
        "Searching the LAN… the Wi-Fi multicast lock is not held, so nearby peers may not appear — add peers with an invite instead." => {
            Some(
                "LAN-এ খোঁজা হচ্ছে… Wi-Fi multicast lock ধরা নেই, কাছের পিয়ার নাও দেখাতে পারে — বদলে invite দিয়ে পিয়ার যোগ করুন।",
            )
        }
        "LAN discovery is down — the mDNS daemon stopped; add peers with an invite instead." => {
            Some("LAN আবিষ্কার বন্ধ — mDNS daemon থেমেছে; বদলে invite দিয়ে পিয়ার যোগ করুন।")
        }
        "No safety number — peer did not share a fingerprint" => {
            Some("সেফটি নম্বর নেই — পিয়ার fingerprint শেয়ার করেনি")
        }
        "No safety number yet — no fingerprint exchanged" => {
            Some("সেফটি নম্বর এখনো নেই — fingerprint বিনিময় হয়নি")
        }
        "Group key shared with members — messages are encrypted under the group key." => {
            Some("গ্রুপ key সদস্যদের সঙ্গে শেয়ার করা — মেসেজ গ্রুপ key দিয়ে এনক্রিপ্ট করা।")
        }
        "Direct P2P · direct address known" => Some("সরাসরি P2P · সরাসরি ঠিকানা জানা"),
        "Via relay" => Some("Relay দিয়ে"),
        "Direct P2P · no relay" => Some("সরাসরি P2P · relay নেই"),
        "This device · your identity — no server, no account" => {
            Some("এই ডিভাইস · আপনার identity — সার্ভার নেই, অ্যাকাউন্ট নেই")
        }
        "Connected — you can message now." => Some("সংযুক্ত — এখন মেসেজ করতে পারবেন।"),
        "Blocked — incoming messages from this peer will be dropped." => {
            Some("ব্লক করা — এই পিয়ারের আসা মেসেজ ফেলে দেওয়া হবে।")
        }
        "Unblocked — messages from this peer will arrive again." => {
            Some("ব্লক তোলা হয়েছে — এই পিয়ারের মেসেজ আবার আসবে।")
        }
        "Your invite isn't ready yet — the P2P node hasn't bound. Try again in a moment." => {
            Some("আপনার invite এখনো তৈরি নয় — P2P নোড bind হয়নি। একটু পরে আবার চেষ্টা করুন।")
        }
        "Show this code to your peer — they scan it from their Contacts page. The code holds your v2 invite, fingerprint included." => {
            Some(
                "এই কোড পিয়ারকে দেখান — তিনি Contacts পৃষ্ঠা থেকে scan করবেন। কোডে fingerprintসহ আপনার v2 invite আছে।",
            )
        }
        "Camera is in use by a call — end the call first, then tap Scan QR again." => {
            Some("ক্যামেরা কলে ব্যবহৃত হচ্ছে — আগে কল শেষ করুন, তারপর আবার Scan QR ট্যাপ করুন।")
        }
        "Camera permission is off — allow Camera for aether in Android Settings, then tap Scan QR again." => {
            Some(
                "ক্যামেরা অনুমতি বন্ধ — Android Settings-এ aether-এর জন্য Camera অনুমতি দিন, তারপর আবার Scan QR ট্যাপ করুন।",
            )
        }
        "No camera found on this device — paste the invite instead." => {
            Some("এই ডিভাইসে ক্যামেরা নেই — বদলে invite paste করুন।")
        }
        "Point the camera at a aether invite QR code — hold it steady, well lit, filling the middle of the view." => {
            Some("ক্যামেরা aether invite QR কোডের দিকে ধরুন — স্থির, ভালো আলোয়, মাঝখান ভরে রাখুন।")
        }
        "Scanning cancelled — paste the invite instead, or tap Scan QR to try again." => {
            Some("Scan বাতিল — বদলে invite paste করুন, অথবা আবার Scan QR ট্যাপ করুন।")
        }
        "That QR code isn't a aether invite — point the camera at a aether invite QR code." => {
            Some("ওই QR কোড aether invite নয় — ক্যামেরা aether invite QR কোডের দিকে ধরুন।")
        }
        "QR code read — check the invite below, then tap Add Contact." => {
            Some("QR কোড পড়া হয়েছে — নিচের invite যাচাই করে Add Contact ট্যাপ করুন।")
        }
        "No QR code found in 60 seconds — hold the code steady, well lit, filling the middle of the view, then tap Scan QR again." => {
            Some(
                "60 সেকেন্ডে QR কোড পাওয়া যায়নি — কোড স্থির, ভালো আলোয়, মাঝখান ভরে ধরে আবার Scan QR ট্যাপ করুন।",
            )
        }
        "Location permission is off — allow Location for aether in Android Settings, then tap “Use my location” again." => {
            Some(
                "লোকেশন অনুমতি বন্ধ — Android Settings-এ aether-এর জন্য Location অনুমতি দিন, তারপর আবার “Use my location” ট্যাপ করুন।",
            )
        }
        "Location is off — turn on Location in Android Settings, then tap “Use my location” again." => {
            Some(
                "লোকেশন বন্ধ — Android Settings-এ Location চালু করুন, তারপর আবার “Use my location” ট্যাপ করুন।",
            )
        }
        "No GPS fix in 20 s — move somewhere with a clear view of the sky and try again, or paste coordinates instead." => {
            Some(
                "20 সেকেন্ডে GPS অবস্থান পাওয়া যায়নি — খোলা আকাশের নিচে গিয়ে আবার চেষ্টা করুন, অথবা coordinates paste করুন।",
            )
        }
        "Could not get a location fix — try again, or paste coordinates instead." => {
            Some("লোকেশন পাওয়া যায়নি — আবার চেষ্টা করুন, অথবা coordinates paste করুন।")
        }
        "GPS is not available on this device — paste coordinates instead; they will be shared as manual, never as GPS." => {
            Some(
                "এই ডিভাইসে GPS নেই — বদলে coordinates paste করুন; সেগুলো manual হিসেবে শেয়ার হবে, GPS হিসেবে নয়।",
            )
        }
        "Location permission requested — allow Location for aether, then tap “Use my location” again." => {
            Some(
                "লোকেশন অনুমতি চাওয়া হয়েছে — aether-কে Location অনুমতি দিন, তারপর আবার “Use my location” ট্যাপ করুন।",
            )
        }
        "Push registration requested — reopen Settings to see the new status once the distributor answers." => {
            Some(
                "Push registration চাওয়া হয়েছে — distributor উত্তর দিলে নতুন অবস্থা দেখতে Settings আবার খুলুন।",
            )
        }
        "Push notifications turned off — unregistered from the distributor." => {
            Some("Push notification বন্ধ — distributor থেকে unregister হয়েছে।")
        }
        "No push endpoint to copy yet — register push first." => {
            Some("কপি করার push endpoint এখনো নেই — আগে push register করুন।")
        }
        "push: no UnifiedPush distributor installed — install one (e.g. ntfy) to receive pushes while the app is closed" => {
            Some(
                "push: UnifiedPush distributor ইনস্টল নেই — অ্যাপ বন্ধ থাকলে push পেতে একটি (যেমন ntfy) ইনস্টল করুন",
            )
        }
        "New message" => Some("নতুন মেসেজ"),
        "Call ended unexpectedly — the connection dropped. Try calling again." => {
            Some("কল হঠাৎ শেষ হয়েছে — সংযোগ ছিন্ন হয়েছে। আবার কল করার চেষ্টা করুন।")
        }
        "Audio call — Opus 48 kHz." => Some("অডিও কল — Opus 48 kHz।"),
        "Video call — setting up…" => Some("ভিডিও কল — সেট আপ হচ্ছে…"),
        "Video sending is not available on this device." => {
            Some("এই ডিভাইসে ভিডিও পাঠানো পাওয়া যাচ্ছে না।")
        }
        "Camera off" => Some("ক্যামেরা বন্ধ"),
        "Peer is sharing their screen" => Some("পিয়ার স্ক্রিন শেয়ার করছেন"),
        "Peer video is live" => Some("পিয়ারের ভিডিও চলছে"),
        "Receiving peer video, but this build cannot decode it yet" => {
            Some("পিয়ারের ভিডিও আসছে, কিন্তু এই build এখনো decode করতে পারে না")
        }
        "Receiving peer video…" => Some("পিয়ারের ভিডিও আসছে…"),
        "Waiting for peer video…" => Some("পিয়ারের ভিডিওর অপেক্ষা…"),
        "Couldn't answer the call — microphone permission is off. Turn it on in Android Settings, then ask them to call again." => {
            Some(
                "কলের উত্তর দেওয়া যায়নি — মাইক্রোফোন অনুমতি বন্ধ। Android Settings-এ চালু করুন, তারপর আবার কল করতে বলুন।",
            )
        }
        "Couldn't answer the call — camera and microphone permission are off. Turn them on in Android Settings, then ask them to call again." => {
            Some(
                "কলের উত্তর দেওয়া যায়নি — ক্যামেরা ও মাইক্রোফোন অনুমতি বন্ধ। Android Settings-এ চালু করুন, তারপর আবার কল করতে বলুন।",
            )
        }
        "Couldn't answer the call — the call setup failed on this device. Try again, and if it keeps failing, restart the app." => {
            Some(
                "কলের উত্তর দেওয়া যায়নি — এই ডিভাইসে কল সেট আপ ব্যর্থ। আবার চেষ্টা করুন, বারবার ব্যর্থ হলে অ্যাপ restart করুন।",
            )
        }
        "Couldn't reach the caller to answer — they may have gone offline. Ask them to call again." => {
            Some("উত্তর দিতে কলকারীর কাছে পৌঁছানো যায়নি — তিনি অফলাইন হতে পারেন। আবার কল করতে বলুন।")
        }
        "Could not find this peer — they may be offline, or their DHT record has not propagated yet. Ask them to come online or re-add them with a fresh invite." => {
            Some(
                "এই পিয়ারকে পাওয়া যায়নি — তিনি অফলাইন হতে পারেন, অথবা DHT record এখনো ছড়ায়নি। অনলাইন আসতে বলুন বা নতুন invite দিয়ে আবার যোগ করুন।",
            )
        }
        "No address for this peer yet — ask them to come online or re-add them with a fresh invite." => {
            Some("এই পিয়ারের ঠিকানা এখনো নেই — অনলাইন আসতে বলুন বা নতুন invite দিয়ে আবার যোগ করুন।")
        }
        "Call couldn't start — microphone permission is off. Turn it on in Android Settings, then try again." => {
            Some("কল শুরু করা যায়নি — মাইক্রোফোন অনুমতি বন্ধ। Android Settings-এ চালু করে আবার চেষ্টা করুন।")
        }
        "Call couldn't start — check that camera and microphone permission are on in Android Settings, then try again." => {
            Some(
                "কল শুরু করা যায়নি — Android Settings-এ ক্যামেরা ও মাইক্রোফোন অনুমতি চালু আছে কিনা যাচাই করে আবার চেষ্টা করুন।",
            )
        }
        "Call couldn't start — the call setup failed. Try again; if it keeps failing, check that camera and microphone permission are on in Android Settings." => {
            Some(
                "কল শুরু করা যায়নি — কল সেট আপ ব্যর্থ। আবার চেষ্টা করুন; বারবার ব্যর্থ হলে Android Settings-এ ক্যামেরা ও মাইক্রোফোন অনুমতি যাচাই করুন।",
            )
        }
        "Call couldn't start — the call setup failed on this device. Try again, and if it keeps failing, restart the app." => {
            Some(
                "কল শুরু করা যায়নি — এই ডিভাইসে কল সেট আপ ব্যর্থ। আবার চেষ্টা করুন, বারবার ব্যর্থ হলে অ্যাপ restart করুন।",
            )
        }
        "Couldn't reach this peer — they may be offline or on a different network. Try again when they're online." => {
            Some(
                "এই পিয়ারের কাছে পৌঁছানো যায়নি — তিনি অফলাইন বা অন্য নেটওয়ার্কে হতে পারেন। অনলাইন হলে আবার চেষ্টা করুন।",
            )
        }
        "Group calls start from a group chat." => Some("গ্রুপ কল গ্রুপ চ্যাট থেকে শুরু হয়।"),
        "Couldn't reach any group member — they may be offline. Try again when they're online." => {
            Some("কোনো গ্রুপ সদস্যের কাছে পৌঁছানো যায়নি — তারা অফলাইন হতে পারেন। অনলাইন হলে আবার চেষ্টা করুন।")
        }
        "You're on the latest version." => Some("আপনি সর্বশেষ সংস্করণে আছেন।"),
        "Update downloaded and verified. Tap Install — Android will ask you to confirm." => {
            Some("আপডেট ডাউনলোড ও যাচাই হয়েছে। ইনস্টল করতে ট্যাপ করুন — Android নিশ্চিতকরণ চাইবে।")
        }
        "in-app updates are Android-only" => Some("অ্যাপের ভিতরে আপডেট শুধু Android-এ"),
        "no update offer to download" => Some("ডাউনলোডের আপডেট প্রস্তাব নেই"),
        "in-app install is Android-only; install the verified APK manually" => {
            Some("অ্যাপের ভিতরে ইনস্টল শুধু Android-এ; যাচাই করা APK নিজে ইনস্টল করুন")
        }
        "Owner" => Some("মালিক"),
        "Admin" => Some("অ্যাডমিন"),
        "Member" => Some("সদস্য"),
        "Subscriber" => Some("সাবস্ক্রাইবার"),
        "Public channel" => Some("পাবলিক চ্যানেল"),
        "Private channel" => Some("প্রাইভেট চ্যানেল"),
        "is typing…" => Some("লিখছেন…"),
        "is recording voice…" => Some("ভয়েস রেকর্ড করছেন…"),
        "is recording video…" => Some("ভিডিও রেকর্ড করছেন…"),
        "is sending a photo…" => Some("ছবি পাঠাচ্ছেন…"),
        "is sending a video…" => Some("ভিডিও পাঠাচ্ছেন…"),
        "is sending a file…" => Some("ফাইল পাঠাচ্ছেন…"),
        "is choosing a sticker…" => Some("স্টিকার বাছছেন…"),
        "Off" => Some("বন্ধ"),
        "🎙 Voice note" => Some("🎙 ভয়েস নোট"),
        _ => None,
    };
    if let Some(bn) = exact {
        return bn.to_string();
    }
    for (en_prefix, bn_prefix, en_suffix, bn_suffix) in [
        (
            "LAN discovery could not start: ",
            "LAN আবিষ্কার শুরু করা যায়নি: ",
            " — add peers with an invite instead.",
            " — বদলে invite দিয়ে পিয়ার যোগ করুন।",
        ),
        (
            "LAN discovery cannot work — ",
            "LAN আবিষ্কার কাজ করবে না — ",
            "; add peers with an invite instead.",
            "; বদলে invite দিয়ে পিয়ার যোগ করুন।",
        ),
        (
            "LAN discovery is working on ",
            "LAN আবিষ্কার চলছে: ",
            ".",
            "।",
        ),
        (
            "LAN discovery is up on ",
            "LAN আবিষ্কার চালু: ",
            ", but the Wi-Fi multicast lock is not held, so nearby peers may not appear — add peers with an invite instead.",
            ", কিন্তু Wi-Fi multicast lock ধরা নেই, কাছের পিয়ার নাও দেখাতে পারে — বদলে invite দিয়ে পিয়ার যোগ করুন।",
        ),
        (
            "Online — direct P2P, no server · ",
            "অনলাইন — সরাসরি P2P, সার্ভার নেই · ",
            "",
            "",
        ),
        (
            "Online — direct P2P via custom relay ",
            "অনলাইন — custom relay দিয়ে সরাসরি P2P: ",
            "",
            "",
        ),
        ("DHT unavailable — ", "DHT পাওয়া যাচ্ছে না — ", "", ""),
        ("Found peer ", "পিয়ার পাওয়া গেছে ", "…", "…"),
        ("Opened ", "খোলা হয়েছে ", "", ""),
        ("Shared ", "শেয়ার হয়েছে ", "", ""),
        ("Saved to ", "সংরক্ষিত: ", "", ""),
        ("Saved GIF ", "GIF সংরক্ষিত ", "", ""),
        ("Replying — ", "উত্তর দেওয়া হচ্ছে — ", "", ""),
        ("Recording… ", "রেকর্ড হচ্ছে… ", "", ""),
        ("Recording video note… ", "ভিডিও নোট রেকর্ড হচ্ছে… ", "", ""),
        (
            "Connecting — video starts when the call connects (",
            "সংযোগ হচ্ছে — কল যুক্ত হলে ভিডিও শুরু হবে (",
            ")",
            ")",
        ),
        ("Sharing your screen — ", "আপনার স্ক্রিন শেয়ার হচ্ছে — ", "", ""),
        ("Camera — ", "ক্যামেরা — ", "", ""),
        (
            "Safety number: ",
            "সেফটি নম্বর: ",
            " · verified",
            " · যাচাই করা",
        ),
        ("Safety number: ", "সেফটি নম্বর: ", "", ""),
        ("LAN peer ", "LAN পিয়ার ", "", ""),
        ("Group ", "গ্রুপ ", "", ""),
        ("Forwarded from ", "ফরোয়ার্ড করেছেন ", "", ""),
        ("disappears in ", "মুছে যাবে ", "", ""),
        ("push: registered with ", "push: register হয়েছে ", "", ""),
        (
            "push: distributor push server temporarily unavailable",
            "push: distributor push সার্ভার সাময়িকভাবে পাওয়া যাচ্ছে না",
            "",
            "",
        ),
        ("could not open ", "খোলা যায়নি: ", "", ""),
        ("could not restart: ", "restart করা যায়নি: ", "", ""),
        (
            "could not read voice note audio: ",
            "ভয়েস নোটের অডিও পড়া যায়নি: ",
            "",
            "",
        ),
        ("could not read video note: ", "ভিডিও নোট পড়া যায়নি: ", "", ""),
        (
            "no microphone available for recording: ",
            "রেকর্ডিংয়ের জন্য মাইক্রোফোন নেই: ",
            "",
            "",
        ),
        ("voice encoder failed: ", "ভয়েস encoder ব্যর্থ: ", "", ""),
        (
            "could not send voice note: ",
            "ভয়েস নোট পাঠানো যায়নি: ",
            "",
            "",
        ),
        (
            "no camera available for video notes: ",
            "ভিডিও নোটের জন্য ক্যামেরা নেই: ",
            "",
            "",
        ),
        (
            "video note recorder failed: ",
            "ভিডিও নোট recorder ব্যর্থ: ",
            "",
            "",
        ),
        (
            "could not send video note: ",
            "ভিডিও নোট পাঠানো যায়নি: ",
            "",
            "",
        ),
        (
            "video note encoding failed: ",
            "ভিডিও নোট encoding ব্যর্থ: ",
            "",
            "",
        ),
        (
            "Couldn't open the camera (",
            "ক্যামেরা খোলা যায়নি (",
            ") — it may be in use by another app; close that app and try again.",
            ") — অন্য অ্যাপ ব্যবহার করতে পারে; সেই অ্যাপ বন্ধ করে আবার চেষ্টা করুন।",
        ),
        (
            "Couldn't start the camera (",
            "ক্যামেরা শুরু করা যায়নি (",
            ") — try again.",
            ") — আবার চেষ্টা করুন।",
        ),
        (
            "Camera stopped (",
            "ক্যামেরা থেমেছে (",
            ") — tap Scan QR to try again.",
            ") — আবার চেষ্টা করতে Scan QR ট্যাপ করুন।",
        ),
        ("invalid invite: ", "অবৈধ invite: ", "", ""),
        (
            "relay URL host looks incomplete: ",
            "relay URL host অসম্পূর্ণ মনে হচ্ছে: ",
            "",
            "",
        ),
        (
            "message is ",
            "মেসেজ ",
            " bytes, over the 64 KiB limit",
            " বাইট, 64 KiB সীমার বেশি",
        ),
        (
            "file is ",
            "ফাইল ",
            " bytes, over the 100 MiB limit",
            " বাইট, 100 MiB সীমার বেশি",
        ),
        (
            "no public identity exchanged for peer ",
            "পিয়ারের সঙ্গে public identity বিনিময় হয়নি: ",
            " yet",
            "",
        ),
        ("invalid peer id ", "অবৈধ পিয়ার আইডি ", "", ""),
        ("unknown group ", "অজানা গ্রুপ ", "", ""),
        ("no dialable address for ", "ডায়াল করার ঠিকানা নেই: ", "", ""),
        (
            "LAN peer ",
            "LAN পিয়ার ",
            " is no longer nearby",
            " আর কাছে নেই",
        ),
        (
            "sticker pack ",
            "স্টিকার প্যাক ",
            " is already installed",
            " ইতিমধ্যে ইনস্টল করা",
        ),
        (
            "sticker pack ",
            "স্টিকার প্যাক ",
            " is not installed",
            " ইনস্টল করা নেই",
        ),
        (
            "Uninstalled sticker pack ",
            "স্টিকার প্যাক uninstall হয়েছে ",
            "",
            "",
        ),
        ("Installed sticker pack ", "স্টিকার প্যাক ইনস্টল হয়েছে ", "", ""),
        (
            "could not read the installed APK: ",
            "ইনস্টল করা APK পড়া যায়নি: ",
            "",
            "",
        ),
        (
            "could not read the installed signing certificate: ",
            "ইনস্টল করা signing certificate পড়া যায়নি: ",
            "",
            "",
        ),
        (
            "TURN URL must start with turn: or turns: (got ",
            "TURN URL turn: বা turns: দিয়ে শুরু হতে হবে (পাওয়া গেছে ",
            ")",
            ")",
        ),
        (
            "unsupported backup version ",
            "অসমর্থিত ব্যাকআপ সংস্করণ ",
            "",
            "",
        ),
        (
            "unsupported identity file version ",
            "অসমর্থিত identity ফাইল সংস্করণ ",
            "",
            "",
        ),
        (
            "call refused: required permissions are not granted for a ",
            "কল প্রত্যাখ্যাত: প্রয়োজনীয় অনুমতি দেওয়া নেই — ",
            " call",
            " কলের জন্য",
        ),
        (
            "voice-note channel count must be 1 or 2, got ",
            "ভয়েস-নোট channel সংখ্যা 1 বা 2 হতে হবে, পাওয়া গেছে ",
            "",
            "",
        ),
        (
            "only uncompressed PCM WAV files can be played (format ",
            "শুধু uncompressed PCM WAV ফাইল চলবে (format ",
            ")",
            ")",
        ),
        (
            "only 16-bit WAV files can be played (",
            "শুধু 16-bit WAV ফাইল চলবে (",
            "-bit found)",
            "-bit পাওয়া গেছে)",
        ),
        (
            "Safety number with ",
            "সেফটি নম্বর — ",
            ". Compare this number with your peer out of band, then tap 'I compared — mark verified'.",
            "। আলাদাভাবে পিয়ারের সঙ্গে এই নম্বর মেলান, তারপর 'I compared — mark verified' ট্যাপ করুন।",
        ),
        (
            "Safety number with ",
            "সেফটি নম্বর — ",
            " — verified. You compared it out of band.",
            " — যাচাই করা। আপনি আলাদাভাবে মিলিয়েছেন।",
        ),
        (
            "No safety number stored for this peer yet: the invite carried only the peer's endpoint id, not its identity fingerprint, so the number cannot be computed until that fingerprint is exchanged. Our fingerprint is ",
            "এই পিয়ারের সেফটি নম্বর এখনো সংরক্ষিত নেই: invite-এ শুধু endpoint id ছিল, identity fingerprint নয়, তাই fingerprint বিনিময় না হলে নম্বর হিসাব করা যাবে না। আমাদের fingerprint ",
            ".",
            "।",
        ),
        (
            "Backup imported: ",
            "ব্যাকআপ আমদানি হয়েছে: ",
            " contacts, ",
            " কন্ট্যাক্ট, ",
        ),
    ] {
        if let Some(rest) = message.strip_prefix(en_prefix) {
            if en_suffix.is_empty() {
                return format!("{bn_prefix}{rest}{bn_suffix}");
            }
            if let Some(middle) = rest.strip_suffix(en_suffix) {
                return format!("{bn_prefix}{middle}{bn_suffix}");
            }
        }
    }
    let mut out = message.to_string();
    for (en, bn) in [
        (
            " (relay off while DHT discovery is on)",
            " (DHT আবিষ্কার চালু থাকায় relay বন্ধ)",
        ),
        ("DHT: working", "DHT: চলছে"),
        ("DHT: starting", "DHT: শুরু হচ্ছে"),
        ("DHT: off", "DHT: বন্ধ"),
        (
            "LAN discovery is up but joined no Wi-Fi network, so nearby peers cannot be found",
            "LAN আবিষ্কার চালু, কিন্তু কোনো Wi-Fi নেটওয়ার্কে যোগ হয়নি, তাই কাছের পিয়ার পাওয়া যাবে না",
        ),
        (
            " — check Wi-Fi, or add peers with an invite instead.",
            " — Wi-Fi যাচাই করুন, অথবা invite দিয়ে পিয়ার যোগ করুন।",
        ),
        ("the mDNS socket could not bind", "mDNS socket bind করা যায়নি"),
        (" fix ±", " অবস্থান ±"),
        (
            " — tap a duration below to share it, or edit the coordinates to share them as manual instead.",
            " — শেয়ার করতে নিচের সময়কাল ট্যাপ করুন, অথবা coordinates বদলে manual হিসেবে শেয়ার করুন।",
        ),
        (" stickers)", " স্টিকার)"),
        (" sticker", " স্টিকার"),
        (" stickers", " স্টিকার"),
        (" emoji", " ইমোজি"),
        (" (failed)", " (ব্যর্থ)"),
        ("(reaction not delivered)", "(রিঅ্যাকশন পৌঁছায়নি)"),
        (" conversations, ", " চ্যাট, "),
        (
            " messages. Restart to use the restored identity.",
            " মেসেজ। ফিরিয়ে আনা identity ব্যবহার করতে restart করুন।",
        ),
    ] {
        if out.contains(en) {
            out = out.replace(en, bn);
        }
    }
    out
}

/// [`localise_ui_text`] for the argument types the Slint
/// setters receive (`&str`, `String`, `&String`).
trait LocaliseUi {
    fn localise_ui(self) -> String;
}

impl LocaliseUi for &str {
    fn localise_ui(self) -> String {
        localise_ui_text(self)
    }
}

impl LocaliseUi for String {
    fn localise_ui(self) -> String {
        localise_ui_text(&self)
    }
}

impl LocaliseUi for &String {
    fn localise_ui(self) -> String {
        localise_ui_text(self)
    }
}

fn localise_ui<T: LocaliseUi>(value: T) -> String {
    value.localise_ui()
}

/// Load the persisted seen book from the encrypted store,
/// migrating (and deleting) a legacy plaintext
/// `seen-book.json` on first load. Missing/unreadable state
/// starts empty — seen times are display state, never worth
/// failing startup over.
fn load_seen_book(store: &Store, data_dir: &Path) -> SeenBook {
    match store.get_app_state(APP_STATE_SEEN_BOOK) {
        Ok(Some(book)) => {
            remove_legacy_side_file(data_dir, "seen-book.json");
            book
        }
        Ok(None) => {
            let book: SeenBook = read_legacy_side_file(data_dir, "seen-book.json")
                .and_then(|json| serde_json::from_slice(&json).ok())
                .unwrap_or_default();
            // Persist even an empty book only when a legacy file
            // existed, so migration deletes the plaintext; a
            // fresh install writes on first receipt instead.
            if data_dir.join("seen-book.json").exists() {
                save_seen_book_to(store, data_dir, &book);
            }
            book
        }
        Err(e) => {
            warn!("could not load seen book from encrypted store: {e}");
            SeenBook::default()
        }
    }
}

/// Persist the seen book into the encrypted store, deleting
/// any legacy plaintext `seen-book.json`.
fn save_seen_book_to(store: &Store, data_dir: &Path, book: &SeenBook) {
    match store.put_app_state(APP_STATE_SEEN_BOOK, book) {
        Ok(()) => remove_legacy_side_file(data_dir, "seen-book.json"),
        Err(e) => warn!("could not save seen book: {e}"),
    }
}

/// Persist the seen book after a receipt / seen event lands.
fn save_seen_book(state: &AppState) {
    let Ok(book) = state.seen_book.lock() else {
        return;
    };
    save_seen_book_to(&state.store, &state.data_dir, &book);
}

/// Load our push registration from the encrypted store,
/// migrating (and deleting) a legacy plaintext
/// `push-state.json` on first load. Missing/unreadable state
/// is the default (unregistered), matching the legacy loader.
fn load_push_state(store: &Store, data_dir: &Path) -> aether_push::PushState {
    match store.get_app_state(APP_STATE_PUSH_STATE) {
        Ok(Some(state)) => {
            remove_legacy_side_file(data_dir, aether_push::PUSH_STATE_FILE_NAME);
            state
        }
        Ok(None) => {
            let state = aether_push::load_push_state(data_dir).unwrap_or_default();
            if data_dir.join(aether_push::PUSH_STATE_FILE_NAME).exists() {
                if let Err(e) = save_push_state_to(store, data_dir, &state) {
                    warn!("could not migrate push state into encrypted store: {e}");
                }
            }
            state
        }
        Err(e) => {
            warn!("could not load push state from encrypted store: {e}");
            aether_push::PushState::default()
        }
    }
}

/// Persist our push registration into the encrypted store,
/// deleting any legacy plaintext `push-state.json`.
fn save_push_state_to(
    store: &Store,
    data_dir: &Path,
    state: &aether_push::PushState,
) -> anyhow::Result<()> {
    store.put_app_state(APP_STATE_PUSH_STATE, state)?;
    remove_legacy_side_file(data_dir, aether_push::PUSH_STATE_FILE_NAME);
    Ok(())
}

/// Deterministic avatar colour index (0..8) from a peer id /
/// title hash — Slint cannot hash strings, so Rust passes
/// the index and `Theme.avatar-colors` does the rest.
fn avatar_index(seed: &str) -> i32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in seed.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    i32::try_from(hash % 8).unwrap_or(0)
}

/// The default for [`ExtraSettings::use_dht`]: DHT discovery is
/// on by default (Jami-style — the distributed discovery
/// network, still no central server). Used as the serde default
/// so a fresh install gets it on.
fn default_use_dht() -> bool {
    true
}

/// The first-run DHT notice: shown once to users whose settings
/// predate DHT-by-default, until they dismiss it. It states the
/// public-record trade-off in plain language and names the way
/// out (turn DHT off in Settings).
pub const DHT_NOTICE_TEXT: &str = "DHT discovery is now on by default: this device publishes its direct IP address in a public signed record on the BitTorrent mainline DHT, so anyone who knows your endpoint ID can find you — and you can find others worldwide with no server. No messages, accounts, or call content are ever stored there; only your address. Turn DHT off below if you would rather stay findable only by invite or on your LAN.";

impl Default for ExtraSettings {
    fn default() -> Self {
        Self {
            notifications: true,
            relay_url: String::new(),
            use_stun: false,
            use_dht: true,
            dht_notice_pending: false,
            language: default_language(),
            presence_privacy: default_presence_privacy(),
            story_privacy: default_story_privacy(),
            story_view_receipts: default_story_view_receipts(),
            peer_relay_volunteer: false,
            custody_carry: false,
            use_peer_help: false,
            last_backup_at_millis: 0,
            last_backup_bytes: 0,
            font_scale_percent: default_font_scale_percent(),
            reduced_motion: false,
            username: String::new(),
            username_privacy: default_username_privacy(),
            app_lock_enabled: false,
            app_lock_timeout_secs: default_app_lock_timeout_secs(),
            app_lock_biometric: default_app_lock_biometric(),
            screenshot_block: false,
            incognito_keyboard: false,
        }
    }
}

/// App-state keys in the encrypted store for the blobs that
/// used to live in plaintext JSON side files (audit C5). The
/// legacy file names are kept only so first load can migrate
/// and delete them.
const APP_STATE_EXTRA_SETTINGS: &str = "extra_settings";
const APP_STATE_KNOWN_PEERS: &str = "known_peers";
const APP_STATE_PEER_IDENTITIES: &str = "peer_identities";
const APP_STATE_PEER_FINGERPRINTS: &str = "peer_fingerprints";
const APP_STATE_SEEN_BOOK: &str = "seen_book";
const APP_STATE_PUSH_STATE: &str = "push_state";

/// Read a legacy plaintext side file, if present. Callers
/// migrate its contents into the encrypted store and then call
/// [`remove_legacy_side_file`]; the plaintext must not survive
/// a successful migration.
fn read_legacy_side_file(data_dir: &Path, name: &str) -> Option<Vec<u8>> {
    std::fs::read(data_dir.join(name)).ok()
}

/// Delete a legacy plaintext side file after its contents are
/// safely in the encrypted store (best-effort: a leftover file
/// is retried on next load, and load prefers the store).
fn remove_legacy_side_file(data_dir: &Path, name: &str) {
    if let Err(e) = std::fs::remove_file(data_dir.join(name)) {
        if e.kind() != std::io::ErrorKind::NotFound {
            warn!("could not delete legacy plaintext {name}: {e}");
        }
    }
}

/// Load extra settings, or the defaults when none were saved.
///
/// Migration: a settings file saved before the DHT toggle
/// existed has no `use_dht` key. Such a file belonged to a user
/// who never chose — DHT was off for them only because off was
/// the old default — so the migration turns DHT on and marks
/// the first-run notice pending ([`DHT_NOTICE_TEXT`]), and
/// writes the migrated file back so the notice survives until
/// dismissed. A file that *does* carry `use_dht` (including an
/// explicit `false` the user set after the change) is respected
/// exactly as saved: the migration never overrides a choice.
///
/// # Errors
///
/// Returns an error if a saved settings file cannot be parsed.
pub fn load_extra_settings(store: &Store, data_dir: &Path) -> anyhow::Result<ExtraSettings> {
    // Encrypted store first; a legacy plaintext file is migrated
    // in and deleted (audit C5).
    let stored: Option<serde_json::Value> = store.get_app_state(APP_STATE_EXTRA_SETTINGS)?;
    let (value, legacy) = match stored {
        Some(value) => (Some(value), false),
        None => match read_legacy_side_file(data_dir, "app-settings.json") {
            Some(json) => (Some(serde_json::from_slice(&json)?), true),
            None => (None, false),
        },
    };
    let Some(value) = value else {
        return Ok(ExtraSettings::default());
    };
    let mut settings: ExtraSettings = serde_json::from_value(value.clone())?;
    let pre_dht_file = value
        .as_object()
        .is_some_and(|object| !object.contains_key("use_dht"));
    if pre_dht_file {
        settings.use_dht = true;
        settings.dht_notice_pending = true;
    }
    if pre_dht_file || legacy {
        // Persist into the encrypted store (migrated settings
        // and/or the legacy file's contents), then delete any
        // plaintext copy. Best-effort: the in-memory settings
        // are already correct.
        if let Err(e) = save_extra_settings(store, data_dir, &settings) {
            warn!("could not persist migrated extra settings: {e}");
        }
    } else {
        // Store is authoritative; clear any plaintext leftover.
        remove_legacy_side_file(data_dir, "app-settings.json");
    }
    Ok(settings)
}

/// Save extra settings into the encrypted store, deleting any
/// legacy plaintext `app-settings.json`.
///
/// # Errors
///
/// Returns an error if the store write fails.
pub fn save_extra_settings(
    store: &Store,
    data_dir: &Path,
    settings: &ExtraSettings,
) -> anyhow::Result<()> {
    store.put_app_state(APP_STATE_EXTRA_SETTINGS, settings)?;
    remove_legacy_side_file(data_dir, "app-settings.json");
    Ok(())
}

// ---------------------------------------------------------------------------
// Known peers (invite addresses, persisted)
// ---------------------------------------------------------------------------

/// Load peer id -> invite text mappings from the encrypted
/// store, migrating (and deleting) a legacy plaintext
/// `known-peers.json` on first load.
fn load_known_peers(store: &Store, data_dir: &Path) -> HashMap<String, String> {
    match store.get_app_state(APP_STATE_KNOWN_PEERS) {
        Ok(Some(peers)) => {
            remove_legacy_side_file(data_dir, "known-peers.json");
            peers
        }
        Ok(None) => {
            let peers: HashMap<String, String> =
                read_legacy_side_file(data_dir, "known-peers.json")
                    .and_then(|json| serde_json::from_slice(&json).ok())
                    .unwrap_or_default();
            if !peers.is_empty() {
                if let Err(e) = save_known_peers(store, data_dir, &peers) {
                    warn!("could not migrate known peers into encrypted store: {e}");
                }
            } else {
                remove_legacy_side_file(data_dir, "known-peers.json");
            }
            peers
        }
        Err(e) => {
            warn!("could not load known peers from encrypted store: {e}");
            HashMap::new()
        }
    }
}

/// Save peer id -> invite text mappings into the encrypted
/// store, deleting any legacy plaintext `known-peers.json`.
fn save_known_peers(
    store: &Store,
    data_dir: &Path,
    peers: &HashMap<String, String>,
) -> anyhow::Result<()> {
    store.put_app_state(APP_STATE_KNOWN_PEERS, peers)?;
    remove_legacy_side_file(data_dir, "known-peers.json");
    Ok(())
}

/// Build the invite text for a node address: endpoint id, plus
/// direct addresses after `@`, in the format
/// `KnownPeerCache::parse_invite` accepts. With the peer's identity
/// fingerprint this produces a v2 invite
/// (`aether2:<id>[@addrs]#<fingerprint>`); without one it produces
/// the v1 form. Callers that know the fingerprint must pass it:
/// re-encoding a v2 invite as v1 would silently drop the
/// fingerprint the safety number is computed from (previously
/// `add_contact` did exactly that when persisting known peers —
/// the fingerprint only survived because it was also stored in
/// `peer-fingerprints.json`).
#[must_use]
pub fn invite_text_for(addr: &iroh::EndpointAddr, identity_fingerprint: Option<&str>) -> String {
    KnownPeerCache::format_invite(addr, identity_fingerprint)
}

// ---------------------------------------------------------------------------
// Limits and chunking
// ---------------------------------------------------------------------------

/// Reject text messages over 64 KiB.
///
/// # Errors
///
/// Returns an error when the text is too large.
pub fn validate_text_message(text: &str) -> anyhow::Result<()> {
    if text.len() > MAX_TEXT_BYTES {
        anyhow::bail!("message is {} bytes, over the 64 KiB limit", text.len());
    }
    Ok(())
}

/// Reject files over 100 MiB.
///
/// # Errors
///
/// Returns an error when the file is too large.
pub fn validate_file_size(size: u64) -> anyhow::Result<()> {
    if size > MAX_FILE_BYTES {
        anyhow::bail!("file is {size} bytes, over the 100 MiB limit");
    }
    Ok(())
}

/// Number of 64 KiB chunks needed for `total` bytes.
#[must_use]
pub fn chunk_count(total: usize, chunk_size: usize) -> usize {
    if chunk_size == 0 || total == 0 {
        return 0;
    }
    total.div_ceil(chunk_size)
}

/// Split bytes into 64 KiB chunks.
#[must_use]
pub fn split_chunks(data: &[u8], chunk_size: usize) -> Vec<&[u8]> {
    if chunk_size == 0 {
        return Vec::new();
    }
    data.chunks(chunk_size).collect()
}

// ---------------------------------------------------------------------------
// Backup export / import (Signal-style encrypted local backup)
// ---------------------------------------------------------------------------

/// Versioned backup payload: identity, settings and every store
/// record. The identity is stored as hex-encoded full identity
/// bytes (secrets included), so a restored backup can sign and
/// decapsulate exactly like the original. Version 2 carries the
/// full table snapshot (`tables`: groups, reactions, drafts,
/// scheduled messages, sticker packs, polls, emoji sets, media
/// metadata and every app-state blob — channels, stories,
/// contact book, call history, known peers) plus a creation
/// time for the restore preview; the legacy contact /
/// conversation / message lists are still written so a v1 build
/// can read the basics, and v1 files still import. Version 3 is
/// media-inclusive like Signal's local backup: the actual media
/// file bytes ride inside the encrypted payload (deduplicated by
/// content hash), so a restore on a new phone brings photos,
/// videos, voice notes and files back, not just their metadata.
#[derive(Serialize, Deserialize)]
struct BackupPayload {
    version: u32,
    #[serde(default)]
    created_at_millis: u64,
    identity: String,
    settings: SettingsRecord,
    extra: ExtraSettings,
    contacts: Vec<ContactRecord>,
    conversations: Vec<ConversationRecord>,
    messages: Vec<MessageRecord>,
    #[serde(default)]
    tables: std::collections::BTreeMap<String, Vec<(String, serde_json::Value)>>,
    /// Media file bytes (v3+), deduplicated by BLAKE3 hash.
    /// Empty in v1/v2 files — those restore metadata only and
    /// media whose file is absent on this device is honestly
    /// marked not-downloaded.
    #[serde(default)]
    media: Vec<BackupMedia>,
}

/// One media file inside a v3 backup: content hash (the join key
/// back to media records), a display file name, and the bytes
/// base64-encoded. The whole payload is Argon2id + ChaCha20-
/// Poly1305 encrypted, so media is never plaintext in the file.
#[derive(Serialize, Deserialize)]
struct BackupMedia {
    blake3_hex: String,
    #[serde(default)]
    file_name: Option<String>,
    bytes_b64: String,
}

/// What an import restored (or, from
/// [`inspect_backup_bytes`], what it would restore).
#[derive(Clone, Debug)]
pub struct BackupSummary {
    /// Identity restored from the backup.
    pub identity: PersistedIdentity,
    /// When the backup was created (millis; 0 for v1 files).
    pub created_at_millis: u64,
    /// Contacts restored.
    pub contacts: usize,
    /// Conversations restored.
    pub conversations: usize,
    /// Messages restored.
    pub messages: usize,
    /// Total records across every table.
    pub records: usize,
    /// Media files embedded in the backup (v3+; 0 for older).
    pub media_files: usize,
    /// Total embedded media bytes before base64.
    pub media_bytes: u64,
}

impl BackupPayload {
    fn summary(&self) -> anyhow::Result<BackupSummary> {
        let count = |name: &str, legacy: usize| self.tables.get(name).map_or(legacy, Vec::len);
        Ok(BackupSummary {
            identity: PersistedIdentity::from_hex(&self.identity)?,
            created_at_millis: self.created_at_millis,
            contacts: count("contacts", self.contacts.len()),
            conversations: count("conversations", self.conversations.len()),
            messages: count("messages", self.messages.len()),
            records: if self.tables.is_empty() {
                self.contacts.len() + self.conversations.len() + self.messages.len()
            } else {
                self.tables.values().map(Vec::len).sum()
            },
            media_files: self.media.len(),
            media_bytes: self
                .media
                .iter()
                .map(|m| (m.bytes_b64.len() as u64).saturating_mul(3) / 4)
                .sum(),
        })
    }
}

/// Minimum backup passphrase length (export only; import accepts
/// whatever the file was created with).
pub const BACKUP_PASSPHRASE_MIN: usize = 8;

/// Collect media file bytes for a v3 backup: every media record
/// whose file is present on this device and still hashes to the
/// recorded BLAKE3. Missing files (not downloaded, shipped
/// sticker/GIF assets, deleted downloads) and hash mismatches
/// are skipped and counted in the log — never faked into the
/// backup. Identical bytes are embedded once.
fn collect_backup_media(store: &Store) -> Vec<BackupMedia> {
    use base64::Engine as _;
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    let (mut missing, mut mismatched) = (0usize, 0usize);
    for record in store.list_media().unwrap_or_default() {
        if !seen.insert(record.blake3_hex.clone()) {
            continue;
        }
        let Some(path) = record.local_path.as_deref() else {
            missing += 1;
            continue;
        };
        let Ok(bytes) = std::fs::read(path) else {
            missing += 1;
            continue;
        };
        if aether_crypto::blake3_hex(&bytes) != record.blake3_hex {
            mismatched += 1;
            continue;
        }
        out.push(BackupMedia {
            blake3_hex: record.blake3_hex,
            file_name: record.file_name,
            bytes_b64: base64::engine::general_purpose::STANDARD.encode(&bytes),
        });
    }
    if missing > 0 || mismatched > 0 {
        info!(
            "backup media: {} files embedded, {missing} not on device, {mismatched} hash mismatch skipped",
            out.len()
        );
    }
    out
}

/// Build the encrypted backup bytes: `salt (16 bytes) ||
/// ChaCha20-Poly1305 ciphertext`, with the key derived from the
/// passphrase with Argon2id. Shared by [`export_backup`] (which
/// writes the bytes to a file) and the backup-export UI, which hands
/// the bytes to the native save picker (`save_data`) instead, so the
/// user chooses the destination in the system picker on every
/// platform, including Android.
///
/// # Errors
///
/// Returns an error if the store cannot be read or encryption fails.
pub fn export_backup_bytes(
    store: &Store,
    identity: &PersistedIdentity,
    extra: &ExtraSettings,
    passphrase: &str,
) -> anyhow::Result<Vec<u8>> {
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        created_at_millis: now_millis(),
        identity: identity.to_hex(),
        settings: store.settings()?,
        extra: extra.clone(),
        contacts: store.list_contacts()?,
        conversations: store.list_conversations()?,
        messages: store.list_messages()?,
        tables: store.export_all_tables()?,
        media: collect_backup_media(store),
    };
    let json = serde_json::to_vec(&payload)?;
    let mut salt = [0u8; 16];
    SysRng
        .try_fill_bytes(&mut salt)
        .expect("OS random source unavailable");
    let key = derive_store_key(passphrase, &salt)?;
    let ciphertext = encrypt(&key, &json, b"aether backup v1")
        .map_err(|e| anyhow::anyhow!("backup encryption failed: {e}"))?;
    let mut out = salt.to_vec();
    out.extend_from_slice(&ciphertext);
    info!(
        "backup exported: {} contacts, {} conversations, {} messages, {} records, {} media files",
        payload.contacts.len(),
        payload.conversations.len(),
        payload.messages.len(),
        payload.tables.values().map(Vec::len).sum::<usize>(),
        payload.media.len()
    );
    Ok(out)
}

/// Export identity + settings + all records to an encrypted file.
/// The file is `salt (16 bytes) || ChaCha20-Poly1305 ciphertext`,
/// with the key derived from the passphrase with Argon2id.
///
/// # Errors
///
/// Returns an error if the store cannot be read or the file cannot
/// be written.
pub fn export_backup(
    store: &Store,
    identity: &PersistedIdentity,
    extra: &ExtraSettings,
    path: &Path,
    passphrase: &str,
) -> anyhow::Result<()> {
    let bytes = export_backup_bytes(store, identity, extra, passphrase)?;
    std::fs::write(path, bytes)?;
    Ok(())
}

/// Decrypt and parse backup bytes without touching the store —
/// the verify / restore-preview step. A wrong passphrase fails
/// here, before anything is overwritten.
///
/// # Errors
///
/// Returns an error if the bytes are malformed, the version is
/// unsupported, or the passphrase is wrong.
fn decrypt_backup_payload(data: &[u8], passphrase: &str) -> anyhow::Result<BackupPayload> {
    if data.len() < 16 + 28 {
        anyhow::bail!("backup file is too short to be valid");
    }
    let (salt, ciphertext) = data.split_at(16);
    let key = derive_store_key(passphrase, salt)?;
    let json = decrypt(&key, ciphertext, b"aether backup v1").map_err(|_| {
        anyhow::anyhow!("backup decryption failed: wrong passphrase or corrupt file")
    })?;
    let payload: BackupPayload = serde_json::from_slice(&json)?;
    if payload.version == 0 || payload.version > BACKUP_VERSION {
        anyhow::bail!("unsupported backup version {}", payload.version);
    }
    Ok(payload)
}

/// Verify a backup file and report what restoring it would
/// bring back, without changing anything.
///
/// # Errors
///
/// As [`decrypt_backup_payload`].
pub fn inspect_backup_bytes(data: &[u8], passphrase: &str) -> anyhow::Result<BackupSummary> {
    decrypt_backup_payload(data, passphrase)?.summary()
}

/// Write embedded v3 media bytes back to disk under
/// `<data_dir>/downloads/`, hash-verified, returning
/// hash -> restored path. File names come from the backup, so
/// only the final component is kept (same C1 rule as incoming
/// transfers) and the content hash prefixes the name, which
/// also makes collisions between different files impossible.
/// A file that fails base64 or hash verification is skipped —
/// its record is then marked not-downloaded, never pointed at
/// corrupt bytes.
fn restore_backup_media(
    payload: &BackupPayload,
    data_dir: &Path,
) -> std::collections::HashMap<String, String> {
    use base64::Engine as _;
    let mut restored = std::collections::HashMap::new();
    if payload.media.is_empty() {
        return restored;
    }
    let downloads = data_dir.join("downloads");
    if std::fs::create_dir_all(&downloads).is_err() {
        return restored;
    }
    for media in &payload.media {
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&media.bytes_b64) else {
            continue;
        };
        if aether_crypto::blake3_hex(&bytes) != media.blake3_hex {
            warn!(
                "backup media {} failed hash check, skipped",
                media.blake3_hex
            );
            continue;
        }
        let safe_name = media
            .file_name
            .as_deref()
            .and_then(|name| Path::new(name).file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .filter(|name| !name.is_empty() && !name.starts_with('.'))
            .unwrap_or_else(|| "media".to_string());
        let short_hash: String = media.blake3_hex.chars().take(16).collect();
        let path = downloads.join(format!("{short_hash}-{safe_name}"));
        if path.parent() != Some(downloads.as_path()) {
            continue;
        }
        // Same hash prefix + name means identical bytes; an
        // existing file is already the restored media.
        if !path.exists() && std::fs::write(&path, &bytes).is_err() {
            continue;
        }
        restored.insert(
            media.blake3_hex.clone(),
            path.to_string_lossy().into_owned(),
        );
    }
    restored
}

/// Point restored media records at the files written by
/// [`restore_backup_media`]. Records whose bytes were not in
/// the backup (v1/v2 file, or not on the exporting device)
/// keep their path only if that file still exists here;
/// otherwise `local_path` is cleared so the UI honestly shows
/// not-downloaded instead of a broken path from another phone.
fn rewrite_restored_media_paths(
    tables: &mut std::collections::BTreeMap<String, Vec<(String, serde_json::Value)>>,
    restored: &std::collections::HashMap<String, String>,
) {
    let Some(rows) = tables.get_mut("media") else {
        return;
    };
    for (_, value) in rows {
        let Some(object) = value.as_object_mut() else {
            continue;
        };
        let hash = object
            .get("blake3_hex")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        if let Some(path) = restored.get(&hash) {
            object.insert(
                "local_path".to_string(),
                serde_json::Value::String(path.clone()),
            );
        } else if let Some(old) = object.get("local_path").and_then(serde_json::Value::as_str) {
            if !Path::new(old).exists() {
                object.insert("local_path".to_string(), serde_json::Value::Null);
            }
        }
    }
}

/// Apply a decrypted payload: Signal restore semantics — the
/// backup replaces the store (no stale records survive), extra
/// settings included. Embedded media bytes are written under
/// `data_dir` (when given) and media records repointed at them.
/// The caller must save the returned identity with
/// `save_identity` and restart.
fn apply_backup_payload(
    store: &Store,
    payload: &BackupPayload,
    data_dir: Option<&Path>,
) -> anyhow::Result<BackupSummary> {
    let summary = payload.summary()?;
    if payload.tables.is_empty() {
        // v1 file: legacy lists only.
        for contact in &payload.contacts {
            store.put_contact(contact)?;
        }
        for conversation in &payload.conversations {
            store.put_conversation(conversation)?;
        }
        for message in &payload.messages {
            store.put_message(message)?;
        }
        store.put_settings(&payload.settings)?;
    } else {
        let restored =
            data_dir.map_or_else(Default::default, |dir| restore_backup_media(payload, dir));
        let mut tables = payload.tables.clone();
        rewrite_restored_media_paths(&mut tables, &restored);
        store.import_all_tables(&tables, true)?;
    }
    // Extra settings ride in the payload (and in the app_state
    // table for v2); write them explicitly so a v1 file — or a
    // snapshot taken before a settings key existed — still
    // restores language, privacy and toggles.
    store.put_app_state(APP_STATE_EXTRA_SETTINGS, &payload.extra)?;
    Ok(summary)
}

/// Import a backup file: validates the version, decrypts with the
/// passphrase-derived key, and restores every record into the store.
/// The caller must save the returned identity with `save_identity`.
///
/// # Errors
///
/// Returns an error if the file is missing, malformed, has an
/// unsupported version, or the passphrase is wrong.
pub fn import_backup(
    store: &Store,
    path: &Path,
    passphrase: &str,
) -> anyhow::Result<BackupSummary> {
    import_backup_to(store, path, passphrase, None)
}

/// As [`import_backup`], plus writing embedded media bytes
/// under `data_dir` so restored photos/videos/files open on
/// this device (the UI restore path passes the real data dir).
///
/// # Errors
///
/// As [`import_backup`].
pub fn import_backup_to(
    store: &Store,
    path: &Path,
    passphrase: &str,
    data_dir: Option<&Path>,
) -> anyhow::Result<BackupSummary> {
    let data = std::fs::read(path)?;
    let payload = decrypt_backup_payload(&data, passphrase)?;
    apply_backup_payload(store, &payload, data_dir)
}

/// A decrypted backup waiting for the user's restore
/// confirmation (Signal shows the backup's date and counts and
/// warns that current data is replaced before applying).
/// Single app instance, so one slot is enough; cancelled or
/// replaced previews drop the plaintext payload.
static PENDING_BACKUP: std::sync::Mutex<Option<BackupPayload>> = std::sync::Mutex::new(None);

/// Human line for the restore preview / verify result.
fn backup_preview_line(summary: &BackupSummary, bn: bool) -> String {
    let when = if summary.created_at_millis == 0 {
        if bn {
            "অজানা তারিখ".to_string()
        } else {
            "unknown date".to_string()
        }
    } else {
        let day = (summary.created_at_millis / 86_400_000) as i64;
        let (year, month, date) = civil_date(day);
        format!("{year:04}-{month:02}-{date:02}")
    };
    if bn {
        format!(
            "ব্যাকআপ: {when} · {} যোগাযোগ · {} কথোপকথন · {} বার্তা · {} মিডিয়া ফাইল · মোট {} রেকর্ড। ফিরিয়ে আনলে বর্তমান ডেটা বদলে যাবে।",
            summary.contacts,
            summary.conversations,
            summary.messages,
            summary.media_files,
            summary.records
        )
    } else {
        format!(
            "Backup from {when} · {} contacts · {} conversations · {} messages · {} media files · {} records total. Restoring replaces current data.",
            summary.contacts,
            summary.conversations,
            summary.messages,
            summary.media_files,
            summary.records
        )
    }
}

// ---------------------------------------------------------------------------
// App state
// ---------------------------------------------------------------------------

/// A request to the background node task, which owns the P2P node.
enum NodeRequest {
    /// Send one raw frame to a peer; the reply reports success.
    Send {
        addr: iroh::EndpointAddr,
        payload: Vec<u8>,
        done: tokio::sync::oneshot::Sender<bool>,
    },
    /// Send a text message through the messaging session (ratchet
    /// encryption, node send, Sent marking); the reply is `None` on
    /// success or the error text. When sending fails after the
    /// message was persisted, it stays Queued in the store.
    SendText {
        addr: iroh::EndpointAddr,
        conversation_id: Uuid,
        text: String,
        /// Disappearing-message expiry for this message, if the
        /// conversation's timer is on. `None` means no expiry.
        expires_at_millis: Option<u64>,
        done: tokio::sync::oneshot::Sender<Option<String>>,
    },
    /// Send a handshake frame to a peer over the node, with the
    /// node task's send timeout. Fire-and-forget: the UI thread
    /// must not block on a dial. The node task reports a timeout
    /// or failure by clearing the peer's in-flight handshake
    /// marker, so the next send retries with a fresh Initiate.
    SendHandshake {
        addr: iroh::EndpointAddr,
        frame: HandshakeFrame,
    },
    /// Send a reaction frame to a peer (best-effort, fire-and-
    /// forget): the local store was already updated by the UI
    /// thread, so a failure here only means the peer does not
    /// learn about the reaction this time.
    SendReaction {
        addr: iroh::EndpointAddr,
        conversation_id: Uuid,
        message_id: Uuid,
        emoji: String,
        added: bool,
    },
    /// Send a typing indicator to a peer (best-effort,
    /// fire-and-forget, like a reaction): a failure only means
    /// the peer does not see "typing…" this time.
    SendTyping {
        addr: iroh::EndpointAddr,
        conversation_id: Uuid,
        typing: bool,
    },
    /// Send a ratchet custom frame (contact request/accept,
    /// presence heartbeat; best-effort, fire-and-forget).
    SendCustom {
        addr: iroh::EndpointAddr,
        conversation_id: Uuid,
        frame: aether_messaging::envelope::CustomFrame,
    },
    /// Look a peer up by endpoint id through the node's DHT
    /// discovery and report the resolved address, if any. The
    /// node task answers `None` when DHT is off for this node,
    /// when the DHT cannot be reached, or when the id has no
    /// record — never a fake address. Used for dial-by-ID (see
    /// [`AppState::lookup_peer_via_dht`]).
    LookupPeer {
        peer_id: iroh::EndpointId,
        done: tokio::sync::oneshot::Sender<Option<iroh::EndpointAddr>>,
    },
    /// Fetch after a `UnifiedPush` wake ping: the peer's
    /// distributor woke us, so dial the peer and pull whatever
    /// they queued for us. The node task resolves the peer
    /// (learning their push endpoint from the DHT record if
    /// present), sends our public identity (which makes the
    /// peer flush its queue to us), then flushes our own queued
    /// mail to them. Fire-and-forget.
    /// Constructed only on Android (the wake ping arrives
    /// through the Android push channel, see `handle_push_event`
    /// in push.rs), so the host build would otherwise warn that
    /// the variant is never constructed.
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    WakeFetch { peer_id: String },
    /// Publish our push endpoint in the DHT record (or clear it
    /// when `None`): the node task sets the endpoint's user data
    /// and republishes. Sent after a `UnifiedPush` endpoint
    /// arrives or is unregistered, so contacts learn (or stop
    /// learning) how to wake us. Fire-and-forget.
    PublishPush { endpoint: Option<PushEndpoint> },
}

/// What one P2P send attempt established, from
/// [`AppState::send_envelope_async_outcome`]. Callers that must
/// tell "the peer is definitely unreachable" apart from "the
/// dial may still be completing" match on this instead of a
/// bare bool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SendOutcome {
    /// The node task confirmed the frame was delivered.
    Sent,
    /// The node task attempted the dial and it failed: the peer
    /// is definitely unreachable right now.
    Failed,
    /// No reply within 10 s: the dial may still complete, so the
    /// send is unconfirmed, not failed.
    TimedOut,
    /// The node task is gone (its channel closed): in production
    /// this only happens while the app is shutting down, so the
    /// caller keeps the current behaviour and lets the ring
    /// timeout bound the call instead of failing it on a
    /// shutdown artefact.
    NodeGone,
}

/// Header frame sent before the chunks of a file transfer.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct FileHeader {
    /// Always `"file-header"`.
    kind: String,
    /// Transfer id shared with every chunk.
    transfer_id: Uuid,
    /// Original file name.
    file_name: String,
    /// Media kind: `"file"`, `"image"`, `"video"`, `"voice"`,
    /// `"gif"` or `"sticker"`.
    media_kind: String,
    /// Conversation the file belongs to (shared conversation id).
    conversation_id: String,
    /// Total byte size.
    size_bytes: u64,
    /// Total number of chunks that follow.
    total_chunks: u32,
    /// BLAKE3 hash of the file bytes, hex.
    blake3_hex: String,
}

/// Messages loaded per history page. Opening a conversation
/// loads only the newest page; "load older" grows the window
/// by one page at a time (Signal behaviour), so a years-long
/// chat never decrypts/renders its whole history at once.
const MESSAGE_PAGE_SIZE: usize = 60;

/// Paged-history window for the open conversation.
#[derive(Default)]
struct MessageWindow {
    conversation: Option<Uuid>,
    /// Newest messages currently shown (grows per page).
    loaded: usize,
    /// Older messages exist beyond the window.
    has_more: bool,
    /// Row count at the previous refresh, to anchor scroll
    /// after older messages are prepended.
    shown: usize,
    /// A load-older is waiting for its refresh to anchor.
    anchor_pending: bool,
    /// Monotonic triggers the UI watches to scroll.
    bottom_trigger: i32,
    anchor_trigger: i32,
}

/// Shared state behind the Slint callbacks.
pub struct AppState {
    store: Arc<Store>,
    session: Arc<MessagingSession>,
    node_tx: tokio::sync::mpsc::Sender<NodeRequest>,
    runtime: tokio::runtime::Runtime,
    data_dir: PathBuf,
    store_key: [u8; 32],
    identity: PersistedIdentity,
    /// Identity fingerprint (for display and safety numbers).
    fingerprint: String,
    /// Local peer id for messaging: the P2P endpoint id. The
    /// messaging layer keys ratchets and senders by endpoint id, so
    /// the session is built on this, not on the fingerprint.
    local_peer_id: String,
    current_conversation: Mutex<Option<Uuid>>,
    message_window: Mutex<MessageWindow>,
    chat_peer: Mutex<HashMap<String, String>>,
    chat_id: Mutex<HashMap<String, Uuid>>,
    reply_to: Mutex<Option<Uuid>>,
    reply_context: Mutex<String>,
    call: Mutex<Option<CallSession>>,
    peer_connection: Mutex<Option<std::sync::Arc<dyn PeerConnection>>>,
    /// Group call (mesh, caps video 4 / audio 8): session,
    /// per-leg peer connections, pending invite. Never live
    /// alongside a 1:1 call.
    group_call: Mutex<group_call_app::GroupCallManager>,
    /// Mesh VPN TUN loop, when started (Android service fd /
    /// desktop tun). `None` = VPN off; UI must not claim
    /// otherwise.
    mesh_vpn: Mutex<Option<mesh_vpn_app::MeshVpnLoop>>,
    known_peers: Mutex<HashMap<String, iroh::EndpointAddr>>,
    /// Peers' public identities (hybrid signing + KEM public
    /// keys), learned from the app-layer public-identity exchange
    /// and persisted in the encrypted store. The real handshake
    /// needs these keys; an invite carries only the fingerprint,
    /// never the keys themselves.
    peer_identities: Mutex<HashMap<String, PublicIdentity>>,
    /// Identity fingerprints expected for peers, from v2 invites
    /// and mDNS TXT records. An exchanged identity whose
    /// fingerprint does not match the expected one is rejected.
    expected_fingerprints: Mutex<HashMap<String, String>>,
    /// LAN peers discovered by the mDNS browser, keyed by
    /// endpoint id hex. Empty when nothing is on the LAN (or when
    /// mDNS is unavailable); never faked.
    lan_peers: Mutex<HashMap<String, PeerInfo>>,
    /// Whether the mDNS browser started successfully.
    mdns_available: Mutex<bool>,
    /// Why mDNS is unavailable, when it is: the exact error from
    /// `start_mdns` (daemon failed to start / advertisement failed
    /// / browse failed). `None` when mDNS is running.
    mdns_error: Mutex<Option<String>>,
    /// Whether the Android Wi-Fi multicast lock is held (Android
    /// only in effect; always `true` elsewhere). A running daemon
    /// without the lock discovers nothing on Android.
    mdns_lock_held: Mutex<bool>,
    /// Current mDNS (LAN discovery) status text for the Settings
    /// page: the three-state snapshot ("down" / "up but joined
    /// no LAN interface" / "working on <iface>") plus the
    /// multicast-lock state (see `mdns_status_from_snapshot`).
    /// Set after `start_mdns` and refreshed by the node task
    /// from the daemon snapshot (see `refresh_mdns_status`).
    mdns_status: Mutex<String>,
    /// Handshake frames that arrived before the sender's public
    /// identity did, keyed by peer id: processed as soon as the
    /// identity exchange lands.
    pending_handshake_frames: Mutex<HashMap<String, Vec<u8>>>,
    /// Peers with a handshake Initiate sent and a Respond awaited.
    handshake_inflight: Mutex<HashSet<String>>,
    /// Typing indicators received from peers, keyed by
    /// conversation id: (peer's display name, action, when it
    /// arrived). A peer is shown as typing for 6 s after its
    /// last active frame, or until a stopped frame clears it
    /// (see [`sync_typing_ui`]).
    peer_typing: Mutex<HashMap<Uuid, (String, TypingAction, std::time::Instant)>>,
    /// Receipt / seen times for our outgoing messages
    /// (delivered / read / viewed / played, per peer), persisted
    /// in the encrypted store. This is what makes the Signal-style
    /// "Seen HH:MM" caption honest: times come only from
    /// authenticated receipts / seen-event frames, never from
    /// the local clock at render time.
    seen_book: Mutex<SeenBook>,
    /// Contact relationships (request/accept), persisted in
    /// the encrypted store (see contact_presence).
    contact_book: Mutex<aether_messaging::contact::ContactBook>,
    /// Authenticated presence heartbeats, persisted in the
    /// encrypted store; never fake online.
    presence_tracker: Mutex<aether_messaging::presence::PresenceTracker>,
    /// Per-peer heartbeat throttles (battery-policy cadence /
    /// state change).
    presence_heartbeats: Mutex<HashMap<String, aether_messaging::presence::PresenceHeartbeat>>,
    /// Current battery-aware node schedule (see
    /// `battery_node`): drives DHT republish cadence, presence
    /// heartbeat interval, LAN re-registration checks and the
    /// peer-helping gate. Re-evaluated by the node task.
    node_schedule: Mutex<battery_node::NodeSchedule>,
    /// Last battery-policy evaluation (millis).
    last_battery_check_millis: Mutex<u64>,
    /// Live 24-hour stories (ours + received), persisted in
    /// the encrypted store (see stories_app).
    story_book: Mutex<aether_messaging::stories::StoryBook>,
    /// Call history book + live calls, persisted in the
    /// encrypted store (see calls_app).
    call_history: Mutex<calls_app::CallHistoryState>,
    /// Story viewer cursor: (author peer id, index).
    story_cursor: Mutex<Option<(String, usize)>>,
    /// Last typing indicator we sent: (conversation, typing,
    /// when). Throttles repeat `typing: true` frames while the
    /// user keeps typing, so the peer is not sent one frame per
    /// keystroke (see [`send_typing`]).
    typing_sent: Mutex<Option<(Uuid, bool, std::time::Instant)>>,
    /// Group keys waiting for a 1:1 session with the member:
    /// (group id, member peer id). Flushed when a handshake with
    /// that member completes.
    pending_group_keys: Mutex<Vec<(Uuid, String)>>,
    /// Peer ids picked for the group being created or edited in
    /// the Create Group screen.
    group_draft_members: Mutex<Vec<String>>,
    /// Group being edited, if any (`None` while creating a new one).
    group_draft_id: Mutex<Option<Uuid>>,
    extra_settings: Mutex<ExtraSettings>,
    /// Current DHT discovery status text (see [`DhtStatus`]),
    /// for the Settings page: the full message (`"DHT discovery
    /// is off — …"` when disabled, `"DHT discovery is working"`
    /// / `"DHT discovery unavailable — <reason>"` when enabled).
    /// Set at startup from the bound node and refreshed by the
    /// node task whenever a lookup changes it.
    dht_status: Mutex<String>,
    /// Last prekey status text pushed to Settings (EN form;
    /// localised on push), for change-only updates.
    prekey_status: Mutex<String>,
    last_prekey_status_check_millis: Mutex<u64>,
    /// Peers whose DHT lookup recently found nothing, with when
    /// the lookup failed: a failed lookup is not retried until
    /// the entry expires (see `DHT_LOOKUP_NEGATIVE_TTL`), so a
    /// peer whose record has not propagated yet does not stall
    /// every send. The dial itself is unaffected — it still
    /// resolves through iroh's address lookup while connecting.
    dht_lookup_negative: Mutex<HashMap<String, std::time::Instant>>,
    /// In-progress incoming file transfers: transfer id ->
    /// (reassembler, header if it has arrived yet). Chunks can
    /// arrive before the header (separate streams), so the header
    /// is optional until it shows up.
    reassemblers: Mutex<HashMap<Uuid, (Reassembler, Option<FileHeader>)>>,
    /// Voice-note recording in progress, if any (stop flag + start
    /// time). The capture thread owns the microphone and encodes
    /// Opus frames until the flag is set.
    voice_recording: Mutex<Option<VoiceRecording>>,
    /// A QR-code scan in progress, if any (stop flag; the scan
    /// thread owns the camera and decodes frames until the flag
    /// is set, a code decodes, or the 60 s timeout hits). `None`
    /// when not scanning — the same stop-flag pattern as
    /// `VoiceRecording`.
    qr_scan: Mutex<Option<QrScanSession>>,
    /// Voice-note playback in progress, if any (stop flag + the
    /// message id being played, so the UI can show its state).
    voice_playing: Mutex<Option<VoicePlayback>>,
    /// An incoming call offer that has not been answered or declined
    /// yet. Offers are NOT auto-answered: the call page shows an
    /// accept / decline panel until the user chooses.
    pending_call_offer: Mutex<Option<PendingCallOffer>>,
    /// Push-notification manager: `UnifiedPush` registration state,
    /// per-peer push endpoints, the wake-ping throttle, the
    /// message notifier and the incoming-call ringtone
    /// (see [`crate::push`]). Built at startup; the state
    /// lives in the encrypted store (audit C5).
    push: PushManager,
    /// Live media pipeline for the current call (mic -> Opus ->
    /// audio track, remote audio -> speaker, camera/screen -> local
    /// preview), if one started. Stopped when the call ends.
    media_pipeline: Mutex<Option<Arc<MediaPipeline>>>,
    /// Set by the WebRTC layer when the peer connection reaches
    /// Connected; the node task polls it and marks the call
    /// connected (see `CallSession::mark_connected`). One flag is
    /// shared because there is only ever one call at a time; it is
    /// cleared when a call starts and when it ends.
    call_connected: Arc<AtomicBool>,
    /// When the current call connected (ICE reached Connected,
    /// see `poll_call_and_mdns`): the call-duration clock starts
    /// here, never when dialing starts. `None` before connect and
    /// after the call ends, so a stale timestamp can never time
    /// the next call.
    call_connected_at: Mutex<Option<std::time::Instant>>,
    /// The video tier the current call is actually running at
    /// (see [`CallVideoInfo`]), resolved when the call's media
    /// is set up. `None` when no call is running; cleared when
    /// the call ends, so a stale tier can never describe the
    /// next call.
    call_video: Mutex<Option<CallVideoInfo>>,
    /// Whether the peer is sharing their screen right now, from
    /// the `CallSignaling::ScreenShare` message the peer sends
    /// when toggling screen share. Cleared when the call ends.
    remote_sharing_screen: AtomicBool,
    /// Whether the live call routes peer audio to the
    /// loudspeaker (Android `AudioManager` speakerphone). True
    /// by default: calls used to play through the loudspeaker
    /// (`AAudio` Media usage), and call mode on its own routes to
    /// the earpiece. Set to true when a call starts
    /// (`setup_call_media`), flipped by the call screen's
    /// Speaker button; only the Android button reads it (the
    /// button is hidden on desktop, which has no `AudioManager`).
    call_speakerphone: AtomicBool,
    /// mDNS discovery handle, kept alive in app state: dropping it
    /// unregisters the advertisement and stops browsing. The node
    /// task re-registers through it when the node's direct
    /// addresses arrive or change.
    mdns_discovery: Mutex<Option<MdnsDiscovery>>,
    /// Full name of the current mDNS registration, for
    /// re-registration (see `reregister_mdns_if_needed`).
    mdns_fullname: Mutex<Option<String>>,
    /// Port the current mDNS registration advertises.
    mdns_port: Mutex<u16>,
    /// Last time the offline queue was flushed (millis).
    last_queue_flush_millis: Mutex<u64>,
    /// Last time pending reaction deliveries and pending
    /// per-member group deliveries were retried (millis).
    last_retry_flush_millis: Mutex<u64>,
    /// Last time mDNS registration was checked (millis).
    last_mdns_check_millis: Mutex<u64>,
    /// Last time the mDNS status snapshot was taken (millis).
    last_mdns_status_check_millis: Mutex<u64>,
    /// Live-location shares in progress (ours and peers'), in
    /// memory only: a share ends on restart by design, and
    /// coordinates are never persisted or logged (see
    /// `aether_messaging::location`).
    location_tracker: Mutex<aether_messaging::location::LiveLocationTracker>,
    /// The GPS fix the user last fetched with "Use my location",
    /// if any. The share handler only applies it when the
    /// coordinates in the fields still match it (see
    /// [`aether_messaging::location::LocationFix::matches`]) —
    /// editing the fields after a fix falls back to manual, so a
    /// fix can never silently become a different position.
    /// Cleared after a share is sent.
    pending_location_fix: Mutex<Option<aether_messaging::location::LocationFix>>,
    /// Last time due scheduled messages were sent (millis).
    last_scheduled_flush_millis: Mutex<u64>,
    /// Last time expired disappearing messages were swept (millis).
    last_disappearing_sweep_millis: Mutex<u64>,
    /// Message id being edited, if the composer holds an edit
    /// instead of a new message. Set by the Edit action, cleared
    /// on send or cancel.
    editing_message_id: Mutex<Option<String>>,
    /// Message id awaiting a forward target, if the user picked
    /// Forward and has not chosen a chat yet. Set by the Forward
    /// action, cleared once the forward is sent or cancelled.
    forwarding_message_id: Mutex<Option<String>>,
    /// Last time the composer draft was saved (millis), so typing
    /// saves at most once per 500 ms.
    last_draft_save_millis: Mutex<u64>,
    /// In-progress incoming file downloads, keyed by transfer id:
    /// (message id, bytes received, total bytes, last UI refresh
    /// millis). The message row shows the progress from this map
    /// until the transfer finalizes.
    downloads: Mutex<HashMap<Uuid, (String, u64, u64, u64)>>,
    /// Installed sticker packs (bundled + user-installed),
    /// hydrated from the store at startup and persisted back on
    /// install / uninstall (see `aether_media::StickerPackStore`).
    sticker_packs: Mutex<aether_media::StickerPackStore>,
    /// DHT discovery handle for global endpoint-id search, when
    /// DHT is on. Cloned from the node when the node task starts;
    /// `None` while DHT is off or before the node starts.
    dht: Mutex<Option<aether_p2p::DhtDiscovery>>,
    /// In-progress video-note recording (stop flag + start time),
    /// mirroring `voice_recording`.
    video_note_recording: Mutex<Option<VideoRecording>>,
    /// Video-note playback in progress, if any (stop flag + the
    /// message id being played, so the UI can show its state).
    /// Mirrors `voice_playing`.
    video_note_playing: Mutex<Option<VideoNotePlayback>>,
    /// Current frame of the video note being played (message id,
    /// decoded RGBA picture, progress 0.0..=1.0), so
    /// `refresh_messages` can keep showing it when the message
    /// list rebuilds.
    video_note_frame: Mutex<Option<VideoNoteFrameState>>,
    /// First-frame thumbnails of video notes, by media id, as
    /// decoded RGBA pictures (not Slint images — see
    /// [`VideoNoteFrameState`]), so the bubble shows a still
    /// before playback without decoding the keyframe on every
    /// message refresh.
    video_note_thumbs: Mutex<HashMap<String, VideoFrame>>,
    /// Peer-relay router/client state + custody store +
    /// pending deposits (see relay_forward_app). Consent
    /// defaults off; nothing relays or carries unprompted.
    relay_forward: Mutex<relay_forward_app::RelayForwardState>,
    /// Rendezvous/prekey lifecycle state (announce/publish
    /// timers, fetched bundles, advertisements).
    rendezvous: Mutex<rendezvous_app::RendezvousState>,
}

/// What the call screen shows about the current call's video:
/// the tier the encoder is actually running at, whether video
/// can be sent at all on this device, and the fallback notice
/// when the running tier is not the tier the user asked for.
/// Built once in `setup_call_media` from the saved quality
/// setting and the platform caps, so the status line can never
/// describe a tier the encoder is not running.
#[derive(Clone, Debug)]
struct CallVideoInfo {
    /// Label of the tier the encoder runs at ("720p", "1080p",
    /// "4k", "4k60", or "device maximum").
    tier_label: String,
    /// Whether video can be sent on this device. `false` means
    /// the call is audio-only with a local preview (no VP8
    /// encoder on this device — the capability probe found
    /// none); the notice then carries the reason.
    send_available: bool,
    /// Why the running tier differs from the request, if it
    /// does — e.g. "4K not supported on this device — using
    /// 1080p". `None` when the request is honoured exactly.
    notice: Option<String>,
}

/// A voice-note recording in progress.
struct VoiceRecording {
    /// Set by the UI thread to stop the capture thread.
    stop: Arc<AtomicBool>,
    /// When the recording started (millis), for the on-screen timer.
    started_millis: u64,
}

/// In-progress video-note recording: the same stop flag + start
/// time as [`VoiceRecording`], for the camera thread.
struct VideoRecording {
    /// Set by the UI thread to stop the capture thread.
    stop: Arc<AtomicBool>,
    /// When the recording started (millis), for the on-screen timer.
    started_millis: u64,
}

/// A voice-note playback in progress.
struct VoicePlayback {
    /// Set by the UI thread to stop the playback thread.
    stop: Arc<AtomicBool>,
    /// Message id of the voice note being played.
    message_id: String,
}

/// A video-note playback in progress: the same stop-flag +
/// message-id shape as [`VoicePlayback`], for the in-bubble
/// player.
struct VideoNotePlayback {
    /// Set by the UI thread to stop the playback thread.
    stop: Arc<AtomicBool>,
    /// Message id of the video note being played.
    message_id: String,
}

/// Current frame of the video note being played, for
/// `refresh_messages`: the message id it belongs to, the decoded
/// picture in RGBA form, and the playback progress 0.0..=1.0.
/// The picture is a [`VideoFrame`], not a Slint image:
/// `slint::Image` is not `Send`, so it must never live in
/// `AppState` — the UI thread builds the image from the frame.
struct VideoNoteFrameState {
    /// Message id of the video note being played.
    message_id: String,
    /// Current decoded picture, in RGBA form.
    frame: VideoFrame,
    /// Playback progress 0.0..=1.0.
    progress: f32,
}

/// A QR-code scan in progress (see [`wire_qr_scan`]).
struct QrScanSession {
    /// Set by the UI thread (Cancel) to stop the scan thread.
    stop: Arc<AtomicBool>,
}

/// An incoming call offer waiting for accept / decline.
struct PendingCallOffer {
    /// Caller peer id.
    peer_id: String,
    /// Dialable address for the caller (for the answer / hangup).
    addr: iroh::EndpointAddr,
    /// The SDP offer to answer if the user accepts.
    offer: aether_media::SdpOffer,
    /// Unix millis when the offer first arrived. The offer
    /// auto-expires one ring timeout after this (see
    /// [`expire_pending_call_offer`]); a re-offer from the
    /// same caller refreshes the SDP but never this clock,
    /// so a caller cannot ring forever by re-sending offers.
    received_millis: u64,
}

impl PendingCallOffer {
    /// Whether the ring timeout has run out by
    /// `now_millis`: the call becomes missed instead of
    /// waiting for accept / decline forever (the ringtone
    /// stopping at its own cap was never enough — the
    /// accept panel and the history entry stayed live).
    fn is_expired(&self, now_millis: u64) -> bool {
        ring_timeout_expired(self.received_millis, now_millis)
    }
}

/// Take the pending incoming offer when its ring timeout
/// has run out: stop the ringtone and record it as a
/// missed call. Returns the expired offer so the caller
/// can tell the caller (Hangup) in its own context — the
/// node-task poll sends async, the accept / decline taps
/// send sync. `None` while still ringable or absent.
fn expire_pending_call_offer(state: &Arc<AppState>) -> Option<PendingCallOffer> {
    let offer = {
        let mut guard = state.pending_call_offer.lock().ok()?;
        if guard
            .as_ref()
            .is_some_and(|offer| offer.is_expired(now_millis()))
        {
            guard.take()
        } else {
            None
        }
    }?;
    state.push.ringtone().stop_ringing();
    calls_app::finish_peer(
        state,
        &offer.peer_id,
        aether_messaging::call_history::CallEndReason::Timeout,
    );
    info!("incoming call from {} expired unanswered", offer.peer_id);
    Some(offer)
}

impl AppState {
    /// Dialable address for a peer, if one was learned from an invite.
    fn peer_addr(&self, peer_id: &str) -> Option<iroh::EndpointAddr> {
        self.known_peers.lock().ok()?.get(peer_id).cloned()
    }

    /// Whether DHT discovery is on (see
    /// [`ExtraSettings::use_dht`]). On by default.
    fn dht_enabled(&self) -> bool {
        self.extra_settings.lock().is_ok_and(|guard| guard.use_dht)
    }

    /// Whether a transfer of `size_bytes` is bulk-deferred by
    /// the current battery/network schedule (saver, critical
    /// or metered): it stays queued and the offline-queue
    /// flush sends it once conditions improve. Small
    /// messages are never deferred.
    fn bulk_deferred(&self, size_bytes: u64) -> bool {
        self.node_schedule
            .lock()
            .is_ok_and(|schedule| schedule.should_defer_bulk(size_bytes))
    }

    /// Current DHT status text for the Settings page (see the
    /// `dht_status` field); empty only when the state was built
    /// without a node.
    fn dht_status_text(&self) -> String {
        self.dht_status
            .lock()
            .map_or_else(|_| String::new(), |guard| guard.clone())
    }

    /// Refresh the stored DHT status from the node; returns the
    /// new text when it changed, so the node task can push it to
    /// the UI. The status moves `NotStarted` -> `Ready` /
    /// `Unavailable` as lookups answer (or fail), and the
    /// diagnostics summary moves with every lookup and publish,
    /// so a single startup snapshot would go stale.
    fn refresh_dht_status(&self, node: &Node) -> Option<String> {
        let mut current = dht_status_full(node);
        if let Ok(schedule) = self.node_schedule.lock() {
            if let Some(line) = schedule.status_line(is_bn(self)) {
                current = format!("{current} · {line}");
            }
        }
        let mut guard = self.dht_status.lock().ok()?;
        if *guard == current {
            return None;
        }
        guard.clone_from(&current);
        Some(current)
    }

    /// Refresh the prekey status for Settings; returns the new
    /// `(en, bn)` text when it changed. Throttled to 30 s:
    /// reading the pool goes through `with_prekey_store`, which
    /// persists a snapshot, so this must never run per loop.
    fn refresh_prekey_status(&self) -> Option<(String, String)> {
        const PREKEY_STATUS_REFRESH_INTERVAL_MILLIS: u64 = 30_000;
        let now = now_millis();
        let last = self
            .last_prekey_status_check_millis
            .lock()
            .ok()
            .map_or(0, |guard| *guard);
        if now.saturating_sub(last) < PREKEY_STATUS_REFRESH_INTERVAL_MILLIS {
            return None;
        }
        if let Ok(mut guard) = self.last_prekey_status_check_millis.lock() {
            *guard = now;
        }
        let (en, bn) = rendezvous_app::status_text(self);
        let mut guard = self.prekey_status.lock().ok()?;
        if *guard == en {
            return None;
        }
        guard.clone_from(&en);
        Some((en, bn))
    }

    /// Current mDNS status text for the Settings page (see the
    /// `mdns_status` field); `"LAN discovery is starting…"`
    /// before `start_mdns` has run.
    fn mdns_status_text(&self) -> String {
        self.mdns_status
            .lock()
            .map_or_else(|_| String::new(), |guard| guard.clone())
    }

    /// Refresh the stored mDNS status from a fresh daemon
    /// snapshot; returns the new text when it changed, so the
    /// node task can push it to the UI. Throttled to one snapshot
    /// every 30 s: the snapshot blocks up to 2 s on the daemon's
    /// reply, and the daemon state only changes when interfaces
    /// come and go. Returns `None` when no discovery handle
    /// exists yet (mDNS never started) or when the text is
    /// unchanged.
    fn refresh_mdns_status(&self) -> Option<String> {
        const MDNS_STATUS_REFRESH_INTERVAL_MILLIS: u64 = 30_000;
        let now = now_millis();
        let last = self
            .last_mdns_status_check_millis
            .lock()
            .ok()
            .map_or(0, |guard| *guard);
        if now.saturating_sub(last) < MDNS_STATUS_REFRESH_INTERVAL_MILLIS {
            return None;
        }
        if let Ok(mut guard) = self.last_mdns_status_check_millis.lock() {
            *guard = now;
        }
        let lock_held = self.mdns_lock_held.lock().is_ok_and(|guard| *guard);
        let current = match local_network_denied_text(self) {
            Some(text) => text,
            None => self.mdns_discovery.lock().ok().and_then(|guard| {
                guard
                    .as_ref()
                    .and_then(MdnsDiscovery::daemon_status)
                    .map(|status| mdns_status_from_snapshot(&status, lock_held))
            })?,
        };
        let mut guard = self.mdns_status.lock().ok()?;
        if *guard == current {
            return None;
        }
        guard.clone_from(&current);
        Some(current)
    }

    /// Remember a peer's dialable address (from an invite, LAN
    /// discovery, or a DHT lookup) and persist it, so the next
    /// launch and the next send already know it. The persisted
    /// The known-peers map is re-encoded whole, as in
    /// `add_contact`, so a v2 fingerprint is never dropped by
    /// recording one peer.
    fn remember_peer_addr(&self, peer_id: &str, addr: &iroh::EndpointAddr) {
        let fingerprints = self
            .expected_fingerprints
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        if let Ok(mut peers) = self.known_peers.lock() {
            if peers.get(peer_id) == Some(addr) {
                return;
            }
            peers.insert(peer_id.to_string(), addr.clone());
            let text: HashMap<String, String> = peers
                .iter()
                .map(|(id, addr)| {
                    let fingerprint = fingerprints.get(id).map(String::as_str);
                    (id.clone(), invite_text_for(addr, fingerprint))
                })
                .collect();
            if let Err(e) = save_known_peers(&self.store, &self.data_dir, &text) {
                warn!("could not persist known peers: {e}");
            }
        }
    }

    /// Look a peer up by endpoint id through the node's DHT
    /// discovery, and cache the address when one is found. This
    /// is the dial-by-ID path: a peer with no known address (a
    /// bare endpoint id, or a peer whose invite was lost) is
    /// resolved here instead of failing outright — but only when
    /// DHT discovery is on (it is on by default; turning it off
    /// in Settings disables this path). Returns `None` when DHT
    /// is off (immediately, no wait), when the id is not a valid
    /// endpoint id, when the lookup recently failed for this peer
    /// (see `dht_lookup_negative`), when the node task is gone,
    /// or when the DHT answers nothing for the id. Never a fake
    /// address: `None` means "unknown", and the caller falls back
    /// to the id-only address (which still resolves through
    /// iroh's address lookup while dialing) or waits, as before.
    fn lookup_peer_via_dht(&self, peer_id: &str) -> Option<iroh::EndpointAddr> {
        if !self.dht_enabled() {
            return None;
        }
        let peer: iroh::EndpointId = peer_id.parse().ok()?;
        if let Ok(guard) = self.dht_lookup_negative.lock() {
            if let Some(when) = guard.get(peer_id) {
                if when.elapsed() < DHT_LOOKUP_NEGATIVE_TTL {
                    return None;
                }
            }
        }
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let found = self.runtime.block_on(async {
            if self
                .node_tx
                .send(NodeRequest::LookupPeer {
                    peer_id: peer,
                    done: done_tx,
                })
                .await
                .is_err()
            {
                return None;
            }
            match tokio::time::timeout(DHT_APP_LOOKUP_TIMEOUT + Duration::from_secs(2), done_rx)
                .await
            {
                Ok(Ok(addr)) => addr,
                _ => None,
            }
        });
        let Some(addr) = found else {
            if let Ok(mut guard) = self.dht_lookup_negative.lock() {
                guard.insert(peer_id.to_string(), std::time::Instant::now());
            }
            info!("DHT lookup found nothing for {peer_id}");
            return None;
        };
        self.remember_peer_addr(peer_id, &addr);
        info!("DHT lookup found {peer_id}");
        Some(addr)
    }

    /// Send one frame over P2P from a synchronous context (the
    /// Slint UI thread). Returns `true` on success.
    fn send_envelope(&self, addr: &iroh::EndpointAddr, payload: &[u8]) -> bool {
        self.runtime
            .block_on(self.send_envelope_async(addr, payload))
    }

    /// Send one frame over P2P from an async context, via the node
    /// task. Returns `true` when the node task confirmed delivery.
    async fn send_envelope_async(&self, addr: &iroh::EndpointAddr, payload: &[u8]) -> bool {
        matches!(
            self.send_envelope_async_outcome(addr, payload).await,
            SendOutcome::Sent
        )
    }

    /// Send one frame over P2P from an async context, via the node
    /// task, and report what the attempt established. A caller
    /// that must know whether the peer is definitely unreachable
    /// (a call offer, where silence means 45 s of ringing) uses
    /// this instead of [`Self::send_envelope_async`], which
    /// conflates a definite dial failure with a timeout.
    async fn send_envelope_async_outcome(
        &self,
        addr: &iroh::EndpointAddr,
        payload: &[u8],
    ) -> SendOutcome {
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let request = NodeRequest::Send {
            addr: addr.clone(),
            payload: payload.to_vec(),
            done: done_tx,
        };
        if self.node_tx.send(request).await.is_err() {
            return SendOutcome::NodeGone;
        }
        // Bound the wait: the node task dials the peer to send, and
        // a dial to an unreachable peer can take seconds; without a
        // timeout a caller waiting here would hang indefinitely.
        // The node task keeps the request and may still complete
        // it — the caller just stops waiting and treats the send
        // as unconfirmed.
        match tokio::time::timeout(std::time::Duration::from_secs(10), done_rx).await {
            Ok(Ok(true)) => SendOutcome::Sent,
            Ok(Ok(false)) => SendOutcome::Failed,
            Ok(Err(_)) => SendOutcome::NodeGone,
            Err(_) => SendOutcome::TimedOut,
        }
    }

    /// Send a text message through the node task (ratchet
    /// encryption, node send, Sent marking). Returns `None` when the
    /// message was sent, or the error text. A transport failure
    /// after persistence leaves the message Queued in the store.
    /// `expires_at_millis` is the disappearing-message expiry for
    /// this message (`None` when the conversation's timer is off).
    fn send_text_via_node(
        &self,
        addr: &iroh::EndpointAddr,
        conversation_id: Uuid,
        text: &str,
        expires_at_millis: Option<u64>,
    ) -> Option<String> {
        self.runtime.block_on(async {
            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            let request = NodeRequest::SendText {
                addr: addr.clone(),
                conversation_id,
                text: text.to_string(),
                expires_at_millis,
                done: done_tx,
            };
            if self.node_tx.send(request).await.is_err() {
                return Some("P2P node task is not running".to_string());
            }
            // Bound the wait like `send_envelope_async`: the node
            // task's dial has no timeout of its own, and an
            // unbounded wait here used to freeze the UI thread.
            // The message was already persisted as Queued before
            // the dial, so timing out here only reports it queued;
            // the node task may still deliver it, and the offline
            // queue flush retries it.
            match tokio::time::timeout(std::time::Duration::from_secs(10), done_rx).await {
                Ok(received) => {
                    received.unwrap_or(Some("P2P node task stopped while sending".to_string()))
                }
                Err(_) => Some(
                    "P2P send timed out after 10s — the message stays Queued and the queue flush retries it"
                        .to_string(),
                ),
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Peer public identities and the real handshake
// ---------------------------------------------------------------------------
//
// The old static-DH adapter is gone: it derived a shared secret from
// the peers' long-term endpoint keys with no fresh key material and
// no authentication, and `MessagingSession::establish_session` no
// longer accepts it. Sessions now start with the real hybrid KEM +
// Noise handshake (`MessagingSession::establish_session` /
// `accept_session` / `complete_session`), which needs the peer's
// hybrid KEM + signing public keys.
//
// Those keys do not come from an invite: an invite carries only the
// endpoint id and, in v2, the identity fingerprint. The keys are
// exchanged in the clear over P2P first — public keys are public —
// in a small JSON frame (`IdentityExchangeFrame`); the fingerprint
// from the v2 invite or the mDNS TXT record is then checked against
// the exchanged identity, so a key that does not match the
// fingerprint the user was given is rejected outright. When no
// fingerprint was ever exchanged (v1 invite), the first exchange is
// trust-on-first-use and the safety number — computed from the
// exchanged fingerprint — is what the user verifies out of band.
// Exchanged identities are persisted in the encrypted store, so
// a handshake can start immediately on the next launch.

/// App-layer public-identity exchange frame: our public identity
/// (hybrid signing + KEM public keys, hex of `PublicIdentity`
/// bytes) so the peer can run the real handshake against our keys —
/// and we can run it against theirs.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct IdentityExchangeFrame {
    /// Always `"aether-public-identity-v1"`.
    kind: String,
    /// Sender's endpoint id hex.
    peer_id: String,
    /// Hex of `PublicIdentity` bytes (`YZPB02` format).
    identity_hex: String,
}

/// Sealed group metadata: everything a member needs to list a
/// group, carried only inside group-key encryption
/// (`seal_group_metadata`). Never plaintext on the wire.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct GroupKeyMetadata {
    /// Group (conversation) id.
    group_id: String,
    /// Sender's endpoint id hex (must match transport peer).
    sender: String,
    /// Group title.
    title: String,
    /// Group members (peer ids).
    members: Vec<String>,
    /// Whether this is a broadcast channel.
    #[serde(default)]
    is_channel: bool,
    /// Owner peer id, if tracked.
    #[serde(default)]
    owner_id: Option<String>,
    /// Admin peer ids.
    #[serde(default)]
    admins: Vec<String>,
}

/// App-layer group-key distribution frame (sealed sender, v2):
/// no group id, sender, title or member list in plaintext — the
/// key is ratchet-encrypted and the metadata is group-key-sealed.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct GroupKeyFrame {
    /// Always `"aether-group-key-v2"`.
    kind: String,
    /// Key epoch the key belongs to.
    epoch: u32,
    /// Hex of the ratchet-encrypted group key bytes.
    key_hex: String,
    /// Hex of the group-key-sealed [`GroupKeyMetadata`] JSON.
    metadata_hex: String,
}

/// Sealed group-message inner plaintext: sender + text, inside
/// group-key encryption. The outer frame names neither.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct GroupMessageInner {
    /// Sender's endpoint id hex (must match transport peer).
    sender: String,
    /// Message text.
    text: String,
}

/// App-layer group-message frame (sealed sender, v2): only the
/// epoch and ciphertext travel in plaintext. No group id, no
/// sender — the receiver identifies the group by AEAD trial and
/// the sender from inside the ciphertext.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct GroupMessageFrame {
    /// Always `"aether-group-message-v2"`.
    kind: String,
    /// Key epoch the ciphertext was encrypted under.
    epoch: u32,
    /// Hex of the group-encrypted [`GroupMessageInner`] JSON.
    ciphertext_hex: String,
}

/// Build a sealed group-message frame for `text`.
fn sealed_group_message_frame(
    state: &AppState,
    conversation_id: Uuid,
    text: &str,
) -> anyhow::Result<GroupMessageFrame> {
    let inner = GroupMessageInner {
        sender: state.local_peer_id.clone(),
        text: text.to_string(),
    };
    let (epoch, ciphertext) = state
        .session
        .encrypt_group_message(conversation_id, &serde_json::to_vec(&inner)?)?;
    Ok(GroupMessageFrame {
        kind: "aether-group-message-v2".to_string(),
        epoch,
        ciphertext_hex: hex_encode(&ciphertext),
    })
}

/// Serialised bytes of a public identity, in the same format as
/// `Identity::public_identity_bytes`: magic `"YZPB02"`, then two
/// u32 little-endian length-prefixed fields (signing public key,
/// then KEM public key). Parse with `PublicIdentity::from_bytes`.
fn public_identity_bytes(identity: &PublicIdentity) -> Vec<u8> {
    let mut out = b"YZPB02".to_vec();
    for field in [&identity.signing_public, &identity.kem_public] {
        out.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(field);
    }
    out
}

/// Load peer id -> public identity mappings from the encrypted
/// store, migrating (and deleting) a legacy plaintext
/// `peer-identities.json` on first load. Unknown or corrupt
/// entries are skipped, never guessed.
fn load_peer_identities(store: &Store, data_dir: &Path) -> HashMap<String, PublicIdentity> {
    let map: HashMap<String, String> = match store.get_app_state(APP_STATE_PEER_IDENTITIES) {
        Ok(Some(map)) => {
            remove_legacy_side_file(data_dir, "peer-identities.json");
            map
        }
        Ok(None) => {
            let map: HashMap<String, String> =
                read_legacy_side_file(data_dir, "peer-identities.json")
                    .and_then(|json| serde_json::from_slice(&json).ok())
                    .unwrap_or_default();
            if !map.is_empty() {
                if let Err(e) = store.put_app_state(APP_STATE_PEER_IDENTITIES, &map) {
                    warn!("could not migrate peer identities into encrypted store: {e}");
                } else {
                    remove_legacy_side_file(data_dir, "peer-identities.json");
                }
            } else {
                remove_legacy_side_file(data_dir, "peer-identities.json");
            }
            map
        }
        Err(e) => {
            warn!("could not load peer identities from encrypted store: {e}");
            HashMap::new()
        }
    };
    map.into_iter()
        .filter_map(|(peer_id, hex)| {
            hex_decode(&hex)
                .ok()
                .and_then(|bytes| PublicIdentity::from_bytes(&bytes).ok())
                .map(|identity| (peer_id, identity))
        })
        .collect()
}

/// Save peer id -> public identity mappings into the encrypted
/// store (hex of `PublicIdentity` bytes), deleting any legacy
/// plaintext `peer-identities.json`.
fn save_peer_identities(
    store: &Store,
    data_dir: &Path,
    identities: &HashMap<String, PublicIdentity>,
) {
    let map: HashMap<String, String> = identities
        .iter()
        .map(|(peer_id, identity)| {
            (
                peer_id.clone(),
                hex_encode(&public_identity_bytes(identity)),
            )
        })
        .collect();
    match store.put_app_state(APP_STATE_PEER_IDENTITIES, &map) {
        Ok(()) => remove_legacy_side_file(data_dir, "peer-identities.json"),
        Err(e) => warn!("could not persist peer identities: {e}"),
    }
}

/// Load expected identity fingerprints for peers: from the
/// encrypted store (migrating and deleting a legacy plaintext
/// `peer-fingerprints.json` on first load), plus any v2 invite
/// stored in the known-peers map.
fn load_expected_fingerprints(
    store: &Store,
    data_dir: &Path,
    known_peers: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut fingerprints: HashMap<String, String> =
        match store.get_app_state(APP_STATE_PEER_FINGERPRINTS) {
            Ok(Some(map)) => {
                remove_legacy_side_file(data_dir, "peer-fingerprints.json");
                map
            }
            Ok(None) => {
                let map: HashMap<String, String> =
                    read_legacy_side_file(data_dir, "peer-fingerprints.json")
                        .and_then(|json| serde_json::from_slice(&json).ok())
                        .unwrap_or_default();
                if !map.is_empty() {
                    if let Err(e) = store.put_app_state(APP_STATE_PEER_FINGERPRINTS, &map) {
                        warn!("could not migrate peer fingerprints into encrypted store: {e}");
                    } else {
                        remove_legacy_side_file(data_dir, "peer-fingerprints.json");
                    }
                } else {
                    remove_legacy_side_file(data_dir, "peer-fingerprints.json");
                }
                map
            }
            Err(e) => {
                warn!("could not load peer fingerprints from encrypted store: {e}");
                HashMap::new()
            }
        };
    for (peer_id, invite) in known_peers {
        if let Ok(parsed) = KnownPeerCache::parse_invite_full(invite) {
            if let Some(fingerprint) = parsed.identity_fingerprint {
                fingerprints.insert(peer_id.clone(), fingerprint);
            }
        }
    }
    fingerprints
}

/// Save expected identity fingerprints into the encrypted
/// store, deleting any legacy plaintext
/// `peer-fingerprints.json`.
fn save_expected_fingerprints(
    store: &Store,
    data_dir: &Path,
    fingerprints: &HashMap<String, String>,
) {
    match store.put_app_state(APP_STATE_PEER_FINGERPRINTS, fingerprints) {
        Ok(()) => remove_legacy_side_file(data_dir, "peer-fingerprints.json"),
        Err(e) => warn!("could not persist expected fingerprints: {e}"),
    }
}

/// Record the identity fingerprint expected for a peer (from a v2
/// invite or an mDNS TXT record) and persist it.
fn record_expected_fingerprint(state: &AppState, peer_id: &str, fingerprint: &str) {
    let fingerprint = fingerprint.to_ascii_lowercase();
    let changed = match state.expected_fingerprints.lock() {
        Ok(mut guard) => {
            if guard.get(peer_id).is_some_and(|old| old == &fingerprint) {
                false
            } else {
                guard.insert(peer_id.to_string(), fingerprint);
                true
            }
        }
        Err(_) => false,
    };
    if changed {
        if let Ok(guard) = state.expected_fingerprints.lock() {
            save_expected_fingerprints(&state.store, &state.data_dir, &guard);
        }
    }
}

impl AppState {
    /// A peer's exchanged public identity, if one has arrived.
    fn peer_public_identity(&self, peer_id: &str) -> Option<PublicIdentity> {
        self.peer_identities.lock().ok()?.get(peer_id).cloned()
    }

    /// The identity fingerprint expected for a peer, if a v2 invite
    /// or mDNS advertisement supplied one.
    fn expected_fingerprint(&self, peer_id: &str) -> Option<String> {
        self.expected_fingerprints
            .lock()
            .ok()?
            .get(peer_id)
            .cloned()
    }

    /// Whether a handshake Initiate is already in flight for a peer.
    fn handshake_inflight(&self, peer_id: &str) -> bool {
        self.handshake_inflight
            .lock()
            .is_ok_and(|guard| guard.contains(peer_id))
    }

    /// Mark a handshake Initiate as in flight for a peer.
    fn mark_handshake_inflight(&self, peer_id: &str) {
        if let Ok(mut guard) = self.handshake_inflight.lock() {
            guard.insert(peer_id.to_string());
        }
    }

    /// Clear a peer's in-flight handshake marker (completed,
    /// rejected, or timed out and safe to retry).
    fn clear_handshake_inflight(&self, peer_id: &str) {
        if let Ok(mut guard) = self.handshake_inflight.lock() {
            guard.remove(peer_id);
        }
    }

    /// Hand a handshake frame to the node task for sending. The
    /// node task owns the node, so the UI thread never dials.
    fn send_handshake_via_node_task(
        &self,
        addr: &iroh::EndpointAddr,
        frame: HandshakeFrame,
    ) -> bool {
        self.node_tx
            .blocking_send(NodeRequest::SendHandshake {
                addr: addr.clone(),
                frame,
            })
            .is_ok()
    }
}

/// The peer's KEM + signing public keys, from its exchanged public
/// identity.
///
/// # Errors
///
/// Returns an error when no public identity has been exchanged for
/// the peer yet, or the stored keys are malformed.
fn peer_keys(
    state: &AppState,
    peer_id: &str,
) -> anyhow::Result<(HybridKemPublicKey, HybridVerifyingKey)> {
    let identity = state
        .peer_public_identity(peer_id)
        .ok_or_else(|| anyhow::anyhow!("no public identity exchanged for peer {peer_id} yet"))?;
    let kem = HybridKemPublicKey::from_bytes(&identity.kem_public)
        .map_err(|e| anyhow::anyhow!("peer's KEM public key is malformed: {e}"))?;
    let sig = HybridVerifyingKey::from_bytes(&identity.signing_public)
        .map_err(|e| anyhow::anyhow!("peer's signing public key is malformed: {e}"))?;
    Ok((kem, sig))
}

/// Begin a session handshake with a peer, as initiator: run the
/// hybrid KEM + Noise handshake against the peer's exchanged public
/// keys and return the Initiate frame to send.
///
/// # Errors
///
/// Returns an error when the peer's keys are unknown or the
/// handshake cannot be started.
fn initiate_handshake(state: &AppState, peer_id: &str) -> anyhow::Result<HandshakeFrame> {
    let (kem, sig) = peer_keys(state, peer_id)?;
    // Prefer a prekey initiation when a fetched bundle is held:
    // the combined signed/one-time secret mixes into the ratchet
    // root. Without one, request a bundle for next time and run
    // the flagged legacy handshake — never silently pretend
    // forward secrecy the session does not have.
    let prekey = rendezvous_app::take_encapsulation(state, peer_id);
    if prekey.is_none() {
        rendezvous_app::request_bundle(state, peer_id);
        warn!(
            "handshake with {peer_id} has no fetched prekey bundle yet; legacy root, bundle requested"
        );
    }
    state
        .session
        .establish_session_with_prekey(peer_id, &kem, &sig, prekey)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Handle one incoming handshake frame's bytes for a peer: an
/// Initiate is accepted (returning the Respond frame to send back),
/// a Respond completes a handshake this side initiated (returning
/// `None`).
///
/// # Errors
///
/// Returns an error when the peer's keys are unknown or the
/// handshake step fails.
fn handle_handshake_bytes(
    state: &AppState,
    peer_id: &str,
    payload: &[u8],
) -> anyhow::Result<Option<HandshakeFrame>> {
    let (kem, sig) = peer_keys(state, peer_id)?;
    let peer: iroh::EndpointId = peer_id
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid peer id {peer_id}: {e}"))?;
    let frame = IncomingFrame {
        peer,
        payload: payload.to_vec(),
    };
    state
        .session
        .handle_handshake_frame(frame, &kem, &sig)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Take a handshake frame held for a peer while its public identity
/// was still missing, if one was stashed.
fn take_pending_handshake_frame(state: &AppState, peer_id: &str) -> Option<Vec<u8>> {
    state.pending_handshake_frames.lock().ok()?.remove(peer_id)
}

/// Record a peer's exchanged public identity, after checking it
/// against the fingerprint from their v2 invite or LAN
/// advertisement when one is known. Also fills in the contact's
/// safety number from the real keys when it is still missing.
///
/// # Errors
///
/// Returns an error when the identity's fingerprint does not match
/// the expected fingerprint: the keys are rejected, never stored.
fn note_peer_identity(
    state: &AppState,
    peer_id: &str,
    identity: &PublicIdentity,
) -> anyhow::Result<()> {
    if let Some(expected) = state.expected_fingerprint(peer_id) {
        if identity.fingerprint() != expected {
            anyhow::bail!(
                "identity fingerprint {} does not match the fingerprint from the invite / LAN advertisement ({expected})",
                identity.fingerprint()
            );
        }
    }
    let snapshot = match state.peer_identities.lock() {
        Ok(mut guard) => {
            if guard.get(peer_id) == Some(identity) {
                None
            } else {
                guard.insert(peer_id.to_string(), identity.clone());
                Some(guard.clone())
            }
        }
        Err(_) => None,
    };
    if let Some(snapshot) = snapshot {
        save_peer_identities(&state.store, &state.data_dir, &snapshot);
    }
    if let Ok(contacts) = state.store.list_contacts() {
        for mut contact in contacts {
            if contact.peer_id == peer_id && contact.safety_number.is_none() {
                contact.safety_number = Some(safety_number_from_public_identity(
                    &state.fingerprint,
                    identity,
                ));
                if let Err(e) = state.store.put_contact(&contact) {
                    warn!("could not store safety number: {e}");
                }
            }
        }
    }
    info!("public identity recorded for peer {peer_id}");
    Ok(())
}

/// Our public-identity exchange frame, as bytes.
fn identity_exchange_bytes(state: &AppState) -> anyhow::Result<Vec<u8>> {
    let identity = state.identity.identity()?;
    let frame = IdentityExchangeFrame {
        kind: "aether-public-identity-v1".to_string(),
        peer_id: state.local_peer_id.clone(),
        identity_hex: hex_encode(&identity.public_identity_bytes()),
    };
    Ok(serde_json::to_vec(&frame)?)
}

/// Send our public identity to a peer from a synchronous context
/// (the Slint UI thread), via the node task. Returns `true` when
/// the node task accepted the send.
fn send_public_identity(state: &AppState, addr: &iroh::EndpointAddr) -> bool {
    match identity_exchange_bytes(state) {
        Ok(bytes) => state.send_envelope(addr, &bytes),
        Err(e) => {
            warn!("could not build public identity frame: {e}");
            false
        }
    }
}

/// Send our public identity to a peer from an async context (the
/// node task). Returns `true` on success.
async fn send_public_identity_async(state: &AppState, addr: &iroh::EndpointAddr) -> bool {
    match identity_exchange_bytes(state) {
        Ok(bytes) => state.send_envelope_async(addr, &bytes).await,
        Err(e) => {
            warn!("could not build public identity frame: {e}");
            false
        }
    }
}

/// Establish the Double Ratchet session for a peer if none exists,
/// using the real hybrid KEM + Noise handshake.
///
/// The peer's public identity goes first (the responder needs our
/// keys to accept the Initiate frame); then the Initiate frame is
/// handed to the node task, which sends it with
/// `send_handshake_via_node`. When the peer's keys have not been
/// exchanged yet, our identity is sent so the peer can reply with
/// theirs, and the handshake starts when that reply lands — the
/// call still succeeds, because the contact itself is usable and
/// the session completes in the background.
///
/// # Errors
///
/// Returns an error only when the handshake itself cannot be
/// started (bad peer keys) or the node task is gone.
pub fn establish_peer_session(state: &AppState, peer_endpoint_id: &str) -> anyhow::Result<()> {
    if state.session.has_session(peer_endpoint_id) {
        return Ok(());
    }
    if state.handshake_inflight(peer_endpoint_id) {
        return Ok(());
    }
    let addr = match state.peer_addr(peer_endpoint_id) {
        // A known direct address: dial it, as today.
        Some(addr) if addr.ip_addrs().next().is_some() => addr,
        // No address at all, or an id-only address (a bare
        // endpoint id from a v1 invite, or a peer added by ID):
        // try the DHT lookup. When DHT is off this returns
        // `None` immediately and behaviour is exactly as before;
        // when it is on and the peer published, the resolved
        // address is cached and used. When the lookup finds
        // nothing, fall back to the id-only address if we have
        // one — dialing it still resolves through iroh's address
        // lookup (the DHT) while connecting, so a record that
        // propagates later still connects — and with no address
        // at all there is nothing to dial yet, so the handshake
        // waits as before.
        Some(addr) => match state.lookup_peer_via_dht(peer_endpoint_id) {
            Some(found) => found,
            None => addr,
        },
        None => match state.lookup_peer_via_dht(peer_endpoint_id) {
            Some(found) => found,
            None => return Ok(()),
        },
    };
    // The responder needs our public keys before it can accept the
    // Initiate frame, so our identity goes first — every time; it
    // is idempotent and doubles as the request for theirs.
    send_public_identity(state, &addr);
    if state.peer_public_identity(peer_endpoint_id).is_none() {
        info!("waiting for {peer_endpoint_id}'s public identity before handshaking");
        return Ok(());
    }
    let frame = initiate_handshake(state, peer_endpoint_id)?;
    state.mark_handshake_inflight(peer_endpoint_id);
    if !state.send_handshake_via_node_task(&addr, frame) {
        state.clear_handshake_inflight(peer_endpoint_id);
        anyhow::bail!("P2P node task is not running");
    }
    info!("handshake initiated with {peer_endpoint_id}");
    Ok(())
}

/// Handle one incoming handshake frame from a peer (the node task
/// owns the node, so replies go out over it directly). An Initiate
/// is accepted and its Respond frame sent back with
/// `send_handshake_via_node` under an 8-second dial timeout; a
/// Respond completes a handshake this side initiated. When the
/// peer's public identity has not arrived yet, the frame is held
/// and our identity is sent so the peer can reply with theirs.
/// Returns `true` when the UI should refresh.
async fn handle_incoming_handshake(
    state: &Arc<AppState>,
    node: &Node,
    frame: IncomingFrame,
) -> bool {
    let peer_id = frame.peer.to_string();
    if state.peer_public_identity(&peer_id).is_none() {
        if let Ok(mut pending) = state.pending_handshake_frames.lock() {
            pending.insert(peer_id.clone(), frame.payload.clone());
        }
        if let Some(addr) = state.peer_addr(&peer_id) {
            send_public_identity_async(state, &addr).await;
        }
        warn!("handshake frame from {peer_id} held until their public identity arrives");
        return false;
    }
    match handle_handshake_bytes(state, &peer_id, &frame.payload) {
        Ok(Some(reply)) => {
            let addr = state
                .peer_addr(&peer_id)
                .unwrap_or_else(|| iroh::EndpointAddr::new(frame.peer));
            match tokio::time::timeout(
                std::time::Duration::from_secs(8),
                state.session.send_handshake_via_node(node, addr, &reply),
            )
            .await
            {
                Ok(Ok(())) => {
                    info!("handshake reply sent to {peer_id}");
                    flush_pending_group_keys(state, &peer_id);
                    true
                }
                Ok(Err(e)) => {
                    warn!("could not send handshake reply to {peer_id}: {e}");
                    false
                }
                Err(_) => {
                    warn!(
                        "handshake reply to {peer_id} timed out (dial took over 8s); the peer retries when it next sends"
                    );
                    false
                }
            }
        }
        Ok(None) => {
            // The peer answered a handshake we initiated: our
            // session is complete.
            state.clear_handshake_inflight(&peer_id);
            info!("handshake with {peer_id} complete");
            flush_pending_group_keys(state, &peer_id);
            true
        }
        Err(e) => {
            warn!("handshake frame from {peer_id} rejected: {e}");
            state.clear_handshake_inflight(&peer_id);
            false
        }
    }
}

/// Handle an incoming public-identity exchange frame: verify and
/// record the peer's keys, share ours back when theirs is new, and
/// answer any Initiate frame that arrived before the identity did.
/// Returns `true` when the UI should refresh.
async fn handle_identity_exchange(
    state: &Arc<AppState>,
    node: &Node,
    peer: &iroh::EndpointId,
    exchange: &IdentityExchangeFrame,
) -> bool {
    let peer_id = peer.to_string();
    if exchange.peer_id != peer_id {
        warn!(
            "public identity from {peer_id} names a different peer {}",
            exchange.peer_id
        );
        return false;
    }
    let Ok(bytes) = hex_decode(&exchange.identity_hex) else {
        warn!("public identity from {peer_id} is not valid hex");
        return false;
    };
    let Ok(identity) = PublicIdentity::from_bytes(&bytes) else {
        warn!("public identity from {peer_id} failed to parse");
        return false;
    };
    let is_new = state.peer_public_identity(&peer_id).is_none();
    if let Err(e) = note_peer_identity(state, &peer_id, &identity) {
        warn!("rejected public identity from {peer_id}: {e}");
        return false;
    }
    if is_new {
        if let Some(addr) = state.peer_addr(&peer_id) {
            send_public_identity_async(state, &addr).await;
        }
        if let Some(payload) = take_pending_handshake_frame(state, &peer_id) {
            return handle_incoming_handshake(
                state,
                node,
                IncomingFrame {
                    peer: *peer,
                    payload,
                },
            )
            .await;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Groups (create / add / remove / send)
// ---------------------------------------------------------------------------

/// The stored conversation record for a conversation id, if any.
fn conversation_record(state: &AppState, conversation_id: Uuid) -> Option<ConversationRecord> {
    state
        .store
        .list_conversations()
        .ok()?
        .into_iter()
        .find(|conversation| conversation.id == conversation_id.to_string())
}

/// The kind of a stored conversation (`"direct"`, `"group"` or
/// `"channel"`), if it exists.
fn conversation_kind(state: &AppState, conversation_id: Uuid) -> Option<String> {
    conversation_record(state, conversation_id).map(|record| record.kind)
}

/// Persist a text message locally as Queued (no ratchet session
/// exists yet, so nothing can be sent — the message is kept, not
/// dropped, and shows in the chat history).
fn queue_text_locally(
    state: &AppState,
    conversation_id: Uuid,
    text: &str,
    expires_at_millis: Option<u64>,
) {
    let record = MessageRecord {
        id: Uuid::now_v7().to_string(),
        conversation_id: conversation_id.to_string(),
        sender_id: state.local_peer_id.clone(),
        kind: "text".to_string(),
        body: text.to_string(),
        reply_to: None,
        media_id: None,
        sent_millis: now_millis(),
        status: "queued".to_string(),
        edited_millis: None,
        forwarded_from: None,
        expires_at_millis,
    };
    if let Err(e) = state.store.put_message(&record) {
        warn!("could not queue message locally: {e}");
    }
}

/// Send a text message to a group: encrypt it under the group's
/// shared key, persist the own copy, and fan the ciphertext out to
/// every member with a dialable address.
///
/// # Errors
///
/// Returns an error when the group is unknown, the message is too
/// large, or encryption / persistence fails.
pub fn send_group_text_message(
    state: &AppState,
    conversation_id: Uuid,
    text: &str,
) -> anyhow::Result<()> {
    validate_text_message(text)?;
    // Channels are admin-only: a subscriber's composer never
    // sends. Legacy groups (no GroupRecord) stay open to all
    // members — roles were never tracked for them.
    if let Ok(Some(record)) = state.store.get_group_record(&conversation_id.to_string()) {
        if record.is_channel {
            aether_messaging::channels::check_channel_post(&record, &state.local_peer_id)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        } else {
            aether_messaging::roles::check_can_post(&record, &state.local_peer_id)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        }
    }
    let frame = sealed_group_message_frame(state, conversation_id, text)?;
    let bytes = serde_json::to_vec(&frame)?;
    let message_id = Uuid::now_v7();
    let mut sent_any = false;
    for member in state.session.group_members(conversation_id)? {
        if member == state.local_peer_id {
            continue;
        }
        // A member with no dialable address, or whose dial
        // fails, used to be silently skipped — their copy of the
        // message was lost even though the chat shows "sent"
        // when any other member got it. Their copy is queued
        // instead (see `enqueue_pending_group_delivery`) and
        // retried by the node task when an address appears.
        let Some(addr) = state.peer_addr(&member) else {
            enqueue_pending_group_delivery(state, conversation_id, message_id, &member, text);
            continue;
        };
        if state.send_envelope(&addr, &bytes) {
            sent_any = true;
        } else {
            enqueue_pending_group_delivery(state, conversation_id, message_id, &member, text);
        }
    }
    state.store.put_message(&MessageRecord {
        id: message_id.to_string(),
        conversation_id: conversation_id.to_string(),
        sender_id: state.local_peer_id.clone(),
        kind: "text".to_string(),
        body: text.to_string(),
        reply_to: None,
        media_id: None,
        sent_millis: now_millis(),
        status: if sent_any { "sent" } else { "queued" }.to_string(),
        edited_millis: None,
        forwarded_from: None,
        // Group expiry is local only: the group frame carries
        // text, not the record, so the receiver applies its own
        // timer (if any) on receipt. The sender's copy expires
        // on this timer either way.
        expires_at_millis: aether_messaging::disappearing::timer_for(
            &state.store,
            &conversation_id.to_string(),
        )
        .ok()
        .flatten()
        .and_then(|secs| aether_messaging::disappearing::expiry_for(now_millis(), Some(secs))),
    })?;
    touch_conversation(state, conversation_id);
    Ok(())
}

/// Keep a stored group conversation record's member list in sync
/// with the live group session after an add / remove. The
/// `GroupRecord`'s member list is synced the same way (roles are
/// kept — only the member list changes).
fn sync_group_record_members(state: &AppState, group_id: Uuid, members: &[String]) {
    let Ok(mut conversations) = state.store.list_conversations() else {
        return;
    };
    for conversation in &mut conversations {
        if conversation.id == group_id.to_string() {
            conversation.members = members.to_vec();
            if let Err(e) = state.store.put_conversation(conversation) {
                warn!("could not update group record: {e}");
            }
        }
    }
    if let Ok(Some(mut record)) = state.store.get_group_record(&group_id.to_string()) {
        record.members = members.to_vec();
        if let Err(e) = state.store.put_group_record(&record) {
            warn!("could not update group role record: {e}");
        }
    }
}

/// Distribute the current group key to one member over their 1:1
/// ratchet session.
///
/// # Errors
///
/// Returns an error when the group or the member's ratchet session
/// is unknown, or the key frame cannot be sent.
fn distribute_group_key_to_member(
    state: &AppState,
    group_id: Uuid,
    member_id: &str,
) -> anyhow::Result<()> {
    let record = conversation_record(state, group_id)
        .ok_or_else(|| anyhow::anyhow!("unknown group {group_id}"))?;
    let (epoch, key_bytes) = state.session.distribute_group_key(group_id, member_id)?;
    let addr = state
        .peer_addr(member_id)
        .ok_or_else(|| anyhow::anyhow!("no dialable address for {member_id}"))?;
    // Roles + channel flag ride the key frame, so a member who
    // learns the group from this frame also learns who may post:
    // the key is redistributed on every membership change, so
    // role changes propagate with the next rotation. A group with
    // no record yet (legacy) sends the defaults: plain group, no
    // owner, no admins.
    let group_record = state
        .store
        .get_group_record(&group_id.to_string())
        .ok()
        .flatten();
    // Sealed sender: all metadata under the group key.
    let metadata = GroupKeyMetadata {
        group_id: group_id.to_string(),
        sender: state.local_peer_id.clone(),
        title: record.title.clone(),
        members: record.members.clone(),
        is_channel: group_record.as_ref().is_some_and(|group| group.is_channel),
        owner_id: group_record
            .as_ref()
            .and_then(|group| group.owner_id.clone()),
        admins: group_record
            .as_ref()
            .map_or_else(Vec::new, |group| group.admins.clone()),
    };
    let (_, metadata_ciphertext) = state
        .session
        .seal_group_metadata(group_id, &serde_json::to_vec(&metadata)?)?;
    let frame = GroupKeyFrame {
        kind: "aether-group-key-v2".to_string(),
        epoch,
        key_hex: hex_encode(&key_bytes),
        metadata_hex: hex_encode(&metadata_ciphertext),
    };
    let bytes = serde_json::to_vec(&frame)?;
    if !state.send_envelope(&addr, &bytes) {
        anyhow::bail!("P2P node task is not running");
    }
    Ok(())
}

/// Distribute the group key to a member when possible; when the
/// member has no 1:1 session yet, remember the key for delivery
/// once their handshake completes instead of dropping it.
fn distribute_group_key_best_effort(state: &AppState, group_id: Uuid, member_id: &str) -> bool {
    match distribute_group_key_to_member(state, group_id, member_id) {
        Ok(()) => true,
        Err(e) => {
            info!("group key for {member_id} waits for a session: {e}");
            if let Ok(mut pending) = state.pending_group_keys.lock() {
                let entry = (group_id, member_id.to_string());
                if !pending.contains(&entry) {
                    pending.push(entry);
                }
            }
            false
        }
    }
}

/// Deliver queued group keys to a member now that a handshake with
/// them has completed.
fn flush_pending_group_keys(state: &AppState, peer_id: &str) {
    let pending: Vec<(Uuid, String)> = match state.pending_group_keys.lock() {
        Ok(mut guard) => {
            let (ready, rest): (Vec<_>, Vec<_>) =
                guard.drain(..).partition(|(_, member)| member == peer_id);
            *guard = rest;
            ready
        }
        Err(_) => return,
    };
    for (group_id, member_id) in pending {
        if !distribute_group_key_best_effort(state, group_id, &member_id) {
            info!("group key for {member_id} still waiting for a session");
        }
    }
}

/// Create a group with the given members, and distribute the group
/// key to each member that already has a 1:1 session (the rest get
/// it when their handshake completes). The new group becomes the
/// current conversation.
///
/// # Errors
///
/// Returns an error when the title is empty, no members were
/// picked, or the group cannot be stored.
pub fn create_group(
    state: &AppState,
    title: &str,
    members: Vec<String>,
) -> anyhow::Result<Conversation> {
    let title = title.trim();
    if title.is_empty() {
        anyhow::bail!("enter a group name");
    }
    aether_messaging::group::validate_member_count(members.len() + 1)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut members: Vec<String> = members
        .into_iter()
        .filter(|member| member != &state.local_peer_id)
        .collect();
    members.sort();
    members.dedup();
    if members.is_empty() {
        anyhow::bail!("pick at least one contact for the group");
    }
    let conversation = state.session.create_group(title, members.clone())?;
    // Roles are tracked from creation: the creator is owner and
    // sole admin, so pin/admin gating and channel checks have a
    // record to read.
    let mut all_members = vec![state.local_peer_id.clone()];
    all_members.extend(members.iter().cloned());
    state.store.put_group_record(&GroupRecord {
        id: conversation.id.to_string(),
        name: title.to_string(),
        members: all_members,
        admins: vec![state.local_peer_id.clone()],
        owner_id: Some(state.local_peer_id.clone()),
        is_channel: false,
        created_millis: now_millis(),
    })?;
    for member in &members {
        if !state.session.has_session(member) {
            let _ = establish_peer_session(state, member);
        }
        distribute_group_key_best_effort(state, conversation.id, member);
    }
    if let Ok(mut current) = state.current_conversation.lock() {
        *current = Some(conversation.id);
    }
    info!("group created: {title} ({} members)", members.len() + 1);
    Ok(conversation)
}

/// Create a broadcast channel: like a group, but only the owner
/// and admins may post — subscribers receive. The creator is owner
/// and sole admin. The channel becomes the current conversation.
///
/// # Errors
///
/// Returns an error when the title is empty, no subscribers were
/// picked, the member cap is exceeded, or the channel cannot be
/// stored.
pub fn create_channel(
    state: &AppState,
    title: &str,
    subscribers: Vec<String>,
) -> anyhow::Result<Conversation> {
    let title = title.trim();
    if title.is_empty() {
        anyhow::bail!("enter a channel name");
    }
    aether_messaging::group::validate_member_count(subscribers.len() + 1)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut subscribers: Vec<String> = subscribers
        .into_iter()
        .filter(|member| member != &state.local_peer_id)
        .collect();
    subscribers.sort();
    subscribers.dedup();
    if subscribers.is_empty() {
        anyhow::bail!("pick at least one contact for the channel");
    }
    // The session group is the same shape as a plain group
    // (shared key + per-member ratchets); the channel flag lives
    // on the record, and the conversation kind marks it a channel.
    let conversation = state.session.create_group(title, subscribers.clone())?;
    let mut all_members = vec![state.local_peer_id.clone()];
    all_members.extend(subscribers.iter().cloned());
    state.store.put_group_record(&GroupRecord {
        id: conversation.id.to_string(),
        name: title.to_string(),
        members: all_members,
        admins: vec![state.local_peer_id.clone()],
        owner_id: Some(state.local_peer_id.clone()),
        is_channel: true,
        created_millis: now_millis(),
    })?;
    {
        let mut secret = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut secret)
            .expect("OS random source unavailable");
        let join_secret = secret
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        channel_app::register_created(
            &state.store,
            &conversation.id.to_string(),
            title,
            &state.local_peer_id,
            &subscribers,
            join_secret,
            now_millis(),
        );
    }
    if let Some(mut record) = conversation_record(state, conversation.id) {
        record.kind = "channel".to_string();
        let _ = state.store.put_conversation(&record);
    }
    for member in &subscribers {
        if !state.session.has_session(member) {
            let _ = establish_peer_session(state, member);
        }
        distribute_group_key_best_effort(state, conversation.id, member);
    }
    if let Ok(mut current) = state.current_conversation.lock() {
        *current = Some(conversation.id);
    }
    info!(
        "channel created: {title} ({} subscribers)",
        subscribers.len() + 1
    );
    Ok(conversation)
}

/// Add a member to a group: the key rotates (so the new member
/// cannot read earlier messages) and the new key is distributed to
/// every member. Returns the new epoch.
///
/// # Errors
///
/// Returns an error when the group is unknown.
pub fn add_group_member(state: &AppState, group_id: Uuid, member_id: &str) -> anyhow::Result<u32> {
    let epoch = state.session.add_group_member(group_id, member_id)?;
    let members = state.session.group_members(group_id)?;
    sync_group_record_members(state, group_id, &members);
    if !state.session.has_session(member_id) {
        let _ = establish_peer_session(state, member_id);
    }
    for member in &members {
        if member != &state.local_peer_id {
            distribute_group_key_best_effort(state, group_id, member);
        }
    }
    Ok(epoch)
}

/// Remove a member from a group: the key rotates (so the removed
/// member cannot read later messages) and the new key is
/// distributed to the remaining members. Returns the new epoch.
///
/// # Errors
///
/// Returns an error when the group is unknown.
pub fn remove_group_member(
    state: &AppState,
    group_id: Uuid,
    member_id: &str,
) -> anyhow::Result<u32> {
    let epoch = state.session.remove_group_member(group_id, member_id)?;
    let members = state.session.group_members(group_id)?;
    sync_group_record_members(state, group_id, &members);
    for member in &members {
        if member != &state.local_peer_id {
            distribute_group_key_best_effort(state, group_id, member);
        }
    }
    Ok(epoch)
}

/// Handle an incoming group-key frame: store the shared key for
/// the group (creating the group conversation record when this is
/// the first we hear of it). Returns `true` when the UI should
/// refresh.
fn handle_group_key_frame(
    state: &AppState,
    peer: &iroh::EndpointId,
    frame: &GroupKeyFrame,
) -> bool {
    // Sealed sender: open key + metadata, then validate the
    // sealed sender against the transport peer before installing.
    let (Ok(key_bytes), Ok(metadata_ciphertext)) =
        (hex_decode(&frame.key_hex), hex_decode(&frame.metadata_hex))
    else {
        return false;
    };
    let (key, metadata_bytes) = match state.session.open_group_key_frame(
        &peer.to_string(),
        &key_bytes,
        &metadata_ciphertext,
    ) {
        Ok(opened) => opened,
        Err(e) => {
            warn!("group key rejected: {e}");
            return false;
        }
    };
    let Ok(metadata) = serde_json::from_slice::<GroupKeyMetadata>(&metadata_bytes) else {
        return false;
    };
    if metadata.sender != peer.to_string() {
        warn!("group key frame sealed sender does not match its peer");
        return false;
    }
    let Ok(group_id) = Uuid::parse_str(&metadata.group_id) else {
        return false;
    };
    if let Err(e) = state
        .session
        .install_group_key(group_id, frame.epoch, &metadata.sender, key)
    {
        warn!("group key rejected: {e}");
        return false;
    }
    let frame = &metadata;
    let mut members = frame.members.clone();
    if !members.contains(&state.local_peer_id) {
        members.push(state.local_peer_id.clone());
    }
    if conversation_record(state, group_id).is_none() {
        if let Err(e) = state.store.put_conversation(&ConversationRecord {
            id: group_id.to_string(),
            kind: if frame.is_channel {
                "channel".to_string()
            } else {
                "group".to_string()
            },
            title: frame.title.clone(),
            members: members.clone(),
            last_message_millis: 0,
            unread_count: 0,
            muted: false,
            folder: None,
            archived: false,
            disappearing_timer_secs: None,
            is_saved_messages: false,
            pinned_message_ids: Vec::new(),
        }) {
            warn!("could not store group conversation: {e}");
            return false;
        }
    }
    // Roles + channel flag from the key frame: the sender is the
    // owner (or an admin re-distributing), so its view of the
    // roles is authoritative for this group.
    let group_record = GroupRecord {
        id: group_id.to_string(),
        name: frame.title.clone(),
        members: members.clone(),
        admins: frame.admins.clone(),
        owner_id: frame.owner_id.clone(),
        is_channel: frame.is_channel,
        created_millis: state
            .store
            .get_group_record(&group_id.to_string())
            .ok()
            .flatten()
            .map_or(now_millis(), |record| record.created_millis),
    };
    if let Err(e) = state.store.put_group_record(&group_record) {
        warn!("could not store group record: {e}");
    }
    info!(
        "received group key for {} from {}",
        frame.title, frame.sender
    );
    true
}

/// Handle an incoming group-message frame: decrypt it under the
/// group's shared key and persist it. Returns `true` when the UI
/// should refresh.
fn handle_group_message_frame(
    state: &AppState,
    peer: &iroh::EndpointId,
    frame: &GroupMessageFrame,
) -> Option<Uuid> {
    // Sealed sender: group identified by AEAD trial, sender
    // read from inside the ciphertext and checked against the
    // transport peer (a member cannot spoof another member).
    let Ok(ciphertext) = hex_decode(&frame.ciphertext_hex) else {
        return None;
    };
    let Ok((group_id, plaintext)) = state
        .session
        .decrypt_group_message_any(frame.epoch, &ciphertext)
    else {
        warn!("group message failed to decrypt (no key, or wrong epoch)");
        return None;
    };
    let Ok(inner) = serde_json::from_slice::<GroupMessageInner>(&plaintext) else {
        return None;
    };
    if inner.sender != peer.to_string() {
        warn!("group message sealed sender does not match its peer");
        return None;
    }
    let sender = inner.sender;
    let text = inner.text;
    // Receiver-side channel enforcement: a subscriber's post to
    // a channel is dropped here, even if the sender's own check
    // was bypassed (e.g. an older build). Groups are open to all
    // members; a conversation with no record yet is treated as a
    // plain group.
    if let Ok(Some(record)) = state.store.get_group_record(&group_id.to_string()) {
        if record.is_channel && !aether_messaging::channels::channel_can_post(&record, &sender) {
            warn!(
                "dropped channel post from non-admin {} in {}",
                sender, group_id
            );
            return None;
        }
    }
    if conversation_record(state, group_id).is_none() {
        let short: String = group_id.to_string().chars().take(8).collect();
        if let Err(e) = state.store.put_conversation(&ConversationRecord {
            id: group_id.to_string(),
            kind: "group".to_string(),
            title: format!("Group {short}"),
            members: vec![state.local_peer_id.clone(), sender.clone()],
            last_message_millis: 0,
            unread_count: 0,
            muted: false,
            folder: None,
            archived: false,
            disappearing_timer_secs: None,
            is_saved_messages: false,
            pinned_message_ids: Vec::new(),
        }) {
            warn!("could not store group conversation: {e}");
            return None;
        }
    }
    if state
        .store
        .put_message(&MessageRecord {
            id: Uuid::now_v7().to_string(),
            conversation_id: group_id.to_string(),
            sender_id: sender.clone(),
            kind: "text".to_string(),
            body: text,
            reply_to: None,
            media_id: None,
            sent_millis: now_millis(),
            status: "delivered".to_string(),
            edited_millis: None,
            forwarded_from: None,
            // The receiver's own timer, if set: the group frame
            // carries text, not the record, so the sender's
            // expiry does not travel — the receiver expires the
            // message on its own timer instead.
            expires_at_millis: aether_messaging::disappearing::timer_for(
                &state.store,
                &group_id.to_string(),
            )
            .ok()
            .flatten()
            .and_then(|secs| aether_messaging::disappearing::expiry_for(now_millis(), Some(secs))),
        })
        .is_err()
    {
        return None;
    }
    bump_unread(state, group_id);
    touch_conversation(state, group_id);
    unarchive_on_message(state, group_id);
    // Same notification rule as 1:1 messages, with the group
    // title as the sender name (the body stays generic — never
    // message content).
    let title = conversation_record(state, group_id)
        .map_or_else(|| format!("Group {group_id}"), |record| record.title);
    crate::push::notify_for_incoming_message(state, group_id, &sender, Some(&title));
    Some(group_id)
}

// ---------------------------------------------------------------------------
// mDNS LAN discovery
// ---------------------------------------------------------------------------

/// Start the mDNS browser and advertise this node on the LAN with
/// its identity fingerprint, so nearby peers can discover it and
/// compute a real safety number. `endpoint_addr` is the node's
/// address from [`Node::addr`]: the advertised port comes from its
/// first IPv4 direct address, so LAN peers learn a dialable
/// `LAN_IP:port` (see [`advertise_port`]). Returns the discovery
/// handle (kept alive by the caller for the life of the app) and the
/// browse receiver the node task polls. Either is `None` when mDNS
/// is unavailable — discovery is best-effort and the app works
/// without it.
/// Start mDNS discovery and advertisement. The discovery handle,
/// registration name and advertised port are kept in app state:
/// dropping the handle would unregister the advertisement and stop
/// browsing, and the node task re-registers through it when the
/// node's direct addresses arrive or change. Returns the browse
/// receiver for the node task, or `None` when mDNS is unavailable.
/// Record why mDNS is unavailable, so the UI can show the reason
/// instead of a bare "unavailable".
fn set_mdns_error(state: &AppState, reason: &str) {
    if let Ok(mut guard) = state.mdns_error.lock() {
        *guard = Some(reason.to_string());
    }
    // The Settings status paints the same reason: a failed start
    // must not leave "starting…" on the page forever.
    if let Ok(mut guard) = state.mdns_status.lock() {
        *guard =
            format!("LAN discovery could not start: {reason} — add peers with an invite instead.");
    }
}

/// Set the mDNS status text (Settings page + LAN list source of
/// truth) from a fresh daemon snapshot.
/// EN/BN status when Android 17 local-network permission is
/// denied: LAN/mDNS traffic is blocked by the OS, so say so
/// honestly instead of "working". `None` when LAN is allowed
/// (desktop, API < 37, or permission granted).
fn local_network_denied_text(state: &AppState) -> Option<String> {
    if crate::android::local_network_access_granted() {
        return None;
    }
    Some(
        tr(
            state,
            "LAN discovery is off — local network permission was not granted. Enable it in Settings → Apps → AetherMesh → Permissions → Nearby devices, or add peers with an invite instead.",
            "LAN আবিষ্কার বন্ধ — স্থানীয় নেটওয়ার্ক অনুমতি দেওয়া হয়নি। সেটিংস → অ্যাপ → AetherMesh → অনুমতি → কাছের ডিভাইস থেকে চালু করুন, অথবা invite দিয়ে পিয়ার যোগ করুন।",
        )
        .to_string(),
    )
}

fn set_mdns_status_from_snapshot(state: &AppState, status: &MdnsStatus) {
    let lock_held = state.mdns_lock_held.lock().is_ok_and(|guard| *guard);
    let text = local_network_denied_text(state)
        .unwrap_or_else(|| mdns_status_from_snapshot(status, lock_held));
    if let Ok(mut guard) = state.mdns_status.lock() {
        *guard = text;
    }
}

fn start_mdns(
    state: &Arc<AppState>,
    endpoint_addr: &iroh::EndpointAddr,
) -> Option<tokio::sync::mpsc::Receiver<PeerInfo>> {
    // mDNS multicast packets are dropped by Android's Wi-Fi stack
    // without a multicast lock, so acquire it BEFORE the daemon
    // starts advertising or browsing. (Previously the lock was
    // acquired after register+browse, so the first announcement
    // went out unprotected and the first browse saw nothing.)
    #[cfg(target_os = "android")]
    let lock_held = crate::android::acquire_multicast_lock();
    #[cfg(not(target_os = "android"))]
    let lock_held = true;
    if let Ok(mut guard) = state.mdns_lock_held.lock() {
        *guard = lock_held;
    }
    if !lock_held {
        warn!("Wi-Fi multicast lock not acquired; LAN discovery may find nothing");
    }
    let Ok(endpoint_id) = state.local_peer_id.parse::<iroh::EndpointId>() else {
        let reason = "no node endpoint id".to_string();
        warn!("mDNS discovery skipped: {reason}");
        set_mdns_error(state, &reason);
        return None;
    };
    let discovery = match MdnsDiscovery::new() {
        Ok(discovery) => discovery,
        Err(e) => {
            let reason = format!("mDNS daemon failed to start: {e}");
            warn!("mDNS discovery unavailable: {e}");
            set_mdns_error(state, &reason);
            return None;
        }
    };
    let port = advertise_port(endpoint_addr);
    if port == 0 {
        warn!(
            "mDNS advertising port 0: the endpoint has no IPv4 direct address yet — LAN peers will learn an undiallable address until the endpoint reports one"
        );
    }
    let fullname =
        match discovery.register_with_fingerprint(endpoint_id, port, Some(&state.fingerprint)) {
            Ok(fullname) => fullname,
            Err(e) => {
                let reason = format!("mDNS advertisement failed: {e}");
                warn!("mDNS advertisement failed: {e}");
                set_mdns_error(state, &reason);
                return None;
            }
        };
    if let Ok(mut guard) = state.mdns_discovery.lock() {
        *guard = Some(discovery);
    }
    if let Ok(mut guard) = state.mdns_fullname.lock() {
        *guard = Some(fullname);
    }
    if let Ok(mut guard) = state.mdns_port.lock() {
        *guard = port;
    }
    // The discovery handle is in state now; borrow it back for the
    // browse channel.
    let guard = state.mdns_discovery.lock().ok()?;
    let discovery = guard.as_ref()?;
    let receiver = match discovery.browse() {
        Ok(receiver) => receiver,
        Err(e) => {
            let reason = format!("mDNS browse failed: {e}");
            warn!("mDNS browse failed: {e}");
            set_mdns_error(state, &reason);
            return None;
        }
    };
    drop(guard);
    if let Ok(mut available) = state.mdns_available.lock() {
        *available = true;
    }
    if let Ok(mut error) = state.mdns_error.lock() {
        *error = None;
    }
    // Log the daemon's real state (bound sockets, joined LAN
    // interfaces, join errors) so logcat shows whether discovery
    // can actually see the LAN, not just that it started — and
    // paint the same three-state snapshot on the Settings page.
    if let Ok(guard) = state.mdns_discovery.lock() {
        if let Some(discovery) = guard.as_ref() {
            if let Some(status) = discovery.daemon_status() {
                info!(
                    "mDNS daemon status: ipv4_bound={} ipv6_bound={} joined_lan={:?} join_errors={:?} shutdown={}",
                    status.ipv4_bound,
                    status.ipv6_bound,
                    status.joined_lan_ipv4_interfaces,
                    status.ipv4_join_errors,
                    status.daemon_shutdown
                );
                set_mdns_status_from_snapshot(state, &status);
            }
        }
    }
    info!("mDNS browser started; advertising this node on the LAN");
    Some(receiver)
}

/// Merge one discovered LAN peer into state: remember its dialable
/// address and expected fingerprint, and fill in the safety number
/// of an existing contact when the fingerprint is new. Returns
/// `true` when the peer is newly discovered (the UI list changed).
fn merge_lan_peer(state: &AppState, peer: PeerInfo) -> bool {
    let peer_id = peer.id.to_string();
    if peer_id == state.local_peer_id {
        return false;
    }
    if let Some(fingerprint) = &peer.identity_fingerprint {
        record_expected_fingerprint(state, &peer_id, fingerprint);
        if let Ok(contacts) = state.store.list_contacts() {
            for mut contact in contacts {
                if contact.peer_id == peer_id && contact.safety_number.is_none() {
                    if let Some(number) =
                        safety_number_for_invite(&state.fingerprint, Some(fingerprint))
                    {
                        contact.safety_number = Some(number);
                        if let Err(e) = state.store.put_contact(&contact) {
                            warn!("could not store safety number: {e}");
                        }
                    }
                }
            }
        }
    }
    let mut addr = iroh::EndpointAddr::new(peer.id);
    for socket in &peer.direct_addresses {
        addr = addr.with_ip_addr(*socket);
    }
    if let Ok(mut known) = state.known_peers.lock() {
        known.insert(peer_id.clone(), addr);
    }
    match state.lan_peers.lock() {
        Ok(mut guard) => {
            let is_new = !guard.contains_key(&peer_id);
            guard.insert(peer_id.clone(), peer);
            drop(guard);
            if is_new {
                relay_forward_app::on_encounter(state, &peer_id);
            }
            is_new
        }
        Err(_) => false,
    }
}

/// Add a discovered LAN peer as a contact, through the same path as
/// a pasted invite: the invite is built from the discovered
/// address, with the fingerprint when the peer advertised one, so
/// a v2 invite (and its safety number) is what gets stored.
///
/// # Errors
///
/// Returns an error when the peer is no longer nearby or the
/// contact cannot be added.
fn add_lan_peer(state: &AppState, peer_id: &str) -> anyhow::Result<()> {
    let peer = state
        .lan_peers
        .lock()
        .ok()
        .and_then(|guard| guard.get(peer_id).cloned())
        .ok_or_else(|| anyhow::anyhow!("LAN peer {peer_id} is no longer nearby"))?;
    let mut addr = iroh::EndpointAddr::new(peer.id);
    for socket in &peer.direct_addresses {
        addr = addr.with_ip_addr(*socket);
    }
    let invite = KnownPeerCache::format_invite(&addr, peer.identity_fingerprint.as_deref());
    add_contact(state, &invite, "")
}

/// Display name for a peer id: the contact's display name, "Me"
/// for the local peer, or the first 12 hex chars.
fn display_name_for(state: &AppState, peer_id: &str) -> String {
    if peer_id == state.local_peer_id {
        return "Me".to_string();
    }
    state
        .store
        .list_contacts()
        .ok()
        .and_then(|contacts| {
            contacts
                .into_iter()
                .find(|contact| contact.peer_id == peer_id)
                .map(|contact| contact.display_name)
        })
        .unwrap_or_else(|| peer_id.chars().take(12).collect())
}

/// Refresh the "Nearby on LAN" list and its status line from the
/// discovered peers.
fn refresh_lan_peers(app: &AppWindow, state: &AppState) {
    let mut peers: Vec<PeerInfo> = state
        .lan_peers
        .lock()
        .map(|guard| guard.values().cloned().collect())
        .unwrap_or_default();
    peers.sort_by_key(|peer| peer.id.to_string());
    let items: Vec<LanPeerItem> = peers
        .iter()
        .map(|peer| {
            let id = peer.id.to_string();
            let name = peer
                .display_name
                .clone()
                .unwrap_or_else(|| format!("LAN peer {}", id.chars().take(12).collect::<String>()));
            let safety = peer
                .identity_fingerprint
                .as_deref()
                .and_then(|fingerprint| {
                    safety_number_for_invite(&state.fingerprint, Some(fingerprint))
                })
                .unwrap_or_else(|| {
                    "No safety number — peer did not share a fingerprint".to_string()
                });
            LanPeerItem {
                initial: SharedString::from(peer_initial(&name)),
                avatar_index: avatar_index(&id),
                name: SharedString::from(localise_ui(name)),
                peer_id: SharedString::from(id),
                safety_number: SharedString::from(localise_ui(safety)),
            }
        })
        .collect();
    let count = items.len();
    app.set_lan_peers(ModelRc::new(VecModel::from(items)));
    let available = state.mdns_available.lock().is_ok_and(|guard| *guard);
    let lock_held = state.mdns_lock_held.lock().is_ok_and(|guard| *guard);
    let reason = state.mdns_error.lock().ok().and_then(|guard| guard.clone());
    let status = if !available {
        match reason {
            Some(reason) => format!(
                "LAN discovery could not start: {reason} — add peers with an invite instead."
            ),
            None => {
                "LAN discovery is unavailable on this device — add peers with an invite instead."
                    .to_string()
            }
        }
    } else if count == 0 && !lock_held {
        "Searching the LAN… the Wi-Fi multicast lock is not held, so nearby peers may not appear — add peers with an invite instead.".to_string()
    } else if count == 0 {
        tr(
            state,
            "Searching the LAN for nearby aether peers… none found yet.",
            "LAN-এ কাছের aether পিয়ার খুঁজছে… এখনো পাওয়া যায়নি।",
        )
        .to_string()
    } else if is_bn(state) {
        format!("LAN-এ {count} জন কাছের পিয়ার।")
    } else {
        format!("{count} nearby peer(s) on the LAN.")
    };
    app.set_lan_status(SharedString::from(localise_ui(status)));
    refresh_node_pill(app, state);
}

/// Refresh the Create Group screen: the member picker (contacts
/// with the draft selection) and the list of existing groups.
fn refresh_groups(app: &AppWindow, state: &AppState) {
    let draft: Vec<String> = state
        .group_draft_members
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();
    let contacts = state.store.list_contacts().unwrap_or_default();
    let member_items: Vec<GroupMemberItem> = contacts
        .into_iter()
        .map(|contact| {
            let selected = draft.contains(&contact.peer_id);
            GroupMemberItem {
                name: SharedString::from(contact.display_name),
                peer_id: SharedString::from(contact.peer_id),
                selected,
            }
        })
        .collect();
    app.set_group_members(ModelRc::new(VecModel::from(member_items)));
    let conversations = state.store.list_conversations().unwrap_or_default();
    let group_items: Vec<GroupItem> = conversations
        .into_iter()
        .filter(|conversation| conversation.kind == "group" || conversation.kind == "channel")
        .map(|conversation| {
            // The local user's role in this group / channel, from
            // the role record (empty for a legacy group with no
            // record yet). Channels show "Subscriber" for plain
            // members.
            let record = state
                .store
                .get_group_record(&conversation.id)
                .ok()
                .flatten();
            let role = record.as_ref().map_or_else(String::new, |group| {
                use aether_messaging::roles::{Role, role_of};
                match role_of(group, &state.local_peer_id) {
                    Some(Role::Owner) => tr(state, "Owner", "মালিক").to_string(),
                    Some(Role::Admin) => tr(state, "Admin", "অ্যাডমিন").to_string(),
                    Some(Role::Member) => {
                        if group.is_channel {
                            tr(state, "Subscriber", "সাবস্ক্রাইবার").to_string()
                        } else {
                            tr(state, "Member", "সদস্য").to_string()
                        }
                    }
                    None => String::new(),
                }
            });
            // First page of members (50) + overflow count: 200
            // members do not fit in the old one-line text.
            let page = aether_messaging::group::member_page(
                &conversation.members,
                0,
                aether_messaging::group::MEMBER_PAGE_SIZE,
            );
            let mut members = page
                .iter()
                .map(|member| display_name_for(state, member))
                .collect::<Vec<_>>()
                .join(", ");
            if conversation.members.len() > page.len() {
                if is_bn(state) {
                    let _ = write!(
                        members,
                        " … আরও {} জন",
                        conversation.members.len() - page.len()
                    );
                } else {
                    let _ = write!(
                        members,
                        " … +{} more",
                        conversation.members.len() - page.len()
                    );
                }
            }
            GroupItem {
                id: SharedString::from(conversation.id),
                name: SharedString::from(conversation.title),
                members: SharedString::from(members),
                role: SharedString::from(role),
                is_channel: conversation.kind == "channel",
                detail: SharedString::from(if conversation.kind == "channel" {
                    channel_app::summary_for(
                        &state.store,
                        &conversation.id,
                        &state.local_peer_id,
                        is_bn(state),
                    )
                } else {
                    String::new()
                }),
            }
        })
        .collect();
    app.set_groups(ModelRc::new(VecModel::from(group_items)));
    refresh_channel_settings(app, state);
}

/// Fresh CSPRNG join secret (hex) for a channel link.
fn new_join_secret() -> String {
    let mut secret = [0u8; 32];
    SysRng
        .try_fill_bytes(&mut secret)
        .expect("OS random source unavailable");
    secret.iter().map(|b| format!("{b:02x}")).collect()
}

/// Fill the channel-settings card for the group being edited
/// (hidden for plain groups / nothing selected). Legacy and
/// converted channels get v2 state registered on first view
/// (private + approval defaults). The join link (it carries
/// the secret) is only shown to admins.
fn refresh_channel_settings(app: &AppWindow, state: &AppState) {
    use aether_messaging::channels_v2::{ChannelRole, ChannelVisibility, JoinPolicy};
    let editing = app.get_group_editing_id().to_string();
    let Ok(id) = Uuid::parse_str(&editing) else {
        app.set_channel_settings_visible(false);
        return;
    };
    let Some(record) = state
        .store
        .get_group_record(&id.to_string())
        .ok()
        .flatten()
        .filter(|record| record.is_channel)
    else {
        app.set_channel_settings_visible(false);
        app.set_channel_pending(ModelRc::new(
            VecModel::from(Vec::<ChannelPersonItem>::new()),
        ));
        app.set_channel_people(ModelRc::new(
            VecModel::from(Vec::<ChannelPersonItem>::new()),
        ));
        return;
    };
    let channel = channel_app::ensure_registered(
        &state.store,
        &id.to_string(),
        &record.name,
        record.owner_id.as_deref().unwrap_or(&state.local_peer_id),
        &record.members,
        &record.admins,
        new_join_secret(),
        record.created_millis,
    );
    let Some(meta) = &channel.meta else {
        app.set_channel_settings_visible(false);
        return;
    };
    let bn = is_bn(state);
    let role_label = |peer: &str| match channel.role_of(peer) {
        Some(ChannelRole::Owner) => tr(state, "Owner", "মালিক").to_string(),
        Some(ChannelRole::Admin) => tr(state, "Admin", "অ্যাডমিন").to_string(),
        Some(ChannelRole::Subscriber) => tr(state, "Subscriber", "সাবস্ক্রাইবার").to_string(),
        None => String::new(),
    };
    let person = |peer: &String| ChannelPersonItem {
        name: SharedString::from(display_name_for(state, peer)),
        peer_id: SharedString::from(peer.as_str()),
        role: SharedString::from(role_label(peer)),
    };
    let mut people: Vec<&String> = channel.subscribers.iter().collect();
    people.sort_by_key(|peer| match channel.role_of(peer) {
        Some(ChannelRole::Owner) => 0,
        Some(ChannelRole::Admin) => 1,
        _ => 2,
    });
    app.set_channel_settings_visible(true);
    app.set_channel_settings_summary(SharedString::from(channel_app::summary_line(
        &channel,
        &state.local_peer_id,
        bn,
    )));
    app.set_channel_is_public(meta.visibility == ChannelVisibility::Public);
    app.set_channel_join_open(meta.join_policy == JoinPolicy::Open);
    app.set_channel_comments_on(meta.comments_enabled);
    app.set_channel_is_owner(meta.owner_id == state.local_peer_id);
    let can_manage = channel.is_admin(&state.local_peer_id);
    app.set_channel_can_manage(can_manage);
    app.set_channel_join_link_text(SharedString::from(if can_manage {
        channel.join_link()
    } else {
        String::new()
    }));
    app.set_channel_pending(ModelRc::new(VecModel::from(
        channel.pending_join.iter().map(person).collect::<Vec<_>>(),
    )));
    app.set_channel_people(ModelRc::new(VecModel::from(
        people.into_iter().map(person).collect::<Vec<_>>(),
    )));
}

/// Send a join-decision frame to the requester over their 1:1
/// ratchet (best-effort; the group key is the real grant).
fn send_channel_decision(state: &AppState, channel_id: Uuid, peer: &str, approved: bool) {
    let frame = channel_app::decision_frame(
        &channel_id.to_string(),
        &state.local_peer_id,
        approved,
        now_millis(),
    );
    if let Ok(custom) = frame.to_custom_frame() {
        let envelope = aether_messaging::envelope::Envelope::for_custom(
            state.local_peer_id.clone(),
            channel_id,
            custom,
        );
        send_envelope_to_peer(state, peer, &envelope);
    }
}

/// Approve a pending join: core state first (admin + cap
/// checked), then the group key is distributed automatically —
/// `add_group_member` rotates the key and fans it out to every
/// member including the new subscriber; a peer with no session
/// yet gets it queued for their handshake
/// (`distribute_group_key_best_effort`).
///
/// # Errors
///
/// Returns an error when the caller may not approve, the
/// request is not pending, or the channel is full.
fn approve_channel_join(state: &AppState, channel_id: Uuid, peer: &str) -> anyhow::Result<()> {
    let caller = state.local_peer_id.clone();
    let peer_owned = peer.to_string();
    let approved = channel_app::update(&state.store, &channel_id.to_string(), |channel| {
        channel.approve_join(&caller, &peer_owned)
    });
    if !approved {
        anyhow::bail!(
            "join request could not be approved (not an admin, not pending, or channel full)"
        );
    }
    let already_member = state
        .session
        .group_members(channel_id)
        .is_ok_and(|members| members.iter().any(|member| member == peer));
    if already_member {
        distribute_group_key_best_effort(state, channel_id, peer);
    } else if add_group_member(state, channel_id, peer).is_err() {
        // Session group unknown locally (legacy): still queue
        // the key for delivery instead of dropping the grant.
        distribute_group_key_best_effort(state, channel_id, peer);
    }
    send_channel_decision(state, channel_id, peer, true);
    Ok(())
}

/// Reject a pending join and tell the requester.
///
/// # Errors
///
/// Returns an error when the caller is not an admin or the
/// request is not pending.
fn reject_channel_join(state: &AppState, channel_id: Uuid, peer: &str) -> anyhow::Result<()> {
    let caller = state.local_peer_id.clone();
    let peer_owned = peer.to_string();
    let rejected = channel_app::update(&state.store, &channel_id.to_string(), |channel| {
        channel.reject_join(&caller, &peer_owned)
    });
    if !rejected {
        anyhow::bail!("join request could not be rejected (not an admin or not pending)");
    }
    send_channel_decision(state, channel_id, peer, false);
    Ok(())
}

/// Wire the Create Group screen, the LAN peer list, and the group
/// member picker.
fn wire_groups(app: &AppWindow, state: &Arc<AppState>) {
    wire_group_form(app, state);
    wire_group_edit(app, state);
    wire_lan_peers(app, state);
}

/// Wire the Create Group form: create, member picker, edit, and
/// member updates.
fn wire_group_form(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_create_group(move |name| {
        let members: Vec<String> = state_clone
            .group_draft_members
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        // `create_group` distributes the group key to every member
        // (`establish_peer_session` + `send_envelope`, which blocks
        // on each dial): a group with slow or unreachable members
        // would freeze the UI for seconds. Run it on a worker
        // thread; the UI thread only clears the form and refreshes.
        let name = name.to_string();
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        let state_for_work = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || create_group(&state_for_work, name.as_str(), members),
            move |app, result| match result {
                Ok(conversation) => {
                    clear_error(&weak_for_done);
                    if let Ok(mut draft) = state_for_done.group_draft_members.lock() {
                        draft.clear();
                    }
                    if let Ok(mut draft_id) = state_for_done.group_draft_id.lock() {
                        *draft_id = None;
                    }
                    app.set_group_name_input(SharedString::from(""));
                    app.set_group_editing_id(SharedString::from(""));
                    app.set_current_chat(SharedString::from(conversation.title));
                    refresh_chats(app, &state_for_done);
                    refresh_messages(app, &state_for_done);
                    refresh_groups(app, &state_for_done);
                }
                Err(e) => show_error(&weak_for_done, &e.to_string()),
            },
        );
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_toggle_group_member(move |peer_id| {
        if let Ok(mut draft) = state_clone.group_draft_members.lock() {
            if let Some(position) = draft.iter().position(|id| id == peer_id.as_str()) {
                draft.remove(position);
            } else {
                draft.push(peer_id.to_string());
            }
        }
        if let Some(app) = weak.upgrade() {
            refresh_groups(&app, &state_clone);
        }
    });
}

/// Wire group editing: load a group into the form, and apply
/// member changes (adds and removes rotate the group key).
fn wire_group_edit(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_select_group_for_edit(move |group_id| {
        let Ok(id) = Uuid::parse_str(group_id.as_str()) else {
            show_error(&weak, "invalid group id");
            return;
        };
        let title = conversation_record(&state_clone, id)
            .map(|record| record.title)
            .unwrap_or_default();
        let members = state_clone.session.group_members(id).unwrap_or_else(|_| {
            conversation_record(&state_clone, id)
                .map(|record| record.members)
                .unwrap_or_default()
        });
        if let Ok(mut draft) = state_clone.group_draft_members.lock() {
            *draft = members
                .into_iter()
                .filter(|member| member != &state_clone.local_peer_id)
                .collect();
        }
        if let Ok(mut draft_id) = state_clone.group_draft_id.lock() {
            *draft_id = Some(id);
        }
        if let Some(app) = weak.upgrade() {
            clear_error(&weak);
            app.set_group_name_input(SharedString::from(title));
            app.set_group_editing_id(SharedString::from(group_id.as_str()));
            app.set_current_page(SharedString::from("groups"));
            refresh_groups(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_update_group_members(move |group_id| {
        let Ok(id) = Uuid::parse_str(group_id.as_str()) else {
            show_error(&weak, "invalid group id");
            return;
        };
        let draft: Vec<String> = state_clone
            .group_draft_members
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        let current = state_clone.session.group_members(id).unwrap_or_default();
        // Adding/removing a member rotates the group key and
        // distributes it (`send_envelope` blocks on each dial):
        // run the whole member update on a worker thread so it
        // cannot freeze the UI.
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        let state_for_work = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || -> anyhow::Result<()> {
                for member in current
                    .iter()
                    .filter(|member| *member != &state_for_work.local_peer_id)
                {
                    if !draft.contains(member) {
                        remove_group_member(&state_for_work, id, member)?;
                    }
                }
                for member in &draft {
                    if !current.contains(member) {
                        add_group_member(&state_for_work, id, member)?;
                    }
                }
                Ok(())
            },
            move |app, result| match result {
                Ok(()) => {
                    clear_error(&weak_for_done);
                    refresh_chats(app, &state_for_done);
                    refresh_groups(app, &state_for_done);
                }
                Err(e) => show_error(&weak_for_done, &e.to_string()),
            },
        );
    });
}

/// Wire the "Nearby on LAN" list: add a discovered peer, and
/// refresh the list.
fn wire_lan_peers(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_add_lan_peer(move |peer_id| {
        // `add_lan_peer` funnels into `add_contact`, which dials
        // the peer (see `on_add_contact`): run it on a worker
        // thread so tapping a LAN peer cannot freeze the UI.
        let peer_id = peer_id.to_string();
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        let state_for_work = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || add_lan_peer(&state_for_work, peer_id.as_str()),
            move |app, result| match result {
                Ok(()) => {
                    clear_error(&weak_for_done);
                    refresh_chats(app, &state_for_done);
                    refresh_messages(app, &state_for_done);
                    refresh_lan_peers(app, &state_for_done);
                }
                Err(e) => show_error(&weak_for_done, &e.to_string()),
            },
        );
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_refresh_lan_peers(move || {
        if let Some(app) = weak.upgrade() {
            refresh_lan_peers(&app, &state_clone);
        }
    });
}

/// Show an error in the UI and in the log. The error goes on the
/// page the user is looking at (each page has its own error line),
/// so switching pages never shows a stale error from another page.
fn show_error(weak: &Weak<AppWindow>, message: &str) {
    error!("{message}");
    if let Some(app) = weak.upgrade() {
        match app.get_current_page().as_str() {
            "contacts" => app.set_contacts_error(SharedString::from(localise_ui(message))),
            "groups" => app.set_groups_error(SharedString::from(localise_ui(message))),
            "call" => app.set_call_error(SharedString::from(localise_ui(message))),
            "settings" => app.set_settings_error(SharedString::from(localise_ui(message))),
            _ => app.set_chats_error(SharedString::from(localise_ui(message))),
        }
    }
}

/// Clear every per-page error line in the UI.
fn clear_error(weak: &Weak<AppWindow>) {
    if let Some(app) = weak.upgrade() {
        app.set_chats_error(SharedString::from(localise_ui("")));
        app.set_contacts_error(SharedString::from(localise_ui("")));
        app.set_groups_error(SharedString::from(localise_ui("")));
        app.set_call_error(SharedString::from(localise_ui("")));
        app.set_settings_error(SharedString::from(localise_ui("")));
    }
}

/// Show a busy / progress line in the UI (cleared with
/// [`clear_busy`]). Set it on the UI thread before handing the real
/// work to [`run_in_background`]: because the UI thread is free
/// while the worker runs, the line actually paints and the app
/// stays responsive, instead of freezing with the text invisible
/// until the work finishes.
fn set_busy(weak: &Weak<AppWindow>, text: &str) {
    if let Some(app) = weak.upgrade() {
        app.set_busy_text(SharedString::from(localise_ui(text)));
    }
}

/// Clear the busy / progress line in the UI.
fn clear_busy(weak: &Weak<AppWindow>) {
    if let Some(app) = weak.upgrade() {
        app.set_busy_text(SharedString::from(localise_ui("")));
    }
}

/// Run `work` on a dedicated background thread and deliver its
/// result to `done` on the Slint UI thread.
///
/// ANR fix: Slint callbacks run on the UI thread, and several of
/// them used to do seconds-long blocking work inline — Argon2id key
/// derivation (setting the identity passphrase runs it twice, once
/// to check the current passphrase and once to wrap the key;
/// backup export/import run it once each), the file picker's
/// `rx.recv()` wait (export, import and media pick: unbounded,
/// the user can spend minutes in the system picker), and
/// `Runtime::block_on` dials (`send_envelope` /
/// `send_text_via_node`, and WebRTC call setup). Android raises
/// "app isn't responding" after ~5 s of an unresponsive main
/// thread, which is what happened on the Settings page while the
/// user was at the backup-passphrase area. Nothing in `work` may
/// touch the `AppWindow`; everything UI-facing happens in `done`,
/// which runs via `invoke_from_event_loop`. This mirrors the
/// unlock flow (`wire_unlock_flow`), which already used this
/// thread-then-repaint shape for its Argon2id work.
fn run_in_background<T: Send + 'static>(
    weak: Weak<AppWindow>,
    work: impl FnOnce() -> T + Send + 'static,
    done: impl FnOnce(&AppWindow, T) + Send + 'static,
) {
    run_in_background_with_deliver(work, move |result| {
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = weak.upgrade() {
                done(&app, result);
            }
        });
    });
}

/// Testable core of [`run_in_background`]: the work runs on a fresh
/// thread and `deliver` receives its result from that thread. The
/// real helper's `deliver` posts to the Slint event loop; tests
/// pass a channel sender instead, so the handoff is checkable
/// without a running UI.
fn run_in_background_with_deliver<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
    deliver: impl FnOnce(T) + Send + 'static,
) {
    std::thread::spawn(move || {
        let result = work();
        deliver(result);
    });
}

/// Strip the " (N chunks)" suffix media messages carry in their
/// body, leaving just the file name.
fn strip_chunk_suffix(body: &str) -> &str {
    if let Some(start) = body.rfind(" (") {
        if body.ends_with(" chunks)") {
            return &body[..start];
        }
    }
    body
}

/// Human-readable file size: "512 B", "12 KiB", "3.4 MiB".
#[must_use]
#[allow(clippy::cast_precision_loss)]
// File sizes are displayed with one decimal; precision loss above
// 2^52 bytes is irrelevant to the display.
pub fn format_file_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Display text for a stored message record. Media is never rendered
/// as "[kind: name]": the chat list shows a real media label
/// ("🖼 photo.png", "🎙 Voice note", "📄 report.pdf") and the
/// conversation view renders the media itself (see
/// [`refresh_messages`]).
fn display_text(record: &MessageRecord) -> String {
    match record.kind.as_str() {
        "text" | "reply" => record.body.clone(),
        "image" => format!("🖼 {}", strip_chunk_suffix(&record.body)),
        "gif" => format!("🎞 {}", strip_chunk_suffix(&record.body)),
        "sticker" => format!("✦ {}", strip_chunk_suffix(&record.body)),
        "voice" => "🎙 Voice note".to_string(),
        "video" => format!("🎬 {}", strip_chunk_suffix(&record.body)),
        "deleted" => aether_messaging::delete::DELETED_PLACEHOLDER.to_string(),
        _ => format!("📄 {}", strip_chunk_suffix(&record.body)),
    }
}

/// Short label for a media message in the conversation view:
/// file name plus size, e.g. "photo.png · 128 KiB".
fn media_label(kind: &str, file_name: &str, size_bytes: u64) -> String {
    let icon = match kind {
        "image" => "🖼",
        "gif" => "🎞",
        "sticker" => "✦",
        "voice" => "🎙",
        "video" => "🎬",
        "video_note" => "🎥",
        _ => "📄",
    };
    format!("{icon} {file_name} · {}", format_file_size(size_bytes))
}

/// Truncate text to at most `max_chars` characters (on a char
/// boundary), adding "…" when truncated.
fn truncate_snippet(text: &str, max_chars: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_chars {
        text.to_string()
    } else {
        let mut out: String = chars[..max_chars].iter().collect();
        out.push('…');
        out
    }
}

/// Quoted-reply line for a message that replies to another one:
/// the quoted sender's display name and a snippet of the quoted
/// text — never the raw reply UUID. Empty when the message is not
/// a reply or the quoted message is gone.
fn reply_quote_for(state: &AppState, reply_to: &str) -> String {
    let Ok(Some(quoted)) = state.store.get_message(reply_to) else {
        return String::new();
    };
    let name = display_name_for(state, &quoted.sender_id);
    let snippet = truncate_snippet(&display_text(&quoted), 120);
    format!("↩ {name}: {snippet}")
}

/// Whether a peer is blocked (contact record flag).
fn is_blocked(state: &AppState, peer_id: &str) -> bool {
    state
        .store
        .get_contact(peer_id)
        .ok()
        .flatten()
        .is_some_and(|contact| contact.blocked)
}

/// Rename a contact (display name) and the title of its direct
/// conversation, so the chat list follows the new name.
///
/// # Errors
///
/// Returns an error when the contact does not exist, the name is
/// empty, or the store fails.
pub fn rename_contact(state: &AppState, peer_id: &str, new_name: &str) -> anyhow::Result<()> {
    let new_name = new_name.trim();
    if new_name.is_empty() {
        anyhow::bail!("enter a name first");
    }
    let Some(mut contact) = state.store.get_contact(peer_id)? else {
        anyhow::bail!("no such contact");
    };
    contact.display_name = new_name.to_string();
    state.store.put_contact(&contact)?;
    for mut conversation in state.store.list_conversations()? {
        if conversation.kind == "direct" && conversation.members.contains(&peer_id.to_string()) {
            conversation.title = new_name.to_string();
            state.store.put_conversation(&conversation)?;
        }
    }
    Ok(())
}

/// Delete a contact and its direct conversation (the chat row goes
/// away with it). Message history stays in the store, so a backup
/// can still restore it.
///
/// # Errors
///
/// Returns an error when the store fails.
pub fn delete_contact_and_chat(state: &AppState, peer_id: &str) -> anyhow::Result<()> {
    state.store.delete_contact(peer_id)?;
    for conversation in state.store.list_conversations()? {
        if conversation.kind == "direct" && conversation.members.contains(&peer_id.to_string()) {
            state.store.delete_conversation(&conversation.id)?;
        }
    }
    if let Ok(mut peers) = state.known_peers.lock() {
        peers.remove(peer_id);
    }
    Ok(())
}

/// Block or unblock a contact. Blocked peers' incoming frames are
/// dropped in [`handle_incoming_frame`]; the contact row stays
/// visible, marked blocked, with an Unblock action.
///
/// # Errors
///
/// Returns an error when the contact does not exist or the store fails.
pub fn set_contact_blocked(state: &AppState, peer_id: &str, blocked: bool) -> anyhow::Result<()> {
    let Some(mut contact) = state.store.get_contact(peer_id)? else {
        anyhow::bail!("no such contact");
    };
    contact.blocked = blocked;
    state.store.put_contact(&contact)?;
    Ok(())
}

/// Find the existing direct conversation with a peer, or create one
/// (`create_direct_conversation` always creates a new row, so
/// opening a contact's chat must check first or every tap would
/// duplicate the chat).
///
/// # Errors
///
/// Returns an error when the store fails.
pub fn open_direct_chat(state: &AppState, peer_id: &str) -> anyhow::Result<Uuid> {
    for conversation in state.store.list_conversations()? {
        if conversation.kind == "direct" && conversation.members.contains(&peer_id.to_string()) {
            return Ok(Uuid::parse_str(&conversation.id)?);
        }
    }
    let name = display_name_for(state, peer_id);
    let conversation = state.session.create_direct_conversation(peer_id, &name)?;
    Ok(conversation.id)
}

/// Add one unread to a conversation — but only when it is not the
/// conversation currently open (an open chat is already read).
fn bump_unread(state: &AppState, conversation_id: Uuid) {
    let is_current = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
        == Some(conversation_id);
    if is_current {
        return;
    }
    let Ok(conversations) = state.store.list_conversations() else {
        return;
    };
    for mut conversation in conversations {
        if conversation.id == conversation_id.to_string() {
            conversation.unread_count = conversation.unread_count.saturating_add(1);
            if let Err(e) = state.store.put_conversation(&conversation) {
                warn!("could not bump unread count: {e}");
            }
        }
    }
}

/// Clear the unread count of a conversation (called when it is
/// opened or marked read). That is the moment the messages are
/// read, so the read receipts go out here — for exactly the
/// messages that were unread, and only when the Signal-style
/// read-receipts toggle is on (see `read_receipts_app`).
fn clear_unread(state: &Arc<AppState>, conversation_id: Uuid) {
    let Ok(conversations) = state.store.list_conversations() else {
        return;
    };
    let mut was_unread = 0;
    for mut conversation in conversations {
        if conversation.id == conversation_id.to_string() && conversation.unread_count != 0 {
            was_unread = conversation.unread_count;
            conversation.unread_count = 0;
            if let Err(e) = state.store.put_conversation(&conversation) {
                warn!("could not clear unread count: {e}");
            }
        }
    }
    read_receipts_app::send_read_receipts_for_open(state, conversation_id, was_unread);
}

/// Validate a custom relay URL for the settings screen: empty
/// means "no custom relay" and is fine; otherwise it must be an
/// `http(s)://host[:port][/path]` URL with a real host and no spaces.
///
/// # Errors
///
/// Returns an error describing what is wrong with the URL.
pub fn validate_relay_url(url: &str) -> anyhow::Result<()> {
    let url = url.trim();
    if url.is_empty() {
        return Ok(());
    }
    if url.contains(char::is_whitespace) {
        anyhow::bail!("relay URL must not contain spaces");
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| anyhow::anyhow!("relay URL must start with https:// or http://"))?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.split('@').next_back().unwrap_or("");
    let host = host.split(':').next().unwrap_or("");
    if host.is_empty() {
        anyhow::bail!("relay URL has no host (expected https://relay.example.com)");
    }
    if !host.contains('.') && host != "localhost" {
        anyhow::bail!("relay URL host looks incomplete: {host}");
    }
    Ok(())
}

/// Warning to show under the relay field on the settings screen:
/// a custom URL that will be silently ignored because the relay is
/// off, or a URL that failed at startup — in which case the node
/// runs without a relay (local-only), never silently on another
/// relay. See [`bind_node`].
///
/// Returns `None` when there is nothing to warn about.
#[must_use]
pub fn relay_warning_for(url: &str, use_relay: bool, custom_relay_failed: bool) -> Option<String> {
    if custom_relay_failed {
        return Some(
            "The custom relay failed at startup — running without a relay.              Check the URL and restart to retry it."
                .to_string(),
        );
    }
    if !url.trim().is_empty() && !use_relay {
        return Some(
            "This relay URL is saved but the relay is off, so it will be ignored              until you turn the relay on."
                .to_string(),
        );
    }
    None
}

/// Open a file with the system's default app (desktop only). On
/// Android there is no desktop opener and the file lives in
/// app-private storage, so this fails with a message the UI shows
/// as neutral status instead of an error.
///
/// # Errors
///
/// Returns an error when the file cannot be opened.
pub fn open_file_with_system(path: &Path) -> anyhow::Result<()> {
    #[cfg(target_os = "android")]
    {
        // A raw app-private path cannot be handed to another app:
        // Android files go through the file provider instead
        // (see `open_message_file` -> `android::open_received_file`).
        let _ = path;
        anyhow::bail!("open Android files through the file provider, not a raw path");
    }
    #[cfg(not(target_os = "android"))]
    {
        let program = if cfg!(target_os = "macos") {
            "open"
        } else if cfg!(target_os = "windows") {
            "cmd"
        } else {
            "xdg-open"
        };
        let mut command = std::process::Command::new(program);
        if cfg!(target_os = "windows") {
            command.args(["/C", "start", ""]);
        }
        let status = command
            .arg(path)
            .status()
            .map_err(|e| anyhow::anyhow!("could not open {}: {e}", path.display()))?;
        if status.success() {
            Ok(())
        } else {
            anyhow::bail!("could not open {} (opener exited {status})", path.display())
        }
    }
}

/// Restart the app process in place (desktop): re-exec the current
/// binary and exit, so a restored backup's identity takes effect
/// without the user hunting for the launcher. On Android a process
/// cannot re-exec itself, so this fails and the UI tells the user
/// to relaunch from the launcher instead.
///
/// # Errors
///
/// Returns an error when the restart cannot be started.
pub fn restart_app_process() -> anyhow::Result<()> {
    #[cfg(target_os = "android")]
    {
        anyhow::bail!("restart the app from the launcher to use the restored identity");
    }
    #[cfg(not(target_os = "android"))]
    {
        let exe = std::env::current_exe()?;
        let args: Vec<String> = std::env::args().skip(1).collect();
        std::process::Command::new(exe)
            .args(&args)
            .spawn()
            .map_err(|e| anyhow::anyhow!("could not restart: {e}"))?;
        std::process::exit(0);
    }
}

// ---------------------------------------------------------------------------
// Voice notes: recording, framing and playback
// ---------------------------------------------------------------------------
//
// A recorded voice note is a file of raw Opus packets with a tiny
// frame header, so playback needs no container decoder:
//
//   magic "YZOPUS1\n" (8 bytes) | channels u8 | frames:
//   u32 LE length + Opus packet, repeated.
//
// Recording captures 20 ms frames from `AudioDevice`, resamples
// them to 48 kHz when the device runs at another rate, and encodes
// them with `OpusAudio`. Playback decodes the packets and queues
// the PCM with `AudioDevice::play_pcm`, paced in real time. Picked
// audio files (WAV) are played by parsing their PCM directly;
// other containers (MP3 / Ogg / M4A) have no decoder in this crate
// and are reported honestly instead of failing silently.

/// Magic bytes at the start of a recorded voice-note file.
const VOICE_MAGIC: &[u8; 8] = b"YZOPUS1\n";

/// Frame Opus packets into voice-note file bytes.
#[must_use]
pub fn encode_voice_frames(packets: &[Vec<u8>], channels: u8) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(VOICE_MAGIC);
    out.push(channels);
    for packet in packets {
        out.extend_from_slice(
            &u32::try_from(packet.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(packet);
    }
    out
}

/// Parse voice-note file bytes back into (channels, packets).
///
/// # Errors
///
/// Returns an error when the bytes are not a voice-note file or a
/// frame is truncated.
pub fn decode_voice_frames(bytes: &[u8]) -> anyhow::Result<(u8, Vec<Vec<u8>>)> {
    if bytes.len() < VOICE_MAGIC.len() + 1 || &bytes[..VOICE_MAGIC.len()] != VOICE_MAGIC {
        anyhow::bail!("not a aether voice-note file");
    }
    let channels = bytes[VOICE_MAGIC.len()];
    if channels != 1 && channels != 2 {
        anyhow::bail!("voice-note channel count must be 1 or 2, got {channels}");
    }
    let mut packets = Vec::new();
    let mut offset = VOICE_MAGIC.len() + 1;
    while offset < bytes.len() {
        if offset + 4 > bytes.len() {
            anyhow::bail!("voice-note frame header is truncated");
        }
        let len = u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]) as usize;
        offset += 4;
        if offset + len > bytes.len() {
            anyhow::bail!("voice-note frame is truncated");
        }
        packets.push(bytes[offset..offset + len].to_vec());
        offset += len;
    }
    Ok((channels, packets))
}

/// Parse a PCM WAV file into (interleaved i16 samples, sample rate,
/// channels). Only uncompressed PCM (format 1), 16-bit, is
/// supported — anything else is an honest error, not silence.
///
/// # Errors
///
/// Returns an error when the bytes are not a supported WAV file.
pub fn parse_wav_pcm16(bytes: &[u8]) -> anyhow::Result<(Vec<i16>, u32, u16)> {
    if bytes.len() < 44 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        anyhow::bail!("not a WAV file");
    }
    let mut offset = 12;
    let mut channels: u16 = 0;
    let mut sample_rate: u32 = 0;
    let mut bits: u16 = 0;
    let mut format: u16 = 0;
    let mut data: Option<&[u8]> = None;
    while offset + 8 <= bytes.len() {
        let id = &bytes[offset..offset + 4];
        let size = u32::from_le_bytes([
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]) as usize;
        let start = offset + 8;
        if start + size > bytes.len() {
            anyhow::bail!("WAV chunk is truncated");
        }
        let chunk = &bytes[start..start + size];
        match id {
            b"fmt " => {
                if chunk.len() < 16 {
                    anyhow::bail!("WAV fmt chunk is too short");
                }
                format = u16::from_le_bytes([chunk[0], chunk[1]]);
                channels = u16::from_le_bytes([chunk[2], chunk[3]]);
                sample_rate = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                bits = u16::from_le_bytes([chunk[14], chunk[15]]);
            }
            b"data" => data = Some(chunk),
            _ => {}
        }
        offset = start + size + (size & 1);
    }
    if format != 1 {
        anyhow::bail!("only uncompressed PCM WAV files can be played (format {format})");
    }
    if bits != 16 {
        anyhow::bail!("only 16-bit WAV files can be played ({bits}-bit found)");
    }
    if channels == 0 || sample_rate == 0 {
        anyhow::bail!("WAV file has no audio format");
    }
    let Some(data) = data else {
        anyhow::bail!("WAV file has no audio data");
    };
    let mut samples = Vec::with_capacity(data.len() / 2);
    for pair in data.chunks_exact(2) {
        samples.push(i16::from_le_bytes([pair[0], pair[1]]));
    }
    Ok((samples, sample_rate, channels))
}

/// Linear-interpolation resample of interleaved i16 PCM from one
/// sample rate to another. Used when a microphone or a WAV file
/// does not run at the 48 kHz the Opus codec / output stream use:
/// without it the audio would play back at the wrong speed.
#[must_use]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
// Sample indices are bounded by `frames_in` (the loop position
// stays inside the input) and the interpolated value is clamped
// to the i16 range before conversion, so the casts cannot lose
// meaningful data; precision loss at these scales is inaudible.
pub fn resample_pcm_i16(samples: &[i16], in_rate: u32, out_rate: u32, channels: u16) -> Vec<i16> {
    if in_rate == out_rate || in_rate == 0 || out_rate == 0 || channels == 0 {
        return samples.to_vec();
    }
    let channels = usize::from(channels);
    let frames_in = samples.len() / channels;
    if frames_in == 0 {
        return Vec::new();
    }
    let frames_out =
        usize::try_from(frames_in as u64 * u64::from(out_rate) / u64::from(in_rate)).unwrap_or(0);
    let mut out = Vec::with_capacity(frames_out * channels);
    for frame in 0..frames_out {
        let position = frame as f64 * f64::from(in_rate) / f64::from(out_rate);
        let index = position.floor() as usize;
        let frac = position - index as f64;
        for channel in 0..channels {
            let a = f64::from(
                samples
                    .get(index * channels + channel)
                    .copied()
                    .unwrap_or(0),
            );
            let b = f64::from(
                samples
                    .get((index + 1).min(frames_in - 1) * channels + channel)
                    .copied()
                    .unwrap_or(0),
            );
            let value = (a + (b - a) * frac).round() as i32;
            out.push(
                i16::try_from(value.clamp(i32::from(i16::MIN), i32::from(i16::MAX))).unwrap_or(0),
            );
        }
    }
    out
}

/// Load the preview image for a media message, if it is an image,
/// GIF or sticker with bytes we can read: a received / sent file on
/// disk (under the 8 MiB preview cap), or a shipped sticker / GIF
/// asset by name. Returns the default (empty) image otherwise, so
/// the row falls back to its file label.
/// Bubble thumbnails are decoded at most this wide: a phone
/// bubble is ~280 dp, so 720 px covers 2.5x density. Decoding
/// the full camera frame (often 4000x3000, ~48 MiB RGBA) for
/// every image row on every refresh was the scroll/memory
/// killer; the full-screen viewer still loads full resolution.
const MESSAGE_THUMB_EDGE: u32 = 720;
/// Decoded bubble thumbnails kept in memory. 48 x 720x720 RGBA
/// worst case is ~95 MiB; typical 720x540 is ~72 MiB total, and
/// the cache is dropped whole when full (simple, bounded).
const MESSAGE_THUMB_CACHE_CAP: usize = 48;

fn message_thumb_cache() -> &'static Mutex<HashMap<String, Image>> {
    static CACHE: std::sync::OnceLock<Mutex<HashMap<String, Image>>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cached_thumbnail(key: &str) -> Option<Image> {
    message_thumb_cache()
        .lock()
        .ok()
        .and_then(|cache| cache.get(key).cloned())
}

fn store_thumbnail(key: String, image: &Image) {
    if let Ok(mut cache) = message_thumb_cache().lock() {
        if cache.len() >= MESSAGE_THUMB_CACHE_CAP && !cache.contains_key(&key) {
            cache.clear();
        }
        cache.insert(key, image.clone());
    }
}

/// Decode image bytes downscaled to a bubble thumbnail, EXIF
/// orientation applied. `None` on undecodable bytes.
fn decode_thumbnail_bytes(bytes: &[u8]) -> Option<Image> {
    let decoded = image::load_from_memory(bytes).ok()?;
    let thumb = decoded
        .thumbnail(MESSAGE_THUMB_EDGE, MESSAGE_THUMB_EDGE)
        .to_rgba8();
    let (width, height) = thumb.dimensions();
    if width == 0 || height == 0 {
        return None;
    }
    let orientation = aether_media::exif_orientation(bytes).unwrap_or(1);
    let (pixels, width, height) =
        aether_media::apply_orientation_rgba(thumb.as_raw(), width, height, orientation);
    let buffer = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&pixels, width, height);
    Some(Image::from_rgba8(buffer))
}

/// Cached bubble thumbnail for a media file. The key carries
/// size + mtime so a replaced file never serves a stale thumb.
fn message_thumbnail_path(path: &Path) -> Option<Image> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    let key = format!("{}:{}:{mtime}", path.display(), meta.len());
    if let Some(image) = cached_thumbnail(&key) {
        return Some(image);
    }
    let bytes = std::fs::read(path).ok()?;
    let image = decode_thumbnail_bytes(&bytes)?;
    store_thumbnail(key, &image);
    Some(image)
}

/// Cached bubble thumbnail for a bundled GIF/sticker asset.
fn message_thumbnail_asset(subdir: &str, name: &str, _ext: &str) -> Option<Image> {
    let key = format!("asset:{subdir}/{name}");
    if let Some(image) = cached_thumbnail(&key) {
        return Some(image);
    }
    let bytes = asset_bytes(subdir, name).ok()?;
    let image = decode_thumbnail_bytes(&bytes)?;
    store_thumbnail(key, &image);
    Some(image)
}

fn message_image(state: &AppState, record: &MessageRecord) -> Image {
    if !matches!(record.kind.as_str(), "image" | "gif" | "sticker") {
        return Image::default();
    }
    let media = record
        .media_id
        .as_deref()
        .and_then(|id| state.store.get_media(id).ok().flatten());
    if let Some(media) = &media {
        if let Some(path) = &media.local_path {
            let path = Path::new(path);
            if media.size_bytes <= 8 * 1024 * 1024 {
                if let Some(image) = message_thumbnail_path(path) {
                    return image;
                }
            }
        }
        if matches!(record.kind.as_str(), "gif" | "sticker") {
            if let Some(name) = &media.file_name {
                let subdir = if record.kind == "gif" {
                    "gifs"
                } else {
                    "stickers"
                };
                let ext = if record.kind == "gif" { "gif" } else { "png" };
                if let Some(image) = message_thumbnail_asset(subdir, name, ext) {
                    return image;
                }
            }
        }
    }
    Image::default()
}

/// How fresh an mDNS sighting must be to count as "online
/// now". LAN peers are never pruned from the map, so presence
/// is gated on `last_seen_millis` — a peer seen an hour ago
/// shows no dot and no "online" label, never a fake one.
const PRESENCE_FRESH_MILLIS: u64 = 180_000;

/// Real-source presence for one peer: `(known, online, label)`.
/// Known only from a fresh LAN sighting (online) or an older
/// LAN sighting (last-seen label, dot grey). No sighting at
/// all = unknown: no dot, empty label.
fn presence_for(state: &AppState, peer_id: &str) -> (bool, bool, String) {
    if let Some(presence) = contact_presence::presence_label(state, peer_id) {
        return presence;
    }
    let seen = state
        .lan_peers
        .lock()
        .ok()
        .and_then(|guard| guard.get(peer_id).map(|peer| peer.last_seen_millis));
    match seen {
        Some(millis)
            if millis > 0 && now_millis().saturating_sub(millis) <= PRESENCE_FRESH_MILLIS =>
        {
            (
                true,
                true,
                tr(state, "Online · LAN", "অনলাইন · LAN").to_string(),
            )
        }
        Some(millis) if millis > 0 => (
            true,
            false,
            format!(
                "{} {}",
                tr(state, "Last seen on LAN", "LAN-এ শেষ দেখা"),
                format_time(millis)
            ),
        ),
        _ => (false, false, String::new()),
    }
}

/// Node health pill state + localised label, from the real
/// DHT status text and LAN peer count. Counts shown are only
/// ones we actually know (nearby LAN peers).
fn refresh_node_pill(app: &AppWindow, state: &AppState) {
    let lan_count = state.lan_peers.lock().map_or(0, |guard| guard.len());
    let dht = state.dht_status_text();
    let dht_ready = dht.contains("working") || dht.contains("ready") || dht.contains("Ready");
    let (node_state, label) = if dht_ready || lan_count > 0 {
        (
            "ready",
            if lan_count > 0 {
                format!(
                    "{} · {} {}",
                    tr(state, "Node ready", "নোড প্রস্তুত"),
                    lan_count,
                    tr(state, "nearby", "কাছে")
                )
            } else {
                tr(state, "Node ready · no server", "নোড প্রস্তুত · সার্ভার নেই").to_string()
            },
        )
    } else if dht.is_empty() || dht.contains("starting") {
        (
            "searching",
            tr(state, "Finding peers…", "পিয়ার খুঁজছে…").to_string(),
        )
    } else {
        (
            "off",
            tr(state, "Offline — local only", "অফলাইন — শুধু লোকাল").to_string(),
        )
    };
    app.set_node_state(SharedString::from(node_state));
    app.set_node_label(SharedString::from(localise_ui(label)));
}

/// Refresh the chat list from the store. The folder filter
/// (`folder-filter`: "" = All chats, a `__`-prefixed smart
/// folder, a folder name, or "Archived") hides archived chats
/// from every view except Archived. Saved Messages is first,
/// then most-recently-active first.
fn refresh_chats(app: &AppWindow, state: &AppState) {
    refresh_chat_list(app, state, true);
}

/// Chat-list rebuild without the cascade into stories, the
/// node pill, folders, pinned and contacts. Message arrival
/// and presence change none of those surfaces, so repainting
/// them per frame was pure waste (store reads + model
/// replacement + delegate recreation on every heartbeat).
pub(crate) fn refresh_chat_list_only(app: &AppWindow, state: &AppState) {
    refresh_chat_list(app, state, false);
}

#[allow(clippy::too_many_lines)] // UI refresh/transfer state machine; splitting hurts locality
fn refresh_chat_list(app: &AppWindow, state: &AppState, cascade: bool) {
    let search = app.get_search_text().to_string();
    let search_lower = search.to_lowercase();
    let folder_filter = app.get_folder_filter().to_string();
    let Ok(mut conversations) = state.store.list_conversations() else {
        return;
    };
    // Conversations whose messages match the search text, via the
    // store's word index.
    let mut matching_conversations: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    if !search.trim().is_empty() {
        if let Ok(matches) = state.session.search(&search) {
            for message in matches {
                matching_conversations.insert(message.conversation_id);
            }
        }
    }
    conversations.retain(|conversation| {
        // Folder / smart-folder / archive filter (core rules:
        // archived only under Archived, smart folders by
        // kind/unread, named folders case-insensitive).
        if !aether_messaging::folders::matches_filter(conversation, &folder_filter) {
            return false;
        }
        // Search filter (title or matching message).
        search_lower.is_empty()
            || conversation.title.to_lowercase().contains(&search_lower)
            || matching_conversations.contains(&conversation.id)
    });
    // Saved Messages first, then most-recently-active first.
    conversations.sort_by(|a, b| {
        b.is_saved_messages
            .cmp(&a.is_saved_messages)
            .then_with(|| b.last_message_millis.cmp(&a.last_message_millis))
            .then_with(|| a.title.cmp(&b.title))
    });
    let mut items: Vec<ChatItem> = Vec::new();
    let mut total_unread: i32 = 0;
    let mut chat_id = state
        .chat_id
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut chat_peer = state
        .chat_peer
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for conversation in conversations {
        // Only the newest message is shown; decrypting the whole
        // history per chat made every refresh O(total messages).
        let last = state
            .store
            .last_message_for(&conversation.id)
            .ok()
            .flatten();
        let (last_text, time) = match &last {
            Some(message) => (display_text(message), format_time(message.sent_millis)),
            None => (String::new(), String::new()),
        };
        let Ok(id) = Uuid::parse_str(&conversation.id) else {
            continue;
        };
        chat_id.insert(conversation.title.clone(), id);
        if let Some(peer) = conversation
            .members
            .iter()
            .find(|member| *member != &state.local_peer_id)
        {
            chat_peer.insert(conversation.title.clone(), peer.clone());
        }
        let unread = i32::try_from(conversation.unread_count).unwrap_or(0);
        total_unread += unread;
        let peer_id = conversation
            .members
            .iter()
            .find(|member| *member != &state.local_peer_id)
            .cloned()
            .unwrap_or_default();
        let (presence_known, online, presence_label) = if peer_id.is_empty() {
            (false, false, String::new())
        } else {
            presence_for(state, &peer_id)
        };
        let typing = state.peer_typing.lock().is_ok_and(|guard| {
            guard
                .get(&id)
                .is_some_and(|(_, _, when)| when.elapsed() <= TYPING_INDICATOR_TTL)
        });
        let verified = !peer_id.is_empty()
            && state
                .store
                .get_contact(&peer_id)
                .ok()
                .flatten()
                .is_some_and(|contact| contact.verified);
        let avatar_seed = if peer_id.is_empty() {
            conversation.title.clone()
        } else {
            peer_id.clone()
        };
        let initial = conversation
            .title
            .chars()
            .next()
            .map_or_else(|| "?".to_string(), |c| c.to_uppercase().collect::<String>());
        items.push(ChatItem {
            id: SharedString::from(id.to_string()),
            name: SharedString::from(conversation.title),
            last_message: SharedString::from(last_text),
            time: SharedString::from(time),
            unread,
            unread_text: SharedString::from(unread_text(unread)),
            initial: SharedString::from(initial),
            online,
            presence_known,
            presence_label: SharedString::from(presence_label),
            typing,
            avatar_index: avatar_index(&avatar_seed),
            verified,
        });
    }
    drop(chat_id);
    drop(chat_peer);
    app.set_chats(ModelRc::new(VecModel::from(items)));
    app.set_total_unread(total_unread);
    if cascade {
        // Stories row model: real live stories from the book
        // (swept at 24 h), unseen rings first.
        stories_app::refresh_stories_row(app, state);
        refresh_node_pill(app, state);
        refresh_folders(app, state);
        refresh_contacts(app, state);
    }
}

/// Unread badge text: exact up to 99, then "99+".
fn unread_text(unread: i32) -> String {
    if unread > 99 {
        "99+".to_string()
    } else {
        unread.to_string()
    }
}

/// Where a chat row belongs after a new message: Saved
/// Messages stays pinned first, everything else goes to the
/// top of the recency order (just under Saved when present).
fn chat_row_target_index(target_is_saved: bool, first_is_saved: bool, current: usize) -> usize {
    if target_is_saved {
        0
    } else if first_is_saved && current > 0 {
        1
    } else {
        0
    }
}

/// Patch one chat-list row in place after a message arrives
/// in that conversation: preview, time, unread, typing,
/// presence and verified refresh from the store, the row
/// moves to its recency position by rotating row values
/// (delegates survive; no model replacement), and the total
/// unread badge adjusts by the row's delta. Returns `false`
/// when the row is not in the current list (new conversation,
/// un-archived, or filtered out) — the caller then rebuilds
/// the list only, still without the full cascade.
pub(crate) fn patch_chat_row(app: &AppWindow, state: &AppState, conversation_id: Uuid) -> bool {
    let Some(record) = conversation_record(state, conversation_id) else {
        return false;
    };
    let model = app.get_chats();
    let id = conversation_id.to_string();
    let mut found: Option<(usize, ChatItem)> = None;
    for row in 0..model.row_count() {
        let Some(item) = model.row_data(row) else {
            continue;
        };
        if item.id.as_str() == id {
            found = Some((row, item));
            break;
        }
    }
    let Some((row, mut item)) = found else {
        return false;
    };
    let old_unread = item.unread;
    let last = state.store.last_message_for(&record.id).ok().flatten();
    let (last_text, time) = match &last {
        Some(message) => (display_text(message), format_time(message.sent_millis)),
        None => (String::new(), String::new()),
    };
    item.last_message = SharedString::from(last_text);
    item.time = SharedString::from(time);
    item.unread = i32::try_from(record.unread_count).unwrap_or(0);
    item.unread_text = SharedString::from(unread_text(item.unread));
    item.typing = state.peer_typing.lock().is_ok_and(|guard| {
        guard
            .get(&conversation_id)
            .is_some_and(|(_, _, when)| when.elapsed() <= TYPING_INDICATOR_TTL)
    });
    let peer_id = record
        .members
        .iter()
        .find(|member| *member != &state.local_peer_id)
        .cloned()
        .unwrap_or_default();
    if peer_id.is_empty() {
        item.online = false;
        item.presence_known = false;
        item.presence_label = SharedString::from("");
        item.verified = false;
    } else {
        let (known, online, label) = presence_for(state, &peer_id);
        item.presence_known = known;
        item.online = online;
        item.presence_label = SharedString::from(label);
        item.verified = state
            .store
            .get_contact(&peer_id)
            .ok()
            .flatten()
            .is_some_and(|contact| contact.verified);
    }
    app.set_total_unread(app.get_total_unread() + item.unread - old_unread);
    let first_is_saved = row > 0
        && model
            .row_data(0)
            .and_then(|first| Uuid::parse_str(first.id.as_str()).ok())
            .and_then(|first_id| conversation_record(state, first_id))
            .is_some_and(|first| first.is_saved_messages);
    let target = chat_row_target_index(record.is_saved_messages, first_is_saved, row);
    if target == row {
        model.set_row_data(row, item);
    } else {
        // Rotate the rows between target and row down by one,
        // then drop the patched row at the top. Each
        // set_row_data repaints one existing delegate.
        let mut carry = item;
        for index in target..=row {
            let Some(previous) = model.row_data(index) else {
                break;
            };
            model.set_row_data(index, carry);
            carry = previous;
        }
    }
    true
}

/// Targeted refresh after a message lands in a conversation:
/// patch its chat row (or rebuild the list only when the row
/// is absent, plus folder tabs because a new/un-archived
/// conversation changes their counts), and refresh the open
/// conversation's messages only when it is the one on screen.
/// Stories, contacts, the node pill, pinned and scheduled
/// surfaces do not change on message arrival and are not
/// repainted.
pub(crate) fn refresh_after_message_arrival(
    app: &AppWindow,
    state: &AppState,
    conversation_id: Uuid,
) {
    if !patch_chat_row(app, state, conversation_id) {
        refresh_chat_list_only(app, state);
        refresh_folder_tabs(app, state);
    }
    let is_open = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
        == Some(conversation_id);
    if is_open {
        refresh_messages_targeted(app, state);
    }
}

/// Patch presence on the chat rows (and the open header)
/// belonging to one peer, in place, only where the rendered
/// value actually changed. A repeat heartbeat with the same
/// state repaints nothing at all — previously every 45 s
/// heartbeat rebuilt the chat list and cascaded into
/// stories, folders, contacts and pending requests.
pub(crate) fn patch_chat_presence(app: &AppWindow, state: &AppState, peer_id: &str) {
    let (known, online, label) = presence_for(state, peer_id);
    let Ok(conversations) = state.store.list_conversations() else {
        return;
    };
    // Rows whose derived peer (first non-local member, the
    // same derivation refresh_chat_list uses) is this peer.
    let ids: std::collections::HashSet<String> = conversations
        .iter()
        .filter(|conversation| {
            conversation
                .members
                .iter()
                .find(|member| *member != &state.local_peer_id)
                .is_some_and(|member| member == peer_id)
        })
        .map(|conversation| conversation.id.clone())
        .collect();
    if !ids.is_empty() {
        let model = app.get_chats();
        for row in 0..model.row_count() {
            let Some(mut item) = model.row_data(row) else {
                continue;
            };
            if !ids.contains(item.id.as_str()) {
                continue;
            }
            if item.online != online
                || item.presence_known != known
                || item.presence_label.as_str() != label
            {
                item.online = online;
                item.presence_known = known;
                item.presence_label = SharedString::from(label.clone());
                model.set_row_data(row, item);
            }
        }
    }
    patch_header_presence(app, state, peer_id, known, online, &label);
}

/// Patch the open-conversation header presence, direct chats
/// only (the same rule refresh_conversation_header applies),
/// only when the rendered value changed.
fn patch_header_presence(
    app: &AppWindow,
    state: &AppState,
    peer_id: &str,
    known: bool,
    online: bool,
    label: &str,
) {
    let current = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard);
    if let Some(conversation_id) = current
        && let Some(record) = conversation_record(state, conversation_id)
        && record.kind == "direct"
        && record
            .members
            .iter()
            .find(|member| *member != &state.local_peer_id)
            .is_some_and(|member| member == peer_id)
        && (app.get_current_chat_online() != online
            || app.get_current_chat_presence_known() != known
            || app.get_current_chat_presence_label().as_str() != localise_ui(label.to_string()))
    {
        app.set_current_chat_presence_known(known);
        app.set_current_chat_online(online);
        app.set_current_chat_presence_label(SharedString::from(localise_ui(label.to_string())));
    }
}

/// Re-patch every chat row's presence in place, change-only.
/// Presence expires by TTL with no frame arriving to trigger
/// a repaint; the node loop runs this on a slow cadence so a
/// peer who vanished stops showing "online" (and a LAN
/// sighting ageing into "last seen" updates) without ever
/// rebuilding the list.
pub(crate) fn patch_all_chat_presence(app: &AppWindow, state: &AppState) {
    let Ok(conversations) = state.store.list_conversations() else {
        return;
    };
    let peer_by_id: std::collections::HashMap<String, String> = conversations
        .iter()
        .filter_map(|conversation| {
            conversation
                .members
                .iter()
                .find(|member| *member != &state.local_peer_id)
                .map(|peer| (conversation.id.clone(), peer.clone()))
        })
        .collect();
    let model = app.get_chats();
    for row in 0..model.row_count() {
        let Some(mut item) = model.row_data(row) else {
            continue;
        };
        let Some(peer_id) = peer_by_id.get(item.id.as_str()) else {
            continue;
        };
        let (known, online, label) = presence_for(state, peer_id);
        if item.online != online
            || item.presence_known != known
            || item.presence_label.as_str() != label
        {
            item.online = online;
            item.presence_known = known;
            item.presence_label = SharedString::from(label);
            model.set_row_data(row, item);
        }
    }
    if let Some(conversation_id) = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
        && let Some(peer_id) = peer_by_id.get(&conversation_id.to_string())
    {
        let (known, online, label) = presence_for(state, peer_id);
        patch_header_presence(app, state, peer_id, known, online, &label);
    }
}

/// Refresh the folder tabs above the chat list, and the pinned
/// bar of the open conversation. Folder tabs come from
/// `list_folders` (name + count); the pinned bar from
/// `list_pinned` (message preview text).
fn refresh_folders(app: &AppWindow, state: &AppState) {
    refresh_folder_tabs(app, state);
    refresh_pinned(app, state);
}

/// Folder tabs only, without the pinned bar: a new or
/// un-archived conversation changes tab counts, but message
/// arrival never changes the pinned set.
fn refresh_folder_tabs(app: &AppWindow, state: &AppState) {
    let folders = aether_messaging::folders::list_folders(&state.store).unwrap_or_default();
    let items: Vec<FolderItem> = folders
        .into_iter()
        .map(|folder| {
            let unread = i32::try_from(folder.unread_count).unwrap_or(0);
            FolderItem {
                name: SharedString::from(folder.name),
                count: i32::try_from(folder.conversation_count).unwrap_or(0),
                unread,
                unread_text: SharedString::from(unread_text(unread)),
            }
        })
        .collect();
    app.set_folders(ModelRc::new(VecModel::from(items)));
    // Smart-tab badges: unread across non-archived, unmuted
    // chats; archived count gates the Archived tab's visibility.
    let conversations = state.store.list_conversations().unwrap_or_default();
    let unread_total: u32 = conversations
        .iter()
        .filter(|conversation| !conversation.archived && !conversation.muted)
        .map(|conversation| conversation.unread_count)
        .sum();
    let archived_total = conversations
        .iter()
        .filter(|conversation| conversation.archived)
        .count();
    let unread_total = i32::try_from(unread_total).unwrap_or(0);
    app.set_folder_unread_count(unread_total);
    app.set_folder_unread_text(SharedString::from(unread_text(unread_total)));
    let archived_total = i32::try_from(archived_total).unwrap_or(0);
    app.set_folder_archived_count(archived_total);
    app.set_folder_archived_text(SharedString::from(unread_text(archived_total)));
}

/// Refresh the pinned-messages bar of the open conversation.
fn refresh_pinned(app: &AppWindow, state: &AppState) {
    let Some(conversation_id) = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
    else {
        app.set_pinned_items(ModelRc::new(VecModel::from(Vec::<PinnedItem>::new())));
        return;
    };
    let pinned =
        aether_messaging::pins::list_pinned(&state.store, conversation_id).unwrap_or_default();
    let items: Vec<PinnedItem> = pinned
        .into_iter()
        .map(|record| PinnedItem {
            id: SharedString::from(record.id.clone()),
            text: SharedString::from(display_text(&record)),
        })
        .collect();
    app.set_pinned_items(ModelRc::new(VecModel::from(items)));
}

/// A new message un-archives its conversation: an archived chat
/// that gets a message comes back to the main list, like every
/// other messenger.
fn unarchive_on_message(state: &AppState, conversation_id: Uuid) {
    let Ok(mut conversations) = state.store.list_conversations() else {
        return;
    };
    for conversation in &mut conversations {
        if conversation.id == conversation_id.to_string() && conversation.archived {
            conversation.archived = false;
            if let Err(e) = state.store.put_conversation(conversation) {
                warn!("could not un-archive conversation: {e}");
            }
        }
    }
}

/// Refresh the contacts list from the store, and keep the selected
/// contact's Block toggle in sync: the Slint button reads
/// `selected-contact-blocked`, refreshed here on every chat-list
/// refresh.
fn refresh_contacts(app: &AppWindow, state: &AppState) {
    let Ok(contacts) = state.store.list_contacts() else {
        return;
    };
    let selected = app.get_selected_contact().to_string();
    let selected_blocked = if selected.is_empty() {
        None
    } else {
        contacts
            .iter()
            .find(|contact| contact.peer_id == selected)
            .map(|contact| contact.blocked)
    };
    let contact_items: Vec<ContactItem> = contacts
        .into_iter()
        .map(|contact| {
            let safety_number = contact.safety_number.clone().unwrap_or_else(|| {
                // No stored number: a v2 invite or LAN advertisement
                // may still have supplied the fingerprint.
                state
                    .expected_fingerprint(&contact.peer_id)
                    .and_then(|fingerprint| {
                        safety_number_for_invite(&state.fingerprint, Some(&fingerprint))
                    })
                    .unwrap_or_else(|| {
                        "No safety number yet — no fingerprint exchanged".to_string()
                    })
            });
            ContactItem {
                name: SharedString::from(contact.display_name),
                peer_id: SharedString::from(contact.peer_id),
                safety_number: SharedString::from(safety_number),
                blocked: contact.blocked,
            }
        })
        .collect();
    app.set_contacts(ModelRc::new(VecModel::from(contact_items)));
    contact_presence::refresh_pending_contacts(app, state);
    if let Some(blocked) = selected_blocked {
        app.set_selected_contact_blocked(blocked);
    }
}

/// Refresh the conversation header strip (the identity / safety
/// strip that travels with the conversation): kind, member list
/// for groups, safety / verification for 1:1 chats, and the
/// connection path (direct vs relay). Called from
/// [`refresh_messages`] so the header always matches the open chat.
#[allow(clippy::too_many_lines)] // UI refresh/transfer state machine; splitting hurts locality
fn refresh_conversation_header(app: &AppWindow, state: &AppState, conversation_id: Uuid) {
    let Some(record) = conversation_record(state, conversation_id) else {
        app.set_current_chat_kind(SharedString::from(""));
        app.set_current_chat_members_text(SharedString::from(localise_ui("")));
        app.set_current_chat_safety(SharedString::from(localise_ui("")));
        app.set_current_chat_verified(false);
        app.set_current_chat_path(SharedString::from(localise_ui("")));
        app.set_current_chat_initial(SharedString::from(""));
        return;
    };
    app.set_current_chat_kind(SharedString::from(record.kind.clone()));
    // Header avatar initial (Modern UI): first letter of the title.
    app.set_current_chat_initial(SharedString::from(peer_initial(&record.title)));
    {
        let peer_id = record
            .members
            .iter()
            .find(|member| *member != &state.local_peer_id)
            .cloned()
            .unwrap_or_default();
        let (known, online, label) = if peer_id.is_empty() || record.kind != "direct" {
            (false, false, String::new())
        } else {
            presence_for(state, &peer_id)
        };
        app.set_current_chat_presence_known(known);
        app.set_current_chat_online(online);
        app.set_current_chat_presence_label(SharedString::from(localise_ui(label)));
        app.set_current_chat_avatar_index(avatar_index(if peer_id.is_empty() {
            &record.title
        } else {
            &peer_id
        }));
    }
    if record.kind == "group" {
        let members: Vec<String> = record
            .members
            .iter()
            .map(|member| display_name_for(state, member))
            .collect();
        app.set_current_chat_members_text(SharedString::from(localise_ui(format!(
            "{} member{}: {}",
            members.len(),
            if members.len() == 1 { "" } else { "s" },
            members.join(", ")
        ))));
        app.set_current_chat_safety(SharedString::from(localise_ui(
            "Group key shared with members — messages are encrypted under the group key.",
        )));
        app.set_current_chat_verified(false);
    } else {
        let peer = record
            .members
            .iter()
            .find(|member| *member != &state.local_peer_id)
            .cloned();
        let (safety, verified) = match &peer {
            Some(peer_id) => match state.store.get_contact(peer_id).ok().flatten() {
                Some(contact) => (
                    match &contact.safety_number {
                        Some(number) => format!(
                            "Safety number: {number}{}",
                            if contact.verified { " · verified" } else { "" }
                        ),
                        None => "No safety number yet — no fingerprint exchanged".to_string(),
                    },
                    contact.verified,
                ),
                None => (
                    "No safety number yet — no fingerprint exchanged".to_string(),
                    false,
                ),
            },
            None => (String::new(), false),
        };
        app.set_current_chat_members_text(SharedString::from(localise_ui(String::new())));
        app.set_current_chat_safety(SharedString::from(localise_ui(safety)));
        app.set_current_chat_verified(verified);
    }
    let path = match &record
        .members
        .iter()
        .find(|member| *member != &state.local_peer_id)
    {
        Some(peer_id) => {
            let has_direct = state
                .peer_addr(peer_id)
                .is_some_and(|addr| !addr.ip_addrs().collect::<Vec<_>>().is_empty());
            if has_direct {
                "Direct P2P · direct address known".to_string()
            } else if state
                .extra_settings
                .lock()
                .is_ok_and(|guard| !guard.relay_url.is_empty())
                || state.store.settings().is_ok_and(|s| s.use_n0_relay)
            {
                "Via relay".to_string()
            } else {
                "Direct P2P · no relay".to_string()
            }
        }
        None => "Direct P2P · no relay".to_string(),
    };
    app.set_current_chat_path(SharedString::from(localise_ui(path)));
}

/// Profile overlay wiring (Modern UI, additive): fill the
/// overlay's fields from the store and show it. `open-my-profile`
/// shows the local identity (display name, fingerprint, safety
/// number); `open-peer-profile` prefers the selected contact, else
/// the peer of the open conversation. A group shows its member
/// list as the path, with an empty `profile-peer-id` so the Slint
/// overlay hides the 1:1 Chat / Call / Video actions. With neither
/// a selected contact nor an open conversation the overlay still
/// opens with just the chat title, rather than doing nothing.
/// Fill the profile panel with a group's own details (title as
/// the name, member list as the path). Returns `true` when the
/// record is a group and the panel was filled.
fn show_group_profile(app: &AppWindow, record: &ConversationRecord) -> bool {
    if record.kind != "group" {
        return false;
    }
    let name = record.title.clone();
    app.set_profile_kind(SharedString::from("peer"));
    app.set_profile_name(SharedString::from(name.clone()));
    app.set_profile_initial(SharedString::from(peer_initial(&name)));
    app.set_profile_peer_id(SharedString::from(""));
    app.set_profile_safety_number(SharedString::from(""));
    app.set_profile_verified(false);
    app.set_profile_path(SharedString::from(localise_ui(
        app.get_current_chat_members_text().to_string(),
    )));
    app.set_profile_visible(true);
    true
}

/// Wire the profile overlay callbacks (`open-my-profile` /
/// `open-peer-profile`).
fn wire_profile(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    app.on_open_my_profile(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let name = app.get_display_name().to_string();
        let name = if name.trim().is_empty() {
            "Me".to_string()
        } else {
            name
        };
        let safety = app.get_my_safety_number().to_string();
        // The startup text is not a safety number.
        let safety = if safety.starts_with("Add a peer") {
            String::new()
        } else {
            safety
        };
        app.set_profile_kind(SharedString::from("own"));
        app.set_profile_name(SharedString::from(name.clone()));
        app.set_profile_initial(SharedString::from(peer_initial(&name)));
        app.set_profile_peer_id(SharedString::from(app.get_my_fingerprint().to_string()));
        app.set_profile_safety_number(SharedString::from(safety));
        app.set_profile_verified(false);
        app.set_profile_path(SharedString::from(localise_ui(
            "This device · your identity — no server, no account",
        )));
        app.set_profile_visible(true);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_open_peer_profile(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let selected = app.get_selected_contact().to_string();
        let conversation = state_clone
            .current_conversation
            .lock()
            .ok()
            .and_then(|guard| *guard)
            .and_then(|id| conversation_record(&state_clone, id));
        if let Some(record) = &conversation {
            if selected.is_empty() && show_group_profile(&app, record) {
                return;
            }
        }
        let peer_id = if selected.is_empty() {
            conversation
                .as_ref()
                .and_then(|record| {
                    record
                        .members
                        .iter()
                        .find(|member| *member != &state_clone.local_peer_id)
                        .cloned()
                })
                .unwrap_or_default()
        } else {
            selected
        };
        let name = if peer_id.is_empty() {
            app.get_current_chat().to_string()
        } else {
            display_name_for(&state_clone, &peer_id)
        };
        let (safety, verified) = if peer_id.is_empty() {
            (String::new(), false)
        } else {
            match state_clone.store.get_contact(&peer_id).ok().flatten() {
                Some(contact) => (
                    contact.safety_number.clone().unwrap_or_else(|| {
                        "No safety number yet — no fingerprint exchanged".to_string()
                    }),
                    contact.verified,
                ),
                None => (
                    "No safety number yet — no fingerprint exchanged".to_string(),
                    false,
                ),
            }
        };
        let path = app.get_current_chat_path().to_string();
        app.set_profile_kind(SharedString::from("peer"));
        app.set_profile_name(SharedString::from(name.clone()));
        app.set_profile_initial(SharedString::from(peer_initial(&name)));
        app.set_profile_peer_id(SharedString::from(peer_id));
        app.set_profile_safety_number(SharedString::from(safety));
        app.set_profile_verified(verified);
        app.set_profile_path(SharedString::from(localise_ui(if path.is_empty() {
            "Direct P2P · no relay".to_string()
        } else {
            path
        })));
        app.set_profile_visible(true);
    });
}

/// Refresh the message list for the current conversation. Media
/// renders as media: images / stickers / GIFs get a real preview
/// image, voice notes get a play control, files get an open action
/// (see the Slint row, which switches on `kind`). Replies quote
/// the sender's name and a snippet, never a UUID; senders show
/// the contact display name; reactions are their own field.
/// Message ids whose reactions failed permanently (retry budget
/// spent), so the message list can mark them "not delivered"
/// instead of letting the user assume the peer got them.
fn permanently_failed_reaction_message_ids(state: &AppState) -> HashSet<String> {
    state
        .store
        .list_pending_reactions()
        .map(|pending| {
            pending
                .into_iter()
                .filter(|record| record.attempts >= MAX_DELIVERY_ATTEMPTS)
                .map(|record| record.message_id)
                .collect()
        })
        .unwrap_or_default()
}

/// Reaction emojis for a message ("❤ 👍"), with a marker when a
/// reaction failed permanently (its retry budget is spent, so the
/// peer never got it).
fn reactions_text_for(
    state: &AppState,
    record: &MessageRecord,
    failed_reactions: &HashSet<String>,
) -> String {
    let mut reactions = if let Ok(message_id) = Uuid::parse_str(&record.id) {
        state
            .session
            .list_reactions_for(message_id)
            .ok()
            .map(|reactions| {
                reactions
                    .iter()
                    .map(|reaction| reaction.emoji.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    if failed_reactions.contains(&record.id) {
        if !reactions.is_empty() {
            reactions.push(' ');
        }
        reactions.push_str("(reaction not delivered)");
    }
    reactions
}

/// Download progress 0.0..=1.0 for a message id, or -1.0 when no
/// download is in progress for it.
fn download_progress_for(state: &AppState, message_id: &str) -> f32 {
    state
        .downloads
        .lock()
        .ok()
        .and_then(|guard| {
            guard.values().find_map(|(id, done, total, _)| {
                if id != message_id {
                    return None;
                }
                Some(download_progress_fraction(*done, *total))
            })
        })
        .unwrap_or(-1.0)
}

/// Progress fraction 0.0..=1.0 for `done / total` bytes. The
/// u64→f32 cast loses precision past 2^24, which is irrelevant
/// for a progress bar (and chunk counts never get near it).
#[allow(clippy::cast_precision_loss)]
fn download_progress_fraction(done: u64, total: u64) -> f32 {
    if total == 0 {
        0.0
    } else {
        done as f32 / total as f32
    }
}

/// Poll rows for one message record: one [`PollOptionItem`]
/// per option with live counts, shares and whether we voted for
/// it, plus the closed flag and whether we may close it (the
/// creator, while it is open). Non-poll messages, or a poll
/// whose state is missing, get empty options and no close button.
fn poll_items_for(
    state: &AppState,
    record: &MessageRecord,
) -> (ModelRc<PollOptionItem>, bool, bool) {
    let empty = || ModelRc::new(VecModel::from(Vec::<PollOptionItem>::new()));
    if record.kind != "poll" {
        return (empty(), false, false);
    }
    let Ok(Some(poll)) = state.store.get_poll(&record.id) else {
        return (empty(), false, false);
    };
    let counts = aether_messaging::polls::tally(&poll);
    let shares = aether_messaging::polls::percentages(&poll);
    let ours = aether_messaging::polls::voter_choices(&poll, &state.local_peer_id).unwrap_or(&[]);
    let options: Vec<PollOptionItem> = poll
        .options
        .iter()
        .enumerate()
        .map(|(index, label)| PollOptionItem {
            label: SharedString::from(label),
            votes: counts
                .get(index)
                .copied()
                .unwrap_or(0)
                .try_into()
                .unwrap_or(i32::MAX),
            percent: shares
                .get(index)
                .copied()
                .unwrap_or(0)
                .try_into()
                .unwrap_or(100),
            selected: ours.contains(&index),
        })
        .collect();
    (
        ModelRc::new(VecModel::from(options)),
        poll.closed,
        !poll.closed && poll.creator_id == state.local_peer_id,
    )
}

/// Build one [`MessageItem`] for the message list from a
/// stored record (text/media label, reactions, poll rows,
/// video-note state, …).
fn message_item_for(
    state: &AppState,
    record: &MessageRecord,
    failed_reactions: &HashSet<String>,
    playing_id: Option<&str>,
    video_note_playing_id: Option<&str>,
    date_label: String,
) -> MessageItem {
    let media = record
        .media_id
        .as_deref()
        .and_then(|id| state.store.get_media(id).ok().flatten());
    let (text, media_label_text) = match record.kind.as_str() {
        "text" | "reply" => (record.body.clone(), String::new()),
        // A tombstone shows the placeholder, never the
        // wiped body or a media label for content that
        // is gone.
        "deleted" => (
            aether_messaging::delete::DELETED_PLACEHOLDER.to_string(),
            String::new(),
        ),
        kind => {
            let file_name = media
                .as_ref()
                .and_then(|media| media.file_name.clone())
                .unwrap_or_else(|| strip_chunk_suffix(&record.body).to_string());
            let size = media.as_ref().map_or(0, |media| media.size_bytes);
            (file_name.clone(), media_label(kind, &file_name, size))
        }
    };
    let reply_quote = record
        .reply_to
        .as_deref()
        .map_or_else(String::new, |reply_to| reply_quote_for(state, reply_to));
    let reactions = reactions_text_for(state, record, failed_reactions);
    let image = message_image(state, record);
    let has_image = image.size().width > 0 && image.size().height > 0;
    let voice_playing = playing_id == Some(record.id.as_str());
    let (video_note_playing, video_note_image, video_note_has_image, video_note_progress) =
        video_note_ui_state(state, record, video_note_playing_id);
    let is_mine = record.sender_id == state.local_peer_id;
    // Telegram round: forwarded header, edited marker,
    // disappearing countdown, download progress and the
    // voice-note waveform for this message.
    let forwarded_from = forwarded_from_text(record);
    let expiry_hint = expiry_hint_text(record.expires_at_millis, now_millis());
    let download_progress = download_progress_for(state, &record.id);
    let voice_waveform = if record.kind == "voice" {
        record
            .media_id
            .as_deref()
            .map_or_else(Vec::new, |id| voice_waveform_for(state, id))
    } else {
        Vec::new()
    };
    // Polls: one option row per option, with live counts,
    // shares and whether we voted for it.
    let (poll_options, poll_closed, poll_can_close) = poll_items_for(state, record);
    let deleted = aether_messaging::delete::is_deleted(record);
    MessageItem {
        id: SharedString::from(record.id.clone()),
        sender: SharedString::from(display_name_for(state, &record.sender_id)),
        text: SharedString::from(text),
        is_mine,
        time: SharedString::from(format_time(record.sent_millis)),
        date_label: SharedString::from(date_label),
        status: SharedString::from(record.status.clone()),
        kind: SharedString::from(record.kind.clone()),
        media_label: SharedString::from(media_label_text),
        image,
        has_image,
        reactions: SharedString::from(reactions),
        reply_quote: SharedString::from(reply_quote),
        voice_playing,
        edited: record.edited_millis.is_some(),
        deleted,
        forwarded_from: SharedString::from(forwarded_from),
        expiry_hint: SharedString::from(expiry_hint),
        download_progress,
        voice_waveform: ModelRc::new(VecModel::from(voice_waveform)),
        poll_options,
        poll_closed,
        poll_can_close,
        video_note_playing,
        video_note_image,
        video_note_has_image,
        video_note_progress,
        seen_label: SharedString::from(""),
    }
}

/// Localised "Seen HH:MM" / "Viewed HH:MM" / "Played HH:MM"
/// caption (group: "Seen by N · first HH:MM") from real receipt
/// times in the seen book. Empty when no timed event exists.
fn seen_label_for(state: &AppState, seen: &aether_messaging::SeenState) -> String {
    let (verb_en, verb_bn, count, first) = if seen.played_count() > 0 {
        (
            "Played",
            "চালানো হয়েছে",
            seen.played_count(),
            seen.first_played_millis(),
        )
    } else if seen.viewed_count() > 0 {
        (
            "Viewed",
            "দেখা হয়েছে",
            seen.viewed_count(),
            seen.first_viewed_millis(),
        )
    } else if seen.read_count() > 0 {
        (
            "Seen",
            "দেখা হয়েছে",
            seen.read_count(),
            seen.first_read_millis(),
        )
    } else {
        return String::new();
    };
    let Some(first) = first else {
        return String::new();
    };
    let verb = tr(state, verb_en, verb_bn);
    if count > 1 && is_bn(state) {
        format!("{verb} · {count} জন · প্রথম {}", format_time(first))
    } else if count > 1 {
        format!("{verb} by {count} · first {}", format_time(first))
    } else {
        format!("{verb} {}", format_time(first))
    }
}

fn refresh_messages(app: &AppWindow, state: &AppState) {
    refresh_messages_inner(app, state, true);
}

/// Open-conversation refresh without the pinned / scheduled /
/// live-location / disappearing-label cascade: message
/// arrival, edits, deletes and receipts change none of those
/// surfaces, so they are not re-read or repainted per frame.
pub(crate) fn refresh_messages_targeted(app: &AppWindow, state: &AppState) {
    refresh_messages_inner(app, state, false);
}

fn refresh_messages_inner(app: &AppWindow, state: &AppState, cascade: bool) {
    sync_typing_ui(app, state);
    let Some(conversation_id) = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
    else {
        app.set_messages(ModelRc::new(VecModel::from(Vec::<MessageItem>::new())));
        app.set_messages_has_more(false);
        app.set_current_chat_kind(SharedString::from(""));
        app.set_current_chat_members_text(SharedString::from(localise_ui("")));
        app.set_current_chat_safety(SharedString::from(localise_ui("")));
        app.set_current_chat_verified(false);
        app.set_current_chat_path(SharedString::from(localise_ui("")));
        app.set_current_chat_initial(SharedString::from(""));
        return;
    };
    refresh_conversation_header(app, state, conversation_id);
    // Paged history: only the newest `loaded` messages are
    // decrypted/rendered. Switching conversation resets the
    // window to one page and scrolls to the newest message.
    let (loaded, switched) = {
        let mut window = state
            .message_window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let switched = window.conversation != Some(conversation_id);
        if switched {
            window.conversation = Some(conversation_id);
            window.loaded = MESSAGE_PAGE_SIZE;
            window.shown = 0;
            window.anchor_pending = false;
        }
        (window.loaded, switched)
    };
    let Ok((records, has_more)) =
        state
            .store
            .list_messages_for_before(&conversation_id.to_string(), None, loaded)
    else {
        return;
    };
    // Reactions that failed permanently (retry budget spent):
    // marked in the list, so the user sees the peer never got
    // them instead of assuming they did.
    let failed_reactions = permanently_failed_reaction_message_ids(state);
    let playing_id = state
        .voice_playing
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(|playing| playing.message_id.clone()));
    let video_note_playing_id = state
        .video_note_playing
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(|playing| playing.message_id.clone()));
    let now = now_millis();
    let mut prev_day: Option<i64> = None;
    let mut items: Vec<MessageItem> = records
        .into_iter()
        .map(|record| {
            let label = date_label_for(record.sent_millis, prev_day, now, is_bn(state));
            prev_day = Some(day_number(record.sent_millis));
            message_item_for(
                state,
                &record,
                &failed_reactions,
                playing_id.as_deref(),
                video_note_playing_id.as_deref(),
                label,
            )
        })
        .collect();
    // Seen ticks + caption from the seen book: a viewed/played
    // event outranks the stored read status, and the caption
    // under the last own seen message carries the real receipt
    // time ("Seen 14:32", group: "Seen by 3 · first 14:32").
    // No book entry = no time is invented; the stored status
    // still drives the ticks.
    //
    // Reciprocity (Signal): with read receipts off, other
    // people's read/viewed/played state is not displayed at
    // all — own messages top out at the delivered tick and no
    // seen caption renders. The book still records events, so
    // turning the toggle back on shows them again.
    if !read_receipts_app::enabled(state) {
        for item in items.iter_mut().filter(|item| item.is_mine) {
            if matches!(item.status.as_str(), "read" | "viewed" | "played") {
                item.status = SharedString::from("delivered");
            }
            item.seen_label = SharedString::from("");
        }
    } else if let Ok(book) = state.seen_book.lock() {
        for item in items.iter_mut().filter(|item| item.is_mine) {
            if let Some(seen) = book.get(item.id.as_str()) {
                if seen.played_count() > 0 {
                    item.status = SharedString::from("played");
                } else if seen.viewed_count() > 0 {
                    item.status = SharedString::from("viewed");
                } else if seen.read_count() > 0 && item.status != "read" {
                    item.status = SharedString::from("read");
                }
            }
        }
        if let Some(item) = items.iter_mut().rev().find(|item| {
            item.is_mine && matches!(item.status.as_str(), "read" | "viewed" | "played")
        }) {
            let label = book
                .get(item.id.as_str())
                .map(|seen| seen_label_for(state, seen))
                .filter(|label| !label.is_empty())
                .unwrap_or_else(|| {
                    if item.status == "played" {
                        tr(state, "Played", "চালানো হয়েছে").to_string()
                    } else if item.status == "viewed" {
                        tr(state, "Viewed", "দেখা হয়েছে").to_string()
                    } else {
                        tr(state, "Seen", "দেখা হয়েছে").to_string()
                    }
                });
            item.seen_label = SharedString::from(label);
        }
    }
    let shown = items.len();
    app.set_messages(ModelRc::new(VecModel::from(items)));
    app.set_messages_has_more(has_more);
    {
        let mut window = state
            .message_window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        window.has_more = has_more;
        if window.anchor_pending {
            // Older page prepended: keep the previously first
            // visible row on screen instead of jumping to top.
            let anchor_row = shown.saturating_sub(window.shown);
            window.anchor_pending = false;
            window.anchor_trigger = window.anchor_trigger.wrapping_add(1);
            app.set_messages_anchor_row(i32::try_from(anchor_row).unwrap_or(0));
            app.set_messages_anchor_trigger(window.anchor_trigger);
        } else if switched {
            window.bottom_trigger = window.bottom_trigger.wrapping_add(1);
            app.set_messages_bottom_trigger(window.bottom_trigger);
        }
        window.shown = shown;
    }
    if cascade {
        refresh_pinned(app, state);
        refresh_scheduled(app, state);
        refresh_live_locations(app, state);
        refresh_disappearing_label(app, state, conversation_id);
    }
}

/// Refresh the scheduled-messages list for the open conversation
/// (send-time order, pending + failed, with a relative send time).
fn refresh_scheduled(app: &AppWindow, state: &AppState) {
    let Some(conversation_id) = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
    else {
        app.set_scheduled_items(ModelRc::new(VecModel::from(Vec::<ScheduledItem>::new())));
        return;
    };
    let scheduled = aether_messaging::schedule::list_scheduled_for(&state.store, conversation_id)
        .unwrap_or_default();
    let now = now_millis();
    let items: Vec<ScheduledItem> = scheduled
        .into_iter()
        .map(|record| {
            let remaining = record.send_at_millis.saturating_sub(now);
            let bn = is_bn(state);
            let time = if remaining < 60_000 {
                if bn {
                    format!("{} সেকেন্ডে", remaining / 1000)
                } else {
                    format!("in {}s", remaining / 1000)
                }
            } else if remaining < 3_600_000 {
                if bn {
                    format!("{} মিনিটে", remaining / 60_000)
                } else {
                    format!("in {}m", remaining / 60_000)
                }
            } else {
                format_time(record.send_at_millis)
            };
            let mut text = truncate_snippet(&record.body, 60);
            if record.status == "failed" {
                text.push_str(if bn {
                    " (ব্যর্থ)"
                } else {
                    " (failed)"
                });
            }
            ScheduledItem {
                id: SharedString::from(record.id),
                text: SharedString::from(text),
                time: SharedString::from(time),
            }
        })
        .collect();
    app.set_scheduled_items(ModelRc::new(VecModel::from(items)));
}

/// Refresh the live-location rows for the open conversation from
/// the tracker (own shares + peers' shares, unexpired).
fn refresh_live_locations(app: &AppWindow, state: &AppState) {
    let Some(conversation_id) = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
    else {
        app.set_live_locations(ModelRc::new(VecModel::from(Vec::<LiveLocationItem>::new())));
        return;
    };
    let now = now_millis();
    let items: Vec<LiveLocationItem> = {
        let Ok(guard) = state.location_tracker.lock() else {
            app.set_live_locations(ModelRc::new(VecModel::from(Vec::<LiveLocationItem>::new())));
            return;
        };
        guard
            .active_for(conversation_id, now)
            .into_iter()
            .map(|share| {
                let remaining = share.expires_at_millis.saturating_sub(now);
                let remaining_text = if remaining < 60_000 {
                    format!("{}s left", remaining / 1000)
                } else if remaining < 3_600_000 {
                    format!("{}m left", remaining / 60_000)
                } else {
                    format!("{}h left", remaining / 3_600_000)
                };
                LiveLocationItem {
                    share_id: SharedString::from(share.share_id.to_string()),
                    peer_name: SharedString::from(display_name_for(state, &share.peer_id)),
                    coords: SharedString::from(format!(
                        "{:.5}, {:.5} · {}",
                        share.lat,
                        share.lon,
                        share.source_accuracy_text()
                    )),
                    remaining: SharedString::from(remaining_text),
                    is_mine: share.peer_id == state.local_peer_id,
                }
            })
            .collect()
    };
    app.set_live_locations(ModelRc::new(VecModel::from(items)));
}

/// The disappearing-message timer label for the open conversation
/// ("Off", "5s", "1m", "1h", "1d", "1wk", or "Ns" for a custom
/// value), shown in the chat header.
fn disappearing_timer_label(timer_secs: Option<u64>) -> String {
    match timer_secs {
        None => "Off".to_string(),
        Some(5) => "5s".to_string(),
        Some(60) => "1m".to_string(),
        Some(3600) => "1h".to_string(),
        Some(86_400) => "1d".to_string(),
        Some(604_800) => "1wk".to_string(),
        Some(secs) => format!("{secs}s"),
    }
}

fn refresh_disappearing_label(app: &AppWindow, state: &AppState, conversation_id: Uuid) {
    let timer =
        aether_messaging::disappearing::timer_for(&state.store, &conversation_id.to_string())
            .ok()
            .flatten();
    app.set_disappearing_timer_text(SharedString::from(localise_ui(disappearing_timer_label(
        timer,
    ))));
}

/// "Forwarded from {name}" for a stored forward, or "" when the
/// message was not forwarded (or its forward info does not parse).
fn forwarded_from_text(record: &MessageRecord) -> String {
    let Some(encoded) = &record.forwarded_from else {
        return String::new();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(encoded) else {
        return String::new();
    };
    value
        .get("from_name")
        .and_then(|name| name.as_str())
        .map_or_else(String::new, |name| {
            localise_ui(format!("Forwarded from {name}"))
        })
}

/// Disappearing-message countdown for a stored expiry ("disappears
/// in 4m"), or "" when the message never expires.
fn expiry_hint_text(expires_at_millis: Option<u64>, now: u64) -> String {
    let Some(expires) = expires_at_millis else {
        return String::new();
    };
    let remaining = expires.saturating_sub(now);
    if remaining == 0 {
        return localise_ui(if UI_BN.load(Ordering::Relaxed) {
            "মুছে যাচ্ছে…"
        } else {
            "disappearing…"
        });
    }
    let secs = remaining / 1000;
    localise_ui(if secs < 60 {
        format!("disappears in {secs}s")
    } else if secs < 3600 {
        format!("disappears in {}m", secs / 60)
    } else if secs < 86_400 {
        format!("disappears in {}h", secs / 3600)
    } else {
        format!("disappears in {}d", secs / 86_400)
    })
}

/// Persist a voice-note waveform sidecar for the message whose
/// body starts with `file_name` (the voice note just sent), so
/// `voice_waveform_for` can render its bars. Best-effort: a
/// missing message simply means no waveform is shown.
fn write_voice_waveform_sidecar(
    state: &AppState,
    conversation_id: Uuid,
    file_name: &str,
    waveform: &[u8],
) {
    if waveform.is_empty() {
        return;
    }
    let Ok(messages) = state.store.list_messages_for(&conversation_id.to_string()) else {
        return;
    };
    let Some(media_id) = messages.iter().rev().find_map(|message| {
        if message.kind == "voice" && message.body.starts_with(file_name) {
            message.media_id.clone()
        } else {
            None
        }
    }) else {
        return;
    };
    let dir = state.data_dir.join("voice-notes");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let _ = std::fs::write(
        dir.join(format!("{media_id}.waveform.json")),
        serde_json::to_vec(waveform).unwrap_or_default(),
    );
}

/// Voice-note waveform peaks (0..1) for a media id, from the
/// sidecar file written at record time, or empty when absent.
fn voice_waveform_for(state: &AppState, media_id: &str) -> Vec<f32> {
    let path = state
        .data_dir
        .join("voice-notes")
        .join(format!("{media_id}.waveform.json"));
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    let Ok(peaks) = serde_json::from_slice::<Vec<u8>>(&bytes) else {
        return Vec::new();
    };
    peaks.iter().map(|peak| f32::from(*peak) / 255.0).collect()
}

/// Update the call screen from the live call session — and from a
/// pending incoming offer, which shows the accept / decline panel.
/// When an offer first appears the call page is opened so the user
/// actually sees it.
/// Format a connected-call duration: `mm:ss` under an hour
/// (`00:00`, `00:05`, `01:05`, `59:59`), `h:mm:ss` past an hour
/// (`1:00:00`, `1:01:01`, `10:00:00`). The hours part is not
/// zero-padded — a call timer reads `1:01:01`, not `01:01:01`.
fn format_call_duration(elapsed_secs: u64) -> String {
    let hours = elapsed_secs / 3600;
    let minutes = (elapsed_secs % 3600) / 60;
    let seconds = elapsed_secs % 60;
    if hours == 0 {
        format!("{minutes:02}:{seconds:02}")
    } else {
        format!("{hours}:{minutes:02}:{seconds:02}")
    }
}

/// The call-duration text for the call screen, from the real
/// connect timestamp: `""` unless the current call is Connected
/// and has a connect time, so the clock never runs while ringing
/// and never survives the call ending. The node task pushes this
/// once a second while it is non-empty (see `node_task`); every
/// `sync_call_ui` also refreshes it, so the screen clears the
/// moment the call ends.
fn call_duration_text(state: &AppState) -> String {
    let Some(start) = state.call_connected_at.lock().ok().and_then(|guard| *guard) else {
        return String::new();
    };
    let connected = state
        .call
        .lock()
        .ok()
        .and_then(|guard| {
            guard
                .as_ref()
                .map(|call| call.state == CallState::Connected)
        })
        .unwrap_or(false);
    if !connected {
        return String::new();
    }
    format_call_duration(start.elapsed().as_secs())
}

/// First character of a display name, upper-cased, for the call
/// screen's avatar circle (`"?"` when the name is empty).
fn peer_initial(name: &str) -> String {
    match name.chars().next() {
        Some(c) => c.to_uppercase().collect(),
        None => "?".to_string(),
    }
}

/// Clear the call-duration connect timestamp: the clock belongs
/// to one call only, so a new call and a ended call both reset it
/// (the clock itself only starts again at ICE Connected — see
/// `poll_call_and_mdns`).
fn clear_call_connected_at(state: &AppState) {
    if let Ok(mut guard) = state.call_connected_at.lock() {
        *guard = None;
    }
}

/// Whether the pipeline's audio counters name a live audio
/// problem worth showing on the call screen. Pure: the caller
/// passes the call state and the pipeline's stats, and this
/// decides whether `MediaPipeline::audio_status_text()` should
/// be appended to the status line (see `sync_call_ui`).
///
/// The rules, in order:
/// - No microphone at all is always a problem: nothing can be
///   sent, and the user needs to know why.
/// - Nothing sent while Connected, or with capture/encode
///   errors, is a problem: the mic loop counts only successful
///   sends, so zero sent with errors means outbound audio never
///   left the device (this is how the 44.1 kHz Opus frame-size
///   bug showed up). Zero sent while still Ringing/Connecting
///   with no errors is not: the mic loop may simply not have
///   produced its first packet yet.
/// - No peer audio decoded while Connected, or with decode
///   errors, is a problem: Opus silence is still encoded and
///   sent, so a connected call with zero remote frames means
///   peer audio is not arriving (or not decoding).
/// - Peer audio decoded but never played is a problem: the
///   speaker is missing or its writes are failing.
///
/// A healthy call returns false, so the normal connected
/// display stays clean. One transient: the first sync just
/// after connect can briefly report "No audio heard from peer
/// yet" before the first remote frame lands; it clears on the
/// next sync, and staying is exactly the failure this surfaces.
fn audio_status_is_problem(state: CallState, counters: &PipelineStats) -> bool {
    if !counters.has_mic {
        return true;
    }
    if counters.sent_audio_packets == 0
        && (state == CallState::Connected
            || counters.mic_capture_errors > 0
            || counters.mic_encode_errors > 0)
    {
        return true;
    }
    if counters.remote_audio_frames == 0 {
        return counters.remote_audio_decode_errors > 0 || state == CallState::Connected;
    }
    counters.remote_audio_played == 0
}

/// The live audio diagnosis for the call screen, if the
/// pipeline's counters name a problem: the
/// `audio_status_text()` line (see
/// `audio_status_is_problem`), or `None` when the call is
/// healthy. Only live calls (Ringing / Connecting /
/// Connected) get the diagnosis — a failed or ended call
/// already shows its own error, and a healthy call shows
/// nothing extra.
fn call_audio_problem(state: &AppState, call: &CallSession) -> Option<String> {
    if !matches!(
        call.state,
        CallState::Ringing | CallState::Connecting | CallState::Connected
    ) {
        return None;
    }
    let pipeline = state.media_pipeline.lock().ok()?;
    let pipeline = pipeline.as_ref()?;
    let counters = pipeline.stats();
    if audio_status_is_problem(call.state, &counters) {
        Some(pipeline.audio_status_text())
    } else {
        None
    }
}

fn sync_call_ui(app: &AppWindow, state: &AppState) {
    // A finished call may have landed in history (missed
    // badge / Calls tab list) since the last sync.
    calls_app::sync_calls_badge(app, state);
    let (roster, limit) = group_call_app::group_call_ui_text(state);
    app.set_group_call_roster(SharedString::from(roster));
    app.set_group_call_limit(SharedString::from(limit));
    if let Some(offer) = state.pending_call_offer.lock().ok().and_then(|guard| {
        guard
            .as_ref()
            .filter(|offer| !offer.is_expired(now_millis()))
            .map(|offer| offer.peer_id.clone())
    }) {
        app.set_incoming_call(true);
        app.set_call_peer(SharedString::from(display_name_for(state, &offer)));
        app.set_call_peer_initial(SharedString::from(peer_initial(&display_name_for(
            state, &offer,
        ))));
        app.set_call_state_code(SharedString::from("incoming"));
        app.set_call_state(SharedString::from(tr(state, "Incoming call", "ইনকামিং কল")));
        // No clock before the call is answered: the duration
        // starts at ICE Connected, not at the ring.
        app.set_call_duration(SharedString::from(""));
        if app.get_current_page() != "call" {
            app.set_current_page(SharedString::from("call"));
        }
        return;
    }
    app.set_incoming_call(false);
    let Some(call) = state.call.lock().ok().and_then(|guard| guard.clone()) else {
        app.set_call_state_code(SharedString::from("idle"));
        app.set_call_state(SharedString::from(tr(state, "Idle", "নিষ্ক্রিয়")));
        app.set_call_is_video(false);
        app.set_call_camera_off(false);
        app.set_call_sharing_screen(false);
        app.set_remote_sharing_screen(false);
        app.set_call_speakerphone(false);
        app.set_call_video_status(SharedString::from(localise_ui("")));
        // No call: the duration freezes at nothing, not at the
        // last call's time.
        app.set_call_duration(SharedString::from(""));
        app.set_call_peer_initial(SharedString::from(""));
        app.set_call_peer_id(SharedString::from(""));
        app.set_call_peer_volume(1.0);
        return;
    };
    // Code drives Slint logic; the label is display-only and
    // localised, so BN mode can never hide live controls.
    app.set_call_state_code(SharedString::from(match call.state {
        CallState::Idle => "idle",
        CallState::Ringing => "ringing",
        CallState::Connecting => "connecting",
        CallState::Connected => "connected",
        CallState::Ended => "ended",
        CallState::Failed => "failed",
    }));
    app.set_call_state(SharedString::from(match call.state {
        CallState::Idle => tr(state, "Idle", "নিষ্ক্রিয়"),
        CallState::Ringing => tr(state, "Ringing", "রিং হচ্ছে"),
        CallState::Connecting => tr(state, "Connecting", "সংযোগ হচ্ছে"),
        CallState::Connected => tr(state, "Connected", "সংযুক্ত"),
        CallState::Ended => tr(state, "Ended", "কল শেষ"),
        CallState::Failed => tr(state, "Failed", "কল ব্যর্থ"),
    }));
    app.set_call_peer_initial(SharedString::from(peer_initial(&display_name_for(
        state,
        &call.peer_id,
    ))));
    app.set_call_peer_id(SharedString::from(call.peer_id.clone()));
    app.set_call_peer_volume(
        state
            .media_pipeline
            .lock()
            .ok()
            .and_then(|guard| {
                guard
                    .as_ref()
                    .map(|pipeline| pipeline.peer_volume(&call.peer_id))
            })
            .unwrap_or(1.0),
    );
    app.set_call_duration(SharedString::from(call_duration_text(state)));
    app.set_call_muted(call.muted);
    app.set_call_is_video(call.media == MediaKind::Video);
    app.set_call_camera_off(call.camera_off);
    app.set_call_sharing_screen(call.screen_sharing);
    let remote_sharing = state.remote_sharing_screen.load(Ordering::SeqCst);
    app.set_remote_sharing_screen(remote_sharing);
    app.set_call_speakerphone(state.call_speakerphone.load(Ordering::SeqCst));
    // The status line: what our video is doing (camera / screen
    // share / off, at which tier) and what the peer's video is
    // doing (live / waiting / sharing). It is recomputed from
    // live state on every sync, so it can never go stale.
    // A live audio problem is appended to the same line (see
    // `call_audio_problem`): a silent audio failure must be
    // visible on the call screen, not silent. Only live calls
    // (Ringing / Connecting / Connected) get the audio
    // diagnosis — a failed or ended call already shows its own
    // error, and a healthy call shows nothing extra.
    let video_info = state.call_video.lock().ok().and_then(|guard| guard.clone());
    let (remote_arrived, remote_decoded) = state
        .media_pipeline
        .lock()
        .ok()
        .and_then(|guard| {
            guard.as_ref().map(|pipeline| {
                let counters = pipeline.stats();
                (counters.remote_video_frames, counters.remote_video_decoded)
            })
        })
        .unwrap_or((0, 0));
    let mut status = call_video_status_text(
        call.media,
        call.state,
        call.screen_sharing,
        call.camera_off,
        video_info.as_ref(),
        remote_sharing,
        remote_arrived,
        remote_decoded,
        platform_video_caps().decoder_supported,
    );
    if let Some(problem) = call_audio_problem(state, &call) {
        if status.is_empty() {
            status = problem;
        } else {
            status.push_str(" · ");
            status.push_str(&problem);
        }
    }
    app.set_call_video_status(SharedString::from(localise_ui(status)));
    // A screen share that produced no frames (the user declined
    // the system screen-capture dialog, or capture failed) is a
    // live problem, not a stale warning: surface the pipeline's
    // screen-specific error while sharing is still on.
    if call.screen_sharing {
        if let Some(error) = state.media_pipeline.lock().ok().and_then(|guard| {
            guard
                .as_ref()
                .and_then(|pipeline| pipeline.screen_share_error())
        }) {
            app.set_call_error(SharedString::from(localise_ui(error)));
        }
    }
    // A bare "Failed" says nothing: give the reason and the next
    // step, unless a more specific error (permissions, no address)
    // is already showing. A connected call clears any stale
    // failure text.
    if call.state == CallState::Failed && app.get_call_error().is_empty() {
        app.set_call_error(SharedString::from(localise_ui(tr(
            state,
            "Call ended unexpectedly — the connection dropped. Try calling again.",
            "কল হঠাৎ শেষ হয়ে গেছে — সংযোগ ছিন্ন হয়েছে। আবার কল করুন।",
        ))));
    } else if call.state == CallState::Connected {
        app.set_call_error(SharedString::from(localise_ui("")));
    }
}

/// The call screen's video status line, as pure text from live
/// state: what our video is doing, at which tier, and what the
/// peer's video is doing. No state is invented here — every
/// branch reads a value the caller measured (tier, flags,
/// counters, decoder availability).
///
/// Examples: "Camera — 1080p · Waiting for peer video…",
/// "Sharing your screen — 1080p · Peer video is live",
/// "4k60 not supported on this device — using 1080p" (as the
/// second sentence of the local part), "Audio call — Opus
/// 48 kHz." for audio calls, and "" when there is no live call
/// to describe.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::fn_params_excessive_bools)]
// Nine plain inputs, one per measured value: grouping them
// into a struct would hide the test matrix behind a
// constructor and make the call sites harder to read. The
// bools are five independent flags (sharing, camera off,
// remote sharing, remote live, decoder available) — a struct
// would not make them any less boolean.
fn call_video_status_text(
    media: MediaKind,
    state: CallState,
    screen_sharing: bool,
    camera_off: bool,
    video: Option<&CallVideoInfo>,
    remote_sharing: bool,
    remote_frames: u64,
    remote_decoded: u64,
    decode_available: bool,
) -> String {
    if media != MediaKind::Video {
        return "Audio call — Opus 48 kHz.".to_string();
    }
    if matches!(
        state,
        CallState::Idle | CallState::Ended | CallState::Failed
    ) {
        return String::new();
    }
    let Some(video) = video else {
        return "Video call — setting up…".to_string();
    };
    let mut local = if !video.send_available {
        // The notice already carries the honest reason.
        video
            .notice
            .clone()
            .unwrap_or_else(|| "Video sending is not available on this device.".to_string())
    } else if matches!(state, CallState::Ringing | CallState::Connecting) {
        format!(
            "Connecting — video starts when the call connects ({})",
            video.tier_label
        )
    } else if screen_sharing {
        format!("Sharing your screen — {}", video.tier_label)
    } else if camera_off {
        "Camera off".to_string()
    } else {
        format!("Camera — {}", video.tier_label)
    };
    if video.send_available {
        if let Some(notice) = &video.notice {
            local.push_str(". ");
            local.push_str(notice);
        }
    }
    if state != CallState::Connected {
        return local;
    }
    let remote = if remote_sharing {
        "Peer is sharing their screen".to_string()
    } else if remote_decoded > 0 {
        "Peer video is live".to_string()
    } else if remote_frames > 0 && !decode_available {
        "Receiving peer video, but this build cannot decode it yet".to_string()
    } else if remote_frames > 0 {
        "Receiving peer video…".to_string()
    } else {
        "Waiting for peer video…".to_string()
    };
    format!("{local} · {remote}")
}

/// Refresh the call screen's video images from the pipeline:
/// the local preview (camera or screen, downscaled) and the
/// decoded remote video, when one has arrived. Called from the
/// node task at most twice a second while the call page is
/// showing — the PNG encode of a full-size frame on every poll
/// would be wasteful, and the images only matter on that page.
/// Also re-syncs the call UI, so the status line (which depends
/// on remote-frame counters) updates even without a state
/// transition.
fn refresh_call_video(app: &AppWindow, state: &AppState) {
    let Some(pipeline) = state
        .media_pipeline
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
    else {
        app.set_call_remote_video_live(false);
        app.set_group_call_tiles(ModelRc::new(VecModel::from(Vec::<GroupTileItem>::new())));
        return;
    };
    // Group tiles: active-speaker order from the core, each
    // leg's own decoded frame (name tile until it decodes).
    let tiles: Vec<GroupTileItem> = group_call_app::group_tiles(state)
        .into_iter()
        .map(|(peer_id, name, speaking)| {
            let png = pipeline.remote_tile_png_scaled(&peer_id, 320);
            GroupTileItem {
                volume: pipeline.peer_volume(&peer_id),
                peer_id: SharedString::from(peer_id),
                name: SharedString::from(name),
                live: png.is_some(),
                image: png
                    .as_deref()
                    .and_then(|bytes| Image::load_from_data(bytes, Some("png")).ok())
                    .unwrap_or_default(),
                speaking,
            }
        })
        .collect();
    app.set_group_call_tiles(ModelRc::new(VecModel::from(tiles)));
    if let Some(png) = pipeline.local_preview_png_scaled(320) {
        app.set_call_local_preview_image(
            Image::load_from_data(&png, Some("png")).unwrap_or_default(),
        );
    }
    match pipeline.remote_preview_png_scaled(640) {
        Some(png) => {
            app.set_call_remote_video_image(
                Image::load_from_data(&png, Some("png")).unwrap_or_default(),
            );
            app.set_call_remote_video_live(true);
        }
        None => app.set_call_remote_video_live(false),
    }
    sync_call_ui(app, state);
}

// ---------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------

/// Find the latest own message in a conversation whose body matches.
fn latest_own_message(
    state: &AppState,
    conversation_id: Uuid,
    body: &str,
) -> Option<MessageRecord> {
    let records = state.session.history(conversation_id).ok()?;
    records
        .into_iter()
        .filter(|record| record.sender_id == state.local_peer_id && record.body == body)
        .max_by_key(|record| record.sent_millis)
}

/// Mark a stored message record with a new status.
fn set_message_status(state: &AppState, record: &MessageRecord, status: &str) {
    let mut updated = record.clone();
    updated.status = status.to_string();
    if let Err(e) = state.store.put_message(&updated) {
        warn!("could not update message status: {e}");
    }
}

/// Update a conversation's last-message timestamp.
fn touch_conversation(state: &AppState, conversation_id: Uuid) {
    let Ok(conversations) = state.store.list_conversations() else {
        return;
    };
    for mut conversation in conversations {
        if conversation.id == conversation_id.to_string() {
            conversation.last_message_millis = now_millis();
            if let Err(e) = state.store.put_conversation(&conversation) {
                warn!("could not update conversation: {e}");
            }
        }
    }
}

/// Send a text message in the current conversation: for a group
/// conversation the message goes out under the shared group key;
/// for a 1:1 conversation the ratchet session must exist first —
/// when it does not, the handshake / identity exchange is kicked
/// off and the message is kept locally as Queued instead of being
/// dropped. When no peer address or node is available, the message
/// is persisted and queued through the session instead.
///
/// # Errors
///
/// Returns an error when there is no current conversation, the
/// message is too large, the peer is unknown, or persistence fails.
pub fn send_text_message(state: &AppState, text: &str) -> anyhow::Result<()> {
    validate_text_message(text)?;
    let Some(conversation_id) = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
    else {
        anyhow::bail!("add a contact first, then send a message");
    };
    // Edit mode: the composer holds a new body for an existing
    // message instead of a new message. The local edit is applied
    // first (`prepare_edit`), then the edit frame is fanned out
    // to the peer (1:1) or every member (group) over their 1:1
    // ratchet — best-effort, like a reaction: the local edit
    // stands even if the peer is offline.
    if let Some(message_id) = state
        .editing_message_id
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
    {
        if let Ok(mut guard) = state.editing_message_id.lock() {
            *guard = None;
        }
        return send_message_edit(state, conversation_id, &message_id, text);
    }
    let result = send_text_to_conversation(state, conversation_id, text);
    // The message is persisted by the send (Queued, then Sent on
    // success), so the reply reference can be attached to it now.
    attach_reply(state, conversation_id, text);
    if result.is_ok() {
        if let Some(record) = latest_own_message(state, conversation_id, text) {
            linked_devices_app::sync_sent_to_own_devices(
                state,
                conversation_id,
                &record.id,
                &record.body,
                record.sent_millis,
            );
        }
    }
    result
}

/// Send a text message into one named conversation, whether or
/// not it is the open chat — the notification Reply action sends
/// through here, so it must not depend on composer state (edit
/// mode, quote-reply context, current chat). Group/channel goes
/// under the shared group key; 1:1 resolves the peer from the
/// stored conversation record, queues locally while the ratchet
/// session is being set up, and queues through the session when
/// no dialable address is known. The message is always persisted
/// (Queued at worst), never dropped.
///
/// # Errors
///
/// Returns an error when the message is too large, the peer is
/// unknown, or persistence fails.
pub(crate) fn send_text_to_conversation(
    state: &AppState,
    conversation_id: Uuid,
    text: &str,
) -> anyhow::Result<()> {
    validate_text_message(text)?;
    // Disappearing messages: the conversation's timer, if on,
    // gives this message its expiry — assigned before the send,
    // so the stored record and the wire copy agree.
    let timer =
        aether_messaging::disappearing::timer_for(&state.store, &conversation_id.to_string())
            .ok()
            .flatten();
    let expires_at =
        timer.and_then(|secs| aether_messaging::disappearing::expiry_for(now_millis(), Some(secs)));
    if is_group_conversation(state, conversation_id) {
        return send_group_text_message(state, conversation_id, text);
    }
    let peer_id = conversation_record(state, conversation_id)
        .and_then(|record| {
            record
                .members
                .into_iter()
                .find(|member| member != &state.local_peer_id)
        })
        .or_else(|| current_peer_id(state))
        .ok_or_else(|| anyhow::anyhow!("no peer for this conversation"))?;
    if !state.session.has_session(&peer_id) {
        // No ratchet session yet: start the handshake / identity
        // exchange and keep the message locally as Queued. The
        // ratchet does not exist, so `send_text` would fail before
        // persisting anything and the message would be lost.
        establish_peer_session(state, &peer_id)?;
        contact_presence::request_contact(state, &peer_id, conversation_id);
        queue_text_locally(state, conversation_id, text, expires_at);
        touch_conversation(state, conversation_id);
        info!("message queued locally; secure session with {peer_id} is being set up");
        return Ok(());
    }
    touch_conversation(state, conversation_id);
    if let Some(addr) = state.peer_addr(&peer_id) {
        let outcome = state.send_text_via_node(&addr, conversation_id, text, expires_at);
        let sent = outcome.is_none();
        if let Some(error) = outcome {
            info!("message queued, send failed: {error}");
        } else {
            info!("message sent over P2P");
        }
        if let Some(record) = latest_own_message(state, conversation_id, text) {
            set_message_status(state, &record, if sent { "sent" } else { "queued" });
        }
    } else {
        // No dialable address: persist and queue locally. The
        // session key argument is ignored by the messaging layer.
        let _envelope =
            state
                .session
                .send_text_with_expiry(conversation_id, text, &[0u8; 32], expires_at)?;
        info!("message queued ({} in queue)", state.session.queued_count());
    }
    Ok(())
}

/// Whether a conversation is a group or a channel (both fan out
/// to members under a shared key, unlike a 1:1 direct chat).
fn is_group_conversation(state: &AppState, conversation_id: Uuid) -> bool {
    matches!(
        conversation_kind(state, conversation_id).as_deref(),
        Some("group" | "channel")
    )
}

/// Apply an edit to one of our messages and fan the edit frame out
/// to the peer (1:1) or every member (group). The local edit stands
/// even when the peer is offline — the frame is best-effort, like a
/// reaction.
fn send_message_edit(
    state: &AppState,
    conversation_id: Uuid,
    message_id: &str,
    text: &str,
) -> anyhow::Result<()> {
    let Ok(id) = Uuid::parse_str(message_id) else {
        anyhow::bail!("invalid message id for edit");
    };
    let (_record, frame) = state
        .session
        .prepare_edit(id, text)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let envelope = aether_messaging::envelope::Envelope::for_edit(
        state.local_peer_id.clone(),
        conversation_id,
        frame,
    );
    fan_out_envelope(state, conversation_id, &envelope);
    Ok(())
}

/// Delete one of our own messages for everyone and fan the delete
/// frame out to the peer (1:1) or every member (group). The local
/// tombstone stands even when the peer is offline — the frame is
/// best-effort, like an edit.
fn send_message_delete(
    state: &AppState,
    conversation_id: Uuid,
    message_id: &str,
) -> anyhow::Result<()> {
    let Ok(id) = Uuid::parse_str(message_id) else {
        anyhow::bail!("invalid message id for delete");
    };
    let (_record, frame) = state
        .session
        .prepare_delete(id)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let envelope = aether_messaging::envelope::Envelope::for_delete(
        state.local_peer_id.clone(),
        conversation_id,
        frame,
    );
    fan_out_envelope(state, conversation_id, &envelope);
    Ok(())
}

/// Encrypt an envelope for the peer(s) of a conversation and hand
/// it to the node task: the 1:1 peer, or every member for a group
/// or channel. Best-effort — a member with no session or address
/// is skipped, like a reaction.
fn fan_out_envelope(
    state: &AppState,
    conversation_id: Uuid,
    envelope: &aether_messaging::envelope::Envelope,
) {
    if is_group_conversation(state, conversation_id) {
        let Ok(members) = state.session.group_members(conversation_id) else {
            return;
        };
        for member in members {
            if member == state.local_peer_id {
                continue;
            }
            send_envelope_to_peer(state, &member, envelope);
        }
        return;
    }
    if let Ok(peer_id) = state.session.peer_of_conversation(conversation_id) {
        send_envelope_to_peer(state, &peer_id, envelope);
    }
}

/// Encrypt one envelope for one peer and hand it to the node task
/// for sending.
fn send_envelope_to_peer(
    state: &AppState,
    peer_id: &str,
    envelope: &aether_messaging::envelope::Envelope,
) {
    // Per-device fan-out: one ratchet-encrypted copy per
    // known device of this peer (primary + linked devices
    // from its signed list). A device with no session or
    // address is skipped, never faked.
    for device_id in linked_devices_app::peer_device_ids(state, peer_id) {
        let Some(addr) = state.peer_addr(&device_id) else {
            continue;
        };
        if let Ok(bytes) = state
            .session
            .encrypt_envelope_for_peer(&device_id, envelope)
        {
            state.send_envelope(&addr, &bytes);
        }
    }
}

/// Create a poll in a conversation and fan the create frame out
/// to the peer (1:1) or every member (group). The local poll
/// stands even when the peer is offline — the frame is
/// best-effort, like a reaction. Blank options are dropped by
/// validation; at least two options must remain.
fn send_poll_create(
    state: &AppState,
    conversation_id: Uuid,
    question: &str,
    options: &[String],
) -> anyhow::Result<()> {
    let (_message, _poll, frame) = state
        .session
        .prepare_poll(conversation_id, question, options, false)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let envelope = aether_messaging::envelope::Envelope::for_poll_create(
        state.local_peer_id.clone(),
        conversation_id,
        frame,
    );
    fan_out_envelope(state, conversation_id, &envelope);
    touch_conversation(state, conversation_id);
    Ok(())
}

/// Cast (or change) our vote in a poll and fan the vote frame
/// out to the peer (1:1) or every member (group). The local
/// ballot stands even when the peer is offline.
fn send_poll_vote(
    state: &AppState,
    conversation_id: Uuid,
    poll_id: Uuid,
    option_index: usize,
) -> anyhow::Result<()> {
    let (_poll, frame) = state
        .session
        .prepare_poll_vote(poll_id, &[option_index])
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let envelope = aether_messaging::envelope::Envelope::for_poll_vote(
        state.local_peer_id.clone(),
        conversation_id,
        frame,
    );
    fan_out_envelope(state, conversation_id, &envelope);
    Ok(())
}

/// Close one of our own polls and fan the close frame out to the
/// peer (1:1) or every member (group). Only the creator may
/// close; the session enforces that before anything is stored.
fn send_poll_close(state: &AppState, conversation_id: Uuid, poll_id: Uuid) -> anyhow::Result<()> {
    let (_poll, frame) = state
        .session
        .prepare_poll_close(poll_id)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let envelope = aether_messaging::envelope::Envelope::for_poll_close(
        state.local_peer_id.clone(),
        conversation_id,
        frame,
    );
    fan_out_envelope(state, conversation_id, &envelope);
    Ok(())
}

/// Attach the pending reply reference to the message just sent.
fn attach_reply(state: &AppState, conversation_id: Uuid, text: &str) {
    let Some(reply_to) = state
        .reply_to
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
    else {
        return;
    };
    let Some(record) = latest_own_message(state, conversation_id, text) else {
        return;
    };
    let mut updated = record;
    updated.reply_to = Some(reply_to.to_string());
    if let Err(e) = state.store.put_message(&updated) {
        warn!("could not attach reply reference: {e}");
    }
    if let Ok(mut context) = state.reply_context.lock() {
        context.clear();
    }
}

/// Peer id of the current chat, resolved through the current
/// conversation id -> chat title -> peer mapping.
fn current_peer_id(state: &AppState) -> Option<String> {
    let conversation_id = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)?;
    let title = state.chat_id.lock().ok().and_then(|guard| {
        guard
            .iter()
            .find(|(_, id)| **id == conversation_id)
            .map(|(title, _)| title.clone())
    })?;
    state
        .chat_peer
        .lock()
        .ok()
        .and_then(|guard| guard.get(&title).cloned())
}

/// Media kind for a file extension.
fn kind_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default()
        .to_lowercase()
        .as_str()
    {
        "png" | "jpg" | "jpeg" | "webp" => "image",
        "mp4" | "mov" | "webm" | "mkv" => "video",
        "opus" | "ogg" | "wav" | "mp3" | "flac" | "m4a" => "voice",
        "gif" => "gif",
        _ => "file",
    }
}

/// Send a file, sticker or GIF: validate the size, store the media
/// record and message, then transfer the bytes in 64 KiB chunks
/// over P2P when the peer is reachable (each chunk is sent as a
/// framed `file-chunk` payload on its own stream).
///
/// # Errors
///
/// Returns an error when the file cannot be read, is too large, or
/// persistence fails.
pub fn send_media_message(state: &AppState, path: &Path, kind: &str) -> anyhow::Result<()> {
    let bytes = std::fs::read(path)?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file")
        .to_string();
    send_media_bytes(
        state,
        &file_name,
        &bytes,
        kind,
        Some(path.to_string_lossy().into_owned()),
    )
}

/// Send already-read media bytes: validate the size, store the media
/// record and message, then transfer the bytes in 64 KiB chunks
/// over P2P when the peer is reachable.
///
/// `local_path` is recorded in the media record when the bytes came
/// from a file on disk; pass `None` for bytes with no on-disk path
/// (for example a sticker shipped inside the APK on Android).
///
/// # Errors
///
/// Returns an error when the bytes are too large or persistence fails.
pub fn send_media_bytes(
    state: &AppState,
    file_name: &str,
    bytes: &[u8],
    kind: &str,
    local_path: Option<String>,
) -> anyhow::Result<()> {
    let Some(conversation_id) = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
    else {
        anyhow::bail!("add a contact first, then send media");
    };
    send_media_bytes_to(state, conversation_id, file_name, bytes, kind, local_path)
}

/// Send already-read media bytes into one conversation (the
/// scheduled-message path, which sends into a conversation that
/// is not necessarily open). `send_media_bytes` is the
/// current-chat wrapper around this.
///
/// # Errors
///
/// Returns an error when the bytes are too large or persistence fails.
pub fn send_media_bytes_to(
    state: &AppState,
    conversation_id: Uuid,
    file_name: &str,
    bytes: &[u8],
    kind: &str,
    local_path: Option<String>,
) -> anyhow::Result<()> {
    validate_file_size(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
    if is_group_conversation(state, conversation_id) {
        anyhow::bail!(
            "media messages in groups are not wired yet — send text, or share media in a 1:1 chat"
        );
    }
    let hash = aether_crypto::blake3_hex(bytes);
    let media_id = Uuid::now_v7().to_string();
    state.store.put_media(&MediaRecord {
        id: media_id.clone(),
        kind: kind.to_string(),
        file_name: Some(file_name.to_string()),
        mime_type: None,
        size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        blake3_hex: hash.clone(),
        local_path,
    })?;
    let total_chunks = chunk_count(bytes.len(), FILE_CHUNK_BYTES);
    let record = MessageRecord {
        id: Uuid::now_v7().to_string(),
        conversation_id: conversation_id.to_string(),
        sender_id: state.local_peer_id.clone(),
        kind: kind.to_string(),
        body: format!("{file_name} ({total_chunks} chunks)"),
        reply_to: None,
        media_id: Some(media_id),
        sent_millis: now_millis(),
        status: "queued".to_string(),
        edited_millis: None,
        forwarded_from: None,
        expires_at_millis: None,
    };
    state.store.put_message(&record)?;
    touch_conversation(state, conversation_id);
    // Battery/network bulk deferral: a large transfer under
    // saver/critical/metered conditions stays queued (the
    // record above is already persisted as such) and the
    // offline-queue flush sends its chunks once the schedule
    // lifts. Small media and all text go out immediately.
    if state.bulk_deferred(u64::try_from(bytes.len()).unwrap_or(u64::MAX)) {
        info!(
            "media {file_name} ({kind}, {} bytes) bulk-deferred by battery/network policy; stays queued",
            bytes.len()
        );
        return Ok(());
    }
    let sent = send_chunks(state, conversation_id, bytes, file_name, kind, &hash);
    set_message_status(state, &record, if sent { "sent" } else { "queued" });
    info!(
        "media {file_name} ({kind}) stored, {} chunks, sent={sent}",
        total_chunks
    );
    Ok(())
}

/// Magic prefix of a sealed-sender media frame: header/chunk JSON
/// ratchet-encrypted for the recipient, so file name, conversation
/// id, content hash and the media bytes themselves never travel in
/// plaintext (a relay/carrier/observer sees only ciphertext).
pub(crate) const SEALED_MEDIA_MAGIC: &[u8; 6] = b"AESS01";

/// Ratchet-seal one app frame (media / call signalling / group
/// call) for `peer_id`: magic + ratchet ciphertext. `None` when
/// no session exists — callers must fail, never send plaintext.
pub(crate) fn seal_frame(state: &AppState, peer_id: &str, plain: &[u8]) -> Option<Vec<u8>> {
    let sealed = state.session.encrypt_bytes_for_peer(peer_id, plain).ok()?;
    let mut out = SEALED_MEDIA_MAGIC.to_vec();
    out.extend_from_slice(&sealed);
    Some(out)
}

/// Send file bytes in 64 KiB chunks over P2P, using the messaging
/// layer's `FileTransfer` chunking. A sealed header frame goes
/// first, then one sealed chunk frame per chunk. Returns `true`
/// only when every frame was accepted by the transport. Without a
/// ratchet session nothing is sent (never plaintext fallback).
fn send_chunks(
    state: &AppState,
    conversation_id: Uuid,
    bytes: &[u8],
    file_name: &str,
    kind: &str,
    hash: &str,
) -> bool {
    let Some(peer) = state
        .session
        .peer_of_conversation(conversation_id)
        .ok()
        .or_else(|| current_peer_id(state))
    else {
        return false;
    };
    let Some(addr) = state.peer_addr(&peer) else {
        return false;
    };
    let Some(frames) = chunk_frames(state, &peer, conversation_id, bytes, file_name, kind, hash)
    else {
        return false;
    };
    frames.iter().all(|frame| state.send_envelope(&addr, frame))
}

/// Async twin of [`send_chunks`] for the node task (the
/// offline-queue flush resending a bulk-deferred transfer
/// once conditions lift): same frames, awaited sends, no
/// `block_on` inside the runtime.
async fn send_chunks_async(
    state: &AppState,
    addr: &iroh::EndpointAddr,
    peer_id: &str,
    conversation_id: Uuid,
    bytes: &[u8],
    file_name: &str,
    kind: &str,
    hash: &str,
) -> bool {
    let Some(frames) = chunk_frames(
        state,
        peer_id,
        conversation_id,
        bytes,
        file_name,
        kind,
        hash,
    ) else {
        return false;
    };
    for frame in &frames {
        if !state.send_envelope_async(addr, frame).await {
            return false;
        }
    }
    true
}

/// Header + chunk frames for one media transfer, in send
/// order, each ratchet-sealed for `peer_id`. `None` when a frame
/// cannot be serialised or no session exists for the peer.
fn chunk_frames(
    state: &AppState,
    peer_id: &str,
    conversation_id: Uuid,
    bytes: &[u8],
    file_name: &str,
    kind: &str,
    hash: &str,
) -> Option<Vec<Vec<u8>>> {
    let chunks = FileTransfer::chunk(bytes);
    let transfer_id = chunks
        .first()
        .map_or_else(Uuid::now_v7, |chunk| chunk.transfer_id);
    let header = FileHeader {
        kind: "file-header".to_string(),
        transfer_id,
        file_name: file_name.to_string(),
        media_kind: kind.to_string(),
        conversation_id: conversation_id.to_string(),
        size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        total_chunks: u32::try_from(chunks.len()).unwrap_or(u32::MAX),
        blake3_hex: hash.to_string(),
    };
    let mut plain = Vec::with_capacity(chunks.len() + 1);
    plain.push(serde_json::to_vec(&header).ok()?);
    for chunk in chunks {
        plain.push(serde_json::to_vec(&chunk).ok()?);
    }
    let mut frames = Vec::with_capacity(plain.len());
    for frame in plain {
        frames.push(seal_frame(state, peer_id, &frame)?);
    }
    Some(frames)
}

/// Resolve an asset file under `assets/<subdir>/<name>`, rejecting
/// names that try to escape the directory.
///
/// # Errors
///
/// Returns an error when the name is unsafe or the file is missing.
pub fn asset_path(subdir: &str, name: &str) -> anyhow::Result<PathBuf> {
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        anyhow::bail!("unsafe asset name: {name}");
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("assets").join(subdir).join(name);
    if path.exists() {
        return Ok(path);
    }
    let exe_dir = std::env::current_exe()?
        .parent()
        .map_or(PathBuf::new(), Path::to_path_buf);
    let fallback = exe_dir.join("assets").join(subdir).join(name);
    if fallback.exists() {
        return Ok(fallback);
    }
    anyhow::bail!("asset not found: {subdir}/{name}")
}

/// Read the bytes of a shipped asset under `assets/<subdir>/<name>`,
/// rejecting names that try to escape the directory. On Android the
/// bytes come from the APK's `assets/` through the NDK `AssetManager`
/// (see [`crate::android::read_asset_bytes`]); on desktop they are
/// read from the crate directory, the same place [`asset_path`]
/// resolves to.
///
/// # Errors
///
/// Returns an error when the name is unsafe or the asset cannot be read.
pub fn asset_bytes(subdir: &str, name: &str) -> anyhow::Result<Vec<u8>> {
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        anyhow::bail!("unsafe asset name: {name}");
    }
    #[cfg(target_os = "android")]
    {
        if let Some(bytes) = crate::android::read_asset_bytes(&format!("{subdir}/{name}")) {
            return Ok(bytes);
        }
        // Fall through to the file-based path, which reports the
        // missing asset honestly instead of returning empty bytes.
    }
    let path = asset_path(subdir, name)?;
    Ok(std::fs::read(path)?)
}

/// List real asset file names under `assets/<subdir>` with the
/// given extension, sorted. On Android the names come from the APK's
/// `assets/` through the NDK `AssetManager` (the crate directory
/// does not exist on a device, so the on-disk listing would be
/// empty and the pickers would show nothing); on desktop they are
/// listed from the crate directory.
fn asset_names(subdir: &str, extension: &str) -> Vec<String> {
    #[cfg(target_os = "android")]
    {
        if let Some(names) = crate::android::list_asset_dir(subdir) {
            let mut names: Vec<String> = names
                .into_iter()
                .filter(|name| {
                    std::path::Path::new(name)
                        .extension()
                        .and_then(|ext| ext.to_str())
                        == Some(extension)
                })
                .collect();
            names.sort();
            return names;
        }
        // No published activity yet (for example a unit test): fall
        // through to the on-disk listing below.
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let dir = manifest_dir.join("assets").join(subdir);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(std::result::Result::ok)
        .filter_map(|entry| {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) == Some(extension) {
                entry.file_name().to_str().map(str::to_string)
            } else {
                None
            }
        })
        .collect();
    names.sort();
    names
}

/// Decode image bytes with the `image` crate into a Slint image
/// from raw RGBA pixels. This is the fallback for formats Slint's
/// own loader does not cover: Slint's bundled `image` build
/// enables only PNG + JPEG, so GIFs (the shipped GIF assets and
/// received `.gif` files) fail there with "The image format Gif
/// is not supported" and render as empty rows. First frame only —
/// enough for a thumbnail / preview; animated GIFs are not
/// animated in the UI. Returns `None` when the bytes are not a
/// decodable image.
fn decode_image_bytes(bytes: &[u8]) -> Option<Image> {
    let decoded = image::load_from_memory(bytes).ok()?;
    let rgba = decoded.to_rgba8();
    let (width, height) = rgba.dimensions();
    if width == 0 || height == 0 {
        return None;
    }
    // EXIF orientation: phone photos are stored sideways;
    // apply it so bubbles/viewers are never rotated 90°.
    let orientation = aether_media::exif_orientation(bytes).unwrap_or(1);
    let (pixels, width, height) =
        aether_media::apply_orientation_rgba(rgba.as_raw(), width, height, orientation);
    let buffer = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&pixels, width, height);
    Some(Image::from_rgba8(buffer))
}

/// Load an image from bytes for the UI: Slint's loader first
/// (PNG / JPEG, the formats it covers), the Rust decoder as a
/// fallback. GIFs skip Slint's loader outright — it only logs a
/// decode error for them — and go straight to the fallback.
fn load_image_bytes(bytes: &[u8], format: Option<&str>) -> Option<Image> {
    // Slint's loader ignores EXIF orientation; route rotated
    // photos through the Rust decoder that applies it.
    if format != Some("gif") && aether_media::exif_orientation(bytes).is_none_or(|o| o == 1) {
        if let Ok(image) = Image::load_from_data(bytes, format) {
            if image.size().width > 0 && image.size().height > 0 {
                return Some(image);
            }
        }
    }
    decode_image_bytes(bytes)
}

/// Load an image from a file for the UI, with the same GIF
/// fallback as [`load_image_bytes`].
fn load_image_path(path: &Path) -> Option<Image> {
    if path.extension().is_some_and(|ext| ext == "gif") {
        return std::fs::read(path)
            .ok()
            .and_then(|bytes| decode_image_bytes(&bytes));
    }
    let rotated = std::fs::read(path)
        .ok()
        .is_some_and(|bytes| aether_media::exif_orientation(&bytes).is_some_and(|o| o != 1));
    if !rotated
        && let Ok(image) = Image::load_from_path(path)
        && image.size().width > 0
        && image.size().height > 0
    {
        return Some(image);
    }
    std::fs::read(path)
        .ok()
        .and_then(|bytes| decode_image_bytes(&bytes))
}

/// Picker rows for one shipped asset pack: the full file name (what
/// is sent), a human label with the extension stripped, and a real
/// thumbnail image loaded from the asset bytes when one decodes.
fn asset_items(subdir: &str, extension: &str) -> Vec<AssetItem> {
    asset_names(subdir, extension)
        .into_iter()
        .map(|name| {
            let label = name
                .strip_suffix(&format!(".{extension}"))
                .unwrap_or(&name)
                .to_string();
            let (image, has_image) = asset_bytes(subdir, &name)
                .ok()
                .and_then(|bytes| decode_thumbnail_bytes(&bytes))
                .map_or((Image::default(), false), |image| {
                    let has_image = image.size().width > 0 && image.size().height > 0;
                    (image, has_image)
                });
            AssetItem {
                name: SharedString::from(name),
                label: SharedString::from(label),
                image,
                has_image,
                // Shipped assets are not pack stickers.
                pack_id: SharedString::from(""),
                media_id: SharedString::from(""),
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

/// Everything `run_app` needs after the store, identity and node are up.
struct Startup {
    state: Arc<AppState>,
    status_text: String,
    invite_text: String,
    settings: SettingsRecord,
    /// The bound P2P node, handed to the node task in `run_app`.
    node: Option<Node>,
    /// Node-task request channel receiver, handed to the node task.
    node_rx: tokio::sync::mpsc::Receiver<NodeRequest>,
}

fn init_logging() {
    use tracing_subscriber::prelude::*;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let subscriber =
        tracing_subscriber::registry().with(tracing_subscriber::fmt::layer().with_filter(filter));
    let _ = tracing::subscriber::set_global_default(subscriber);
}

/// Short DHT status for the status line (`"DHT: working"`,
/// `"DHT: starting"`, `"DHT unavailable — <reason>"`). The full
/// message lives in `AppState::dht_status` for the Settings page.
fn dht_status_short(status: &DhtStatus) -> String {
    match status {
        DhtStatus::Disabled => "DHT: off".to_string(),
        DhtStatus::NotStarted => "DHT: starting".to_string(),
        DhtStatus::Ready => "DHT: working".to_string(),
        DhtStatus::Unavailable { reason } => format!("DHT unavailable — {reason}"),
    }
}

/// Full DHT status text for the Settings page: the status message
/// plus the live diagnostics summary (publishes, lookups, nodes
/// reached, last publish time, last error) when the node has a
/// DHT handle. The diagnostics keep the page honest about
/// whether discovery is really working, not just switched on.
fn dht_status_full(node: &Node) -> String {
    let message = node.dht_status().message();
    match node.dht_diagnostics() {
        // Before any lookup or publish the summary would only
        // repeat "nothing yet" — the status message already says
        // the DHT is starting.
        Some(diagnostics) if diagnostics.has_activity() => {
            format!("{message} · {}", diagnostics.summary())
        }
        _ => message,
    }
}

/// Three-state mDNS status text from a daemon snapshot (see
/// [`MdnsStatus`]): daemon down, daemon up but joined to no LAN
/// interface, or daemon up and joined — plus the Android
/// multicast-lock state, which decides whether packets actually
/// flow even when the daemon joined. The snapshot is the only
/// honest source: `register` / `browse` return `Ok` even when no
/// interface ever joined the group.
fn mdns_status_from_snapshot(status: &MdnsStatus, lock_held: bool) -> String {
    if status.daemon_shutdown {
        return "LAN discovery is down — the mDNS daemon stopped; add peers with an invite instead."
            .to_string();
    }
    if !status.ipv4_bound {
        let reason = status
            .ipv4_bind_error
            .as_deref()
            .unwrap_or("the mDNS socket could not bind");
        return format!("LAN discovery cannot work — {reason}; add peers with an invite instead.");
    }
    if status.joined_lan_ipv4_interfaces.is_empty() {
        let mut text =
            "LAN discovery is up but joined no Wi-Fi network, so nearby peers cannot be found"
                .to_string();
        if !status.ipv4_join_errors.is_empty() {
            use std::fmt::Write as _;
            let _ = write!(text, " ({})", status.ipv4_join_errors.join("; "));
        }
        text.push_str(" — check Wi-Fi, or add peers with an invite instead.");
        return text;
    }
    let ifaces = status.joined_lan_ipv4_interfaces.join(", ");
    if !lock_held {
        return format!(
            "LAN discovery is up on {ifaces}, but the Wi-Fi multicast lock is not held, so nearby peers may not appear — add peers with an invite instead."
        );
    }
    format!("LAN discovery is working on {ifaces}.")
}

/// Inventory of the network endpoints each connectivity mode may
/// contact, as `(mode, endpoints)` pairs. This is the no-server
/// proof in code form (see `default_path_contacts_no_central_server`):
///
/// - `default`: DHT discovery is on by default, so the default
///   path contacts the four public mainline DHT bootstrap nodes
///   ([`DHT_BOOTSTRAP_NODES`]) to join the peer network — plus,
///   at runtime, the DHT peers the lookup actually talks to and
///   the direct addresses a looked-up peer published. The
///   bootstrap nodes only introduce us to the peer network; they
///   hold no aether data, no accounts, no messages. They are
///   ordinary DHT peer nodes, not a aether server, and no lookup
///   or publish goes *through* them. Nothing else: relay off,
///   STUN off, no TURN — only loopback / LAN addresses and direct
///   peer addresses the user supplied (invite / QR / LAN) besides
///   the DHT. No central server of any kind.
/// - `opt-in n0 relay`: iroh's public n0 relay, only when the
///   user turned the relay on and set no custom URL.
/// - `opt-in custom relay`: exactly the user's relay URL, only
///   when one is configured (omitted otherwise).
/// - `opt-in STUN`: exactly `OPT_IN_STUN_URL`
///   (`stun:stun.l.google.com:19302`), only when the user turned
///   STUN on. It never sees call content or media.
/// - `user-configured TURN`: exactly the user's TURN URL, only
///   when one is configured (omitted otherwise).
///
/// The lists are built from the same constants the wiring uses,
/// so adding a new default server fails this inventory's test
/// instead of shipping silently.
#[must_use]
pub fn network_endpoint_inventory(
    custom_relay_url: &str,
    turn_url: &str,
) -> Vec<(&'static str, Vec<String>)> {
    let mut inventory: Vec<(&'static str, Vec<String>)> = vec![
        (
            "default",
            DHT_BOOTSTRAP_NODES
                .iter()
                .map(ToString::to_string)
                .chain([
                    "DHT peers discovered through the DHT at runtime".to_string(),
                    "direct addresses published by looked-up peers".to_string(),
                ])
                .collect(),
        ),
        ("opt-in n0 relay", vec!["iroh public n0 relay".to_string()]),
        ("opt-in STUN", vec![OPT_IN_STUN_URL.to_string()]),
    ];
    if !custom_relay_url.trim().is_empty() {
        inventory.push((
            "opt-in custom relay",
            vec![custom_relay_url.trim().to_string()],
        ));
    }
    if !turn_url.trim().is_empty() {
        inventory.push(("user-configured TURN", vec![turn_url.trim().to_string()]));
    }
    inventory
}

/// Bind the P2P node. When DHT discovery is enabled
/// (`use_dht`), the node binds with DHT (`bind_with_dht_and_key`,
/// same node secret as local mode, so the endpoint id is
/// unchanged) and no relay: DHT mode is direct + LAN only, so the
/// relay settings are ignored for this launch and the status says
/// so when the relay was on. A DHT node that fails to start does
/// NOT fail the bind — the node still binds local-only and
/// `dht_status` reports the failure (see `Node::bind_with_dht`),
/// so the status line carries the reason instead of pretending
/// discovery works. When DHT is off, behaviour is exactly as
/// before: with the relay enabled and a custom relay URL set, the
/// node binds through that relay (same endpoint id as local mode,
/// because the node secret is derived from the store key); with
/// the relay enabled and no custom URL it uses the opt-in n0
/// relay; otherwise it binds local-only with no relay at all.
///
/// A custom relay that fails does NOT fall back to the n0 relay:
/// the node binds local-only instead (same endpoint id, no relay)
/// and the returned status says so plainly —
/// "Custom relay failed — running without a relay; check the URL" —
/// so the user is never silently moved onto a server they did not
/// choose. The n0 relay is used only when the user turned the
/// relay on and set no custom URL.
fn bind_node(
    runtime: &tokio::runtime::Runtime,
    settings: &SettingsRecord,
    relay_url: &str,
    use_dht: bool,
    store_key: &[u8; 32],
) -> (Option<Node>, String) {
    let node_secret = derive_key(store_key, b"aether node", b"aether node secret v1");
    let secret = iroh::SecretKey::from_bytes(&node_secret);
    if use_dht {
        match runtime.block_on(async { Node::bind_with_dht_and_key(secret).await }) {
            Ok(node) => {
                // Read the DHT status before moving the node into
                // the result: a failed DHT start still binds
                // (local-only) and the status line must say so.
                let dht_note = dht_status_short(&node.dht_status());
                let relay_note = if settings.use_n0_relay {
                    " (relay off while DHT discovery is on)"
                } else {
                    ""
                };
                (
                    Some(node),
                    format!("Online — direct P2P, no server · {dht_note}{relay_note}"),
                )
            }
            Err(e) => {
                warn!("P2P node failed to bind ({e}); running offline");
                (
                    None,
                    "Offline — P2P bind failed, messages will queue".to_string(),
                )
            }
        }
    } else if settings.use_n0_relay && !relay_url.trim().is_empty() {
        let relay_url = relay_url.trim().to_string();
        match runtime
            .block_on(async { Node::bind_with_relay_and_key(&relay_url, secret.clone()).await })
        {
            Ok(node) => (
                Some(node),
                format!("Online — direct P2P via custom relay {relay_url}"),
            ),
            Err(e) => {
                warn!("custom relay {relay_url} failed ({e}); binding local-only, no relay");
                match runtime.block_on(async { Node::bind_local_with_key(secret).await }) {
                    Ok(node) => (
                        Some(node),
                        "Custom relay failed — running without a relay; check the URL".to_string(),
                    ),
                    Err(e) => {
                        warn!("P2P node failed to bind ({e}); running offline");
                        (
                            None,
                            "Offline — P2P bind failed, messages will queue".to_string(),
                        )
                    }
                }
            }
        }
    } else if settings.use_n0_relay {
        match runtime.block_on(async { Node::bind_with_n0().await }) {
            Ok(node) => (
                Some(node),
                "Online — direct P2P via opt-in relay".to_string(),
            ),
            Err(e) => {
                warn!("P2P node failed to bind ({e}); running offline");
                (
                    None,
                    "Offline — P2P bind failed, messages will queue".to_string(),
                )
            }
        }
    } else {
        match runtime.block_on(async { Node::bind_local_with_key(secret).await }) {
            Ok(node) => (Some(node), "Online — direct P2P, no server".to_string()),
            Err(e) => {
                warn!("P2P node failed to bind ({e}); running offline");
                (
                    None,
                    "Offline — P2P bind failed, messages will queue".to_string(),
                )
            }
        }
    }
}

fn load_or_create_identity(
    data_dir: &Path,
    store_key: &[u8; 32],
) -> anyhow::Result<PersistedIdentity> {
    if let Some(identity) = load_identity(data_dir, store_key)? {
        info!("identity loaded, fingerprint {}", identity.fingerprint());
        return Ok(identity);
    }
    let identity = PersistedIdentity::from_identity(&Identity::generate());
    save_identity(data_dir, store_key, &identity)?;
    info!(
        "new identity created, fingerprint {}",
        identity.fingerprint()
    );
    Ok(identity)
}

/// Worker threads for the app Tokio runtime: cores clamped to
/// 2..=4. The default (one per core) parks 8 mostly-idle threads
/// with their stacks on a typical phone; the workload is I/O-bound
/// (node, DHT, signalling) with media on dedicated threads, so
/// four workers saturate it without the memory/battery cost.
/// Two is the floor so a single-core report still overlaps the
/// node task with send/dial work.
fn runtime_worker_threads() -> usize {
    std::thread::available_parallelism()
        .map_or(2, std::num::NonZeroUsize::get)
        .clamp(2, 4)
}

/// Build the app Tokio runtime with capped workers and blocking
/// pool. Tokio's blocking default is 512 threads; the only
/// `spawn_blocking` users are media mic/track loops (a handful),
/// so 16 is generous headroom without idle-stack bloat.
fn build_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(runtime_worker_threads())
        .max_blocking_threads(16)
        .thread_name("aether-worker")
        .enable_all()
        .build()
}

/// Open the store, identity, node and session; build shared state.
/// The node is bound before the session is created, because the
/// session's local peer id is the node endpoint id (the messaging
/// layer keys ratchets and senders by endpoint id).
///
/// # Errors
///
/// Returns an error when the data directory, store, identity or
/// runtime cannot be set up.
fn startup() -> anyhow::Result<Startup> {
    let data_dir = resolve_data_dir();
    std::fs::create_dir_all(&data_dir)?;
    let store_key = obtain_store_key(&data_dir)?;
    startup_with_key(data_dir, store_key)
}

/// [`startup`] with the store key supplied by the caller (the unlock
/// screen, which obtained it from a passphrase the user typed).
///
/// # Errors
///
/// Returns an error when the store, identity or runtime cannot be
/// set up.
#[allow(clippy::too_many_lines)]
// Straight-line startup: one field per line of the `AppState`
// literal, so the count grows with the state. Splitting it
// would scatter the single construction across helpers.
fn startup_with_key(data_dir: PathBuf, store_key: [u8; 32]) -> anyhow::Result<Startup> {
    if let Some(config_dir) = dirs::config_dir() {
        info!("config dir: {}", config_dir.display());
    }
    info!("data dir: {}", data_dir.display());
    let db_path = data_dir.join("aether.redb");
    let store = Arc::new(Store::open(&db_path, store_key)?);
    let settings = store.settings()?;
    let identity = load_or_create_identity(&data_dir, &store_key)?;
    let fingerprint = identity.fingerprint();
    let extra = load_extra_settings(&store, &data_dir)?;
    let known_peers_text = load_known_peers(&store, &data_dir);
    let mut known_peers = HashMap::new();
    for (peer_id, invite) in &known_peers_text {
        if let Ok(addr) = KnownPeerCache::parse_invite(invite) {
            known_peers.insert(peer_id.clone(), addr);
        }
    }
    let peer_identities = load_peer_identities(&store, &data_dir);
    let expected_fingerprints = load_expected_fingerprints(&store, &data_dir, &known_peers_text);
    let runtime = build_runtime()?;
    let (node, status_text) = bind_node(
        &runtime,
        &settings,
        &extra.relay_url,
        extra.use_dht,
        &store_key,
    );
    // Push manager, built before the invite: it loads the
    // persisted UnifiedPush / FCM registration from the
    // encrypted store, so our own invite can already carry our
    // push endpoint (peers that add us learn how to wake us).
    // Peer endpoints are loaded from the contact records just
    // below, once the state exists.
    let push = crate::push::new_push_manager(store.clone(), &data_dir);
    // Our own invite is v2: it carries our identity fingerprint,
    // so a peer adding us gets a real safety number right away —
    // and our push endpoint, so they can wake us when we are
    // asleep.
    let invite_text = node.as_ref().map_or_else(String::new, |node| {
        KnownPeerCache::format_invite_with_push(
            &node.addr(),
            Some(&fingerprint),
            push.our_endpoint().as_ref(),
        )
    });
    // The session's local peer id is the node endpoint id. When the
    // node failed to bind, fall back to the fingerprint so messages
    // still queue locally.
    let local_peer_id = node
        .as_ref()
        .map_or_else(|| fingerprint.clone(), |node| node.addr().id.to_string());
    let session = Arc::new(MessagingSession::new(local_peer_id.clone(), store.clone()));
    // The handshake needs our key material: install the local
    // identity once, before any session is established.
    session.set_local_identity(&identity.identity()?)?;
    // Own signed/one-time prekeys: load-or-create from the
    // encrypted store and install with a persist callback, so
    // initiations carrying a prekey trailer decapsulate into the
    // ratchet root and one-time consumption survives restart.
    {
        let prekeys = rendezvous_app::load_or_create_prekey_store(
            &store,
            &identity.identity()?,
            now_millis(),
        );
        let persist_store = store.clone();
        session.set_prekey_store(
            prekeys,
            std::sync::Arc::new(move |snapshot: &[u8]| {
                rendezvous_app::persist_prekey_snapshot(&persist_store, snapshot);
            }),
        );
    }
    let (node_tx, node_rx) = tokio::sync::mpsc::channel(64);
    // DHT status for the Settings page: the bound node's own
    // status plus its diagnostics once there is activity, or
    // Disabled when no node bound (offline).
    let dht_status = node
        .as_ref()
        .map_or_else(|| DhtStatus::Disabled.message(), dht_status_full);
    let seen_book = load_seen_book(&store, &data_dir);
    let contact_book = contact_presence::load_contact_book(&store, &data_dir);
    let presence_tracker = contact_presence::load_presence_tracker(&store, &data_dir);
    let story_book = stories_app::load_story_book(&store, &data_dir);
    let call_history = calls_app::load_call_history(&store);
    let relay_forward = relay_forward_app::RelayForwardState::load(&store);
    let state = Arc::new(AppState {
        store,
        session,
        node_tx,
        runtime,
        data_dir,
        push,
        store_key,
        identity,
        fingerprint,
        local_peer_id,
        current_conversation: Mutex::new(None),
        message_window: Mutex::new(MessageWindow::default()),
        chat_peer: Mutex::new(HashMap::new()),
        chat_id: Mutex::new(HashMap::new()),
        reply_to: Mutex::new(None),
        reply_context: Mutex::new(String::new()),
        call: Mutex::new(None),
        peer_connection: Mutex::new(None),
        group_call: Mutex::new(group_call_app::GroupCallManager::new()),
        mesh_vpn: Mutex::new(None),
        known_peers: Mutex::new(known_peers),
        peer_identities: Mutex::new(peer_identities),
        expected_fingerprints: Mutex::new(expected_fingerprints),
        lan_peers: Mutex::new(HashMap::new()),
        mdns_available: Mutex::new(false),
        mdns_error: Mutex::new(None),
        mdns_lock_held: Mutex::new(true),
        mdns_status: Mutex::new("LAN discovery is starting…".to_string()),
        pending_handshake_frames: Mutex::new(HashMap::new()),
        handshake_inflight: Mutex::new(HashSet::new()),
        peer_typing: Mutex::new(HashMap::new()),
        seen_book: Mutex::new(seen_book),
        contact_book: Mutex::new(contact_book),
        presence_tracker: Mutex::new(presence_tracker),
        presence_heartbeats: Mutex::new(HashMap::new()),
        node_schedule: Mutex::new(battery_node::NodeSchedule::default()),
        last_battery_check_millis: Mutex::new(0),
        story_book: Mutex::new(story_book),
        call_history: Mutex::new(call_history),
        story_cursor: Mutex::new(None),
        typing_sent: Mutex::new(None),
        pending_group_keys: Mutex::new(Vec::new()),
        group_draft_members: Mutex::new(Vec::new()),
        group_draft_id: Mutex::new(None),
        extra_settings: Mutex::new(extra),
        dht_status: Mutex::new(dht_status),
        dht_lookup_negative: Mutex::new(HashMap::new()),
        reassemblers: Mutex::new(HashMap::new()),
        voice_recording: Mutex::new(None),
        qr_scan: Mutex::new(None),
        voice_playing: Mutex::new(None),
        pending_call_offer: Mutex::new(None),
        media_pipeline: Mutex::new(None),
        call_connected: Arc::new(AtomicBool::new(false)),
        call_connected_at: Mutex::new(None),
        call_video: Mutex::new(None),
        remote_sharing_screen: AtomicBool::new(false),
        call_speakerphone: AtomicBool::new(true),
        mdns_discovery: Mutex::new(None),
        mdns_fullname: Mutex::new(None),
        mdns_port: Mutex::new(0),
        last_queue_flush_millis: Mutex::new(0),
        last_retry_flush_millis: Mutex::new(0),
        last_mdns_check_millis: Mutex::new(0),
        last_mdns_status_check_millis: Mutex::new(0),
        prekey_status: Mutex::new(String::new()),
        last_prekey_status_check_millis: Mutex::new(0),
        location_tracker: Mutex::new(aether_messaging::location::LiveLocationTracker::new()),
        pending_location_fix: Mutex::new(None),
        last_scheduled_flush_millis: Mutex::new(0),
        last_disappearing_sweep_millis: Mutex::new(0),
        editing_message_id: Mutex::new(None),
        forwarding_message_id: Mutex::new(None),
        last_draft_save_millis: Mutex::new(0),
        downloads: Mutex::new(HashMap::new()),
        sticker_packs: Mutex::new(aether_media::StickerPackStore::new()),
        dht: Mutex::new(None),
        video_note_recording: Mutex::new(None),
        video_note_playing: Mutex::new(None),
        video_note_frame: Mutex::new(None),
        video_note_thumbs: Mutex::new(HashMap::new()),
        relay_forward: Mutex::new(relay_forward),
        rendezvous: Mutex::new(rendezvous_app::RendezvousState::new()),
    });
    relay_forward_app::apply_consent(&state);
    // Push endpoints learned from contacts: a contact whose
    // record carries a push endpoint (from the invite it was
    // added with) gets it in the manager, so a queued message
    // to them can wake their distributor without a fresh DHT
    // lookup first. A stale or malformed stored value is
    // skipped — the next DHT lookup refreshes it.
    if let Ok(contacts) = state.store.list_contacts() {
        for contact in contacts {
            if let Some(encoded) = &contact.push_endpoint {
                if let Some(endpoint) = PushEndpoint::from_user_data_str(encoded) {
                    state.push.set_peer_endpoint(&contact.peer_id, endpoint);
                }
            }
        }
    }
    Ok(Startup {
        state,
        status_text,
        invite_text,
        settings,
        node,
        node_rx,
    })
}

/// Ensure a local conversation record exists for a conversation id
/// (a receiver must create one, because conversation ids are
/// created by the initiator and shared in the envelope header).
fn ensure_conversation(state: &AppState, conversation_id: &str, peer_id: &str) {
    let Ok(conversations) = state.store.list_conversations() else {
        return;
    };
    if conversations
        .iter()
        .any(|conversation| conversation.id == conversation_id)
    {
        return;
    }
    let title = state
        .store
        .list_contacts()
        .ok()
        .and_then(|contacts| {
            contacts
                .into_iter()
                .find(|contact| contact.peer_id == peer_id)
                .map(|contact| contact.display_name)
        })
        .unwrap_or_else(|| peer_id.chars().take(12).collect());
    let _ = state.store.put_conversation(&ConversationRecord {
        id: conversation_id.to_string(),
        kind: "direct".to_string(),
        title,
        members: vec![state.local_peer_id.clone(), peer_id.to_string()],
        last_message_millis: now_millis(),
        unread_count: 0,
        muted: false,
        folder: None,
        archived: false,
        disappearing_timer_secs: None,
        is_saved_messages: false,
        pinned_message_ids: Vec::new(),
    });
}

/// ICE configuration from the settings: no STUN by default —
/// STUN is added only when the user explicitly opted in
/// (`ExtraSettings::use_stun`, off by default), plus the user's
/// TURN relay when one is configured. STUN is discovery-only
/// (it tells a peer our public address); no media is relayed
/// through it. TURN credentials live in the encrypted store,
/// never in the plaintext `app-settings.json`.
fn ice_config_from_settings(state: &AppState) -> IceConfig {
    let Ok(settings) = state.store.settings() else {
        return IceConfig::default();
    };
    let use_stun = state
        .extra_settings
        .lock()
        .is_ok_and(|guard| guard.use_stun);
    let always_relay = state
        .store
        .settings()
        .is_ok_and(|settings| settings.turn_relay_only);
    let stun_urls = if use_stun && !always_relay {
        vec![OPT_IN_STUN_URL.to_string()]
    } else {
        Vec::new()
    };
    let turn = if settings.turn_url.trim().is_empty() {
        TurnConfig::default()
    } else {
        TurnConfig {
            url: settings.turn_url.clone(),
            username: settings.turn_username.clone(),
            credential: settings.turn_credential.clone(),
        }
    };
    IceConfig {
        stun_urls,
        turn,
        relay_only: settings.turn_relay_only,
    }
}

/// Video configuration from the encrypted settings, resolved
/// against what this device can actually encode: the saved
/// maximum quality (720p / 1080p / 4k / 4k60) is the request,
/// the platform caps decide what runs, and the returned
/// [`CallVideoInfo`] names the running tier (and the fallback,
/// when the request had to be capped) for the call screen.
/// 4K is a device ceiling, never a promise: a device that
/// cannot encode the requested tier runs the highest tier it
/// can, and says so — it never upscales and never claims 4K it
/// did not encode. When this build has no encoder at all, the
/// config still requests the saved quality for the local
/// preview, but `send_available` is false and the call is
/// audio-only.
fn video_config_from_settings(state: &AppState) -> (VideoConfig, CallVideoInfo) {
    let quality = state
        .store
        .settings()
        .map_or(VideoQuality::P1080, |settings| {
            VideoQuality::from_settings(&settings.max_video_quality)
        });
    let caps = platform_video_caps();
    match resolve_video_tier(quality, caps.max_resolution, caps.encoder_supported) {
        Ok(resolved) => (
            video_config_for_tier(&resolved.tier),
            CallVideoInfo {
                tier_label: resolved.tier.label.to_string(),
                send_available: true,
                notice: resolved.notice,
            },
        ),
        Err(message) => (
            VideoConfig::new(quality),
            CallVideoInfo {
                tier_label: tier_for_quality(quality).label.to_string(),
                send_available: false,
                notice: Some(message),
            },
        ),
    }
}

/// Screen-capture factory for the call pipeline, Android only:
/// the pipeline calls it when screen sharing starts, and it opens
/// the MediaProjection bridge at the call's video size. Desktop
/// has no factory (the pipeline's default xcap capturer).
#[cfg(target_os = "android")]
fn screen_capture_factory(video: &VideoConfig) -> Option<aether_media::ScreenCaptureFactory> {
    let (width, height, _fps) = video.capture_dimensions();
    Some(Arc::new(move || {
        let receiver = crate::android::start_android_screen_capture(width, height)
            .map_err(aether_media::CaptureError::Unavailable)?;
        Ok(Box::new(ChannelScreenCapture::new(receiver)) as Box<dyn aether_media::ScreenCapture>)
    }))
}

/// Create the peer connection and media pipeline for one call:
/// configured ICE (no STUN by default, optional user TURN), a remote-track sink,
/// the shared connected flag, audio (+video) tracks, and the
/// pipeline (mic -> Opus -> audio track, remote audio -> speaker,
/// camera/screen -> local preview). The pipeline is stored in app
/// state so the mute/camera/screen-share toggles can act on it.
/// Returns the peer connection; the pipeline lives in state.
async fn setup_call_media(
    state: &Arc<AppState>,
    signalling_tx: tokio::sync::mpsc::Sender<CallSignaling>,
    kind: MediaKind,
) -> Result<Arc<dyn PeerConnection>, aether_media::MediaError> {
    // Android call routing, first: put the audio stack in call
    // mode before the mic/speaker streams open, so the streams
    // are created under the call routing (voice-call input with
    // echo cancellation) instead of the default Media usage.
    // Call mode on its own routes output to the earpiece, so
    // the loudspeaker is turned on too — calls used to play
    // through the loudspeaker, and without this a call held at
    // arm's length would look like "no sound". The speakerphone
    // toggle can switch to the earpiece; the mode is restored
    // in `end_call_cleanup`, which also runs when setup fails
    // below. Best effort: a routing failure is a warning, not
    // a failed call — the call can still work, and the audio
    // status line will say so if it does not.
    #[cfg(target_os = "android")]
    {
        state.call_speakerphone.store(true, Ordering::SeqCst);
        if !crate::android::set_call_audio_mode() {
            warn!(
                "could not set Android call audio mode; call audio may route to the wrong output"
            );
        }
        if !crate::android::set_speakerphone(true) {
            warn!(
                "could not turn on the Android speakerphone; call audio may come from the earpiece"
            );
        }
    }
    let ice = ice_config_from_settings(state);
    let (video, video_info) = video_config_from_settings(state);
    if let Ok(mut guard) = state.call_video.lock() {
        *guard = Some(video_info);
    }
    state.remote_sharing_screen.store(false, Ordering::SeqCst);
    let sink = RemoteTrackSink::new();
    state.call_connected.store(false, Ordering::SeqCst);
    let adaptive_signalling_tx = signalling_tx.clone();
    let pc = Box::pin(create_peer_connection_configured(
        Some(signalling_tx),
        Some(sink.clone()),
        Some(state.call_connected.clone()),
        &ice,
    ))
    .await?;
    let audio_track = add_audio_track(&pc).await?;
    let video_track = if kind == MediaKind::Video {
        match add_video_track(&pc).await {
            Ok(track) => Some(track),
            Err(e) => {
                warn!("video track setup failed: {e}; call continues audio-only");
                None
            }
        }
    } else {
        None
    };
    let config = PipelineConfig {
        video,
        video_enabled: kind == MediaKind::Video,
        video_track,
        #[cfg(target_os = "android")]
        screen_capture_factory: screen_capture_factory(&video),
        #[cfg(not(target_os = "android"))]
        screen_capture_factory: None,
    };
    let pipeline = MediaPipeline::start(state.runtime.handle(), audio_track, sink, config).await;
    if let Some(error) = pipeline.last_error() {
        warn!("media pipeline started with a warning: {error}");
    }
    // Adaptive call quality: stats-driven Opus/VP8 ladder,
    // battery/metered caps, and ICE restart on network change
    // (restart offers ride the same signalling channel as ICE
    // candidates; the peer answers renegotiation in
    // `handle_call_signaling`). Stops with the pipeline.
    {
        let (capture_width, capture_height, capture_fps) = video.capture_dimensions();
        let starting_rung = if kind != MediaKind::Video {
            0
        } else if capture_height >= 2160 && capture_fps >= 60 {
            7
        } else if capture_height >= 2160 {
            6
        } else if capture_height >= 1080 {
            5
        } else if capture_height >= 720 {
            4
        } else if capture_height >= 480 {
            3
        } else if capture_height >= 360 {
            2
        } else {
            1
        };
        let (restart_tx, mut restart_rx) = tokio::sync::mpsc::channel::<aether_media::SdpOffer>(4);
        let forward_tx = adaptive_signalling_tx;
        state.runtime.spawn(async move {
            while let Some(offer) = restart_rx.recv().await {
                if forward_tx.send(CallSignaling::Offer(offer)).await.is_err() {
                    break;
                }
            }
        });
        let context_pipeline = pipeline.clone();
        let max_width = capture_width.max(2);
        let max_height = capture_height.max(2);
        let max_fps = capture_fps.max(1);
        let video_call = kind == MediaKind::Video;
        state.runtime.spawn(run_adaptive_loop(
            pc.clone(),
            pipeline.clone(),
            starting_rung,
            move || {
                let facts = crate::android::call_platform_facts();
                let network = match facts.network_kind_code {
                    1 => aether_media::NetworkKind::Wifi,
                    2 => aether_media::NetworkKind::Cellular,
                    3 => aether_media::NetworkKind::Ethernet,
                    4 => aether_media::NetworkKind::Offline,
                    _ => aether_media::NetworkKind::Unknown,
                };
                let context = aether_media::CallContext {
                    network,
                    metered: facts.metered,
                    battery: aether_media::BatteryInput {
                        level_percent: facts.battery_percent,
                        charging: facts.charging,
                        power_saver: facts.power_saver,
                    },
                    content: if context_pipeline.is_screen_sharing() {
                        aether_media::CallContent::ScreenShare
                    } else {
                        aether_media::CallContent::Camera
                    },
                    video_enabled: video_call && !context_pipeline.is_camera_off(),
                    max_width,
                    max_height,
                    max_fps,
                    user_max_bitrate_bps: None,
                };
                let local_addr = aether_p2p::discovery::local_ipv4_addrs()
                    .into_iter()
                    .next()
                    .map(|addr| addr.to_string());
                (context, local_addr)
            },
            Some(restart_tx),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        ));
    }
    if let Ok(mut guard) = state.media_pipeline.lock() {
        *guard = Some(pipeline);
    }
    Ok(pc)
}

/// Stop the call's media: pipeline, peer connection, connected
/// flag, and (on Android) the foreground call service and any
/// screen capture. The `CallSession` itself is ended by the
/// caller (hangup paths differ); this only tears down the media.
fn end_call_cleanup(state: &AppState) {
    // Any ringtone still playing (peer hung up, call failed,
    // outgoing ring timed out) stops here: this is the single
    // funnel every call end passes through, and stopping is
    // idempotent when nothing is ringing.
    state.push.ringtone().stop_ringing();
    if let Ok(mut pipeline) = state.media_pipeline.lock() {
        if let Some(pipeline) = pipeline.take() {
            pipeline.stop();
        }
    }
    if let Ok(mut pc) = state.peer_connection.lock() {
        *pc = None;
    }
    state.call_connected.store(false, Ordering::SeqCst);
    // The duration clock belongs to this call only: clear the
    // connect time so the next call cannot inherit it.
    clear_call_connected_at(state);
    // The call's video tier and the peer's screen-share flag
    // belong to this call only: clear them so the next call
    // cannot inherit a stale tier or a stale "peer is sharing"
    // indicator.
    if let Ok(mut guard) = state.call_video.lock() {
        *guard = None;
    }
    state.remote_sharing_screen.store(false, Ordering::SeqCst);
    #[cfg(target_os = "android")]
    {
        let _ = crate::android::stop_call_service();
        crate::android::stop_android_screen_capture();
        // Restore normal audio routing: the call mode and the
        // explicit speaker route belong to this call only, so
        // the next media playback (or the next call) starts
        // from the system default instead of inheriting them.
        let _ = crate::android::restore_audio_mode();
    }
}

/// Start the mesh VPN TUN loop on an established TUN fd
/// (Android `MeshVpnService.tunFd()` after consent, or a
/// desktop tun device). `peers` are (peer id, ratchet-bound
/// session secret) pairs; a peer without a secret has no
/// route. Sealed datagrams are forwarded over the P2P
/// envelope channel; inbound ones arrive via
/// `handle_incoming_frame`.
///
/// # Errors
///
/// Human reason when the fd/identity is invalid or a peer
/// route is rejected (the loop is not started then).
#[cfg(unix)]
pub fn start_mesh_vpn(
    state: &Arc<AppState>,
    tun_fd: std::os::unix::io::RawFd,
    peers: &[(String, Vec<u8>)],
) -> Result<std::net::Ipv4Addr, String> {
    let (tx, rx) = std::sync::mpsc::channel::<mesh_vpn_app::VpnOutboundDatagram>();
    let vpn = mesh_vpn_app::MeshVpnLoop::start(&state.local_peer_id, tun_fd, tx)?;
    for (peer_id, secret) in peers {
        vpn.add_peer(peer_id, secret, aether_media::vpn::VpnPeerPolicy::default())?;
    }
    let own_vip = vpn.own_vip();
    if let Ok(mut guard) = state.mesh_vpn.lock() {
        *guard = Some(vpn);
    }
    let state_for_fwd = state.clone();
    std::thread::Builder::new()
        .name("aether-mesh-vpn-fwd".into())
        .spawn(move || {
            while let Ok((peer_id, datagram)) = rx.recv() {
                if let Some(addr) = state_for_fwd.peer_addr(&peer_id) {
                    let bytes = mesh_vpn_app::encode_vpn_frame(&datagram);
                    state_for_fwd
                        .runtime
                        .block_on(state_for_fwd.send_envelope_async(&addr, &bytes));
                }
            }
        })
        .map_err(|e| format!("could not spawn the VPN forwarder: {e}"))?;
    info!(
        "mesh VPN started (own virtual IP {own_vip}, {} peers)",
        peers.len()
    );
    Ok(own_vip)
}

/// Stop the mesh VPN loop (closes our TUN fd copy; the
/// Android service still owns its descriptor and must be
/// stopped separately). Returns `true` when it was running.
pub fn stop_mesh_vpn(state: &AppState) -> bool {
    state
        .mesh_vpn
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
        .map(|vpn| vpn.stop())
        .is_some()
}

/// Wake a peer whose queued message could not be delivered:
/// the peer may be asleep with its distributor holding the wake
/// channel. The manager throttles pings (one per peer per 5
/// min), so repeated flush failures do not spam the distributor.
/// A peer with no known push endpoint is skipped silently —
/// their endpoint is learned from their invite / DHT record.
async fn wake_peer_for_queued(state: &Arc<AppState>, peer_id: &str) {
    let outcome = state.push.wake_peer(peer_id, &state.local_peer_id).await;
    match outcome {
        WakeOutcome::Pinged => {
            info!("wake ping sent to {peer_id} for a queued message");
        }
        WakeOutcome::NoEndpoint | WakeOutcome::Throttled => {}
        WakeOutcome::FcmNeedsCredentials => {
            warn!("wake ping to {peer_id}: FCM needs credentials (see FCM_GAP)");
        }
        WakeOutcome::Failed(e) => {
            warn!("wake ping to {peer_id} failed: {e}");
        }
    }
}

/// Flush queued messages to their peers: store records with
/// status "queued" sent by us, rebuilt with the same id
/// (`Message::from_record`) and re-sent over the node, with a
/// 10 s timeout each. Returns how many were sent. A record that
/// cannot be rebuilt (non-text) or whose peer has no dialable
/// address is skipped, and stays queued for the next flush.
async fn flush_queued_messages(state: &Arc<AppState>, node: &Node) -> usize {
    let Ok(records) = state.store.list_messages() else {
        return 0;
    };
    let mut sent = 0;
    for record in records {
        if record.status != "queued" || record.sender_id != state.local_peer_id {
            continue;
        }
        let Some(message) = Message::from_record(&record).or_else(|| {
            // Text-only `from_record` cannot rebuild media kinds:
            // forwarded media (image / video / file / …) is
            // rebuilt from the stored record instead, reusing its
            // media id — otherwise a forwarded file stays queued
            // forever.
            aether_messaging::forward::message_from_record(&state.store, &record)
        }) else {
            warn!(
                "queued message {} cannot be rebuilt (kind {}); leaving queued",
                record.id, record.kind
            );
            continue;
        };
        let Ok(peer_id) = state.session.peer_of_conversation(message.conversation_id) else {
            continue;
        };
        let Some(addr) = state.peer_addr(&peer_id) else {
            continue;
        };
        // Battery/network bulk deferral: a queued bulk media
        // transfer waits for better conditions instead of
        // waking the radio for megabytes on a saver/metered
        // schedule. Text and small media flush as before.
        let media = record
            .media_id
            .as_ref()
            .and_then(|id| state.store.get_media(id).ok().flatten());
        let bulk_size = media.as_ref().map_or(0, |m| m.size_bytes);
        if bulk_size >= battery_node::BULK_TRANSFER_THRESHOLD_BYTES {
            if state.bulk_deferred(bulk_size) {
                info!(
                    "queued bulk message {} ({bulk_size} bytes) deferred by battery/network policy",
                    record.id
                );
                continue;
            }
            // Deferral lifted (or the peer was simply offline):
            // the chunks never went out, so send them now from
            // the local file before the envelope. Without the
            // bytes there is nothing honest to mark sent.
            let resent = match media
                .as_ref()
                .and_then(|m| m.local_path.as_ref().map(|path| (m, path)))
            {
                Some((m, path)) => match std::fs::read(path) {
                    Ok(bytes) if aether_crypto::blake3_hex(&bytes) == m.blake3_hex => {
                        send_chunks_async(
                            state,
                            &addr,
                            &peer_id,
                            message.conversation_id,
                            &bytes,
                            m.file_name.as_deref().unwrap_or("file"),
                            &record.kind,
                            &m.blake3_hex,
                            Uuid::parse_str(&record.id).unwrap_or_else(|_| Uuid::now_v7()),
                            view_once_app::suppress_thumbnail(state, &record.id),
                            record.expires_at_millis,
                        )
                        .await
                    }
                    Ok(_) => {
                        warn!(
                            "queued bulk message {}: local file hash mismatch; leaving queued",
                            record.id
                        );
                        false
                    }
                    Err(e) => {
                        warn!(
                            "queued bulk message {}: local file unreadable ({e}); leaving queued",
                            record.id
                        );
                        false
                    }
                },
                None => {
                    warn!(
                        "queued bulk message {}: no local file to resend chunks from; leaving queued",
                        record.id
                    );
                    false
                }
            };
            if !resent {
                continue;
            }
        }
        let resend = tokio::time::timeout(
            Duration::from_secs(10),
            state.session.send_existing_via_node(node, addr, &message),
        )
        .await;
        match resend {
            Ok(Ok(())) => {
                state.session.drop_queued(message.id);
                sent += 1;
            }
            Ok(Err(e)) => {
                warn!("queued message {} could not be flushed: {e}", message.id);
                // Direct path failed: try a consenting peer relay,
                // then seal a custody deposit for the next carrier.
                // Both consent-gated; message stays queued either way.
                relay_forward_app::dial_relay_for_message(state, &message);
                relay_forward_app::deposit_queued_message(state, &message);
                // The peer is unreachable right now — they may be
                // asleep. Wake them through their distributor so
                // they fetch the queued message.
                wake_peer_for_queued(state, &peer_id).await;
            }
            Err(_) => {
                warn!("queued message {} flush timed out", message.id);
                relay_forward_app::dial_relay_for_message(state, &message);
                relay_forward_app::deposit_queued_message(state, &message);
                wake_peer_for_queued(state, &peer_id).await;
            }
        }
    }
    if sent > 0 {
        info!("flushed {sent} queued message(s)");
    }
    sent
}

/// Re-register the mDNS advertisement when the node's direct
/// addresses arrive or change. Checked at most once every 2 s
/// (the node task calls this every loop). A port-0 node is left
/// alone: there is still nothing dialable to advertise.
fn reregister_mdns_if_needed(state: &Arc<AppState>, node: &Node) {
    let now = now_millis();
    let last = state
        .last_mdns_check_millis
        .lock()
        .ok()
        .map_or(0, |guard| *guard);
    // Battery policy LAN cadence once registered; before the
    // first registration check fast so the node becomes
    // LAN-findable as soon as an address exists.
    let registered = state.mdns_port.lock().is_ok_and(|guard| *guard != 0);
    let interval_millis = if registered {
        state.node_schedule.lock().map_or(60_000, |guard| {
            u64::try_from(guard.lan_discovery_interval.as_millis()).unwrap_or(60_000)
        })
    } else {
        2_000
    };
    if now.saturating_sub(last) < interval_millis {
        return;
    }
    if let Ok(mut guard) = state.last_mdns_check_millis.lock() {
        *guard = now;
    }
    let port = advertise_port(&node.addr());
    if port == 0 {
        return;
    }
    let current = state.mdns_port.lock().ok().map_or(0, |guard| *guard);
    if current == port {
        return;
    }
    let Ok(endpoint_id) = state.local_peer_id.parse::<iroh::EndpointId>() else {
        return;
    };
    // The handle is borrowed, not taken: it must stay in state.
    // `MdnsDiscovery` is not `Clone`, so re-registration runs
    // under the lock (the daemon calls are fast).
    let Ok(mut discovery_guard) = state.mdns_discovery.lock() else {
        return;
    };
    let Some(discovery) = discovery_guard.as_mut() else {
        return;
    };
    if let Some(old) = state
        .mdns_fullname
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
    {
        let _ = discovery.unregister(&old);
    }
    match discovery.register_with_fingerprint(endpoint_id, port, Some(&state.fingerprint)) {
        Ok(fullname) => {
            if let Ok(mut guard) = state.mdns_fullname.lock() {
                *guard = Some(fullname);
            }
            if let Ok(mut guard) = state.mdns_port.lock() {
                *guard = port;
            }
            info!("mDNS re-registered advertising port {port}");
        }
        Err(e) => warn!("mDNS re-registration failed: {e}"),
    }
}

/// Copy text to the system clipboard: `arboard` on desktop, the
/// JNI `ClipboardManager` on Android. Returns `false` when the
/// copy fails; callers fall back to telling the user to copy the
/// text manually.
/// Fire Android haptic feedback for a UI gesture (long-press,
/// swipe-threshold tick, send confirm). Desktop is a no-op;
/// on Android `View.performHapticFeedback` honours the system
/// haptic setting, so this never buzzes against it.
fn haptic_feedback(kind: &str) {
    #[cfg(target_os = "android")]
    if let Some(kind) = crate::android::HapticKind::from_ui_str(kind) {
        let _ = crate::android::perform_haptic(kind);
    }
    #[cfg(not(target_os = "android"))]
    let _ = kind;
}

/// Apply Signal-style screen security: Android `FLAG_SECURE`
/// on the activity window blocks screenshots, screen
/// recording, and the recents thumbnail. Desktop has no
/// equivalent window flag here, so it is a no-op there (the
/// Settings toggle only shows on Android). Must run on the
/// UI thread, like the haptic call above.
fn apply_screenshot_block(enabled: bool) {
    #[cfg(target_os = "android")]
    {
        let _ = crate::android::set_screen_security(enabled);
    }
    #[cfg(not(target_os = "android"))]
    let _ = enabled;
}

/// Apply Signal-style incognito keyboard: install or remove
/// the Java anchor view that hands the keyboard an
/// `EditorInfo` with `IME_FLAG_NO_PERSONALIZED_LEARNING`.
/// Desktop keyboards are the OS's business, so it is a no-op
/// there (the Settings toggle only shows on Android). Must
/// run on the UI thread, like the screen-security call.
fn apply_incognito_keyboard(enabled: bool) {
    #[cfg(target_os = "android")]
    {
        let _ = crate::android::set_incognito_keyboard(enabled);
    }
    #[cfg(not(target_os = "android"))]
    let _ = enabled;
}

fn copy_text_to_clipboard(text: &str) -> bool {
    #[cfg(target_os = "android")]
    {
        crate::android::copy_text_to_clipboard(text)
    }
    #[cfg(not(target_os = "android"))]
    {
        arboard::Clipboard::new()
            .and_then(|mut clipboard| clipboard.set_text(text))
            .is_ok()
    }
}

/// QR code PNG bytes for an invite text, for the UI fixer's invite
/// screen: declare `in-out property <image> invite-qr-image;` in
/// `app.slint` and set it with
/// `app.set_invite_qr_image(slint::Image::load_from_data(&png,
/// Some("png")).unwrap_or_default())` once this returns `Some`.
/// Returns `None` when the text is empty or does not fit in a QR
/// code.
#[must_use]
pub fn invite_qr_png(invite_text: &str) -> Option<Vec<u8>> {
    invite_qr::invite_qr_png(invite_text)
}

/// Answer an incoming call offer: create a peer connection with
/// audio and (for a video offer) video tracks, generate an SDP
/// answer, send it back over P2P, and forward gathered ICE
/// candidates the same way. The media kind comes from the offer
/// SDP, not from an assumption: an audio-only offer is answered
/// with audio only, so answering a voice call never opens the
/// camera (and never shows the callee a video call screen for a
/// voice call). Returns `Ok(())` when the call is now
/// Connecting; on failure the media is torn down and the error
/// carries the human reason, so the caller can show it instead
/// of "no incoming call to accept".
async fn answer_call_offer(
    state: &Arc<AppState>,
    peer_id: &str,
    addr: &iroh::EndpointAddr,
    offer: &aether_media::SdpOffer,
) -> Result<(), String> {
    info!("incoming call offer from {peer_id}");
    let kind = if offer.has_video() {
        MediaKind::Video
    } else {
        MediaKind::Audio
    };
    // Answering needs the same permissions as calling, for the
    // same kind: a callee who denied the microphone must be told
    // so, not left in a Connecting call that can never carry
    // audio. (Desktop has no runtime permission model.)
    #[cfg(target_os = "android")]
    if !call_permissions_granted_for_kind(kind) {
        warn!("call answer refused: required permissions are not granted");
        return Err(if kind == MediaKind::Audio {
            "Couldn't answer the call — microphone permission is off. Turn it on in Android Settings, then ask them to call again.".to_string()
        } else {
            "Couldn't answer the call — camera and microphone permission are off. Turn them on in Android Settings, then ask them to call again.".to_string()
        });
    }
    let (signalling_tx, signalling_rx) = tokio::sync::mpsc::channel::<CallSignaling>(32);
    let setup = Box::pin(async {
        let pc = setup_call_media(state, signalling_tx, kind).await?;
        let answer = create_answer(&pc, offer).await?;
        Ok::<_, aether_media::MediaError>((pc, answer))
    })
    .await;
    let Ok((pc, answer)) = setup else {
        warn!("could not answer incoming call");
        end_call_cleanup(state);
        return Err(
            "Couldn't answer the call — the call setup failed on this device. Try again, and if it keeps failing, restart the app."
                .to_string(),
        );
    };
    if let Ok(mut stored) = state.peer_connection.lock() {
        *stored = Some(pc);
    }
    let mut call = CallSession::incoming(peer_id.to_string(), kind);
    if let Err(e) = call.connect() {
        warn!("incoming call could not move to Connecting: {e}");
    }
    if let Ok(mut guard) = state.call.lock() {
        *guard = Some(call);
    }
    #[cfg(target_os = "android")]
    {
        let _ = crate::android::start_call_service();
    }
    // A definitely-failed answer send means the call can never
    // connect: fail it now instead of showing Connecting until
    // the ring timeout. A timeout is unconfirmed, not failed —
    // the node task may still deliver the answer — so the call
    // stays Connecting and the timeout bounds it.
    if send_signaling_async_outcome(state, addr, &CallSignaling::Answer(answer)).await
        == SendOutcome::Failed
    {
        warn!("could not deliver call answer to {peer_id}: peer unreachable");
        if let Ok(mut guard) = state.call.lock() {
            if let Some(call) = guard.as_mut() {
                call.fail();
            }
        }
        end_call_cleanup(state);
        return Err(
            "Couldn't reach the caller to answer — they may have gone offline. Ask them to call again."
                .to_string(),
        );
    }
    spawn_ice_forwarder(state, signalling_rx, addr.clone());
    Ok(())
}

/// Apply an incoming SDP answer to the stored peer connection.
async fn apply_call_answer(
    state: &Arc<AppState>,
    peer_id: &str,
    answer: &aether_media::SdpOffer,
) -> bool {
    let Some(pc) = state
        .peer_connection
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
    else {
        warn!("call answer received with no peer connection");
        return false;
    };
    match handle_answer(&pc, answer).await {
        Ok(()) => {
            if let Ok(mut guard) = state.call.lock() {
                if let Some(call) = guard.as_mut() {
                    let _ = call.connect();
                }
            }
            calls_app::note_answered(state, peer_id);
            info!("call answer applied for {peer_id}");
            true
        }
        Err(e) => {
            warn!("could not apply call answer: {e}");
            false
        }
    }
}

/// Apply one incoming ICE candidate to the stored peer connection.
async fn apply_ice_candidate(state: &Arc<AppState>, json: &str) -> bool {
    let Some(pc) = state
        .peer_connection
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
    else {
        warn!("ICE candidate received with no peer connection");
        return false;
    };
    match handle_ice_candidate(&pc, json).await {
        Ok(()) => true,
        Err(e) => {
            warn!("could not apply ICE candidate: {e}");
            false
        }
    }
}

/// End the call when the peer hangs up.
fn end_call_from_peer(state: &Arc<AppState>, peer_id: &str) -> bool {
    // History: caller hanging up while ringing is a missed
    // call; peer hanging up a live call completes / no-answer
    // by direction + connected-ness (see calls_app).
    calls_app::finish_peer(
        state,
        peer_id,
        aether_messaging::call_history::CallEndReason::PeerHangup,
    );
    // Only this peer's pending offer / live call ends: a
    // stray Hangup from someone else must not kill the call
    // that is actually ringing or connected.
    let mut ended_something = false;
    if let Ok(mut guard) = state.pending_call_offer.lock() {
        if guard.as_ref().is_some_and(|offer| offer.peer_id == peer_id) {
            *guard = None;
            ended_something = true;
        }
    }
    if let Ok(mut guard) = state.call.lock() {
        if guard.as_ref().is_some_and(|call| call.peer_id == peer_id) {
            if let Some(call) = guard.as_mut() {
                call.end();
            }
            *guard = None;
            ended_something = true;
        }
    }
    if !ended_something {
        return false;
    }
    end_call_cleanup(state);
    info!("peer {peer_id} hung up");
    true
}

/// Handle one incoming call-signalling message (offer / answer /
/// ICE candidate / hangup). Returns `true` when the UI should
/// refresh.
async fn handle_call_signaling(
    state: &Arc<AppState>,
    peer: &iroh::EndpointId,
    signal: CallSignaling,
) -> bool {
    let peer_id = peer.to_string();
    let addr = state
        .peer_addr(&peer_id)
        .unwrap_or_else(|| iroh::EndpointAddr::new(*peer));
    match signal {
        // An offer is NOT auto-answered: it waits in
        // `pending_call_offer` for the user's accept / decline on
        // the call page (see `accept_pending_call` /
        // `decline_pending_call`). While already in a call, a new
        // offer is declined straight away.
        CallSignaling::Offer(offer) => {
            let current_peer = state
                .call
                .lock()
                .ok()
                .and_then(|guard| guard.clone())
                .map(|call| call.peer_id);
            let busy = current_peer.is_some();
            if busy && current_peer.as_deref() == Some(peer_id.as_str()) {
                // Same peer, already in a call: this is an ICE
                // restart / renegotiation offer (their network
                // changed), not a new call. Answer it on the
                // existing peer connection; never hang up.
                let pc = state
                    .peer_connection
                    .lock()
                    .ok()
                    .and_then(|guard| guard.clone());
                match pc {
                    Some(pc) => match create_answer(&pc, &offer).await {
                        Ok(answer) => {
                            send_signaling_async(state, &addr, &CallSignaling::Answer(answer))
                                .await;
                            info!("answered ICE-restart renegotiation from {peer_id}");
                            true
                        }
                        Err(e) => {
                            // Glare (both sides restarted at
                            // once) lands here: keep the call,
                            // the other restart path wins.
                            warn!("could not answer renegotiation from {peer_id}: {e}");
                            false
                        }
                    },
                    None => false,
                }
            } else if busy {
                send_signaling_async(state, &addr, &CallSignaling::Hangup).await;
                info!("declined incoming call from {peer_id}: already in a call");
                // Busy auto-decline is a missed call in
                // history (Signal), with the tab badge.
                calls_app::record_busy_missed(
                    state,
                    Uuid::now_v7(),
                    &peer_id,
                    &display_name_for(state, &peer_id),
                    None,
                    if offer.has_video() {
                        aether_messaging::call_history::HistoryMedia::Video
                    } else {
                        aether_messaging::call_history::HistoryMedia::Audio
                    },
                );
                true
            } else {
                let offer_media = if offer.has_video() {
                    aether_messaging::call_history::HistoryMedia::Video
                } else {
                    aether_messaging::call_history::HistoryMedia::Audio
                };
                // A re-offer from the same caller refreshes
                // the SDP but keeps the original ring clock;
                // a different caller's offer supersedes the
                // pending one, and the superseded caller is
                // told (Hangup) instead of ringing on — their
                // history entry is finished as missed by
                // `begin_incoming` below.
                let superseded = {
                    let mut received_millis = now_millis();
                    let mut superseded = None;
                    if let Ok(mut guard) = state.pending_call_offer.lock() {
                        if let Some(existing) = guard.as_ref() {
                            if existing.peer_id == peer_id {
                                received_millis = existing.received_millis;
                            } else {
                                superseded = Some(existing.addr.clone());
                            }
                        }
                        *guard = Some(PendingCallOffer {
                            peer_id: peer_id.clone(),
                            addr,
                            offer,
                            received_millis,
                        });
                    }
                    superseded
                };
                if let Some(old_addr) = superseded {
                    send_signaling_async(state, &old_addr, &CallSignaling::Hangup).await;
                }
                calls_app::begin_incoming(state, &peer_id, offer_media);
                info!("incoming call offer from {peer_id} — waiting for accept / decline");
                // Ring until the user answers, declines, the
                // caller hangs up, or the ring timeout expires
                // the offer as missed (see
                // `expire_pending_call_offer`, driven by
                // `poll_call_and_mdns`): the player stays silent
                // when the phone is on silent / vibrate.
                state
                    .push
                    .ringtone()
                    .start_ringing(&display_name_for(state, &peer_id));
                true
            }
        }
        CallSignaling::Answer(answer) => apply_call_answer(state, &peer_id, &answer).await,
        CallSignaling::IceCandidate(json) => apply_ice_candidate(state, &json).await,
        CallSignaling::Hangup => end_call_from_peer(state, &peer_id),
        // The peer started / stopped sharing their screen: the
        // video itself arrives on the VP8 track either way, but
        // this tells our call screen which one is live, so it
        // can say "Peer is sharing their screen" instead of
        // showing a screen as if it were a camera.
        CallSignaling::ScreenShare(sharing) => {
            state.remote_sharing_screen.store(sharing, Ordering::SeqCst);
            info!(
                "peer {peer_id} {} sharing their screen",
                if sharing { "started" } else { "stopped" }
            );
            true
        }
    }
}

/// Accept the pending incoming call: answer the stored offer for
/// real (peer connection + SDP answer + ICE forwarding, via
/// [`answer_call_offer`]). Returns `Ok(true)` when the call is
/// now Connecting, `Ok(false)` when there was no offer to
/// accept.
///
/// # Errors
///
/// Returns `Err` with the human reason when answering was
/// refused (permissions, setup failure, or the caller
/// unreachable) — in which case a Hangup is sent to the caller
/// so they do not ring for 45 s.
pub fn accept_pending_call(state: &Arc<AppState>) -> Result<bool, String> {
    // An accept tap after the ring ran out is a missed
    // call, never an answer to a stale offer.
    if let Some(offer) = expire_pending_call_offer(state) {
        send_signaling(state, &offer.addr, &CallSignaling::Hangup);
        // Unless a live group invite is what the tap meant:
        // that still gets accepted below.
        let group_pending = state
            .group_call
            .lock()
            .is_ok_and(|manager| manager.pending_invite().is_some());
        if !group_pending {
            return Err(
                "That call expired before you answered — it is in your call history as missed."
                    .to_string(),
            );
        }
    }
    // A pending group invite takes the same Accept button.
    if group_call_app::accept_group_invite(state)? {
        return Ok(true);
    }
    let Some(offer) = state
        .pending_call_offer
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
    else {
        return Ok(false);
    };
    // The call is being answered (or the answer fails): stop the
    // ringtone either way — the in-call audio takes over, and a
    // failed answer sends a Hangup below.
    state.push.ringtone().stop_ringing();
    match state.runtime.block_on(answer_call_offer(
        state,
        &offer.peer_id,
        &offer.addr,
        &offer.offer,
    )) {
        Ok(()) => {
            calls_app::note_answered(state, &offer.peer_id);
            Ok(true)
        }
        Err(message) => {
            calls_app::finish_peer(
                state,
                &offer.peer_id,
                aether_messaging::call_history::CallEndReason::SetupFailed,
            );
            send_signaling(state, &offer.addr, &CallSignaling::Hangup);
            Err(message)
        }
    }
}

/// Decline the pending incoming call: tell the caller we hung up
/// and clear the offer. Returns `true` when there was an offer to
/// decline.
pub fn decline_pending_call(state: &Arc<AppState>) -> bool {
    // A decline tap after the ring ran out is a missed
    // call, not a decline.
    if let Some(offer) = expire_pending_call_offer(state) {
        send_signaling(state, &offer.addr, &CallSignaling::Hangup);
        return true;
    }
    if group_call_app::decline_group_invite(state) {
        return true;
    }
    let Some(offer) = state
        .pending_call_offer
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
    else {
        return false;
    };
    // The ringtone stops with the decline: the caller hears the
    // Hangup, not 45 s of ringing.
    state.push.ringtone().stop_ringing();
    calls_app::finish_peer(
        state,
        &offer.peer_id,
        aether_messaging::call_history::CallEndReason::DeclinedLocally,
    );
    send_signaling(state, &offer.addr, &CallSignaling::Hangup);
    info!("declined incoming call from {}", offer.peer_id);
    true
}

/// Handle one incoming P2P frame: try a media chunk first, then a
/// messaging envelope. Returns `true` when the UI should refresh.
async fn handle_incoming_frame(
    state: &Arc<AppState>,
    node: &Node,
    frame: IncomingFrame,
    weak: &Weak<AppWindow>,
) -> FrameOutcome {
    // Blocked peers are dropped before anything else: no call,
    // media, handshake or message from them is processed.
    if is_blocked(state, &frame.peer.to_string()) {
        warn!("dropped frame from blocked peer {}", frame.peer);
        return FrameOutcome::Ignored;
    }
    // Peer-relay frames route by magic prefix before any JSON
    // or ratchet path; store-and-forward frames by kind tag.
    if let Some(changed) = relay_forward_app::handle_relay_frame(state, node, weak, &frame).await {
        return FrameOutcome::legacy(changed);
    }
    if let Some(sf_frame) = relay_forward_app::StoreForwardFrame::from_bytes(&frame.payload) {
        return FrameOutcome::legacy(
            relay_forward_app::handle_store_forward_frame(
                state,
                node,
                weak,
                &frame.peer.to_string(),
                sf_frame,
            )
            .await,
        );
    }
    // Any authenticated frame is an encounter: claim custody
    // mail / deposit queued mail via this peer (throttled,
    // consent-gated inside).
    relay_forward_app::on_encounter(state, &frame.peer.to_string());
    // Group-call frames arrive sealed (below); plaintext
    // roster/host/group metadata is rejected there.
    if let Some(datagram) = mesh_vpn_app::decode_vpn_frame(&frame.payload) {
        if let Ok(guard) = state.mesh_vpn.lock() {
            if let Some(vpn) = guard.as_ref() {
                vpn.deliver_inbound(&frame.peer.to_string(), &datagram);
            }
        }
        return FrameOutcome::Ignored;
    }
    // Call signalling arrives sealed (below); plaintext SDP/ICE
    // is rejected there.
    // Sealed media frames: ratchet-decrypt, then header/chunk
    // JSON inside. Plaintext media frames are rejected (they
    // leaked file name, conversation id, hash and content).
    if let Some(sealed) = frame.payload.strip_prefix(SEALED_MEDIA_MAGIC.as_slice()) {
        let Ok(plain) = state
            .session
            .decrypt_bytes_for_peer(&frame.peer.to_string(), sealed)
        else {
            warn!("sealed media frame failed to decrypt");
            return FrameOutcome::Ignored;
        };
        if let Some(group_frame) = group_call_app::GroupCallFrame::from_bytes(&plain) {
            // ICE/roster frames are frequent: only the call
            // UI can have changed, never the chat surfaces.
            return if group_call_app::handle_group_call_frame(
                state,
                &frame.peer.to_string(),
                group_frame,
            )
            .await
            {
                FrameOutcome::CallUpdate
            } else {
                FrameOutcome::Ignored
            };
        }
        if let Ok(signal) = serde_json::from_slice::<CallSignaling>(&plain) {
            return if handle_call_signaling(state, &frame.peer, signal).await {
                FrameOutcome::CallUpdate
            } else {
                FrameOutcome::Ignored
            };
        }
        if let Ok(chunk) = serde_json::from_slice::<Chunk>(&plain) {
            // Chunk progress/finalize touches one message row:
            // patch that conversation, not every surface.
            let transfer_id = chunk.transfer_id;
            return if handle_chunk_frame(state, &frame.peer, chunk) {
                match state
                    .store
                    .get_message(&transfer_id.to_string())
                    .ok()
                    .flatten()
                    .and_then(|record| Uuid::parse_str(&record.conversation_id).ok())
                {
                    Some(conversation_id) => FrameOutcome::MessageArrived(conversation_id),
                    None => FrameOutcome::Handled,
                }
            } else {
                FrameOutcome::Ignored
            };
        }
        if let Ok(header) = serde_json::from_slice::<FileHeader>(&plain) {
            if header.kind == "file-header" {
                let transfer_id = header.transfer_id;
                ensure_download_placeholder(state, &frame.peer, &header);
                if let Ok(mut guard) = state.reassemblers.lock() {
                    let entry = guard.entry(transfer_id).or_insert_with(|| {
                        (Reassembler::new(transfer_id, header.total_chunks), None)
                    });
                    entry.1 = Some(header);
                }
                // Finalized or placeholder row created: either
                // way only this conversation changed.
                let _ = try_finalize_transfer(state, &frame.peer, transfer_id);
                return match Uuid::parse_str(&header.conversation_id) {
                    Ok(conversation_id) => FrameOutcome::MessageArrived(conversation_id),
                    Err(_) => FrameOutcome::Handled,
                };
            }
        }
        return FrameOutcome::Ignored;
    }
    if serde_json::from_slice::<Chunk>(&frame.payload).is_ok()
        || serde_json::from_slice::<FileHeader>(&frame.payload)
            .is_ok_and(|header| header.kind == "file-header")
        || serde_json::from_slice::<CallSignaling>(&frame.payload).is_ok()
        || group_call_app::GroupCallFrame::from_bytes(&frame.payload).is_some()
    {
        warn!("plaintext media/signalling frame rejected (sealed sender required)");
        return FrameOutcome::Ignored;
    }
    // Handshake frames carry the KEM + Noise handshake: they need
    // the peer's public keys, so they go to the handshake handler
    // (which holds the frame when the keys have not arrived yet).
    if HandshakeFrame::is_handshake_frame(&frame.payload) {
        return FrameOutcome::legacy(handle_incoming_handshake(state, node, frame).await);
    }
    // App-layer JSON frames: public-identity exchange, group-key
    // distribution and group messages. These are tried after the
    // call / media JSON parses above, so a frame is never
    // misread as one of those.
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&frame.payload) {
        if let Some(kind) = value.get("kind").and_then(|kind| kind.as_str()) {
            match kind {
                "aether-public-identity-v1" => {
                    if let Ok(exchange) = serde_json::from_value::<IdentityExchangeFrame>(value) {
                        return FrameOutcome::legacy(
                            handle_identity_exchange(state, node, &frame.peer, &exchange).await,
                        );
                    }
                }
                "aether-group-key-v2" => {
                    if let Ok(key_frame) = serde_json::from_value::<GroupKeyFrame>(value) {
                        return FrameOutcome::legacy(handle_group_key_frame(
                            state,
                            &frame.peer,
                            &key_frame,
                        ));
                    }
                }
                rendezvous_app::BUNDLE_REQUEST_KIND | rendezvous_app::BUNDLE_RESPONSE_KIND => {
                    return FrameOutcome::legacy(
                        rendezvous_app::handle_frame(state, &frame.peer, kind, value).await,
                    );
                }
                "aether-group-message-v2" => {
                    if let Ok(message_frame) = serde_json::from_value::<GroupMessageFrame>(value) {
                        return match handle_group_message_frame(state, &frame.peer, &message_frame)
                        {
                            Some(conversation_id) => FrameOutcome::MessageArrived(conversation_id),
                            None => FrameOutcome::Ignored,
                        };
                    }
                }
                _ => {}
            }
        }
    }
    handle_ratchet_frame(state, node, weak, frame).await
}

/// Refresh the open conversation's message list from the event
/// loop, after a frame was applied to the store by
/// `handle_frame`.
fn refresh_messages_from_event_loop(state: &Arc<AppState>, weak: &Weak<AppWindow>) {
    refresh_messages_from_event_loop_inner(state, weak, false);
}

/// Full-cascade variant for frames that really do change the
/// pinned bar / disappearing label (pin state, timer change).
fn refresh_messages_full_from_event_loop(state: &Arc<AppState>, weak: &Weak<AppWindow>) {
    refresh_messages_from_event_loop_inner(state, weak, true);
}

fn refresh_messages_from_event_loop_inner(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    cascade: bool,
) {
    let weak = weak.clone();
    let state_clone = state.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            if cascade {
                refresh_messages(&app, &state_clone);
            } else {
                refresh_messages_targeted(&app, &state_clone);
            }
        }
    });
}

/// What the node loop should repaint after a frame, decided
/// by the handler that understood the frame. Previously
/// every handled frame — typing, presence heartbeats, ICE
/// candidates, receipts — rebuilt the chat list with its
/// full cascade plus the open conversation, even when the
/// handler had already patched exactly the surface that
/// changed.
enum FrameOutcome {
    /// Dropped/rejected: no flush, no repaint.
    Ignored,
    /// Handled, and the handler already repainted precisely
    /// what changed (or nothing visible changed).
    Handled,
    /// A message landed in this conversation: patch its chat
    /// row and, if it is open, its message list.
    MessageArrived(Uuid),
    /// Call signalling: only the call UI can have changed.
    CallUpdate,
    /// Legacy path whose visible effect is not yet narrowed:
    /// full chat + message + call refresh, as before.
    FullRefresh,
}

impl FrameOutcome {
    /// Whether the frame was handled at all (the old boolean
    /// contract relay/store-forward still return through).
    pub(crate) fn is_handled(&self) -> bool {
        !matches!(self, Self::Ignored)
    }

    /// Map a legacy boolean handler: handled means the old
    /// full refresh, unhandled means nothing happened.
    fn legacy(handled: bool) -> Self {
        if handled {
            Self::FullRefresh
        } else {
            Self::Ignored
        }
    }
}

/// Handle a ratchet-encrypted envelope frame: without a
/// session, ask the peer for its public identity and drop
/// the frame; otherwise decrypt and dispatch (typing / edit
/// / pin / custom / message / receipt).
async fn handle_ratchet_frame(
    state: &Arc<AppState>,
    node: &Node,
    weak: &Weak<AppWindow>,
    frame: IncomingFrame,
) -> FrameOutcome {
    // Anything else must be a ratchet-encrypted envelope, which
    // needs an established session. Without one, ask the peer for
    // its public identity so a handshake can start, and drop the
    // frame: it cannot be decrypted yet, and the peer retries.
    let peer_id = frame.peer.to_string();
    if !state.session.has_session(&peer_id) {
        if let Some(addr) = state.peer_addr(&peer_id) {
            send_public_identity_async(state, &addr).await;
        }
        warn!("no session for {peer_id} yet; frame dropped, identity requested");
        return FrameOutcome::Ignored;
    }
    match state.session.handle_frame(frame) {
        Ok(handled) => {
            if let Some(typing) = handled.typing {
                record_peer_typing(state, weak, &typing);
                return FrameOutcome::Handled;
            }
            if handled.edit.is_some() || handled.delete.is_some() {
                let edited_id = match (&handled.edit, &handled.delete) {
                    (Some(aether_messaging::edit::EditOutcome::Applied { message_id, .. }), _)
                    | (
                        _,
                        Some(aether_messaging::delete::DeleteOutcome::Applied {
                            message_id, ..
                        }),
                    ) => Some(*message_id),
                    _ => None,
                };
                // Edit or delete applied to the store by
                // `handle_frame` (or rejected: NotSender /
                // UnknownMessage / NotEditable / EmptyBody /
                // AlreadyDeleted). Refresh the open conversation
                // so the edited body + "edited" marker, or the
                // tombstone placeholder, render; nothing else to
                // show.
                refresh_messages_from_event_loop(state, weak);
                // The edited/tombstoned message may be the
                // chat-list preview: patch that row too.
                if let Some(conversation_id) = edited_id
                    .and_then(|id| state.store.get_message(&id.to_string()).ok().flatten())
                    .and_then(|record| Uuid::parse_str(&record.conversation_id).ok())
                {
                    return FrameOutcome::MessageArrived(conversation_id);
                }
                return FrameOutcome::Handled;
            }
            if let Some(poll) = handled.poll {
                // Poll frame applied to the store by
                // `handle_frame` (or ignored: UnknownPoll /
                // ClosedPoll / NotCreator / InvalidOption). A new
                // poll is a new message for the conversation:
                // make sure the conversation exists and bump the
                // unread count; a vote or close just refreshes
                // the live results.
                if let aether_messaging::PollOutcome::Created {
                    conversation_id, ..
                } = poll
                {
                    ensure_conversation(state, &conversation_id.to_string(), &peer_id);
                    bump_unread(state, conversation_id);
                    touch_conversation(state, conversation_id);
                    unarchive_on_message(state, conversation_id);
                    crate::push::notify_for_incoming_message(
                        state,
                        conversation_id,
                        &peer_id,
                        None,
                    );
                    return FrameOutcome::MessageArrived(conversation_id);
                }
                refresh_messages_from_event_loop(state, weak);
                return FrameOutcome::Handled;
            }
            if let Some(_pin_state) = handled.pin_state {
                // Pin list already replaced in the store by
                // `handle_frame`. Refresh the pinned bar and the
                // message list (full cascade: the pinned bar
                // is exactly what changed).
                refresh_messages_full_from_event_loop(state, weak);
                return FrameOutcome::Handled;
            }
            if let Some(receipt) = handled.receipt {
                // Authenticated delivered/read receipt: record
                // its real peer timestamp in the seen book so
                // ticks + "Seen HH:MM" render, then refresh.
                record_seen_receipt(state, &receipt);
                refresh_messages_from_event_loop(state, weak);
                return FrameOutcome::Handled;
            }
            if let Some(custom) = handled.custom {
                // Custom frames (live location, …) are dispatched
                // by kind; unknown kinds are ignored, never an
                // error.
                return handle_custom_frame(state, weak, &peer_id, &custom);
            }
            let Some(message) = handled.message else {
                // A reaction: applied to the store by
                // `handle_frame`; only the open conversation's
                // rows can show it.
                refresh_messages_from_event_loop(state, weak);
                return FrameOutcome::Handled;
            };
            let peer = message.sender_id.clone();
            let conversation_id = message.conversation_id;
            ensure_conversation(state, &conversation_id.to_string(), &peer);
            bump_unread(state, conversation_id);
            touch_conversation(state, conversation_id);
            unarchive_on_message(state, conversation_id);
            // A real message arrived: show the notification
            // unless the user is looking at this conversation
            // (or has notifications / this conversation muted,
            // or the sender blocked). The body never carries
            // message content — only "New message".
            crate::push::notify_for_incoming_message(state, conversation_id, &peer, None);
            // Signal receipt semantics: arrival is *delivered*,
            // always receipted (the delivered tick is not gated
            // by the read-receipts toggle). It is only *read*
            // when this conversation is open in the foreground
            // right now and the toggle is on; otherwise the read
            // receipt waits until the chat is opened / marked
            // read (`clear_unread`), never leaking that a
            // message was read before it was.
            let read_on_arrival = read_receipts_app::enabled(state)
                && crate::android::app_in_foreground()
                && state
                    .current_conversation
                    .lock()
                    .ok()
                    .and_then(|guard| *guard)
                    == Some(conversation_id);
            if let Some(addr) = state.peer_addr(&peer) {
                let receipt = Receipt {
                    message_id: message.id,
                    peer_id: peer.clone(),
                    status: if read_on_arrival {
                        DeliveryStatus::Read
                    } else {
                        DeliveryStatus::Delivered
                    },
                    created_millis: now_millis(),
                };
                if let Err(e) = state
                    .session
                    .send_receipt_via_node(node, addr, conversation_id, receipt)
                    .await
                {
                    warn!("could not send receipt: {e}");
                }
            }
            FrameOutcome::MessageArrived(conversation_id)
        }
        Err(e) => {
            warn!("incoming frame rejected: {e}");
            FrameOutcome::Ignored
        }
    }
}

/// Record an authenticated legacy receipt's timestamp in the
/// seen book (clamped inside `SeenState`), persist, and let
/// `refresh_messages` render ticks + seen time from it.
fn record_seen_receipt(state: &AppState, receipt: &Receipt) {
    let Some(status) = SeenStatus::from_delivery_status(receipt.status) else {
        return;
    };
    let sent_millis = state
        .store
        .get_message(&receipt.message_id.to_string())
        .ok()
        .flatten()
        .map_or(0, |record| record.sent_millis);
    let changed = state.seen_book.lock().is_ok_and(|mut book| {
        book.apply(
            &receipt.message_id.to_string(),
            sent_millis,
            &receipt.peer_id,
            status,
            receipt.created_millis,
            now_millis(),
        )
    });
    if changed {
        save_seen_book(state);
    }
}

/// Record a seen-event frame (viewed/played/read/delivered)
/// after the caller checked the peer matches the authenticated
/// envelope sender. Implausible kind/status pairs and events
/// for messages we did not send are dropped.
fn record_seen_event(state: &AppState, peer: &str, event: &SeenEventFrame) {
    if event.peer_id != peer || !event.is_plausible() {
        return;
    }
    let Some(record) = state
        .store
        .get_message(&event.message_id.to_string())
        .ok()
        .flatten()
    else {
        return;
    };
    if record.sender_id != state.local_peer_id
        || record.conversation_id != event.conversation_id.to_string()
        || record.kind != event.message_kind
    {
        return;
    }
    let changed = state.seen_book.lock().is_ok_and(|mut book| {
        book.apply(
            &event.message_id.to_string(),
            record.sent_millis,
            peer,
            event.status,
            event.created_millis,
            now_millis(),
        )
    });
    if changed {
        save_seen_book(state);
    }
}

/// Dispatch a custom frame by kind (live location, …).
/// Every path repaints precisely what it changed (or
/// nothing), so the outcome is always `Handled`; an unknown
/// kind is ignored, never an error.
fn handle_custom_frame(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    peer: &str,
    custom: &aether_messaging::envelope::CustomFrame,
) -> FrameOutcome {
    if view_once_app::handle_frame(state, weak, peer, custom) {
        return FrameOutcome::Handled;
    }
    if let Ok(Some(frame)) =
        aether_messaging::disappearing::DisappearingTimerFrame::from_custom_frame(custom)
    {
        // Signal behaviour: the peer's timer change applies
        // here too, so both sides' new messages expire alike.
        match frame.apply(&state.store) {
            Ok(()) => refresh_messages_full_from_event_loop(state, weak),
            Err(e) => warn!("disappearing timer frame from {peer} rejected: {e}"),
        }
        return FrameOutcome::Handled;
    }
    if contact_presence::handle_frame(state, weak, peer, custom) {
        return FrameOutcome::Handled;
    }
    if stories_app::handle_frame(state, weak, peer, custom) {
        return FrameOutcome::Handled;
    }
    if linked_devices_app::handle_frame(state, weak, peer, custom) {
        return FrameOutcome::Handled;
    }
    if let Some(outcome) = channel_app::handle_frame(&state.store, peer, custom) {
        info!("channel frame from {peer}: {outcome}");
        // Auto-joined (public/open or invited): distribute the
        // group key automatically, exactly like an approval.
        // Left: rotate the key so the leaver cannot read later
        // posts. Both dial peers, so they run off this thread.
        if outcome == "joined" || outcome == "left" {
            if let Ok(Some(frame)) =
                aether_messaging::channels_v2::ChannelFrame::from_custom_frame(custom)
            {
                if let Ok(channel_id) = Uuid::parse_str(&frame.channel_id) {
                    let state_for_work = state.clone();
                    let peer_owned = peer.to_string();
                    let joined = outcome == "joined";
                    std::thread::spawn(move || {
                        if joined {
                            let already_member =
                                state_for_work.session.group_members(channel_id).is_ok_and(
                                    |members| members.iter().any(|member| member == &peer_owned),
                                );
                            if already_member
                                || add_group_member(&state_for_work, channel_id, &peer_owned)
                                    .is_err()
                            {
                                distribute_group_key_best_effort(
                                    &state_for_work,
                                    channel_id,
                                    &peer_owned,
                                );
                            }
                            send_channel_decision(&state_for_work, channel_id, &peer_owned, true);
                        } else {
                            let _ = remove_group_member(&state_for_work, channel_id, &peer_owned);
                        }
                    });
                }
            }
        }
        // Pending count / subscriber list changed: repaint the
        // Groups page (this handler is off the UI thread).
        let weak_for_refresh = weak.clone();
        let state_for_refresh = state.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = weak_for_refresh.upgrade() {
                refresh_groups(&app, &state_for_refresh);
            }
        });
        return FrameOutcome::Handled;
    }
    if custom.kind == TYPING_ACTION_KIND {
        // Rich typing action (recording voice, sending photo…):
        // honoured only from the authenticated sender.
        if let Ok(Some(frame)) = TypingFrame::from_custom_frame(custom) {
            if frame.peer_id == peer {
                record_peer_typing_action(
                    state,
                    weak,
                    frame.conversation_id,
                    peer,
                    frame.action,
                    frame.active,
                );
            }
        }
        return FrameOutcome::Handled;
    }
    if custom.kind == SEEN_EVENT_KIND {
        if let Ok(Some(event)) = SeenEventFrame::from_custom_frame(custom) {
            record_seen_event(state, peer, &event);
            refresh_messages_from_event_loop(state, weak);
        }
        return FrameOutcome::Handled;
    }
    if custom.kind == aether_messaging::location::LIVE_LOCATION_FRAME_KIND {
        // A malformed frame is ignored, never an error.
        if let Ok(share) = aether_messaging::location::LiveLocationShare::from_frame_payload(
            &custom.kind,
            &custom.payload_json,
        ) {
            // Trust check: the frame arrived inside the
            // ratchet-encrypted envelope, so the sender is
            // authenticated. Still reject a share whose
            // peer_id does not match the frame sender, and
            // never log the coordinates.
            if share.peer_id != peer {
                return FrameOutcome::Handled;
            }
            if let Ok(mut tracker) = state.location_tracker.lock() {
                tracker.start(share);
            }
            let weak = weak.clone();
            let state_clone = state.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    refresh_messages(&app, &state_clone);
                }
            });
        }
        return FrameOutcome::Handled;
    }
    if custom.kind == "live_location_stop" {
        // `{"share_id":"<uuid>"}` — stop a share the peer ended,
        // so it stops rendering before its expiry.
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&custom.payload_json) {
            if let Some(share_id) = value.get("share_id").and_then(|id| id.as_str()) {
                if let Ok(share_id) = Uuid::parse_str(share_id) {
                    if let Ok(mut tracker) = state.location_tracker.lock() {
                        tracker.stop(share_id);
                    }
                    let weak = weak.clone();
                    let state_clone = state.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = weak.upgrade() {
                            refresh_messages(&app, &state_clone);
                        }
                    });
                }
            }
        }
        return FrameOutcome::Handled;
    }
    // Unknown kinds: ignore, never an error.
    FrameOutcome::Handled
}

/// How long a peer is shown as typing after its last
/// `typing: true` frame.
const TYPING_INDICATOR_TTL: std::time::Duration = std::time::Duration::from_secs(6);

/// Record a typing indicator from a peer: a `typing: true` frame
/// stores the peer (display name + arrival time) for the
/// conversation; a `typing: false` frame removes it. Only
/// the typing surfaces repaint; the indicator also clears on
/// its own if the peer
/// goes quiet without sending `typing: false` — a thread wakes
/// after the TTL and re-syncs, which drops the stale entry.
fn record_peer_typing(state: &Arc<AppState>, weak: &Weak<AppWindow>, typing: &TypingIndicator) {
    record_peer_typing_action(
        state,
        weak,
        typing.conversation_id,
        &typing.peer_id,
        TypingAction::Typing,
        typing.typing,
    );
}

/// Whether a typing frame changes anything on screen, given
/// the previously recorded entry. Repeat `typing: true` frames
/// (peers re-send every few seconds) with the same name and
/// action while the entry is still fresh repaint nothing; a
/// stopped frame for a conversation that was not typing is
/// likewise a no-op.
fn typing_frame_repaints(
    previous: Option<(&str, TypingAction, std::time::Duration)>,
    name: &str,
    action: TypingAction,
    active: bool,
) -> bool {
    match (active, previous) {
        (true, Some((prev_name, prev_action, elapsed))) => {
            elapsed > TYPING_INDICATOR_TTL || prev_name != name || prev_action != action
        }
        (true, None) => true,
        (false, Some(_)) => true,
        (false, None) => false,
    }
}

/// Patch only the typing flag of one chat-list row, in place.
/// A typing frame used to call `refresh_chats`, which rebuilt
/// the whole model and cascaded into stories, the node pill,
/// folders, pinned and contacts — far more repaint (and store
/// reads) than one preview line changing. A no-op when the row
/// is filtered out of the current list (the next full refresh
/// reads the recorded state) or already shows the right flag.
fn patch_chat_typing_row(app: &AppWindow, state: &AppState, conversation_id: Uuid) {
    let typing = state.peer_typing.lock().is_ok_and(|guard| {
        guard
            .get(&conversation_id)
            .is_some_and(|(_, _, when)| when.elapsed() <= TYPING_INDICATOR_TTL)
    });
    let model = app.get_chats();
    let id = conversation_id.to_string();
    for row in 0..model.row_count() {
        let Some(mut item) = model.row_data(row) else {
            continue;
        };
        if item.id.as_str() != id {
            continue;
        }
        if item.typing != typing {
            item.typing = typing;
            model.set_row_data(row, item);
        }
        return;
    }
}

/// Record a typing action (legacy boolean or rich
/// `typing_action` frame): an active frame stores the peer,
/// action and arrival time for the conversation; a stopped
/// frame removes it. Only the two typing surfaces repaint
/// (chat header line + that chat's list row, patched in
/// place) — never the whole chat list. One TTL thread per
/// typing session repaints both again on expiry so a peer who
/// vanishes mid-typing never leaves a stale "typing…"; repeat
/// frames extend the session without spawning more threads.
fn record_peer_typing_action(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    conversation_id: Uuid,
    peer_id: &str,
    action: TypingAction,
    active: bool,
) {
    let name = if active {
        display_name_for(state, peer_id)
    } else {
        String::new()
    };
    let (repaint, spawn_expiry) = {
        let Ok(mut guard) = state.peer_typing.lock() else {
            return;
        };
        let previous = guard
            .get(&conversation_id)
            .map(|(prev_name, prev_action, when)| {
                (prev_name.clone(), *prev_action, when.elapsed())
            });
        let repaint = typing_frame_repaints(
            previous.as_ref().map(|(prev_name, prev_action, elapsed)| {
                (prev_name.as_str(), *prev_action, *elapsed)
            }),
            &name,
            action,
            active,
        );
        // A fresh session (no entry, or the old one already
        // expired) needs its expiry thread; a live session's
        // thread already loops until the entry goes stale.
        let spawn_expiry = active
            && previous
                .as_ref()
                .is_none_or(|(_, _, elapsed)| *elapsed > TYPING_INDICATOR_TTL);
        if active {
            guard.insert(conversation_id, (name, action, std::time::Instant::now()));
        } else {
            guard.remove(&conversation_id);
        }
        (repaint, spawn_expiry)
    };
    if spawn_expiry {
        let weak = weak.clone();
        let state_clone = state.clone();
        std::thread::spawn(move || {
            loop {
                // Sleep until the recorded entry goes stale; repeat
                // frames move that moment, so recompute on wake and
                // wait out the remainder instead of repainting.
                let remaining = state_clone.peer_typing.lock().ok().and_then(|guard| {
                    guard
                        .get(&conversation_id)
                        .and_then(|(_, _, when)| TYPING_INDICATOR_TTL.checked_sub(when.elapsed()))
                });
                if let Some(remaining) = remaining.filter(|r| !r.is_zero()) {
                    std::thread::sleep(remaining);
                    continue;
                }
                let weak = weak.clone();
                let state_clone = state_clone.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak.upgrade() {
                        sync_typing_ui(&app, &state_clone);
                        patch_chat_typing_row(&app, &state_clone, conversation_id);
                    }
                });
                return;
            }
        });
    }
    if !repaint {
        return;
    }
    let weak = weak.clone();
    let state_clone = state.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            sync_typing_ui(&app, &state_clone);
            patch_chat_typing_row(&app, &state_clone, conversation_id);
        }
    });
}

/// Localised typing-action verb phrase ("is typing…" /
/// "লিখছেন…", "is recording voice…" / "ভয়েস রেকর্ড করছেন…").
fn typing_action_text(state: &AppState, name: &str, action: TypingAction) -> String {
    let (en, bn) = match action {
        TypingAction::Typing => ("is typing…", "লিখছেন…"),
        TypingAction::RecordingVoice => ("is recording voice…", "ভয়েস রেকর্ড করছেন…"),
        TypingAction::RecordingVideoNote => ("is recording video…", "ভিডিও রেকর্ড করছেন…"),
        TypingAction::SendingPhoto => ("is sending a photo…", "ছবি পাঠাচ্ছেন…"),
        TypingAction::SendingVideo => ("is sending a video…", "ভিডিও পাঠাচ্ছেন…"),
        TypingAction::SendingFile => ("is sending a file…", "ফাইল পাঠাচ্ছেন…"),
        TypingAction::ChoosingSticker => ("is choosing a sticker…", "স্টিকার বাছছেন…"),
    };
    format!("{name} {}", tr(state, en, bn))
}

/// Sync the "X is typing…" line under the chat header with the
/// recorded peer typing state: shown only for the open
/// conversation, only while typing indicators are enabled, and
/// only while the indicator is fresh (a stale one is dropped
/// here, so a peer that vanished mid-typing stops showing).
fn sync_typing_ui(app: &AppWindow, state: &AppState) {
    let text = (|| -> Option<String> {
        if !state
            .store
            .settings()
            .is_ok_and(|settings| settings.typing_indicators)
        {
            return None;
        }
        let conversation_id = state
            .current_conversation
            .lock()
            .ok()
            .and_then(|guard| *guard)?;
        let mut guard = state.peer_typing.lock().ok()?;
        let (name, action, when) = guard.get(&conversation_id)?.clone();
        if when.elapsed() > TYPING_INDICATOR_TTL {
            guard.remove(&conversation_id);
            return None;
        }
        Some(typing_action_text(state, &name, action))
    })()
    .unwrap_or_default();
    let text = localise_ui(text);
    // Change-only push: repeat typing frames and expiry wakes
    // for other conversations must not repaint the header.
    if app.get_typing_text().as_str() != text {
        app.set_typing_text(SharedString::from(text));
    }
}

/// Send our typing state to the peer of the open direct chat,
/// best-effort and throttled: repeat `typing: true` frames go out
/// at most once every 5 s while the user keeps typing; a change
/// (start / stop) always goes out at once. Does nothing when
/// typing indicators are off, when no direct chat is open, or
/// when the peer has no known address — the indicator is purely
/// informational, so a failure is only logged, never shown as an
/// error.
fn send_typing(state: &AppState, typing: bool) {
    if !state
        .store
        .settings()
        .is_ok_and(|settings| settings.typing_indicators)
    {
        return;
    }
    let Some(conversation_id) = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
    else {
        return;
    };
    let Ok(peer_id) = state.session.peer_of_conversation(conversation_id) else {
        return;
    };
    let Some(addr) = state.peer_addr(&peer_id) else {
        return;
    };
    let now = std::time::Instant::now();
    if let Ok(mut guard) = state.typing_sent.lock() {
        if let Some((sent_conv, sent_typing, sent_at)) = *guard {
            if sent_conv == conversation_id
                && sent_typing == typing
                && sent_at.elapsed() < Duration::from_secs(5)
            {
                return;
            }
        }
        *guard = Some((conversation_id, typing, now));
    }
    if state
        .node_tx
        .try_send(NodeRequest::SendTyping {
            addr,
            conversation_id,
            typing,
        })
        .is_err()
    {
        warn!("typing indicator could not be queued for sending");
    }
}

/// Handle one incoming media chunk frame. Chunks that arrive
/// before their header are buffered; finalization waits for both.
fn handle_chunk_frame(state: &AppState, peer: &iroh::EndpointId, chunk: Chunk) -> bool {
    let transfer_id = chunk.transfer_id;
    let total = chunk.total;
    let (done_bytes, total_bytes) = {
        let Ok(mut guard) = state.reassemblers.lock() else {
            return false;
        };
        let (reassembler, header) = guard
            .entry(transfer_id)
            .or_insert_with(|| (Reassembler::new(transfer_id, total), None));
        if reassembler.accept(chunk).is_err() {
            return false;
        }
        let done = reassembler.received_bytes();
        let total_bytes = header.as_ref().map_or_else(
            || u64::from(total) * FILE_CHUNK_BYTES as u64,
            |header| header.size_bytes,
        );
        (done, total_bytes)
    };
    // Download progress for the in-progress row: the message id
    // is the transfer id (see `ensure_download_placeholder`), so
    // `refresh_messages` can attach this to its row. The UI
    // refresh is throttled to once per 500 ms per transfer.
    let now = now_millis();
    let mut should_refresh = false;
    if let Ok(mut guard) = state.downloads.lock() {
        let entry =
            guard
                .entry(transfer_id)
                .or_insert((transfer_id.to_string(), 0, total_bytes, 0));
        entry.1 = done_bytes;
        entry.2 = total_bytes;
        if now.saturating_sub(entry.3) >= 500 {
            entry.3 = now;
            should_refresh = true;
        }
    }
    if try_finalize_transfer(state, peer, transfer_id) {
        return true;
    }
    should_refresh
}

/// Create the in-progress message row for an incoming file as
/// soon as its header arrives, so the download progress bar has a
/// row to attach to (the message id is the transfer id, which is
/// what `handle_chunk_frame` records progress under). The row is
/// updated in place by `try_finalize_transfer`; a transfer that
/// never completes leaves a queued row behind, which is what
/// "download in progress" looks like in every messenger.
fn ensure_download_placeholder(state: &AppState, peer: &iroh::EndpointId, header: &FileHeader) {
    let Ok(conversation_id) = Uuid::parse_str(&header.conversation_id) else {
        return;
    };
    ensure_conversation(state, &header.conversation_id, &peer.to_string());
    let id = header.transfer_id.to_string();
    if state.store.get_message(&id).ok().flatten().is_some() {
        return;
    }
    let record = MessageRecord {
        id,
        conversation_id: conversation_id.to_string(),
        sender_id: peer.to_string(),
        kind: header.media_kind.clone(),
        body: header.file_name.clone(),
        reply_to: None,
        media_id: None,
        sent_millis: now_millis(),
        status: "queued".to_string(),
        edited_millis: None,
        forwarded_from: None,
        expires_at_millis: header.expires_at_millis,
    };
    if state.store.put_message(&record).is_err() {
        return;
    }
    if header.view_once {
        view_once_app::register_incoming(
            state,
            &record.id,
            &header.conversation_id,
            &peer.to_string(),
            None,
        );
    }
    touch_conversation(state, conversation_id);
}

/// Finalize an incoming transfer when all chunks and the header
/// have arrived: verify the hash, save the file, persist the media
/// and message records. Returns `true` when the UI should refresh.
#[allow(clippy::too_many_lines)] // UI refresh/transfer state machine; splitting hurts locality
fn try_finalize_transfer(state: &AppState, peer: &iroh::EndpointId, transfer_id: Uuid) -> bool {
    let (bytes, header) = {
        let Ok(mut guard) = state.reassemblers.lock() else {
            return false;
        };
        let Some((reassembler, header)) = guard.get_mut(&transfer_id) else {
            return false;
        };
        if !reassembler.is_complete() {
            return false;
        }
        let Some(header) = header.clone() else {
            // All chunks are in but the header has not arrived yet.
            return false;
        };
        let Ok(bytes) = reassembler.reassemble() else {
            guard.remove(&transfer_id);
            return false;
        };
        guard.remove(&transfer_id);
        (bytes, header)
    };
    if let Ok(mut downloads) = state.downloads.lock() {
        downloads.remove(&transfer_id);
    }
    if aether_crypto::blake3_hex(&bytes) != header.blake3_hex {
        warn!("file transfer {} failed hash check", header.transfer_id);
        return false;
    }
    let Ok(conversation_id) = Uuid::parse_str(&header.conversation_id) else {
        return false;
    };
    ensure_conversation(state, &header.conversation_id, &peer.to_string());
    let downloads = state.data_dir.join("downloads");
    if std::fs::create_dir_all(&downloads).is_err() {
        return false;
    }
    // Security (audit C1): header.file_name is peer-controlled text.
    // Never join it raw — "../store-key.bin" or an absolute path
    // would escape downloads/ and overwrite identity/store files.
    // Keep only the final component, reject dotfiles, and write
    // with create_new so an existing file is never truncated.
    let Some(safe_name) = std::path::Path::new(&header.file_name)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty() && !n.starts_with('.'))
    else {
        warn!(
            "file transfer {} rejected: unsafe file name",
            header.transfer_id
        );
        return false;
    };
    if header.size_bytes != bytes.len() as u64 {
        warn!(
            "file transfer {} rejected: size mismatch",
            header.transfer_id
        );
        return false;
    }
    let local_path = downloads.join(&safe_name);
    if local_path.parent() != Some(downloads.as_path()) {
        return false;
    }
    {
        use std::io::Write as _;
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&local_path)
            .and_then(|mut f| f.write_all(&bytes));
        if written.is_err() {
            return false;
        }
    }
    let media_id = Uuid::now_v7().to_string();
    if state
        .store
        .put_media(&MediaRecord {
            id: media_id.clone(),
            kind: header.media_kind.clone(),
            file_name: Some(header.file_name.clone()),
            mime_type: None,
            size_bytes: header.size_bytes,
            blake3_hex: header.blake3_hex.clone(),
            local_path: Some(local_path.to_string_lossy().into_owned()),
        })
        .is_err()
    {
        return false;
    }
    // Update the in-progress row created by
    // `ensure_download_placeholder` (same id as the transfer), or
    // create the message when the header arrived after the chunks
    // and no placeholder exists.
    let placeholder_id = header.transfer_id.to_string();
    let mut record = state
        .store
        .get_message(&placeholder_id)
        .ok()
        .flatten()
        .unwrap_or_else(|| MessageRecord {
            id: Uuid::now_v7().to_string(),
            conversation_id: conversation_id.to_string(),
            sender_id: peer.to_string(),
            kind: header.media_kind.clone(),
            body: header.file_name.clone(),
            reply_to: None,
            media_id: None,
            sent_millis: now_millis(),
            status: "delivered".to_string(),
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: header.expires_at_millis,
        });
    record.expires_at_millis = header.expires_at_millis;
    record.media_id = Some(media_id.clone());
    if header.view_once {
        view_once_app::register_incoming(
            state,
            &record.id,
            &header.conversation_id,
            &peer.to_string(),
            Some(media_id),
        );
    }
    record.status = "delivered".to_string();
    if state.store.put_message(&record).is_err() {
        return false;
    }
    bump_unread(state, conversation_id);
    touch_conversation(state, conversation_id);
    unarchive_on_message(state, conversation_id);
    info!("received file {} from {}", header.file_name, peer);
    true
}

/// The node task: owns the P2P node, polls for incoming frames and
/// serves send requests from the UI. The poll loop uses a short
/// timeout so send requests are served promptly without borrowing
/// the node twice at once.
/// Flush the offline queue when due (at most once per
/// `min_interval_millis`). Returns `true` when at least one queued
/// message was sent.
/// Whether a retry flush of pending reaction / group deliveries
/// is due (at most once per [`RETRY_FLUSH_INTERVAL_MILLIS`]).
/// The timestamp is claimed here, so two consecutive loop
/// iterations cannot both run the flush.
fn retry_flush_due(state: &Arc<AppState>) -> bool {
    let now = now_millis();
    let last = state
        .last_retry_flush_millis
        .lock()
        .ok()
        .map_or(0, |guard| *guard);
    if now.saturating_sub(last) < RETRY_FLUSH_INTERVAL_MILLIS {
        return false;
    }
    if let Ok(mut guard) = state.last_retry_flush_millis.lock() {
        *guard = now;
    }
    true
}

async fn flush_if_due(state: &Arc<AppState>, node: &Node, min_interval_millis: u64) -> bool {
    let now = now_millis();
    let last = state
        .last_queue_flush_millis
        .lock()
        .ok()
        .map_or(0, |guard| *guard);
    if now.saturating_sub(last) < min_interval_millis {
        return false;
    }
    if let Ok(mut guard) = state.last_queue_flush_millis.lock() {
        *guard = now;
    }
    flush_queued_messages(state, node).await > 0
}

/// Whether a scheduled-message flush is due (at most once per 5 s).
/// The timestamp is claimed here, so two consecutive loop
/// iterations cannot both run the flush.
fn scheduled_flush_due(state: &Arc<AppState>) -> bool {
    let now = now_millis();
    let last = state
        .last_scheduled_flush_millis
        .lock()
        .ok()
        .map_or(0, |guard| *guard);
    if now.saturating_sub(last) < 5_000 {
        return false;
    }
    if let Ok(mut guard) = state.last_scheduled_flush_millis.lock() {
        *guard = now;
    }
    true
}

/// Send one due scheduled message through the live session.
/// Text goes through the ratchet (1:1) or the group key
/// (groups); media kinds re-send their stored bytes through the
/// media path. The caller deletes the row on success and marks
/// it failed on error — a failure never loses the row.
/// The disappearing timer of the conversation is applied at send
/// time, so a message scheduled before the timer was set still
/// expires correctly.
async fn send_scheduled_record(
    state: &Arc<AppState>,
    node: &Node,
    record: &ScheduledMessageRecord,
) -> anyhow::Result<()> {
    let Ok(conversation_id) = Uuid::parse_str(&record.conversation_id) else {
        anyhow::bail!("scheduled message has an invalid conversation id");
    };
    let timer = aether_messaging::disappearing::timer_for(&state.store, &record.conversation_id)
        .ok()
        .flatten();
    let expires_at =
        timer.and_then(|secs| aether_messaging::disappearing::expiry_for(now_millis(), Some(secs)));
    match record.kind.as_str() {
        "text" => {
            if is_group_conversation(state, conversation_id) {
                return send_group_text_message(state, conversation_id, &record.body);
            }
            let peer_id = state
                .session
                .peer_of_conversation(conversation_id)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let Some(addr) = state.peer_addr(&peer_id) else {
                anyhow::bail!("peer is not reachable right now");
            };
            state
                .session
                .send_via_node_with_expiry(node, addr, conversation_id, &record.body, expires_at)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))
        }
        "image" | "video" | "voice" | "video_note" | "file" | "gif" | "sticker" => {
            let Some(media_id) = &record.media_id else {
                anyhow::bail!("scheduled {} has no media", record.kind);
            };
            let Some(media) = state.store.get_media(media_id).ok().flatten() else {
                anyhow::bail!("scheduled media is gone from the store");
            };
            let Some(path) = &media.local_path else {
                anyhow::bail!("scheduled media has no local file");
            };
            let bytes = std::fs::read(path)?;
            let file_name = media
                .file_name
                .clone()
                .unwrap_or_else(|| record.body.clone());
            send_media_bytes_to(
                state,
                conversation_id,
                &file_name,
                &bytes,
                &record.kind,
                Some(path.clone()),
            )
        }
        kind => anyhow::bail!("unknown scheduled message kind {kind}"),
    }
}

/// Send due scheduled messages (at most once per 5 s). Returns
/// how many were sent. Failed rows are kept, marked `failed`
/// with the error, for the user to retry or discard.
async fn send_scheduled_if_due(state: &Arc<AppState>, node: &Node) -> usize {
    if !scheduled_flush_due(state) {
        return 0;
    }
    let Ok(due) = aether_messaging::schedule::due_scheduled(&state.store, now_millis()) else {
        return 0;
    };
    let mut sent = 0;
    for record in due {
        match send_scheduled_record(state, node, &record).await {
            Ok(()) => {
                let _ = state.store.remove_scheduled_message(&record.id);
                sent += 1;
            }
            Err(e) => {
                let mut failed = record.clone();
                failed.status = "failed".to_string();
                failed.last_error = Some(e.to_string());
                let _ = state.store.put_scheduled_message(&failed);
            }
        }
    }
    if sent > 0 {
        info!("sent {sent} scheduled message(s)");
    }
    sent
}

/// Whether a disappearing-message sweep is due (at most once per
/// 5 s). The timestamp is claimed here, so two consecutive loop
/// iterations cannot both run the sweep.
fn disappearing_sweep_due(state: &Arc<AppState>) -> bool {
    let now = now_millis();
    let last = state
        .last_disappearing_sweep_millis
        .lock()
        .ok()
        .map_or(0, |guard| *guard);
    if now.saturating_sub(last) < 5_000 {
        return false;
    }
    if let Ok(mut guard) = state.last_disappearing_sweep_millis.lock() {
        *guard = now;
    }
    true
}

/// Delete expired disappearing messages (now that the store can
/// delete them) and drop expired live-location shares. Returns
/// `true` when anything changed, so the UI refreshes.
fn sweep_disappearing_if_due(state: &Arc<AppState>) -> bool {
    if !disappearing_sweep_due(state) {
        return false;
    }
    let now = now_millis();
    let mut changed = false;
    // Read media paths first: the sweep deletes rows, and an
    // expired media file under our data directory must go too
    // (a sender's original photo elsewhere is never touched).
    let expired_ids =
        aether_messaging::disappearing::expired_message_ids(&state.store, now).unwrap_or_default();
    let media_paths: Vec<String> = expired_ids
        .iter()
        .filter_map(|id| state.store.get_message(id).ok().flatten())
        .filter_map(|record| record.media_id)
        .filter_map(|media_id| state.store.get_media(&media_id).ok().flatten())
        .filter_map(|media| media.local_path)
        .collect();
    if let Ok(expired) = aether_messaging::disappearing::sweep_expired(&state.store, now) {
        if !expired.is_empty() {
            changed = true;
            for path in &media_paths {
                view_once_app::remove_under_data_dir(state, path);
            }
        }
    }
    if let Ok(mut tracker) = state.location_tracker.lock() {
        if !tracker.cleanup_expired(now).is_empty() {
            changed = true;
        }
    }
    changed
}

/// Re-evaluate the battery node policy (at most once a
/// minute) from fresh platform facts and apply it: DHT
/// republish cadence now, heartbeat/LAN cadence via the stored
/// schedule, peer-helping via the relay consent gate. Returns
/// the schedule in force.
fn refresh_battery_node_schedule(state: &Arc<AppState>, node: &Node) -> battery_node::NodeSchedule {
    let now = now_millis();
    let last = state
        .last_battery_check_millis
        .lock()
        .ok()
        .map_or(0, |guard| *guard);
    if last != 0 && now.saturating_sub(last) < 60_000 {
        let schedule = state
            .node_schedule
            .lock()
            .map_or_else(|_| battery_node::NodeSchedule::default(), |g| g.clone());
        // Keep the dial gate in step even on the cached path
        // (the node may be newer than the last evaluation).
        node.set_max_concurrent_dials(usize::from(schedule.max_concurrent_dials));
        return schedule;
    }
    if let Ok(mut guard) = state.last_battery_check_millis.lock() {
        *guard = now;
    }
    let facts = crate::android::call_platform_facts();
    let context = battery_node::NodePowerContext {
        battery_percent: facts.battery_percent,
        charging: facts.charging,
        power_saver: facts.power_saver,
        network: match facts.network_kind_code {
            1 => battery_node::NodeNetwork::Wifi,
            2 => battery_node::NodeNetwork::Cellular,
            3 => battery_node::NodeNetwork::Ethernet,
            4 => battery_node::NodeNetwork::Offline,
            _ => battery_node::NodeNetwork::Unknown,
        },
        metered: facts.metered,
        foreground: crate::android::app_in_foreground(),
        active_call: state.call.lock().is_ok_and(|guard| guard.is_some()),
        pending_outbound: state.session.queued_count() > 0,
    };
    let schedule = battery_node::schedule_for(&context);
    if let Some(dht) = node.dht_discovery() {
        dht.set_republish_interval(schedule.announce_interval);
    }
    // Enforce the dial cap in the transport: every outbound
    // dial funnels through the node's gate.
    node.set_max_concurrent_dials(usize::from(schedule.max_concurrent_dials));
    let changed = state
        .node_schedule
        .lock()
        .map(|mut guard| {
            let changed = guard.mode != schedule.mode;
            *guard = schedule.clone();
            changed
        })
        .unwrap_or(false);
    if changed {
        info!(
            "battery node mode {} (announce {:?}, heartbeat {:?}, may_help {})",
            schedule.mode.label(),
            schedule.announce_interval,
            schedule.heartbeat_interval,
            schedule.may_help_peers
        );
        // Peer-helping gate follows the mode at once, not at
        // the next consent/settings change.
        let _ = relay_forward_app::apply_consent(state);
    }
    schedule
}

/// Poll call and queue state from the node task. Returns
/// `(call UI changed, messages changed)`.
async fn poll_call_and_mdns(state: &Arc<AppState>, node: &Node) -> (bool, bool) {
    group_call_app::poll_group_legs(state);
    let mut call_changed = false;
    let mut messages_changed = false;
    // ICE reached Connected: mark the call connected (once).
    if state.call_connected.load(Ordering::SeqCst) {
        state.call_connected.store(false, Ordering::SeqCst);
        if let Ok(mut guard) = state.call.lock() {
            if let Some(call) = guard.as_mut() {
                if call.mark_connected().is_ok() {
                    info!("call with {} connected", call.peer_id);
                    calls_app::note_connected(state, &call.peer_id.clone());
                    // The duration clock starts here — ICE
                    // Connected, not when dialing started.
                    if let Ok(mut connected_at) = state.call_connected_at.lock() {
                        *connected_at = Some(std::time::Instant::now());
                    }
                    call_changed = true;
                }
            }
        }
    }
    // Incoming ring auto-expire: a pending 1:1 offer or
    // group invite nobody answered within the ring timeout
    // becomes a missed call — ringtone stopped, history
    // recorded, caller / host told — instead of an accept
    // panel waiting forever after the ringtone cap.
    if let Some(offer) = expire_pending_call_offer(state) {
        send_signaling_async(state, &offer.addr, &CallSignaling::Hangup).await;
        call_changed = true;
    }
    if group_call_app::expire_group_invite(state) {
        call_changed = true;
    }
    // Safety net: an incoming-call ringtone past its cap
    // stops itself even if the offer state was already
    // cleared by another path.
    state.push.ringtone().stop_if_expired();
    // A call ringing/connecting past the timeout has failed: end
    // it instead of showing "Ringing" forever.
    let mut expired_peer: Option<String> = None;
    if let Ok(mut guard) = state.call.lock() {
        if let Some(call) = guard.as_mut() {
            if call.is_ring_expired() && call.fail() {
                expired_peer = Some(call.peer_id.clone());
                call_changed = true;
            }
        }
    }
    if let Some(peer_id) = expired_peer {
        if let Some(addr) = state.peer_addr(&peer_id) {
            send_signaling_async(state, &addr, &CallSignaling::Hangup).await;
        }
        end_call_cleanup(state);
        calls_app::finish_peer(
            state,
            &peer_id,
            aether_messaging::call_history::CallEndReason::Timeout,
        );
        warn!("call with {peer_id} failed: no answer within the ring timeout");
    }
    // Battery policy first: it sets this tick's cadences.
    let schedule = refresh_battery_node_schedule(state, node);
    rendezvous_app::tick(state, node, schedule.announce_interval).await;
    // Presence heartbeat at the battery-policy cadence
    // (state changes still send immediately).
    contact_presence::send_presence_heartbeats_with_interval(
        state,
        aether_messaging::presence::PresenceState::Online,
        u64::try_from(schedule.heartbeat_interval.as_millis()).unwrap_or(45_000),
    );
    // mDNS re-registration (throttled inside).
    reregister_mdns_if_needed(state, node);
    // Offline-queue flush, at most once every 15 s.
    if flush_if_due(state, node, 15_000).await {
        messages_changed = true;
    }
    (call_changed, messages_changed)
}

// The node task is one event loop: node requests, mDNS browse,
// incoming frames, and call/mDNS/queue polling. Splitting it
// would scatter the loop's shared state across helpers.
#[allow(clippy::too_many_lines)]
async fn node_task(
    state: Arc<AppState>,
    mut node: Node,
    mut rx: tokio::sync::mpsc::Receiver<NodeRequest>,
    weak: Weak<AppWindow>,
    mut mdns_rx: Option<tokio::sync::mpsc::Receiver<PeerInfo>>,
) {
    // Last voice-timer text pushed to the UI, so the timer updates
    // once a second instead of every loop tick.
    let mut voice_timer_shown = String::new();
    let mut video_note_timer_shown = String::new();
    // The DHT handle, for global endpoint-id search from the UI:
    // cloned once here because the node moves into this task.
    if let Some(dht) = node.dht_discovery() {
        if let Ok(mut guard) = state.dht.lock() {
            *guard = Some(dht.clone());
        }
    }
    // Last call-duration text pushed to the UI (same once-a-second
    // push pattern as the voice timer).
    let mut call_duration_shown = String::new();
    // Last presence-expiry re-patch (millis): presence TTLs
    // expire silently, so rows are re-patched change-only on
    // a slow cadence instead of relying on incidental full
    // refreshes to clear a stale "online".
    let mut last_presence_patch_millis = 0u64;
    // Last call-video preview refresh (millis): the preview
    // images refresh at most twice a second (see below).
    let mut last_call_preview_millis = 0u64;
    // Generation of the remote video frame last painted: when a
    // new remote frame arrives the preview refreshes at once
    // instead of waiting for the 500 ms poll (see below).
    let mut last_remote_video_seq = 0u64;
    // A request the `select!` wait below woke for, handled at
    // the top of the next iteration before housekeeping.
    let mut pending_request: Option<NodeRequest> = None;
    // Set false when the request channel closes, so the
    // `select!` branch is disabled instead of spinning on
    // an immediately-ready `None`.
    let mut rx_open = true;
    let mut mdns_open = mdns_rx.is_some();
    loop {
        // Drain pending send requests first.
        while let Some(request) = pending_request.take().or_else(|| rx.try_recv().ok()) {
            match request {
                NodeRequest::Send {
                    addr,
                    payload,
                    done,
                } => {
                    let ok = node.send_to(addr, &payload).await.is_ok();
                    let _ = done.send(ok);
                }
                NodeRequest::SendText {
                    addr,
                    conversation_id,
                    text,
                    expires_at_millis,
                    done,
                } => {
                    let outcome = state
                        .session
                        .send_via_node_with_expiry(
                            &node,
                            addr,
                            conversation_id,
                            &text,
                            expires_at_millis,
                        )
                        .await
                        .map_err(|e| e.to_string())
                        .err();
                    let _ = done.send(outcome);
                }
                NodeRequest::SendHandshake { addr, frame } => {
                    // The handshake frame goes out over the node
                    // with an 8-second dial timeout. On a timeout
                    // or transport error the pending handshake
                    // stays in the session, the in-flight marker
                    // is cleared, and the next send retries with
                    // a fresh Initiate instead of hanging the UI.
                    let peer_id = addr.id.to_string();
                    let sent = tokio::time::timeout(
                        std::time::Duration::from_secs(8),
                        state.session.send_handshake_via_node(&node, addr, &frame),
                    )
                    .await
                    .is_ok_and(|result| result.is_ok());
                    if sent {
                        info!("handshake frame sent to {peer_id}");
                    } else {
                        warn!(
                            "handshake frame to {peer_id} timed out or failed; retry on next send"
                        );
                        state.clear_handshake_inflight(&peer_id);
                    }
                }
                NodeRequest::SendReaction {
                    addr,
                    conversation_id,
                    message_id,
                    emoji,
                    added,
                } => {
                    // The pending row was queued by
                    // `toggle_reaction` before this request was
                    // sent: success clears it, failure reschedules
                    // it with backoff (see
                    // `note_reaction_send_failed`) instead of
                    // leaving the reaction local-only.
                    match state
                        .session
                        .send_reaction_via_node(
                            &node,
                            addr.clone(),
                            conversation_id,
                            message_id,
                            &emoji,
                            added,
                        )
                        .await
                    {
                        Ok(()) => {
                            let _ = state
                                .store
                                .remove_pending_reaction(&message_id.to_string(), &emoji);
                        }
                        Err(e) => {
                            warn!("reaction to {message_id} could not be sent: {e}");
                            note_reaction_send_failed(
                                &state,
                                conversation_id,
                                message_id,
                                &addr.id.to_string(),
                                &emoji,
                                added,
                                &e.to_string(),
                            );
                        }
                    }
                }
                NodeRequest::SendTyping {
                    addr,
                    conversation_id,
                    typing,
                } => {
                    let indicator = TypingIndicator {
                        conversation_id,
                        peer_id: state.local_peer_id.clone(),
                        typing,
                    };
                    if let Err(e) = state
                        .session
                        .send_typing_via_node(&node, addr, indicator)
                        .await
                    {
                        warn!("typing indicator could not be sent: {e}");
                    }
                }
                NodeRequest::SendCustom {
                    addr,
                    conversation_id,
                    frame,
                } => {
                    if let Err(e) = state
                        .session
                        .send_custom_frame_via_node(&node, addr, conversation_id, frame)
                        .await
                    {
                        warn!("custom frame could not be sent: {e}");
                    }
                }
                NodeRequest::LookupPeer { peer_id, done } => {
                    // A DHT lookup can take seconds on a cold
                    // start; it runs here, in the node task, so
                    // the caller only waits on the oneshot. Other
                    // sends queue behind it — this is a rare,
                    // user-initiated lookup (add / dial / call by
                    // ID), not a per-message path. The answer is
                    // `None` when DHT is off for this node, when
                    // the DHT cannot be reached, or when the id
                    // has no record — never a fake address.
                    // One lookup also reads the push + relay
                    // capability segments of the signed record:
                    // a volunteering peer becomes a relay
                    // candidate for later outbox failures.
                    let info_found = node
                        .find_peer_relay_info_with_timeout(peer_id, DHT_APP_LOOKUP_TIMEOUT)
                        .await;
                    let found = info_found.as_ref().map(|(addr, _, _)| addr.clone());
                    if let Some((addr, push_endpoint, capability)) = info_found {
                        if let Some(endpoint) = push_endpoint {
                            crate::push::note_peer_push_endpoint(
                                &state,
                                &peer_id.to_string(),
                                &endpoint,
                            );
                        }
                        if let Some(capability) = capability {
                            relay_forward_app::note_candidate(
                                &state,
                                aether_p2p::RelayCandidate {
                                    capability,
                                    addr,
                                    trusted_contact: state
                                        .store
                                        .get_contact(&peer_id.to_string())
                                        .ok()
                                        .flatten()
                                        .is_some(),
                                    rtt_ms: None,
                                },
                            );
                        }
                    }
                    if found.is_some() {
                        info!("DHT lookup found {peer_id}");
                    }
                    let _ = done.send(found);
                }
                NodeRequest::WakeFetch { peer_id } => {
                    // A distributor woke us: the peer has queued
                    // mail for us. Resolve them — learning their
                    // push endpoint from the DHT record when
                    // present — send our public identity (the
                    // peer handles that frame by flushing its
                    // queue to us), then flush our own queued
                    // mail to them. A failed resolve falls back
                    // to the known address (LAN / invite), if
                    // any; an unresolvable peer is logged and
                    // the ping dropped.
                    let found = match peer_id.parse::<iroh::EndpointId>() {
                        Ok(id) => {
                            node.find_peer_info_with_timeout(id, DHT_APP_LOOKUP_TIMEOUT)
                                .await
                        }
                        Err(_) => None,
                    };
                    let addr = match found {
                        Some((addr, push_endpoint)) => {
                            if let Some(endpoint) = push_endpoint {
                                crate::push::note_peer_push_endpoint(&state, &peer_id, &endpoint);
                            }
                            Some(addr)
                        }
                        None => state.peer_addr(&peer_id),
                    };
                    match addr {
                        Some(addr) => match identity_exchange_bytes(&state) {
                            Ok(bytes) => {
                                if node.send_to(addr, &bytes).await.is_err() {
                                    warn!("wake fetch to {peer_id}: identity send failed");
                                } else {
                                    let sent = flush_queued_messages(&state, &node).await;
                                    if sent > 0 {
                                        info!(
                                            "wake fetch to {peer_id}: flushed {sent} queued message(s)"
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                warn!("wake fetch to {peer_id}: no identity bytes: {e}");
                            }
                        },
                        None => {
                            warn!("wake fetch: peer {peer_id} not resolvable; ignoring the ping");
                        }
                    }
                }
                NodeRequest::PublishPush { endpoint } => {
                    // Publish (or clear) our push endpoint in
                    // the signed DHT record; see
                    // [`Node::publish_push_endpoint`].
                    node.publish_push_endpoint(endpoint.as_ref());
                }
            }
        }
        // Poll the call and mDNS state (cheap checks, throttled
        // inside): ICE-connected -> mark the call connected,
        // ringing past the timeout -> fail it, node addresses
        // changed -> re-register mDNS, queued messages -> flush.
        // Any change refreshes the UI.
        let (call_changed, mut messages_changed) = poll_call_and_mdns(&state, &node).await;
        // Retry due pending reaction deliveries and pending
        // per-member group deliveries (throttled to once per
        // `RETRY_FLUSH_INTERVAL_MILLIS`): a delivery or a
        // permanent failure refreshes the message list, so a
        // newly failed reaction shows its "not delivered"
        // marker (see `refresh_messages`).
        if retry_flush_due(&state)
            && (flush_pending_reactions(&state, &node).await
                | flush_pending_group_deliveries(&state, &node).await)
        {
            messages_changed = true;
        }
        // Scheduled messages whose send time arrived go out here
        // (throttled to once per 5 s inside), and expired
        // disappearing messages are deleted on the same cadence.
        if send_scheduled_if_due(&state, &node).await > 0 {
            messages_changed = true;
        }
        if sweep_disappearing_if_due(&state) {
            messages_changed = true;
        }
        // Relay/custody housekeeping (throttled inside):
        // capability publish, presence refresh, expiry.
        relay_forward_app::tick(&state, &node).await;
        // DHT status can change after a lookup (starting ->
        // working / unavailable): push the new text to Settings
        // when it does, so the page never shows a stale status.
        if let Some(dht_text) = state.refresh_dht_status(&node) {
            let weak = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    app.set_dht_status(SharedString::from(localise_ui(dht_text)));
                }
            });
        }
        // Same for the mDNS status: interfaces come and go, and
        // the daemon snapshot (throttled inside) is the only
        // honest source — push it when it changes.
        if let Some(mdns_text) = state.refresh_mdns_status() {
            let weak = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    app.set_mdns_status(SharedString::from(localise_ui(mdns_text)));
                }
            });
        }
        // Same for the prekey status (throttled + change-only
        // inside): publish/pool changes reach Settings without
        // reopening the page.
        if let Some((en, bn)) = state.refresh_prekey_status() {
            let text = tr(&state, &en, &bn).to_string();
            let weak = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    app.set_prekey_status(SharedString::from(text));
                }
            });
        }
        if now_millis().saturating_sub(last_presence_patch_millis) >= 30_000 {
            last_presence_patch_millis = now_millis();
            let weak = weak.clone();
            let state_clone = state.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    patch_all_chat_presence(&app, &state_clone);
                }
            });
        }
        if call_changed || messages_changed {
            let weak = weak.clone();
            let state_clone = state.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    if messages_changed {
                        refresh_chats(&app, &state_clone);
                        refresh_messages(&app, &state_clone);
                    }
                    sync_call_ui(&app, &state_clone);
                }
            });
        }
        // Call video preview refresh while the call page is
        // showing, so the local preview and the remote video
        // move without a state transition to trigger them. The
        // 500 ms throttle keeps the PNG encodes cheap when
        // nothing new arrived — but a new decoded remote frame
        // refreshes at once: the old fixed 500 ms cadence capped
        // remote video at 2 fps, a slideshow the user reads as
        // "video not working" even when frames were decoding.
        // While media is live the loop ticks every 50 ms, so a
        // live remote stream repaints up to ~20 times a second and
        // only while a new frame exists; `refresh_call_video`
        // itself is a no-op when no pipeline is running.
        let now = now_millis();
        let remote_video_seq = state
            .media_pipeline
            .lock()
            .ok()
            .and_then(|guard| {
                guard.as_ref().map(|pipeline| {
                    pipeline.remote_video_seq()
                        + pipeline
                            .remote_tile_peers()
                            .iter()
                            .map(|peer| pipeline.remote_tile_seq(peer))
                            .sum::<u64>()
                })
            })
            .unwrap_or(0);
        let remote_frame_arrived = remote_video_seq != last_remote_video_seq;
        if remote_frame_arrived {
            last_remote_video_seq = remote_video_seq;
        }
        if remote_frame_arrived || now.saturating_sub(last_call_preview_millis) >= 500 {
            last_call_preview_millis = now;
            let weak = weak.clone();
            let state_clone = state.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    if app.get_current_page() == "call" {
                        refresh_call_video(&app, &state_clone);
                    }
                }
            });
        }
        // Voice-note timer: while a recording runs, show the
        // elapsed time against the 10-minute limit (updated here,
        // once a second, from the poll loop).
        let recording_text = state
            .voice_recording
            .lock()
            .ok()
            .and_then(|guard| {
                guard.as_ref().map(|recording| {
                    let elapsed = now_millis().saturating_sub(recording.started_millis) / 1000;
                    let elapsed = elapsed.min(MAX_VOICE_SECONDS);
                    format!("Recording… {}:{:02} / 10:00", elapsed / 60, elapsed % 60)
                })
            })
            .unwrap_or_default();
        if recording_text != voice_timer_shown {
            voice_timer_shown.clone_from(&recording_text);
            let weak = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    app.set_voice_recording_text(SharedString::from(localise_ui(recording_text)));
                }
            });
        }
        // Video-note timer: the same once-a-second elapsed display
        // against the 60-second cap.
        let video_note_text = state
            .video_note_recording
            .lock()
            .ok()
            .and_then(|guard| {
                guard.as_ref().map(|recording| {
                    let elapsed = now_millis().saturating_sub(recording.started_millis) / 1000;
                    let elapsed = elapsed.min(aether_media::VIDEO_NOTE_MAX_SECONDS);
                    format!(
                        "Recording video note… {}:{:02} / 1:00",
                        elapsed / 60,
                        elapsed % 60
                    )
                })
            })
            .unwrap_or_default();
        if video_note_text != video_note_timer_shown {
            video_note_timer_shown.clone_from(&video_note_text);
            let weak = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    app.set_video_note_recording_text(SharedString::from(localise_ui(
                        video_note_text,
                    )));
                }
            });
        }
        // Call-duration timer: while a call is connected, show
        // the elapsed time since ICE Connected, updated here once
        // a second from the connect timestamp. `call_duration_text`
        // is "" before connect and after the call ends, so the
        // push below also clears a stale timer when the call ends.
        let duration_text = call_duration_text(&state);
        if duration_text != call_duration_shown {
            call_duration_shown.clone_from(&duration_text);
            let weak = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    app.set_call_duration(SharedString::from(duration_text));
                }
            });
        }
        // Poll the mDNS browser (non-blocking): newly discovered
        // LAN peers refresh the "Nearby on LAN" list.
        if let Some(receiver) = mdns_rx.as_mut() {
            let mut changed_peers: Vec<String> = Vec::new();
            while let Ok(peer) = receiver.try_recv() {
                let peer_id = peer.id.to_string();
                if merge_lan_peer(&state, peer) {
                    changed_peers.push(peer_id);
                }
            }
            if !changed_peers.is_empty() {
                let weak = weak.clone();
                let state_clone = state.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak.upgrade() {
                        // A LAN sighting changes the nearby
                        // list, the node pill count and that
                        // peer's presence dot — nothing else.
                        refresh_lan_peers(&app, &state_clone);
                        refresh_node_pill(&app, &state_clone);
                        for peer_id in &changed_peers {
                            patch_chat_presence(&app, &state_clone, peer_id);
                        }
                    }
                });
            }
        }
        // Wait for the next event instead of polling every
        // 50 ms: a UI request, an incoming frame, or an mDNS
        // discovery wakes the loop at once, and the adaptive
        // tick only bounds how stale the periodic housekeeping
        // above (timers, throttled flushes, status lines) can
        // get. Idle that is 1 s — twenty times fewer wakeups
        // than the old fixed poll, with no added latency for
        // real events. All three receive futures are
        // cancel-safe (`mpsc::Receiver::recv`), so losing the
        // race drops nothing.
        let tick = node_tick_interval(&state);
        tokio::select! {
            biased;
            request = rx.recv(), if rx_open => match request {
                Some(request) => pending_request = Some(request),
                None => rx_open = false,
            },
            frame = node.next_frame() => match frame {
                Some(frame) => {
                    let outcome = handle_incoming_frame(&state, &node, frame, &weak).await;
                    if !matches!(outcome, FrameOutcome::Ignored) {
                        // A frame from a peer means the peer is
                        // reachable: flush the offline queue to
                        // it (throttled to once per 5 s).
                        let _ = flush_if_due(&state, &node, 5_000).await;
                        // Repaint only what the handler said
                        // changed; Handled handlers already
                        // patched their own surface.
                        if !matches!(outcome, FrameOutcome::Handled) {
                            let weak = weak.clone();
                            let state_clone = state.clone();
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(app) = weak.upgrade() {
                                    match outcome {
                                        FrameOutcome::MessageArrived(conversation_id) => {
                                            refresh_after_message_arrival(
                                                &app,
                                                &state_clone,
                                                conversation_id,
                                            );
                                        }
                                        FrameOutcome::CallUpdate => {
                                            sync_call_ui(&app, &state_clone);
                                        }
                                        FrameOutcome::FullRefresh => {
                                            refresh_chats(&app, &state_clone);
                                            refresh_messages(&app, &state_clone);
                                            sync_call_ui(&app, &state_clone);
                                        }
                                        FrameOutcome::Ignored | FrameOutcome::Handled => {}
                                    }
                                }
                            });
                        }
                    }
                }
                None => {
                    info!("P2P node closed; node task ending");
                    return;
                }
            },
            peer = async {
                match mdns_rx.as_mut() {
                    Some(receiver) => receiver.recv().await,
                    None => std::future::pending().await,
                }
            }, if mdns_open => match peer {
                Some(peer) => {
                    let peer_id = peer.id.to_string();
                    if merge_lan_peer(&state, peer) {
                        let weak = weak.clone();
                        let state_clone = state.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(app) = weak.upgrade() {
                                refresh_lan_peers(&app, &state_clone);
                                refresh_node_pill(&app, &state_clone);
                                patch_chat_presence(&app, &state_clone, &peer_id);
                            }
                        });
                    }
                }
                // Browser gone: disable this branch so it
                // stops being selected.
                None => mdns_open = false,
            },
            () = tokio::time::sleep(tick) => {}
        }
    }
}

/// How long the node loop may sleep before the next
/// housekeeping pass when no event arrives. Live media needs
/// the old 50 ms cadence (remote-video frame sequence is
/// polled, there is no frame-arrival channel); a ringing or
/// connected call and an active recording only need their
/// once-a-second timers and ring-expiry checks kept honest;
/// idle, every housekeeping job is throttled to 5 s or more
/// internally, so 1 s bounds status-line staleness without
/// burning wakeups.
fn node_tick_interval(state: &AppState) -> std::time::Duration {
    let media_live = state
        .media_pipeline
        .lock()
        .is_ok_and(|guard| guard.is_some());
    let call_or_recording = state.call.lock().is_ok_and(|guard| guard.is_some())
        || state
            .pending_call_offer
            .lock()
            .is_ok_and(|guard| guard.is_some())
        || state
            .voice_recording
            .lock()
            .is_ok_and(|guard| guard.is_some())
        || state
            .video_note_recording
            .lock()
            .is_ok_and(|guard| guard.is_some());
    tick_interval_for(media_live, call_or_recording)
}

/// Pure core of [`node_tick_interval`], split out for tests.
fn tick_interval_for(media_live: bool, call_or_recording: bool) -> std::time::Duration {
    if media_live {
        std::time::Duration::from_millis(50)
    } else if call_or_recording {
        std::time::Duration::from_millis(250)
    } else {
        std::time::Duration::from_secs(1)
    }
}

// ---------------------------------------------------------------------------
// UI wiring
// ---------------------------------------------------------------------------

/// Wire the composer's Send button: the text is sent on a
/// worker thread (the dial can take seconds) and the UI
/// thread only refreshes and clears the input on success,
/// so a failed send keeps the text for a retry.
fn wire_send_message(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_send_message(move |text| {
        let text = text.trim().to_string();
        if text.is_empty() {
            return;
        }
        if state_clone
            .current_conversation
            .lock()
            .ok()
            .and_then(|guard| *guard)
            .is_none()
        {
            show_error(&weak, "select a chat first, then send a message");
            return;
        }
        set_busy(&weak, "Sending…");
        // `send_text_message` dials the peer through the node task
        // (`send_text_via_node` blocks on the send, bounded by a
        // 10 s timeout) and the dial can take seconds: it must not
        // run on the UI thread. The worker sends; the UI thread
        // only refreshes and clears the input on success, so a
        // failed send keeps the text for a retry.
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        let state_for_work = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || send_text_message(&state_for_work, &text),
            move |app, result| {
                clear_busy(&weak_for_done);
                match result {
                    Ok(()) => {
                        clear_error(&weak_for_done);
                        // The message went out: we are no longer
                        // typing, so the peer's indicator clears
                        // at once instead of after its 6 s TTL.
                        send_typing(&state_for_done, false);
                        refresh_chats(app, &state_for_done);
                        refresh_messages(app, &state_for_done);
                        app.set_message_input(SharedString::from(""));
                        app.set_editing_message(false);
                        // The text went out, so the draft for this
                        // chat is gone too.
                        if let Some(conversation_id) = state_for_done
                            .current_conversation
                            .lock()
                            .ok()
                            .and_then(|guard| *guard)
                        {
                            let _ = aether_messaging::drafts::clear_draft(
                                &state_for_done.store,
                                conversation_id,
                            );
                        }
                    }
                    Err(e) => {
                        show_error(&weak_for_done, &e.to_string());
                    }
                }
            },
        );
    });
}

fn wire_chat(app: &AppWindow, state: &Arc<AppState>) {
    // Paged history: grow the window by one page; the refresh
    // anchors scroll on the previously first visible row.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_load_older_messages(move || {
        {
            let mut window = state_clone
                .message_window
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !window.has_more {
                return;
            }
            window.loaded = window.loaded.saturating_add(MESSAGE_PAGE_SIZE);
            window.anchor_pending = true;
        }
        if let Some(app) = weak.upgrade() {
            refresh_messages(&app, &state_clone);
        }
    });

    // The search box is live: every edit re-filters the chat list
    // (refresh_chats reads `search-text`).
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_search_chats(move || {
        if let Some(app) = weak.upgrade() {
            refresh_chats(&app, &state_clone);
        }
    });

    wire_send_message(app, state);

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_select_chat(move |name| {
        let name = name.to_string();
        let id = state_clone
            .chat_id
            .lock()
            .ok()
            .and_then(|guard| guard.get(&name).copied());
        if let Ok(mut current) = state_clone.current_conversation.lock() {
            *current = id;
        }
        // Opening a chat marks it read: the unread badge clears.
        if let Some(id) = id {
            clear_unread(&state_clone, id);
            state_clone.push.cancel_notification(id);
        }
        if let Some(app) = weak.upgrade() {
            app.set_current_chat(SharedString::from(name));
            clear_error(&weak);
            refresh_chats(&app, &state_clone);
            refresh_messages(&app, &state_clone);
            // Draft restore: the composer's unsent text for this
            // chat comes back (see the debounced save in
            // `on_notify_typing`).
            if let Some(id) = id {
                let draft = aether_messaging::drafts::load_draft_text(&state_clone.store, id)
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                app.set_message_input(SharedString::from(draft));
            }
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_add_contact(move |invite, name| {
        let invite = invite.trim().to_string();
        let name = name.trim().to_string();
        // `add_contact` starts the handshake, which sends our
        // public identity over P2P (`send_envelope` blocks on the
        // dial): seconds on the UI thread when the peer is slow or
        // unreachable. Run it on a worker thread; the UI thread
        // only refreshes and clears the inputs on success.
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        let state_for_work = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || add_contact(&state_for_work, &invite, &name),
            move |app, result| match result {
                Ok(()) => {
                    clear_error(&weak_for_done);
                    refresh_chats(app, &state_for_done);
                    refresh_messages(app, &state_for_done);
                    app.set_invite_input(SharedString::from(""));
                    app.set_contact_name_input(SharedString::from(""));
                }
                Err(e) => show_error(&weak_for_done, &e.to_string()),
            },
        );
    });

    wire_contacts(app, state);
    wire_message_actions(app, state);
    wire_media_pick(app, state);
    wire_video_note_and_packs(app, state);
}

/// Wire contact rows: tap to select (the Chat button opens the
/// chat), rename, delete and block / unblock. Tapping a contact
/// opens its existing 1:1 chat (no duplicate conversation is
/// created).
fn wire_contacts(app: &AppWindow, state: &Arc<AppState>) {
    wire_contact_selection(app, state);
    wire_contact_block_toggle(app, state);

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_open_contact_chat(move |peer_id| {
        match open_direct_chat(&state_clone, peer_id.as_str()) {
            Ok(conversation_id) => {
                if let Ok(mut current) = state_clone.current_conversation.lock() {
                    *current = Some(conversation_id);
                }
                clear_unread(&state_clone, conversation_id);
                state_clone.push.cancel_notification(conversation_id);
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    let title = conversation_record(&state_clone, conversation_id).map_or_else(
                        || display_name_for(&state_clone, peer_id.as_str()),
                        |record| record.title,
                    );
                    app.set_current_chat(SharedString::from(title));
                    app.set_current_page(SharedString::from("chats"));
                    refresh_chats(&app, &state_clone);
                    refresh_messages(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_rename_contact(move |peer_id, new_name| {
        match rename_contact(&state_clone, peer_id.as_str(), new_name.as_str()) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    app.set_contact_rename_input(SharedString::from(""));
                    refresh_chats(&app, &state_clone);
                    refresh_messages(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_delete_contact(move |peer_id| {
        let peer_id = peer_id.to_string();
        match delete_contact_and_chat(&state_clone, &peer_id) {
            Ok(()) => {
                if let Ok(mut current) = state_clone.current_conversation.lock() {
                    // The deleted chat is no longer open.
                    if let Some(id) = *current {
                        let gone =
                            state_clone
                                .store
                                .list_conversations()
                                .is_ok_and(|conversations| {
                                    !conversations.iter().any(|c| c.id == id.to_string())
                                });
                        if gone {
                            *current = None;
                        }
                    }
                }
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    app.set_selected_contact(SharedString::from(""));
                    app.set_confirm_delete_contact(false);
                    app.set_current_chat(SharedString::from(""));
                    refresh_chats(&app, &state_clone);
                    refresh_messages(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });
}

/// Selecting a contact fills the rename box and syncs the Block
/// toggle with the contact's stored blocked flag.
fn wire_contact_selection(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_select_contact(move |peer_id| {
        let peer_id = peer_id.to_string();
        let (name, blocked) = state_clone
            .store
            .get_contact(&peer_id)
            .ok()
            .flatten()
            .map_or_else(
                || (display_name_for(&state_clone, &peer_id), false),
                |contact| (contact.display_name, contact.blocked),
            );
        if let Some(app) = weak.upgrade() {
            app.set_selected_contact(SharedString::from(peer_id));
            app.set_contact_rename_input(SharedString::from(name));
            app.set_selected_contact_blocked(blocked);
            app.set_confirm_delete_contact(false);
            app.set_contacts_status(SharedString::from(localise_ui("")));
        }
    });
}

/// One Block toggle: it flips the stored flag either way and says
/// what changed, instead of two buttons that are both always
/// visible.
fn wire_contact_block_toggle(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    {
        let weak = weak.clone();
        let state_clone = state_clone.clone();
        app.on_accept_contact_request(move |peer_id| {
            match contact_presence::accept_contact(&state_clone, &peer_id) {
                Ok(()) => {
                    clear_error(&weak);
                    if let Some(app) = weak.upgrade() {
                        app.set_contacts_status(SharedString::from(localise_ui(tr(
                            &state_clone,
                            "Connected — you can message now.",
                            "সংযুক্ত — এখন বার্তা পাঠাতে পারবেন।",
                        ))));
                        refresh_chats(&app, &state_clone);
                    }
                }
                Err(e) => show_error(&weak, &e.to_string()),
            }
        });
    }
    {
        let weak = weak.clone();
        let state_clone = state_clone.clone();
        app.on_decline_contact_request(move |peer_id| {
            match contact_presence::decline_contact(&state_clone, &peer_id) {
                Ok(()) => {
                    clear_error(&weak);
                    if let Some(app) = weak.upgrade() {
                        refresh_chats(&app, &state_clone);
                    }
                }
                Err(e) => show_error(&weak, &e.to_string()),
            }
        });
    }
    app.on_toggle_block_contact(move |peer_id| {
        let peer_id = peer_id.to_string();
        let blocked = !state_clone
            .store
            .get_contact(&peer_id)
            .ok()
            .flatten()
            .is_some_and(|contact| contact.blocked);
        match set_contact_blocked(&state_clone, &peer_id, blocked) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    app.set_selected_contact_blocked(blocked);
                    app.set_contacts_status(SharedString::from(localise_ui(if blocked {
                        "Blocked — incoming messages from this peer will be dropped."
                    } else {
                        "Unblocked — messages from this peer will arrive again."
                    })));
                    refresh_chats(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });
}

/// Wire the QR scanner and the instant "My QR" panel on the
/// Contacts page (see `qr_scan.rs` for the decoder).
///
/// Scan flow — "Scan QR" starts a background thread that owns
/// the back camera (`create_camera_back`: Android Camera2,
/// desktop nokhwa), decodes each frame with
/// `qr_scan::decode_rgba_frame`, and paints a throttled preview
/// into `qr-scan-preview-image` so the user can aim. On the
/// first frame that decodes to a *valid* invite (checked with
/// `KnownPeerCache::parse_invite_full` — a QR code holding
/// anything else keeps the scan running with a "not a aether
/// invite" hint), the thread stops, prefills `invite-input`,
/// and tells the user to check it and tap Add Contact; the
/// contact is never added without that tap. The thread also
/// stops on Cancel, after [`qr_scan::SCAN_TIMEOUT_SECS`] with no
/// code found, or when the camera errors — always with a human
/// reason in `qr-scan-status`, never a silent stop.
///
/// "My QR" needs no generation step: `init_app` already renders
/// the user's v2 invite (fingerprint included) into
/// `invite-qr-image` at startup, so showing the panel is instant
/// on first tap. The Copy button reuses the existing
/// `copy-invite` callback.
fn wire_qr_scan(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_start_qr_scan(move || {
        start_qr_scan(&weak, &state_clone);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_cancel_qr_scan(move || {
        cancel_qr_scan(&weak, &state_clone);
    });

    let weak = app.as_weak();
    app.on_show_my_qr(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        if app.get_invite_text().is_empty() {
            app.set_contacts_error(SharedString::from(localise_ui(
                "Your invite isn't ready yet — the P2P node hasn't bound. Try again in a moment.",
            )));
            return;
        }
        app.set_contacts_error(SharedString::from(localise_ui("")));
        app.set_my_qr_visible(true);
        app.set_contacts_status(SharedString::from(localise_ui(
            "Show this code to your peer — they scan it from their Contacts page. The code holds your v2 invite, fingerprint included.",
        )));
    });

    let weak = app.as_weak();
    app.on_hide_my_qr(move || {
        if let Some(app) = weak.upgrade() {
            app.set_my_qr_visible(false);
        }
    });
}

/// Start a QR scan, unless one is already running. Checks the
/// cheap failures on the UI thread (camera busy with a call,
/// camera permission off on Android, no camera at all) and hands
/// the camera to a background thread otherwise.
fn start_qr_scan(weak: &Weak<AppWindow>, state: &Arc<AppState>) {
    if state.qr_scan.lock().is_ok_and(|guard| guard.is_some()) {
        return;
    }
    // A call owns the camera while its media pipeline lives: the
    // scanner would fail to open it anyway, so say so up front.
    if state
        .media_pipeline
        .lock()
        .is_ok_and(|guard| guard.is_some())
    {
        set_qr_scan_status(
            weak,
            "Camera is in use by a call — end the call first, then tap Scan QR again.",
        );
        return;
    }
    // Android only: the camera is a runtime permission, requested
    // at startup. A denial is not re-requested here (the call
    // path does the same): the user must allow it in Settings,
    // because a second system prompt after a denial is ignored.
    #[cfg(target_os = "android")]
    {
        let granted = crate::android::android_app()
            .map(|app| {
                crate::android::runtime_permission_granted(&app, "android.permission.CAMERA")
            })
            .unwrap_or(false);
        if !granted {
            set_qr_scan_status(
                weak,
                "Camera permission is off — allow Camera for aether in Android Settings, then tap Scan QR again.",
            );
            return;
        }
    }
    let mut camera = match create_camera_back() {
        Ok(camera) => camera,
        Err(e) => {
            let detail = e.to_string();
            let message = if detail.contains("no cameras") {
                "No camera found on this device — paste the invite instead.".to_string()
            } else {
                format!(
                    "Couldn't open the camera ({detail}) — it may be in use by another app; close that app and try again."
                )
            };
            set_qr_scan_status(weak, &message);
            return;
        }
    };
    if let Err(e) = camera.start(
        qr_scan::SCAN_CAPTURE_WIDTH,
        qr_scan::SCAN_CAPTURE_HEIGHT,
        15,
    ) {
        set_qr_scan_status(
            weak,
            &format!("Couldn't start the camera ({e}) — try again."),
        );
        return;
    }
    let stop = Arc::new(AtomicBool::new(false));
    if let Ok(mut guard) = state.qr_scan.lock() {
        *guard = Some(QrScanSession {
            stop: Arc::clone(&stop),
        });
    }
    if let Some(app) = weak.upgrade() {
        app.set_qr_scanning(true);
        app.set_qr_scan_preview_image(Image::default());
    }
    set_qr_scan_status(
        weak,
        "Point the camera at a aether invite QR code — hold it steady, well lit, filling the middle of the view.",
    );
    let weak_thread = weak.clone();
    let state_thread = state.clone();
    std::thread::spawn(move || {
        run_qr_scan_loop(&weak_thread, &state_thread, &stop, &mut camera);
    });
}

/// Cancel the running scan, if any. The scan thread notices the
/// flag, stops the camera, and posts nothing (its session was
/// already taken here, so its exit path knows it was cancelled).
fn cancel_qr_scan(weak: &Weak<AppWindow>, state: &Arc<AppState>) {
    if let Ok(mut guard) = state.qr_scan.lock() {
        if let Some(session) = guard.take() {
            session.stop.store(true, Ordering::SeqCst);
        }
    }
    if let Some(app) = weak.upgrade() {
        app.set_qr_scanning(false);
        app.set_qr_scan_preview_image(Image::default());
    }
    set_qr_scan_status(
        weak,
        "Scanning cancelled — paste the invite instead, or tap Scan QR to try again.",
    );
}

/// What the scan thread ended with.
enum QrScanOutcome {
    /// A valid invite was decoded; prefill the invite field.
    Found(String),
    /// Cancelled via [`cancel_qr_scan`].
    Cancelled,
    /// [`qr_scan::SCAN_TIMEOUT_SECS`] with no code found.
    TimedOut,
    /// The camera errored while scanning.
    CameraFailed(String),
}

/// The scan thread: pull frames, decode each one, repaint the
/// preview a few times a second, and stop on the first valid
/// invite, on Cancel, on timeout, or on a camera error. The
/// camera is stopped here, on this thread, before returning.
#[allow(clippy::too_many_lines)]
fn run_qr_scan_loop(
    weak: &Weak<AppWindow>,
    state: &Arc<AppState>,
    stop: &Arc<AtomicBool>,
    camera: &mut Box<dyn VideoCapture>,
) {
    let started = std::time::Instant::now();
    let timeout = Duration::from_secs(qr_scan::SCAN_TIMEOUT_SECS);
    let mut last_preview = std::time::Instant::now();
    let mut last_status = String::new();
    let outcome = loop {
        if stop.load(Ordering::SeqCst) {
            break QrScanOutcome::Cancelled;
        }
        if started.elapsed() >= timeout {
            break QrScanOutcome::TimedOut;
        }
        match camera.next_frame() {
            Ok(Some(frame)) => {
                if last_preview.elapsed()
                    >= Duration::from_millis(qr_scan::SCAN_PREVIEW_INTERVAL_MILLIS)
                {
                    last_preview = std::time::Instant::now();
                    post_qr_scan_preview(weak, &frame);
                }
                if let Some(text) = qr_scan::decode_rgba_frame(&frame) {
                    match KnownPeerCache::parse_invite_full(&text) {
                        Ok(_) => break QrScanOutcome::Found(text),
                        Err(_)
                            if aether_messaging::parse_username_link(&text).is_ok()
                                || parse_safety_qr(&text).is_some() =>
                        {
                            break QrScanOutcome::Found(text);
                        }
                        Err(_) => {
                            set_qr_scan_status_once(
                                &mut last_status,
                                weak,
                                "That QR code isn't a aether invite — point the camera at a aether invite QR code.",
                            );
                        }
                    }
                }
            }
            Ok(None) => {
                std::thread::sleep(Duration::from_millis(qr_scan::SCAN_POLL_INTERVAL_MILLIS));
            }
            Err(e) => break QrScanOutcome::CameraFailed(e.to_string()),
        }
    };
    camera.stop();
    // Only the session this thread started may post its outcome:
    // if Cancel took the session first, the UI already says
    // "cancelled" and this thread posts nothing.
    let ours = state
        .qr_scan
        .lock()
        .ok()
        .and_then(|mut guard| {
            let is_ours = guard
                .as_ref()
                .is_some_and(|session| Arc::ptr_eq(&session.stop, stop));
            if is_ours { guard.take() } else { None }
        })
        .is_some();
    if !ours {
        return;
    }
    let weak = weak.clone();
    let state_found = state.clone();
    let _ = slint::invoke_from_event_loop(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        app.set_qr_scanning(false);
        app.set_qr_scan_preview_image(Image::default());
        match outcome {
            QrScanOutcome::Found(invite) if parse_safety_qr(&invite).is_some() => {
                let scanned = parse_safety_qr(&invite).unwrap_or_default();
                let matches = current_peer_id(&state_found)
                    .and_then(|peer| {
                        safety_number_for_peer(&state_found, &peer).map(|number| (peer, number))
                    })
                    .is_some_and(|(peer, number)| {
                        let digits: String = number.chars().filter(char::is_ascii_digit).collect();
                        if digits == scanned {
                            if let Ok(mut contacts) = state_found.store.list_contacts() {
                                if let Some(contact) =
                                    contacts.iter_mut().find(|contact| contact.peer_id == peer)
                                {
                                    contact.verified = true;
                                    contact.safety_number = Some(number);
                                    let _ = state_found.store.put_contact(contact);
                                }
                            }
                            true
                        } else {
                            false
                        }
                    });
                app.set_qr_scan_status(SharedString::from(localise_ui(if matches {
                    "Scanned safety number matches — this contact is verified."
                } else {
                    "Scanned safety number does NOT match this contact — do not trust this chat until you compare again out of band."
                })));
                if matches {
                    app.set_safety_verify_verified(true);
                    refresh_chats(&app, &state_found);
                    refresh_messages(&app, &state_found);
                }
            }
            QrScanOutcome::Found(invite) => {
                app.set_invite_input(SharedString::from(invite));
                app.set_qr_scan_status(SharedString::from(localise_ui(
                    "QR code read — check the invite below, then tap Add Contact.",
                )));
            }
            QrScanOutcome::TimedOut => {
                app.set_qr_scan_status(SharedString::from(localise_ui(
                    "No QR code found in 60 seconds — hold the code steady, well lit, filling the middle of the view, then tap Scan QR again.",
                )));
            }
            QrScanOutcome::CameraFailed(detail) => {
                app.set_qr_scan_status(SharedString::from(localise_ui(format!(
                    "Camera stopped ({detail}) — tap Scan QR to try again."
                ))));
            }
            QrScanOutcome::Cancelled => {}
        }
    });
}

/// Set the scan status line on the UI thread.
fn set_qr_scan_status(weak: &Weak<AppWindow>, status: &str) {
    let status = status.to_string();
    let weak = weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            app.set_qr_scan_status(SharedString::from(localise_ui(status)));
        }
    });
}

/// Set the scan status line from the scan thread, but only when
/// the text changed — a decoded non-invite QR code must not spam
/// the UI with the same hint on every frame.
fn set_qr_scan_status_once(last_status: &mut String, weak: &Weak<AppWindow>, status: &str) {
    if last_status.as_str() == status {
        return;
    }
    last_status.clear();
    last_status.push_str(status);
    set_qr_scan_status(weak, status);
}

/// Repaint the camera preview from one frame, on the UI thread.
/// A frame whose bytes do not match its dimensions is skipped,
/// never shown half-decoded.
/// Repaint the camera preview from one frame, on the UI thread.
/// A frame whose bytes do not match its dimensions is skipped,
/// never shown half-decoded. The `Image` is built *inside* the
/// event-loop closure: `slint::Image` is not `Send`, so the raw
/// RGBA bytes (which are) cross the thread boundary and the image
/// is constructed on the UI thread that owns it.
fn post_qr_scan_preview(weak: &Weak<AppWindow>, frame: &aether_media::VideoFrame) {
    let width = usize::try_from(frame.width).unwrap_or(0);
    let height = usize::try_from(frame.height).unwrap_or(0);
    if width == 0
        || height == 0
        || frame.data.len() != width.saturating_mul(height).saturating_mul(4)
    {
        return;
    }
    let rgba = frame.data.clone();
    let (width, height) = (frame.width, frame.height);
    let weak = weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            let buffer = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&rgba, width, height);
            app.set_qr_scan_preview_image(Image::from_rgba8(buffer));
        }
    });
}

/// Record a pending reaction delivery (see
/// [`PendingReactionRecord`]): the reaction was applied locally
/// and must still reach the peer. Upsert: toggling the same
/// reaction again supersedes the row (the `added` flag flips)
/// instead of queueing a second delivery.
fn enqueue_pending_reaction(
    state: &AppState,
    conversation_id: Uuid,
    message_id: Uuid,
    peer_id: &str,
    emoji: &str,
    added: bool,
) {
    let record = PendingReactionRecord {
        message_id: message_id.to_string(),
        conversation_id: conversation_id.to_string(),
        peer_id: peer_id.to_string(),
        emoji: emoji.to_string(),
        added,
        attempts: 0,
        next_retry_millis: 0,
        created_millis: now_millis(),
        last_error: None,
    };
    if let Err(e) = state.store.put_pending_reaction(&record) {
        warn!("could not persist pending reaction to {message_id}: {e}");
    }
}

/// Schedule the next retry of a failed pending reaction, or mark
/// it failed when the retry budget is spent. Returns `true` when
/// the row just failed permanently (the caller refreshes the
/// message list, so the "not delivered" marker appears).
fn schedule_reaction_retry(state: &AppState, pending: &PendingReactionRecord, error: &str) -> bool {
    let mut next = pending.clone();
    next.last_error = Some(error.to_string());
    if next.attempts + 1 >= MAX_DELIVERY_ATTEMPTS {
        next.attempts = MAX_DELIVERY_ATTEMPTS;
        next.next_retry_millis = u64::MAX;
        warn!(
            "reaction {} to {} failed permanently after {} attempts ({error}); it stays local-only",
            next.emoji, next.message_id, next.attempts
        );
        if state.store.put_pending_reaction(&next).is_err() {
            warn!("could not persist failed reaction for {}", next.message_id);
        }
        return true;
    }
    let delay = delivery_backoff_millis(next.attempts);
    next.attempts += 1;
    next.next_retry_millis = now_millis().saturating_add(delay);
    if let Err(e) = state.store.put_pending_reaction(&next) {
        warn!(
            "could not persist reaction retry for {}: {e}",
            next.message_id
        );
    }
    false
}

/// Note a failed reaction send from the node task: reschedule
/// the pending row queued by [`toggle_reaction`], or re-queue
/// from the frame when the row is gone (a newer toggle removed
/// it, or the send predates the queue). Returns `true` when the
/// row just failed permanently.
fn note_reaction_send_failed(
    state: &AppState,
    conversation_id: Uuid,
    message_id: Uuid,
    peer_id: &str,
    emoji: &str,
    added: bool,
    error: &str,
) -> bool {
    let pending = state
        .store
        .get_pending_reaction(&message_id.to_string(), emoji)
        .ok()
        .flatten()
        .unwrap_or(PendingReactionRecord {
            message_id: message_id.to_string(),
            conversation_id: conversation_id.to_string(),
            peer_id: peer_id.to_string(),
            emoji: emoji.to_string(),
            added,
            attempts: 0,
            next_retry_millis: 0,
            created_millis: now_millis(),
            last_error: None,
        });
    schedule_reaction_retry(state, &pending, error)
}

/// Retry due pending reaction deliveries. A row is due when its
/// `next_retry_millis` has passed and its retry budget is not
/// spent. A peer with no dialable address yet does not burn an
/// attempt — the row waits for the next tick. Returns `true`
/// when at least one reaction was delivered or failed
/// permanently (the caller refreshes the message list).
async fn flush_pending_reactions(state: &Arc<AppState>, node: &Node) -> bool {
    let Ok(pending) = state.store.list_pending_reactions() else {
        return false;
    };
    let now = now_millis();
    let mut changed = false;
    for record in pending {
        if record.attempts >= MAX_DELIVERY_ATTEMPTS || record.next_retry_millis > now {
            continue;
        }
        let Some(addr) = state.peer_addr(&record.peer_id) else {
            continue;
        };
        let Ok(conversation_id) = Uuid::parse_str(&record.conversation_id) else {
            let _ = state
                .store
                .remove_pending_reaction(&record.message_id, &record.emoji);
            continue;
        };
        let Ok(message_id) = Uuid::parse_str(&record.message_id) else {
            let _ = state
                .store
                .remove_pending_reaction(&record.message_id, &record.emoji);
            continue;
        };
        match state
            .session
            .send_reaction_via_node(
                node,
                addr,
                conversation_id,
                message_id,
                &record.emoji,
                record.added,
            )
            .await
        {
            Ok(()) => {
                info!(
                    "pending reaction {} to {message_id} delivered on retry",
                    record.emoji
                );
                let _ = state
                    .store
                    .remove_pending_reaction(&record.message_id, &record.emoji);
                changed = true;
            }
            Err(e) => {
                if schedule_reaction_retry(state, &record, &e.to_string()) {
                    changed = true;
                }
            }
        }
    }
    changed
}

/// Record a pending per-member copy of a group text message
/// (see [`PendingGroupDeliveryRecord`]): the member had no
/// dialable address, or their dial failed, when the message was
/// sent. The plaintext is re-encrypted under the group's current
/// key at retry time.
fn enqueue_pending_group_delivery(
    state: &AppState,
    group_id: Uuid,
    message_id: Uuid,
    member_id: &str,
    text: &str,
) {
    let record = PendingGroupDeliveryRecord {
        group_id: group_id.to_string(),
        message_id: message_id.to_string(),
        member_id: member_id.to_string(),
        text: text.to_string(),
        attempts: 0,
        next_retry_millis: 0,
        created_millis: now_millis(),
        last_error: None,
    };
    if let Err(e) = state.store.put_pending_group_delivery(&record) {
        warn!("could not persist pending group delivery to {member_id}: {e}");
    }
}

/// Schedule the next retry of a failed pending group delivery,
/// or drop the row when the retry budget is spent. Returns `true`
/// when the row was dropped as permanently failed.
fn schedule_group_delivery_retry(
    state: &AppState,
    pending: &PendingGroupDeliveryRecord,
    error: &str,
) -> bool {
    let mut next = pending.clone();
    next.last_error = Some(error.to_string());
    if next.attempts + 1 >= MAX_DELIVERY_ATTEMPTS {
        warn!(
            "group message {} to {} failed permanently after {MAX_DELIVERY_ATTEMPTS} attempts ({error}); the member never received it",
            next.message_id, next.member_id
        );
        if state
            .store
            .remove_pending_group_delivery(&next.group_id, &next.message_id, &next.member_id)
            .is_err()
        {
            warn!(
                "could not remove failed group delivery for {}",
                next.member_id
            );
        }
        return true;
    }
    let delay = delivery_backoff_millis(next.attempts);
    next.attempts += 1;
    next.next_retry_millis = now_millis().saturating_add(delay);
    if let Err(e) = state.store.put_pending_group_delivery(&next) {
        warn!(
            "could not persist group delivery retry for {}: {e}",
            next.member_id
        );
    }
    false
}

/// Retry due pending per-member group deliveries. A delivery is
/// dropped (not retried) when the group is gone, the member left,
/// or the row is older than [`PENDING_GROUP_DELIVERY_TTL_MILLIS`].
/// While the member is still waiting for the group key
/// (`pending_group_keys`), the retry is deferred without burning
/// an attempt — a message they cannot decrypt is worse than a
/// late one. Returns `true` when at least one copy was delivered
/// or a row was dropped (the caller refreshes the message list).
async fn flush_pending_group_deliveries(state: &Arc<AppState>, node: &Node) -> bool {
    let Ok(pending) = state.store.list_pending_group_deliveries() else {
        return false;
    };
    let now = now_millis();
    let mut changed = false;
    for record in pending {
        if record.attempts >= MAX_DELIVERY_ATTEMPTS || record.next_retry_millis > now {
            continue;
        }
        let drop_row = |state: &AppState, record: &PendingGroupDeliveryRecord| {
            let _ = state.store.remove_pending_group_delivery(
                &record.group_id,
                &record.message_id,
                &record.member_id,
            );
        };
        if now.saturating_sub(record.created_millis) > PENDING_GROUP_DELIVERY_TTL_MILLIS {
            warn!(
                "dropping undelivered group message {} for {} (older than a day)",
                record.message_id, record.member_id
            );
            drop_row(state, &record);
            changed = true;
            continue;
        }
        let Ok(group_id) = Uuid::parse_str(&record.group_id) else {
            drop_row(state, &record);
            continue;
        };
        let Ok(members) = state.session.group_members(group_id) else {
            drop_row(state, &record);
            continue;
        };
        if !members.contains(&record.member_id) {
            drop_row(state, &record);
            changed = true;
            continue;
        }
        // The group key must have reached the member first.
        let key_pending = state.pending_group_keys.lock().is_ok_and(|guard| {
            guard
                .iter()
                .any(|(group, member)| *group == group_id && member == &record.member_id)
        });
        if key_pending {
            let mut deferred = record.clone();
            deferred.next_retry_millis = now.saturating_add(10_000);
            if state.store.put_pending_group_delivery(&deferred).is_err() {
                warn!("could not defer group delivery for {}", record.member_id);
            }
            continue;
        }
        let Some(addr) = state.peer_addr(&record.member_id) else {
            continue;
        };
        // Re-encrypt under the current group key (fresh epoch),
        // so a rotation since the send cannot deliver a message
        // the member cannot decrypt.
        let frame = match sealed_group_message_frame(state, group_id, &record.text) {
            Ok(frame) => frame,
            Err(e) => {
                warn!(
                    "dropping group delivery for {}: cannot encrypt: {e}",
                    record.member_id
                );
                drop_row(state, &record);
                changed = true;
                continue;
            }
        };
        let Ok(bytes) = serde_json::to_vec(&frame) else {
            drop_row(state, &record);
            continue;
        };
        match node.send_to(addr, &bytes).await {
            Ok(()) => {
                info!(
                    "pending group message {} delivered to {} on retry",
                    record.message_id, record.member_id
                );
                drop_row(state, &record);
                changed = true;
            }
            Err(e) => {
                if schedule_group_delivery_retry(state, &record, &e.to_string()) {
                    changed = true;
                }
            }
        }
    }
    changed
}

/// Toggle a reaction on a message: remove it when this peer
/// already reacted with that emoji, otherwise add it.
///
/// # Errors
///
/// Returns an error when the message id is invalid or the store fails.
pub fn toggle_reaction(state: &AppState, message_id: Uuid, emoji: &str) -> anyhow::Result<()> {
    let reactions = state.session.list_reactions_for(message_id)?;
    let added = !reactions
        .iter()
        .any(|reaction| reaction.peer_id == state.local_peer_id && reaction.emoji == emoji);
    if added {
        state.session.add_reaction(message_id, emoji)?;
    } else {
        state.session.remove_reaction(message_id, emoji)?;
    }
    // Carry the reaction to the peer when the conversation has one
    // (1:1). The delivery is queued in the store first, so a send
    // that fails — no address, node task busy, dial down — is
    // retried with backoff by the node task instead of staying
    // local-only with only a log line. The immediate send below
    // clears the row on success; on failure the row is
    // rescheduled (see `note_reaction_send_failed`).
    if let Ok(Some(record)) = state.store.get_message(&message_id.to_string()) {
        if let Ok(conversation_id) = Uuid::parse_str(&record.conversation_id) {
            if let Ok(peer_id) = state.session.peer_of_conversation(conversation_id) {
                enqueue_pending_reaction(
                    state,
                    conversation_id,
                    message_id,
                    &peer_id,
                    emoji,
                    added,
                );
                if let Some(addr) = state.peer_addr(&peer_id) {
                    if state
                        .node_tx
                        .try_send(NodeRequest::SendReaction {
                            addr,
                            conversation_id,
                            message_id,
                            emoji: emoji.to_string(),
                            added,
                        })
                        .is_err()
                    {
                        warn!(
                            "reaction to {message_id} could not be queued for sending; the retry queue will deliver it"
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

/// Wire reaction, reply and typing-indicator callbacks.
fn wire_message_actions(app: &AppWindow, state: &Arc<AppState>) {
    // The composer's `edited` hook reports typing through here:
    // `send_typing` throttles and gates on the setting (see its
    // docs), so every keystroke does not become a P2P frame.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_notify_typing(move |typing| {
        send_typing(&state_clone, typing);
        // Draft save (debounced 500 ms): the composer text is
        // persisted per chat while typing, and restored when the
        // chat is opened again (`on_select_chat`). Skipped while
        // editing (the input holds the edit body, not a draft)
        // and when there is no open conversation.
        if state_clone
            .editing_message_id
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
            .is_some()
        {
            return;
        }
        let now = now_millis();
        let last = state_clone
            .last_draft_save_millis
            .lock()
            .ok()
            .map_or(0, |guard| *guard);
        if now.saturating_sub(last) < 500 {
            return;
        }
        if let Ok(mut guard) = state_clone.last_draft_save_millis.lock() {
            *guard = now;
        }
        let Some(conversation_id) = state_clone
            .current_conversation
            .lock()
            .ok()
            .and_then(|guard| *guard)
        else {
            return;
        };
        let Some(app) = weak.upgrade() else {
            return;
        };
        let text = app.get_message_input().to_string();
        let _ = aether_messaging::drafts::save_draft(&state_clone.store, conversation_id, &text);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_react_to_message(move |id, emoji| {
        let Ok(message_id) = Uuid::parse_str(id.as_str()) else {
            show_error(&weak, "invalid message id for reaction");
            return;
        };
        match toggle_reaction(&state_clone, message_id, emoji.as_str()) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_messages(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_set_reply(move |id| {
        let Ok(message_id) = Uuid::parse_str(id.as_str()) else {
            show_error(&weak, "invalid message id for reply");
            return;
        };
        if let Ok(mut reply_to) = state_clone.reply_to.lock() {
            *reply_to = Some(message_id);
        }
        let context = reply_quote_for(&state_clone, &message_id.to_string());
        let context = if context.is_empty() {
            "Replying…".to_string()
        } else {
            format!("Replying — {context}")
        };
        if let Ok(mut stored) = state_clone.reply_context.lock() {
            stored.clone_from(&context);
        }
        if let Some(app) = weak.upgrade() {
            app.set_reply_context(SharedString::from(localise_ui(context)));
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_clear_reply(move || {
        if let Ok(mut reply_to) = state_clone.reply_to.lock() {
            *reply_to = None;
        }
        if let Ok(mut context) = state_clone.reply_context.lock() {
            context.clear();
        }
        if let Some(app) = weak.upgrade() {
            app.set_reply_context(SharedString::from(localise_ui("")));
        }
    });
}

// ---------------------------------------------------------------------------
// Sticker packs: import / uninstall / send from a pack
// ---------------------------------------------------------------------------

/// Rows for the sticker picker's pack list: every installed pack
/// (bundled first, in install order), with a "N stickers" detail
/// and whether the user may uninstall it (the bundled pack may
/// not be).
fn sticker_pack_items(state: &AppState) -> Vec<StickerPackItem> {
    let Ok(packs) = state.sticker_packs.lock() else {
        return Vec::new();
    };
    packs
        .list_packs()
        .into_iter()
        .map(|pack| {
            let count = pack.sticker_media_ids.len();
            StickerPackItem {
                pack_id: SharedString::from(pack.pack_id.clone()),
                name: SharedString::from(pack.name),
                detail: SharedString::from(format!(
                    "{} sticker{}",
                    count,
                    if count == 1 { "" } else { "s" }
                )),
                can_uninstall: pack.pack_id != aether_media::BUNDLED_PACK_ID,
            }
        })
        .collect()
}

/// Preview image for one pack sticker, from the media store: a
/// pack sticker is identified by the BLAKE3 hash of its image
/// bytes, and a received sticker's media record carries that
/// hash, so the lookup is by hash. Returns the default (empty)
/// image when the sticker's bytes are not on this device yet —
/// the row still lists, and sending it explains why it cannot
/// go yet.
fn pack_sticker_image(state: &AppState, media_id: &str) -> (Image, bool) {
    let Some(media) = state.store.get_media_by_hash(media_id).ok().flatten() else {
        return (Image::default(), false);
    };
    if media.size_bytes > 8 * 1024 * 1024 {
        return (Image::default(), false);
    }
    let Some(path) = media.local_path.as_deref() else {
        return (Image::default(), false);
    };
    let path = Path::new(path);
    if !path.exists() {
        return (Image::default(), false);
    }
    match load_image_path(path) {
        Some(image) => {
            let has_image = image.size().width > 0 && image.size().height > 0;
            (image, has_image)
        }
        None => (Image::default(), false),
    }
}

/// Picker rows for stickers: the shipped stickers first, then
/// every sticker of every user-installed pack (the bundled pack's
/// stickers are the shipped ones, so they are not listed twice).
/// Pack rows carry the pack id + media id, so the picker sends
/// them through `send-pack-sticker` instead of by file name.
fn sticker_picker_items(state: &AppState) -> Vec<AssetItem> {
    let mut items = asset_items("stickers", "png");
    let Ok(packs) = state.sticker_packs.lock() else {
        return items;
    };
    for pack in packs.list_packs() {
        if pack.pack_id == aether_media::BUNDLED_PACK_ID {
            continue;
        }
        for media_id in &pack.sticker_media_ids {
            let file_name = packs.file_name_for(media_id).unwrap_or(media_id.as_str());
            let (image, has_image) = pack_sticker_image(state, media_id);
            items.push(AssetItem {
                name: SharedString::from(media_id),
                label: SharedString::from(format!("{}: {file_name}", pack.name)),
                image,
                has_image,
                pack_id: SharedString::from(pack.pack_id.clone()),
                media_id: SharedString::from(media_id),
            });
        }
    }
    items
}

/// Refresh the sticker picker's pack list and sticker rows after
/// an install / uninstall (and at startup, from the hydrated
/// packs).
fn refresh_sticker_packs(app: &AppWindow, state: &AppState) {
    app.set_sticker_packs(ModelRc::new(VecModel::from(sticker_pack_items(state))));
    app.set_sticker_names(ModelRc::new(VecModel::from(sticker_picker_items(state))));
}

/// Rows for the Settings emoji-set manager: every set (built-in
/// Default first), with a "N emoji" detail, whether the user may
/// delete it (the built-in set may not be), and whether it is the
/// set the reaction picker shows.
fn emoji_set_items(state: &AppState) -> Vec<EmojiSetItem> {
    let Ok(sets) = aether_store::emoji_sets::list_emoji_sets(&state.store) else {
        return Vec::new();
    };
    let active_id = aether_store::emoji_sets::active_emoji_set(&state.store)
        .map_or_else(|_| BUILTIN_EMOJI_SET_ID.to_string(), |set| set.set_id);
    sets.into_iter()
        .map(|set| {
            let count = set.emoji.len();
            EmojiSetItem {
                set_id: SharedString::from(set.set_id.clone()),
                name: SharedString::from(set.name),
                detail: SharedString::from(format!(
                    "{} emoji{}",
                    count,
                    if count == 1 { "" } else { "s" }
                )),
                can_delete: !set.builtin,
                is_active: set.set_id == active_id,
            }
        })
        .collect()
}

/// Refresh the Settings emoji-set manager and the reaction
/// picker's emoji list after a create / rename / delete /
/// activate (and at startup, from the hydrated sets). The picker
/// falls back to the built-in six when the store cannot be read,
/// so a store error never leaves the picker empty.
fn refresh_emoji_sets(app: &AppWindow, state: &AppState) {
    app.set_emoji_sets(ModelRc::new(VecModel::from(emoji_set_items(state))));
    let emoji: Vec<SharedString> = aether_store::emoji_sets::picker_emoji(&state.store)
        .map_or_else(
            |_| {
                BUILTIN_EMOJI
                    .iter()
                    .map(|emoji| SharedString::from(*emoji))
                    .collect()
            },
            |list| list.into_iter().map(SharedString::from).collect(),
        );
    app.set_active_reaction_emoji(ModelRc::new(VecModel::from(emoji)));
}

/// Open the native file picker to choose a sticker-pack file to
/// import. Returns `Ok(None)` when the user cancels; see
/// `local_file_from_picked` for what the returned file is.
fn pick_sticker_pack_file() -> anyhow::Result<Option<robius_file_picker::LocalFile>> {
    run_picker_blocking(|tx| {
        robius_file_picker::FileDialog::new()
            .add_filter("Sticker pack", &["json"])
            .pick_file(move |result| {
                let _ = tx.send(local_file_from_picked(result));
            })
    })
}

/// Install a sticker pack from its pack-file bytes: parse +
/// validate the manifest, refuse a pack id that is already
/// installed, persist the record, then install it in memory.
/// Returns a status-line message naming the installed pack.
///
/// # Errors
///
/// Returns an error when the bytes are not UTF-8, the JSON does
/// not parse or fails validation, the pack is already installed,
/// or the store cannot persist it. A failure leaves nothing
/// half-installed: the in-memory install is rolled back out of
/// the store when it fails.
fn install_sticker_pack_json(state: &AppState, bytes: &[u8]) -> anyhow::Result<String> {
    let json = String::from_utf8(bytes.to_vec())
        .map_err(|_| anyhow::anyhow!("sticker pack file is not UTF-8 text"))?;
    let manifest = aether_media::parse_pack_manifest(&json).map_err(anyhow::Error::msg)?;
    let already = state
        .sticker_packs
        .lock()
        .is_ok_and(|packs| packs.is_installed(&manifest.pack_id));
    if already {
        anyhow::bail!("sticker pack {} is already installed", manifest.pack_id);
    }
    let record = aether_media::install_pack(&manifest).map_err(anyhow::Error::msg)?;
    state.store.put_sticker_pack(&record)?;
    if let Ok(mut packs) = state.sticker_packs.lock() {
        if let Err(e) = packs.install_manifest(&manifest) {
            let _ = state.store.delete_sticker_pack(&manifest.pack_id);
            return Err(anyhow::Error::msg(e));
        }
    }
    Ok(format!(
        "Installed sticker pack “{}” ({} stickers)",
        manifest.name,
        manifest.stickers.len()
    ))
}

/// Import a sticker pack from a pack file chosen in the native
/// file picker. The picker blocks while the user chooses, and
/// the read + install run on a worker thread; the UI thread only
/// refreshes on success. Garbage files are rejected with the
/// validation error, never a crash, and cancelling is silent.
fn import_sticker_pack(weak: &Weak<AppWindow>, state: &Arc<AppState>) {
    set_busy(weak, "Picking sticker pack…");
    let weak_for_done = weak.clone();
    let state_for_work = state.clone();
    let state_for_done = state.clone();
    run_in_background(
        weak.clone(),
        move || -> anyhow::Result<String> {
            let local = pick_sticker_pack_file()?;
            let Some(local) = local else {
                return Ok(String::new());
            };
            // `local` stays alive until the bytes are read; on
            // Android that is when the staged temp copy is deleted.
            let bytes = std::fs::read(local.path())?;
            install_sticker_pack_json(&state_for_work, &bytes)
        },
        move |app, result| {
            clear_busy(&weak_for_done);
            match result {
                Ok(message) if !message.is_empty() => {
                    clear_error(&weak_for_done);
                    app.set_status_text(SharedString::from(localise_ui(message)));
                    refresh_sticker_packs(app, &state_for_done);
                }
                Ok(_) => {}
                Err(e) => show_error(&weak_for_done, &e.to_string()),
            }
        },
    );
}

/// Uninstall an installed sticker pack from the store and the
/// in-memory registry. The bundled pack is protected and an
/// unknown id is an error, so this never silently removes the
/// wrong thing.
///
/// # Errors
///
/// Returns an error when the pack is the bundled pack, is not
/// installed, or the store cannot delete it.
fn uninstall_sticker_pack_from_state(state: &AppState, pack_id: &str) -> anyhow::Result<()> {
    if pack_id == aether_media::BUNDLED_PACK_ID {
        anyhow::bail!("the bundled aether classic pack cannot be uninstalled");
    }
    let installed = state
        .sticker_packs
        .lock()
        .map_err(|_| anyhow::anyhow!("sticker pack store is unavailable"))?
        .is_installed(pack_id);
    if !installed {
        anyhow::bail!("sticker pack {pack_id} is not installed");
    }
    state.store.delete_sticker_pack(pack_id)?;
    if let Ok(mut packs) = state.sticker_packs.lock() {
        let _ = packs.uninstall_user_pack(pack_id);
    }
    Ok(())
}

/// Uninstall a sticker pack from the picker's Uninstall button:
/// the bundled pack is refused with a clear error, anything else
/// leaves the store and the picker at once.
fn uninstall_sticker_pack(weak: &Weak<AppWindow>, state: &Arc<AppState>, pack_id: &str) {
    match uninstall_sticker_pack_from_state(state, pack_id) {
        Ok(()) => {
            clear_error(weak);
            if let Some(app) = weak.upgrade() {
                app.set_status_text(SharedString::from(localise_ui(format!(
                    "Uninstalled sticker pack {pack_id}"
                ))));
                refresh_sticker_packs(&app, state);
            }
        }
        Err(e) => show_error(weak, &e.to_string()),
    }
}

/// Send a sticker from a user-installed pack: the pack must be
/// installed and contain the sticker, and the sticker's image
/// bytes must already be on this device (received over P2P — a
/// pack file is only a manifest, it carries no image bytes).
/// The send dials the peer once per 64 KiB chunk, so it runs on
/// a worker thread like `send_asset`; the UI thread only
/// refreshes on success.
fn send_pack_sticker(weak: &Weak<AppWindow>, state: &Arc<AppState>, pack_id: &str, media_id: &str) {
    let pack_id = pack_id.to_string();
    let media_id = media_id.to_string();
    let weak_for_done = weak.clone();
    let state_for_work = state.clone();
    let state_for_done = state.clone();
    run_in_background(
        weak.clone(),
        move || -> anyhow::Result<()> {
            let (file_name, hash) = {
                let packs = state_for_work
                    .sticker_packs
                    .lock()
                    .map_err(|_| anyhow::anyhow!("sticker pack store is unavailable"))?;
                let send = packs
                    .send_sticker(&pack_id, &media_id)
                    .map_err(anyhow::Error::msg)?;
                let file_name = packs
                    .file_name_for(send.media_id())
                    .unwrap_or(send.media_id())
                    .to_string();
                (file_name, send.media_id().to_string())
            };
            let Some(media) = state_for_work.store.get_media_by_hash(&hash).ok().flatten() else {
                anyhow::bail!(
                    "sticker image is not on this device yet — ask the sender to send it first"
                );
            };
            let Some(path) = media.local_path.clone() else {
                anyhow::bail!(
                    "sticker image is not on this device yet — ask the sender to send it first"
                );
            };
            let bytes = std::fs::read(&path)?;
            send_media_bytes(&state_for_work, &file_name, &bytes, "sticker", Some(path))
        },
        move |app, result| match result {
            Ok(()) => {
                clear_error(&weak_for_done);
                refresh_chats(app, &state_for_done);
                refresh_messages(app, &state_for_done);
            }
            Err(e) => show_error(&weak_for_done, &e.to_string()),
        },
    );
}

/// Wire media picking and sticker / GIF sending callbacks.
fn wire_media_pick(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_pick_media(move || {
        pick_and_send(&weak, &state_clone, None);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_pick_voice(move || {
        // The Voice button is a real recorder now (tap to record,
        // tap again to stop & send); sending an existing audio file
        // is the File button's job.
        toggle_voice_record(&weak, &state_clone);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_play_voice_message(move |id| {
        toggle_voice_playback(&weak, &state_clone, id.as_str());
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_open_message_file(
        move |id| match open_message_file(&state_clone, id.as_str()) {
            Ok(path) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    app.set_status_text(SharedString::from(localise_ui(format!("Opened {path}"))));
                }
            }
            // On Android the file lives in app-private storage:
            // a failure to hand it to another app (no viewer
            // installed, share sheet unavailable) is neutral
            // status, not a red error.
            Err(e) => {
                if let Some(app) = weak.upgrade() {
                    if !app.get_can_open_external() {
                        app.set_status_text(SharedString::from(localise_ui(e.to_string())));
                        return;
                    }
                }
                show_error(&weak, &e.to_string());
            }
        },
    );

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_share_message_file(
        move |id| match share_message_file(&state_clone, id.as_str()) {
            Ok(name) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    app.set_status_text(SharedString::from(localise_ui(format!("Shared {name}"))));
                }
            }
            Err(e) => {
                if let Some(app) = weak.upgrade() {
                    if !app.get_can_open_external() {
                        app.set_status_text(SharedString::from(localise_ui(e.to_string())));
                        return;
                    }
                }
                show_error(&weak, &e.to_string());
            }
        },
    );

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_export_message_file(
        move |id| match export_message_file(&state_clone, id.as_str()) {
            Ok(location) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    app.set_status_text(SharedString::from(localise_ui(format!(
                        "Saved to {location}"
                    ))));
                }
            }
            Err(e) => {
                if let Some(app) = weak.upgrade() {
                    if !app.get_can_open_external() {
                        app.set_status_text(SharedString::from(localise_ui(e.to_string())));
                        return;
                    }
                }
                show_error(&weak, &e.to_string());
            }
        },
    );

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_send_sticker(move |name| {
        send_asset(&weak, &state_clone, "stickers", name.as_str(), "sticker");
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_send_gif(move |name| {
        send_asset(&weak, &state_clone, "gifs", name.as_str(), "gif");
    });
}

/// Wire video-note in-bubble playback and sticker-pack import /
/// uninstall / send-from-pack callbacks. Split out of
/// `wire_media_pick` so neither function trips the line limit.
fn wire_video_note_and_packs(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_play_video_note(move |id| {
        toggle_video_note_playback(&weak, &state_clone, id.as_str());
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_import_sticker_pack(move || {
        import_sticker_pack(&weak, &state_clone);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_uninstall_sticker_pack(move |pack_id| {
        uninstall_sticker_pack(&weak, &state_clone, pack_id.as_str());
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_send_pack_sticker(move |pack_id, media_id| {
        send_pack_sticker(&weak, &state_clone, pack_id.as_str(), media_id.as_str());
    });
}

/// Conversation id for a chat-list title, or `None` when the
/// title is not a known chat.
fn conversation_id_for_chat(state: &AppState, title: &str) -> Option<Uuid> {
    state
        .chat_id
        .lock()
        .ok()
        .and_then(|guard| guard.get(title).copied())
}

/// The open conversation, or `None` when no chat is selected.
fn open_conversation_id(state: &AppState) -> Option<Uuid> {
    state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
}

/// One of the group-role actions the Groups page offers.
#[derive(Clone, Copy)]
enum GroupRoleAction {
    Promote,
    Demote,
    Transfer,
}

/// Apply a role change to a group's record (promote / demote /
/// transfer ownership). Role changes are stored immediately and
/// propagate to members on the next group-key rotation (the
/// `GroupKeyFrame` carries the roles); the caller refreshes the
/// groups list.
fn apply_group_role(
    state: &AppState,
    group_id: Uuid,
    target: &str,
    action: GroupRoleAction,
) -> anyhow::Result<()> {
    let mut record = state
        .store
        .get_group_record(&group_id.to_string())
        .ok()
        .flatten()
        .ok_or_else(|| anyhow::anyhow!("no group record for {group_id}"))?;
    match action {
        GroupRoleAction::Promote => {
            aether_messaging::roles::promote(&mut record, &state.local_peer_id, target)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        GroupRoleAction::Demote => {
            aether_messaging::roles::demote(&mut record, &state.local_peer_id, target)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        GroupRoleAction::Transfer => {
            aether_messaging::roles::transfer_ownership(&mut record, &state.local_peer_id, target)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        }
    }
    state.store.put_group_record(&record)?;
    // Keep the channel state in agreement (admins gate posting
    // and approvals there); no-op for plain groups.
    if record.is_channel {
        let caller = state.local_peer_id.clone();
        let target = target.to_string();
        channel_app::update(
            &state.store,
            &group_id.to_string(),
            |channel| match action {
                GroupRoleAction::Promote => channel.promote_admin(&caller, &target),
                GroupRoleAction::Demote => channel.demote_admin(&caller, &target),
                GroupRoleAction::Transfer => channel.transfer_ownership(&caller, &target),
            },
        );
    }
    Ok(())
}

/// Convert a group to a channel (or back): flip the channel flag
/// on the record and the conversation kind, so the role list and
/// the chat list agree.
fn convert_group_kind(state: &AppState, group_id: Uuid, to_channel: bool) -> anyhow::Result<()> {
    let mut record = state
        .store
        .get_group_record(&group_id.to_string())
        .ok()
        .flatten()
        .ok_or_else(|| anyhow::anyhow!("no group record for {group_id}"))?;
    if to_channel {
        aether_messaging::channels::convert_to_channel(&mut record, &state.local_peer_id)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    } else {
        aether_messaging::channels::convert_to_group(&mut record, &state.local_peer_id)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    state.store.put_group_record(&record)?;
    if to_channel {
        // Converted channels get v2 state immediately (private
        // + approval defaults) so settings/link/approvals work.
        channel_app::ensure_registered(
            &state.store,
            &group_id.to_string(),
            &record.name,
            record.owner_id.as_deref().unwrap_or(&state.local_peer_id),
            &record.members,
            &record.admins,
            new_join_secret(),
            record.created_millis,
        );
    }
    if let Some(mut conversation) = conversation_record(state, group_id) {
        conversation.kind = if to_channel {
            "channel".to_string()
        } else {
            "group".to_string()
        };
        state.store.put_conversation(&conversation)?;
    }
    Ok(())
}

/// Wire the Telegram-round callbacks: message edit / forward /
/// pin / schedule, folders + archive, global DHT search,
/// disappearing timers, live location, video notes, channels and
/// group roles, and GIF saving. Each handler is small and
/// synchronous; anything that dials a peer runs through the
/// existing node-task paths (`fan_out_envelope`, the offline
/// queue) instead of blocking the UI thread.
fn wire_telegram_features(app: &AppWindow, state: &Arc<AppState>) {
    wire_telegram_message_edit(app, state);
    wire_telegram_message_delete(app, state);
    wire_telegram_forward(app, state);
    wire_telegram_polls(app, state);
    wire_telegram_pins(app, state);
    wire_telegram_schedule(app, state);
    wire_telegram_folders(app, state);
    wire_telegram_search(app, state);
    wire_telegram_disappearing(app, state);
    wire_telegram_location(app, state);
    wire_telegram_video_notes(app, state);
    wire_telegram_groups(app, state);
    wire_telegram_roles(app, state);
    wire_channel_settings(app, state);
    wire_telegram_gifs(app, state);
}

fn wire_telegram_message_edit(app: &AppWindow, state: &Arc<AppState>) {
    // -- message edit -------------------------------------------------
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_edit_message(move |id| {
        let Ok(message_id) = Uuid::parse_str(id.as_str()) else {
            show_error(&weak, "invalid message id for edit");
            return;
        };
        let Ok(Some(record)) = state_clone.store.get_message(&message_id.to_string()) else {
            show_error(&weak, "unknown message");
            return;
        };
        if record.sender_id != state_clone.local_peer_id {
            show_error(&weak, "only your own messages can be edited");
            return;
        }
        if !matches!(record.kind.as_str(), "text" | "reply") {
            show_error(&weak, "only text messages can be edited");
            return;
        }
        if let Ok(mut editing) = state_clone.editing_message_id.lock() {
            *editing = Some(message_id.to_string());
        }
        if let Some(app) = weak.upgrade() {
            app.set_editing_message(true);
            app.set_message_input(SharedString::from(record.body));
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_cancel_edit(move || {
        if let Ok(mut editing) = state_clone.editing_message_id.lock() {
            *editing = None;
        }
        if let Some(app) = weak.upgrade() {
            app.set_editing_message(false);
        }
    });
}

fn wire_telegram_message_delete(app: &AppWindow, state: &Arc<AppState>) {
    // -- message delete-for-everyone ----------------------------------
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_delete_message(move |id| {
        let Ok(message_id) = Uuid::parse_str(id.as_str()) else {
            show_error(&weak, "invalid message id for delete");
            return;
        };
        let Ok(Some(record)) = state_clone.store.get_message(&message_id.to_string()) else {
            show_error(&weak, "unknown message");
            return;
        };
        if record.sender_id != state_clone.local_peer_id {
            show_error(&weak, "only your own messages can be deleted");
            return;
        }
        if aether_messaging::delete::is_deleted(&record) {
            show_error(&weak, "this message was already deleted");
            return;
        }
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            show_error(&weak, "no conversation open");
            return;
        };
        match send_message_delete(&state_clone, conversation_id, id.as_str()) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_messages(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });
}

fn wire_telegram_polls(app: &AppWindow, state: &Arc<AppState>) {
    // -- polls --------------------------------------------------------
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_create_poll(move |question, option_1, option_2, option_3, option_4| {
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            show_error(&weak, "select a chat first");
            return;
        };
        let options = vec![
            option_1.to_string(),
            option_2.to_string(),
            option_3.to_string(),
            option_4.to_string(),
        ];
        match send_poll_create(&state_clone, conversation_id, question.as_str(), &options) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_messages(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_vote_in_poll(move |id, option_index| {
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            show_error(&weak, "select a chat first");
            return;
        };
        let Ok(poll_id) = Uuid::parse_str(id.as_str()) else {
            show_error(&weak, "invalid poll id");
            return;
        };
        let Ok(option_index) = usize::try_from(option_index) else {
            show_error(&weak, "invalid poll option");
            return;
        };
        match send_poll_vote(&state_clone, conversation_id, poll_id, option_index) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_messages(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_close_poll(move |id| {
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            show_error(&weak, "select a chat first");
            return;
        };
        let Ok(poll_id) = Uuid::parse_str(id.as_str()) else {
            show_error(&weak, "invalid poll id");
            return;
        };
        match send_poll_close(&state_clone, conversation_id, poll_id) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_messages(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });
}

fn wire_telegram_forward(app: &AppWindow, state: &Arc<AppState>) {
    // -- message forward ----------------------------------------------
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_forward_message(move |id| {
        if let Ok(mut forwarding) = state_clone.forwarding_message_id.lock() {
            *forwarding = Some(id.to_string());
        }
        if let Some(app) = weak.upgrade() {
            app.set_forward_pick_for(SharedString::from(id.as_str()));
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_cancel_forward(move || {
        if let Ok(mut forwarding) = state_clone.forwarding_message_id.lock() {
            *forwarding = None;
        }
        if let Some(app) = weak.upgrade() {
            app.set_forward_pick_for(SharedString::from(""));
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_forward_to_chat(move |message_id, chat_name| {
        let Ok(id) = Uuid::parse_str(message_id.as_str()) else {
            show_error(&weak, "invalid message id for forward");
            return;
        };
        let Some(target) = conversation_id_for_chat(&state_clone, chat_name.as_str()) else {
            show_error(&weak, "unknown chat to forward to");
            return;
        };
        if view_once_app::suppress_thumbnail(&state_clone, message_id.as_str()) {
            show_error(&weak, "view-once media cannot be forwarded");
            return;
        }
        // The forwarded message is stored Queued; the node
        // task's offline flush sends it when the peer is
        // reachable, exactly like any other queued message.
        match aether_messaging::forward::forward_message(
            &state_clone.store,
            &state_clone.local_peer_id,
            id,
            target,
        ) {
            Ok(_) => {
                clear_error(&weak);
                if let Ok(mut forwarding) = state_clone.forwarding_message_id.lock() {
                    *forwarding = None;
                }
                if let Some(app) = weak.upgrade() {
                    app.set_forward_pick_for(SharedString::from(""));
                    refresh_chats(&app, &state_clone);
                    refresh_messages(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });
}

fn wire_telegram_pins(app: &AppWindow, state: &Arc<AppState>) {
    // -- pins -----------------------------------------------------------
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_pin_message(move |id| {
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            show_error(&weak, "select a chat first");
            return;
        };
        let Ok(message_id) = Uuid::parse_str(id.as_str()) else {
            show_error(&weak, "invalid message id for pin");
            return;
        };
        let result = (|| -> anyhow::Result<()> {
            let pinned = aether_messaging::pins::pinned_ids(&state_clone.store, conversation_id)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            if pinned.contains(&message_id.to_string()) {
                aether_messaging::pins::unpin_message(
                    &state_clone.store,
                    conversation_id,
                    message_id,
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            } else {
                aether_messaging::pins::pin_message(
                    &state_clone.store,
                    conversation_id,
                    message_id,
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            }
            let frame =
                aether_messaging::pins::current_pin_state(&state_clone.store, conversation_id)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
            let envelope = aether_messaging::envelope::Envelope::for_pin_state(
                state_clone.local_peer_id.clone(),
                frame,
            );
            fan_out_envelope(&state_clone, conversation_id, &envelope);
            Ok(())
        })();
        match result {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_messages(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });
}

fn wire_telegram_schedule(app: &AppWindow, state: &Arc<AppState>) {
    // -- scheduled messages ---------------------------------------------
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_schedule_message(move |minutes| {
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            show_error(&weak, "select a chat first");
            return;
        };
        let text = weak
            .upgrade()
            .map_or_else(String::new, |app| app.get_message_input().to_string());
        let text = text.trim().to_string();
        if text.is_empty() {
            show_error(&weak, "type a message first, then schedule it");
            return;
        }
        let minutes: u64 = minutes.trim().parse().unwrap_or(60).clamp(1, 525_600);
        let reply_to = state_clone.reply_to.lock().ok().and_then(|guard| *guard);
        match aether_messaging::schedule::schedule_message(
            &state_clone.store,
            conversation_id,
            "text",
            &text,
            None,
            reply_to,
            now_millis().saturating_add(minutes.saturating_mul(60_000)),
        ) {
            Ok(_) => {
                clear_error(&weak);
                if let Ok(mut guard) = state_clone.reply_to.lock() {
                    *guard = None;
                }
                if let Ok(mut context) = state_clone.reply_context.lock() {
                    context.clear();
                }
                if let Some(app) = weak.upgrade() {
                    app.set_message_input(SharedString::from(""));
                    app.set_reply_context(SharedString::from(localise_ui("")));
                    let _ =
                        aether_messaging::drafts::clear_draft(&state_clone.store, conversation_id);
                    refresh_messages(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_cancel_scheduled(move |id| {
        match aether_messaging::schedule::cancel_scheduled(&state_clone.store, id.as_str()) {
            Ok(_) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_messages(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });
}

fn wire_telegram_folders(app: &AppWindow, state: &Arc<AppState>) {
    // -- folders + archive ----------------------------------------------
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_set_folder_filter(move |name| {
        if let Some(app) = weak.upgrade() {
            app.set_folder_filter(SharedString::from(name.as_str()));
            refresh_chats(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_move_chat_to_folder(move |chat_name, folder| {
        let Some(id) = conversation_id_for_chat(&state_clone, chat_name.as_str()) else {
            show_error(&weak, "unknown chat to move");
            return;
        };
        let folder = folder.trim();
        let result = if folder.is_empty() {
            aether_messaging::folders::move_conversation(&state_clone.store, &id.to_string(), None)
        } else {
            match aether_messaging::folders::validate_folder_name(folder) {
                Ok(validated) => aether_messaging::folders::move_conversation(
                    &state_clone.store,
                    &id.to_string(),
                    Some(&validated),
                ),
                Err(e) => {
                    show_error(&weak, &e.to_string());
                    return;
                }
            }
        };
        match result {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_chats(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_archive_chat(move |chat_name| {
        let Some(id) = conversation_id_for_chat(&state_clone, chat_name.as_str()) else {
            show_error(&weak, "unknown chat to archive");
            return;
        };
        let Some(record) = conversation_record(&state_clone, id) else {
            show_error(&weak, "unknown chat to archive");
            return;
        };
        match aether_messaging::folders::archive_conversation(
            &state_clone.store,
            &id.to_string(),
            !record.archived,
        ) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_chats(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_rename_folder(move |old_name, new_name| {
        match aether_messaging::folders::rename_folder(
            &state_clone.store,
            old_name.as_str(),
            new_name.as_str(),
        ) {
            Ok(_) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    // Follow the folder to its new name.
                    if let Ok(validated) =
                        aether_messaging::folders::validate_folder_name(new_name.as_str())
                    {
                        app.set_folder_filter(SharedString::from(validated));
                    }
                    refresh_chats(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_delete_folder(move |name| {
        match aether_messaging::folders::delete_folder(&state_clone.store, name.as_str()) {
            Ok(_) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    app.set_folder_filter(SharedString::from(""));
                    refresh_chats(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });
}

fn wire_telegram_search(app: &AppWindow, state: &Arc<AppState>) {
    // -- global DHT search ----------------------------------------------
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_search_peer(move |text| {
        let Some(peer_id) = aether_p2p::parse_endpoint_id(text.as_str()) else {
            if let Some(app) = weak.upgrade() {
                app.set_peer_search_status(SharedString::from(localise_ui(
                    "not a valid endpoint ID — paste the 64-hex-character ID",
                )));
                app.set_peer_search_result(SharedString::from(""));
                app.set_peer_search_invite(SharedString::from(""));
            }
            return;
        };
        let Some(dht) = state_clone.dht.lock().ok().and_then(|guard| guard.clone()) else {
            if let Some(app) = weak.upgrade() {
                app.set_peer_search_status(SharedString::from(localise_ui(
                    "DHT discovery is off — turn it on in Settings first",
                )));
                app.set_peer_search_result(SharedString::from(""));
                app.set_peer_search_invite(SharedString::from(""));
            }
            return;
        };
        if let Some(app) = weak.upgrade() {
            app.set_peer_search_status(SharedString::from(localise_ui("Searching the DHT…")));
        }
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        std::thread::spawn(move || {
            let found = state_for_done
                .runtime
                .block_on(aether_p2p::search_by_endpoint_id(&dht, peer_id));
            let _ = slint::invoke_from_event_loop(move || {
                let Some(app) = weak_for_done.upgrade() else {
                    return;
                };
                if let Some(result) = found {
                    let invite = aether_p2p::KnownPeerCache::format_invite_with_push(
                        &result.addr,
                        None,
                        result.push_endpoint.as_ref(),
                    );
                    let id_str = result.endpoint_id.to_string();
                    let short = &id_str[..8.min(id_str.len())];
                    app.set_peer_search_status(SharedString::from(localise_ui(format!(
                        "Found peer {short}…"
                    ))));
                    app.set_peer_search_result(SharedString::from(id_str));
                    app.set_peer_search_invite(SharedString::from(invite));
                } else {
                    app.set_peer_search_status(SharedString::from(localise_ui(
                        "No peer with that ID on the DHT",
                    )));
                    app.set_peer_search_result(SharedString::from(""));
                    app.set_peer_search_invite(SharedString::from(""));
                }
            });
        });
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_open_found_peer(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let invite = app.get_peer_search_invite().to_string();
        if invite.is_empty() {
            return;
        }
        // `add_contact` starts the handshake (blocking dial), so
        // it runs on a worker thread like the Contacts form.
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        let state_for_work = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || add_contact(&state_for_work, &invite, ""),
            move |app, result| match result {
                Ok(()) => {
                    clear_error(&weak_for_done);
                    refresh_chats(app, &state_for_done);
                    refresh_messages(app, &state_for_done);
                }
                Err(e) => show_error(&weak_for_done, &e.to_string()),
            },
        );
    });
}

fn wire_telegram_disappearing(app: &AppWindow, state: &Arc<AppState>) {
    // -- disappearing messages ------------------------------------------
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_set_disappearing_timer(move |secs| {
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            show_error(&weak, "select a chat first");
            return;
        };
        let timer = u64::try_from(secs).ok();
        match aether_messaging::disappearing::set_timer(
            &state_clone.store,
            &conversation_id.to_string(),
            timer,
        ) {
            Ok(()) => {
                // Sync the change to the peer (Signal-style):
                // one side's timer is both sides' timer.
                if let Ok(peer_id) = state_clone.session.peer_of_conversation(conversation_id) {
                    if let Some(addr) = state_clone.peer_addr(&peer_id) {
                        let frame = aether_messaging::disappearing::DisappearingTimerFrame {
                            conversation_id,
                            timer_secs: timer,
                        };
                        if let Ok(custom) = frame.to_custom_frame() {
                            let _ = state_clone.node_tx.try_send(NodeRequest::SendCustom {
                                addr,
                                conversation_id,
                                frame: custom,
                            });
                        }
                    }
                }
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_messages(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });
}

/// Plain-language status line for a failed GPS fix request, for
/// the location panel. Every failure falls back to manual entry;
/// none of these messages promises a coordinate.
fn gps_fix_error_message(error: aether_messaging::location::LocationFixError) -> &'static str {
    use aether_messaging::location::LocationFixError;
    match error {
        LocationFixError::NoPermission => {
            "Location permission is off — allow Location for aether in Android Settings, then tap “Use my location” again."
        }
        LocationFixError::LocationDisabled => {
            "Location is off — turn on Location in Android Settings, then tap “Use my location” again."
        }
        LocationFixError::Timeout => {
            "No GPS fix in 20 s — move somewhere with a clear view of the sky and try again, or paste coordinates instead."
        }
        LocationFixError::NoFix => {
            "Could not get a location fix — try again, or paste coordinates instead."
        }
        LocationFixError::Unavailable => {
            "GPS is not available on this device — paste coordinates instead; they will be shared as manual, never as GPS."
        }
    }
}

/// "Use my location": fetch one real GPS fix (Android) and fill
/// the fields with it. The fix runs on a worker thread — the
/// helper blocks up to the timeout — and the UI thread stays
/// free. Desktop has no GPS source: the request fails with
/// Unavailable and the status line says so, honestly.
fn wire_location_gps_fix(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_request_gps_fix(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        // Android only: the location permission is requested on
        // demand, not at startup. When it is not granted yet, ask
        // for it and tell the user to tap again after allowing
        // it — the dialog's result is not forwarded to Rust, so
        // there is nothing to wait on here.
        #[cfg(target_os = "android")]
        {
            if !crate::android::location_permission_granted() {
                crate::android::request_location_permission();
                app.set_location_status(SharedString::from(localise_ui(
                    "Location permission requested — allow Location for aether, then tap “Use my location” again.",
                )));
                return;
            }
        }
        app.set_location_status(SharedString::from(localise_ui("Getting GPS fix…")));
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || crate::android::request_gps_fix(crate::android::GPS_FIX_TIMEOUT_MILLIS),
            move |app, result| {
                match result {
                    Ok(fix) => {
                        if let Ok(mut pending) = state_for_done.pending_location_fix.lock() {
                            *pending = Some(fix);
                        }
                        app.set_location_lat(SharedString::from(format!("{:.6}", fix.lat)));
                        app.set_location_lon(SharedString::from(format!("{:.6}", fix.lon)));
                        app.set_location_status(SharedString::from(localise_ui(format!(
                            "{} fix ±{:.0} m — tap a duration below to share it, or edit the coordinates to share them as manual instead.",
                            fix.source_label(),
                            fix.accuracy_meters
                        ))));
                        clear_error(&weak_for_done);
                    }
                    Err(error) => {
                        app.set_location_status(SharedString::from(localise_ui(gps_fix_error_message(error))));
                    }
                }
            },
        );
    });
}

fn wire_telegram_location(app: &AppWindow, state: &Arc<AppState>) {
    // -- live location ----------------------------------------------------
    wire_location_gps_fix(app, state);

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_share_live_location(move |duration_secs| {
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            show_error(&weak, "select a chat first");
            return;
        };
        let Some(app) = weak.upgrade() else {
            return;
        };
        let Ok(lat) = app.get_location_lat().trim().parse::<f64>() else {
            show_error(&weak, "enter a latitude, e.g. 23.8103");
            return;
        };
        let Ok(lon) = app.get_location_lon().trim().parse::<f64>() else {
            show_error(&weak, "enter a longitude, e.g. 90.4125");
            return;
        };
        // A stored GPS fix applies only when the fields still
        // hold its coordinates: editing the fields after a fix
        // falls back to manual, so a fix can never silently
        // become a different position. Manual coordinates carry
        // no measured accuracy: record the maximum, so receivers
        // never mistake them for a GPS fix.
        let pending_fix = state_clone
            .pending_location_fix
            .lock()
            .ok()
            .and_then(|guard| *guard)
            .filter(|fix| fix.matches(lat, lon));
        let share = match pending_fix {
            Some(fix) => LiveLocationShare::start_share_from_fix(
                conversation_id,
                state_clone.local_peer_id.clone(),
                fix,
                u64::try_from(duration_secs).unwrap_or(0),
                now_millis(),
            ),
            None => LiveLocationShare::start_share(
                conversation_id,
                state_clone.local_peer_id.clone(),
                lat,
                lon,
                aether_messaging::MAX_LOCATION_ACCURACY_METERS,
                u64::try_from(duration_secs).unwrap_or(0),
                now_millis(),
            ),
        };
        let share = match share {
            Ok(share) => share,
            Err(e) => {
                show_error(&weak, &e.to_string());
                return;
            }
        };
        // The fix is single-use: a later share re-checks the
        // fields against a fresh fix instead of reusing this one.
        if let Ok(mut pending) = state_clone.pending_location_fix.lock() {
            *pending = None;
        }
        app.set_location_status(SharedString::from(localise_ui("")));
        let Ok((kind, payload)) = share.to_frame_payload() else {
            show_error(&weak, "could not encode live location");
            return;
        };
        let envelope = aether_messaging::envelope::Envelope::for_custom(
            state_clone.local_peer_id.clone(),
            conversation_id,
            aether_messaging::envelope::CustomFrame {
                kind,
                payload_json: payload,
            },
        );
        fan_out_envelope(&state_clone, conversation_id, &envelope);
        if let Ok(mut tracker) = state_clone.location_tracker.lock() {
            tracker.start(share);
        }
        clear_error(&weak);
        refresh_messages(&app, &state_clone);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_stop_live_location(move |share_id| {
        let Ok(id) = Uuid::parse_str(share_id.as_str()) else {
            show_error(&weak, "invalid share id");
            return;
        };
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            return;
        };
        if let Ok(mut tracker) = state_clone.location_tracker.lock() {
            tracker.stop(id);
        }
        let payload = serde_json::json!({ "share_id": id.to_string() }).to_string();
        let envelope = aether_messaging::envelope::Envelope::for_custom(
            state_clone.local_peer_id.clone(),
            conversation_id,
            aether_messaging::envelope::CustomFrame {
                kind: "live_location_stop".to_string(),
                payload_json: payload,
            },
        );
        fan_out_envelope(&state_clone, conversation_id, &envelope);
        if let Some(app) = weak.upgrade() {
            refresh_messages(&app, &state_clone);
        }
    });
}

fn wire_telegram_video_notes(app: &AppWindow, state: &Arc<AppState>) {
    // -- video notes ------------------------------------------------------
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_pick_video_note(move || {
        toggle_video_note_record(&weak, &state_clone);
    });
}

fn wire_telegram_groups(app: &AppWindow, state: &Arc<AppState>) {
    // -- channels + group roles -------------------------------------------
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_create_channel(move |name| {
        let members: Vec<String> = state_clone
            .group_draft_members
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        // Like `create_group`: key distribution blocks on each
        // dial, so this runs on a worker thread.
        let name = name.to_string();
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        let state_for_work = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || create_channel(&state_for_work, name.as_str(), members),
            move |app, result| match result {
                Ok(conversation) => {
                    clear_error(&weak_for_done);
                    if let Ok(mut draft) = state_for_done.group_draft_members.lock() {
                        draft.clear();
                    }
                    if let Ok(mut draft_id) = state_for_done.group_draft_id.lock() {
                        *draft_id = None;
                    }
                    app.set_group_name_input(SharedString::from(""));
                    app.set_group_editing_id(SharedString::from(""));
                    app.set_current_chat(SharedString::from(conversation.title));
                    refresh_chats(app, &state_for_done);
                    refresh_messages(app, &state_for_done);
                    refresh_groups(app, &state_for_done);
                }
                Err(e) => show_error(&weak_for_done, &e.to_string()),
            },
        );
    });
}

fn wire_telegram_roles(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_promote_member(move |group_id, peer_id| {
        let Ok(id) = Uuid::parse_str(group_id.as_str()) else {
            show_error(&weak, "invalid group id");
            return;
        };
        match apply_group_role(&state_clone, id, peer_id.as_str(), GroupRoleAction::Promote) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_groups(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_demote_member(move |group_id, peer_id| {
        let Ok(id) = Uuid::parse_str(group_id.as_str()) else {
            show_error(&weak, "invalid group id");
            return;
        };
        match apply_group_role(&state_clone, id, peer_id.as_str(), GroupRoleAction::Demote) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_groups(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_transfer_ownership(move |group_id, peer_id| {
        let Ok(id) = Uuid::parse_str(group_id.as_str()) else {
            show_error(&weak, "invalid group id");
            return;
        };
        match apply_group_role(
            &state_clone,
            id,
            peer_id.as_str(),
            GroupRoleAction::Transfer,
        ) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_groups(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_convert_to_channel(move |group_id| {
        let Ok(id) = Uuid::parse_str(group_id.as_str()) else {
            show_error(&weak, "invalid group id");
            return;
        };
        match convert_group_kind(&state_clone, id, true) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_chats(&app, &state_clone);
                    refresh_groups(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_convert_to_group(move |group_id| {
        let Ok(id) = Uuid::parse_str(group_id.as_str()) else {
            show_error(&weak, "invalid group id");
            return;
        };
        match convert_group_kind(&state_clone, id, false) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_chats(&app, &state_clone);
                    refresh_groups(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });
}

/// Channel-settings status line (EN/BN pair, never via the
/// English-keyed localisation map).
fn set_channel_status(app: &AppWindow, state: &AppState, en: &str, bn: &str) {
    app.set_channel_settings_status(SharedString::from(tr(state, en, bn)));
}

/// Wire the channel-settings card: visibility / join-policy /
/// comments toggles (owner), pending approve/reject (admin,
/// approve auto-distributes the group key), join-link
/// copy/revoke, and subscriber/admin management. Every action
/// is re-checked in the channel core; button visibility is
/// never the enforcement.
fn wire_channel_settings(app: &AppWindow, state: &Arc<AppState>) {
    use aether_messaging::channels_v2::{ChannelVisibility, JoinPolicy};

    // Owner toggles (no dialling: synchronous).
    macro_rules! toggle {
        ($on:ident, $apply:expr) => {{
            let weak = app.as_weak();
            let state_clone = state.clone();
            app.$on(move |channel_id, value| {
                let caller = state_clone.local_peer_id.clone();
                let apply: fn(&mut aether_messaging::channels_v2::ChannelState, &str, bool) -> bool =
                    $apply;
                let saved = channel_app::update(&state_clone.store, channel_id.as_str(), |channel| {
                    apply(channel, &caller, value)
                });
                if let Some(app) = weak.upgrade() {
                    refresh_groups(&app, &state_clone);
                    if saved {
                        set_channel_status(&app, &state_clone, "Channel settings saved.", "চ্যানেল সেটিংস সংরক্ষিত হয়েছে।");
                    } else {
                        set_channel_status(
                    &app,
                    &state_clone,
                    "You are not allowed to make this change.",
                    "এই পরিবর্তনের অনুমতি নেই।",
                );
                    }
                }
            });
        }};
    }
    toggle!(on_channel_set_visibility, |channel, caller, public| {
        channel.set_visibility(
            caller,
            if public {
                ChannelVisibility::Public
            } else {
                ChannelVisibility::Private
            },
        )
    });
    toggle!(on_channel_set_join_policy, |channel, caller, open| {
        channel.set_join_policy(
            caller,
            if open {
                JoinPolicy::Open
            } else {
                JoinPolicy::Approval
            },
        )
    });
    toggle!(on_channel_set_comments, |channel, caller, enabled| {
        channel.set_comments_enabled(caller, enabled)
    });

    // Approve / reject: key distribution dials, so background.
    macro_rules! decision {
        ($on:ident, $work:expr, $en:expr, $bn:expr) => {{
            let weak = app.as_weak();
            let state_clone = state.clone();
            app.$on(move |channel_id, peer_id| {
                let Ok(id) = Uuid::parse_str(channel_id.as_str()) else {
                    show_error(&weak, "invalid channel id");
                    return;
                };
                let peer = peer_id.to_string();
                let weak_for_done = weak.clone();
                let state_for_done = state_clone.clone();
                let state_for_work = state_clone.clone();
                let work: fn(&AppState, Uuid, &str) -> anyhow::Result<()> = $work;
                run_in_background(
                    weak.clone(),
                    move || work(&state_for_work, id, &peer),
                    move |app, result| match result {
                        Ok(()) => {
                            clear_error(&weak_for_done);
                            refresh_groups(app, &state_for_done);
                            set_channel_status(app, &state_for_done, $en, $bn);
                        }
                        Err(e) => show_error(&weak_for_done, &e.to_string()),
                    },
                );
            });
        }};
    }
    decision!(
        on_channel_approve_join,
        approve_channel_join,
        "Approved; the group key is being sent (it waits for their handshake if they are offline).",
        "অনুমোদন হয়েছে; গ্রুপ কী পাঠানো হচ্ছে (অফলাইন থাকলে হ্যান্ডশেকের পর যাবে)।"
    );
    decision!(
        on_channel_reject_join,
        reject_channel_join,
        "Join request rejected.",
        "যোগদানের অনুরোধ প্রত্যাখ্যান করা হয়েছে।"
    );

    // Join link copy (admins only: the link carries the secret).
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_channel_copy_join_link(move |channel_id| {
        let link = channel_app::state_for(&state_clone.store, channel_id.as_str())
            .filter(|channel| channel.is_admin(&state_clone.local_peer_id))
            .map(|channel| channel.join_link());
        if let Some(app) = weak.upgrade() {
            match link {
                Some(link) if copy_text_to_clipboard(&link) => set_channel_status(
                    &app,
                    &state_clone,
                    "Join link copied to clipboard.",
                    "যোগদানের লিংক ক্লিপবোর্ডে কপি হয়েছে।",
                ),
                Some(_) => set_channel_status(
                    &app,
                    &state_clone,
                    "Copy didn't work — select the link and copy it manually.",
                    "কপি হয়নি — লিংকটি নির্বাচন করে নিজে কপি করুন।",
                ),
                None => set_channel_status(
                    &app,
                    &state_clone,
                    "You are not allowed to make this change.",
                    "এই পরিবর্তনের অনুমতি নেই।",
                ),
            }
        }
    });

    // Revoke link: rotate the secret; old links stop working.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_channel_revoke_join_link(move |channel_id| {
        let caller = state_clone.local_peer_id.clone();
        let secret = new_join_secret();
        let saved = channel_app::update(&state_clone.store, channel_id.as_str(), |channel| {
            channel.rotate_join_secret(&caller, secret)
        });
        if let Some(app) = weak.upgrade() {
            refresh_groups(&app, &state_clone);
            if saved {
                set_channel_status(
                    &app,
                    &state_clone,
                    "Old link revoked; a new link was created.",
                    "পুরনো লিংক বাতিল হয়েছে; নতুন লিংক তৈরি হয়েছে।",
                );
            } else {
                set_channel_status(
                    &app,
                    &state_clone,
                    "You are not allowed to make this change.",
                    "এই পরিবর্তনের অনুমতি নেই।",
                );
            }
        }
    });

    // Admin promote/demote reuse the group-role path, which now
    // also syncs the channel state.
    macro_rules! role {
        ($on:ident, $action:expr) => {{
            let weak = app.as_weak();
            let state_clone = state.clone();
            app.$on(move |channel_id, peer_id| {
                let Ok(id) = Uuid::parse_str(channel_id.as_str()) else {
                    show_error(&weak, "invalid channel id");
                    return;
                };
                match apply_group_role(&state_clone, id, peer_id.as_str(), $action) {
                    Ok(()) => {
                        clear_error(&weak);
                        if let Some(app) = weak.upgrade() {
                            refresh_groups(&app, &state_clone);
                            set_channel_status(&app, &state_clone, "Channel settings saved.", "চ্যানেল সেটিংস সংরক্ষিত হয়েছে।");
                        }
                    }
                    Err(e) => show_error(&weak, &e.to_string()),
                }
            });
        }};
    }
    role!(on_channel_make_admin, GroupRoleAction::Promote);
    role!(on_channel_remove_admin, GroupRoleAction::Demote);

    // Remove / ban subscriber: key rotation dials, background.
    macro_rules! remove {
        ($on:ident, $ban:expr) => {{
            let weak = app.as_weak();
            let state_clone = state.clone();
            app.$on(move |channel_id, peer_id| {
                let Ok(id) = Uuid::parse_str(channel_id.as_str()) else {
                    show_error(&weak, "invalid channel id");
                    return;
                };
                let peer = peer_id.to_string();
                let weak_for_done = weak.clone();
                let state_for_done = state_clone.clone();
                let state_for_work = state_clone.clone();
                run_in_background(
                    weak.clone(),
                    move || remove_channel_subscriber(&state_for_work, id, &peer, $ban),
                    move |app, result| match result {
                        Ok(()) => {
                            clear_error(&weak_for_done);
                            refresh_chats(app, &state_for_done);
                            refresh_groups(app, &state_for_done);
                            set_channel_status(app, &state_for_done, "Channel settings saved.", "চ্যানেল সেটিংস সংরক্ষিত হয়েছে।");
                        }
                        Err(e) => show_error(&weak_for_done, &e.to_string()),
                    },
                );
            });
        }};
    }
    remove!(on_channel_remove_subscriber, false);
    remove!(on_channel_ban_subscriber, true);
}

/// Remove (or ban) a channel subscriber: permission is checked
/// against the channel core first, then the group key rotates
/// (`remove_group_member`) so they cannot read later posts,
/// then the channel state is updated.
///
/// # Errors
///
/// Returns an error when the caller may not remove this peer.
fn remove_channel_subscriber(
    state: &AppState,
    channel_id: Uuid,
    peer: &str,
    ban: bool,
) -> anyhow::Result<()> {
    let channel = channel_app::state_for(&state.store, &channel_id.to_string())
        .ok_or_else(|| anyhow::anyhow!("unknown channel"))?;
    let caller = &state.local_peer_id;
    let owner = channel.meta.as_ref().map(|meta| meta.owner_id.as_str());
    if !channel.is_admin(caller)
        || Some(peer) == owner
        || (channel.is_admin(peer) && Some(caller.as_str()) != owner)
    {
        anyhow::bail!("you are not allowed to remove this subscriber");
    }
    // Rotate + redistribute to the remaining members. A legacy
    // session group may not know the peer; the channel-state
    // update below still stands.
    let _ = remove_group_member(state, channel_id, peer);
    let caller = state.local_peer_id.clone();
    let peer_owned = peer.to_string();
    let updated = channel_app::update(&state.store, &channel_id.to_string(), |channel| {
        if ban {
            channel.ban(&caller, &peer_owned)
        } else {
            channel.remove_subscriber(&caller, &peer_owned)
        }
    });
    if !updated {
        anyhow::bail!("subscriber could not be removed from channel state");
    }
    Ok(())
}

fn wire_telegram_gifs(app: &AppWindow, state: &Arc<AppState>) {
    // -- save a GIF ---------------------------------------------------------
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_save_gif(move |name| {
        let Some(entry) = bundled_gifs()
            .into_iter()
            .find(|gif| gif.file_name == name.as_str())
        else {
            show_error(&weak, "unknown GIF");
            return;
        };
        let path = state_clone.data_dir.join(aether_media::SAVED_GIFS_FILE);
        match aether_media::GifCollection::load(&path).and_then(|mut collection| {
            collection.add(&entry.media_id, &entry.tags)?;
            collection.save()
        }) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    app.set_status_text(SharedString::from(localise_ui(format!(
                        "Saved GIF {}",
                        entry.file_name
                    ))));
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });
}

/// Add a contact from an invite string and open a conversation.
/// A v2 invite carries the peer's identity fingerprint, so the
/// safety number is computed from it right away and stored with
/// the contact; a v1 invite has no fingerprint, so the number stays
/// unavailable until the fingerprint is exchanged (never faked).
/// The handshake starts in the background once the peer's public
/// identity arrives.
///
/// # Errors
///
/// Returns an error when the invite is malformed or the store fails.
fn add_contact(state: &AppState, invite: &str, name: &str) -> anyhow::Result<()> {
    // Signal-style username link: unwrap to the invite inside
    // (the trust anchor) and default the display name to the
    // username. A bare username resolves only through an
    // Everyone-mode DHT claim: self-consistent (endpoint-signed,
    // fingerprint-carrying) but squattable, since no server
    // enforces uniqueness. The contact therefore stays
    // unverified and the safety number must be checked — the
    // same posture as a first invite, never silently trusted.
    let mut link_username = String::new();
    let invite_owned;
    let invite = if aether_messaging::is_username_link(invite) {
        let link = aether_messaging::parse_username_link(invite)
            .map_err(|e| anyhow::anyhow!("{}", e.message()))?;
        link_username = link.username.to_string();
        invite_owned = link.invite_text;
        &invite_owned
    } else if let Ok(username) = aether_messaging::Username::parse(invite) {
        let resolved = state
            .runtime
            .block_on(rendezvous_app::resolve_username(state, &username))?;
        link_username = username.to_string();
        let endpoint_id = iroh::EndpointId::from_bytes(&resolved.claim.endpoint_id)
            .map_err(|e| anyhow::anyhow!("username claim has a bad endpoint id: {e}"))?;
        let mut addr = iroh::EndpointAddr::new(endpoint_id);
        // LAN candidates first, as in endpoint ranking; with no
        // candidate the endpoint id alone still dials through
        // DHT address lookup.
        let mut candidates = resolved.candidates;
        candidates.sort_by_key(|addr| !aether_messaging::prekey_dht::is_lan_candidate(*addr.ip()));
        if let Some(candidate) = candidates.first() {
            addr = addr.with_ip_addr(std::net::SocketAddr::V4(*candidate));
        }
        warn!(
            "contact added from bare username {username}: claim is self-consistent but squattable; contact stays unverified, safety number check owed"
        );
        invite_owned = invite_text_for(&addr, Some(&resolved.claim.fingerprint));
        &invite_owned
    } else {
        invite
    };
    let name = if name.is_empty() && !link_username.is_empty() {
        &link_username
    } else {
        name
    };
    let parsed = KnownPeerCache::parse_invite_full(invite)
        .map_err(|e| anyhow::anyhow!("invalid invite: {e}"))?;
    let safety_number = parsed.safety_number_against(&state.fingerprint);
    let addr = parsed.addr;
    let peer_id = addr.id.to_string();
    if let Some(fingerprint) = &parsed.identity_fingerprint {
        record_expected_fingerprint(state, &peer_id, fingerprint);
    }
    let display_name = if name.is_empty() {
        peer_id.chars().take(12).collect()
    } else {
        name.to_string()
    };
    state.store.put_contact(&ContactRecord {
        peer_id: peer_id.clone(),
        display_name: display_name.clone(),
        safety_number,
        verified: false,
        blocked: false,
        // The invite may carry the peer's push endpoint: keep
        // it on the contact record (and in the push manager)
        // so a queued message to them can wake their
        // distributor without a fresh DHT lookup first.
        push_endpoint: parsed
            .push_endpoint
            .as_ref()
            .and_then(PushEndpoint::to_user_data_string),
        created_millis: now_millis(),
    })?;
    if let Some(endpoint) = &parsed.push_endpoint {
        state.push.set_peer_endpoint(&peer_id, endpoint.clone());
    }
    let conversation = state
        .session
        .create_direct_conversation(&peer_id, &display_name)?;
    if let Ok(mut current) = state.current_conversation.lock() {
        *current = Some(conversation.id);
    }
    // Snapshot the expected fingerprints first (outside the
    // `known_peers` lock): persisting a peer re-encodes its invite,
    // and the v2 fingerprint must survive the round trip — a
    // fingerprint dropped here would only be recoverable from
    // `peer-fingerprints.json`.
    let fingerprints = state
        .expected_fingerprints
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();
    if let Ok(mut peers) = state.known_peers.lock() {
        peers.insert(peer_id.clone(), addr);
        let text: HashMap<String, String> = peers
            .iter()
            .map(|(id, addr)| {
                let fingerprint = fingerprints.get(id).map(String::as_str);
                (id.clone(), invite_text_for(addr, fingerprint))
            })
            .collect();
        if let Err(e) = save_known_peers(&state.store, &state.data_dir, &text) {
            warn!("could not persist known peers: {e}");
        }
    }
    // The address is recorded above, so the handshake (and the
    // identity exchange that precedes it) can start now.
    establish_peer_session(state, &peer_id)?;
    info!("contact added: {display_name} ({peer_id})");
    Ok(())
}

/// Bridge a callback-based robius picker call into a blocking one.
///
/// The picker dialog runs on its own thread (desktop) or activity
/// (Android) and its completion callback arrives on a background
/// thread, so blocking the caller here cannot deadlock the dialog:
/// on Android the result is delivered by the JVM main thread, which
/// is not the Slint UI thread. Returns the callback's value, or an
/// error when the picker could not be opened (e.g. another picker
/// is already open) or closed without answering.
fn run_picker_blocking<T: Send + 'static>(
    launch: impl FnOnce(std::sync::mpsc::Sender<anyhow::Result<T>>) -> robius_file_picker::Result<()>,
) -> anyhow::Result<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    launch(tx).map_err(|e| anyhow::anyhow!("could not open the file picker: {e}"))?;
    rx.recv()
        .map_err(|_| anyhow::anyhow!("the file picker closed without answering"))?
}

/// Map a picker completion to a local file: `Ok(None)` when the user
/// cancelled, `Err` when the picker failed, and otherwise the picked
/// file resolved to a real filesystem path. On Android the picked
/// file is a `content://` URI, so this streams it into a temp file
/// in the app's cache dir; the returned `LocalFile` owns that temp
/// copy and deletes it on drop, so callers must keep it alive until
/// they have read the bytes. On desktop the path is the real file
/// and nothing is copied.
fn local_file_from_picked(
    result: robius_file_picker::Result<Option<robius_file_picker::PickedFile>>,
) -> anyhow::Result<Option<robius_file_picker::LocalFile>> {
    match result {
        Ok(Some(picked)) => picked
            .into_local_file()
            .map(Some)
            .map_err(|e| anyhow::anyhow!("could not read the picked file: {e}")),
        Ok(None) => Ok(None),
        Err(e) => Err(anyhow::anyhow!("file picker failed: {e}")),
    }
}

/// Open the native file picker to choose one file to send, honouring
/// the audio filter for voice messages. Desktop shows the native
/// file dialog; Android shows the system document picker. Returns
/// `Ok(None)` when the user cancels.
fn pick_file_to_send(
    force_kind: Option<&str>,
) -> anyhow::Result<Option<robius_file_picker::LocalFile>> {
    let mut dialog = robius_file_picker::FileDialog::new();
    if force_kind == Some("voice") {
        dialog = dialog.add_filter("Audio", &["opus", "ogg", "wav", "mp3", "flac", "m4a"]);
    }
    run_picker_blocking(|tx| {
        dialog.pick_file(move |result| {
            let _ = tx.send(local_file_from_picked(result));
        })
    })
}

/// Open the native file picker to choose a backup file to import.
/// Returns `Ok(None)` when the user cancels; see
/// `local_file_from_picked` for what the returned file is.
fn pick_backup_file() -> anyhow::Result<Option<robius_file_picker::LocalFile>> {
    run_picker_blocking(|tx| {
        robius_file_picker::FileDialog::new().pick_file(move |result| {
            let _ = tx.send(local_file_from_picked(result));
        })
    })
}

/// Save backup bytes with the native save picker, suggesting the
/// default file name. Desktop shows the native save dialog; Android
/// 10+ saves straight to Downloads via `MediaStore`, Android 8/9
/// shows the document picker. Returns `Ok(true)` when the bytes
/// were saved and `Ok(false)` when the user cancelled.
fn save_backup_bytes(bytes: Vec<u8>) -> anyhow::Result<bool> {
    run_picker_blocking(|tx| {
        robius_file_picker::FileDialog::new()
            .set_file_name(&format!(
                "aether-backup-{:04}-{:02}-{:02}.yzbak",
                civil_date((now_millis() / 86_400_000) as i64).0,
                civil_date((now_millis() / 86_400_000) as i64).1,
                civil_date((now_millis() / 86_400_000) as i64).2
            ))
            .save_data(bytes, move |result| {
                let saved = match result {
                    Ok(Some(_file)) => Ok(true),
                    Ok(None) => Ok(false),
                    Err(e) => Err(anyhow::anyhow!("could not save the backup: {e}")),
                };
                let _ = tx.send(saved);
            })
    })
}

/// Open a file dialog and send the chosen file as a media message.
///
/// The picker blocks in `rx.recv()` for as long as the user spends
/// in the system picker, and the send dials the peer once per 64 KiB
/// chunk (`send_envelope` blocks on each dial): both used to run on
/// the UI thread. Both now run on a worker thread; the UI thread
/// only refreshes on success.
fn pick_and_send(weak: &Weak<AppWindow>, state: &Arc<AppState>, force_kind: Option<&str>) {
    let force_kind = force_kind.map(str::to_string);
    set_busy(weak, "Picking file…");
    let weak_for_done = weak.clone();
    let state_for_work = state.clone();
    let state_for_done = state.clone();
    run_in_background(
        weak.clone(),
        move || -> anyhow::Result<bool> {
            let local = pick_file_to_send(force_kind.as_deref())?;
            let Some(local) = local else {
                return Ok(false);
            };
            // `local` stays alive until `send_media_message` has
            // read the bytes; on Android that is when the staged
            // temp copy is deleted.
            let path = local.path();
            let kind = force_kind.as_deref().unwrap_or_else(|| kind_for_path(path));
            send_media_message(&state_for_work, path, kind)?;
            Ok(true)
        },
        move |app, result| {
            clear_busy(&weak_for_done);
            match result {
                Ok(true) => {
                    clear_error(&weak_for_done);
                    refresh_chats(app, &state_for_done);
                    refresh_messages(app, &state_for_done);
                }
                Ok(false) => {}
                Err(e) => show_error(&weak_for_done, &e.to_string()),
            }
        },
    );
}

/// Send a shipped sticker or GIF asset as a media message. The
/// bytes come from the APK's `assets/` on Android (see
/// [`asset_bytes`]) and from the crate directory on desktop.
///
/// The send dials the peer once per 64 KiB chunk (`send_envelope`
/// blocks on each dial): it used to run on the UI thread and now
/// runs on a worker thread; the UI thread only refreshes on
/// success.
fn send_asset(weak: &Weak<AppWindow>, state: &Arc<AppState>, subdir: &str, name: &str, kind: &str) {
    let subdir = subdir.to_string();
    let name = name.to_string();
    let kind = kind.to_string();
    let weak_for_done = weak.clone();
    let state_for_work = state.clone();
    let state_for_done = state.clone();
    run_in_background(
        weak.clone(),
        move || -> anyhow::Result<()> {
            let bytes = asset_bytes(&subdir, &name)?;
            send_media_bytes(&state_for_work, &name, &bytes, &kind, None)
        },
        move |app, result| match result {
            Ok(()) => {
                clear_error(&weak_for_done);
                refresh_chats(app, &state_for_done);
                refresh_messages(app, &state_for_done);
            }
            Err(e) => show_error(&weak_for_done, &e.to_string()),
        },
    );
}

// ---------------------------------------------------------------------------
// Voice notes: record (microphone -> Opus) and playback
// ---------------------------------------------------------------------------

/// Maximum voice-note length: 10 minutes (Telegram parity;
/// the old 2-minute cap cut real voice messages short).
const MAX_VOICE_SECONDS: u64 = 600;

/// Start recording a voice note in the current chat, or stop the
/// recording in progress and send it. This is the Voice button's
/// toggle: tap once to record from the real microphone
/// (`AudioDevice` + Opus), tap again to stop and send the note as
/// a voice message. Picking an existing audio file is still
/// available through the File button.
///
/// # Errors
///
/// Starting fails with no chat selected or no microphone; stopping
/// never fails (the capture thread finishes and sends on its own).
pub fn toggle_voice_record(weak: &Weak<AppWindow>, state: &Arc<AppState>) {
    if state
        .voice_recording
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(|recording| Arc::clone(&recording.stop)))
        .is_some()
    {
        // Stop: the capture thread sees the flag, encodes what it
        // has and sends the note.
        if let Ok(guard) = state.voice_recording.lock() {
            if let Some(recording) = guard.as_ref() {
                recording.stop.store(true, Ordering::SeqCst);
            }
        }
        if let Some(app) = weak.upgrade() {
            app.set_voice_recording(false);
            app.set_voice_recording_text(SharedString::from(localise_ui("")));
            app.set_busy_text(SharedString::from(localise_ui("Finishing voice note…")));
        }
        return;
    }
    let Some(conversation_id) = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
    else {
        show_error(weak, "select a chat first, then record a voice note");
        return;
    };
    let _ = conversation_id;
    let device = match AudioDevice::new() {
        Ok(device) => device,
        Err(e) => {
            show_error(weak, &format!("no microphone available for recording: {e}"));
            return;
        }
    };
    if !device.has_input() {
        show_error(weak, "no microphone available for recording");
        return;
    }
    let stop = Arc::new(AtomicBool::new(false));
    if let Ok(mut guard) = state.voice_recording.lock() {
        *guard = Some(VoiceRecording {
            stop: Arc::clone(&stop),
            started_millis: now_millis(),
        });
    }
    if let Some(app) = weak.upgrade() {
        app.set_voice_recording(true);
        app.set_voice_recording_text(SharedString::from(localise_ui("Recording… 0:00 / 10:00")));
        app.set_busy_text(SharedString::from(localise_ui(
            "Recording voice note — tap Voice again to stop & send",
        )));
    }
    let state_clone = state.clone();
    let weak_clone = weak.clone();
    std::thread::spawn(move || {
        record_voice_note(&state_clone, &weak_clone, device, stop);
    });
}

/// Capture thread for one voice note: read 20 ms frames, resample
/// to 48 kHz when needed, encode Opus, and on stop send the framed
/// packets as a voice message in the (then-current) chat.
//
// The stop flag is moved into the spawned thread, so passing the
// `Arc` by value is the point, not a needless copy.
#[allow(clippy::needless_pass_by_value)]
fn record_voice_note(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    mut device: AudioDevice,
    stop: Arc<AtomicBool>,
) {
    let started = now_millis();
    let channels_in = device.input_channels();
    let rate_in = device.input_sample_rate();
    let mut opus = match OpusAudio::with_channels(if channels_in == 1 {
        opus::Channels::Mono
    } else {
        opus::Channels::Stereo
    }) {
        Ok(opus) => opus,
        Err(e) => {
            finish_recording_ui(state, weak, &format!("voice encoder failed: {e}"));
            return;
        }
    };
    let mut packets: Vec<Vec<u8>> = Vec::new();
    // One peak byte per 20 ms frame; five frames collapse into
    // one 100 ms waveform bucket at the end (see
    // `write_voice_waveform_sidecar`).
    let mut frame_peaks: Vec<u8> = Vec::new();
    while !stop.load(Ordering::SeqCst)
        && now_millis().saturating_sub(started) < MAX_VOICE_SECONDS * 1000
    {
        match device.capture_frame() {
            Ok(frame) => {
                let frame48 = resample_pcm_i16(&frame, rate_in, 48_000, channels_in);
                let peak = frame48
                    .iter()
                    .map(|sample| sample.unsigned_abs())
                    .max()
                    .unwrap_or(0);
                frame_peaks.push(u8::try_from(u32::from(peak) * 255 / 32_768).unwrap_or(u8::MAX));
                // Opus wants exactly 20 ms per channel (960 samples
                // at 48 kHz); a resampled frame can be a sample or
                // two short, so pad with silence rather than
                // dropping the frame.
                let want = 960 * usize::from(channels_in);
                let mut padded = frame48;
                padded.resize(want, 0);
                padded.truncate(want);
                match opus.encode_pcm(&padded) {
                    Ok(packet) => packets.push(packet),
                    Err(e) => {
                        warn!("voice encode failed: {e}");
                        break;
                    }
                }
            }
            Err(e) => {
                if !stop.load(Ordering::SeqCst) {
                    warn!("voice capture stopped: {e}");
                }
                break;
            }
        }
    }
    let waveform: Vec<u8> = frame_peaks
        .chunks(5)
        .map(|frames| *frames.iter().max().unwrap_or(&0))
        .collect();
    let channels_out: u8 = if channels_in == 1 { 1 } else { 2 };
    if packets.is_empty() {
        finish_recording_ui(state, weak, "voice note was empty — nothing sent");
        return;
    }
    let bytes = encode_voice_frames(&packets, channels_out);
    let name = format!("voice-note-{}.opus", Uuid::now_v7());
    let dir = state.data_dir.join("voice-notes");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join(&name);
    let stored_path = if std::fs::write(&path, &bytes).is_ok() {
        Some(path.to_string_lossy().into_owned())
    } else {
        None
    };
    match send_media_bytes(state, &name, &bytes, "voice", stored_path) {
        Ok(()) => {
            // Waveform sidecar: the message row was just stored,
            // so find its media id and persist the peaks under it
            // for `voice_waveform_for` to render.
            if let Some(conversation_id) = state
                .current_conversation
                .lock()
                .ok()
                .and_then(|guard| *guard)
            {
                write_voice_waveform_sidecar(state, conversation_id, &name, &waveform);
            }
            if let Ok(mut guard) = state.voice_recording.lock() {
                *guard = None;
            }
            let weak = weak.clone();
            let state_clone = state.clone();
            let _ = slint::invoke_from_event_loop(move || {
                clear_busy(&weak);
                if let Some(app) = weak.upgrade() {
                    app.set_voice_recording(false);
                    app.set_voice_recording_text(SharedString::from(localise_ui("")));
                    refresh_chats(&app, &state_clone);
                    refresh_messages(&app, &state_clone);
                }
            });
        }
        Err(e) => finish_recording_ui(state, weak, &format!("could not send voice note: {e}")),
    }
}

/// Clear the recording state and report a recording failure (or an
/// empty note) on the UI thread.
fn finish_recording_ui(state: &Arc<AppState>, weak: &Weak<AppWindow>, message: &str) {
    if let Ok(mut guard) = state.voice_recording.lock() {
        *guard = None;
    }
    let weak = weak.clone();
    let message = message.to_string();
    let _ = slint::invoke_from_event_loop(move || {
        clear_busy(&weak);
        if let Some(app) = weak.upgrade() {
            app.set_voice_recording(false);
            app.set_voice_recording_text(SharedString::from(localise_ui("")));
        }
        show_error(&weak, &message);
    });
}

/// Start recording a video note in the current chat, or stop the
/// recording in progress and send it. Mirrors the Voice button:
/// tap once to record from the camera (square VP8, 60 s cap),
/// tap again to stop and send the note as a video-note message.
///
/// # Errors
///
/// Starting fails with no chat selected or no camera; stopping
/// never fails (the capture thread finishes and sends on its own).
pub fn toggle_video_note_record(weak: &Weak<AppWindow>, state: &Arc<AppState>) {
    if state
        .video_note_recording
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(|recording| Arc::clone(&recording.stop)))
        .is_some()
    {
        // Stop: the capture thread sees the flag, encodes what it
        // has and sends the note.
        if let Ok(guard) = state.video_note_recording.lock() {
            if let Some(recording) = guard.as_ref() {
                recording.stop.store(true, Ordering::SeqCst);
            }
        }
        if let Some(app) = weak.upgrade() {
            app.set_video_note_recording(false);
            app.set_video_note_recording_text(SharedString::from(localise_ui("")));
            app.set_busy_text(SharedString::from(localise_ui("Finishing video note…")));
        }
        return;
    }
    if state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
        .is_none()
    {
        show_error(weak, "select a chat first, then record a video note");
        return;
    }
    let stop = Arc::new(AtomicBool::new(false));
    if let Ok(mut guard) = state.video_note_recording.lock() {
        *guard = Some(VideoRecording {
            stop: Arc::clone(&stop),
            started_millis: now_millis(),
        });
    }
    if let Some(app) = weak.upgrade() {
        app.set_video_note_recording(true);
        app.set_video_note_recording_text(SharedString::from(localise_ui(
            "Recording video note… 0:00 / 1:00",
        )));
        app.set_busy_text(SharedString::from(localise_ui(
            "Recording video note — tap Note again to stop & send",
        )));
    }
    let state_clone = state.clone();
    let weak_clone = weak.clone();
    std::thread::spawn(move || {
        record_video_note(&state_clone, &weak_clone, stop);
    });
}

/// Capture thread for one video note: drive the camera through
/// `VideoNoteRecorder` (square-cropped VP8, 60 s cap) until the
/// stop flag is set, then send the finished note as a `video_note`
/// media message in the (then-current) chat.
//
// The stop flag is moved into the spawned thread, so passing the
// `Arc` by value is the point, not a needless copy.
#[allow(clippy::needless_pass_by_value)]
fn record_video_note(state: &Arc<AppState>, weak: &Weak<AppWindow>, stop: Arc<AtomicBool>) {
    let capture = match create_camera_back() {
        Ok(capture) => capture,
        Err(e) => {
            finish_video_note_recording_ui(
                state,
                weak,
                &format!("no camera available for video notes: {e}"),
            );
            return;
        }
    };
    let mut recorder = match VideoNoteRecorder::new(capture) {
        Ok(recorder) => recorder,
        Err(e) => {
            finish_video_note_recording_ui(
                state,
                weak,
                &format!("video note recorder failed: {e}"),
            );
            return;
        }
    };
    let started = now_millis();
    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        if now_millis().saturating_sub(started) > (aether_media::VIDEO_NOTE_MAX_SECONDS + 5) * 1000
        {
            break;
        }
        match recorder.record_frame() {
            Ok(true) => std::thread::sleep(std::time::Duration::from_millis(10)),
            Ok(false) => break,
            Err(e) => {
                warn!("video note capture stopped: {e}");
                break;
            }
        }
    }
    match recorder.finish() {
        Ok(note) => {
            let bytes = note.to_bytes();
            let name = note.file_name();
            let dir = state.data_dir.join("video-notes");
            let _ = std::fs::create_dir_all(&dir);
            let path = dir.join(&name);
            let stored_path = if std::fs::write(&path, &bytes).is_ok() {
                Some(path.to_string_lossy().into_owned())
            } else {
                None
            };
            match send_media_bytes(
                state,
                &name,
                &bytes,
                aether_media::VIDEO_NOTE_KIND,
                stored_path,
            ) {
                Ok(()) => {
                    if let Ok(mut guard) = state.video_note_recording.lock() {
                        *guard = None;
                    }
                    let weak = weak.clone();
                    let state_clone = state.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        clear_busy(&weak);
                        if let Some(app) = weak.upgrade() {
                            app.set_video_note_recording(false);
                            app.set_video_note_recording_text(SharedString::from(localise_ui("")));
                            refresh_chats(&app, &state_clone);
                            refresh_messages(&app, &state_clone);
                        }
                    });
                }
                Err(e) => finish_video_note_recording_ui(
                    state,
                    weak,
                    &format!("could not send video note: {e}"),
                ),
            }
        }
        Err(e) => {
            finish_video_note_recording_ui(
                state,
                weak,
                &format!("video note encoding failed: {e}"),
            );
        }
    }
}

/// Clear the video-note recording state and report a recording
/// failure (or an empty note) on the UI thread.
fn finish_video_note_recording_ui(state: &AppState, weak: &Weak<AppWindow>, message: &str) {
    if let Ok(mut guard) = state.video_note_recording.lock() {
        *guard = None;
    }
    let weak = weak.clone();
    let message = message.to_string();
    let _ = slint::invoke_from_event_loop(move || {
        clear_busy(&weak);
        if let Some(app) = weak.upgrade() {
            app.set_video_note_recording(false);
            app.set_video_note_recording_text(SharedString::from(localise_ui("")));
        }
        show_error(&weak, &message);
    });
}

/// Play a voice-note message (tap again to stop). Recorded notes
/// are decoded Opus packet by packet; picked WAV files are played
/// from their PCM. Anything else is reported honestly — the file
/// is still saved on disk and can be opened externally.
pub fn toggle_voice_playback(weak: &Weak<AppWindow>, state: &Arc<AppState>, message_id: &str) {
    let already_playing = state
        .voice_playing
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(|playing| playing.message_id.clone()))
        == Some(message_id.to_string());
    if already_playing {
        if let Ok(guard) = state.voice_playing.lock() {
            if let Some(playing) = guard.as_ref() {
                playing.stop.store(true, Ordering::SeqCst);
            }
        }
        return;
    }
    let Ok(Some(message)) = state.store.get_message(message_id) else {
        show_error(weak, "voice note not found");
        return;
    };
    let Some(media_id) = message.media_id.clone() else {
        show_error(weak, "voice note has no audio attached");
        return;
    };
    let Ok(Some(media)) = state.store.get_media(&media_id) else {
        show_error(weak, "voice note audio is missing from the store");
        return;
    };
    let Some(path) = media.local_path.clone() else {
        show_error(weak, "voice note audio is not saved on this device yet");
        return;
    };
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) => {
            show_error(weak, &format!("could not read voice note audio: {e}"));
            return;
        }
    };
    let stop = Arc::new(AtomicBool::new(false));
    if let Ok(mut guard) = state.voice_playing.lock() {
        *guard = Some(VoicePlayback {
            stop: Arc::clone(&stop),
            message_id: message_id.to_string(),
        });
    }
    if let Some(app) = weak.upgrade() {
        refresh_messages(&app, state);
    }
    let state_clone = state.clone();
    let weak_clone = weak.clone();
    let message_id = message_id.to_string();
    std::thread::spawn(move || {
        play_voice_bytes(&state_clone, &weak_clone, &message_id, &bytes, stop);
    });
}

/// Playback thread: decode the bytes and queue PCM in real time.
//
// The stop flag is moved into the spawned thread, so passing the
// `Arc` by value is the point, not a needless copy.
#[allow(clippy::needless_pass_by_value)]
fn play_voice_bytes(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    message_id: &str,
    bytes: &[u8],
    stop: Arc<AtomicBool>,
) {
    let result = (|| -> anyhow::Result<()> {
        let device = AudioDevice::new()?;
        if !device.has_output() {
            anyhow::bail!("no audio output device for playback");
        }
        if bytes.starts_with(VOICE_MAGIC) {
            let (channels, packets) = decode_voice_frames(bytes)?;
            let mut opus = OpusAudio::with_channels(if channels == 1 {
                opus::Channels::Mono
            } else {
                opus::Channels::Stereo
            })?;
            for packet in &packets {
                if stop.load(Ordering::SeqCst) {
                    return Ok(());
                }
                let pcm = opus.decode_frame(packet)?;
                let per_channel = pcm.len() / usize::from(channels);
                device.play_pcm(&pcm)?;
                std::thread::sleep(Duration::from_millis(
                    u64::try_from(per_channel).unwrap_or(20) * 1000 / 48_000,
                ));
            }
            Ok(())
        } else if bytes.starts_with(b"RIFF") {
            let (samples, rate, channels) = parse_wav_pcm16(bytes)?;
            let samples48 = resample_pcm_i16(&samples, rate, 48_000, channels);
            let frame = 960 * usize::from(channels);
            for chunk in samples48.chunks(frame.max(1)) {
                if stop.load(Ordering::SeqCst) {
                    return Ok(());
                }
                device.play_pcm(chunk)?;
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(())
        } else {
            anyhow::bail!(
                "this audio format can't be played in-app on this device yet — only recorded voice notes and WAV files play here"
            )
        }
    })();
    if let Ok(mut guard) = state.voice_playing.lock() {
        *guard = None;
    }
    let weak = weak.clone();
    let state_clone = state.clone();
    let message_id = message_id.to_string();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            refresh_messages(&app, &state_clone);
        }
        if let Err(e) = result {
            show_error(&weak, &e.to_string());
        }
        let _ = message_id;
    });
}

// ---------------------------------------------------------------------------
// Video notes: in-bubble playback
// ---------------------------------------------------------------------------

/// Normalize a decoded video-note frame to RGBA8888: desktop
/// frames are I420 (converted with the media crate's helper),
/// Android frames are already RGBA. Returns `None` for an
/// unexpected pixel format or a frame whose bytes do not match
/// its dimensions.
fn video_frame_to_rgba(frame: &VideoFrame) -> Option<VideoFrame> {
    if frame.format == "RGBA" {
        let width = usize::try_from(frame.width).ok()?;
        let height = usize::try_from(frame.height).ok()?;
        if width == 0 || height == 0 || frame.data.len() != width * height * 4 {
            return None;
        }
        Some(frame.clone())
    } else if frame.format == "I420" {
        i420_to_rgba_frame(frame)
    } else {
        None
    }
}

/// Convert a decoded video-note frame to a Slint image. Call
/// only on the UI thread: `slint::Image` is not `Send`, so it
/// must never be built on a worker thread or stored in
/// `AppState` — the picture travels between threads as a
/// [`VideoFrame`] and is turned into an image here.
fn video_frame_to_image(frame: &VideoFrame) -> Option<Image> {
    let rgba = video_frame_to_rgba(frame)?;
    let buffer =
        SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&rgba.data, rgba.width, rgba.height);
    Some(Image::from_rgba8(buffer))
}

/// First-frame thumbnail of a video-note message, cached by
/// media id: decodes the keyframe once and reuses it on later
/// refreshes, so the bubble shows a still before playback.
/// Returns the default (empty) image when the note has no media,
/// no saved file, or does not decode.
fn video_note_thumbnail(state: &AppState, record: &MessageRecord) -> Image {
    let Some(media_id) = record.media_id.as_deref() else {
        return Image::default();
    };
    if let Ok(guard) = state.video_note_thumbs.lock() {
        if let Some(frame) = guard.get(media_id) {
            return video_frame_to_image(frame).unwrap_or_default();
        }
    }
    let frame = (|| {
        let media = state.store.get_media(media_id).ok().flatten()?;
        let path = media.local_path.as_deref()?;
        let bytes = std::fs::read(path).ok()?;
        let mut player = VideoNotePlayer::from_bytes(&bytes).ok()?;
        let frame = player.decode_next().ok().flatten()?;
        video_frame_to_rgba(&frame)
    })();
    let Some(frame) = frame else {
        return Image::default();
    };
    if let Ok(mut guard) = state.video_note_thumbs.lock() {
        guard.insert(media_id.to_string(), frame.clone());
    }
    video_frame_to_image(&frame).unwrap_or_default()
}

/// Player fields for one message row: playing flag, current
/// picture (the live frame while playing, else the first-frame
/// thumbnail), and progress. Non-video-note rows get the idle
/// defaults (not playing, no image, progress -1).
fn video_note_ui_state(
    state: &AppState,
    record: &MessageRecord,
    playing_id: Option<&str>,
) -> (bool, Image, bool, f32) {
    if record.kind != "video_note" {
        return (false, Image::default(), false, -1.0);
    }
    let playing = playing_id == Some(record.id.as_str());
    if let Ok(guard) = state.video_note_frame.lock() {
        if let Some(current) = guard.as_ref() {
            if current.message_id == record.id {
                let image = video_frame_to_image(&current.frame).unwrap_or_default();
                let has_image = image.size().width > 0 && image.size().height > 0;
                return (playing, image, has_image, current.progress);
            }
        }
    }
    let thumbnail = video_note_thumbnail(state, record);
    let has_image = thumbnail.size().width > 0 && thumbnail.size().height > 0;
    (
        playing,
        thumbnail,
        has_image,
        if playing { 0.0 } else { -1.0 },
    )
}

/// Update one message row in place (play/pause icon, current
/// frame, progress) without rebuilding the whole message list:
/// the playback thread pushes a frame about 30 times a second,
/// and a full `refresh_messages` per frame would re-read every
/// preview image. A no-op when the row is not on screen (the
/// model was rebuilt, or the chat changed).
fn update_video_note_row(
    app: &AppWindow,
    message_id: &str,
    image: Option<Image>,
    progress: f32,
    playing: bool,
) {
    let model = app.get_messages();
    for row in 0..model.row_count() {
        let Some(mut item) = model.row_data(row) else {
            continue;
        };
        if item.id.as_str() != message_id {
            continue;
        }
        if let Some(image) = image {
            item.video_note_image = image;
            item.video_note_has_image = true;
        }
        item.video_note_progress = progress;
        item.video_note_playing = playing;
        model.set_row_data(row, item);
        return;
    }
}

/// Play a video-note message in its bubble (tap again to stop).
/// Tapping another note stops the one playing first, so only one
/// note ever plays at a time. Anything that is not a decodable
/// video note is reported honestly — the file is still saved on
/// disk and can be opened externally.
pub fn toggle_video_note_playback(weak: &Weak<AppWindow>, state: &Arc<AppState>, message_id: &str) {
    if let Ok(guard) = state.video_note_playing.lock() {
        if let Some(playing) = guard.as_ref() {
            playing.stop.store(true, Ordering::SeqCst);
            if playing.message_id == message_id {
                return;
            }
        }
    }
    let Ok(Some(message)) = state.store.get_message(message_id) else {
        show_error(weak, "video note not found");
        return;
    };
    let Some(media_id) = message.media_id.clone() else {
        show_error(weak, "video note has no video attached");
        return;
    };
    let Ok(Some(media)) = state.store.get_media(&media_id) else {
        show_error(weak, "video note is missing from the store");
        return;
    };
    let Some(path) = media.local_path.clone() else {
        show_error(weak, "video note is not saved on this device yet");
        return;
    };
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) => {
            show_error(weak, &format!("could not read video note: {e}"));
            return;
        }
    };
    let stop = Arc::new(AtomicBool::new(false));
    if let Ok(mut guard) = state.video_note_playing.lock() {
        *guard = Some(VideoNotePlayback {
            stop: Arc::clone(&stop),
            message_id: message_id.to_string(),
        });
    }
    if let Some(app) = weak.upgrade() {
        refresh_messages(&app, state);
    }
    let state_clone = state.clone();
    let weak_clone = weak.clone();
    let message_id = message_id.to_string();
    std::thread::spawn(move || {
        play_video_note_bytes(&state_clone, &weak_clone, &message_id, &bytes, stop);
    });
}

/// Playback thread: decode the note's VP8 frames in order and
/// push each picture to the UI at the note's frame rate. The wire
/// format is untouched — the stored framed bytes are decoded
/// as-is, never re-encoded.
//
// The stop flag is moved into the spawned thread, so passing the
// `Arc` by value is the point, not a needless copy.
#[allow(clippy::needless_pass_by_value)]
fn play_video_note_bytes(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    message_id: &str,
    bytes: &[u8],
    stop: Arc<AtomicBool>,
) {
    let result = (|| -> anyhow::Result<()> {
        let mut player = VideoNotePlayerState::from_bytes(bytes)
            .map_err(|e| anyhow::anyhow!("could not play this video note: {e}"))?;
        player.play();
        let frame_interval = Duration::from_millis(1000 / u64::from(player.fps().max(1)));
        loop {
            if stop.load(Ordering::SeqCst) {
                return Ok(());
            }
            let Some(frame) = player
                .advance()
                .map_err(|e| anyhow::anyhow!("video-note decode failed: {e}"))?
            else {
                // End of the note (advance stops playing there).
                return Ok(());
            };
            let Some(rgba) = video_frame_to_rgba(&frame) else {
                continue;
            };
            let progress = player.progress();
            if let Ok(mut guard) = state.video_note_frame.lock() {
                *guard = Some(VideoNoteFrameState {
                    message_id: message_id.to_string(),
                    frame: rgba.clone(),
                    progress,
                });
            }
            let weak_for_frame = weak.clone();
            let message_id_for_frame = message_id.to_string();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak_for_frame.upgrade() {
                    // Built here, on the UI thread: `Image` is
                    // not `Send`.
                    let image = video_frame_to_image(&rgba);
                    update_video_note_row(&app, &message_id_for_frame, image, progress, true);
                }
            });
            std::thread::sleep(frame_interval);
        }
    })();
    // Clear only this note's playback state: another note may
    // already have started while this thread was winding down.
    if let Ok(mut guard) = state.video_note_playing.lock() {
        if guard
            .as_ref()
            .is_some_and(|playing| playing.message_id == message_id)
        {
            *guard = None;
        }
    }
    if let Ok(mut guard) = state.video_note_frame.lock() {
        if guard
            .as_ref()
            .is_some_and(|frame| frame.message_id == message_id)
        {
            *guard = None;
        }
    }
    let weak = weak.clone();
    let state_clone = state.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            refresh_messages(&app, &state_clone);
        }
        if let Err(e) = result {
            show_error(&weak, &e.to_string());
        }
    });
}

/// Open the file attached to a message with the system default app
/// (desktop) or the system viewer through the file provider
/// (Android: the file lives in app-private storage, so another app
/// only ever sees it through a `content://` URI).
///
/// # Errors
///
/// Returns an error when the message does not exist, has no
/// attachment, or the file cannot be opened.
pub fn open_message_file(state: &AppState, message_id: &str) -> anyhow::Result<String> {
    let (path, mime) = message_file_for_sharing(state, message_id)?;
    #[cfg(target_os = "android")]
    {
        crate::android::open_received_file(&state.data_dir, &path, &mime)
            .map_err(anyhow::Error::msg)?;
        return Ok(path.to_string_lossy().into_owned());
    }
    #[cfg(not(target_os = "android"))]
    {
        // The desktop opener derives the type from the file
        // itself; the MIME type is only needed for Android intents.
        let _ = mime;
        open_file_with_system(&path)?;
        Ok(path.to_string_lossy().into_owned())
    }
}

/// Share the file attached to a message through the system share
/// sheet (Android only: the desktop has no share sheet, so the
/// button is hidden there and this errors if called).
///
/// # Errors
///
/// Returns an error when the message does not exist, has no
/// attachment, or the share sheet cannot be shown.
pub fn share_message_file(state: &AppState, message_id: &str) -> anyhow::Result<String> {
    let (path, mime) = message_file_for_sharing(state, message_id)?;
    #[cfg(target_os = "android")]
    {
        crate::android::share_received_file(&state.data_dir, &path, &mime)
            .map_err(anyhow::Error::msg)?;
        // The status line shows the file name, not the
        // app-private path (which means nothing to the user).
        return Ok(path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned()));
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (path, mime);
        anyhow::bail!("sharing is only available on Android");
    }
}

/// Export (save) the file attached to a message to shared storage
/// (Android only; see [`android::export_received_file`]).
/// Returns the location the user can find the file at, as shown
/// in the status line.
///
/// # Errors
///
/// Returns an error when the message does not exist, has no
/// attachment, or the export fails.
pub fn export_message_file(state: &AppState, message_id: &str) -> anyhow::Result<String> {
    let (path, mime) = message_file_for_sharing(state, message_id)?;
    #[cfg(target_os = "android")]
    {
        return crate::android::export_received_file(&path, &mime).map_err(anyhow::Error::msg);
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (path, mime);
        anyhow::bail!("export is only available on Android");
    }
}

/// The local file attached to a message, with the MIME type to
/// hand to another app: the stored MIME type when the record has
/// one (sent files), otherwise the extension guess (received
/// files carry no MIME type in the store).
fn message_file_for_sharing(
    state: &AppState,
    message_id: &str,
) -> anyhow::Result<(PathBuf, String)> {
    // View-once media never leaves through open/share/save.
    if view_once_app::suppress_thumbnail(state, message_id) {
        anyhow::bail!("view-once media cannot be opened, shared or saved");
    }
    let Some(message) = state.store.get_message(message_id)? else {
        anyhow::bail!("message not found");
    };
    let Some(media_id) = message.media_id else {
        anyhow::bail!("this message has no file attached");
    };
    let Some(media) = state.store.get_media(&media_id)? else {
        anyhow::bail!("file record is missing from the store");
    };
    let Some(path) = media.local_path else {
        anyhow::bail!("file is not saved on this device yet");
    };
    let path = PathBuf::from(path);
    let mime = media
        .mime_type
        .filter(|mime| !mime.is_empty())
        .unwrap_or_else(|| crate::android::mime_type_for_path(&path).to_string());
    Ok((path, mime))
}

// `wire_calls` is flat callback wiring (one closure per call
// button); splitting it would scatter the call UI across helpers.
#[allow(clippy::too_many_lines)]
fn wire_calls(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_start_call(move |peer| {
        let peer = peer.to_string();
        // A group call is honest about what it is: the backend is
        // 1:1, so it calls the group's first member (the header
        // strip says so in the UI, and `start_call` logs it).
        if let Some(id) = state_clone
            .current_conversation
            .lock()
            .ok()
            .and_then(|guard| *guard)
        {
            if conversation_kind(&state_clone, id).as_deref() == Some("group") {
                info!("group call: calling the first member (group calls are 1:1 for now)");
            }
        }
        set_busy(&weak, "Setting up call…");
        // `start_call` opens the camera and builds the WebRTC peer
        // connection (`Runtime::block_on` over setup + offer): it
        // can take seconds and must not run on the UI thread. The
        // worker starts the call; the UI thread only reports the
        // outcome and syncs the call screen.
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        let state_for_work = state_clone.clone();
        let peer_for_done = peer.clone();
        run_in_background(
            weak.clone(),
            move || start_call(&state_for_work, &peer),
            move |app, started| {
                clear_busy(&weak_for_done);
                match started {
                    Ok(()) => clear_error(&weak_for_done),
                    Err(message) => show_error(&weak_for_done, &message),
                }
                app.set_call_peer(SharedString::from(peer_for_done));
                sync_call_ui(app, &state_for_done);
            },
        );
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_start_audio_call(move |peer| {
        let peer = peer.to_string();
        set_busy(&weak, "Setting up call…");
        // As `on_start_call` above: WebRTC setup blocks for
        // seconds, so it runs on a worker thread.
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        let state_for_work = state_clone.clone();
        let peer_for_done = peer.clone();
        run_in_background(
            weak.clone(),
            move || start_audio_call(&state_for_work, &peer),
            move |app, started| {
                clear_busy(&weak_for_done);
                match started {
                    Ok(()) => clear_error(&weak_for_done),
                    Err(message) => show_error(&weak_for_done, &message),
                }
                app.set_call_peer(SharedString::from(peer_for_done));
                sync_call_ui(app, &state_for_done);
            },
        );
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_start_group_call(move |video| {
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        let state_for_work = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || group_call_app::start_group_call(&state_for_work, video),
            move |app, started| {
                match started {
                    Ok(()) => clear_error(&weak_for_done),
                    Err(message) => show_error(&weak_for_done, &message),
                }
                sync_call_ui(app, &state_for_done);
            },
        );
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_accept_call(move || {
        set_busy(&weak, "Answering call…");
        // Answering builds the WebRTC answer (`Runtime::block_on`
        // over peer-connection setup): seconds on the UI thread if
        // run inline. The worker answers; the UI thread only syncs
        // the call screen.
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        let state_for_work = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || accept_pending_call(&state_for_work),
            move |app, accepted| {
                clear_busy(&weak_for_done);
                match accepted {
                    Ok(true) => {
                        clear_error(&weak_for_done);
                        sync_call_ui(app, &state_for_done);
                    }
                    Ok(false) => {
                        show_error(&weak_for_done, "no incoming call to accept");
                    }
                    Err(message) => {
                        show_error(&weak_for_done, &message);
                        sync_call_ui(app, &state_for_done);
                    }
                }
            },
        );
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_decline_call(move || {
        // Declining sends a Hangup over P2P (`send_envelope`
        // blocks on the dial): run it on a worker thread; the UI
        // thread only clears the incoming-call panel.
        let weak_for_done = weak.clone();
        let state_for_work = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || decline_pending_call(&state_for_work),
            move |app, declined| {
                if declined {
                    clear_error(&weak_for_done);
                    app.set_incoming_call(false);
                    app.set_call_state_code(SharedString::from("idle"));
                    app.set_call_state(SharedString::from("Idle"));
                    app.set_current_page(SharedString::from("chats"));
                } else {
                    show_error(&weak_for_done, "no incoming call to decline");
                }
            },
        );
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_end_call(move || {
        group_call_app::end_group_call(&state_clone);
        // History: ending a still-ringing incoming call from
        // here is a decline; ending a live 1:1 call finishes
        // it as completed / no-answer by connected-ness.
        let pending_peer = state_clone
            .pending_call_offer
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|offer| offer.peer_id.clone()));
        if let Some(peer_id) = pending_peer {
            calls_app::finish_peer(
                &state_clone,
                &peer_id,
                aether_messaging::call_history::CallEndReason::DeclinedLocally,
            );
        }
        let live_peer = state_clone
            .call
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|call| call.peer_id.clone()));
        if let Some(peer_id) = live_peer {
            calls_app::finish_peer(
                &state_clone,
                &peer_id,
                aether_messaging::call_history::CallEndReason::LocalHangup,
            );
        }
        if let Ok(mut pending) = state_clone.pending_call_offer.lock() {
            *pending = None;
        }
        if let Some(app) = weak.upgrade() {
            app.set_incoming_call(false);
        }
        if let Ok(mut call) = state_clone.call.lock() {
            if let Some(call) = call.as_mut() {
                if let Some(addr) = state_clone.peer_addr(&call.peer_id) {
                    // The Hangup dials the peer (`send_envelope`
                    // blocks on the dial): send it from a worker
                    // thread so ending a call cannot freeze the UI
                    // for the dial duration. Best-effort — the
                    // call is ended locally regardless.
                    let state_for_hangup = state_clone.clone();
                    std::thread::spawn(move || {
                        send_signaling(&state_for_hangup, &addr, &CallSignaling::Hangup);
                    });
                }
                call.end();
            }
            *call = None;
        }
        end_call_cleanup(&state_clone);
        if let Some(app) = weak.upgrade() {
            sync_call_ui(&app, &state_clone);
        }
        info!("call ended");
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_toggle_mute(move || {
        let muted = if let Ok(mut call) = state_clone.call.lock() {
            if let Some(call) = call.as_mut() {
                call.toggle_mute();
                Some(call.muted)
            } else {
                None
            }
        } else {
            None
        };
        // The pipeline mutes the real mic stream, not just the
        // button state.
        if let Some(muted) = muted {
            if let Ok(pipeline) = state_clone.media_pipeline.lock() {
                if let Some(pipeline) = pipeline.as_ref() {
                    pipeline.set_muted(muted);
                }
            }
        }
        if let Some(app) = weak.upgrade() {
            sync_call_ui(&app, &state_clone);
        }
    });

    // Per-peer volume slider: gain goes straight to the
    // pipeline mixer leg for that peer (1:1 primary or
    // group leg, ramped in the mixer). No sync_call_ui
    // here — the slider already shows the value, and the
    // next tile/video refresh reads it back from the
    // pipeline, so UI and mixer can never disagree.
    let state_clone = state.clone();
    app.on_set_peer_volume(move |peer_id, gain| {
        if peer_id.is_empty() {
            return;
        }
        if let Ok(pipeline) = state_clone.media_pipeline.lock() {
            if let Some(pipeline) = pipeline.as_ref() {
                pipeline.set_peer_volume(&peer_id, gain);
            }
        }
    });

    // Camera toggle: flips the session flag and the real
    // capture source in the pipeline (the video thread stops /
    // restarts the camera). It never touches screen sharing:
    // turning the camera off while sharing leaves the share
    // live, and stopping the share with the camera off does not
    // turn the camera back on (see `active_video_source`).
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_toggle_camera(move || {
        let camera_off = if let Ok(mut call) = state_clone.call.lock() {
            if let Some(call) = call.as_mut() {
                call.toggle_camera();
                Some(call.camera_off)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(camera_off) = camera_off {
            if let Ok(pipeline) = state_clone.media_pipeline.lock() {
                if let Some(pipeline) = pipeline.as_ref() {
                    pipeline.set_camera_off(camera_off);
                }
            }
        }
        if let Some(app) = weak.upgrade() {
            sync_call_ui(&app, &state_clone);
        }
    });

    // Screen-share toggle: flips the session flag and the
    // pipeline's live source. Starting a share stops camera
    // encoding and stopping it resumes the camera (unless the
    // camera is off) — one video track, one source at a time.
    // On Android, starting a share opens the MediaProjection
    // permission flow through the pipeline's screen-capture
    // factory; declining it produces no frames, and the
    // pipeline records that as a screen-share error for the
    // call screen instead of showing a share that is not live.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_toggle_screen_share(move || {
        let (sharing, peer_id) = {
            let Ok(mut guard) = state_clone.call.lock() else {
                return;
            };
            let Some(call) = guard.as_mut() else {
                return;
            };
            match call.toggle_screen_share() {
                Ok(()) => (call.screen_sharing, call.peer_id.clone()),
                Err(e) => {
                    show_error(&weak, &e.to_string());
                    return;
                }
            }
        };
        let pipeline_running = if let Ok(pipeline) = state_clone.media_pipeline.lock() {
            if let Some(pipeline) = pipeline.as_ref() {
                pipeline.set_screen_sharing(sharing);
                true
            } else {
                false
            }
        } else {
            false
        };
        if !pipeline_running {
            // No media pipeline: undo the flag flip so the UI
            // cannot show a share that is not happening.
            if let Ok(mut guard) = state_clone.call.lock() {
                if let Some(call) = guard.as_mut() {
                    let _ = call.toggle_screen_share();
                }
            }
            show_error(&weak, "Call media is not running — try calling again.");
            return;
        }
        if !sharing {
            // Stopping a share must release the capture itself:
            // dropping the pipeline's screen source does not
            // stop MediaProjection (see `end_call_cleanup`).
            #[cfg(target_os = "android")]
            crate::android::stop_android_screen_capture();
        }
        // Tell the peer which source is live, best effort on a
        // worker thread (the dial blocks): their call screen
        // shows "Peer is sharing their screen".
        if let Some(addr) = state_clone.peer_addr(&peer_id) {
            let state_for_signal = state_clone.clone();
            std::thread::spawn(move || {
                send_signaling(
                    &state_for_signal,
                    &addr,
                    &CallSignaling::ScreenShare(sharing),
                );
            });
        }
        if let Some(app) = weak.upgrade() {
            sync_call_ui(&app, &state_clone);
        }
    });

    // Speakerphone toggle (Android only; the button is hidden
    // on desktop): flips the call's loudspeaker route. The
    // state lives in `AppState` so `sync_call_ui` can show it,
    // and the JNI call applies it to the live AudioManager. A
    // routing failure flips the state back and says so instead
    // of showing a route that is not live.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_toggle_speakerphone(move || {
        let on = !state_clone.call_speakerphone.load(Ordering::SeqCst);
        state_clone.call_speakerphone.store(on, Ordering::SeqCst);
        #[cfg(target_os = "android")]
        if !crate::android::set_speakerphone(on) {
            state_clone.call_speakerphone.store(!on, Ordering::SeqCst);
            show_error(
                &weak,
                "Couldn't switch the speaker — the call keeps its current audio route.",
            );
            return;
        }
        if let Some(app) = weak.upgrade() {
            sync_call_ui(&app, &state_clone);
        }
    });
}

/// Start a video call with a peer. The "Video" button uses this;
/// the "Call" button uses [`start_audio_call`]. Video is sent
/// over the VP8 video track (pure-Rust encoder on desktop,
/// `MediaCodec` hardware encoder on Android); when this device
/// has no VP8 encoder the call is audio-only with a local
/// preview, and the call screen says so.
/// Returns an error with a human reason and next step when the
/// call could not start.
fn start_call(state: &Arc<AppState>, peer_name: &str) -> Result<(), String> {
    start_call_with_kind(state, peer_name, MediaKind::Video)
}

/// Start an audio-only call with a peer. The "Call" button uses
/// this; the "Video" button uses [`start_call`] (video: VP8 over
/// the video track; a video call is audio-only with a local
/// preview when this device has no VP8 encoder).
///
/// # Errors
///
/// Returns an error with a human reason and next step when the
/// call could not start (no address, no permissions, or WebRTC
/// setup failed).
pub fn start_audio_call(state: &Arc<AppState>, peer_name: &str) -> Result<(), String> {
    start_call_with_kind(state, peer_name, MediaKind::Audio)
}

/// Android permission gate for a call of `kind`: an audio call
/// needs only the microphone, a video call needs the camera too.
/// Demanding the camera for an audio call would refuse every
/// voice call from a user who granted the mic but not the camera.
/// (Desktop has no runtime permission model, so there is nothing
/// to check there and the gate is compiled out.)
#[cfg(target_os = "android")]
fn call_permissions_granted_for_kind(kind: MediaKind) -> bool {
    crate::android::android_app().map_or(false, |app| {
        if kind == MediaKind::Audio {
            crate::android::audio_permissions_granted(&app)
        } else {
            crate::android::call_permissions_granted(&app)
        }
    })
}

/// Resolve the address to send a call offer to: the known
/// address, or a DHT lookup when the peer has none (dial-by-ID).
/// When DHT is off the lookup returns immediately with `None`
/// and the call fails as before; when it is on and the peer
/// published, the resolved address is cached and the call
/// proceeds. A known id-only address needs no lookup here:
/// dialing it resolves through iroh's address lookup while
/// connecting.
fn call_peer_addr(state: &Arc<AppState>, peer_id: &str) -> Option<iroh::EndpointAddr> {
    match state.peer_addr(peer_id) {
        Some(addr) => Some(addr),
        None => state.lookup_peer_via_dht(peer_id),
    }
}

/// Start a call with a peer of the given kind. Returns an error
/// with a human reason and next step when the call could not start
/// (no address for the peer, no call permissions on Android, or
/// WebRTC setup failed); the stored call is then Failed, so the UI
/// shows an error instead of "Ringing" forever.
fn start_call_with_kind(
    state: &Arc<AppState>,
    peer_name: &str,
    kind: MediaKind,
) -> Result<(), String> {
    // A new call resets the duration clock: the previous call's
    // connect time must never time this one (the clock itself
    // only starts again at ICE Connected — see
    // `poll_call_and_mdns`).
    clear_call_connected_at(state);
    let peer_id = state
        .chat_peer
        .lock()
        .ok()
        .and_then(|guard| guard.get(peer_name).cloned())
        .unwrap_or_else(|| peer_name.to_string());
    if peer_id != peer_name {
        info!("calling {peer_name} (first member) at {peer_id}");
    }
    let peer_addr = call_peer_addr(state, &peer_id);
    let mut call = CallSession::outgoing(peer_id, kind);
    // Call history: track from dial; every fail path below
    // finishes it, a connected call finishes at hangup.
    calls_app::begin(
        state,
        call.id,
        &call.peer_id,
        peer_name,
        None,
        aether_messaging::call_history::HistoryDirection::Outgoing,
        calls_app::history_media(kind),
    );
    // Fail fast when there is no address to send the offer to:
    // otherwise the UI would sit on "Ringing" until the timeout
    // even though nothing was ever sent.
    if peer_addr.is_none() {
        warn!("call refused: no address known for {peer_name}");
        calls_app::finish(
            state,
            call.id,
            aether_messaging::call_history::CallEndReason::SetupFailed,
        );
        call.fail();
        if let Ok(mut guard) = state.call.lock() {
            *guard = Some(call);
        }
        return Err(if state.dht_enabled() {
            "Could not find this peer — they may be offline, or their DHT record has not propagated yet. Ask them to come online or re-add them with a fresh invite."
                .to_string()
        } else {
            "No address for this peer yet — ask them to come online or re-add them with a fresh invite."
                .to_string()
        });
    }
    // Calls need the microphone on Android, and the camera too
    // for video; refuse early with a clear error instead of
    // starting a call that can never carry media.
    #[cfg(target_os = "android")]
    if !call_permissions_granted_for_kind(kind) {
        warn!(
            "call refused: required permissions are not granted for a {} call",
            if kind == MediaKind::Audio {
                "audio"
            } else {
                "video"
            }
        );
        calls_app::finish(
            state,
            call.id,
            aether_messaging::call_history::CallEndReason::SetupFailed,
        );
        call.fail();
        if let Ok(mut guard) = state.call.lock() {
            *guard = Some(call);
        }
        return Err(if kind == MediaKind::Audio {
            "Call couldn't start — microphone permission is off. Turn it on in Android Settings, then try again."
                .to_string()
        } else {
            "Call couldn't start — check that camera and microphone permission are on in Android Settings, then try again."
                .to_string()
        });
    }
    let (signalling_tx, signalling_rx) = tokio::sync::mpsc::channel::<CallSignaling>(32);
    let setup = state.runtime.block_on(Box::pin(async {
        let pc = setup_call_media(state, signalling_tx, kind).await?;
        let offer = create_offer(&pc).await?;
        Ok::<_, aether_media::MediaError>((pc, offer))
    }));
    match setup {
        Ok((pc, offer)) => {
            info!("WebRTC offer created ({} SDP bytes)", offer.sdp.len());
            if let Ok(mut stored) = state.peer_connection.lock() {
                *stored = Some(pc);
            }
            if let Err(e) = call.connect() {
                warn!("call could not move to Connecting: {e}");
            }
            // The address was checked before setup, so it is known here.
            if let Some(addr) = &peer_addr {
                if let Err(message) =
                    send_call_offer(state, &mut call, peer_name, addr, offer, signalling_rx)
                {
                    if let Ok(mut guard) = state.call.lock() {
                        *guard = Some(call);
                    }
                    return Err(message);
                }
            }
            #[cfg(target_os = "android")]
            {
                let _ = crate::android::start_call_service();
            }
        }
        Err(e) => {
            warn!("WebRTC peer connection failed: {e}; call fails instead of staying Ringing");
            calls_app::finish(
                state,
                call.id,
                aether_messaging::call_history::CallEndReason::SetupFailed,
            );
            call.fail();
            if let Ok(mut guard) = state.call.lock() {
                *guard = Some(call);
            }
            // `setup_call_media` may already have stored a media
            // pipeline (mic/camera running) before the offer
            // failed: stop it, so a failed call leaves no capture
            // running behind the error.
            end_call_cleanup(state);
            return Err(if cfg!(target_os = "android") {
                "Call couldn't start — the call setup failed. Try again; if it keeps failing, check that camera and microphone permission are on in Android Settings."
                    .to_string()
            } else {
                "Call couldn't start — the call setup failed on this device. Try again, and if it keeps failing, restart the app."
                    .to_string()
            });
        }
    }
    if let Ok(mut guard) = state.call.lock() {
        *guard = Some(call);
    }
    info!("call started with {peer_name}");
    Ok(())
}

/// Send a created call offer to the peer and start forwarding
/// gathered ICE candidates. A definite delivery failure means the
/// call can never connect: the call is failed, the media torn
/// down, and the human reason returned, so the caller fails fast
/// instead of showing Ringing until the 45 s timeout. A timeout
/// is unconfirmed, not failed — the node task may still deliver
/// the offer — so the call stays Connecting and the timeout
/// bounds it.
fn send_call_offer(
    state: &Arc<AppState>,
    call: &mut CallSession,
    peer_name: &str,
    addr: &iroh::EndpointAddr,
    offer: aether_media::SdpOffer,
    signalling_rx: tokio::sync::mpsc::Receiver<CallSignaling>,
) -> Result<(), String> {
    if send_signaling_outcome(state, addr, &CallSignaling::Offer(offer)) == SendOutcome::Failed {
        warn!("call offer to {peer_name} could not be delivered: peer unreachable");
        calls_app::finish(
            state,
            call.id,
            aether_messaging::call_history::CallEndReason::SetupFailed,
        );
        call.fail();
        end_call_cleanup(state);
        return Err(
            "Couldn't reach this peer — they may be offline or on a different network. Try again when they're online."
                .to_string(),
        );
    }
    spawn_ice_forwarder(state, signalling_rx, addr.clone());
    Ok(())
}

/// Send one signalling message to a peer over P2P as JSON.
fn send_signaling(state: &AppState, addr: &iroh::EndpointAddr, signal: &CallSignaling) {
    let _ = send_signaling_outcome(state, addr, signal);
}

/// Send one signalling message to a peer over P2P as JSON and
/// report what the attempt established. Callers that must tell a
/// definite delivery failure apart from a timeout (a call offer
/// or answer) use this; the plain [`send_signaling`] keeps the
/// old fire-and-forget behaviour for hangups and ICE candidates.
fn send_signaling_outcome(
    state: &AppState,
    addr: &iroh::EndpointAddr,
    signal: &CallSignaling,
) -> SendOutcome {
    // Sealed sender: SDP/ICE (IP addresses) never plaintext.
    match serde_json::to_vec(signal)
        .ok()
        .and_then(|plain| seal_frame(state, &addr.id.to_string(), &plain))
    {
        Some(bytes) => state
            .runtime
            .block_on(state.send_envelope_async_outcome(addr, &bytes)),
        None => {
            warn!("could not seal signalling message (no session?)");
            SendOutcome::Failed
        }
    }
}

/// Async version of `send_signaling`, for callers already running
/// on the runtime (the node task). The sync version would
/// `block_on` the runtime from inside itself and panic.
async fn send_signaling_async(state: &AppState, addr: &iroh::EndpointAddr, signal: &CallSignaling) {
    let _ = send_signaling_async_outcome(state, addr, signal).await;
}

/// Async version of [`send_signaling_outcome`], for callers
/// already running on the runtime (the node task).
async fn send_signaling_async_outcome(
    state: &AppState,
    addr: &iroh::EndpointAddr,
    signal: &CallSignaling,
) -> SendOutcome {
    match serde_json::to_vec(signal)
        .ok()
        .and_then(|plain| seal_frame(state, &addr.id.to_string(), &plain))
    {
        Some(bytes) => state.send_envelope_async_outcome(addr, &bytes).await,
        None => {
            warn!("could not seal signalling message (no session?)");
            SendOutcome::Failed
        }
    }
}

/// Forward gathered ICE candidates to the peer until the channel
/// closes (call end drops the sender).
fn spawn_ice_forwarder(
    state: &Arc<AppState>,
    mut receiver: tokio::sync::mpsc::Receiver<CallSignaling>,
    addr: iroh::EndpointAddr,
) {
    let state = state.clone();
    let runtime = state.runtime.handle().clone();
    runtime.spawn(async move {
        while let Some(signal) = receiver.recv().await {
            let Ok(bytes) = serde_json::to_vec(&signal) else {
                continue;
            };
            state.send_envelope_async(&addr, &bytes).await;
        }
    });
}

/// Refresh the push-notification display on the Settings page:
/// `push-status` from `crate::push::push_status_text` and
/// `push-endpoint` from the safe description of our published
/// endpoint. Neither ever contains a token or a full capability
/// URL; the endpoint is empty while not registered.
fn refresh_push_ui(app: &AppWindow, state: &AppState) {
    app.set_push_status(SharedString::from(localise_ui(
        crate::push::push_status_text(state),
    )));
    let endpoint = crate::push::our_push_endpoint(state)
        .map(|endpoint| endpoint.describe())
        .unwrap_or_default();
    app.set_push_endpoint(SharedString::from(endpoint));
}

/// Wire the Settings-page push-notification controls: Register
/// asks the distributor to register now, Unregister turns the
/// notifications toggle off (stored + persisted, so a later
/// Save cannot turn it back on) and unregisters, Copy copies
/// the displayed endpoint description. The toggle itself is
/// persisted by Save settings, whose handler already calls
/// `apply_notifications_setting`.
fn wire_push(app: &AppWindow, state: &Arc<AppState>) {
    refresh_push_ui(app, state);

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_register_push(move || {
        crate::push::ensure_push_registered(&state_clone);
        if let Some(app) = weak.upgrade() {
            refresh_push_ui(&app, &state_clone);
            app.set_settings_status(SharedString::from(localise_ui(
                "Push registration requested — reopen Settings to see the new status once the distributor answers.",
            )));
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_unregister_push(move || {
        // `apply_notifications_setting` reads the STORED setting,
        // not the Slint toggle, so turn the stored setting off
        // (and persist it) first — otherwise it would see
        // notifications still on and re-register instead of
        // unregistering. Same clone → mutate → persist → write
        // back pattern as `on_dismiss_dht_notice`.
        let mut extra = state_clone
            .extra_settings
            .lock()
            .ok()
            .map_or(ExtraSettings::default(), |guard| guard.clone());
        extra.notifications = false;
        if let Err(e) = save_extra_settings(&state_clone.store, &state_clone.data_dir, &extra) {
            warn!("could not persist notifications-off for push unregister: {e}");
        } else if let Ok(mut guard) = state_clone.extra_settings.lock() {
            *guard = extra;
        }
        crate::push::apply_notifications_setting(&state_clone);
        if let Some(app) = weak.upgrade() {
            app.set_notifications(false);
            refresh_push_ui(&app, &state_clone);
            app.set_settings_status(SharedString::from(localise_ui(
                "Push notifications turned off — unregistered from the distributor.",
            )));
        }
    });

    let weak = app.as_weak();
    app.on_copy_push_endpoint(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let text = app.get_push_endpoint().to_string();
        if text.is_empty() {
            app.set_settings_status(SharedString::from(localise_ui(
                "No push endpoint to copy yet — register push first.",
            )));
            return;
        }
        if copy_text_to_clipboard(&text) {
            app.set_settings_status(SharedString::from(localise_ui(
                "Push endpoint copied to clipboard.",
            )));
        } else {
            app.set_settings_status(SharedString::from(localise_ui(
                "Copy didn't work — select the endpoint text above and copy it manually.",
            )));
        }
    });
}

/// Wire the theme + language pickers (Appearance, Settings):
/// they persist immediately, never as part of `save-settings`.
/// Brand colours are fixed cobalt #2C6BED + teal #00D09C —
/// there is no accent picker any more.
fn wire_theme_settings(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_theme_changed(move |dark| {
        let Ok(mut settings) = state_clone.store.settings() else {
            return;
        };
        settings.theme = if dark {
            "dark".to_string()
        } else {
            "light".to_string()
        };
        if let Err(e) = state_clone.store.put_settings(&settings) {
            warn!("failed to save theme: {e}");
            if let Some(app) = weak.upgrade() {
                app.set_settings_status(SharedString::from(localise_ui(
                    "Theme changed, but it could not be saved — it will reset on restart.",
                )));
            }
        }
    });

    // Language (EN/BN): persist in ExtraSettings at once, then
    // repaint every Rust-generated string in the new language.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_language_changed(move |language| {
        let language = if language == "bn" { "bn" } else { "en" }.to_string();
        let mut extra = state_clone
            .extra_settings
            .lock()
            .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
        extra.language.clone_from(&language);
        if let Err(e) = save_extra_settings(&state_clone.store, &state_clone.data_dir, &extra) {
            warn!("failed to save language: {e}");
        }
        if let Ok(mut guard) = state_clone.extra_settings.lock() {
            *guard = extra;
        }
        if let Some(app) = weak.upgrade() {
            app.set_language(SharedString::from(language));
            // Sync the process-wide mirror before any status
            // setter repaints through `localise_ui`.
            let _ = is_bn(&state_clone);
            refresh_chats(&app, &state_clone);
            refresh_messages(&app, &state_clone);
            refresh_groups(&app, &state_clone);
            refresh_contacts(&app, &state_clone);
            refresh_lan_peers(&app, &state_clone);
            sync_typing_ui(&app, &state_clone);
            sync_call_ui(&app, &state_clone);
            calls_app::refresh_calls(&app, &state_clone);
            app.set_dht_status(SharedString::from(localise_ui(
                state_clone.dht_status_text(),
            )));
            app.set_mdns_status(SharedString::from(localise_ui(
                state_clone.mdns_status_text(),
            )));
            let (en, bn) = rendezvous_app::status_text(&state_clone);
            app.set_prekey_status(SharedString::from(tr(&state_clone, &en, &bn).to_string()));
        }
    });

    // Accessibility (Appearance): font scale + reduced
    // motion persist in ExtraSettings at once and apply live
    // through the Theme global (AppWindow mirrors them).
    let state_clone = state.clone();
    app.on_font_scale_changed(move |scale| {
        let mut extra = state_clone
            .extra_settings
            .lock()
            .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
        extra.font_scale_percent = font_scale_percent_of(scale);
        if let Err(e) = save_extra_settings(&state_clone.store, &state_clone.data_dir, &extra) {
            warn!("failed to save font scale: {e}");
        }
        if let Ok(mut guard) = state_clone.extra_settings.lock() {
            *guard = extra;
        }
    });
    let state_clone = state.clone();
    app.on_reduced_motion_changed(move |reduced| {
        let mut extra = state_clone
            .extra_settings
            .lock()
            .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
        extra.reduced_motion = reduced;
        if let Err(e) = save_extra_settings(&state_clone.store, &state_clone.data_dir, &extra) {
            warn!("failed to save reduced motion: {e}");
        }
        if let Ok(mut guard) = state_clone.extra_settings.lock() {
            *guard = extra;
        }
    });

    // Screen security (Settings -> Messages & privacy):
    // persist at once and apply FLAG_SECURE live, so turning
    // it on protects the very next screenshot attempt.
    let state_clone = state.clone();
    app.on_screenshot_block_changed(move |blocked| {
        let mut extra = state_clone
            .extra_settings
            .lock()
            .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
        extra.screenshot_block = blocked;
        if let Err(e) = save_extra_settings(&state_clone.store, &state_clone.data_dir, &extra) {
            warn!("failed to save screenshot block: {e}");
        }
        if let Ok(mut guard) = state_clone.extra_settings.lock() {
            *guard = extra;
        }
        apply_screenshot_block(blocked);
    });

    // Incognito keyboard (Settings -> Messages & privacy):
    // persist at once and install/remove the Java anchor
    // view live; the Java side restarts input so the next
    // keyboard session picks up the new EditorInfo flags.
    let state_clone = state.clone();
    app.on_incognito_keyboard_changed(move |incognito| {
        let mut extra = state_clone
            .extra_settings
            .lock()
            .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
        extra.incognito_keyboard = incognito;
        if let Err(e) = save_extra_settings(&state_clone.store, &state_clone.data_dir, &extra) {
            warn!("failed to save incognito keyboard: {e}");
        }
        if let Ok(mut guard) = state_clone.extra_settings.lock() {
            *guard = extra;
        }
        apply_incognito_keyboard(incognito);
    });

    // Always relay calls (Signal privacy, Settings →
    // Messages & privacy + Network): persist at once into the
    // encrypted settings so the next call — incoming or
    // outgoing, 1:1 or group leg — is relay-only. Fail-closed
    // in aether-media: no TURN configured means the call
    // cannot connect, never a silent direct fallback that
    // would hand our IP to the contact.
    let state_clone = state.clone();
    app.on_always_relay_calls_changed(move |always| match state_clone.store.settings() {
        Ok(mut settings) => {
            settings.turn_relay_only = always;
            if let Err(e) = state_clone.store.put_settings(&settings) {
                warn!("failed to save always-relay-calls: {e}");
            }
        }
        Err(e) => warn!("failed to load settings for always-relay-calls: {e}"),
    });

    // Read receipts (Settings → Messages & privacy, Signal
    // style): persist at once, never via Save, and repaint
    // the open conversation so reciprocity applies live —
    // turning it off hides seen ticks/captions immediately,
    // turning it on shows them again. No retroactive
    // receipts are sent for already-read messages.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_read_receipts_changed(move |on| {
        read_receipts_app::set_enabled(&state_clone, on);
        if let Some(app) = weak.upgrade() {
            app.set_read_receipts(read_receipts_app::enabled(&state_clone));
            refresh_messages(&app, &state_clone);
        }
    });

    // Presence privacy (Settings → Messages & privacy):
    // persist in ExtraSettings at once, then apply live —
    // going hidden sends one offline heartbeat so peers stop
    // showing us online; unhiding re-announces online.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_presence_privacy_changed(move |choice| {
        let stored = match choice.as_str() {
            "everyone" => "everyone",
            "hidden" => "hidden",
            _ => "contacts_only",
        }
        .to_string();
        let mut extra = state_clone
            .extra_settings
            .lock()
            .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
        extra.presence_privacy.clone_from(&stored);
        if let Err(e) = save_extra_settings(&state_clone.store, &state_clone.data_dir, &extra) {
            warn!("failed to save presence privacy: {e}");
        }
        if let Ok(mut guard) = state_clone.extra_settings.lock() {
            *guard = extra;
        }
        if stored == "hidden" {
            contact_presence::send_presence_heartbeats(
                &state_clone,
                aether_messaging::presence::PresenceState::Offline,
            );
        } else {
            contact_presence::send_presence_heartbeats(
                &state_clone,
                aether_messaging::presence::PresenceState::Online,
            );
        }
        if let Some(app) = weak.upgrade() {
            app.set_presence_privacy(SharedString::from(match stored.as_str() {
                "everyone" => "everyone",
                "hidden" => "hidden",
                _ => "contacts",
            }));
            refresh_chats(&app, &state_clone);
            refresh_contacts(&app, &state_clone);
        }
    });

    // Stories: row, viewer, composer, privacy + view
    // receipts (see stories_app).
    stories_app::wire(app, state);

    // Chat media viewer: tap photo/video bubble, full-screen
    // in-app (see media_viewer_app).
    media_viewer_app::wire(app, state);
    view_once_app::wire(app, state);

    // Shared-media gallery: Signal "All media" per chat
    // (see media_gallery_app).
    media_gallery_app::wire(app, state);

    // Screen lock (see app_lock_app): PIN pad overlay,
    // settings card, biometric, relock timeout.
    app_lock_app::wire(app, state);

    // Registration lock (see registration_lock_app): PIN,
    // lock toggle, reminders.
    registration_lock_app::wire(app, state);
}

/// Wire the custom reaction emoji sets (Settings → Reaction
/// emoji sets): create / rename / delete / choose the active
/// set. Like theme + accent, these persist immediately — never
/// part of `save-settings`, so a set change never waits for Save
/// and never gets lost by a later Save of other settings.
/// Failures surface in the manager's own error line
/// (`emoji-set-error`), not the global error line.
fn wire_emoji_sets(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_create_emoji_set(move |name, emoji| {
        match aether_store::emoji_sets::create_emoji_set(
            &state_clone.store,
            name.as_str(),
            emoji.as_str(),
        ) {
            Ok(_) => {
                if let Some(app) = weak.upgrade() {
                    app.set_emoji_set_error(SharedString::from(localise_ui("")));
                    app.set_new_emoji_set_name(SharedString::from(""));
                    app.set_new_emoji_set_emoji(SharedString::from(""));
                    refresh_emoji_sets(&app, &state_clone);
                }
            }
            Err(e) => {
                if let Some(app) = weak.upgrade() {
                    app.set_emoji_set_error(SharedString::from(localise_ui(e.to_string())));
                }
            }
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_rename_emoji_set(
        move |set_id, new_name| match aether_store::emoji_sets::rename_emoji_set(
            &state_clone.store,
            set_id.as_str(),
            new_name.as_str(),
        ) {
            Ok(_) => {
                if let Some(app) = weak.upgrade() {
                    app.set_emoji_set_error(SharedString::from(localise_ui("")));
                    app.set_rename_emoji_set_id(SharedString::from(""));
                    app.set_rename_emoji_set_name(SharedString::from(""));
                    refresh_emoji_sets(&app, &state_clone);
                }
            }
            Err(e) => {
                if let Some(app) = weak.upgrade() {
                    app.set_emoji_set_error(SharedString::from(localise_ui(e.to_string())));
                }
            }
        },
    );

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_delete_emoji_set(move |set_id| {
        match aether_store::emoji_sets::delete_emoji_set(&state_clone.store, set_id.as_str()) {
            Ok(()) => {
                if let Some(app) = weak.upgrade() {
                    app.set_emoji_set_error(SharedString::from(localise_ui("")));
                    refresh_emoji_sets(&app, &state_clone);
                }
            }
            Err(e) => {
                if let Some(app) = weak.upgrade() {
                    app.set_emoji_set_error(SharedString::from(localise_ui(e.to_string())));
                }
            }
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_set_active_emoji_set(
        move |set_id| match aether_store::emoji_sets::set_active_emoji_set(
            &state_clone.store,
            set_id.as_str(),
        ) {
            Ok(()) => {
                if let Some(app) = weak.upgrade() {
                    app.set_emoji_set_error(SharedString::from(localise_ui("")));
                    refresh_emoji_sets(&app, &state_clone);
                }
            }
            Err(e) => {
                if let Some(app) = weak.upgrade() {
                    app.set_emoji_set_error(SharedString::from(localise_ui(e.to_string())));
                }
            }
        },
    );
}

fn wire_settings(app: &AppWindow, state: &Arc<AppState>) {
    app.set_store_passphrase_protected(store_is_passphrase_protected(&state.data_dir));
    wire_theme_settings(app, state);
    wire_emoji_sets(app, state);

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_save_settings(
        move |display_name,
              notifications,
              read_receipts,
              typing_indicators,
              max_quality,
              relay_url,
              use_relay,
              turn_url,
              turn_username,
              turn_credential,
              turn_relay_only,
              use_stun,
              use_dht| {
            let result = save_settings(
                &state_clone,
                &SettingsForm {
                    display_name: display_name.as_str(),
                    notifications,
                    read_receipts,
                    typing_indicators,
                    max_quality: max_quality.as_str(),
                    relay_url: relay_url.as_str(),
                    use_relay,
                    turn_url: turn_url.as_str(),
                    turn_username: turn_username.as_str(),
                    turn_credential: turn_credential.as_str(),
                    turn_relay_only,
                    use_stun,
                    use_dht,
                },
            );
            match result {
                Ok(()) => {
                    // The notifications toggle is a real control:
                    // turning it off unregisters from the
                    // distributor (no more wake pings, no more
                    // local notifications); turning it back on
                    // re-registers.
                    crate::push::apply_notifications_setting(&state_clone);
                    clear_error(&weak);
                    if let Some(app) = weak.upgrade() {
                        // The toggle may have changed the push
                        // state: re-read the status + endpoint so
                        // the page shows the fresh text.
                        refresh_push_ui(&app, &state_clone);
                        set_success_status(
                            &app,
                            "Settings saved. Relay and DHT changes apply after a restart.",
                        );
                        let warning = relay_warning_for(relay_url.as_str(), use_relay, false);
                        app.set_relay_warning(SharedString::from(warning.unwrap_or_default()));
                    }
                }
                Err(e) => show_error(&weak, &e.to_string()),
            }
        },
    );

    // Linked devices: link code, approval, unlink — all
    // persist immediately and repaint the Settings card.
    {
        let weak = app.as_weak();
        let state_clone = state.clone();
        app.on_link_device_start(move || {
            let message = match linked_devices_app::begin_link(&state_clone) {
                Ok(code) => format!(
                    "Link code {code} — enter it on the new device within 5 minutes, then approve here."
                ),
                Err(_) => "Could not start linking (device limit reached?).".to_string(),
            };
            if let Some(app) = weak.upgrade() {
                app.set_settings_status(SharedString::from(localise_ui(message)));
                linked_devices_app::refresh(&app, &state_clone);
            }
        });
    }
    {
        let weak = app.as_weak();
        let state_clone = state.clone();
        app.on_approve_device(move || {
            let message = match linked_devices_app::approve_link(&state_clone) {
                Ok(()) => "Device linked.".to_string(),
                Err(_) => "No device is waiting for approval.".to_string(),
            };
            if let Some(app) = weak.upgrade() {
                app.set_settings_status(SharedString::from(localise_ui(message)));
                linked_devices_app::refresh(&app, &state_clone);
            }
        });
    }
    {
        let weak = app.as_weak();
        let state_clone = state.clone();
        app.on_unlink_device(move |device_id| {
            let message = match linked_devices_app::unlink(&state_clone, device_id.as_str()) {
                Ok(()) => "Device unlinked.".to_string(),
                Err(_) => "Could not unlink that device.".to_string(),
            };
            if let Some(app) = weak.upgrade() {
                app.set_settings_status(SharedString::from(localise_ui(message)));
                linked_devices_app::refresh(&app, &state_clone);
            }
        });
    }
    {
        let weak = app.as_weak();
        let state_clone = state.clone();
        app.on_link_device_join(move |primary_id, code| {
            let message = match linked_devices_app::join_as_secondary(
                &state_clone,
                primary_id.as_str(),
                code.as_str(),
            ) {
                Ok(()) => "Link request sent. Approve it on the primary device.".to_string(),
                Err(e) => e.to_string(),
            };
            if let Some(app) = weak.upgrade() {
                app.set_settings_status(SharedString::from(localise_ui(message)));
                linked_devices_app::refresh(&app, &state_clone);
            }
        });
    }

    // Peer-help consent toggles persist immediately (like
    // presence privacy), apply to the relay router at once,
    // and refresh the honest status line. Revoking volunteer
    // consent tears sessions down; close frames go out via
    // the node task.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_peer_help_changed(move |which, enabled| {
        let mut extra = state_clone
            .extra_settings
            .lock()
            .ok()
            .map_or(ExtraSettings::default(), |guard| guard.clone());
        match which.as_str() {
            "volunteer" => extra.peer_relay_volunteer = enabled,
            "carry" => extra.custody_carry = enabled,
            "use" => extra.use_peer_help = enabled,
            _ => return,
        }
        if let Err(e) = save_extra_settings(&state_clone.store, &state_clone.data_dir, &extra) {
            warn!("could not persist peer-help consent: {e}");
            return;
        }
        if let Ok(mut guard) = state_clone.extra_settings.lock() {
            *guard = extra;
        }
        for (peer, frame) in relay_forward_app::apply_consent(&state_clone) {
            if let Some(addr) = state_clone.peer_addr(&peer.to_string()) {
                let (done, _rx) = tokio::sync::oneshot::channel();
                let _ = state_clone.node_tx.try_send(NodeRequest::Send {
                    addr,
                    payload: frame,
                    done,
                });
            }
        }
        if let Some(app) = weak.upgrade() {
            let (en, bn) = relay_forward_app::status_text(&state_clone);
            app.set_relay_forward_status(SharedString::from(
                tr(&state_clone, &en, &bn).to_string(),
            ));
        }
    });

    wire_backup(app, state);
    wire_updates(app, state);
    wire_identity_actions(app, state);
    wire_username(app, state);
    wire_identity_passphrase(app, state);
    wire_push(app, state);

    // Dismiss the first-run DHT notice: clear the flag in state
    // and persist it, so the notice never shows again. This is a
    // separate callback from Save settings on purpose — the
    // notice is not a setting the user toggles, and dismissing it
    // must not require (or wait for) a settings save.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_dismiss_dht_notice(move || {
        let mut extra = state_clone
            .extra_settings
            .lock()
            .ok()
            .map_or(ExtraSettings::default(), |guard| guard.clone());
        if !extra.dht_notice_pending {
            return;
        }
        extra.dht_notice_pending = false;
        if let Err(e) = save_extra_settings(&state_clone.store, &state_clone.data_dir, &extra) {
            warn!("could not persist dismissed DHT notice: {e}");
            return;
        }
        if let Ok(mut guard) = state_clone.extra_settings.lock() {
            *guard = extra;
        }
        if let Some(app) = weak.upgrade() {
            app.set_dht_notice_pending(false);
        }
    });

    // Opening Settings re-reads the push status: registration
    // completes asynchronously (the distributor answers with
    // NEW_ENDPOINT after Register), so the page must not show
    // the stale text from launch.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_open_settings(move || {
        info!("settings opened");
        if let Some(app) = weak.upgrade() {
            refresh_push_ui(&app, &state_clone);
            let (en, bn) = relay_forward_app::status_text(&state_clone);
            app.set_relay_forward_status(SharedString::from(
                tr(&state_clone, &en, &bn).to_string(),
            ));
        }
    });
    app.on_back_to_chats(|| {
        info!("back to chats");
    });
    app.on_haptic_feedback(|kind| {
        haptic_feedback(kind.as_str());
    });
}

/// Show a success message both in the sidebar status line and on
/// the Settings page itself (the sidebar is off-screen on phones).
fn set_success_status(app: &AppWindow, text: &str) {
    app.set_status_text(SharedString::from(localise_ui(text)));
    app.set_settings_status(SharedString::from(localise_ui(text)));
}

/// Wire the settings-page identity passphrase controls: the user
/// sets or changes the passphrase that protects the store (see
/// [`set_store_passphrase`]). A wrong current passphrase is shown
/// as an error and nothing is changed.
fn wire_identity_passphrase(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_set_identity_passphrase(move |current, new| {
        let current = current.to_string();
        let new = new.to_string();
        // `set_store_passphrase` runs Argon2id twice when the store
        // is already protected (once to check the current
        // passphrase, once to wrap the key with the new one) plus a
        // keychain delete over JNI: seconds on a phone if run on
        // the UI thread, which is the ANR this round fixes. Run it
        // on a worker thread; the UI stays responsive and the busy
        // line paints while it runs.
        set_busy(&weak, "Setting passphrase…");
        let state_for_work = state_clone.clone();
        let weak_for_done = weak.clone();
        run_in_background(
            weak.clone(),
            move || set_store_passphrase(&state_for_work, &current, &new),
            move |app, result| {
                clear_busy(&weak_for_done);
                match result {
                    Ok(()) => {
                        clear_error(&weak_for_done);
                        app.set_identity_passphrase(SharedString::from(""));
                        app.set_identity_current_passphrase(SharedString::from(""));
                        app.set_store_passphrase_protected(true);
                        app.set_passphrase_status(SharedString::from(localise_ui(
                            "Passphrase set. It will be asked for on the next launch; \
                             your address and invite stay the same.",
                        )));
                    }
                    Err(e) => show_error(&weak_for_done, &e.to_string()),
                }
            },
        );
    });
}

/// Human-readable byte size for the update download line.
fn format_update_bytes(bytes: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let mb = bytes as f64 / 1_000_000.0;
    if mb >= 1.0 {
        format!("{mb:.1} MB")
    } else {
        format!("{} KB", bytes.div_ceil(1000))
    }
}

/// Machine-readable code for an [`update::UpdateState`], matching
/// the `update-state-code` property the Settings card branches
/// on (never localised text).
fn update_state_code(state: &update::UpdateState) -> &'static str {
    match state {
        update::UpdateState::Idle => "idle",
        update::UpdateState::Checking => "checking",
        update::UpdateState::UpToDate => "up-to-date",
        update::UpdateState::Available { .. } => "available",
        update::UpdateState::ReadyToInstall { .. } => "ready",
        update::UpdateState::Failed(_) => "failed",
    }
}

/// Render the update service state into the Settings card.
fn render_update_state(app: &AppWindow, state: &AppState, update_state: &update::UpdateState) {
    app.set_update_current_version(SharedString::from(env!("CARGO_PKG_VERSION")));
    app.set_update_state_code(SharedString::from(update_state_code(update_state)));
    let (status, changelog) = match update_state {
        update::UpdateState::Idle => (String::new(), String::new()),
        update::UpdateState::Checking => (
            tr(state, "Checking for updates…", "আপডেট খোঁজা হচ্ছে…").to_string(),
            String::new(),
        ),
        update::UpdateState::UpToDate => (
            tr(
                state,
                "You're on the latest version.",
                "আপনি সর্বশেষ সংস্করণেই আছেন।",
            )
            .to_string(),
            String::new(),
        ),
        update::UpdateState::Available {
            version_name,
            download_bytes,
            use_delta,
            changelog,
        } => (
            format!(
                "{} {version_name} · {}{}",
                tr(state, "Update available:", "আপডেট পাওয়া গেছে:"),
                format_update_bytes(*download_bytes),
                if *use_delta {
                    tr(state, " (delta)", " (delta)")
                } else {
                    ""
                }
            ),
            changelog.clone(),
        ),
        update::UpdateState::ReadyToInstall { .. } => (
            tr(
                state,
                "Update downloaded and verified. Tap Install — Android will ask you to confirm.",
                "আপডেট ডাউনলোড ও যাচাই হয়েছে। ইনস্টল করতে ট্যাপ করুন — Android নিশ্চিতকরণ চাইবে।",
            )
            .to_string(),
            String::new(),
        ),
        update::UpdateState::Failed(message) => (message.clone(), String::new()),
    };
    app.set_update_status(SharedString::from(localise_ui(status)));
    app.set_update_changelog(SharedString::from(changelog));
}

/// Installed-app facts for the updater, or an honest error when
/// they cannot be read (desktop build, PackageManager failure).
/// Also returns the installed APK bytes (delta base + certs).
fn installed_update_facts() -> Result<(update::InstalledApp, Vec<u8>), String> {
    let facts = android::installed_package_facts()
        .ok_or_else(|| "in-app updates are Android-only".to_string())?;
    let apk_bytes = std::fs::read(&facts.source_dir)
        .map_err(|e| format!("could not read the installed APK: {e}"))?;
    let abi = match std::env::consts::ARCH {
        "aarch64" => "arm64-v8a",
        "arm" => "armeabi-v7a",
        "x86_64" => "x86_64",
        other => other,
    }
    .to_string();
    Ok((
        update::InstalledApp {
            application_id: facts.application_id,
            version_code: facts.version_code,
            abi,
            apk_sha256_hex: update::sha256_hex(&apk_bytes),
        },
        apk_bytes,
    ))
}

/// Wire the Settings → About update card to
/// [`update::UpdateService`]: throttled auto-check at launch,
/// manual check, verified delta/full download with an
/// indeterminate progress bar (the client reports no byte
/// progress, so none is faked), and the user-confirmed install
/// hand-off. All network/disk work runs on worker threads.
fn wire_updates(app: &AppWindow, state: &Arc<AppState>) {
    let service = Arc::new(std::sync::Mutex::new(update::UpdateService::new()));
    if let Ok(guard) = service.lock() {
        render_update_state(app, state, guard.state());
    }

    // One update action (check or download) on a worker thread,
    // rendering Checking first and the outcome after.
    fn run_update_action(
        weak: &Weak<AppWindow>,
        state: &Arc<AppState>,
        service: &Arc<std::sync::Mutex<update::UpdateService>>,
        action: impl FnOnce(&mut update::UpdateService, &AppState) + Send + 'static,
    ) {
        if let Some(app) = weak.upgrade() {
            render_update_state(&app, state, &update::UpdateState::Checking);
        }
        let state_for_work = state.clone();
        let service_for_work = service.clone();
        let state_for_done = state.clone();
        let service_for_done = service.clone();
        run_in_background(
            weak.clone(),
            move || {
                if let Ok(mut guard) = service_for_work.lock() {
                    action(&mut guard, &state_for_work);
                }
            },
            move |app, ()| {
                if let Ok(guard) = service_for_done.lock() {
                    render_update_state(app, &state_for_done, guard.state());
                }
            },
        );
    }

    // Throttled auto-check at launch (6 h spacing inside the
    // service; a rate limit is recorded, never retried in a loop).
    run_update_action(&app.as_weak(), state, &service, |service, state| {
        if let Ok((installed, _apk)) = installed_update_facts() {
            let _ = state.runtime.block_on(service.check(&installed, false));
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    let service_clone = service.clone();
    app.on_check_for_updates(move || {
        run_update_action(&weak, &state_clone, &service_clone, |service, state| {
            match installed_update_facts() {
                Ok((installed, _apk)) => {
                    let _ = state.runtime.block_on(service.check(&installed, true));
                }
                Err(message) => service.mark_failed(message),
            }
        });
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    let service_clone = service.clone();
    app.on_download_update(move || {
        run_update_action(&weak, &state_clone, &service_clone, |service, state| {
            let (_installed, apk_bytes) = match installed_update_facts() {
                Ok(facts) => facts,
                Err(message) => {
                    service.mark_failed(message);
                    return;
                }
            };
            let certs = match update::apk_cert_sha256_fingerprints(&apk_bytes) {
                Ok(certs) => certs,
                Err(error) => {
                    service.mark_failed(format!(
                        "could not read the installed signing certificate: {error}"
                    ));
                    return;
                }
            };
            let _ = state
                .runtime
                .block_on(service.download(&state.data_dir, &apk_bytes, &certs));
        });
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_install_update(move || {
        let apk_path = service.lock().ok().and_then(|guard| match guard.state() {
            update::UpdateState::ReadyToInstall { apk_path } => Some(apk_path.clone()),
            _ => None,
        });
        let Some(apk_path) = apk_path else {
            return;
        };
        if let Err(message) = update::install_verified_apk(&state_clone.data_dir, &apk_path) {
            if let Some(app) = weak.upgrade() {
                app.set_update_state_code(SharedString::from("failed"));
                app.set_update_status(SharedString::from(localise_ui(message)));
            }
        }
    });
}

/// Signal-style "Last backup … · size" line, or the honest
/// never-backed-up line.
fn refresh_last_backup_info(app: &AppWindow, state: &AppState) {
    let extra = state
        .extra_settings
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();
    let bn = is_bn(state);
    let text = if extra.last_backup_at_millis == 0 {
        if bn {
            "এখনো কোনো ব্যাকআপ নেওয়া হয়নি।".to_string()
        } else {
            "No backup has been created yet.".to_string()
        }
    } else {
        let day = (extra.last_backup_at_millis / 86_400_000) as i64;
        let (year, month, date) = civil_date(day);
        let kib = extra.last_backup_bytes.div_ceil(1024);
        if bn {
            format!("শেষ ব্যাকআপ: {year:04}-{month:02}-{date:02} · {kib} KiB")
        } else {
            format!("Last backup: {year:04}-{month:02}-{date:02} · {kib} KiB")
        }
    };
    app.set_backup_last_info(SharedString::from(text));
}

/// Wire backup export / import callbacks.
fn wire_backup(app: &AppWindow, state: &Arc<AppState>) {
    refresh_last_backup_info(app, state);
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_export_backup(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let passphrase = app.get_backup_passphrase().to_string();
        if passphrase.chars().count() < BACKUP_PASSPHRASE_MIN {
            show_error(&weak, "backup passphrase must be at least 8 characters");
            return;
        }
        if passphrase != app.get_backup_confirm_passphrase().as_str() {
            show_error(&weak, "backup passphrases do not match");
            return;
        }
        let extra = state_clone
            .extra_settings
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        // Build the encrypted bytes first, then hand them to the
        // native save picker — both steps block for seconds and
        // must not run on the UI thread.
        set_busy(&weak, "Exporting backup…");
        let store = state_clone.store.clone();
        let identity = state_clone.identity.clone();
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || {
                let bytes = export_backup_bytes(&store, &identity, &extra, &passphrase)?;
                let len = bytes.len() as u64;
                Ok((save_backup_bytes(bytes)?, len))
            },
            move |app, result| {
                clear_busy(&weak_for_done);
                match result {
                    Ok((true, len)) => {
                        clear_error(&weak_for_done);
                        if let Ok(mut guard) = state_for_done.extra_settings.lock() {
                            guard.last_backup_at_millis = now_millis();
                            guard.last_backup_bytes = len;
                            let snapshot = guard.clone();
                            let _ = save_extra_settings(
                                &state_for_done.store,
                                &state_for_done.data_dir,
                                &snapshot,
                            );
                        }
                        app.set_backup_passphrase(SharedString::from(""));
                        app.set_backup_confirm_passphrase(SharedString::from(""));
                        refresh_last_backup_info(app, &state_for_done);
                        set_success_status(app, "Backup exported.");
                    }
                    Ok((false, _)) => {}
                    Err(e) => show_error(&weak_for_done, &e.to_string()),
                }
            },
        );
    });

    let weak = app.as_weak();
    app.on_restart_app(move || match restart_app_process() {
        Ok(()) => {}
        Err(e) => show_error(&weak, &e.to_string()),
    });

    wire_backup_import(app, state);
}

/// Wire backup import (pick → preview → confirm restore, Signal
/// style), verify-only, and cancel.
fn wire_backup_import(app: &AppWindow, state: &Arc<AppState>) {
    // Shared pick+decrypt for import-preview and verify; the
    // difference is only whether the payload is stashed for a
    // confirmed restore.
    for verify_only in [false, true] {
        let weak = app.as_weak();
        let state_clone = state.clone();
        let handler = move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let passphrase = app.get_backup_passphrase().to_string();
            if passphrase.is_empty() {
                show_error(&weak, "enter the backup passphrase first");
                return;
            }
            set_busy(
                &weak,
                if verify_only {
                    "Verifying backup…"
                } else {
                    "Checking backup…"
                },
            );
            let weak_for_done = weak.clone();
            let state_for_done = state_clone.clone();
            run_in_background(
                weak.clone(),
                move || -> anyhow::Result<Option<(BackupSummary, bool)>> {
                    let local = pick_backup_file()?;
                    let Some(local) = local else {
                        return Ok(None);
                    };
                    let data = std::fs::read(local.path())?;
                    let payload = decrypt_backup_payload(&data, &passphrase)?;
                    let summary = payload.summary()?;
                    // Registration lock travels inside the
                    // backup: preview must say a PIN will be
                    // demanded before anything is applied.
                    let reg_lock_required =
                        registration_lock_app::record_from_backup_tables(&payload.tables).is_some();
                    if !verify_only {
                        if let Ok(mut slot) = PENDING_BACKUP.lock() {
                            *slot = Some(payload);
                        }
                    }
                    Ok(Some((summary, reg_lock_required)))
                },
                move |app, result| {
                    clear_busy(&weak_for_done);
                    match result {
                        Ok(Some((summary, reg_lock_required))) => {
                            clear_error(&weak_for_done);
                            let line = backup_preview_line(&summary, is_bn(&state_for_done));
                            app.set_backup_preview(SharedString::from(line));
                            app.set_backup_reg_lock_required(reg_lock_required && !verify_only);
                            app.set_backup_restore_pending(!verify_only);
                            if verify_only {
                                set_success_status(app, "Backup verified.");
                            }
                        }
                        Ok(None) => {}
                        Err(e) => show_error(&weak_for_done, &e.to_string()),
                    }
                },
            );
        };
        if verify_only {
            app.on_verify_backup(handler);
        } else {
            app.on_import_backup(handler);
        }
    }

    let weak = app.as_weak();
    app.on_cancel_restore_backup(move || {
        if let Ok(mut slot) = PENDING_BACKUP.lock() {
            *slot = None;
        }
        if let Some(app) = weak.upgrade() {
            app.set_backup_restore_pending(false);
            app.set_backup_reg_lock_required(false);
            app.set_backup_reg_lock_pin(SharedString::from(""));
            app.set_backup_preview(SharedString::from(""));
            set_success_status(&app, "Restore cancelled.");
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_confirm_restore_backup(move || {
        let payload = PENDING_BACKUP
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        let Some(mut payload) = payload else {
            show_error(&weak, "no backup is waiting to be restored");
            return;
        };
        set_busy(&weak, "Restoring backup…");
        let reg_lock_pin = weak
            .upgrade()
            .map_or_else(String::new, |app| app.get_backup_reg_lock_pin().to_string());
        let store = state_clone.store.clone();
        let data_dir = state_clone.data_dir.clone();
        let store_key = state_clone.store_key;
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || -> anyhow::Result<BackupSummary> {
                // Registration lock gate: restoring this
                // identity on a new device demands the PIN
                // before anything is applied. A wrong PIN
                // leaves the pending backup untouched for a
                // retry (lockout counters live in the record
                // that will be restored, so they persist).
                if let Some(mut record) =
                    registration_lock_app::record_from_backup_tables(&payload.tables)
                {
                    let outcome = if reg_lock_pin.is_empty() {
                        None
                    } else {
                        Some(record.attempt(&reg_lock_pin, now_millis()))
                    };
                    if outcome != Some(crate::app_lock::PinAttempt::Unlocked) {
                        // Persist lockout counters back into
                        // the pending payload so retries in
                        // this session keep counting.
                        if let Ok(value) = serde_json::to_value(&record) {
                            if let Some(entries) = payload.tables.get_mut("app_state") {
                                for (key, slot_value) in entries.iter_mut() {
                                    if key
                                        == registration_lock_app::APP_STATE_REGISTRATION_LOCK
                                    {
                                        *slot_value = value.clone();
                                    }
                                }
                            }
                        }
                        if let Ok(mut slot) = PENDING_BACKUP.lock() {
                            *slot = Some(payload);
                        }
                        anyhow::bail!(if reg_lock_pin.is_empty() {
                            "registration lock is on for this identity — enter the registration PIN to restore"
                        } else {
                            "wrong registration PIN — restore not applied"
                        });
                    }
                }
                let summary = apply_backup_payload(&store, &payload, Some(&data_dir))?;
                save_identity(&data_dir, &store_key, &summary.identity)?;
                Ok(summary)
            },
            move |app, result| {
                clear_busy(&weak_for_done);
                match result {
                    Ok(summary) => {
                        clear_error(&weak_for_done);
                        app.set_backup_restore_pending(false);
                        app.set_backup_reg_lock_required(false);
                        app.set_backup_reg_lock_pin(SharedString::from(""));
                        app.set_backup_preview(SharedString::from(""));
                        app.set_backup_passphrase(SharedString::from(""));
                        // The restored identity only takes effect
                        // after a restart: the in-memory session
                        // still runs the old identity.
                        app.set_backup_restart_needed(true);
                        set_success_status(
                            app,
                            &format!(
                                "Backup imported: {} contacts, {} conversations, {} messages. Restart to use the restored identity.",
                                summary.contacts, summary.conversations, summary.messages
                            ),
                        );
                        refresh_chats(app, &state_for_done);
                        refresh_messages(app, &state_for_done);
                    }
                    Err(e) => show_error(&weak_for_done, &e.to_string()),
                }
            },
        );
    });
}

/// Refresh the username card (Settings → Messages & privacy)
/// from ExtraSettings: current username, privacy choice, and —
/// when a username is set and privacy allows showing it — the
/// share link + its QR. Nobody mode shows no link/QR at all.
fn refresh_username_ui(app: &AppWindow, state: &Arc<AppState>) {
    let extra = state
        .extra_settings
        .lock()
        .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
    let privacy = aether_messaging::UsernamePrivacy::from_stored(&extra.username_privacy);
    app.set_username(SharedString::from(extra.username.clone()));
    app.set_username_privacy(SharedString::from(match privacy {
        aether_messaging::UsernamePrivacy::Everyone => "everyone",
        aether_messaging::UsernamePrivacy::Nobody => "nobody",
        aether_messaging::UsernamePrivacy::ContactsOnly => "contacts",
    }));
    let link = aether_messaging::Username::parse(&extra.username)
        .ok()
        .filter(|_| privacy.may_show(true))
        .map(|username| {
            aether_messaging::username_link(&username, &app.get_invite_text().to_string())
        })
        .unwrap_or_default();
    if let Some(png) = invite_qr_png(&link) {
        app.set_username_qr_image(
            slint::Image::load_from_data(&png, Some("png")).unwrap_or_default(),
        );
    } else {
        app.set_username_qr_image(slint::Image::default());
    }
    app.set_username_link(SharedString::from(link));
}

/// Persist a mutated ExtraSettings clone and repaint the
/// username card; returns false (with status shown) on failure.
fn save_username_settings(
    app: &AppWindow,
    state: &Arc<AppState>,
    extra: ExtraSettings,
    done_en: &str,
) {
    if let Err(e) = save_extra_settings(&state.store, &state.data_dir, &extra) {
        warn!("failed to save username settings: {e}");
        app.set_settings_status(SharedString::from(localise_ui(
            "Could not save the username — try again.",
        )));
        return;
    }
    if let Ok(mut guard) = state.extra_settings.lock() {
        *guard = extra;
    }
    refresh_username_ui(app, state);
    app.set_settings_status(SharedString::from(localise_ui(done_en.to_string())));
}

/// Wire the Signal-style username card: set/change/delete the
/// username (discriminator auto-assigned from CSPRNG when the
/// user types only a name, kept stable across renames of the
/// same name), discovery-privacy picker, copy link. All
/// persist immediately, never via Save.
fn wire_username(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_set_username(move |input| {
        let Some(app) = weak.upgrade() else { return };
        let input = input.trim().trim_start_matches('@').to_string();
        let mut extra = state_clone
            .extra_settings
            .lock()
            .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
        // Full `name.42` typed: take it as-is. Bare name: keep
        // the existing discriminator when only the name part is
        // unchanged, otherwise assign a fresh random one
        // (Signal-style) so links people saved stay meaningful.
        let parsed = if input.contains('.') {
            aether_messaging::Username::parse(&input)
        } else {
            let existing = aether_messaging::Username::parse(&extra.username).ok();
            let discriminator = match &existing {
                Some(old) if old.name == input.to_ascii_lowercase() => old.discriminator.clone(),
                _ => {
                    let mut entropy = [0u8; 8];
                    let _ = SysRng.try_fill_bytes(&mut entropy);
                    aether_messaging::Username::discriminator_from_entropy(&entropy)
                }
            };
            aether_messaging::Username::new(&input, &discriminator)
        };
        match parsed {
            Ok(username) => {
                extra.username = username.to_string();
                save_username_settings(
                    &app,
                    &state_clone,
                    extra,
                    "Username saved. Share your link or QR so people can find you.",
                );
            }
            Err(e) => {
                app.set_settings_status(SharedString::from(localise_ui(e.message())));
            }
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_delete_username(move || {
        let Some(app) = weak.upgrade() else { return };
        let mut extra = state_clone
            .extra_settings
            .lock()
            .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
        extra.username = String::new();
        save_username_settings(
            &app,
            &state_clone,
            extra,
            "Username deleted. Old links still work as plain invites.",
        );
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_username_privacy_changed(move |choice| {
        let Some(app) = weak.upgrade() else { return };
        let mut extra = state_clone
            .extra_settings
            .lock()
            .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
        extra.username_privacy = match choice.as_str() {
            "everyone" => "everyone",
            "nobody" => "nobody",
            _ => "contacts_only",
        }
        .to_string();
        save_username_settings(&app, &state_clone, extra, "Username privacy updated.");
    });

    let weak = app.as_weak();
    app.on_copy_username_link(move || {
        let Some(app) = weak.upgrade() else { return };
        let link = app.get_username_link().to_string();
        if link.is_empty() {
            app.set_settings_status(SharedString::from(localise_ui(
                "Set a username first, then copy your link.",
            )));
        } else if copy_text_to_clipboard(&link) {
            app.set_settings_status(SharedString::from(localise_ui(
                "Username link copied to clipboard.",
            )));
            app.set_contacts_status(SharedString::from(localise_ui(
                "Username link copied to clipboard.",
            )));
        } else {
            app.set_settings_status(SharedString::from(localise_ui(
                "Copy didn't work — share the QR code instead.",
            )));
        }
    });
}

/// Wire copy-invite and safety-number callbacks.
fn wire_identity_actions(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_copy_invite(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let text = app.get_invite_text().to_string();
        if text.is_empty() {
            show_error(&weak, "no invite text to copy yet");
            return;
        }
        if copy_text_to_clipboard(&text) {
            app.set_status_text(SharedString::from(localise_ui("Invite copied to clipboard.")));
            app.set_settings_status(SharedString::from(localise_ui("Invite copied to clipboard.")));
            // The same button is offered on the Contacts page
            // next to "My QR": report the copy there too, where
            // the Settings status line never renders.
            app.set_contacts_status(SharedString::from(localise_ui("Invite copied to clipboard.")));
        } else {
            app.set_settings_status(SharedString::from(localise_ui(
                "Copy didn't work — share the QR code below instead.",
            )));
            app.set_contacts_status(SharedString::from(localise_ui(
                "Copy didn't work — select the invite text in the My QR panel and copy it manually.",
            )));
        }
        let _ = &state_clone;
    });

    // "Show safety number" only shows the number. It never marks
    // the peer verified — that takes the explicit confirm step
    // below, after the user compared the number out of band.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_verify_safety(move || {
        let Some(peer) = current_peer_id(&state_clone) else {
            show_error(&weak, "select a chat first to verify its safety number");
            return;
        };
        // A safety number is computed from two identity
        // fingerprints. A v2 invite (or an mDNS advertisement, or
        // the public-identity exchange) supplies the peer's
        // fingerprint, so the number is stored with the contact;
        // a v1 invite carries only the endpoint id, so the number
        // stays unavailable until the fingerprint is exchanged —
        // and is never invented.
        let stored = safety_number_for_peer(&state_clone, &peer);
        let text = if let Some(number) = stored {
            // Store the number when it was only computed from
            // the expected fingerprint, so the contact row
            // shows it later — but do NOT mark verified.
            if let Ok(mut contacts) = state_clone.store.list_contacts() {
                if let Some(contact) =
                    contacts.iter_mut().find(|contact| contact.peer_id == peer)
                {
                    if contact.safety_number.is_none() {
                        contact.safety_number = Some(number.clone());
                        let _ = state_clone.store.put_contact(contact);
                    }
                }
            }
            if let Some(app) = weak.upgrade() {
                app.set_safety_verify_pending(true);
                let contact = state_clone
                    .store
                    .list_contacts()
                    .ok()
                    .and_then(|contacts| {
                        contacts.into_iter().find(|c| c.peer_id == peer)
                    });
                app.set_safety_verify_name(SharedString::from(
                    contact
                        .as_ref()
                        .map(|c| c.display_name.clone())
                        .filter(|name| !name.is_empty())
                        .unwrap_or_else(|| peer.clone()),
                ));
                app.set_safety_verify_number(SharedString::from(
                    grouped_safety_number(&number),
                ));
                app.set_safety_verify_available(true);
                app.set_safety_verify_verified(
                    contact.as_ref().is_some_and(|c| c.verified),
                );
                if let Some(png) = invite_qr_png(&safety_qr_payload(&number)) {
                    app.set_safety_verify_qr_image(
                        slint::Image::load_from_data(&png, Some("png"))
                            .unwrap_or_default(),
                    );
                }
                app.set_safety_verify_visible(true);
            }
            format!(
                "Safety number with {peer}: {number}. Compare this number with your peer out of band, then tap 'I compared — mark verified'."
            )
        } else {
            if let Some(app) = weak.upgrade() {
                app.set_safety_verify_pending(false);
                app.set_safety_verify_verified(true);
                app.set_safety_verify_name(SharedString::from(peer.clone()));
                app.set_safety_verify_number(SharedString::default());
                app.set_safety_verify_available(false);
                app.set_safety_verify_verified(false);
                app.set_safety_verify_visible(true);
            }
            format!(
                "No safety number stored for this peer yet: the invite carried only the peer's endpoint id, not its identity fingerprint, so the number cannot be computed until that fingerprint is exchanged. Our fingerprint is {}.",
                state_clone.fingerprint
            )
        };
        if let Some(app) = weak.upgrade() {
            app.set_my_safety_number(SharedString::from(localise_ui(text)));
            refresh_chats(&app, &state_clone);
        }
        info!("safety number shown for peer {peer}");
    });

    wire_safety_confirm(app, state);
    wire_safety_copy_unmark(app, state);
}

/// The explicit second step: only after the user compared the
/// number out of band does the contact become verified.
fn wire_safety_confirm(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_confirm_safety_verified(move || {
        let Some(peer) = current_peer_id(&state_clone) else {
            show_error(&weak, "select a chat first to verify its safety number");
            return;
        };
        let Some(number) = safety_number_for_peer(&state_clone, &peer) else {
            show_error(
                &weak,
                "no safety number to verify yet — exchange fingerprints with this peer first",
            );
            return;
        };
        let mut saved = false;
        if let Ok(mut contacts) = state_clone.store.list_contacts() {
            if let Some(contact) = contacts.iter_mut().find(|contact| contact.peer_id == peer) {
                contact.verified = true;
                contact.safety_number = Some(number.clone());
                saved = state_clone.store.put_contact(contact).is_ok();
            }
        }
        if saved {
            clear_error(&weak);
            if let Some(app) = weak.upgrade() {
                app.set_safety_verify_pending(false);
                app.set_my_safety_number(SharedString::from(localise_ui(format!(
                    "Safety number with {peer}: {number} — verified. You compared it out of band."
                ))));
                refresh_chats(&app, &state_clone);
                refresh_messages(&app, &state_clone);
            }
        } else {
            show_error(
                &weak,
                "could not save the verified flag — the contact could not be saved",
            );
        }
    });
}

fn wire_safety_copy_unmark(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_copy_safety_number(move || {
        let Some(peer) = current_peer_id(&state_clone) else {
            return;
        };
        if let Some(number) = safety_number_for_peer(&state_clone, &peer) {
            let grouped = grouped_safety_number(&number).replace('\n', " ");
            if copy_text_to_clipboard(&grouped) {
                if let Some(app) = weak.upgrade() {
                    app.set_my_safety_number(SharedString::from(localise_ui(
                        "Safety number copied to clipboard.",
                    )));
                }
            }
        }
    });
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_unmark_safety_verified(move || {
        let Some(peer) = current_peer_id(&state_clone) else {
            return;
        };
        let mut saved = false;
        if let Ok(mut contacts) = state_clone.store.list_contacts() {
            if let Some(contact) = contacts.iter_mut().find(|contact| contact.peer_id == peer) {
                contact.verified = false;
                saved = state_clone.store.put_contact(contact).is_ok();
            }
        }
        if saved {
            if let Some(app) = weak.upgrade() {
                app.set_safety_verify_verified(false);
                refresh_chats(&app, &state_clone);
                refresh_messages(&app, &state_clone);
            }
        }
    });
}

/// The safety number for a peer, when one can be computed: the
/// number stored with the contact, or one computed from the
/// expected fingerprint (v2 invite / LAN advertisement). Returns
/// `None` when no fingerprint has been exchanged yet.
fn safety_number_for_peer(state: &AppState, peer: &str) -> Option<String> {
    state
        .store
        .list_contacts()
        .ok()
        .and_then(|contacts| {
            contacts
                .into_iter()
                .find(|contact| contact.peer_id == peer)
                .and_then(|contact| contact.safety_number)
        })
        .or_else(|| {
            state.expected_fingerprint(peer).and_then(|fingerprint| {
                safety_number_for_invite(&state.fingerprint, Some(&fingerprint))
            })
        })
}

/// Signal display grouping: 60 digits as 12 groups of 5, three
/// groups per line. Display only — the stored number keeps its
/// 5x12 form and the digits are identical.
fn grouped_safety_number(number: &str) -> String {
    let digits: String = number.chars().filter(char::is_ascii_digit).collect();
    let groups: Vec<&str> = digits
        .as_bytes()
        .chunks(5)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or(""))
        .collect();
    groups
        .chunks(3)
        .map(|row| row.join("  "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// QR payload for the verify screen: digits only, so a scan can
/// be compared exactly. Parsing accepts only this shape.
fn safety_qr_payload(number: &str) -> String {
    let digits: String = number.chars().filter(char::is_ascii_digit).collect();
    format!("aether://safety/{digits}")
}

fn parse_safety_qr(text: &str) -> Option<String> {
    let digits = text.trim().strip_prefix("aether://safety/")?;
    (digits.len() == 60 && digits.chars().all(|c| c.is_ascii_digit())).then(|| digits.to_string())
}

/// Form values from the settings screen.
#[allow(clippy::struct_excessive_bools)]
// The six booleans are independent user settings, not a state
// machine; an enum per toggle would be noise.
pub struct SettingsForm<'a> {
    /// Display name for this identity.
    pub display_name: &'a str,
    /// Whether notifications are enabled.
    pub notifications: bool,
    /// Whether read receipts are enabled.
    pub read_receipts: bool,
    /// Whether typing indicators are enabled.
    pub typing_indicators: bool,
    /// Maximum video quality: "720p", "1080p", "4k" or "4k60".
    pub max_quality: &'a str,
    /// Custom relay URL, if any.
    pub relay_url: &'a str,
    /// Whether the opt-in relay is enabled.
    pub use_relay: bool,
    /// TURN server URL for calls across NAT, if any (uses the turn or turns scheme).
    pub turn_url: &'a str,
    /// TURN username, if a TURN server is configured.
    pub turn_username: &'a str,
    /// TURN credential, if a TURN server is configured.
    pub turn_credential: &'a str,
    /// Whether calls must relay through TURN only (no direct/STUN).
    pub turn_relay_only: bool,
    /// Whether the user opted into the public Google STUN server
    /// for calls (off by default; see `ExtraSettings::use_stun`).
    pub use_stun: bool,
    /// Whether mainline DHT discovery is on (on by default;
    /// see `ExtraSettings::use_dht`). Takes effect on the next
    /// launch, like the relay.
    pub use_dht: bool,
}

/// Persist settings from the settings screen.
///
/// # Errors
///
/// Returns an error when the video quality is unknown or the store
/// or settings file cannot be written.
fn save_settings(state: &AppState, form: &SettingsForm<'_>) -> anyhow::Result<()> {
    if !matches!(form.max_quality, "720p" | "1080p" | "4k" | "4k60") {
        anyhow::bail!("Video quality must be 720p, 1080p, 4k or 4k60.");
    }
    // A bad custom relay URL used to fall back to n0 with only a
    // log line; it is rejected here instead, before anything is
    // saved, and the UI shows the reason inline.
    validate_relay_url(form.relay_url)?;
    // Same for TURN: a non-empty URL must be a turn:/turns: URL,
    // otherwise the ICE stack would silently ignore it.
    let turn_url = form.turn_url.trim();
    if !(turn_url.is_empty() || turn_url.starts_with("turn:") || turn_url.starts_with("turns:")) {
        anyhow::bail!("TURN URL must start with turn: or turns: (got {turn_url})");
    }
    let mut settings = state.store.settings()?;
    settings.display_name = form.display_name.to_string();
    settings.read_receipts = form.read_receipts;
    settings.typing_indicators = form.typing_indicators;
    settings.max_video_quality = form.max_quality.to_string();
    settings.use_n0_relay = form.use_relay;
    settings.turn_url = turn_url.to_string();
    settings.turn_username = form.turn_username.to_string();
    settings.turn_credential = form.turn_credential.to_string();
    settings.turn_relay_only = form.turn_relay_only;
    state.store.put_settings(&settings)?;
    let extra = ExtraSettings {
        notifications: form.notifications,
        relay_url: form.relay_url.to_string(),
        use_stun: form.use_stun,
        use_dht: form.use_dht,
        // The first-run DHT notice is not a Settings-page toggle:
        // it survives a save until the user dismisses it (see
        // `wire_settings` / `dismiss_dht_notice`).
        dht_notice_pending: state
            .extra_settings
            .lock()
            .is_ok_and(|guard| guard.dht_notice_pending),
        // Language persists immediately on its own callback;
        // a Settings save must not reset it.
        language: state
            .extra_settings
            .lock()
            .map_or_else(|_| default_language(), |guard| guard.language.clone()),
        presence_privacy: state.extra_settings.lock().map_or_else(
            |_| default_presence_privacy(),
            |guard| guard.presence_privacy.clone(),
        ),
        // Story privacy / view receipts persist immediately
        // on their own callbacks; a save must not reset them.
        story_privacy: state.extra_settings.lock().map_or_else(
            |_| default_story_privacy(),
            |guard| guard.story_privacy.clone(),
        ),
        story_view_receipts: state.extra_settings.lock().map_or_else(
            |_| default_story_view_receipts(),
            |guard| guard.story_view_receipts,
        ),
        // Peer-help consent and last-backup info persist on
        // their own paths; a save must not reset them.
        peer_relay_volunteer: state
            .extra_settings
            .lock()
            .is_ok_and(|guard| guard.peer_relay_volunteer),
        custody_carry: state
            .extra_settings
            .lock()
            .is_ok_and(|guard| guard.custody_carry),
        use_peer_help: state
            .extra_settings
            .lock()
            .is_ok_and(|guard| guard.use_peer_help),
        last_backup_at_millis: state
            .extra_settings
            .lock()
            .map_or(0, |guard| guard.last_backup_at_millis),
        last_backup_bytes: state
            .extra_settings
            .lock()
            .map_or(0, |guard| guard.last_backup_bytes),
        // Accessibility persists on its own callbacks too.
        font_scale_percent: state.extra_settings.lock().map_or_else(
            |_| default_font_scale_percent(),
            |guard| guard.font_scale_percent,
        ),
        reduced_motion: state
            .extra_settings
            .lock()
            .is_ok_and(|guard| guard.reduced_motion),
        // Username + screen lock persist on their own
        // callbacks; a Settings save must not reset them.
        username: state
            .extra_settings
            .lock()
            .map_or_else(String::new, |guard| guard.username.clone()),
        username_privacy: state.extra_settings.lock().map_or_else(
            |_| default_username_privacy(),
            |guard| guard.username_privacy.clone(),
        ),
        app_lock_enabled: state
            .extra_settings
            .lock()
            .is_ok_and(|guard| guard.app_lock_enabled),
        app_lock_timeout_secs: state
            .extra_settings
            .lock()
            .map_or_else(default_app_lock_timeout_secs, |guard| {
                guard.app_lock_timeout_secs
            }),
        app_lock_biometric: state
            .extra_settings
            .lock()
            .map_or_else(default_app_lock_biometric, |guard| guard.app_lock_biometric),
        screenshot_block: state
            .extra_settings
            .lock()
            .is_ok_and(|guard| guard.screenshot_block),
        incognito_keyboard: state
            .extra_settings
            .lock()
            .is_ok_and(|guard| guard.incognito_keyboard),
    };
    save_extra_settings(&state.store, &state.data_dir, &extra)?;
    if let Ok(mut guard) = state.extra_settings.lock() {
        *guard = extra;
    }
    if !form.relay_url.is_empty() && form.use_relay {
        info!("custom relay URL saved; it takes effect on the next launch");
    }
    info!("settings saved");
    Ok(())
}

/// The app entry point, shared by the desktop binary
/// (`crates/aether-desktop`) and by `android_main` on Android: one
/// startup path for both, so
/// the APK runs exactly the same app as the desktop build.
///
/// # Errors
///
/// Returns an error when startup (store, identity, node, or UI)
/// fails.
pub fn run_app() -> anyhow::Result<()> {
    init_logging();
    let data_dir = resolve_data_dir();
    let _ = std::fs::create_dir_all(&data_dir);
    // First paint first: the window goes up with a busy shell
    // and `startup` (store open, identity, node bind — the
    // bind alone can take seconds on a cold network) runs on
    // a worker thread. The result is delivered back to the
    // event loop, which runs the same `init_app` as before;
    // callbacks are simply unwired until then, so taps during
    // the brief startup are no-ops behind the busy line.
    let app = AppWindow::new()?;
    app.set_busy_text(SharedString::from(localise_ui("Starting…")));
    app.set_status_text(SharedString::from(localise_ui("Starting…")));
    let weak = app.as_weak();
    // A hard startup failure is reported after the event loop
    // quits, so the caller still sees the real error.
    let startup_error: Arc<Mutex<Option<anyhow::Error>>> = Arc::new(Mutex::new(None));
    let error_slot = startup_error.clone();
    std::thread::spawn(move || {
        let result = startup();
        let _ = slint::invoke_from_event_loop(move || match result {
            Ok(startup) => {
                if let Some(app) = weak.upgrade() {
                    app.set_busy_text(SharedString::from(""));
                    init_app(&app, startup);
                }
            }
            Err(e) if store_needs_passphrase(&data_dir) => {
                // The store is passphrase-protected and no
                // passphrase was available (on Android there
                // is no terminal for the stdin prompt): ask
                // for it in the UI instead of exiting.
                warn!("store is locked ({e}); showing the unlock screen");
                if let Some(app) = weak.upgrade() {
                    app.set_busy_text(SharedString::from(""));
                    wire_unlock_flow(&app, data_dir);
                }
            }
            Err(e) => {
                error!("startup failed: {e:#}");
                if let Ok(mut guard) = error_slot.lock() {
                    *guard = Some(e);
                }
                let _ = slint::quit_event_loop();
            }
        });
    });
    app.run()?;
    match startup_error.lock().ok().and_then(|mut guard| guard.take()) {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Create the window's initial state, wire the callbacks and spawn
/// the node task; the caller runs the event loop. Split out of
/// `run_app` so the unlock flow can finish the same initialisation on
/// a window that is already running. Nothing here can fail: the
/// fallible setup (store, identity, node) already happened in
/// `startup` / `startup_with_key`.
/// Sticker packs at startup: the bundled pack is installed
/// (again — on restart it is already there) and any
/// user-installed packs are hydrated from the store into the
/// in-memory pack store. The bundled record is persisted
/// once, so it survives a restart even if the in-memory
/// install is ever skipped.
fn hydrate_sticker_packs(state: &AppState) {
    // Sticker packs: the bundled pack is installed (again, on
    // restart it is already there) and any user-installed packs
    // are hydrated from the store into the in-memory pack store.
    // The bundled record is persisted once, so it survives a
    // restart even if the in-memory install is ever skipped.
    {
        if let Ok(mut packs) = state.sticker_packs.lock() {
            let _ = packs.install_bundled();
            if let Ok(stored) = state.store.list_sticker_packs() {
                for record in stored {
                    let _ = packs.install(record);
                }
            }
        }
        if state
            .store
            .get_sticker_pack(aether_media::BUNDLED_PACK_ID)
            .ok()
            .flatten()
            .is_none()
        {
            if let Ok(bundled) = aether_media::install_pack(&aether_media::bundled_pack_manifest())
            {
                let _ = state.store.put_sticker_pack(&bundled);
            }
        }
    }
}

fn init_app(app: &AppWindow, startup: Startup) {
    let state = startup.state;
    let _ = is_bn(&state);
    // Notification actions repaint through this handle.
    if let Ok(mut guard) = APP_WEAK.lock() {
        *guard = Some(app.as_weak());
    }
    app.set_my_fingerprint(SharedString::from(state.fingerprint.clone()));
    app.set_my_safety_number(SharedString::from(localise_ui(
        "Add a peer to compare safety numbers out of band.",
    )));
    app.set_status_text(SharedString::from(localise_ui(startup.status_text.clone())));
    let invite_qr = invite_qr_png(&startup.invite_text);
    app.set_invite_text(SharedString::from(startup.invite_text));
    if let Some(png) = invite_qr {
        app.set_invite_qr_image(
            slint::Image::load_from_data(&png, Some("png")).unwrap_or_default(),
        );
    }
    refresh_username_ui(app, &state);
    app.set_display_name(SharedString::from(startup.settings.display_name.clone()));
    // Theme restore (Appearance, Settings): Signal light is
    // the default; only an explicit stored "dark" restores
    // dark. Brand cobalt is fixed — any stored accent from
    // the old picker is ignored.
    app.set_theme_dark(startup.settings.theme == "dark");
    app.set_accent_color(slint::Color::from_rgb_u8(0x2C, 0x6B, 0xED));
    app.set_language(SharedString::from(
        state
            .extra_settings
            .lock()
            .map_or_else(|_| default_language(), |guard| guard.language.clone()),
    ));
    // Saved Messages always exists: the self-chat entry is pinned
    // at the top of the chat list from the first launch.
    if let Err(e) =
        aether_messaging::saved::ensure_saved_conversation(&state.store, &state.local_peer_id)
    {
        warn!("could not ensure Saved Messages: {e}");
    }
    hydrate_sticker_packs(&state);

    app.set_read_receipts(startup.settings.read_receipts);
    app.set_typing_indicators(startup.settings.typing_indicators);
    app.set_max_video_quality(SharedString::from(
        startup.settings.max_video_quality.clone(),
    ));
    app.set_use_relay(startup.settings.use_n0_relay);
    let extra = state
        .extra_settings
        .lock()
        .ok()
        .map_or(ExtraSettings::default(), |guard| guard.clone());
    app.set_notifications(extra.notifications);
    app.set_presence_privacy(SharedString::from(match extra.presence_privacy.as_str() {
        "everyone" => "everyone",
        "hidden" => "hidden",
        _ => "contacts",
    }));
    app.set_story_privacy(SharedString::from(if extra.story_privacy == "hidden" {
        "hidden"
    } else {
        "contacts"
    }));
    app.set_story_view_receipts(extra.story_view_receipts);
    app.set_font_scale(extra.font_scale_percent as f32 / 100.0);
    app.set_reduced_motion(extra.reduced_motion);
    app.set_screenshot_block(extra.screenshot_block);
    // Apply before the first frame the user can capture:
    // FLAG_SECURE must already be on when the window shows.
    apply_screenshot_block(extra.screenshot_block);
    app.set_incognito_keyboard(extra.incognito_keyboard);
    // Install the anchor view before the first keyboard
    // session so its EditorInfo already carries the
    // no-personalized-learning flag.
    apply_incognito_keyboard(extra.incognito_keyboard);
    app.set_peer_relay_volunteer(extra.peer_relay_volunteer);
    app.set_custody_carry(extra.custody_carry);
    app.set_use_peer_help(extra.use_peer_help);
    {
        let (en, bn) = relay_forward_app::status_text(&state);
        app.set_relay_forward_status(SharedString::from(tr(&state, &en, &bn).to_string()));
    }
    app.set_use_stun(extra.use_stun);
    app.set_use_dht(extra.use_dht);
    app.set_dht_notice_pending(extra.dht_notice_pending);
    app.set_dht_notice(DHT_NOTICE_TEXT.into());
    app.set_dht_status(SharedString::from(localise_ui(state.dht_status_text())));
    {
        let (en, bn) = rendezvous_app::status_text(&state);
        app.set_prekey_status(SharedString::from(tr(&state, &en, &bn).to_string()));
    }
    linked_devices_app::refresh(app, &state);
    app.set_mdns_status(SharedString::from(localise_ui(state.mdns_status_text())));
    app.set_relay_url(SharedString::from(extra.relay_url.clone()));
    app.set_turn_url(SharedString::from(startup.settings.turn_url.clone()));
    app.set_turn_username(SharedString::from(startup.settings.turn_username.clone()));
    app.set_turn_credential(SharedString::from(startup.settings.turn_credential.clone()));
    app.set_turn_relay_only(startup.settings.turn_relay_only);
    let custom_relay_failed = startup.status_text.contains("Custom relay failed");
    app.set_relay_warning(SharedString::from(
        relay_warning_for(
            &extra.relay_url,
            startup.settings.use_n0_relay,
            custom_relay_failed,
        )
        .unwrap_or_default(),
    ));
    refresh_sticker_packs(app, &state);
    refresh_emoji_sets(app, &state);
    app.set_gif_names(ModelRc::new(VecModel::from(asset_items("gifs", "gif"))));
    // Platform capabilities the UI gates buttons on: Android
    // cannot open files in another app or restart itself in place.
    app.set_can_open_external(!cfg!(target_os = "android"));
    app.set_can_restart_in_place(!cfg!(target_os = "android"));
    // The speakerphone button only exists on Android (see
    // `call-speakerphone` in app.slint): desktop has no
    // AudioManager to route.
    app.set_is_android(cfg!(target_os = "android"));
    refresh_chats(app, &state);
    refresh_messages(app, &state);
    refresh_groups(app, &state);
    wire_chat(app, &state);
    wire_qr_scan(app, &state);
    wire_calls(app, &state);
    calls_app::wire(app, &state);
    wire_profile(app, &state);
    wire_settings(app, &state);
    wire_groups(app, &state);
    wire_telegram_features(app, &state);
    // Hand the node to its background task: it owns the node,
    // polls for incoming frames, and serves send requests from
    // the UI. Sessions for already-known peers are established
    // eagerly so the first message needs no setup round-trip.
    // The mDNS browser starts on the same runtime: it advertises
    // this node on the LAN and feeds discovered peers to the node
    // task, which polls the browse channel.
    if let Some(node) = startup.node {
        // The node's bound UDP port goes into the mDNS record so
        // LAN peers learn a dialable address; read it before the
        // node moves into its background task below.
        let endpoint_addr = node.addr();
        let mdns_rx = start_mdns(&state, &endpoint_addr);
        let known: Vec<String> = state
            .known_peers
            .lock()
            .ok()
            .map(|guard| guard.keys().cloned().collect())
            .unwrap_or_default();
        // Spawn the node task BEFORE establishing sessions: a
        // session for a peer with no known address asks the node
        // task for a DHT lookup (dial-by-ID), and the task must
        // already be running to answer it — otherwise the lookup
        // would wait out its whole timeout with nobody listening.
        let state_clone = state.clone();
        let weak = app.as_weak();
        state
            .runtime
            .spawn(node_task(state_clone, node, startup.node_rx, weak, mdns_rx));
        // Eager session establishment can block per peer (a
        // DHT lookup waits out its timeout for an offline
        // peer), so it runs on a worker thread: first paint
        // and the chat list must not wait for every known
        // peer to answer or time out in sequence.
        let state_for_sessions = state.clone();
        std::thread::spawn(move || {
            for peer_id in known {
                if let Err(e) = establish_peer_session(&state_for_sessions, &peer_id) {
                    warn!("could not establish session for {peer_id}: {e}");
                }
            }
        });
    }
    // Push notifications start last: the node task must already
    // be running, because registering (re-)publishes our push
    // endpoint through it (`NodeRequest::PublishPush`) and a
    // distributor wake ping arrives as `NodeRequest::WakeFetch`.
    // On Android this also registers the JNI natives the Java
    // `PushReceiver` calls into; elsewhere it is a no-op (no
    // distributor exists on desktop, and the notifier falls back
    // to `notify-send` / nothing).
    crate::push::start_push(&state);
    // Repaint the LAN list AFTER mDNS has started, so the first
    // paint reflects the real state. (Previously this ran before
    // `start_mdns`, painting "unavailable" before the daemon had
    // a chance to start, and nothing ever repainted it.) The
    // Settings mDNS status repaints here too, for the same reason.
    app.set_mdns_status(SharedString::from(localise_ui(state.mdns_status_text())));
    refresh_lan_peers(app, &state);
}

/// Show the unlock screen: the store is passphrase-protected and no
/// passphrase was available at startup (Android has no terminal for
/// the stdin prompt). The user enters the passphrase; on success the
/// normal initialisation runs on the same window, on failure the
/// error stays on the unlock screen for a retry. The unlock attempt
/// runs on a worker thread (Argon2id + startup take seconds) and
/// the result is delivered back to the UI thread, so the window
/// never freezes. Wired onto the already-running window that
/// `run_app` painted first; the caller owns the event loop.
fn wire_unlock_flow(app: &AppWindow, data_dir: PathBuf) {
    app.set_locked(true);
    app.set_status_text(SharedString::from(localise_ui(
        "Locked — enter your passphrase to unlock.",
    )));
    let weak = app.as_weak();
    app.on_unlock(move |passphrase| {
        let passphrase = passphrase.to_string();
        let weak = weak.clone();
        let data_dir = data_dir.clone();
        // Argon2id takes seconds: show the busy line while the
        // worker thread runs.
        if let Some(app) = weak.upgrade() {
            app.set_unlocking(true);
            app.set_unlock_error(SharedString::from(localise_ui("")));
        }
        std::thread::spawn(move || {
            let result = obtain_store_key_with(&data_dir, Some(passphrase.as_str()))
                .and_then(|store_key| startup_with_key(data_dir, store_key));
            let _ = slint::invoke_from_event_loop(move || match result {
                Ok(startup) => {
                    if let Some(app) = weak.upgrade() {
                        app.set_locked(false);
                        app.set_unlocking(false);
                        app.set_unlock_error(SharedString::from(localise_ui("")));
                        init_app(&app, startup);
                    }
                }
                Err(e) => {
                    if let Some(app) = weak.upgrade() {
                        app.set_unlocking(false);
                        app.set_unlock_error(SharedString::from(localise_ui(format!("{e}"))));
                    }
                }
            });
        });
    });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use aether_store::records::{ConversationRecord, MessageRecord};

    #[test]
    fn runtime_workers_are_capped() {
        let workers = runtime_worker_threads();
        assert!((2..=4).contains(&workers), "workers={workers}");
        let runtime = build_runtime().unwrap();
        assert_eq!(runtime.metrics().num_workers(), workers);
    }

    fn temp_dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    fn test_store(dir: &Path, name: &str) -> Arc<Store> {
        Arc::new(Store::open(dir.join(name), [7u8; 32]).unwrap())
    }

    /// Count the senders on the stored peer connection. Holds the
    /// (std) mutex across the webrtc await: safe in a
    /// single-threaded test, where nothing else can take the lock
    /// while the count is being read.
    #[allow(clippy::await_holding_lock)]
    fn stored_sender_count(state: &Arc<AppState>) -> usize {
        state
            .runtime
            .block_on(async {
                state
                    .peer_connection
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .get_senders()
                    .await
            })
            .len()
    }

    #[test]
    fn hex_round_trip() {
        let bytes = [0u8, 1, 127, 255, 171];
        assert_eq!(hex_decode(&hex_encode(&bytes)).unwrap(), bytes);
        assert!(hex_decode("zz").is_err());
        assert!(hex_decode("abc").is_err());
    }

    #[test]
    fn node_tick_interval_adapts_to_activity() {
        // Idle: no 50 ms polling, events wake the select.
        assert_eq!(
            tick_interval_for(false, false),
            std::time::Duration::from_secs(1)
        );
        // Ringing/recording: timers stay honest.
        assert_eq!(
            tick_interval_for(false, true),
            std::time::Duration::from_millis(250)
        );
        // Live media: remote-frame cadence preserved.
        assert_eq!(
            tick_interval_for(true, false),
            std::time::Duration::from_millis(50)
        );
        assert_eq!(
            tick_interval_for(true, true),
            std::time::Duration::from_millis(50)
        );
    }

    #[test]
    fn argon2_key_is_deterministic_and_salt_sensitive() {
        let key_a = derive_store_key("correct horse", b"salt-one-1234567").unwrap();
        let key_b = derive_store_key("correct horse", b"salt-one-1234567").unwrap();
        let key_c = derive_store_key("correct horse", b"salt-two-1234567").unwrap();
        let key_d = derive_store_key("other passphrase", b"salt-one-1234567").unwrap();
        assert_eq!(key_a, key_b);
        assert_ne!(key_a, key_c);
        assert_ne!(key_a, key_d);
        assert_eq!(key_a.len(), 32);
    }

    /// Regression test for the Settings-page ANR (2026-11-30):
    /// the slow work the Settings callbacks do (Argon2id key
    /// derivation here, standing in for passphrase set / backup
    /// export / import) must run on a worker thread, never on the
    /// calling thread, and its result must still be delivered.
    /// `run_in_background` is the same handoff with the delivery
    /// posted to the Slint event loop instead of a channel.
    #[test]
    fn background_work_runs_off_the_calling_thread_and_delivers() {
        let caller = std::thread::current().id();
        let work_thread: Arc<std::sync::Mutex<Option<std::thread::ThreadId>>> =
            Arc::new(std::sync::Mutex::new(None));
        let (tx, rx) = std::sync::mpsc::channel();
        let work_thread_clone = work_thread.clone();
        run_in_background_with_deliver(
            move || {
                *work_thread_clone.lock().unwrap() = Some(std::thread::current().id());
                derive_store_key("background-work", b"salt-one-1234567").unwrap()
            },
            move |key| {
                let _ = tx.send(key);
            },
        );
        let key = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("background work should deliver its result");
        assert_eq!(
            key,
            derive_store_key("background-work", b"salt-one-1234567").unwrap()
        );
        let work = work_thread
            .lock()
            .unwrap()
            .expect("background work should have run");
        assert_ne!(
            work, caller,
            "slow work must not run on the calling (UI) thread"
        );
    }

    #[test]
    fn text_and_file_limits() {
        assert!(validate_text_message("hello").is_ok());
        assert!(validate_text_message(&"x".repeat(MAX_TEXT_BYTES)).is_ok());
        assert!(validate_text_message(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
        assert!(validate_file_size(100).is_ok());
        assert!(validate_file_size(MAX_FILE_BYTES).is_ok());
        assert!(validate_file_size(MAX_FILE_BYTES + 1).is_err());
    }

    #[test]
    fn chunking_counts_and_sizes() {
        assert_eq!(chunk_count(0, FILE_CHUNK_BYTES), 0);
        assert_eq!(chunk_count(1, FILE_CHUNK_BYTES), 1);
        assert_eq!(chunk_count(FILE_CHUNK_BYTES, FILE_CHUNK_BYTES), 1);
        assert_eq!(chunk_count(FILE_CHUNK_BYTES + 1, FILE_CHUNK_BYTES), 2);
        let data: Vec<u8> = (0..FILE_CHUNK_BYTES + 10)
            .map(|i| u8::try_from(i % 251).unwrap_or(u8::MAX))
            .collect();
        let chunks = split_chunks(&data, FILE_CHUNK_BYTES);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), FILE_CHUNK_BYTES);
        assert_eq!(chunks[1].len(), 10);
        assert_eq!(split_chunks(&data, 0).len(), 0);
    }

    #[test]
    fn identity_persists_with_stable_fingerprint() {
        let dir = temp_dir();
        let key = [9u8; 32];
        let identity = PersistedIdentity::from_identity(&Identity::generate());
        let fingerprint = identity.fingerprint();
        save_identity(dir.path(), &key, &identity).unwrap();
        let loaded = load_identity(dir.path(), &key).unwrap().unwrap();
        assert_eq!(loaded.fingerprint(), fingerprint);
        // The secrets survive the round trip, not just the fingerprint:
        // the restored identity signs and decapsulates like the original.
        let original = identity.identity().unwrap();
        let restored = loaded.identity().unwrap();
        assert_eq!(restored.fingerprint(), fingerprint);
        let signature = restored.sign(b"persisted identity check");
        assert!(
            aether_crypto::sig::HybridSigningKeypair::verify(
                &original.signing_public(),
                b"persisted identity check",
                &signature
            )
            .is_ok()
        );
        let (secret, ciphertext) = Identity::encapsulate_to(&restored.kem_public()).unwrap();
        assert_eq!(original.decapsulate(&ciphertext).unwrap(), secret);
        assert_eq!(restored.decapsulate(&ciphertext).unwrap(), secret);
        assert!(load_identity(dir.path(), &[8u8; 32]).is_err());
        let missing = temp_dir();
        assert!(load_identity(missing.path(), &key).unwrap().is_none());
    }

    #[test]
    fn backup_v2_round_trip_inspect_and_replace() {
        let dir = temp_dir();
        let store = test_store(dir.path(), "backup.redb");
        let identity = PersistedIdentity::from_identity(&Identity::generate());
        store
            .put_app_state("known_peers", &"peer-blob".to_string())
            .unwrap();
        let extra = ExtraSettings {
            language: "bn".to_string(),
            ..ExtraSettings::default()
        };
        let bytes = export_backup_bytes(&store, &identity, &extra, "correct horse").unwrap();
        // Inspect (verify) without touching the store.
        let summary = inspect_backup_bytes(&bytes, "correct horse").unwrap();
        assert!(summary.created_at_millis > 0);
        assert!(summary.records >= 1);
        assert!(inspect_backup_bytes(&bytes, "wrong passphrase").is_err());
        // Stale blob must not survive a replace-restore, and
        // extra settings come back with the backup.
        store
            .put_app_state("known_peers", &"stale".to_string())
            .unwrap();
        let path = dir.path().join("backup.yzbak");
        std::fs::write(&path, &bytes).unwrap();
        let restored = import_backup(&store, &path, "correct horse").unwrap();
        assert_eq!(restored.records, summary.records);
        assert_eq!(
            store
                .get_app_state::<String>("known_peers")
                .unwrap()
                .as_deref(),
            Some("peer-blob")
        );
        assert_eq!(
            load_extra_settings(&store, dir.path()).unwrap().language,
            "bn"
        );
    }

    #[test]
    fn backup_v3_includes_media_bytes_and_restores_paths() {
        let dir = temp_dir();
        let store = test_store(dir.path(), "backup-media.redb");
        let identity = PersistedIdentity::from_identity(&Identity::generate());
        // A downloaded photo on disk + a not-downloaded record.
        let photo = dir.path().join("photo.jpg");
        std::fs::write(&photo, b"fake-jpeg-bytes").unwrap();
        let hash = aether_crypto::blake3_hex(b"fake-jpeg-bytes");
        store
            .put_media(&aether_store::MediaRecord {
                id: "media-photo".to_string(),
                kind: "image".to_string(),
                file_name: Some("photo.jpg".to_string()),
                mime_type: Some("image/jpeg".to_string()),
                size_bytes: 15,
                blake3_hex: hash.clone(),
                local_path: Some(photo.to_string_lossy().into_owned()),
            })
            .unwrap();
        store
            .put_media(&aether_store::MediaRecord {
                id: "media-gone".to_string(),
                kind: "video".to_string(),
                file_name: Some("gone.mp4".to_string()),
                mime_type: None,
                size_bytes: 10,
                blake3_hex: aether_crypto::blake3_hex(b"not-here!!"),
                local_path: Some("/nonexistent/other-phone/gone.mp4".to_string()),
            })
            .unwrap();
        let bytes = export_backup_bytes(
            &store,
            &identity,
            &ExtraSettings::default(),
            "correct horse",
        )
        .unwrap();
        let summary = inspect_backup_bytes(&bytes, "correct horse").unwrap();
        assert_eq!(summary.media_files, 1);
        assert!(summary.media_bytes >= 15);
        // Restore into a fresh store + fresh data dir (new phone).
        let dir2 = temp_dir();
        let store2 = test_store(dir2.path(), "restored.redb");
        let path = dir2.path().join("backup.yzbak");
        std::fs::write(&path, &bytes).unwrap();
        import_backup_to(&store2, &path, "correct horse", Some(dir2.path())).unwrap();
        let restored = store2.get_media("media-photo").unwrap().unwrap();
        let restored_path = restored.local_path.expect("media path restored");
        assert!(restored_path.starts_with(dir2.path().to_string_lossy().as_ref()));
        assert_eq!(std::fs::read(&restored_path).unwrap(), b"fake-jpeg-bytes");
        // Not-in-backup media is honestly not-downloaded.
        let gone = store2.get_media("media-gone").unwrap().unwrap();
        assert!(gone.local_path.is_none());
    }

    #[test]
    fn extra_settings_round_trip() {
        let dir = temp_dir();
        let settings = ExtraSettings {
            notifications: false,
            relay_url: "https://relay.example.invalid".to_string(),
            use_stun: true,
            use_dht: true,
            dht_notice_pending: true,
            language: "bn".to_string(),
            presence_privacy: "hidden".to_string(),
            story_privacy: "hidden".to_string(),
            story_view_receipts: false,
            peer_relay_volunteer: true,
            custody_carry: true,
            use_peer_help: true,
            last_backup_at_millis: 123,
            last_backup_bytes: 456,
            font_scale_percent: 115,
            reduced_motion: true,
            username: "imran.42".to_string(),
            username_privacy: "everyone".to_string(),
            app_lock_enabled: true,
            app_lock_timeout_secs: 300,
            app_lock_biometric: false,
            screenshot_block: true,
            incognito_keyboard: true,
        };
        let store = test_store(dir.path(), "extra.redb");
        save_extra_settings(&store, dir.path(), &settings).unwrap();
        assert_eq!(load_extra_settings(&store, dir.path()).unwrap(), settings);
        // No plaintext side file is written any more (audit C5).
        assert!(!dir.path().join("app-settings.json").exists());
        let empty_dir = temp_dir();
        let empty_store = test_store(empty_dir.path(), "empty.redb");
        assert_eq!(
            load_extra_settings(&empty_store, empty_dir.path()).unwrap(),
            ExtraSettings::default()
        );
        // Settings saved before the STUN toggle existed have no
        // `use_stun` field; they must still parse — as STUN off.
        let old = serde_json::json!({
            "notifications": true,
            "relay_url": "",
        });
        let parsed: ExtraSettings = serde_json::from_value(old).unwrap();
        assert!(!parsed.use_stun);
        // No `screenshot_block` key either: off, like Signal.
        assert!(!parsed.screenshot_block);
        // No `incognito_keyboard` key either: off, like Signal.
        assert!(!parsed.incognito_keyboard);
        // Settings saved before the DHT toggle existed have no
        // `use_dht` field either. A bare serde parse defaults
        // them to DHT on (the new default); the real load path
        // additionally marks the first-run notice pending (see
        // `extra_settings_migration_turns_dht_on_with_notice`).
        assert!(parsed.use_dht);
        assert!(!parsed.dht_notice_pending);
        // No `language` key either: English default, BN opt-in.
        assert_eq!(parsed.language, "en");
        assert_eq!(settings.language, "bn");
    }

    #[test]
    fn avatar_index_is_deterministic_and_in_palette_range() {
        for seed in ["alice", "bob", "", "0123456789abcdef"] {
            let index = avatar_index(seed);
            assert!((0..8).contains(&index));
            assert_eq!(index, avatar_index(seed));
        }
        assert_eq!(date_label_for(0, None, 0, true), "আজ");
    }

    /// Migration: a settings file saved before DHT discovery was
    /// on by default (no `use_dht` key) loads with DHT on and the
    /// first-run notice pending — and the migrated file is
    /// written back, so the notice survives a restart. A file
    /// that carries an explicit `use_dht: false` (a choice the
    /// user made after the change) is respected exactly: no
    /// migration, no notice.
    #[test]
    fn extra_settings_migration_turns_dht_on_with_notice() {
        // Pre-change file: no `use_dht` key at all.
        let dir = temp_dir();
        std::fs::write(
            dir.path().join("app-settings.json"),
            serde_json::to_string(&serde_json::json!({
                "notifications": true,
                "relay_url": "",
                "use_stun": false,
            }))
            .unwrap(),
        )
        .unwrap();
        let store = test_store(dir.path(), "migrate.redb");
        let migrated = load_extra_settings(&store, dir.path()).unwrap();
        assert!(
            migrated.use_dht,
            "a pre-change file must migrate to DHT on, got {migrated:?}"
        );
        assert!(
            migrated.dht_notice_pending,
            "a pre-change file must show the first-run notice, got {migrated:?}"
        );
        // The migration persisted into the encrypted store and
        // the plaintext legacy file is gone (audit C5): a second
        // load reads the store, notice still pending.
        let again = load_extra_settings(&store, dir.path()).unwrap();
        assert_eq!(again, migrated);
        assert!(!dir.path().join("app-settings.json").exists());
        let stored: serde_json::Value = store
            .get_app_state(APP_STATE_EXTRA_SETTINGS)
            .unwrap()
            .unwrap();
        assert_eq!(stored["use_dht"], true);
        assert_eq!(stored["dht_notice_pending"], true);
        // Explicit opt-out after the change: respected, no notice.
        let dir = temp_dir();
        std::fs::write(
            dir.path().join("app-settings.json"),
            serde_json::to_string(&serde_json::json!({
                "notifications": true,
                "relay_url": "",
                "use_stun": false,
                "use_dht": false,
            }))
            .unwrap(),
        )
        .unwrap();
        let store = test_store(dir.path(), "explicit.redb");
        let explicit = load_extra_settings(&store, dir.path()).unwrap();
        assert!(!dir.path().join("app-settings.json").exists());
        assert!(!explicit.use_dht, "an explicit opt-out must be respected");
        assert!(
            !explicit.dht_notice_pending,
            "an explicit opt-out must not show the notice"
        );
    }

    /// Audit C5: legacy plaintext side files migrate into the
    /// encrypted store on first load and are deleted; a second
    /// load reads only the store.
    #[test]
    fn legacy_plaintext_side_files_migrate_into_encrypted_store() {
        let dir = temp_dir();
        let store = test_store(dir.path(), "legacy.redb");
        let peers = HashMap::from([("peer-1".to_string(), "aether2:invite".to_string())]);
        let fingerprints = HashMap::from([("peer-1".to_string(), "ab".repeat(32))]);
        std::fs::write(
            dir.path().join("known-peers.json"),
            serde_json::to_vec(&peers).unwrap(),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("peer-fingerprints.json"),
            serde_json::to_vec(&fingerprints).unwrap(),
        )
        .unwrap();
        assert_eq!(load_known_peers(&store, dir.path()), peers);
        assert_eq!(
            load_expected_fingerprints(&store, dir.path(), &HashMap::new()),
            fingerprints
        );
        assert!(!dir.path().join("known-peers.json").exists());
        assert!(!dir.path().join("peer-fingerprints.json").exists());
        // Second load: store only, same values.
        assert_eq!(load_known_peers(&store, dir.path()), peers);
        assert_eq!(
            load_expected_fingerprints(&store, dir.path(), &HashMap::new()),
            fingerprints
        );
    }

    /// Audit C5 (follow-up): legacy plaintext `seen-book.json`
    /// and `push-state.json` migrate into the encrypted store
    /// on first load and are deleted; saves write only the
    /// store, and a second load reads only the store.
    #[test]
    fn legacy_seen_book_and_push_state_migrate_into_encrypted_store() {
        let dir = temp_dir();
        let store = test_store(dir.path(), "seen-push.redb");
        let mut book = SeenBook::new();
        book.track("msg-1", 1_000);
        std::fs::write(
            dir.path().join("seen-book.json"),
            serde_json::to_vec(&book).unwrap(),
        )
        .unwrap();
        let mut push = aether_push::PushState::default();
        push.set_unifiedpush(
            "550e8400-e29b-41d4-a716-446655440000",
            "io.heckel.ntfy",
            "https://ntfy.example.com/aether-abc123",
        );
        std::fs::write(
            dir.path().join("push-state.json"),
            serde_json::to_vec(&push).unwrap(),
        )
        .unwrap();
        assert_eq!(load_seen_book(&store, dir.path()), book);
        assert_eq!(load_push_state(&store, dir.path()), push);
        assert!(!dir.path().join("seen-book.json").exists());
        assert!(!dir.path().join("push-state.json").exists());
        // Saves go to the store only: no plaintext reappears.
        book.track("msg-2", 2_000);
        save_seen_book_to(&store, dir.path(), &book);
        push.clear_unifiedpush();
        save_push_state_to(&store, dir.path(), &push).unwrap();
        assert!(!dir.path().join("seen-book.json").exists());
        assert!(!dir.path().join("push-state.json").exists());
        // Second load: store only, same values.
        assert_eq!(load_seen_book(&store, dir.path()), book);
        assert_eq!(load_push_state(&store, dir.path()), push);
        // Push manager built on the store persists through it:
        // a registration change lands in the store, not a file.
        let manager = crate::push::new_push_manager(store.clone(), dir.path());
        manager
            .set_unifiedpush_registration(
                "550e8400-e29b-41d4-a716-446655440001",
                "io.heckel.ntfy",
                "https://ntfy.example.com/aether-def456",
            )
            .unwrap();
        assert!(!dir.path().join("push-state.json").exists());
        let reloaded = load_push_state(&store, dir.path());
        assert_eq!(
            reloaded.unifiedpush_endpoint.as_deref(),
            Some("https://ntfy.example.com/aether-def456")
        );
    }

    /// The three-state mDNS status text: daemon down, daemon up
    /// but joined to no LAN interface, daemon up and joined —
    /// plus the Android multicast-lock state. Each state says
    /// what is wrong (or working) and what to do instead; none
    /// claims LAN discovery works when it cannot.
    #[test]
    fn mdns_status_snapshot_has_three_states() {
        let base = MdnsStatus {
            ipv4_bound: true,
            ipv6_bound: true,
            ipv4_bind_error: None,
            ipv6_bind_error: None,
            joined_lan_ipv4_interfaces: vec!["wlan0".to_string()],
            ipv4_join_errors: Vec::new(),
            daemon_shutdown: false,
        };
        // Joined + lock held: working.
        let text = mdns_status_from_snapshot(&base, true);
        assert!(text.contains("working on wlan0"), "got {text:?}");
        // Joined but no multicast lock: up, but peers may not
        // appear — the lock is the reason, stated plainly.
        let text = mdns_status_from_snapshot(&base, false);
        assert!(text.contains("multicast lock is not held"), "got {text:?}");
        // Up but joined nowhere: the failure class that matters
        // on Android, named instead of a bare "unavailable".
        let text = mdns_status_from_snapshot(
            &MdnsStatus {
                joined_lan_ipv4_interfaces: Vec::new(),
                ..base.clone()
            },
            true,
        );
        assert!(text.contains("joined no Wi-Fi network"), "got {text:?}");
        // Socket could not bind: the bind error is the reason.
        let text = mdns_status_from_snapshot(
            &MdnsStatus {
                ipv4_bound: false,
                ipv4_bind_error: Some("address in use".to_string()),
                joined_lan_ipv4_interfaces: Vec::new(),
                ..base.clone()
            },
            true,
        );
        assert!(text.contains("address in use"), "got {text:?}");
        assert!(text.contains("cannot work"), "got {text:?}");
        // Daemon down: no discovery is possible.
        let text = mdns_status_from_snapshot(
            &MdnsStatus {
                daemon_shutdown: true,
                ..base.clone()
            },
            true,
        );
        assert!(text.contains("is down"), "got {text:?}");
    }

    /// No-central-server proof: the default path (DHT discovery
    /// on, relay off, STUN off, no TURN) contacts no central
    /// server. This test enumerates every network endpoint the
    /// default path can touch — from the actual default configs,
    /// not a hardcoded list — and asserts the only well-known
    /// hosts are the four public DHT bootstrap nodes (ordinary
    /// DHT peer nodes, not a aether server), plus pins the
    /// opt-in inventories from the same constants the wiring
    /// uses. It must fail if anyone re-adds a default central
    /// server: a default STUN URL breaks the `IceConfig::default`
    /// assertion, a default relay breaks the `SettingsRecord`
    /// assertion, and a default relay bind breaks the
    /// `bind_node_defaults_bind_local_and_dht_reports_status`
    /// assertions. DHT is on by default by design (see
    /// `ExtraSettings::use_dht`), so the default row names the
    /// bootstrap nodes instead of being empty.
    /// The endpoint list for one inventory row, by mode name.
    fn inventory_row(inventory: &[(&'static str, Vec<String>)], mode: &str) -> Vec<String> {
        inventory
            .iter()
            .find(|(name, _)| *name == mode)
            .unwrap_or_else(|| panic!("inventory is missing the {mode} row"))
            .1
            .clone()
    }

    #[test]
    fn default_path_contacts_no_central_server() {
        // 1. The default configs carry no central server: STUN
        // off, relay off, no TURN — and DHT on (the distributed
        // discovery network, not a server).
        let ice = IceConfig::default();
        assert!(
            ice.stun_urls.is_empty(),
            "default ICE config must not name a STUN server, got {:?}",
            ice.stun_urls
        );
        assert!(
            !ice.turn.is_configured(),
            "default ICE config must not name a TURN server"
        );
        let extra = ExtraSettings::default();
        assert!(!extra.use_stun, "STUN must be off by default");
        assert!(extra.use_dht, "DHT discovery must be on by default");
        assert!(
            extra.relay_url.is_empty(),
            "no relay URL by default, got {:?}",
            extra.relay_url
        );
        let settings = SettingsRecord::default();
        assert!(
            !settings.use_n0_relay,
            "the n0 relay must be off by default"
        );
        assert!(
            settings.turn_url.is_empty(),
            "no TURN URL by default, got {:?}",
            settings.turn_url
        );
        // 2. The ICE config the app actually builds from default
        // settings adds nothing either.
        let dir = temp_dir();
        let state = test_state(dir.path());
        assert!(!state.store.settings().unwrap().use_n0_relay);
        let ice = ice_config_from_settings(&state);
        assert_eq!(ice.stun_urls, Vec::<String>::new());
        assert!(!ice.turn.is_configured());
        // 3. The endpoint inventory of the default path names
        // exactly the four DHT bootstrap nodes plus the two
        // runtime entries — and no central server — and each
        // opt-in mode lists exactly its named endpoints.
        let inventory = network_endpoint_inventory("", "");
        let default_row = inventory_row(&inventory, "default");
        assert_eq!(
            default_row[..4],
            DHT_BOOTSTRAP_NODES.map(ToString::to_string),
            "the default inventory must name exactly the four DHT bootstrap nodes first"
        );
        assert_eq!(
            default_row.len(),
            6,
            "the default inventory is the four bootstrap nodes plus the two runtime entries, got {default_row:?}"
        );
        assert!(
            !default_row
                .iter()
                .any(|endpoint| endpoint.contains("google") || endpoint.contains("n0 relay")),
            "the default path must contact no relay or STUN server, got {default_row:?}"
        );
        assert_eq!(
            inventory_row(&inventory, "opt-in STUN"),
            vec![OPT_IN_STUN_URL.to_string()]
        );
        assert!(
            !inventory.iter().any(|(name, _)| *name == "opt-in DHT"),
            "DHT is default-on now, so there is no separate opt-in DHT row"
        );
        assert!(
            !inventory
                .iter()
                .any(|(name, _)| *name == "opt-in custom relay"),
            "no custom relay row when no relay URL is configured"
        );
        assert!(
            !inventory
                .iter()
                .any(|(name, _)| *name == "user-configured TURN"),
            "no TURN row when no TURN URL is configured"
        );
        let inventory =
            network_endpoint_inventory("https://relay.example.com", "turn:turn.example.com:3478");
        assert_eq!(
            inventory_row(&inventory, "opt-in custom relay"),
            vec!["https://relay.example.com".to_string()]
        );
        assert_eq!(
            inventory_row(&inventory, "user-configured TURN"),
            vec!["turn:turn.example.com:3478".to_string()]
        );
        // 4. With DHT on by default, dial-by-ID is enabled — but
        // in this test state there is no node task to answer, so
        // a lookup still returns immediately with nothing: no
        // wait, no fake address.
        let dir = temp_dir();
        let state = test_state(dir.path());
        assert!(state.dht_enabled());
        let unknown = iroh::SecretKey::generate().public().to_string();
        assert!(state.lookup_peer_via_dht(&unknown).is_none());
        assert!(state.lookup_peer_via_dht("not an endpoint id").is_none());
    }

    /// Companion to `default_path_contacts_no_central_server`:
    /// binding with default settings (DHT on) binds `WithDht`
    /// and reports the DHT status honestly in the status line —
    /// a DHT node that cannot start still binds (local-only) and
    /// reports Unavailable with the reason instead of pretending
    /// discovery works — and binding with DHT explicitly off
    /// binds Local (no DHT handle, no relay in the address,
    /// status says "no server"). (Local mode is
    /// `presets::Minimal` — no relay, no DNS/Pkarr lookup, no n0
    /// servers; see `Node::bind` — and these assertions pin the
    /// observable consequences.)
    #[test]
    fn bind_node_defaults_bind_local_and_dht_reports_status() {
        let runtime = build_runtime().unwrap();
        // Default (DHT on): WithDht, status mentions DHT.
        let (node, status) = bind_node(
            &runtime,
            &SettingsRecord::default(),
            "",
            ExtraSettings::default().use_dht,
            &[9u8; 32],
        );
        let node = node.expect("default bind must succeed");
        assert_eq!(node.mode(), &aether_p2p::NodeMode::WithDht);
        assert!(
            status.contains("DHT"),
            "default status must mention DHT, got {status:?}"
        );
        assert!(
            status.contains("no server"),
            "default status must still say no server, got {status:?}"
        );
        match node.dht_status() {
            DhtStatus::Ready | DhtStatus::NotStarted => {}
            DhtStatus::Unavailable { .. } => {
                assert!(
                    status.to_lowercase().contains("unavailable"),
                    "a failed DHT start must be reported, got {status:?}"
                );
            }
            DhtStatus::Disabled => panic!("a WithDht node must not report DHT Disabled"),
        }
        // A fresh WithDht node has a diagnostics handle with no
        // activity yet — never a fake publish count.
        let diagnostics = node
            .dht_diagnostics()
            .expect("a WithDht node has diagnostics");
        assert!(!diagnostics.has_activity());
        assert_eq!(diagnostics.summary(), "No DHT lookups or publishes yet.");
        runtime.block_on(async {
            node.shutdown().await.unwrap();
        });
        // DHT explicitly off: Local, Disabled, no relay, status
        // says "no server".
        let (node, status) = bind_node(&runtime, &SettingsRecord::default(), "", false, &[9u8; 32]);
        let node = node.expect("local bind must succeed");
        assert_eq!(node.mode(), &aether_p2p::NodeMode::Local);
        assert_eq!(node.dht_status(), DhtStatus::Disabled);
        assert!(node.dht_discovery().is_none());
        assert!(node.dht_diagnostics().is_none());
        assert_eq!(
            node.addr().relay_urls().count(),
            0,
            "a Local-mode node must carry no relay URL"
        );
        assert!(
            status.contains("no server"),
            "local status must say no server, got {status:?}"
        );
        runtime.block_on(async {
            node.shutdown().await.unwrap();
        });
        let (node, status) = bind_node(&runtime, &SettingsRecord::default(), "", true, &[9u8; 32]);
        let node = node.expect("DHT bind must succeed");
        assert_eq!(node.mode(), &aether_p2p::NodeMode::WithDht);
        assert!(
            status.contains("DHT"),
            "DHT status line must mention DHT, got {status:?}"
        );
        match node.dht_status() {
            DhtStatus::Ready | DhtStatus::NotStarted => {}
            DhtStatus::Unavailable { .. } => {
                assert!(
                    status.to_lowercase().contains("unavailable"),
                    "a failed DHT start must be reported, got {status:?}"
                );
            }
            DhtStatus::Disabled => panic!("a WithDht node must not report DHT Disabled"),
        }
        runtime.block_on(async {
            node.shutdown().await.unwrap();
        });
    }

    #[test]
    fn backup_round_trip_and_wrong_passphrase() {
        let dir = temp_dir();
        let store = test_store(dir.path(), "a.redb");
        let identity = PersistedIdentity::from_identity(&Identity::generate());
        let fingerprint = identity.fingerprint();
        store
            .put_contact(&ContactRecord {
                peer_id: "peer-1".into(),
                display_name: "Alice".into(),
                safety_number: None,
                verified: false,
                blocked: false,
                push_endpoint: None,
                created_millis: 1,
            })
            .unwrap();
        store
            .put_conversation(&ConversationRecord {
                id: "conv-1".into(),
                kind: "direct".into(),
                title: "Alice".into(),
                members: vec!["peer-1".into()],
                last_message_millis: 2,
                unread_count: 0,
                muted: false,
                folder: None,
                archived: false,
                disappearing_timer_secs: None,
                is_saved_messages: false,
                pinned_message_ids: Vec::new(),
            })
            .unwrap();
        store
            .put_message(&MessageRecord {
                id: "msg-1".into(),
                conversation_id: "conv-1".into(),
                sender_id: "peer-1".into(),
                kind: "text".into(),
                body: "hello".into(),
                reply_to: None,
                media_id: None,
                sent_millis: 3,
                status: "delivered".into(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            })
            .unwrap();
        let path = dir.path().join("backup.yzbak");
        export_backup(
            &store,
            &identity,
            &ExtraSettings::default(),
            &path,
            "backup-pass",
        )
        .unwrap();
        assert!(path.exists());
        let store_b = test_store(dir.path(), "b.redb");
        let summary = import_backup(&store_b, &path, "backup-pass").unwrap();
        assert_eq!(summary.identity.fingerprint(), fingerprint);
        assert_eq!(summary.contacts, 1);
        assert_eq!(summary.conversations, 1);
        assert_eq!(summary.messages, 1);
        assert_eq!(store_b.list_contacts().unwrap().len(), 1);
        assert_eq!(store_b.list_messages_for("conv-1").unwrap().len(), 1);
        assert!(import_backup(&store_b, &path, "wrong-pass").is_err());
        let mut tampered = std::fs::read(&path).unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        let bad_path = dir.path().join("bad.yzbak");
        std::fs::write(&bad_path, tampered).unwrap();
        assert!(import_backup(&store_b, &bad_path, "backup-pass").is_err());
    }

    #[test]
    fn invite_round_trip() {
        let invite = format!("{}@127.0.0.1:12345", "00".repeat(32));
        let addr = KnownPeerCache::parse_invite(&invite).unwrap();
        assert_eq!(invite_text_for(&addr, None), invite);
        assert!(KnownPeerCache::parse_invite("not an invite").is_err());
    }

    #[test]
    fn invite_text_for_keeps_the_v2_fingerprint() {
        // Regression test: persisting a known peer used to
        // re-encode its v2 invite as v1, dropping the fingerprint
        // the safety number is computed from.
        let fingerprint = "ab".repeat(32);
        let invite = KnownPeerCache::format_invite(
            &KnownPeerCache::parse_invite(&format!("{}@127.0.0.1:12345", "00".repeat(32))).unwrap(),
            Some(&fingerprint),
        );
        assert!(invite.starts_with("aether2:"));
        let addr = KnownPeerCache::parse_invite(&invite).unwrap();
        assert_eq!(invite_text_for(&addr, Some(&fingerprint)), invite);
        let parsed =
            KnownPeerCache::parse_invite_full(&invite_text_for(&addr, Some(&fingerprint))).unwrap();
        assert_eq!(
            parsed.identity_fingerprint.as_deref(),
            Some(fingerprint.as_str())
        );
        // Without a fingerprint the v1 form is still produced.
        assert_eq!(
            invite_text_for(&addr, None),
            format!("{}@127.0.0.1:12345", "00".repeat(32))
        );
    }

    #[test]
    fn data_dir_env_override() {
        std::env::set_var("AETHER_DATA_DIR", "/tmp/aether-test-data-dir");
        assert_eq!(
            resolve_data_dir(),
            PathBuf::from("/tmp/aether-test-data-dir")
        );
        std::env::remove_var("AETHER_DATA_DIR");
    }

    #[test]
    fn asset_bytes_returns_real_png_and_gif_bytes() {
        // The bytes path the Android pickers use (via `read_asset`)
        // must resolve the same shipped files the on-disk listing
        // finds: real PNG/GIF magic, not dummy bytes.
        let png = asset_bytes("stickers", "rocket.png").unwrap();
        assert!(png.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]));
        let gif = asset_bytes("gifs", "bounce.gif").unwrap();
        assert!(gif.starts_with(b"GIF89a") || gif.starts_with(b"GIF87a"));
        assert!(asset_bytes("stickers", "../secret").is_err());
        assert!(asset_bytes("stickers", "missing.png").is_err());
    }

    #[test]
    fn store_key_wrap_round_trip_and_wrong_passphrase() {
        let dir = temp_dir();
        let key = [0x42u8; 32];
        wrap_store_key(dir.path(), &key, "correct horse battery").unwrap();
        assert!(store_is_passphrase_protected(dir.path()));
        assert!(store_needs_passphrase(dir.path()));
        let wrapped = std::fs::read(dir.path().join("key-wrap.bin")).unwrap();
        let back = unwrap_store_key(&wrapped, "correct horse battery").unwrap();
        assert_eq!(back, key);
        // A wrong passphrase is an honest AEAD failure, never a
        // silent re-key or a fallback to a generated key.
        assert!(unwrap_store_key(&wrapped, "wrong passphrase").is_err());
    }

    #[test]
    fn set_store_passphrase_rejects_wrong_current_and_short_new() {
        let dir = temp_dir();
        // `test_state` hardcodes `store_key: [3u8; 32]`, so the
        // wrap must protect that same key.
        let key = [3u8; 32];
        wrap_store_key(dir.path(), &key, "first passphrase").unwrap();
        let state = test_state(dir.path());
        // Wrong current passphrase: nothing changes.
        assert!(set_store_passphrase(&state, "not the passphrase", "new passphrase").is_err());
        let wrapped = std::fs::read(dir.path().join("key-wrap.bin")).unwrap();
        assert_eq!(unwrap_store_key(&wrapped, "first passphrase").unwrap(), key);
        // Too short: rejected before anything is written.
        assert!(set_store_passphrase(&state, "first passphrase", "short").is_err());
        // Correct current + long enough new: re-wraps under the new one.
        set_store_passphrase(&state, "first passphrase", "second passphrase").unwrap();
        let wrapped = std::fs::read(dir.path().join("key-wrap.bin")).unwrap();
        assert!(unwrap_store_key(&wrapped, "first passphrase").is_err());
        assert_eq!(
            unwrap_store_key(&wrapped, "second passphrase").unwrap(),
            key
        );
    }

    #[test]
    fn set_store_passphrase_first_time_needs_no_current() {
        // No wrap, no legacy salt: the store key exists only in
        // memory, so setting a passphrase is the first protection
        // and needs no current passphrase.
        let dir = temp_dir();
        let state = test_state(dir.path());
        set_store_passphrase(&state, "", "brand new passphrase").unwrap();
        let wrapped = std::fs::read(dir.path().join("key-wrap.bin")).unwrap();
        assert_eq!(
            unwrap_store_key(&wrapped, "brand new passphrase").unwrap(),
            [3u8; 32]
        );
        assert!(store_is_passphrase_protected(dir.path()));
    }

    #[test]
    fn sticker_and_gif_assets_are_real_files() {
        let stickers = asset_names("stickers", "png");
        assert!(
            stickers.len() >= 8,
            "expected 8 stickers, got {}",
            stickers.len()
        );
        for name in &stickers {
            let path = asset_path("stickers", name).unwrap();
            let bytes = std::fs::read(&path).unwrap();
            assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n", "{name} is not a PNG");
            assert!(bytes.len() > 100, "{name} is suspiciously small");
        }
        let gifs = asset_names("gifs", "gif");
        assert!(gifs.len() >= 2, "expected 2 GIFs, got {}", gifs.len());
        for name in &gifs {
            let path = asset_path("gifs", name).unwrap();
            let bytes = std::fs::read(&path).unwrap();
            assert!(
                bytes.starts_with(b"GIF89a") || bytes.starts_with(b"GIF87a"),
                "{name} is not a GIF"
            );
        }
        assert!(asset_path("stickers", "../secret").is_err());
    }

    #[test]
    fn gif_assets_decode_to_preview_images() {
        // Slint's own loader covers only PNG + JPEG, so GIF
        // thumbnails used to come back empty (`has_image` false)
        // and the picker rows showed bare names. The Rust
        // decoder fallback must give every shipped GIF a real
        // non-empty preview image.
        for item in asset_items("gifs", "gif") {
            assert!(item.has_image, "GIF {} has no preview image", item.name);
            assert!(
                item.image.size().width > 0,
                "GIF {} has zero width",
                item.name
            );
            assert!(
                item.image.size().height > 0,
                "GIF {} has zero height",
                item.name
            );
        }
        for item in asset_items("stickers", "png") {
            assert!(item.has_image, "sticker {} has no preview image", item.name);
        }
    }

    /// A small two-sticker pack file, for the import tests.
    fn test_pack_json() -> String {
        r#"{"pack_id":"test-pack","name":"Test Pack","author":"tester","stickers":[{"media_id":"aaa","file_name":"a.png","mime_type":"image/png"},{"media_id":"bbb","file_name":"b.png"}]}"#
            .to_string()
    }

    #[test]
    fn sticker_pack_import_validates_and_persists() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        // Garbage is rejected with a clear error, never a crash:
        // not JSON, not UTF-8, and a manifest that fails
        // validation (no stickers).
        assert!(install_sticker_pack_json(&state, b"{not json").is_err());
        assert!(install_sticker_pack_json(&state, &[0xff, 0xfe, 0xfd]).is_err());
        assert!(
            install_sticker_pack_json(
                &state,
                br#"{"pack_id":"empty-pack","name":"Empty","stickers":[]}"#
            )
            .is_err()
        );
        // A good pack installs into memory and the store.
        let message = install_sticker_pack_json(&state, test_pack_json().as_bytes()).unwrap();
        assert!(message.contains("Test Pack"), "{message}");
        assert!(message.contains("2 stickers"), "{message}");
        assert!(
            state
                .sticker_packs
                .lock()
                .unwrap()
                .is_installed("test-pack")
        );
        assert_eq!(
            state.store.list_sticker_packs().unwrap().len(),
            1,
            "the installed pack must survive a restart via the store"
        );
        assert_eq!(
            state
                .store
                .get_sticker_pack("test-pack")
                .unwrap()
                .unwrap()
                .sticker_media_ids,
            vec!["aaa", "bbb"]
        );
        // Installing the same pack again is an error, never a
        // silent overwrite.
        assert!(install_sticker_pack_json(&state, test_pack_json().as_bytes()).is_err());
        assert_eq!(state.store.list_sticker_packs().unwrap().len(), 1);
    }

    #[test]
    fn sticker_pack_uninstall_protects_bundled() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        // The bundled pack is installed (memory + store), like
        // `hydrate_sticker_packs` does at startup.
        state
            .sticker_packs
            .lock()
            .unwrap()
            .install_bundled()
            .unwrap();
        state
            .store
            .put_sticker_pack(&aether_media::bundled_pack())
            .unwrap();
        // The bundled pack cannot be uninstalled: it stays in
        // memory and in the store.
        assert!(uninstall_sticker_pack_from_state(&state, aether_media::BUNDLED_PACK_ID).is_err());
        assert!(
            state
                .sticker_packs
                .lock()
                .unwrap()
                .is_installed(aether_media::BUNDLED_PACK_ID)
        );
        assert!(
            state
                .store
                .get_sticker_pack(aether_media::BUNDLED_PACK_ID)
                .unwrap()
                .is_some()
        );
        // An unknown pack cannot be uninstalled either.
        assert!(uninstall_sticker_pack_from_state(&state, "no-such-pack").is_err());
        // A user-installed pack uninstalls from memory and the
        // store at once.
        install_sticker_pack_json(&state, test_pack_json().as_bytes()).unwrap();
        assert_eq!(state.store.list_sticker_packs().unwrap().len(), 2);
        uninstall_sticker_pack_from_state(&state, "test-pack").unwrap();
        assert!(
            !state
                .sticker_packs
                .lock()
                .unwrap()
                .is_installed("test-pack")
        );
        assert!(state.store.get_sticker_pack("test-pack").unwrap().is_none());
        assert_eq!(state.store.list_sticker_packs().unwrap().len(), 1);
    }

    #[test]
    fn sticker_picker_lists_pack_stickers_and_marks_bundled() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        state
            .sticker_packs
            .lock()
            .unwrap()
            .install_bundled()
            .unwrap();
        install_sticker_pack_json(&state, test_pack_json().as_bytes()).unwrap();
        // The pack list shows both packs; only the user pack can
        // be uninstalled.
        let packs = sticker_pack_items(&state);
        assert_eq!(packs.len(), 2);
        let bundled = packs
            .iter()
            .find(|pack| pack.pack_id == aether_media::BUNDLED_PACK_ID)
            .unwrap();
        assert!(!bundled.can_uninstall);
        assert_eq!(bundled.detail, "8 stickers");
        let user = packs
            .iter()
            .find(|pack| pack.pack_id == "test-pack")
            .unwrap();
        assert!(user.can_uninstall);
        assert_eq!(user.detail, "2 stickers");
        // The picker rows keep the shipped stickers and add the
        // pack's two, tagged with pack id + media id; their bytes
        // are not on this device, so they have no preview image
        // yet but still list.
        let items = sticker_picker_items(&state);
        assert!(items.len() >= 10);
        let pack_rows: Vec<&AssetItem> = items
            .iter()
            .filter(|item| item.pack_id == "test-pack")
            .collect();
        assert_eq!(pack_rows.len(), 2);
        assert_eq!(pack_rows[0].media_id, "aaa");
        assert_eq!(pack_rows[1].media_id, "bbb");
        assert!(!pack_rows[0].has_image);
        assert!(items.iter().any(|item| item.pack_id.is_empty()));
    }

    #[test]
    fn pack_sticker_image_resolves_received_bytes_by_hash() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        // A sticker received over P2P: its media record is keyed
        // by a fresh id, but carries the pack sticker's BLAKE3
        // hash — the picker finds it through the hash.
        let bytes = asset_bytes("stickers", "smile.png").unwrap();
        let path = dir.path().join("smile.png");
        std::fs::write(&path, &bytes).unwrap();
        state
            .store
            .put_media(&MediaRecord {
                id: "some-uuid".into(),
                kind: "sticker".into(),
                file_name: Some("smile.png".into()),
                mime_type: Some("image/png".into()),
                size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                blake3_hex: "aaa".into(),
                local_path: Some(path.to_string_lossy().into_owned()),
            })
            .unwrap();
        let (image, has_image) = pack_sticker_image(&state, "aaa");
        assert!(has_image);
        assert!(image.size().width > 0 && image.size().height > 0);
        // A sticker whose bytes never arrived has no preview.
        assert!(!pack_sticker_image(&state, "bbb").1);
    }

    #[test]
    fn video_frame_to_rgba_guards_shape() {
        // A well-formed RGBA frame passes through unchanged.
        let frame = VideoFrame {
            width: 2,
            height: 2,
            format: "RGBA".to_string(),
            data: vec![9u8; 16],
        };
        let rgba = video_frame_to_rgba(&frame).unwrap();
        assert_eq!((rgba.width, rgba.height), (2, 2));
        assert_eq!(rgba.format, "RGBA");
        assert_eq!(rgba.data, vec![9u8; 16]);
        // Bytes that do not match the dimensions are rejected,
        // never reinterpreted.
        let short = VideoFrame {
            width: 2,
            height: 2,
            format: "RGBA".to_string(),
            data: vec![9u8; 15],
        };
        assert!(video_frame_to_rgba(&short).is_none());
        let zero = VideoFrame {
            width: 0,
            height: 2,
            format: "RGBA".to_string(),
            data: Vec::new(),
        };
        assert!(video_frame_to_rgba(&zero).is_none());
        // Unknown pixel formats and short I420 frames are out.
        let other = VideoFrame {
            width: 2,
            height: 2,
            format: "NV12".to_string(),
            data: vec![0u8; 24],
        };
        assert!(video_frame_to_rgba(&other).is_none());
        let short_i420 = VideoFrame {
            width: 2,
            height: 2,
            format: "I420".to_string(),
            data: vec![0u8; 5],
        };
        assert!(video_frame_to_rgba(&short_i420).is_none());
        // A well-formed I420 frame converts to RGBA.
        let i420 = VideoFrame {
            width: 2,
            height: 2,
            format: "I420".to_string(),
            data: vec![128u8; 6],
        };
        let rgba = video_frame_to_rgba(&i420).unwrap();
        assert_eq!((rgba.width, rgba.height), (2, 2));
        assert_eq!(rgba.format, "RGBA");
        assert_eq!(rgba.data.len(), 16);
    }

    #[test]
    fn video_note_ui_state_idle_defaults() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let record = MessageRecord {
            id: Uuid::now_v7().to_string(),
            conversation_id: Uuid::now_v7().to_string(),
            sender_id: "local-peer".to_string(),
            kind: "text".to_string(),
            body: "hi".to_string(),
            reply_to: None,
            media_id: None,
            sent_millis: now_millis(),
            status: "sent".to_string(),
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: None,
        };
        // A text message is never a player row.
        let (playing, _, has_image, progress) = video_note_ui_state(&state, &record, None);
        assert!(!playing);
        assert!(!has_image);
        assert_eq!(progress, -1.0);
        // A video-note message with no media yet shows the same
        // idle defaults (no thumbnail, no progress bar).
        let mut note = record.clone();
        note.kind = "video_note".to_string();
        let (playing, _, has_image, progress) = video_note_ui_state(&state, &note, None);
        assert!(!playing);
        assert!(!has_image);
        assert_eq!(progress, -1.0);
    }

    #[test]
    fn format_time_looks_right() {
        assert_eq!(format_time(0), "00:00");
        assert_eq!(format_time(3_661_000), "01:01");
    }

    #[test]
    fn targeted_refresh_row_target_and_unread_text() {
        // Saved Messages itself always lands first.
        assert_eq!(chat_row_target_index(true, true, 0), 0);
        assert_eq!(chat_row_target_index(true, false, 3), 0);
        // A normal chat goes under the pinned Saved row…
        assert_eq!(chat_row_target_index(false, true, 5), 1);
        // …but never displaces it when it already sits there,
        // and goes straight to the top without a Saved row.
        assert_eq!(chat_row_target_index(false, true, 1), 1);
        assert_eq!(chat_row_target_index(false, true, 0), 0);
        assert_eq!(chat_row_target_index(false, false, 4), 0);
        assert_eq!(unread_text(0), "0");
        assert_eq!(unread_text(99), "99");
        assert_eq!(unread_text(100), "99+");
    }

    #[test]
    fn seen_and_typing_labels_localise_with_real_times() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let mut book = SeenBook::new();
        assert!(book.apply(
            "msg-1",
            1_000,
            "peer",
            SeenStatus::Read,
            3_661_000,
            3_700_000,
        ));
        let seen = book.get("msg-1").unwrap();
        assert_eq!(seen_label_for(&state, seen), "Seen 01:01");
        assert_eq!(
            typing_action_text(&state, "Alice", TypingAction::RecordingVoice),
            "Alice is recording voice…"
        );
        state.extra_settings.lock().unwrap().language = "bn".to_string();
        assert_eq!(seen_label_for(&state, seen), "দেখা হয়েছে 01:01");
        assert_eq!(
            typing_action_text(&state, "Alice", TypingAction::RecordingVoice),
            "Alice ভয়েস রেকর্ড করছেন…"
        );
    }

    #[test]
    fn typing_repeat_frames_do_not_repaint() {
        use std::time::Duration;
        let fresh = Some(("Alice", TypingAction::Typing, Duration::from_secs(2)));
        // First frame, action change, name change and a frame
        // after the entry went stale all repaint.
        assert!(typing_frame_repaints(
            None,
            "Alice",
            TypingAction::Typing,
            true
        ));
        assert!(typing_frame_repaints(
            fresh,
            "Alice",
            TypingAction::RecordingVoice,
            true
        ));
        assert!(typing_frame_repaints(
            fresh,
            "Alicia",
            TypingAction::Typing,
            true
        ));
        assert!(typing_frame_repaints(
            Some((
                "Alice",
                TypingAction::Typing,
                TYPING_INDICATOR_TTL + Duration::from_secs(1),
            )),
            "Alice",
            TypingAction::Typing,
            true
        ));
        // The repeat frame peers send every few seconds does not.
        assert!(!typing_frame_repaints(
            fresh,
            "Alice",
            TypingAction::Typing,
            true
        ));
        // Stopping repaints only when something was showing.
        assert!(typing_frame_repaints(
            fresh,
            "",
            TypingAction::Typing,
            false
        ));
        assert!(!typing_frame_repaints(
            None,
            "",
            TypingAction::Typing,
            false
        ));
    }

    #[test]
    fn date_label_for_groups_by_day() {
        // 1970-01-01 is day 0; with "now" on day 2 it formats
        // as a plain date (neither today nor yesterday).
        assert_eq!(civil_date(0), (1970, 1, 1));
        assert_eq!(date_label_for(0, None, 2 * 86_400_000, false), "1 Jan 1970");
        // A fixed "now" (2026-12-02 12:00 UTC = day 20789:
        // 1796212800 s / 86400 = 20789.5).
        let now = 20_789 * 86_400_000 + 12 * 3_600_000;
        assert_eq!(date_label_for(now, None, now, false), "Today");
        assert_eq!(
            date_label_for(now, Some(day_number(now)), now, false),
            "",
            "same day as the previous message: no separator"
        );
        assert_eq!(
            date_label_for(now - 86_400_000, None, now, false),
            "Yesterday"
        );
        assert_eq!(
            date_label_for(now - 2 * 86_400_000, None, now, false),
            "30 Nov 2026"
        );
    }

    #[test]
    fn public_identity_bytes_round_trip() {
        let identity = Identity::generate();
        let public = identity.to_public_identity();
        assert_eq!(
            PublicIdentity::from_bytes(&public_identity_bytes(&public)).unwrap(),
            public
        );
    }

    #[test]
    fn peer_identity_fingerprint_mismatch_is_rejected() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let peer = Identity::generate();
        let wrong = "00".repeat(32);
        record_expected_fingerprint(&state, "peer-x", &wrong);
        assert!(note_peer_identity(&state, "peer-x", &peer.to_public_identity()).is_err());
        assert!(state.peer_public_identity("peer-x").is_none());
        // The matching fingerprint is accepted, and the identity
        // round-trips through the persisted file.
        record_expected_fingerprint(&state, "peer-x", &peer.fingerprint());
        note_peer_identity(&state, "peer-x", &peer.to_public_identity()).unwrap();
        assert_eq!(
            state.peer_public_identity("peer-x").unwrap(),
            peer.to_public_identity()
        );
        let loaded = load_peer_identities(&state.store, dir.path());
        assert!(!dir.path().join("peer-identities.json").exists());
        assert_eq!(loaded.get("peer-x").unwrap(), &peer.to_public_identity());
    }

    /// Two app states with distinct endpoint ids and exchanged
    /// public identities, ready to handshake. The temp dirs are
    /// returned so the states' stores stay alive for the test.
    fn two_handshaking_states() -> (
        Arc<AppState>,
        String,
        Arc<AppState>,
        String,
        tempfile::TempDir,
        tempfile::TempDir,
    ) {
        let dir_a = temp_dir();
        let dir_b = temp_dir();
        let secret_a = iroh::SecretKey::generate();
        let secret_b = iroh::SecretKey::generate();
        let id_a = secret_a.public().to_string();
        let id_b = secret_b.public().to_string();
        let state_a = test_state_with_id(dir_a.path(), &id_a);
        let state_b = test_state_with_id(dir_b.path(), &id_b);
        let identity_a = state_a.identity.identity().unwrap().to_public_identity();
        let identity_b = state_b.identity.identity().unwrap().to_public_identity();
        note_peer_identity(&state_a, &id_b, &identity_b).unwrap();
        note_peer_identity(&state_b, &id_a, &identity_a).unwrap();
        (state_a, id_a, state_b, id_b, dir_a, dir_b)
    }

    #[test]
    fn handshake_via_exchanged_identities_completes_both_sides() {
        let (state_a, id_a, state_b, id_b, _dir_a, _dir_b) = two_handshaking_states();
        // No identity, no handshake: the initiator reports the
        // missing keys instead of inventing them.
        let dir_c = temp_dir();
        let state_c = test_state_with_id(dir_c.path(), &id_a);
        assert!(initiate_handshake(&state_c, &id_b).is_err());
        // Alice initiates; the frame is delivered in memory (the
        // same direct-delivery fallback the messaging e2e test uses
        // when a dial times out), Bob answers, Alice completes.
        let frame1 = initiate_handshake(&state_a, &id_b).unwrap();
        assert!(matches!(frame1, HandshakeFrame::Initiate(_)));
        let reply = handle_handshake_bytes(&state_b, &id_a, &frame1.to_bytes())
            .unwrap()
            .expect("initiate returns a respond frame");
        assert!(matches!(reply, HandshakeFrame::Respond(_)));
        assert!(state_b.session.has_session(&id_a));
        assert!(
            handle_handshake_bytes(&state_a, &id_b, &reply.to_bytes())
                .unwrap()
                .is_none()
        );
        assert!(state_a.session.has_session(&id_b));
        // The safety number from the exchanged keys matches the
        // one from the identity fingerprint.
        let identity_b = state_a.peer_public_identity(&id_b).unwrap();
        assert_eq!(
            safety_number_from_public_identity(&state_a.fingerprint, &identity_b),
            state_a
                .identity
                .identity()
                .unwrap()
                .safety_number_against(&identity_b.fingerprint())
        );
    }

    #[test]
    fn v2_invite_stores_safety_number_and_v1_does_not() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let peer = Identity::generate();
        let peer_secret = iroh::SecretKey::generate();
        let peer_id = peer_secret.public();
        let addr =
            iroh::EndpointAddr::new(peer_id).with_ip_addr("127.0.0.1:12345".parse().unwrap());
        let invite = KnownPeerCache::format_invite(&addr, Some(&peer.fingerprint()));
        assert!(invite.starts_with("aether2:"));
        add_contact(&state, &invite, "Bob").unwrap();
        let contact = state
            .store
            .list_contacts()
            .unwrap()
            .into_iter()
            .find(|contact| contact.peer_id == peer_id.to_string())
            .unwrap();
        assert_eq!(
            contact.safety_number,
            safety_number_for_invite(&state.fingerprint, Some(&peer.fingerprint()))
        );
        // A v1 invite carries no fingerprint: the number stays
        // unavailable and is never faked.
        let carol_secret = iroh::SecretKey::generate();
        let carol_id = carol_secret.public();
        let invite_v1 = KnownPeerCache::format_invite(&iroh::EndpointAddr::new(carol_id), None);
        add_contact(&state, &invite_v1, "Carol").unwrap();
        let contact2 = state
            .store
            .list_contacts()
            .unwrap()
            .into_iter()
            .find(|contact| contact.peer_id == carol_id.to_string())
            .unwrap();
        assert!(contact2.safety_number.is_none());
    }

    #[test]
    fn add_contact_rejects_garbage_invite_without_creating_a_peer() {
        // Regression: the user typed "Hdhsbsb" as an invite and it
        // created a dead peer with no address. `add_contact` parses
        // first, so garbage never reaches the store, the known
        // peers map, or the handshake.
        let dir = temp_dir();
        let state = test_state(dir.path());
        let error = add_contact(&state, "Hdhsbsb", "Hdhsbsb").unwrap_err();
        assert!(error.to_string().contains("invalid invite"), "{error}");
        assert_eq!(state.store.list_contacts().unwrap().len(), 0);
        assert_eq!(state.known_peers.lock().unwrap().len(), 0);
    }

    #[test]
    fn call_to_unknown_peer_fails_fast_with_no_address() {
        // A peer with no known address must fail immediately with
        // the human message — never sit on "Ringing" and never
        // start WebRTC setup for an offer that has nowhere to go.
        // DHT discovery is on by default, so the message says the
        // DHT lookup found nothing (the dial-by-ID path ran and
        // the peer's record has not propagated); with DHT off the
        // message is the local-only one instead.
        let dir = temp_dir();
        let state = test_state(dir.path());
        assert!(state.dht_enabled());
        let error = start_call(&state, "Nobody").unwrap_err();
        assert_eq!(
            error,
            "Could not find this peer — they may be offline, or their DHT record has not propagated yet. Ask them to come online or re-add them with a fresh invite."
        );
        let call = state.call.lock().unwrap().clone().unwrap();
        assert_eq!(call.state, CallState::Failed);
        // Audio calls gate the same way.
        let error = start_audio_call(&state, "Nobody").unwrap_err();
        assert!(
            error.contains("DHT record has not propagated yet"),
            "{error}"
        );
        // With DHT off, the same unknown peer fails with the
        // local-only message instead.
        state.extra_settings.lock().unwrap().use_dht = false;
        assert!(!state.dht_enabled());
        let error = start_call(&state, "Nobody").unwrap_err();
        assert_eq!(
            error,
            "No address for this peer yet — ask them to come online or re-add them with a fresh invite."
        );
        let error = start_audio_call(&state, "Nobody").unwrap_err();
        assert!(error.contains("No address for this peer yet"), "{error}");
    }

    #[test]
    fn group_create_add_remove_send_and_receive_frames() {
        let (state_a, id_a, state_b, id_b, _dir_a, _dir_b) = two_handshaking_states();
        // Handshake first, so the group key can travel over a
        // ratchet session.
        let frame1 = initiate_handshake(&state_a, &id_b).unwrap();
        let reply = handle_handshake_bytes(&state_b, &id_a, &frame1.to_bytes())
            .unwrap()
            .expect("initiate returns a respond frame");
        assert!(
            handle_handshake_bytes(&state_a, &id_b, &reply.to_bytes())
                .unwrap()
                .is_none()
        );
        let group = create_group(&state_a, "Team", vec![id_b.clone()]).unwrap();
        assert!(
            state_a
                .session
                .group_members(group.id)
                .unwrap()
                .contains(&id_b)
        );
        // The group key travels in the app-layer frame and Bob can
        // then read group messages.
        let peer_a: iroh::EndpointId = id_a.parse().unwrap();
        let (epoch, key_bytes) = state_a
            .session
            .distribute_group_key(group.id, &id_b)
            .unwrap();
        let metadata = GroupKeyMetadata {
            group_id: group.id.to_string(),
            sender: id_a.clone(),
            title: "Team".to_string(),
            members: vec![id_a.clone(), id_b.clone()],
            is_channel: false,
            owner_id: Some(id_a.clone()),
            admins: vec![id_a.clone()],
        };
        let (_, metadata_ct) = state_a
            .session
            .seal_group_metadata(group.id, &serde_json::to_vec(&metadata).unwrap())
            .unwrap();
        let key_frame = GroupKeyFrame {
            kind: "aether-group-key-v2".to_string(),
            epoch,
            key_hex: hex_encode(&key_bytes),
            metadata_hex: hex_encode(&metadata_ct),
        };
        // Sealed sender: no group id / sender / title / members
        // in the plaintext wire frame.
        let wire = serde_json::to_string(&key_frame).unwrap();
        assert!(!wire.contains(&group.id.to_string()));
        assert!(!wire.contains(&id_a));
        assert!(!wire.contains("Team"));
        assert!(handle_group_key_frame(&state_b, &peer_a, &key_frame));
        // Alice sends a group text; her own copy is persisted, and
        // the wire frame decrypts on Bob's side.
        send_group_text_message(&state_a, group.id, "hello group").unwrap();
        let history = state_a.session.history(group.id).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].body, "hello group");
        // Bob has no dialable address in Alice's state, so his
        // copy is queued for retry instead of silently lost — and
        // the message shows as queued, not sent.
        let pending = state_a.store.list_pending_group_deliveries().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].member_id, id_b);
        assert_eq!(pending[0].text, "hello group");
        assert_eq!(pending[0].group_id, group.id.to_string());
        assert_eq!(history[0].status, "queued");
        let message_frame = sealed_group_message_frame(&state_a, group.id, "hello group").unwrap();
        let wire = serde_json::to_string(&message_frame).unwrap();
        assert!(!wire.contains(&group.id.to_string()));
        assert!(!wire.contains(&id_a));
        assert!(!wire.contains("hello group"));
        assert_eq!(
            handle_group_message_frame(&state_b, &peer_a, &message_frame),
            Some(group.id)
        );
        let bob_history = state_b.session.history(group.id).unwrap();
        assert_eq!(bob_history.len(), 1);
        assert_eq!(bob_history[0].body, "hello group");
        assert_eq!(bob_history[0].sender_id, id_a);
        // Adding and removing a member rotates the key epoch.
        let epoch_after_add = add_group_member(&state_a, group.id, "carol-peer").unwrap();
        assert!(epoch_after_add > epoch);
        let epoch_after_remove = remove_group_member(&state_a, group.id, "carol-peer").unwrap();
        assert!(epoch_after_remove > epoch_after_add);
        assert!(
            !state_a
                .session
                .group_members(group.id)
                .unwrap()
                .contains(&"carol-peer".to_string())
        );
    }

    #[test]
    fn mdns_peer_merge_and_add() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let peer_identity = Identity::generate();
        let peer_secret = iroh::SecretKey::generate();
        let peer_id = peer_secret.public();
        let peer = PeerInfo {
            id: peer_id,
            direct_addresses: vec!["127.0.0.1:12345".parse().unwrap()],
            display_name: None,
            identity_fingerprint: Some(peer_identity.fingerprint()),
            last_seen_millis: 0,
        };
        assert!(merge_lan_peer(&state, peer.clone()));
        assert!(!merge_lan_peer(&state, peer.clone()));
        assert_eq!(
            state.expected_fingerprint(&peer_id.to_string()).as_deref(),
            Some(peer_identity.fingerprint().as_str())
        );
        assert!(state.peer_addr(&peer_id.to_string()).is_some());
        add_lan_peer(&state, &peer_id.to_string()).unwrap();
        let contact = state
            .store
            .list_contacts()
            .unwrap()
            .into_iter()
            .find(|contact| contact.peer_id == peer_id.to_string())
            .unwrap();
        assert_eq!(
            contact.safety_number,
            safety_number_for_invite(&state.fingerprint, Some(&peer_identity.fingerprint()))
        );
    }

    #[test]
    fn file_transfer_round_trip_out_of_order() {
        let data: Vec<u8> = (0..200_000)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let hash = aether_crypto::blake3_hex(&data);
        let chunks = FileTransfer::chunk(&data);
        assert_eq!(chunks.len(), 4);
        let transfer_id = chunks[0].transfer_id;
        let total = chunks[0].total;
        let mut reassembler = Reassembler::new(transfer_id, total);
        // Accept in reverse order; duplicates are ignored.
        for chunk in chunks.iter().rev().cloned() {
            reassembler.accept(chunk).unwrap();
        }
        assert!(reassembler.is_complete());
        assert_eq!(reassembler.received_count(), 4);
        assert_eq!(reassembler.reassemble().unwrap(), data);
        assert_eq!(
            aether_crypto::blake3_hex(&reassembler.reassemble().unwrap()),
            hash
        );
        // A chunk for another transfer is rejected.
        let mut other = FileTransfer::chunk(b"other");
        other[0].index = 0;
        assert!(reassembler.accept(other.remove(0)).is_err());
    }

    #[test]
    fn message_search_finds_matching_bodies() {
        let dir = temp_dir();
        let store = test_store(dir.path(), "search.redb");
        let session = MessagingSession::new("local-peer".to_string(), store.clone());
        let conversation_id = Uuid::now_v7();
        store
            .put_conversation(&ConversationRecord {
                id: conversation_id.to_string(),
                kind: "direct".to_string(),
                title: "chat".to_string(),
                members: vec!["local-peer".to_string(), "peer-b".to_string()],
                last_message_millis: 0,
                unread_count: 0,
                muted: false,
                folder: None,
                archived: false,
                disappearing_timer_secs: None,
                is_saved_messages: false,
                pinned_message_ids: Vec::new(),
            })
            .unwrap();
        for (body, sender) in [
            ("hello world", "local-peer"),
            ("unrelated note", "peer-b"),
            ("say hello again", "peer-b"),
        ] {
            store
                .put_message(&MessageRecord {
                    id: Uuid::now_v7().to_string(),
                    conversation_id: conversation_id.to_string(),
                    sender_id: sender.to_string(),
                    kind: "text".to_string(),
                    body: body.to_string(),
                    reply_to: None,
                    media_id: None,
                    sent_millis: now_millis(),
                    status: "sent".to_string(),
                    edited_millis: None,
                    forwarded_from: None,
                    expires_at_millis: None,
                })
                .unwrap();
        }
        let found = session.search("hello").unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(session.search("zzz-no-match").unwrap().len(), 0);
    }

    fn test_state(dir: &Path) -> Arc<AppState> {
        test_state_with_id(dir, "local-peer")
    }

    fn test_state_with_id(dir: &Path, local_peer_id: &str) -> Arc<AppState> {
        let store = test_store(dir, "state.redb");
        let identity = PersistedIdentity::from_identity(&Identity::generate());
        let fingerprint = identity.fingerprint();
        let session = Arc::new(MessagingSession::new(
            local_peer_id.to_string(),
            store.clone(),
        ));
        session
            .set_local_identity(&identity.identity().unwrap())
            .unwrap();
        let (node_tx, _node_rx) = tokio::sync::mpsc::channel(8);
        let runtime = build_runtime().unwrap();
        let push = crate::push::new_push_manager(store.clone(), dir);
        let relay_forward = relay_forward_app::RelayForwardState::load(&store);
        Arc::new(AppState {
            store,
            session,
            node_tx,
            runtime,
            data_dir: dir.to_path_buf(),
            push,
            store_key: [3u8; 32],
            identity,
            fingerprint,
            local_peer_id: local_peer_id.to_string(),
            current_conversation: Mutex::new(None),
            message_window: Mutex::new(MessageWindow::default()),
            chat_peer: Mutex::new(HashMap::new()),
            chat_id: Mutex::new(HashMap::new()),
            reply_to: Mutex::new(None),
            reply_context: Mutex::new(String::new()),
            call: Mutex::new(None),
            peer_connection: Mutex::new(None),
            group_call: Mutex::new(group_call_app::GroupCallManager::new()),
            mesh_vpn: Mutex::new(None),
            known_peers: Mutex::new(HashMap::new()),
            peer_identities: Mutex::new(HashMap::new()),
            expected_fingerprints: Mutex::new(HashMap::new()),
            lan_peers: Mutex::new(HashMap::new()),
            mdns_available: Mutex::new(false),
            mdns_error: Mutex::new(None),
            mdns_lock_held: Mutex::new(true),
            mdns_status: Mutex::new("LAN discovery is starting…".to_string()),
            pending_handshake_frames: Mutex::new(HashMap::new()),
            handshake_inflight: Mutex::new(HashSet::new()),
            peer_typing: Mutex::new(HashMap::new()),
            seen_book: Mutex::new(SeenBook::new()),
            contact_book: Mutex::new(aether_messaging::contact::ContactBook::new()),
            presence_tracker: Mutex::new(aether_messaging::presence::PresenceTracker::new()),
            presence_heartbeats: Mutex::new(HashMap::new()),
            node_schedule: Mutex::new(battery_node::NodeSchedule::default()),
            last_battery_check_millis: Mutex::new(0),
            story_book: Mutex::new(aether_messaging::stories::StoryBook::new()),
            call_history: Mutex::new(calls_app::CallHistoryState::default()),
            story_cursor: Mutex::new(None),
            typing_sent: Mutex::new(None),
            pending_group_keys: Mutex::new(Vec::new()),
            group_draft_members: Mutex::new(Vec::new()),
            group_draft_id: Mutex::new(None),
            extra_settings: Mutex::new(ExtraSettings::default()),
            dht_status: Mutex::new(DhtStatus::Disabled.message()),
            dht_lookup_negative: Mutex::new(HashMap::new()),
            reassemblers: Mutex::new(HashMap::new()),
            voice_recording: Mutex::new(None),
            qr_scan: Mutex::new(None),
            voice_playing: Mutex::new(None),
            pending_call_offer: Mutex::new(None),
            media_pipeline: Mutex::new(None),
            call_connected: Arc::new(AtomicBool::new(false)),
            call_connected_at: Mutex::new(None),
            call_video: Mutex::new(None),
            remote_sharing_screen: AtomicBool::new(false),
            call_speakerphone: AtomicBool::new(true),
            mdns_discovery: Mutex::new(None),
            mdns_fullname: Mutex::new(None),
            mdns_port: Mutex::new(0),
            last_queue_flush_millis: Mutex::new(0),
            last_retry_flush_millis: Mutex::new(0),
            last_mdns_check_millis: Mutex::new(0),
            last_mdns_status_check_millis: Mutex::new(0),
            prekey_status: Mutex::new(String::new()),
            last_prekey_status_check_millis: Mutex::new(0),
            location_tracker: Mutex::new(aether_messaging::location::LiveLocationTracker::new()),
            pending_location_fix: Mutex::new(None),
            last_scheduled_flush_millis: Mutex::new(0),
            last_disappearing_sweep_millis: Mutex::new(0),
            editing_message_id: Mutex::new(None),
            forwarding_message_id: Mutex::new(None),
            last_draft_save_millis: Mutex::new(0),
            downloads: Mutex::new(HashMap::new()),
            sticker_packs: Mutex::new(aether_media::StickerPackStore::new()),
            dht: Mutex::new(None),
            video_note_recording: Mutex::new(None),
            video_note_playing: Mutex::new(None),
            video_note_frame: Mutex::new(None),
            video_note_thumbs: Mutex::new(HashMap::new()),
            relay_forward: Mutex::new(relay_forward),
            rendezvous: Mutex::new(rendezvous_app::RendezvousState::new()),
        })
    }

    #[test]
    fn reaction_toggle_adds_then_removes() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let message_id = Uuid::now_v7();
        state
            .store
            .put_message(&MessageRecord {
                id: message_id.to_string(),
                conversation_id: Uuid::now_v7().to_string(),
                sender_id: "local-peer".to_string(),
                kind: "text".to_string(),
                body: "hi".to_string(),
                reply_to: None,
                media_id: None,
                sent_millis: now_millis(),
                status: "sent".to_string(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            })
            .unwrap();
        toggle_reaction(&state, message_id, "♥").unwrap();
        let reactions = state.session.list_reactions_for(message_id).unwrap();
        assert_eq!(reactions.len(), 1);
        assert_eq!(reactions[0].emoji, "♥");
        assert_eq!(reactions[0].peer_id, "local-peer");
        toggle_reaction(&state, message_id, "♥").unwrap();
        assert_eq!(
            state.session.list_reactions_for(message_id).unwrap().len(),
            0
        );
    }

    /// The sample keychain: an in-memory `keyring-core` store
    /// behind the same `keychain_load_from` / `keychain_store_to`
    /// helpers production uses, so the ordering tests exercise
    /// the real keychain code path, not a stub.
    fn sample_keychain() -> (impl Fn() -> Option<[u8; 32]>, impl Fn(&[u8; 32]) -> bool) {
        let store = keyring_core::sample::Store::new().unwrap();
        let store: Arc<keyring_core::CredentialStore> = store;
        let load_store = store.clone();
        let load = move || {
            keyring_core::Entry::new_in_store(&load_store, "aether", "store-key")
                .ok()
                .and_then(|entry| keychain_load_from(&entry))
        };
        let store_store = store;
        let store_fn = move |key: &[u8; 32]| {
            keyring_core::Entry::new_in_store(&store_store, "aether", "store-key")
                .is_ok_and(|entry| keychain_store_to(&entry, key))
        };
        (load, store_fn)
    }

    #[test]
    fn store_key_keychain_wins_over_file_and_file_migrates_into_keychain() {
        // A key already in the file (the pre-Keystore layout) and
        // a different key in the keychain: the keychain wins, so a
        // device that migrated keeps using the Keystore.
        let dir = temp_dir();
        let file_key = [11u8; 32];
        std::fs::write(dir.path().join("store-key.bin"), file_key).unwrap();
        let (load, store_fn) = sample_keychain();
        let keychain_key = [22u8; 32];
        assert!(store_fn(&keychain_key));
        let key = obtain_store_key_with_keychain(dir.path(), None, load, store_fn).unwrap();
        assert_eq!(key, keychain_key);
        // Audit C5: the leftover raw key file is removed once the
        // keychain load succeeds.
        assert!(!dir.path().join("store-key.bin").exists());

        // Keychain empty: the file key is used and migrated into
        // the keychain, and the raw file is deleted (audit C5).
        let dir2 = temp_dir();
        std::fs::write(dir2.path().join("store-key.bin"), file_key).unwrap();
        let (load2, store_fn2) = sample_keychain();
        let key2 = obtain_store_key_with_keychain(dir2.path(), None, &load2, &store_fn2).unwrap();
        assert_eq!(key2, file_key);
        assert_eq!(load2(), Some(file_key));
        assert!(!dir2.path().join("store-key.bin").exists());
    }

    #[test]
    fn store_key_first_run_stores_in_keychain_and_falls_back_to_file() {
        // Empty dir, working keychain: first run stores the fresh
        // key in the keychain and writes no file.
        let dir = temp_dir();
        let (load, store_fn) = sample_keychain();
        let key = obtain_store_key_with_keychain(dir.path(), None, &load, &store_fn).unwrap();
        assert_eq!(load(), Some(key));
        assert!(!dir.path().join("store-key.bin").exists());

        // Empty dir, no keychain at all: the file fallback still
        // works, and a second load reads the same key back.
        let dir2 = temp_dir();
        let key2 = obtain_store_key_with_keychain(dir2.path(), None, || None, |_| false).unwrap();
        assert!(dir2.path().join("store-key.bin").exists());
        let key2_again =
            obtain_store_key_with_keychain(dir2.path(), None, || None, |_| false).unwrap();
        assert_eq!(key2, key2_again);
    }

    #[test]
    fn delivery_backoff_grows_then_caps_at_fifteen_minutes() {
        assert_eq!(delivery_backoff_millis(0), 5_000);
        assert_eq!(delivery_backoff_millis(1), 15_000);
        assert_eq!(delivery_backoff_millis(2), 45_000);
        assert_eq!(delivery_backoff_millis(3), 120_000);
        assert_eq!(delivery_backoff_millis(4), 300_000);
        assert_eq!(delivery_backoff_millis(5), 900_000);
        assert_eq!(delivery_backoff_millis(6), 900_000);
        assert_eq!(delivery_backoff_millis(100), 900_000);
    }

    #[test]
    fn reaction_retry_backs_off_then_fails_permanently() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let message_id = Uuid::now_v7();
        let pending = PendingReactionRecord {
            message_id: message_id.to_string(),
            conversation_id: Uuid::now_v7().to_string(),
            peer_id: "peer-1".to_string(),
            emoji: "♥".to_string(),
            added: true,
            attempts: 0,
            next_retry_millis: 0,
            created_millis: now_millis(),
            last_error: None,
        };
        state.store.put_pending_reaction(&pending).unwrap();
        // Attempts 1..5 reschedule with a growing backoff; the
        // row stays persisted with the error attached.
        for expected in 1..MAX_DELIVERY_ATTEMPTS {
            let current = state
                .store
                .get_pending_reaction(&message_id.to_string(), "♥")
                .unwrap()
                .expect("pending reaction row must persist");
            assert_eq!(current.attempts, expected - 1);
            assert!(!schedule_reaction_retry(&state, &current, "dial failed"));
            let next = state
                .store
                .get_pending_reaction(&message_id.to_string(), "♥")
                .unwrap()
                .expect("pending reaction row must persist");
            assert_eq!(next.attempts, expected);
            assert_eq!(next.last_error.as_deref(), Some("dial failed"));
            assert!(next.next_retry_millis > now_millis());
        }
        // The sixth failure spends the budget: permanent, and the
        // row is kept (so the message list can mark it not
        // delivered) with no further retry scheduled.
        let current = state
            .store
            .get_pending_reaction(&message_id.to_string(), "♥")
            .unwrap()
            .expect("pending reaction row must persist");
        assert_eq!(current.attempts, MAX_DELIVERY_ATTEMPTS - 1);
        assert!(schedule_reaction_retry(&state, &current, "dial failed"));
        let failed = state
            .store
            .get_pending_reaction(&message_id.to_string(), "♥")
            .unwrap()
            .expect("permanently failed row must persist");
        assert_eq!(failed.attempts, MAX_DELIVERY_ATTEMPTS);
        assert_eq!(failed.next_retry_millis, u64::MAX);
    }

    #[test]
    fn toggle_reaction_with_no_node_queues_pending_delivery() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        // A real 1:1 conversation, so toggle_reaction can resolve
        // the peer; the test node receiver is dropped (see
        // test_state_with_id), so the immediate send cannot go
        // through and the row must stay queued.
        let peer_secret = iroh::SecretKey::generate();
        let peer_id = peer_secret.public().to_string();
        let conversation = state
            .session
            .create_direct_conversation(&peer_id, "Bob")
            .unwrap();
        let message_id = Uuid::now_v7();
        state
            .store
            .put_message(&MessageRecord {
                id: message_id.to_string(),
                conversation_id: conversation.id.to_string(),
                sender_id: "local-peer".to_string(),
                kind: "text".to_string(),
                body: "hi".to_string(),
                reply_to: None,
                media_id: None,
                sent_millis: now_millis(),
                status: "sent".to_string(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            })
            .unwrap();
        toggle_reaction(&state, message_id, "♥").unwrap();
        let pending = state
            .store
            .get_pending_reaction(&message_id.to_string(), "♥")
            .unwrap()
            .expect("failed reaction send must leave a pending row");
        assert_eq!(pending.peer_id, peer_id);
        assert!(pending.added);
        assert_eq!(pending.attempts, 0);
        // Toggling the same reaction again supersedes the row (the
        // `added` flag flips) instead of queueing a second delivery.
        toggle_reaction(&state, message_id, "♥").unwrap();
        let pending = state
            .store
            .get_pending_reaction(&message_id.to_string(), "♥")
            .unwrap()
            .expect("pending row must survive the second toggle");
        assert!(!pending.added);
        assert_eq!(state.store.list_pending_reactions().unwrap().len(), 1);
        // A failed send reschedules it with backoff.
        assert!(!note_reaction_send_failed(
            &state,
            conversation.id,
            message_id,
            &peer_id,
            "♥",
            false,
            "dial failed"
        ));
        let pending = state
            .store
            .get_pending_reaction(&message_id.to_string(), "♥")
            .unwrap()
            .expect("pending row must persist after a failed send");
        assert_eq!(pending.attempts, 1);
        assert!(pending.next_retry_millis > now_millis());
    }

    #[test]
    fn emoji_set_items_mark_active_set_and_protect_builtin() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        // Fresh state: only the built-in set, active, never
        // deletable.
        let items = emoji_set_items(&state);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name.to_string(), "Default");
        assert_eq!(items[0].detail.to_string(), "6 emojis");
        assert!(!items[0].can_delete);
        assert!(items[0].is_active);
        // A custom set lists after the built-in one, deletable,
        // and activating it flips the active mark (and the picker
        // list) to the custom set.
        let party =
            aether_store::emoji_sets::create_emoji_set(&state.store, "Party", "🔥 🎉").unwrap();
        aether_store::emoji_sets::set_active_emoji_set(&state.store, &party.set_id).unwrap();
        let items = emoji_set_items(&state);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].name.to_string(), "Default");
        assert!(!items[0].is_active);
        assert_eq!(items[1].name.to_string(), "Party");
        assert_eq!(items[1].detail.to_string(), "2 emojis");
        assert!(items[1].can_delete);
        assert!(items[1].is_active);
        assert_eq!(
            aether_store::emoji_sets::picker_emoji(&state.store).unwrap(),
            vec!["🔥", "🎉"]
        );
        // Deleting the active custom set falls the picker back to
        // the built-in six and the manager shows Default active
        // again.
        aether_store::emoji_sets::delete_emoji_set(&state.store, &party.set_id).unwrap();
        let items = emoji_set_items(&state);
        assert_eq!(items.len(), 1);
        assert!(items[0].is_active);
        assert_eq!(
            aether_store::emoji_sets::picker_emoji(&state.store).unwrap(),
            BUILTIN_EMOJI
        );
    }

    #[test]
    fn reaction_from_custom_emoji_set_uses_unchanged_toggle_path() {
        // A reaction sent from a custom emoji set goes through
        // the existing `toggle_reaction` path unchanged: the
        // emoji rides the same ReactionFrame / pending-reaction
        // queue as a built-in emoji.
        let dir = temp_dir();
        let state = test_state(dir.path());
        let peer_secret = iroh::SecretKey::generate();
        let peer_id = peer_secret.public().to_string();
        let conversation = state
            .session
            .create_direct_conversation(&peer_id, "Bob")
            .unwrap();
        let message_id = Uuid::now_v7();
        state
            .store
            .put_message(&MessageRecord {
                id: message_id.to_string(),
                conversation_id: conversation.id.to_string(),
                sender_id: "local-peer".to_string(),
                kind: "text".to_string(),
                body: "hi".to_string(),
                reply_to: None,
                media_id: None,
                sent_millis: now_millis(),
                status: "sent".to_string(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            })
            .unwrap();
        // The custom set's emoji, picked from the active set.
        let party =
            aether_store::emoji_sets::create_emoji_set(&state.store, "Party", "🔥 🎉").unwrap();
        aether_store::emoji_sets::set_active_emoji_set(&state.store, &party.set_id).unwrap();
        let picked = aether_store::emoji_sets::picker_emoji(&state.store).unwrap();
        assert_eq!(picked, vec!["🔥", "🎉"]);
        toggle_reaction(&state, message_id, &picked[0]).unwrap();
        let pending = state
            .store
            .get_pending_reaction(&message_id.to_string(), "🔥")
            .unwrap()
            .expect("custom-set reaction must queue for delivery");
        assert_eq!(pending.emoji, "🔥");
        assert!(pending.added);
        // Toggling the same custom emoji again removes it.
        toggle_reaction(&state, message_id, "🔥").unwrap();
        let pending = state
            .store
            .get_pending_reaction(&message_id.to_string(), "🔥")
            .unwrap()
            .expect("pending row must survive the second toggle");
        assert!(!pending.added);
    }

    #[test]
    fn chunked_media_receive_finalizes() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let data: Vec<u8> = (0..150_000)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let hash = aether_crypto::blake3_hex(&data);
        let chunks = FileTransfer::chunk(&data);
        let transfer_id = chunks[0].transfer_id;
        let total = chunks[0].total;
        let conversation_id = Uuid::now_v7();
        let peer_secret = iroh::SecretKey::generate();
        let peer = peer_secret.public();
        // Chunks arrive out of order, before the header. The
        // first chunk records download progress (a refresh is
        // requested); the rest are throttled until finalize.
        let mut first = true;
        for chunk in chunks.into_iter().rev() {
            assert_eq!(handle_chunk_frame(&state, &peer, chunk), first);
            first = false;
        }
        // Header arrives last: attach it to the buffered transfer.
        {
            let mut guard = state.reassemblers.lock().unwrap();
            let entry = guard.get_mut(&transfer_id).unwrap();
            entry.1 = Some(FileHeader {
                kind: "file-header".to_string(),
                transfer_id,
                file_name: "test.bin".to_string(),
                media_kind: "file".to_string(),
                conversation_id: conversation_id.to_string(),
                size_bytes: u64::try_from(data.len()).unwrap(),
                total_chunks: total,
                blake3_hex: hash.clone(),
                view_once: false,
                expires_at_millis: None,
            });
        }
        assert!(try_finalize_transfer(&state, &peer, transfer_id));
        let saved = std::fs::read(dir.path().join("downloads").join("test.bin")).unwrap();
        assert_eq!(saved, data);
        let messages = state
            .store
            .list_messages_for(&conversation_id.to_string())
            .unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].kind, "file");
        assert_eq!(messages[0].sender_id, peer.to_string());
        assert!(messages[0].media_id.is_some());
        let media = state
            .store
            .list_media_for(&conversation_id.to_string())
            .unwrap();
        assert_eq!(media.len(), 1);
        assert_eq!(media[0].blake3_hex, hash);
    }

    #[test]
    fn download_placeholder_shows_progress_then_finalizes_in_place() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let data: Vec<u8> = (0..150_000)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let hash = aether_crypto::blake3_hex(&data);
        let chunks = FileTransfer::chunk(&data);
        let transfer_id = chunks[0].transfer_id;
        let total = chunks[0].total;
        let conversation_id = Uuid::now_v7();
        let peer = iroh::SecretKey::generate().public();
        let header = FileHeader {
            kind: "file-header".to_string(),
            transfer_id,
            file_name: "test.bin".to_string(),
            media_kind: "file".to_string(),
            conversation_id: conversation_id.to_string(),
            size_bytes: u64::try_from(data.len()).unwrap(),
            total_chunks: total,
            blake3_hex: hash.clone(),
            view_once: false,
            expires_at_millis: None,
        };
        // Header first: the in-progress row appears immediately.
        ensure_download_placeholder(&state, &peer, &header);
        let messages = state
            .store
            .list_messages_for(&conversation_id.to_string())
            .unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].id, transfer_id.to_string());
        assert_eq!(messages[0].kind, "file");
        assert_eq!(messages[0].status, "queued");
        assert!(messages[0].media_id.is_none());
        // First chunk: progress is recorded and a refresh is
        // requested (the progress bar animates).
        let first = chunks[0].clone();
        assert!(handle_chunk_frame(&state, &peer, first));
        let progress = download_progress_for(&state, &transfer_id.to_string());
        assert!(
            progress > 0.0 && progress < 1.0,
            "progress after one of three chunks: {progress}"
        );
        // Remaining chunks: throttled (no refresh) until finalize.
        for chunk in chunks.into_iter().skip(1) {
            assert!(!handle_chunk_frame(&state, &peer, chunk));
        }
        // Header attaches to the buffered transfer (as the real
        // header branch does) and the transfer finalizes.
        {
            let mut guard = state.reassemblers.lock().unwrap();
            let entry = guard.get_mut(&transfer_id).unwrap();
            entry.1 = Some(header);
        }
        assert!(try_finalize_transfer(&state, &peer, transfer_id));
        // Same row, updated in place: delivered, media attached,
        // and the progress entry is gone.
        let messages = state
            .store
            .list_messages_for(&conversation_id.to_string())
            .unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].id, transfer_id.to_string());
        assert_eq!(messages[0].status, "delivered");
        assert!(messages[0].media_id.is_some());
        assert_eq!(
            download_progress_for(&state, &transfer_id.to_string()),
            -1.0
        );
    }

    #[test]
    fn disappearing_timer_labels() {
        assert_eq!(disappearing_timer_label(None), "Off");
        assert_eq!(disappearing_timer_label(Some(5)), "5s");
        assert_eq!(disappearing_timer_label(Some(60)), "1m");
        assert_eq!(disappearing_timer_label(Some(3600)), "1h");
        assert_eq!(disappearing_timer_label(Some(86_400)), "1d");
        assert_eq!(disappearing_timer_label(Some(604_800)), "1wk");
        assert_eq!(disappearing_timer_label(Some(42)), "42s");
    }

    #[test]
    fn incoming_call_offer_waits_for_accept_then_answers() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let peer_secret = iroh::SecretKey::generate();
        let peer = peer_secret.public();
        // Build a real offer from a separate initiator peer connection.
        let offer = state
            .runtime
            .block_on(async {
                let pc = Box::pin(create_peer_connection(None)).await.unwrap();
                add_audio_track(&pc).await.unwrap();
                create_offer(&pc).await
            })
            .unwrap();
        // An offer is NOT auto-answered any more: it waits as a
        // pending offer and no peer connection exists yet.
        let received = state.runtime.block_on(handle_call_signaling(
            &state,
            &peer,
            CallSignaling::Offer(offer),
        ));
        assert!(received);
        assert!(state.pending_call_offer.lock().unwrap().is_some());
        assert!(state.peer_connection.lock().unwrap().is_none());
        assert!(state.call.lock().unwrap().is_none());
        // Accepting answers it for real: a peer connection is
        // created, an answer is generated and sent (the test node
        // channel is dropped, so the send is unconfirmed, not
        // failed), and the call state moves to Connecting. The
        // offer was audio-only, so the answer must be audio-only
        // too: one sender, no video track, no camera opened.
        assert!(accept_pending_call(&state).unwrap());
        assert!(state.pending_call_offer.lock().unwrap().is_none());
        assert!(
            state.peer_connection.lock().unwrap().is_some(),
            "accepting an offer must store a peer connection"
        );
        let call = state.call.lock().unwrap().clone().unwrap();
        assert_eq!(call.peer_id, peer.to_string());
        assert_eq!(call.state, CallState::Connecting);
        assert_eq!(call.media, MediaKind::Audio);
        assert_eq!(
            stored_sender_count(&state),
            1,
            "an audio answer must carry one sender"
        );
        // Hangup clears both the call and the peer connection.
        assert!(state.runtime.block_on(handle_call_signaling(
            &state,
            &peer,
            CallSignaling::Hangup
        )));
        assert!(state.call.lock().unwrap().is_none());
        assert!(state.peer_connection.lock().unwrap().is_none());
    }

    #[test]
    fn incoming_call_offer_can_be_declined() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let peer_secret = iroh::SecretKey::generate();
        let peer = peer_secret.public();
        let offer = state
            .runtime
            .block_on(async {
                let pc = Box::pin(create_peer_connection(None)).await.unwrap();
                add_audio_track(&pc).await.unwrap();
                create_offer(&pc).await
            })
            .unwrap();
        assert!(state.runtime.block_on(handle_call_signaling(
            &state,
            &peer,
            CallSignaling::Offer(offer)
        )));
        assert!(state.pending_call_offer.lock().unwrap().is_some());
        assert!(decline_pending_call(&state));
        assert!(state.pending_call_offer.lock().unwrap().is_none());
        assert!(state.peer_connection.lock().unwrap().is_none());
        assert!(state.call.lock().unwrap().is_none());
        // Nothing left to decline.
        assert!(!decline_pending_call(&state));
        assert!(!accept_pending_call(&state).unwrap());
    }

    #[test]
    fn incoming_offer_auto_expires_as_missed_and_reoffer_keeps_clock() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let peer_secret = iroh::SecretKey::generate();
        let peer = peer_secret.public();
        let make_offer = |state: &Arc<AppState>| {
            state
                .runtime
                .block_on(async {
                    let pc = Box::pin(create_peer_connection(None)).await.unwrap();
                    add_audio_track(&pc).await.unwrap();
                    create_offer(&pc).await
                })
                .unwrap()
        };
        assert!(state.runtime.block_on(handle_call_signaling(
            &state,
            &peer,
            CallSignaling::Offer(make_offer(&state)),
        )));
        // Backdate the ring clock to just inside the timeout,
        // then re-offer: the SDP refreshes, the clock does not.
        let started = now_millis().saturating_sub(44_000);
        if let Ok(mut guard) = state.pending_call_offer.lock() {
            guard.as_mut().unwrap().received_millis = started;
        }
        assert!(state.runtime.block_on(handle_call_signaling(
            &state,
            &peer,
            CallSignaling::Offer(make_offer(&state)),
        )));
        assert_eq!(
            state
                .pending_call_offer
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .received_millis,
            started,
            "a re-offer must not extend the ring"
        );
        // Not yet expired; past the boundary it expires once,
        // records a missed call and clears the panel state.
        assert!(expire_pending_call_offer(&state).is_none());
        if let Ok(mut guard) = state.pending_call_offer.lock() {
            guard.as_mut().unwrap().received_millis =
                now_millis().saturating_sub(aether_media::RING_TIMEOUT_MILLIS);
        }
        let expired = expire_pending_call_offer(&state).unwrap();
        assert_eq!(expired.peer_id, peer.to_string());
        assert!(state.pending_call_offer.lock().unwrap().is_none());
        assert!(expire_pending_call_offer(&state).is_none());
        assert_eq!(calls_app::unseen_missed(&state), 1);
        // An accept tap after expiry is a missed call with a
        // human reason, never an answer to the stale offer.
        assert!(state.runtime.block_on(handle_call_signaling(
            &state,
            &peer,
            CallSignaling::Offer(make_offer(&state)),
        )));
        if let Ok(mut guard) = state.pending_call_offer.lock() {
            guard.as_mut().unwrap().received_millis =
                now_millis().saturating_sub(aether_media::RING_TIMEOUT_MILLIS + 1);
        }
        let err = accept_pending_call(&state).unwrap_err();
        assert!(err.contains("expired"), "{err}");
        assert!(state.pending_call_offer.lock().unwrap().is_none());
        assert!(state.peer_connection.lock().unwrap().is_none());
        assert_eq!(calls_app::unseen_missed(&state), 2);
    }

    #[test]
    fn incoming_video_offer_is_answered_as_video() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let peer_secret = iroh::SecretKey::generate();
        let peer = peer_secret.public();
        // A video offer: audio + video tracks on the initiator.
        let offer = state
            .runtime
            .block_on(async {
                let pc = Box::pin(create_peer_connection(None)).await.unwrap();
                add_audio_track(&pc).await.unwrap();
                add_video_track(&pc).await.unwrap();
                create_offer(&pc).await
            })
            .unwrap();
        assert!(offer.has_video());
        assert!(state.runtime.block_on(handle_call_signaling(
            &state,
            &peer,
            CallSignaling::Offer(offer)
        )));
        assert!(accept_pending_call(&state).unwrap());
        let call = state.call.lock().unwrap().clone().unwrap();
        assert_eq!(call.state, CallState::Connecting);
        assert_eq!(call.media, MediaKind::Video);
        assert_eq!(
            stored_sender_count(&state),
            2,
            "a video answer must carry two senders"
        );
        // Hangup clears both the call and the peer connection.
        assert!(state.runtime.block_on(handle_call_signaling(
            &state,
            &peer,
            CallSignaling::Hangup
        )));
        assert!(state.call.lock().unwrap().is_none());
        assert!(state.peer_connection.lock().unwrap().is_none());
    }

    #[test]
    fn send_envelope_outcome_reports_node_gone_when_node_task_is_absent() {
        // The test state's node channel is dropped, so a send
        // attempt reports NodeGone — unconfirmed, not a definite
        // dial failure — and a call offer must not fail fast on
        // it (only `Failed` fails fast).
        let dir = temp_dir();
        let state = test_state(dir.path());
        let peer_secret = iroh::SecretKey::generate();
        let addr = iroh::EndpointAddr::new(peer_secret.public());
        let outcome = state
            .runtime
            .block_on(state.send_envelope_async_outcome(&addr, b"hello"));
        assert_eq!(outcome, SendOutcome::NodeGone);
        assert_ne!(outcome, SendOutcome::Failed);
        assert_ne!(outcome, SendOutcome::Sent);
    }

    #[test]
    fn relay_url_validation_and_warning() {
        assert!(validate_relay_url("").is_ok());
        assert!(validate_relay_url("https://relay.example.com").is_ok());
        assert!(validate_relay_url("https://relay.example.com:3478/path").is_ok());
        assert!(validate_relay_url("http://localhost:3478").is_ok());
        assert!(validate_relay_url("relay.example.com").is_err());
        assert!(validate_relay_url("https://").is_err());
        assert!(validate_relay_url("https://relay example.com").is_err());
        assert!(validate_relay_url("https://nodot").is_err());
        // A URL with the relay off is saved but warned about, not
        // silently ignored.
        assert!(
            relay_warning_for("https://relay.example.com", false, false)
                .unwrap()
                .contains("ignored")
        );
        assert!(relay_warning_for("https://relay.example.com", true, false).is_none());
        assert!(relay_warning_for("", false, false).is_none());
        // A custom relay that failed at startup runs WITHOUT a
        // relay — the warning must say so, and must never promise
        // (or imply) a silent move onto the n0 relay.
        let warning = relay_warning_for("", true, true).unwrap();
        assert!(warning.contains("failed at startup"));
        assert!(warning.contains("running without a relay"));
        assert!(!warning.contains("n0"));
        // Saving settings with a bad URL is rejected, not fallen back.
        let dir = temp_dir();
        let state = test_state(dir.path());
        let form = SettingsForm {
            display_name: "Test",
            notifications: true,
            read_receipts: true,
            typing_indicators: true,
            max_quality: "1080p",
            relay_url: "not a url",
            use_relay: true,
            turn_url: "turn:turn.example.org:3478",
            turn_username: "ada",
            turn_credential: "secret",
            turn_relay_only: false,
            use_stun: false,
            use_dht: false,
        };
        assert!(save_settings(&state, &form).is_err());
        // A bad TURN URL is rejected too, even with a good relay URL.
        let form = SettingsForm {
            display_name: "Test",
            notifications: true,
            read_receipts: true,
            typing_indicators: true,
            max_quality: "1080p",
            relay_url: "",
            use_relay: false,
            turn_url: "https://turn.example.org",
            turn_username: "ada",
            turn_credential: "secret",
            turn_relay_only: false,
            use_stun: false,
            use_dht: false,
        };
        assert!(save_settings(&state, &form).is_err());
    }

    #[test]
    fn bind_node_custom_relay_failure_binds_local_without_relay() {
        // A custom relay that cannot even be built (bad scheme, so
        // the relay map rejects it) must NOT fall back to the n0
        // relay: the node binds local-only, keeps the same endpoint
        // id, and says so in the status text.
        let dir = temp_dir();
        let state = test_state(dir.path());
        let mut settings = state.store.settings().unwrap();
        settings.use_n0_relay = true;
        state.store.put_settings(&settings).unwrap();
        let store_key = [7u8; 32];
        let (node, status) = bind_node(
            &state.runtime,
            &settings,
            "ftp://relay.example.com",
            false,
            &store_key,
        );
        let node = node.expect("node should bind local-only after relay failure");
        assert_eq!(node.mode(), &aether_p2p::NodeMode::Local);
        assert_eq!(
            status,
            "Custom relay failed — running without a relay; check the URL"
        );
        // The endpoint id is the same one the custom relay would
        // have used: the secret is derived from the store key.
        let expected = iroh::SecretKey::from_bytes(&derive_key(
            &store_key,
            b"aether node",
            b"aether node secret v1",
        ));
        assert_eq!(node.id(), iroh::EndpointId::from(expected.public()));
        // And the failure warning names the local-only outcome.
        assert!(
            relay_warning_for("ftp://relay.example.com", true, true)
                .unwrap()
                .contains("running without a relay")
        );
        state.runtime.block_on(node.shutdown()).unwrap();
    }

    #[test]
    fn settings_accept_4k60_and_drive_ice_and_video_config() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        // "4k60" is accepted by save_settings and stored, and the
        // video config then resolves it against the platform
        // caps: this build's pure-Rust encoder caps at 1080p, so
        // a 4k60 request runs at 1080p and says so — the saved
        // setting stays "4k60", the running tier is honest.
        let form = SettingsForm {
            display_name: "Test",
            notifications: true,
            read_receipts: true,
            typing_indicators: true,
            max_quality: "4k60",
            relay_url: "",
            use_relay: false,
            turn_url: "",
            turn_username: "",
            turn_credential: "",
            turn_relay_only: false,
            use_stun: false,
            use_dht: false,
        };
        assert!(save_settings(&state, &form).is_ok());
        assert_eq!(state.store.settings().unwrap().max_video_quality, "4k60");
        let (config, info) = video_config_from_settings(&state);
        assert_eq!(config.capture_dimensions(), (1920, 1080, 30));
        assert_eq!(info.tier_label, "1080p");
        assert!(info.send_available);
        assert_eq!(
            info.notice.as_deref(),
            Some("4k60 not supported on this device — using 1080p")
        );
        // Default ICE: no STUN, no TURN relay — host candidates
        // only, zero server contact.
        let ice = ice_config_from_settings(&state);
        assert_eq!(ice.stun_urls, Vec::<String>::new());
        assert_eq!(ice.ice_servers(), Vec::new());
        assert!(!ice.turn.is_configured());
        assert!(!ice.use_relay_only());
        // Opting into STUN in Settings adds the public STUN
        // server — and only then.
        let form = SettingsForm {
            display_name: "Test",
            notifications: true,
            read_receipts: true,
            typing_indicators: true,
            max_quality: "4k60",
            relay_url: "",
            use_relay: false,
            turn_url: "",
            turn_username: "",
            turn_credential: "",
            turn_relay_only: false,
            use_stun: true,
            use_dht: false,
        };
        assert!(save_settings(&state, &form).is_ok());
        let ice = ice_config_from_settings(&state);
        assert_eq!(ice.stun_urls, vec![OPT_IN_STUN_URL.to_string()]);
        // A user-configured TURN server is picked up (and
        // relay-only honoured) from the encrypted settings.
        let mut settings = state.store.settings().unwrap();
        settings.turn_url = "turn:turn.example.org:3478".to_string();
        settings.turn_username = "ada".to_string();
        settings.turn_credential = "secret".to_string();
        settings.turn_relay_only = true;
        state.store.put_settings(&settings).unwrap();
        let ice = ice_config_from_settings(&state);
        assert!(ice.turn.is_configured());
        assert_eq!(ice.turn.url, "turn:turn.example.org:3478");
        // Always-relay suppresses STUN even when opted in.
        assert!(ice.stun_urls.is_empty());
        assert_eq!(ice.turn.username, "ada");
        assert!(ice.use_relay_only());
    }

    #[test]
    fn settings_reject_unknown_video_quality() {
        // The quality field validates on save (it already did):
        // an unknown value is rejected with the allowed list,
        // never stored and never silently reinterpreted.
        let dir = temp_dir();
        let state = test_state(dir.path());
        for bad in ["4k120", "1440p", "", "4K"] {
            let form = SettingsForm {
                display_name: "Test",
                notifications: true,
                read_receipts: true,
                typing_indicators: true,
                max_quality: bad,
                relay_url: "",
                use_relay: false,
                turn_url: "",
                turn_username: "",
                turn_credential: "",
                turn_relay_only: false,
                use_stun: false,
                use_dht: false,
            };
            let error = save_settings(&state, &form).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("Video quality must be 720p, 1080p, 4k or 4k60"),
                "quality {bad:?}: {error}"
            );
        }
        // A valid value still saves.
        let form = SettingsForm {
            display_name: "Test",
            notifications: true,
            read_receipts: true,
            typing_indicators: true,
            max_quality: "720p",
            relay_url: "",
            use_relay: false,
            turn_url: "",
            turn_username: "",
            turn_credential: "",
            turn_relay_only: false,
            use_stun: false,
            use_dht: false,
        };
        assert!(save_settings(&state, &form).is_ok());
    }

    #[test]
    fn format_call_duration_cases() {
        // Under an hour: zero-padded mm:ss.
        assert_eq!(format_call_duration(0), "00:00");
        assert_eq!(format_call_duration(5), "00:05");
        assert_eq!(format_call_duration(65), "01:05");
        assert_eq!(format_call_duration(3599), "59:59");
        // Past an hour: h:mm:ss, hours not zero-padded.
        assert_eq!(format_call_duration(3600), "1:00:00");
        assert_eq!(format_call_duration(3661), "1:01:01");
        assert_eq!(format_call_duration(36000), "10:00:00");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    // One matrix test covering every status branch: splitting
    // it would scatter the expected strings across helpers and
    // hide which input produces which line.
    fn call_video_status_text_matrix() {
        let info = |tier_label: &str, notice: Option<&str>| CallVideoInfo {
            tier_label: tier_label.to_string(),
            send_available: true,
            notice: notice.map(str::to_string),
        };
        let unavailable = CallVideoInfo {
            tier_label: "1080p".to_string(),
            send_available: false,
            notice: Some(
                "Video sending is not available on this device — the call is audio-only; the camera still previews locally."
                    .to_string(),
            ),
        };
        // Audio calls never mention video.
        assert_eq!(
            call_video_status_text(
                MediaKind::Audio,
                CallState::Connected,
                false,
                false,
                Some(&info("1080p", None)),
                false,
                0,
                0,
                true
            ),
            "Audio call — Opus 48 kHz."
        );
        // No live call: no status line.
        for state in [CallState::Idle, CallState::Ended, CallState::Failed] {
            assert_eq!(
                call_video_status_text(
                    MediaKind::Video,
                    state,
                    false,
                    false,
                    Some(&info("1080p", None)),
                    false,
                    0,
                    0,
                    true
                ),
                ""
            );
        }
        // Not set up yet.
        assert_eq!(
            call_video_status_text(
                MediaKind::Video,
                CallState::Connecting,
                false,
                false,
                None,
                false,
                0,
                0,
                true
            ),
            "Video call — setting up…"
        );
        // Connecting names the tier; a fallback notice rides along.
        assert_eq!(
            call_video_status_text(
                MediaKind::Video,
                CallState::Ringing,
                false,
                false,
                Some(&info(
                    "1080p",
                    Some("4k60 not supported on this device — using 1080p")
                )),
                false,
                0,
                0,
                true
            ),
            "Connecting — video starts when the call connects (1080p). 4k60 not supported on this device — using 1080p"
        );
        // Connected, camera, nothing received yet.
        assert_eq!(
            call_video_status_text(
                MediaKind::Video,
                CallState::Connected,
                false,
                false,
                Some(&info("1080p", None)),
                false,
                0,
                0,
                true
            ),
            "Camera — 1080p · Waiting for peer video…"
        );
        // Connected, sharing the screen.
        assert_eq!(
            call_video_status_text(
                MediaKind::Video,
                CallState::Connected,
                true,
                false,
                Some(&info("1080p", None)),
                false,
                0,
                0,
                true
            ),
            "Sharing your screen — 1080p · Waiting for peer video…"
        );
        // Connected, camera off.
        assert_eq!(
            call_video_status_text(
                MediaKind::Video,
                CallState::Connected,
                false,
                true,
                Some(&info("1080p", None)),
                false,
                0,
                0,
                true
            ),
            "Camera off · Waiting for peer video…"
        );
        // Remote video live, and the peer sharing their screen.
        assert_eq!(
            call_video_status_text(
                MediaKind::Video,
                CallState::Connected,
                false,
                false,
                Some(&info("1080p", None)),
                false,
                3,
                1,
                true
            ),
            "Camera — 1080p · Peer video is live"
        );
        assert_eq!(
            call_video_status_text(
                MediaKind::Video,
                CallState::Connected,
                false,
                false,
                Some(&info("1080p", None)),
                true,
                3,
                1,
                true
            ),
            "Camera — 1080p · Peer is sharing their screen"
        );
        // Frames arriving but nothing decodable on this build.
        assert_eq!(
            call_video_status_text(
                MediaKind::Video,
                CallState::Connected,
                false,
                false,
                Some(&info("1080p", None)),
                false,
                3,
                0,
                false
            ),
            "Camera — 1080p · Receiving peer video, but this build cannot decode it yet"
        );
        // Frames arriving, decoder present, first frame still
        // assembling.
        assert_eq!(
            call_video_status_text(
                MediaKind::Video,
                CallState::Connected,
                false,
                false,
                Some(&info("1080p", None)),
                false,
                3,
                0,
                true
            ),
            "Camera — 1080p · Receiving peer video…"
        );
        // No encoder on this device: the honest reason, plus the
        // remote state.
        assert_eq!(
            call_video_status_text(
                MediaKind::Video,
                CallState::Connected,
                false,
                false,
                Some(&unavailable),
                false,
                0,
                0,
                false
            ),
            "Video sending is not available on this device — the call is audio-only; the camera still previews locally. · Waiting for peer video…"
        );
    }

    #[test]
    fn audio_status_is_problem_matrix() {
        // Healthy stats for a connected call: mic sending, peer
        // audio heard and played.
        let healthy = PipelineStats {
            has_mic: true,
            has_speaker: true,
            sent_audio_packets: 120,
            remote_audio_frames: 90,
            remote_audio_played: 90,
            ..Default::default()
        };
        assert!(!audio_status_is_problem(CallState::Connected, &healthy));
        assert!(!audio_status_is_problem(CallState::Ringing, &healthy));
        // Still setting up: nothing sent or heard yet, no
        // errors — not a problem, just early.
        let early = PipelineStats {
            has_mic: true,
            has_speaker: true,
            ..Default::default()
        };
        assert!(!audio_status_is_problem(CallState::Ringing, &early));
        assert!(!audio_status_is_problem(CallState::Connecting, &early));
        // No microphone at all is always a problem.
        let no_mic = PipelineStats {
            has_mic: false,
            ..Default::default()
        };
        assert!(audio_status_is_problem(CallState::Connected, &no_mic));
        assert!(audio_status_is_problem(CallState::Ringing, &no_mic));
        // Connected but nothing ever sent: outbound audio never
        // left the device.
        assert!(audio_status_is_problem(CallState::Connected, &early));
        // Nothing sent with capture/encode errors is a problem
        // even before connect (the 44.1 kHz frame-size bug
        // showed up exactly like this).
        let mic_failing = PipelineStats {
            has_mic: true,
            has_speaker: true,
            mic_capture_errors: 2,
            ..Default::default()
        };
        assert!(audio_status_is_problem(CallState::Ringing, &mic_failing));
        let encode_failing = PipelineStats {
            has_mic: true,
            has_speaker: true,
            mic_encode_errors: 1,
            ..Default::default()
        };
        assert!(audio_status_is_problem(
            CallState::Connecting,
            &encode_failing
        ));
        // Connected but no peer audio heard: the peer's audio is
        // not arriving.
        let sending_only = PipelineStats {
            has_mic: true,
            has_speaker: true,
            sent_audio_packets: 50,
            ..Default::default()
        };
        assert!(audio_status_is_problem(CallState::Connected, &sending_only));
        assert!(!audio_status_is_problem(CallState::Ringing, &sending_only));
        // Peer audio arriving but failing to decode.
        let decode_failing = PipelineStats {
            has_mic: true,
            has_speaker: true,
            sent_audio_packets: 50,
            remote_audio_decode_errors: 3,
            ..Default::default()
        };
        assert!(audio_status_is_problem(CallState::Ringing, &decode_failing));
        // Peer audio decoded but never played: the speaker never
        // took it.
        let unplayed = PipelineStats {
            has_mic: true,
            has_speaker: true,
            sent_audio_packets: 50,
            remote_audio_frames: 40,
            ..Default::default()
        };
        assert!(audio_status_is_problem(CallState::Connected, &unplayed));
        // Mute is deliberately not an input to the predicate:
        // muting is a user choice, not a failure, and a muted
        // call with otherwise healthy counters is not flagged.
    }

    #[test]
    fn voice_frame_round_trip_and_opus_silence() {
        let packets = vec![vec![1u8, 2, 3], vec![4u8; 100], Vec::new()];
        let bytes = encode_voice_frames(&packets, 1);
        let (channels, back) = decode_voice_frames(&bytes).unwrap();
        assert_eq!(channels, 1);
        assert_eq!(back, packets);
        assert!(decode_voice_frames(b"not a voice note").is_err());
        assert!(decode_voice_frames(&bytes[..bytes.len() - 2]).is_err());
        // A real Opus encode/decode round trip through the framing:
        // 20 ms of stereo silence at 48 kHz encodes to a packet
        // that decodes back to 960 samples per channel.
        let mut opus = OpusAudio::new().unwrap();
        let packet = opus.encode_pcm(&vec![0i16; 960 * 2]).unwrap();
        assert_ne!(packet, [] as [u8; 0]);
        let framed = encode_voice_frames(std::slice::from_ref(&packet), 2);
        let (channels, packets) = decode_voice_frames(&framed).unwrap();
        assert_eq!(channels, 2);
        let decoded = opus.decode_frame(&packets[0]).unwrap();
        assert_eq!(decoded.len(), 960 * 2);
        assert!(decoded.iter().all(|sample| *sample == 0));
    }

    #[test]
    fn wav_pcm16_parser_and_resampler() {
        // A minimal 16-bit mono WAV: 4 samples at 8000 Hz.
        let mut wav = Vec::new();
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&36u32.to_le_bytes());
        wav.extend_from_slice(b"WAVE");
        wav.extend_from_slice(b"fmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&8000u32.to_le_bytes());
        wav.extend_from_slice(&16000u32.to_le_bytes());
        wav.extend_from_slice(&2u16.to_le_bytes());
        wav.extend_from_slice(&16u16.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&8u32.to_le_bytes());
        for sample in [0i16, 1000, -1000, 0] {
            wav.extend_from_slice(&sample.to_le_bytes());
        }
        let (samples, rate, channels) = parse_wav_pcm16(&wav).unwrap();
        assert_eq!(samples, vec![0, 1000, -1000, 0]);
        assert_eq!(rate, 8000);
        assert_eq!(channels, 1);
        assert!(parse_wav_pcm16(b"not a wav").is_err());
        // 8 kHz -> 48 kHz is 6x: 4 frames become 24.
        let up = resample_pcm_i16(&samples, 8000, 48_000, 1);
        assert_eq!(up.len(), 24);
        assert_eq!(up[0], 0);
        // Same rate is a no-op copy.
        assert_eq!(resample_pcm_i16(&samples, 8000, 8000, 1), samples);
    }

    #[test]
    fn unread_bump_and_clear() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let id = Uuid::now_v7();
        state
            .store
            .put_conversation(&ConversationRecord {
                id: id.to_string(),
                kind: "direct".to_string(),
                title: "Alice".to_string(),
                members: vec!["local-peer".to_string(), "peer-a".to_string()],
                last_message_millis: 0,
                unread_count: 0,
                muted: false,
                folder: None,
                archived: false,
                disappearing_timer_secs: None,
                is_saved_messages: false,
                pinned_message_ids: Vec::new(),
            })
            .unwrap();
        // Not the open chat: incoming messages bump the count.
        bump_unread(&state, id);
        bump_unread(&state, id);
        let record = state
            .store
            .list_conversations()
            .unwrap()
            .into_iter()
            .find(|c| c.id == id.to_string())
            .unwrap();
        assert_eq!(record.unread_count, 2);
        // Opening the chat clears it; further bumps while it is
        // open do not count.
        if let Ok(mut current) = state.current_conversation.lock() {
            *current = Some(id);
        }
        clear_unread(&state, id);
        bump_unread(&state, id);
        let record = state
            .store
            .list_conversations()
            .unwrap()
            .into_iter()
            .find(|c| c.id == id.to_string())
            .unwrap();
        assert_eq!(record.unread_count, 0);
    }

    #[test]
    fn contact_rename_delete_block_and_reply_quote() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        state
            .store
            .put_contact(&ContactRecord {
                peer_id: "peer-a".into(),
                display_name: "Alice".into(),
                safety_number: Some("1234 5678".into()),
                verified: false,
                blocked: false,
                push_endpoint: None,
                created_millis: 1,
            })
            .unwrap();
        let conversation_id = Uuid::now_v7();
        state
            .store
            .put_conversation(&ConversationRecord {
                id: conversation_id.to_string(),
                kind: "direct".to_string(),
                title: "Alice".to_string(),
                members: vec!["local-peer".to_string(), "peer-a".to_string()],
                last_message_millis: 0,
                unread_count: 0,
                muted: false,
                folder: None,
                archived: false,
                disappearing_timer_secs: None,
                is_saved_messages: false,
                pinned_message_ids: Vec::new(),
            })
            .unwrap();
        let quoted_id = Uuid::now_v7();
        state
            .store
            .put_message(&MessageRecord {
                id: quoted_id.to_string(),
                conversation_id: conversation_id.to_string(),
                sender_id: "peer-a".to_string(),
                kind: "text".to_string(),
                body: "hello there, this is the quoted message".to_string(),
                reply_to: None,
                media_id: None,
                sent_millis: now_millis(),
                status: "delivered".to_string(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            })
            .unwrap();
        // The quote shows the contact name and a snippet — never
        // the reply UUID.
        let quote = reply_quote_for(&state, &quoted_id.to_string());
        assert!(quote.contains("Alice"), "{quote}");
        assert!(quote.contains("hello there"), "{quote}");
        assert!(!quote.contains(&quoted_id.to_string()), "{quote}");
        assert_eq!(display_name_for(&state, "peer-a"), "Alice");
        // Rename follows through to the chat title.
        rename_contact(&state, "peer-a", "Alicia").unwrap();
        assert_eq!(display_name_for(&state, "peer-a"), "Alicia");
        let record = state
            .store
            .list_conversations()
            .unwrap()
            .into_iter()
            .find(|c| c.id == conversation_id.to_string())
            .unwrap();
        assert_eq!(record.title, "Alicia");
        assert!(rename_contact(&state, "peer-a", "  ").is_err());
        // Block drops the peer; unblock restores it.
        assert!(!is_blocked(&state, "peer-a"));
        set_contact_blocked(&state, "peer-a", true).unwrap();
        assert!(is_blocked(&state, "peer-a"));
        set_contact_blocked(&state, "peer-a", false).unwrap();
        assert!(!is_blocked(&state, "peer-a"));
        // Opening the chat reuses the existing conversation.
        assert_eq!(open_direct_chat(&state, "peer-a").unwrap(), conversation_id);
        // Delete removes the contact and its chat.
        delete_contact_and_chat(&state, "peer-a").unwrap();
        assert!(state.store.get_contact("peer-a").unwrap().is_none());
        assert!(
            state
                .store
                .list_conversations()
                .unwrap()
                .iter()
                .all(|c| c.id != conversation_id.to_string())
        );
    }

    #[test]
    fn media_labels_are_not_raw_kind_tags() {
        assert_eq!(
            display_text(&MessageRecord {
                id: "m".into(),
                conversation_id: "c".into(),
                sender_id: "p".into(),
                kind: "image".into(),
                body: "photo.png (3 chunks)".into(),
                reply_to: None,
                media_id: None,
                sent_millis: 0,
                status: "sent".into(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            }),
            "🖼 photo.png"
        );
        assert_eq!(
            media_label("voice", "voice-note.opus", 12_345),
            "🎙 voice-note.opus · 12.1 KiB"
        );
        assert_eq!(format_file_size(512), "512 B");
        assert_eq!(format_file_size(2048), "2.0 KiB");
        assert_eq!(format_file_size(3 * 1024 * 1024), "3.0 MiB");
        assert_eq!(truncate_snippet("hello world", 5), "hello…");
        assert_eq!(truncate_snippet("hi", 5), "hi");
    }

    #[test]
    fn update_card_state_codes_and_sizes() {
        assert_eq!(update_state_code(&update::UpdateState::Idle), "idle");
        assert_eq!(
            update_state_code(&update::UpdateState::Checking),
            "checking"
        );
        assert_eq!(
            update_state_code(&update::UpdateState::UpToDate),
            "up-to-date"
        );
        assert_eq!(
            update_state_code(&update::UpdateState::Failed("x".to_string())),
            "failed"
        );
        assert_eq!(format_update_bytes(5_700_000), "5.7 MB");
        assert_eq!(format_update_bytes(42_000), "42 KB");
    }
}

#[cfg(test)]
mod localise_ui_tests {
    use super::*;

    #[test]
    #[test]
    fn safety_number_grouping_and_qr_round_trip() {
        let number = "123456789012 345678901234 567890123456 789012345678 901234567890";
        let grouped = grouped_safety_number(number);
        let lines: Vec<&str> = grouped.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines.iter().all(|line| line.split("  ").count() == 3));
        let digits: String = grouped.chars().filter(char::is_ascii_digit).collect();
        assert_eq!(digits.len(), 60);
        assert_eq!(
            parse_safety_qr(&safety_qr_payload(number)).as_deref(),
            Some(digits.as_str())
        );
        assert_eq!(parse_safety_qr("aether://safety/123"), None);
        assert_eq!(parse_safety_qr("https://example.com"), None);
    }

    #[test]
    fn bn_status_error_typing_role_strings_localise() {
        UI_BN.store(true, Ordering::Relaxed);
        assert_eq!(localise_ui("Sending…"), "পাঠানো হচ্ছে…");
        assert_eq!(localise_ui("invalid group id"), "অবৈধ গ্রুপ আইডি");
        assert_eq!(localise_ui("Owner"), "মালিক");
        assert_eq!(localise_ui("is typing…"), "লিখছেন…");
        assert_eq!(
            localise_ui("LAN discovery could not start: boom — add peers with an invite instead."),
            "LAN আবিষ্কার শুরু করা যায়নি: boom — বদলে invite দিয়ে পিয়ার যোগ করুন।"
        );
        assert_eq!(
            localise_ui("Online — direct P2P, no server · DHT: working"),
            "অনলাইন — সরাসরি P2P, সার্ভার নেই · DHT: চলছে"
        );
        // Unknown / user content passes through untouched.
        assert_eq!(localise_ui("Alice"), "Alice");
        UI_BN.store(false, Ordering::Relaxed);
        assert_eq!(localise_ui("Sending…"), "Sending…");
        assert_eq!(localise_ui("Owner"), "Owner");
    }
}
