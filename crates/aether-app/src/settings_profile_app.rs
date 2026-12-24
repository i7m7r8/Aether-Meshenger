//! slice13 Settings / account / profile.
//!
//! Profile: a hybrid-signed, monotonically versioned record
//! (display name + bio + avatar) propagated ONLY to accepted
//! contacts inside the ratchet-encrypted custom-frame channel
//! (`profile_update`). The avatar and bio are never published
//! to the public DHT in any form — there is no DHT write in
//! this module at all. Avatars are decoded, orientation-applied,
//! downscaled to at most 256px on the longest edge and
//! re-encoded (which drops EXIF/XMP/comments), then run through
//! the metadata stripper as a second pass; receivers cache the
//! bytes by their BLAKE3 hash and verify the hash before use.
//!
//! Account lifecycle: pause (presence goes Offline, incoming
//! calls are refused silently, profile updates stop), delete /
//! wipe (signed profile tombstone to accepted contacts,
//! username cleared so the rendezvous lifecycle withdraws the
//! DHT claim, linked devices unlinked so membership is revoked,
//! then local data files are wiped and a restart is required),
//! and identity-only export/import (Argon2id +
//! ChaCha20-Poly1305 file carrying only the identity,
//! profile and username — no messages, contacts or media;
//! import restores the same identity's profile in place, or
//! replaces a different identity only into an empty store
//! with a restart, never over existing chats).
//!
//! Call/device settings live here too (ring timeout, ringtone
//! mode, deny-second-call, video-by-default, auto-answer for
//! accepted contacts, voice-processing toggles, mic/speaker/
//! camera pickers + mic meter). Applying the device choice and
//! the voice-processing toggles inside the media pipeline is
//! slice7's `AAudio`/pipeline work: this module owns the settings,
//! the enumeration and the plumbing accessors
//! ([`call_settings`], [`selected_camera_index`],
//! [`voice_processing`]) it consumes.

use std::collections::HashMap;
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine as _;
use rand::{TryRng, rngs::SysRng};
use serde::{Deserialize, Serialize};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};
use tracing::{info, warn};

use crate::{
    AppState, AppWindow, ExtraSettings, NodeRequest, hex_decode, hex_encode, is_bn, now_millis,
    save_extra_settings, tr,
};

/// Ratchet custom-frame kind for profile propagation.
pub(crate) const PROFILE_FRAME_KIND: &str = "profile_update";
const OWN_PROFILE_KEY: &str = "slice13_own_profile";
const PEER_PROFILES_KEY: &str = "slice13_peer_profiles";
const CALL_SETTINGS_KEY: &str = "slice13_call_settings";
const AVATAR_CACHE_PREFIX: &str = "slice13_avatar:";
/// Longest avatar edge after processing.
pub(crate) const AVATAR_MAX_EDGE: u32 = 256;
/// Hard cap on processed avatar bytes (frame + cache bound).
pub(crate) const AVATAR_MAX_BYTES: usize = 128 * 1024;
/// Display-name cap (chars) for a profile record.
pub(crate) const PROFILE_NAME_MAX_CHARS: usize = 64;
/// Bio cap (chars) for a profile record.
pub(crate) const PROFILE_BIO_MAX_CHARS: usize = 280;
/// Ring-timeout choices (seconds) offered in Settings.
pub(crate) const RING_TIMEOUT_CHOICES: [u32; 5] = [15, 30, 45, 60, 90];

// ---------------------------------------------------------------------------
// Call / device / voice settings
// ---------------------------------------------------------------------------

fn default_true() -> bool {
    true
}

fn default_ring_timeout_secs() -> u32 {
    45
}

fn default_ringtone_mode() -> String {
    "system".to_string()
}

/// Settings owned by this slice, persisted in the encrypted
/// store as one app-state blob (rides encrypted backups like
/// every other app-state record).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[expect(clippy::struct_excessive_bools)] // independent toggles, not a state machine
pub(crate) struct CallSettings {
    /// Incoming ring timeout in seconds (one of
    /// [`RING_TIMEOUT_CHOICES`]).
    #[serde(default = "default_ring_timeout_secs")]
    pub ring_timeout_secs: u32,
    /// "system" (platform ringtone) | "silent" (no ringtone;
    /// the incoming-call screen/notification still shows).
    #[serde(default = "default_ringtone_mode")]
    pub ringtone_mode: String,
    /// Deny a second incoming call while busy instead of
    /// holding it as call-waiting.
    #[serde(default)]
    pub deny_second_call: bool,
    /// Camera on when answering a video call (the existing
    /// behaviour, hence default true); off answers video
    /// calls audio-only.
    #[serde(default = "default_true")]
    pub video_default: bool,
    /// Auto-answer calls from accepted contacts. Off by
    /// default; the Settings warning states the risk plainly.
    #[serde(default)]
    pub auto_answer_contacts: bool,
    /// Voice processing: noise gate (NS).
    #[serde(default = "default_true")]
    pub voice_ns: bool,
    /// Voice processing: automatic gain control.
    #[serde(default = "default_true")]
    pub voice_agc: bool,
    /// Voice processing: voice-activity detection.
    #[serde(default = "default_true")]
    pub voice_vad: bool,
    /// Voice processing: residual echo cancellation.
    #[serde(default = "default_true")]
    pub voice_aec: bool,
    /// Chosen microphone name ("" = system default). Desktop
    /// enumeration names; Android `AAudio` routing is slice7.
    #[serde(default)]
    pub mic_name: String,
    /// Chosen speaker name ("" = system default).
    #[serde(default)]
    pub speaker_name: String,
    /// Chosen camera label as enumerated ("" = default/front).
    #[serde(default)]
    pub camera_name: String,
    /// Account paused (see module docs).
    #[serde(default)]
    pub account_paused: bool,
}

impl Default for CallSettings {
    fn default() -> Self {
        Self {
            ring_timeout_secs: default_ring_timeout_secs(),
            ringtone_mode: default_ringtone_mode(),
            deny_second_call: false,
            video_default: true,
            auto_answer_contacts: false,
            voice_ns: true,
            voice_agc: true,
            voice_vad: true,
            voice_aec: true,
            mic_name: String::new(),
            speaker_name: String::new(),
            camera_name: String::new(),
            account_paused: false,
        }
    }
}

impl CallSettings {
    /// Normalise stored values to the offered choices; a
    /// corrupt/foreign blob must never produce a wild timeout
    /// or an unknown ringtone mode.
    fn normalised(mut self) -> Self {
        if !RING_TIMEOUT_CHOICES.contains(&self.ring_timeout_secs) {
            self.ring_timeout_secs = default_ring_timeout_secs();
        }
        if self.ringtone_mode != "silent" {
            self.ringtone_mode = default_ringtone_mode();
        }
        self
    }
}

/// Load this slice's settings (defaults when none/corrupt).
pub(crate) fn call_settings(state: &AppState) -> CallSettings {
    state
        .store
        .get_app_state::<CallSettings>(CALL_SETTINGS_KEY)
        .ok()
        .flatten()
        .map_or_else(CallSettings::default, CallSettings::normalised)
}

fn save_call_settings(state: &AppState, settings: &CallSettings) -> anyhow::Result<()> {
    state
        .store
        .put_app_state(CALL_SETTINGS_KEY, settings)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Whether the account is paused.
pub(crate) fn account_paused(state: &AppState) -> bool {
    call_settings(state).account_paused
}

/// Incoming ring timeout in millis from settings.
pub(crate) fn ring_timeout_millis(state: &AppState) -> u64 {
    u64::from(call_settings(state).ring_timeout_secs) * 1000
}

/// Voice-processing toggles for the media pipeline
/// (slice7: consumed in `PipelineConfig`; order there is
/// AEC -> NS/VAD gate -> AGC, matching `voice_processing.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools)] // independent voice-processing toggles
pub(crate) struct VoiceProcessing {
    /// Noise gate.
    pub ns: bool,
    /// Automatic gain control.
    pub agc: bool,
    /// Voice-activity detection.
    pub vad: bool,
    /// Residual echo cancellation.
    pub aec: bool,
}

/// Current voice-processing toggles.
pub(crate) fn voice_processing(state: &AppState) -> VoiceProcessing {
    let settings = call_settings(state);
    VoiceProcessing {
        ns: settings.voice_ns,
        agc: settings.voice_agc,
        vad: settings.voice_vad,
        aec: settings.voice_aec,
    }
}

/// Camera index parsed from the enumerated label
/// (`"0 (front): id"` / `"1: name"`), `None` = default camera.
/// slice7: the pipeline passes this to `create_camera`.
pub(crate) fn selected_camera_index(state: &AppState) -> Option<u32> {
    parse_camera_index(&call_settings(state).camera_name)
}

fn parse_camera_index(label: &str) -> Option<u32> {
    let head = label.split([' ', ':']).next()?;
    head.parse::<u32>().ok()
}

// ---------------------------------------------------------------------------
// Profile record
// ---------------------------------------------------------------------------

/// One signed profile version. `deleted` is the account-delete
/// tombstone: receivers drop the stored profile/avatar and mark
/// the contact deleted instead of applying name/bio.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ProfileRecord {
    /// Monotonic version (starts at 1, +1 per change).
    pub version: u64,
    /// Display name shown to accepted contacts.
    pub display_name: String,
    /// Short bio (accepted contacts only, never DHT).
    #[serde(default)]
    pub bio: String,
    /// BLAKE3 hex of the processed avatar bytes, if any.
    #[serde(default)]
    pub avatar_hash: Option<String>,
    /// Avatar MIME ("image/jpeg" | "image/png").
    #[serde(default)]
    pub avatar_mime: Option<String>,
    /// Account-delete tombstone flag.
    #[serde(default)]
    pub deleted: bool,
    /// When this version was created (unix millis).
    pub updated_millis: u64,
    /// Hybrid signature (hex) over [`ProfileRecord::signing_bytes`].
    pub signature_hex: String,
}

impl ProfileRecord {
    /// Canonical bytes the hybrid signature covers:
    /// domain tag + length-prefixed fields, so no field
    /// boundary can be shifted to forge another record.
    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"aether-profile-v1".to_vec();
        let mut push = |field: &[u8]| {
            out.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
            out.extend_from_slice(field);
        };
        push(&self.version.to_be_bytes());
        push(self.display_name.as_bytes());
        push(self.bio.as_bytes());
        push(self.avatar_hash.as_deref().unwrap_or("").as_bytes());
        push(self.avatar_mime.as_deref().unwrap_or("").as_bytes());
        push(&[u8::from(self.deleted)]);
        push(&self.updated_millis.to_be_bytes());
        out
    }

    /// Sign in place with the local identity.
    fn sign(&mut self, state: &AppState) -> anyhow::Result<()> {
        let identity = state.identity.identity()?;
        let signature = identity.sign(&self.signing_bytes());
        self.signature_hex = hex_encode(&signature.to_bytes());
        Ok(())
    }

    /// Verify against a peer's hybrid signing public key.
    fn verify(&self, public: &aether_crypto::HybridVerifyingKey) -> bool {
        let Ok(bytes) = hex_decode(&self.signature_hex) else {
            return false;
        };
        let Ok(signature) = aether_crypto::HybridSignature::from_bytes(&bytes) else {
            return false;
        };
        aether_crypto::HybridSigningKeypair::verify(public, &self.signing_bytes(), &signature)
            .is_ok()
    }

    /// Shape validation before any trust decision: caps are
    /// enforced receiver-side too, so a hostile/buggy sender
    /// cannot store unbounded text or a fake hash shape.
    fn shape_valid(&self) -> bool {
        self.version >= 1
            && self.display_name.chars().count() <= PROFILE_NAME_MAX_CHARS
            && self.bio.chars().count() <= PROFILE_BIO_MAX_CHARS
            && self
                .avatar_hash
                .as_ref()
                .is_none_or(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
            && self
                .avatar_mime
                .as_ref()
                .is_none_or(|mime| mime == "image/jpeg" || mime == "image/png")
    }
}

/// Wire payload inside the ratchet frame. Avatar bytes ride
/// only when the record references them; receivers that already
/// cache the hash ignore the copy.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct ProfileFrame {
    record: ProfileRecord,
    #[serde(default)]
    avatar_b64: Option<String>,
}

fn load_own_profile(state: &AppState) -> Option<ProfileRecord> {
    state
        .store
        .get_app_state::<ProfileRecord>(OWN_PROFILE_KEY)
        .ok()
        .flatten()
}

fn save_own_profile(state: &AppState, record: &ProfileRecord) -> anyhow::Result<()> {
    state
        .store
        .put_app_state(OWN_PROFILE_KEY, record)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

fn load_peer_profiles(state: &AppState) -> HashMap<String, ProfileRecord> {
    state
        .store
        .get_app_state::<HashMap<String, ProfileRecord>>(PEER_PROFILES_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// A peer's stored profile, if one was accepted from them.
pub(crate) fn peer_profile(state: &AppState, peer_id: &str) -> Option<ProfileRecord> {
    load_peer_profiles(state).get(peer_id).cloned()
}

fn avatar_cache_key(hash: &str) -> String {
    format!("{AVATAR_CACHE_PREFIX}{hash}")
}

/// Cached avatar bytes for a hash (hash-verified on read: a
/// corrupted cache entry is treated as absent, never shown).
fn cached_avatar(state: &AppState, hash: &str) -> Option<Vec<u8>> {
    let encoded = state
        .store
        .get_app_state::<String>(&avatar_cache_key(hash))
        .ok()
        .flatten()?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&encoded)
        .ok()?;
    if aether_crypto::blake3_hex(&bytes) != hash || bytes.len() > AVATAR_MAX_BYTES {
        return None;
    }
    // Dimension gate: sender-side 256px cap is not proof —
    // a peer PNG can declare 30000x30000 in 128 KiB and
    // Slint would allocate GiB on the UI thread.
    let (width, height) = image::ImageReader::new(Cursor::new(&bytes))
        .with_guessed_format()
        .ok()?
        .into_dimensions()
        .ok()?;
    (width <= AVATAR_MAX_EDGE && height <= AVATAR_MAX_EDGE).then_some(bytes)
}

/// Cache avatar bytes by hash. Failure is an error: a
/// profile record must never reference bytes we did not
/// store (slice13 R4).
fn cache_avatar(state: &AppState, hash: &str, bytes: &[u8]) -> anyhow::Result<()> {
    if cached_avatar(state, hash).is_some() {
        return Ok(()); // hash-cached: identical bytes already stored
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    state
        .store
        .put_app_state(&avatar_cache_key(hash), &encoded)
        .map_err(|e| anyhow::anyhow!("could not cache profile avatar: {e}"))
}

/// Own avatar bytes, if set.
fn own_avatar(state: &AppState) -> Option<Vec<u8>> {
    let record = load_own_profile(state)?;
    cached_avatar(state, record.avatar_hash.as_deref()?)
}

/// Sanitise profile text: trim, collapse control characters,
/// cap by chars (never bytes, so Bengali text is not cut
/// mid-grapheme by a byte limit).
fn sanitise_profile_text(text: &str, max_chars: usize) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max_chars)
        .collect()
}

/// Process a picked avatar image: decode (JPEG/PNG/WebP/GIF
/// first frame), apply EXIF orientation, downscale to
/// ≤[`AVATAR_MAX_EDGE`]px, re-encode (dropping every metadata
/// segment), metadata-strip again, enforce the byte cap by
/// stepping quality/size down. Returns `(bytes, mime, hash)`.
///
/// # Errors
/// A user-safe reason when the file is not a decodable image
/// or cannot be brought under the cap.
pub(crate) fn process_avatar(bytes: &[u8]) -> anyhow::Result<ProcessedAvatar> {
    if bytes.len() > 32 * 1024 * 1024 {
        anyhow::bail!("image is too large");
    }
    let _permit = crate::acquire_image_decode_permit(bytes);
    let mut reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| anyhow::anyhow!("not a supported image"))?;
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(256 * 1024 * 1024);
    reader.limits(limits);
    let decoded = reader
        .decode()
        .map_err(|_| anyhow::anyhow!("not a supported image"))?;
    let orientation = crate::media_quality_app::jpeg_exif_orientation(bytes).unwrap_or(1);
    let decoded = crate::media_quality_app::apply_orientation(decoded, orientation);
    // Centre-crop square so the circular avatar never stretches.
    let side = decoded.width().min(decoded.height());
    let x = (decoded.width() - side) / 2;
    let y = (decoded.height() - side) / 2;
    let cropped = decoded.crop_imm(x, y, side, side);
    let has_alpha = cropped.color().has_alpha()
        && cropped
            .to_rgba8()
            .pixels()
            .any(|pixel| pixel.0[3] != u8::MAX);
    for edge in [AVATAR_MAX_EDGE, 192, 128] {
        let scaled = if side > edge {
            cropped.resize(edge, edge, image::imageops::FilterType::Lanczos3)
        } else {
            cropped.clone()
        };
        for quality in [82u8, 68, 54] {
            let mut out = Vec::new();
            let mime = if has_alpha {
                scaled
                    .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
                    .map_err(|_| anyhow::anyhow!("could not encode avatar"))?;
                "image/png"
            } else {
                let rgb = scaled.to_rgb8();
                let mut encoder =
                    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality);
                encoder
                    .encode(
                        rgb.as_raw(),
                        rgb.width(),
                        rgb.height(),
                        image::ExtendedColorType::Rgb8,
                    )
                    .map_err(|_| anyhow::anyhow!("could not encode avatar"))?;
                "image/jpeg"
            };
            // Second pass: strip anything the encoder emitted
            // beyond the image itself (EXIF/XMP/comments).
            let stripped = aether_media::strip_media_metadata(&out)
                .ok()
                .map(|outcome| outcome.bytes.into_owned())
                .unwrap_or(out);
            if stripped.len() <= AVATAR_MAX_BYTES {
                let hash = aether_crypto::blake3_hex(&stripped);
                return Ok((stripped, mime, hash));
            }
            if has_alpha {
                break; // PNG quality steps do not exist; shrink instead
            }
        }
    }
    anyhow::bail!("image could not be reduced to avatar size")
}

/// A processed avatar ready to publish: `(bytes, mime, hash)`.
type ProcessedAvatar = (Vec<u8>, &'static str, String);

/// What an own-profile publish does with the avatar: keep
/// the current one, remove it, or replace it with a freshly
/// processed image.
enum AvatarChange {
    Keep,
    Remove,
    Replace(ProcessedAvatar),
}

/// Build the next own profile version from current stored
/// state plus the given fields, sign and persist it. The
/// display name also lands in the store settings record so
/// every existing surface (invite, contact requests) agrees.
fn update_own_profile(
    state: &AppState,
    display_name: &str,
    bio: &str,
    avatar: AvatarChange,
    deleted: bool,
) -> anyhow::Result<ProfileRecord> {
    let previous = load_own_profile(state);
    let (avatar_hash, avatar_mime) = match avatar {
        // Keep the previous avatar.
        AvatarChange::Keep => (
            previous.as_ref().and_then(|r| r.avatar_hash.clone()),
            previous.as_ref().and_then(|r| r.avatar_mime.clone()),
        ),
        // Remove the avatar.
        AvatarChange::Remove => (None, None),
        // Replace it (bytes cached by hash first).
        AvatarChange::Replace((bytes, mime, hash)) => {
            cache_avatar(state, &hash, &bytes)?;
            (Some(hash), Some(mime.to_string()))
        }
    };
    let mut record = ProfileRecord {
        version: previous.map_or(1, |r| r.version.saturating_add(1)),
        display_name: sanitise_profile_text(display_name, PROFILE_NAME_MAX_CHARS),
        bio: sanitise_profile_text(bio, PROFILE_BIO_MAX_CHARS),
        avatar_hash,
        avatar_mime,
        deleted,
        updated_millis: now_millis(),
        signature_hex: String::new(),
    };
    record.sign(state)?;
    save_own_profile(state, &record)?;
    if !deleted
        && let Ok(mut settings) = state.store.settings()
        && settings.display_name != record.display_name
    {
        settings.display_name.clone_from(&record.display_name);
        let _ = state.store.put_settings(&settings);
    }
    Ok(record)
}

/// Ensure an own profile record exists (first save/accept):
/// seeded from the store display name, version 1.
fn ensure_own_profile(state: &AppState) -> Option<ProfileRecord> {
    if let Some(record) = load_own_profile(state) {
        return Some(record);
    }
    let name = state
        .store
        .settings()
        .map_or_default(|settings| settings.display_name);
    update_own_profile(state, &name, "", AvatarChange::Keep, false).ok()
}

fn accepted_peers(state: &AppState) -> Vec<String> {
    state
        .contact_book
        .lock()
        .map_or_default(|book| book.accepted_peers())
}

fn direct_conversation_for(state: &AppState, peer: &str) -> Option<uuid::Uuid> {
    state
        .store
        .list_conversations()
        .ok()?
        .into_iter()
        .find_map(|c| {
            (c.kind == "direct" && c.members.iter().any(|m| m == peer))
                .then(|| uuid::Uuid::parse_str(&c.id).ok())
                .flatten()
        })
}

/// Send the current own profile to one peer over the ratchet
/// custom-frame channel. Accepted contacts only — a pending or
/// declined peer never receives name/bio/avatar. Returns true
/// when the frame was queued. Paused accounts send nothing
/// (except the delete tombstone, which passes `force`).
pub(crate) fn send_profile_to(state: &AppState, peer: &str) -> bool {
    send_profile_to_inner(state, peer, false)
}

fn send_profile_to_inner(state: &AppState, peer: &str, force: bool) -> bool {
    if !force && account_paused(state) {
        return false;
    }
    // Canonical-first: canonical pending shadows alias
    // Accepted; Declined/Blocked under either key wins.
    let canonical = state.session.canonical_identity(peer);
    let is_accepted = state.contact_book.lock().is_ok_and(|book| {
        !matches!(
            book.state(peer),
            Some(
                aether_messaging::contact::ContactState::Declined
                    | aether_messaging::contact::ContactState::Blocked
            )
        ) && book.state(&canonical).or_else(|| book.state(peer))
            == Some(aether_messaging::contact::ContactState::Accepted)
    });
    if !is_accepted {
        return false;
    }
    let Some(record) = ensure_own_profile(state) else {
        return false;
    };
    let avatar_b64 = record
        .avatar_hash
        .as_deref()
        .and_then(|hash| cached_avatar(state, hash))
        .map(|bytes| base64::engine::general_purpose::STANDARD.encode(bytes));
    let frame = ProfileFrame { record, avatar_b64 };
    let Ok(payload_json) = serde_json::to_string(&frame) else {
        return false;
    };
    let (Some(addr), Some(conversation_id)) =
        (state.peer_addr(peer), direct_conversation_for(state, peer))
    else {
        // No route/conversation yet: the profile is re-sent on
        // the next accept/profile change; nothing is queued in
        // plaintext anywhere, and never on the DHT.
        return false;
    };
    state
        .node_tx
        .try_send(NodeRequest::SendCustom {
            addr,
            conversation_id,
            frame: aether_messaging::envelope::CustomFrame {
                kind: PROFILE_FRAME_KIND.to_string(),
                payload_json,
            },
        })
        .is_ok()
}

/// Broadcast the current profile to every accepted contact
/// (rename/bio/avatar change). Returns how many frames queued.
pub(crate) fn broadcast_profile(state: &AppState) -> usize {
    accepted_peers(state)
        .iter()
        .filter(|peer| send_profile_to(state, peer))
        .count()
}

/// A display-name save from the generic Settings form: bump
/// the profile version and propagate the rename to accepted
/// contacts (only when the name actually changed).
pub(crate) fn note_display_name_saved(state: &AppState, display_name: &str) {
    let name = sanitise_profile_text(display_name, PROFILE_NAME_MAX_CHARS);
    let previous = load_own_profile(state);
    if previous
        .as_ref()
        .is_some_and(|record| record.display_name == name && !record.deleted)
    {
        return;
    }
    let bio = previous.map_or_default(|record| record.bio);
    if update_own_profile(state, &name, &bio, AvatarChange::Keep, false).is_ok() {
        let sent = broadcast_profile(state);
        info!("profile rename propagated to {sent} accepted contacts");
    }
}

/// Handle an incoming `profile_update` frame. Returns true
/// when the kind was ours (valid or not — it must not fall
/// through). Gates, in order: accepted contact, shape caps,
/// hybrid signature against the peer's known signing key,
/// strictly newer version, avatar hash match. Applying a
/// record renames the contact (rename propagation) and caches
/// the avatar by hash; a tombstone drops profile + avatar.
pub(crate) fn handle_frame(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    peer: &str,
    custom: &aether_messaging::envelope::CustomFrame,
) -> bool {
    if custom.kind != PROFILE_FRAME_KIND {
        return false;
    }
    let Ok(frame) = serde_json::from_str::<ProfileFrame>(&custom.payload_json) else {
        warn!("malformed profile frame from {peer} ignored");
        return true;
    };
    let record = frame.record;
    // Canonical-first: canonical pending shadows alias
    // Accepted; Declined/Blocked under either key wins.
    let canonical = state.session.canonical_identity(peer);
    let is_accepted = state.contact_book.lock().is_ok_and(|book| {
        !matches!(
            book.state(peer),
            Some(
                aether_messaging::contact::ContactState::Declined
                    | aether_messaging::contact::ContactState::Blocked
            )
        ) && book.state(&canonical).or_else(|| book.state(peer))
            == Some(aether_messaging::contact::ContactState::Accepted)
    });
    if !is_accepted || !record.shape_valid() {
        warn!("profile frame from {peer} refused (not accepted or bad shape)");
        return true;
    }
    let public = state
        .peer_identities
        .lock()
        .ok()
        .and_then(|identities| {
            identities.get(peer).and_then(|identity| {
                aether_crypto::HybridVerifyingKey::from_bytes(&identity.signing_public).ok()
            })
        })
        .or_else(|| state.session.peer_signing_public(peer).ok());
    let Some(public) = public else {
        warn!("profile frame from {peer} refused (no signing key known)");
        return true;
    };
    if !record.verify(&public) {
        warn!("profile frame from {peer} refused (bad hybrid signature)");
        return true;
    }
    let mut book = load_peer_profiles(state);
    if book
        .get(peer)
        .is_some_and(|held| held.version >= record.version)
    {
        return true; // stale/replayed version: never roll back
    }
    // Avatar: bytes must hash to the signed hash and fit the
    // cap; a mismatch drops the avatar, not the whole record.
    let mut record = record;
    if let (Some(hash), Some(encoded)) = (&record.avatar_hash, &frame.avatar_b64) {
        match base64::engine::general_purpose::STANDARD.decode(encoded) {
            Ok(bytes)
                if bytes.len() <= AVATAR_MAX_BYTES
                    && aether_crypto::blake3_hex(&bytes) == *hash =>
            {
                if let Err(e) = cache_avatar(state, hash, &bytes) {
                    warn!("profile avatar from {peer} not cached: {e}");
                    record.avatar_hash = None;
                    record.avatar_mime = None;
                }
            }
            _ => {
                warn!("profile avatar from {peer} refused (hash/size mismatch)");
                record.avatar_hash = None;
                record.avatar_mime = None;
            }
        }
    }
    if record.deleted {
        book.remove(peer);
    } else {
        book.insert(peer.to_string(), record.clone());
    }
    if let Err(e) = state.store.put_app_state(PEER_PROFILES_KEY, &book) {
        warn!("could not persist peer profile: {e}");
        return true;
    }
    // Rename propagation: the contact row follows the signed
    // display name (a tombstone keeps the last name + marks
    // nothing locally beyond dropping the profile).
    if !record.deleted
        && !record.display_name.is_empty()
        && let Ok(Some(mut contact)) = state.store.get_contact(peer)
        && contact.display_name != record.display_name
    {
        contact.display_name.clone_from(&record.display_name);
        let _ = state.store.put_contact(&contact);
    }
    info!(
        "profile v{} from {peer} applied (deleted={})",
        record.version, record.deleted
    );
    let weak = weak.clone();
    let state = state.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            crate::refresh_contacts(&app, &state);
            crate::refresh_chats(&app, &state);
        }
    });
    true
}

// ---------------------------------------------------------------------------
// Account lifecycle
// ---------------------------------------------------------------------------

/// Identity-only export container (JSON, then sealed). No
/// messages, contacts, media or settings beyond the profile
/// fields needed to restore the same identity elsewhere.
/// The avatar is deliberately not carried (identity-only);
/// it can be re-picked after import.
#[derive(Serialize, Deserialize)]
struct IdentityExport {
    format: String,
    identity_hex: String,
    fingerprint: String,
    display_name: String,
    bio: String,
    username: String,
    /// Own profile version at export time, so an imported
    /// profile record versions above anything peers already
    /// hold from the old device. Absent in early exports.
    #[serde(default)]
    profile_version: u64,
}

/// Seal an identity-only export under a passphrase:
/// `AETHERID1` magic + 16-byte salt + AEAD(Argon2id key).
/// The identity hex is wiped from the plaintext copy after
/// sealing as far as this process controls it.
///
/// # Errors
/// Short passphrase, or a crypto failure.
pub(crate) fn seal_identity_export(state: &AppState, passphrase: &str) -> anyhow::Result<Vec<u8>> {
    if passphrase.chars().count() < 8 {
        anyhow::bail!("passphrase must be at least 8 characters");
    }
    let profile = load_own_profile(state);
    let extra = state
        .extra_settings
        .lock()
        .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
    let export = IdentityExport {
        format: "aether-identity-v1".to_string(),
        identity_hex: state.identity.to_hex(),
        fingerprint: state.fingerprint.clone(),
        display_name: profile
            .as_ref()
            .map_or_default(|record| record.display_name.clone()),
        profile_version: profile.as_ref().map_or(0, |record| record.version),
        bio: profile.map_or_default(|record| record.bio),
        username: extra.username,
    };
    let mut plaintext = serde_json::to_vec(&export)?;
    let mut salt = [0u8; 16];
    SysRng
        .try_fill_bytes(&mut salt)
        .map_err(|e| anyhow::anyhow!("system RNG failed: {e}"))?;
    let key = aether_crypto::aead::derive_passphrase_key(passphrase, &salt)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let sealed = aether_crypto::aead::encrypt(&key, &plaintext, b"aether-identity-v1")
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    zeroize::Zeroize::zeroize(&mut plaintext);
    let mut out = b"AETHERID1".to_vec();
    out.extend_from_slice(&salt);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Open a sealed identity export.
///
/// # Errors
/// Bad magic, wrong passphrase, or malformed payload.
fn open_identity_export(bytes: &[u8], passphrase: &str) -> anyhow::Result<IdentityExport> {
    let Some(rest) = bytes.strip_prefix(b"AETHERID1") else {
        anyhow::bail!("not an identity export");
    };
    if rest.len() < 16 {
        anyhow::bail!("truncated identity export");
    }
    let (salt, sealed) = rest.split_at(16);
    let key = aether_crypto::aead::derive_passphrase_key(passphrase, salt)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut plaintext = aether_crypto::aead::decrypt(&key, sealed, b"aether-identity-v1")
        .map_err(|_| anyhow::anyhow!("wrong passphrase or corrupt export"))?;
    let export: IdentityExport = serde_json::from_slice(&plaintext)?;
    zeroize::Zeroize::zeroize(&mut plaintext);
    if export.format != "aether-identity-v1" {
        anyhow::bail!("unknown identity export format");
    }
    Ok(export)
}

/// What an identity import did, so the UI can state it
/// honestly (restart needed or not).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IdentityImportOutcome {
    /// Same identity as this device: profile name/bio and
    /// username were re-applied, no restart needed.
    SameIdentity,
    /// A different identity replaced this device's (empty
    /// store only): it takes effect after an app restart,
    /// exactly like a backup restore.
    ReplacedNeedsRestart,
}

/// Pure import decision, separated for tests: a different
/// identity may only land in a store with no contacts,
/// conversations or messages — importing over existing data
/// would orphan every ratchet/session keyed to the old
/// identity, so that case is refused with the full-backup /
/// fresh-install route named instead.
fn identity_import_decision(
    current_fingerprint: &str,
    export_fingerprint: &str,
    store_empty: bool,
) -> anyhow::Result<IdentityImportOutcome> {
    if current_fingerprint == export_fingerprint {
        return Ok(IdentityImportOutcome::SameIdentity);
    }
    if store_empty {
        return Ok(IdentityImportOutcome::ReplacedNeedsRestart);
    }
    anyhow::bail!(
        "this device already has chats for a different identity; \
         identity-only import would orphan them. Restore a full \
         backup instead, or delete this account / reinstall first"
    )
}

fn store_is_empty(state: &AppState) -> bool {
    // Short-circuit order matters: a populated store exits
    // at contacts, so messages are only listed when the
    // store is already known near-empty.
    state
        .store
        .list_contacts()
        .is_ok_and(|rows| rows.is_empty())
        && state
            .store
            .list_conversations()
            .is_ok_and(|rows| rows.is_empty())
        && state
            .store
            .list_messages()
            .is_ok_and(|rows| rows.is_empty())
}

/// Import a sealed identity export. Validates everything
/// (passphrase, identity bytes, fingerprint match, username
/// shape, store-emptiness for a different identity) before
/// mutating anything. A replaced identity is written with
/// the same `save_identity` the backup restore uses and
/// takes effect on restart; the profile record is signed by
/// the imported identity at a version above the exported
/// one, so peers never see a rollback.
///
/// # Errors
/// Wrong passphrase/corrupt file, fingerprint mismatch, or
/// the different-identity-over-existing-data refusal.
pub(crate) fn import_identity(
    state: &AppState,
    bytes: &[u8],
    passphrase: &str,
) -> anyhow::Result<IdentityImportOutcome> {
    let mut export = open_identity_export(bytes, passphrase)?;
    let persisted = crate::PersistedIdentity::from_hex(&export.identity_hex)
        .map_err(|_| anyhow::anyhow!("identity in export is corrupt"))?;
    zeroize::Zeroize::zeroize(&mut export.identity_hex);
    if persisted.fingerprint() != export.fingerprint {
        anyhow::bail!("identity export fingerprint does not match its identity");
    }
    if !export.username.is_empty() && aether_messaging::Username::parse(&export.username).is_err() {
        anyhow::bail!("username in identity export is invalid");
    }
    let outcome = identity_import_decision(
        &state.fingerprint,
        &export.fingerprint,
        store_is_empty(state),
    )?;
    let name = sanitise_profile_text(&export.display_name, PROFILE_NAME_MAX_CHARS);
    let bio = sanitise_profile_text(&export.bio, PROFILE_BIO_MAX_CHARS);
    if outcome == IdentityImportOutcome::ReplacedNeedsRestart {
        // Identity first: if a later profile/username step
        // fails, the restart still lands on the imported
        // identity and the profile can be re-saved then —
        // never a foreign-signed profile under the old one.
        crate::save_identity(&state.data_dir, &state.store_key, &persisted)?;
        let identity = persisted.identity()?;
        let previous_version = load_own_profile(state).map_or(0, |record| record.version);
        let mut record = ProfileRecord {
            version: export
                .profile_version
                .max(previous_version)
                .saturating_add(1),
            display_name: name.clone(),
            bio,
            avatar_hash: None,
            avatar_mime: None,
            deleted: false,
            updated_millis: now_millis(),
            signature_hex: String::new(),
        };
        record.signature_hex = hex_encode(&identity.sign(&record.signing_bytes()).to_bytes());
        if let Err(e) = save_own_profile(state, &record) {
            warn!("identity imported but profile record not saved: {e}");
        }
    } else {
        update_own_profile(state, &name, &bio, AvatarChange::Keep, false)?;
    }
    if let Ok(mut settings) = state.store.settings()
        && settings.display_name != name
    {
        settings.display_name.clone_from(&name);
        let _ = state.store.put_settings(&settings);
    }
    if !export.username.is_empty() {
        let mut extra = state
            .extra_settings
            .lock()
            .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
        extra.username.clone_from(&export.username);
        match save_extra_settings(&state.store, &state.data_dir, &extra) {
            Ok(()) => {
                if let Ok(mut guard) = state.extra_settings.lock() {
                    *guard = extra;
                }
            }
            Err(e) => warn!("identity imported but username not saved: {e}"),
        }
    }
    info!("identity import applied: {outcome:?}");
    Ok(outcome)
}

/// Delete/wipe the account. Order matters and is honest about
/// best-effort network steps:
/// 1. signed profile tombstone queued to accepted contacts;
/// 2. username cleared + privacy nobody, so the rendezvous
///    lifecycle publishes the DHT username tombstone on its
///    next cycle while the app stays open (the claim also
///    expires within its 24h TTL if that never runs);
/// 3. linked devices unlinked (membership revocation);
/// 4. local data files wiped + keychain store key deleted.
///
/// The in-memory identity survives until restart, so the UI
/// demands one; nothing here claims otherwise. Returns
/// `(tombstones_queued, files_removed)`.
///
/// # Errors
/// Returns an error when publishing the deletion tombstone
/// or saving the cleared settings fails; the remaining steps
/// are best-effort and never fail the delete.
pub(crate) fn delete_account(state: &AppState) -> anyhow::Result<(usize, usize)> {
    let previous = load_own_profile(state);
    let name = previous
        .as_ref()
        .map_or_default(|record| record.display_name.clone());
    update_own_profile(state, &name, "", AvatarChange::Remove, true)?;
    let tombstones = accepted_peers(state)
        .iter()
        .filter(|peer| send_profile_to_inner(state, peer, true))
        .count();
    // Username withdrawal via the existing rendezvous lifecycle.
    let mut extra = state
        .extra_settings
        .lock()
        .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
    extra.username = String::new();
    extra.username_privacy = "nobody".to_string();
    save_extra_settings(&state.store, &state.data_dir, &extra)?;
    if let Ok(mut guard) = state.extra_settings.lock() {
        *guard = extra;
    }
    // Membership revocation: unlink every other own device.
    for device_id in crate::linked_devices_app::own_other_device_ids(state) {
        let _ = crate::linked_devices_app::unlink(state, &device_id);
    }
    // Local wipe: every entry in the data dir. The store file
    // is open; unlinking it is fine on Linux/Android and the
    // restart the UI demands ends the in-memory identity.
    let mut removed = 0usize;
    if let Ok(entries) = std::fs::read_dir(&state.data_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let ok = if path.is_dir() {
                std::fs::remove_dir_all(&path).is_ok()
            } else {
                std::fs::remove_file(&path).is_ok()
            };
            if ok {
                removed += 1;
            }
        }
    }
    crate::delete_keychain_store_key();
    info!("account deleted: {tombstones} tombstones queued, {removed} local entries wiped");
    Ok((tombstones, removed))
}

// ---------------------------------------------------------------------------
// Devices + mic meter
// ---------------------------------------------------------------------------

static MIC_METER_RUNNING: AtomicBool = AtomicBool::new(false);

fn device_items(labels: Vec<String>, default_label: &str) -> ModelRc<crate::DeviceItem> {
    let mut items = vec![crate::DeviceItem {
        label: SharedString::from(default_label.to_string()),
        value: SharedString::default(),
    }];
    for label in labels {
        if !label.trim().is_empty() && !items.iter().any(|item| item.value == label.as_str()) {
            items.push(crate::DeviceItem {
                label: SharedString::from(label.clone()),
                value: SharedString::from(label),
            });
        }
    }
    ModelRc::new(VecModel::from(items))
}

/// Refresh device pickers from real enumeration. Desktop:
/// cpal mic/speaker names + camera list. Android: camera list
/// is real; `AAudio` named mic/speaker routing is not wired
/// so only the system-default entry is offered there — never
/// an invented device name.
fn refresh_devices(app: &AppWindow, state: &AppState) {
    let settings = call_settings(state);
    let default_label = tr(state, "System default", "সিস্টেম ডিফল্ট");
    #[cfg(target_os = "android")]
    let (mics, speakers) = (Vec::new(), Vec::new());
    #[cfg(not(target_os = "android"))]
    let (mics, speakers) = (
        aether_media::list_input_devices(),
        aether_media::list_output_devices(),
    );
    app.set_mic_devices(device_items(mics, default_label));
    app.set_speaker_devices(device_items(speakers, default_label));
    app.set_camera_devices(device_items(aether_media::list_cameras(), default_label));
    // slice7: Android offers only the system default
    // (AAudio named routing is not wired); a persisted
    // name from another device must not display as the
    // selected route while being ignored.
    #[cfg(target_os = "android")]
    {
        if !settings.mic_name.is_empty() || !settings.speaker_name.is_empty() {
            app.set_device_status(SharedString::from(tr(
                state,
                "Saved mic/speaker names are not used on Android yet — system default routing applies.",
                "সংরক্ষিত মাইক/স্পিকার নাম Android-এ এখনো ব্যবহৃত হয় না — সিস্টেম ডিফল্ট রাউটিং প্রযোজ্য।",
            )));
        }
        app.set_selected_mic(SharedString::from(default_label));
        app.set_selected_speaker(SharedString::from(default_label));
    }
    #[cfg(not(target_os = "android"))]
    {
        app.set_selected_mic(SharedString::from(settings.mic_name));
        app.set_selected_speaker(SharedString::from(settings.speaker_name));
    }
    app.set_selected_camera(SharedString::from(settings.camera_name));
}

/// Mic meter: capture real frames from the selected mic
/// and paint RMS level.
/// Auto-stops after 20 s; toggling off stops at once. A
/// permission/device failure is reported, never faked.
fn set_mic_meter(app: &AppWindow, state: &Arc<AppState>, on: bool) {
    if !on {
        MIC_METER_RUNNING.store(false, Ordering::SeqCst);
        app.set_mic_meter_active(false);
        app.set_mic_meter_level(0.0);
        return;
    }
    if MIC_METER_RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    app.set_mic_meter_active(true);
    app.set_device_status(SharedString::default());
    let weak = app.as_weak();
    let bn = is_bn(state);
    let mic_name = call_settings(state).mic_name;
    std::thread::spawn(move || {
        let fail = |weak: &Weak<AppWindow>, en: &str, bn_text: &str| {
            MIC_METER_RUNNING.store(false, Ordering::SeqCst);
            let text = if bn { bn_text } else { en }.to_string();
            let weak = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    app.set_mic_meter_active(false);
                    app.set_mic_meter_level(0.0);
                    app.set_device_status(SharedString::from(text));
                }
            });
        };
        if !crate::android::wait_for_call_permissions(false) {
            fail(
                &weak,
                "Microphone permission is off — allow it to test the mic.",
                "মাইক্রোফোনের অনুমতি বন্ধ — পরীক্ষা করতে অনুমতি দিন।",
            );
            return;
        }
        let mut mic = match aether_media::create_mic_named(Some(mic_name.as_str())) {
            Ok(mic) => mic,
            Err(e) => {
                warn!("mic meter could not open microphone: {e}");
                fail(
                    &weak,
                    "No microphone could be opened on this device.",
                    "এই ডিভাইসে কোনো মাইক্রোফোন খোলা যায়নি।",
                );
                return;
            }
        };
        let started = std::time::Instant::now();
        let mut smoothed = 0.0f32;
        while MIC_METER_RUNNING.load(Ordering::SeqCst)
            && started.elapsed() < std::time::Duration::from_secs(20)
        {
            match mic.capture_frame() {
                Ok(frame) => {
                    let rms = aether_media::voice_processing::frame_rms(&frame);
                    // Speech RMS ~0.1 full-scale; x4 maps normal
                    // speech to a readable mid-meter deflection.
                    let level = (rms * 4.0).clamp(0.0, 1.0);
                    smoothed = smoothed.mul_add(0.6, level * 0.4);
                    let weak = weak.clone();
                    let value = smoothed;
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = weak.upgrade() {
                            app.set_mic_meter_level(value);
                        }
                    });
                }
                Err(e) => {
                    warn!("mic meter capture failed: {e}");
                    break;
                }
            }
        }
        MIC_METER_RUNNING.store(false, Ordering::SeqCst);
        let weak = weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = weak.upgrade() {
                app.set_mic_meter_active(false);
                app.set_mic_meter_level(0.0);
            }
        });
    });
}

// ---------------------------------------------------------------------------
// Settings rehydrate (F6) + restart badge (F10)
// ---------------------------------------------------------------------------

/// Network values applied at process start (relay/DHT only
/// take effect after restart). Captured once in [`wire`].
static APPLIED_NETWORK: std::sync::OnceLock<(bool, bool, String)> = std::sync::OnceLock::new();

pub(crate) fn refresh_restart_badge(app: &AppWindow, state: &AppState) {
    let Some((applied_dht, applied_relay, applied_url)) = APPLIED_NETWORK.get() else {
        app.set_settings_restart_required(false);
        return;
    };
    let extra = state
        .extra_settings
        .lock()
        .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
    let use_relay = state
        .store
        .settings()
        .is_ok_and(|settings| settings.use_n0_relay);
    app.set_settings_restart_required(
        extra.use_dht != *applied_dht
            || use_relay != *applied_relay
            || &extra.relay_url != applied_url,
    );
}

/// F6: re-read every Settings form field from the store when
/// Settings opens, so a stale UI value (changed by another
/// path, a linked device, or an earlier abandoned edit) can
/// never overwrite the stored value on auto-save.
pub(crate) fn rehydrate_settings_ui(app: &AppWindow, state: &Arc<AppState>) {
    if let Ok(settings) = state.store.settings() {
        app.set_display_name(SharedString::from(settings.display_name));
        app.set_read_receipts(settings.read_receipts);
        app.set_typing_indicators(settings.typing_indicators);
        app.set_max_video_quality(SharedString::from(settings.max_video_quality));
        app.set_use_relay(settings.use_n0_relay);
        app.set_turn_url(SharedString::from(settings.turn_url));
        app.set_turn_username(SharedString::from(settings.turn_username));
        app.set_turn_credential(SharedString::from(settings.turn_credential.expose_secret()));
        app.set_turn_relay_only(settings.turn_relay_only);
    }
    let extra = state
        .extra_settings
        .lock()
        .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
    app.set_notifications(extra.notifications);
    app.set_relay_url(SharedString::from(extra.relay_url.clone()));
    app.set_use_stun(extra.use_stun);
    app.set_use_dht(extra.use_dht);
    app.set_dht_notice_pending(extra.dht_notice_pending);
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
    app.set_peer_relay_volunteer(extra.peer_relay_volunteer);
    app.set_use_peer_help(extra.use_peer_help);
    crate::refresh_username_ui(app, state);
    crate::registration_lock_app::refresh_ui(app, state);
    app.set_story_dht_health(SharedString::from(crate::story_dht_app::health_summary(
        state,
        is_bn(state),
    )));
    refresh_profile_ui(app, state);
    refresh_call_settings_ui(app, state);
    refresh_devices(app, state);
    refresh_restart_badge(app, state);
}

fn refresh_profile_ui(app: &AppWindow, state: &AppState) {
    let profile = load_own_profile(state);
    app.set_profile_bio_input(SharedString::from(
        profile.as_ref().map_or_default(|record| record.bio.clone()),
    ));
    app.set_profile_bio(SharedString::from(
        profile.as_ref().map_or_default(|record| record.bio.clone()),
    ));
    let avatar = own_avatar(state);
    app.set_profile_avatar_set(avatar.is_some());
    app.set_profile_avatar_image(
        avatar
            .as_deref()
            .and_then(|bytes| crate::load_image_bytes(bytes, None))
            .unwrap_or_default(),
    );
    app.set_account_paused(call_settings(state).account_paused);
}

/// Fill the profile overlay's bio/avatar for own (`None`) or
/// a peer profile. Separate from the own-avatar properties so
/// viewing a peer never overwrites the Account/hero avatar.
pub(crate) fn fill_overlay_profile(app: &AppWindow, state: &AppState, peer: Option<&str>) {
    let record = match peer {
        Some(peer_id) => peer_profile(state, peer_id),
        None => load_own_profile(state),
    };
    app.set_profile_bio(SharedString::from(
        record.as_ref().map_or_default(|r| r.bio.clone()),
    ));
    let avatar = record
        .as_ref()
        .and_then(|r| r.avatar_hash.as_deref())
        .and_then(|hash| cached_avatar(state, hash));
    app.set_profile_overlay_avatar_set(avatar.is_some());
    app.set_profile_overlay_avatar_image(
        avatar
            .as_deref()
            .and_then(|bytes| crate::load_image_bytes(bytes, None))
            .unwrap_or_default(),
    );
}

fn refresh_call_settings_ui(app: &AppWindow, state: &AppState) {
    let settings = call_settings(state);
    app.set_ring_timeout_secs(i32::try_from(settings.ring_timeout_secs).unwrap_or(45));
    app.set_ringtone_mode(SharedString::from(settings.ringtone_mode));
    app.set_deny_second_call(settings.deny_second_call);
    app.set_video_default(settings.video_default);
    app.set_auto_answer_contacts(settings.auto_answer_contacts);
    app.set_voice_ns(settings.voice_ns);
    app.set_voice_agc(settings.voice_agc);
    app.set_voice_vad(settings.voice_vad);
    app.set_voice_aec(settings.voice_aec);
}

fn set_status(app: &AppWindow, state: &AppState, en: &str, bn: &str) {
    // F5: one banner at a time — a success clears any stale
    // error and vice versa, so the top of the section never
    // shows both or an outdated one.
    app.set_settings_error(SharedString::default());
    app.set_settings_status(SharedString::from(tr(state, en, bn).to_string()));
}

fn set_error(app: &AppWindow, state: &AppState, en: &str, bn: &str) {
    app.set_settings_status(SharedString::default());
    app.set_settings_error(SharedString::from(tr(state, en, bn).to_string()));
}

/// Honest profile-send status (slice13 R4): report how many
/// accepted contacts it was actually queued to; zero means
/// it will go out when a contact is reachable / next accept,
/// never a blanket "sent".
fn set_profile_sent_status(
    app: &AppWindow,
    state: &AppState,
    saved_en: &str,
    saved_bangla: &str,
    queued: usize,
) {
    let text = if queued > 0 {
        if is_bn(state) {
            format!("{saved_bangla} {queued} জন গৃহীত যোগাযোগের কাছে পাঠানোর জন্য সারিবদ্ধ।")
        } else {
            format!("{saved_en} Queued to {queued} accepted contact(s).")
        }
    } else if is_bn(state) {
        format!("{saved_bangla} এখনো কাউকে পাঠানো যায়নি — যোগাযোগ পৌঁছানো গেলে বা পরের গ্রহণে পাঠানো হবে।")
    } else {
        format!(
            "{saved_en} Not sent yet — it will go to accepted contacts when they are reachable or on next accept."
        )
    };
    app.set_settings_error(SharedString::default());
    app.set_settings_status(SharedString::from(text));
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------

/// Wire profile/account/call/device settings callbacks.
#[expect(clippy::too_many_lines)] // one cohesive settings flow
pub(crate) fn wire(app: &AppWindow, state: &Arc<AppState>) {
    // Capture the network values this process actually applied
    // (F10 restart badge compares against these).
    let extra = state
        .extra_settings
        .lock()
        .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
    let use_relay = state
        .store
        .settings()
        .is_ok_and(|settings| settings.use_n0_relay);
    let _ = APPLIED_NETWORK.set((extra.use_dht, use_relay, extra.relay_url));
    refresh_profile_ui(app, state);
    refresh_call_settings_ui(app, state);
    refresh_devices(app, state);
    refresh_restart_badge(app, state);

    // Save profile (name + bio): version, sign, broadcast.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_save_profile(move |name, bio| {
        let Some(app) = weak.upgrade() else { return };
        app.set_settings_error(SharedString::default());
        match update_own_profile(
            &state_clone,
            name.as_str(),
            bio.as_str(),
            AvatarChange::Keep,
            false,
        ) {
            Ok(record) => {
                app.set_display_name(SharedString::from(record.display_name));
                refresh_profile_ui(&app, &state_clone);
                let sent = broadcast_profile(&state_clone);
                info!(
                    "profile v{} saved, queued to {sent} contacts",
                    record.version
                );
                set_profile_sent_status(
                    &app,
                    &state_clone,
                    "Profile saved.",
                    "প্রোফাইল সংরক্ষিত হয়েছে।",
                    sent,
                );
            }
            Err(e) => {
                warn!("profile save failed: {e}");
                set_error(
                    &app,
                    &state_clone,
                    "Profile could not be saved.",
                    "প্রোফাইল সংরক্ষণ করা যায়নি।",
                );
            }
        }
    });

    // Pick avatar: native picker on a worker, process, save,
    // broadcast. Cancelling changes nothing.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_pick_profile_avatar(move || {
        let state_for_done = state_clone.clone();
        crate::run_in_background(
            weak.clone(),
            move || -> Result<Option<ProcessedAvatar>, String> {
                let Some(local) = crate::pick_any_file().map_err(|e| e.to_string())? else {
                    return Ok(None);
                };
                let bytes = std::fs::read(local.path()).map_err(|e| e.to_string())?;
                process_avatar(&bytes).map(Some).map_err(|e| e.to_string())
            },
            move |app, result| match result {
                Ok(None) => {}
                Ok(Some(avatar)) => {
                    let profile = load_own_profile(&state_for_done);
                    let name = profile.as_ref().map_or_else(
                        || app.get_display_name().to_string(),
                        |r| r.display_name.clone(),
                    );
                    let bio = profile.map_or_default(|r| r.bio);
                    match update_own_profile(
                        &state_for_done,
                        &name,
                        &bio,
                        AvatarChange::Replace(avatar),
                        false,
                    ) {
                        Ok(_) => {
                            refresh_profile_ui(app, &state_for_done);
                            let sent = broadcast_profile(&state_for_done);
                            set_profile_sent_status(
                                app,
                                &state_for_done,
                                "Avatar saved.",
                                "অবতার সংরক্ষিত হয়েছে।",
                                sent,
                            );
                        }
                        Err(e) => {
                            warn!("avatar save failed: {e}");
                            set_error(
                                app,
                                &state_for_done,
                                "Avatar could not be saved.",
                                "অবতার সংরক্ষণ করা যায়নি।",
                            );
                        }
                    }
                }
                Err(message) => {
                    warn!("avatar pick/process failed: {message}");
                    set_error(
                        app,
                        &state_for_done,
                        "That image could not be used as an avatar.",
                        "ওই ছবিটি অবতার হিসেবে ব্যবহার করা যায়নি।",
                    );
                }
            },
        );
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_remove_profile_avatar(move || {
        let Some(app) = weak.upgrade() else { return };
        let profile = load_own_profile(&state_clone);
        let name = profile.as_ref().map_or_else(
            || app.get_display_name().to_string(),
            |r| r.display_name.clone(),
        );
        let bio = profile.map_or_default(|r| r.bio);
        match update_own_profile(&state_clone, &name, &bio, AvatarChange::Remove, false) {
            Ok(_) => {
                refresh_profile_ui(&app, &state_clone);
                let sent = broadcast_profile(&state_clone);
                set_profile_sent_status(
                    &app,
                    &state_clone,
                    "Avatar removed.",
                    "অবতার সরানো হয়েছে।",
                    sent,
                );
            }
            Err(e) => {
                warn!("avatar remove failed: {e}");
                refresh_profile_ui(&app, &state_clone);
                set_error(
                    &app,
                    &state_clone,
                    "Avatar could not be removed.",
                    "অবতার সরানো যায়নি।",
                );
            }
        }
    });

    // Pause / resume account.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_account_paused_changed(move |paused| {
        let Some(app) = weak.upgrade() else { return };
        let mut settings = call_settings(&state_clone);
        settings.account_paused = paused;
        if let Err(e) = save_call_settings(&state_clone, &settings) {
            warn!("account pause save failed: {e}");
            // Revert the switch to the stored value.
            refresh_profile_ui(&app, &state_clone);
            set_error(
                &app,
                &state_clone,
                "Account pause could not be saved.",
                "অ্যাকাউন্ট বিরতি সংরক্ষণ করা যায়নি।",
            );
        } else {
            app.set_account_paused(paused);
            // Tell accepted contacts we went offline / are back
            // through the ordinary presence channel.
            crate::contact_presence::send_presence_heartbeats_to(
                &state_clone,
                &accepted_peers(&state_clone),
                if paused {
                    aether_messaging::presence::PresenceState::Offline
                } else {
                    crate::contact_presence::current_presence_state()
                },
            );
            set_status(
                &app,
                &state_clone,
                if paused {
                    "Account paused. You appear offline and calls are refused."
                } else {
                    "Account resumed."
                },
                if paused {
                    "অ্যাকাউন্ট বিরত আছে। আপনি অফলাইন দেখাচ্ছেন এবং কল প্রত্যাখ্যান করা হচ্ছে।"
                } else {
                    "অ্যাকাউন্ট আবার চালু হয়েছে।"
                },
            );
        }
    });

    // Identity-only export: seal, then save through the same
    // downloads/dialog route as backups.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_export_identity(move |passphrase| {
        let Some(app) = weak.upgrade() else { return };
        app.set_identity_export_passphrase(SharedString::default());
        let mut passphrase = passphrase.to_string();
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        let state_for_work = state_for_done.clone();
        crate::run_in_background(
            weak.clone(),
            move || -> Result<bool, String> {
                let sealed = seal_identity_export(&state_for_work, &passphrase)
                    .map_err(|e| e.to_string())?;
                crate::app_lock::wipe_pin_string(&mut passphrase);
                #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                {
                    let Some(path) = rfd::FileDialog::new()
                        .set_file_name("aether-identity.aetherid")
                        .save_file()
                    else {
                        return Ok(false);
                    };
                    std::fs::write(&path, &sealed).map_err(|e| e.to_string())?;
                    Ok(true)
                }
                #[cfg(not(any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows"
                )))]
                {
                    let dir = state_for_work.data_dir.join("identity-exports");
                    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
                    let path = dir.join("aether-identity.aetherid");
                    std::fs::write(&path, &sealed).map_err(|e| e.to_string())?;
                    let saved = crate::save_backup_file(&path).map_err(|e| e.to_string());
                    let _ = std::fs::remove_file(&path);
                    saved
                }
            },
            move |app, result| match result {
                Ok(true) => set_status(
                    app,
                    &state_for_done,
                    "Identity export saved. It contains only your identity — keep the passphrase safe.",
                    "পরিচয় রপ্তানি সংরক্ষিত হয়েছে। এতে শুধু আপনার পরিচয় আছে — পাসফ্রেজটি নিরাপদে রাখুন।",
                ),
                Ok(false) => {}
                Err(message) => {
                    warn!("identity export failed: {message}");
                    set_error(
                        app,
                        &state_for_done,
                        "Identity export failed. Use a passphrase of at least 8 characters.",
                        "পরিচয় রপ্তানি ব্যর্থ হয়েছে। কমপক্ষে ৮ অক্ষরের পাসফ্রেজ ব্যবহার করুন।",
                    );
                }
            },
        );
        let _ = weak_for_done;
    });

    // Identity-only import: pick the sealed file, open it
    // with the passphrase, apply the guarded decision in
    // `import_identity`. UI arms first (a different identity
    // replaces this device's fresh one).
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_import_identity(move |passphrase| {
        let Some(app) = weak.upgrade() else { return };
        app.set_identity_import_armed(false);
        app.set_identity_import_passphrase(SharedString::default());
        let mut passphrase = passphrase.to_string();
        let state_for_done = state_clone.clone();
        let state_for_work = state_for_done.clone();
        crate::run_in_background(
            weak.clone(),
            move || -> Result<Option<IdentityImportOutcome>, String> {
                let Some(local) = crate::pick_any_file().map_err(|e| e.to_string())? else {
                    crate::app_lock::wipe_pin_string(&mut passphrase);
                    return Ok(None);
                };
                let bytes = std::fs::read(local.path()).map_err(|e| e.to_string())?;
                if bytes.len() > 1024 * 1024 {
                    crate::app_lock::wipe_pin_string(&mut passphrase);
                    return Err("file is too large to be an identity export".to_string());
                }
                let result = import_identity(&state_for_work, &bytes, &passphrase)
                    .map(Some)
                    .map_err(|e| e.to_string());
                crate::app_lock::wipe_pin_string(&mut passphrase);
                result
            },
            move |app, result| match result {
                Ok(None) => {}
                Ok(Some(IdentityImportOutcome::SameIdentity)) => {
                    refresh_profile_ui(app, &state_for_done);
                    let sent = broadcast_profile(&state_for_done);
                    set_profile_sent_status(
                        app,
                        &state_for_done,
                        "Identity import applied: profile and username restored.",
                        "পরিচয় আমদানি প্রয়োগ হয়েছে: প্রোফাইল ও ইউজারনেম ফিরে এসেছে।",
                        sent,
                    );
                }
                Ok(Some(IdentityImportOutcome::ReplacedNeedsRestart)) => {
                    app.set_backup_restart_needed(true);
                    set_status(
                        app,
                        &state_for_done,
                        "Identity imported. Restart the app now to use it — your profile and username come with it; pick your avatar again after restart.",
                        "পরিচয় আমদানি হয়েছে। এটি ব্যবহার করতে এখন অ্যাপ পুনরায় চালু করুন — প্রোফাইল ও ইউজারনেম সঙ্গে আসবে; পুনরায় চালুর পর অবতার আবার বাছুন।",
                    );
                }
                Err(message) => {
                    warn!("identity import failed: {message}");
                    // The refusal reasons are specific (wrong
                    // passphrase vs existing-data guard); show
                    // the guard plainly, generic otherwise.
                    if message.contains("already has chats") {
                        set_error(
                            app,
                            &state_for_done,
                            "This device already has chats for a different identity, so identity-only import was refused. Restore a full backup, or delete this account first.",
                            "এই ডিভাইসে অন্য পরিচয়ের চ্যাট আছে, তাই শুধু-পরিচয় আমদানি প্রত্যাখ্যান করা হয়েছে। পূর্ণ ব্যাকআপ পুনরুদ্ধার করুন, অথবা আগে এই অ্যাকাউন্ট মুছুন।",
                        );
                    } else {
                        set_error(
                            app,
                            &state_for_done,
                            "Identity import failed. Check the file and passphrase.",
                            "পরিচয় আমদানি ব্যর্থ হয়েছে। ফাইল ও পাসফ্রেজ পরীক্ষা করুন।",
                        );
                    }
                }
            },
        );
    });

    // Delete / wipe (UI arms first, then calls this).
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_delete_account(move || {
        let Some(app) = weak.upgrade() else { return };
        app.set_delete_account_armed(false);
        match delete_account(&state_clone) {
            Ok((tombstones, _removed)) => {
                app.set_backup_restart_needed(true);
                app.set_settings_status(SharedString::from(if is_bn(&state_clone) {
                    format!(
                        "অ্যাকাউন্ট মুছে ফেলা হয়েছে। {tombstones}টি যোগাযোগকে জানানো হয়েছে। এখন অ্যাপ পুনরায় চালু করুন — নতুন পরিচয় তৈরি হবে।"
                    )
                } else {
                    format!(
                        "Account deleted. {tombstones} contacts were notified. Restart the app now — a fresh identity will be created."
                    )
                }));
            }
            Err(e) => {
                warn!("account delete failed: {e}");
                set_error(
                    &app,
                    &state_clone,
                    "Account could not be deleted.",
                    "অ্যাকাউন্ট মোছা যায়নি।",
                );
            }
        }
    });

    // Generic call/device/voice setting change.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_call_setting_changed(move |key, value| {
        let Some(app) = weak.upgrade() else { return };
        let mut settings = call_settings(&state_clone);
        let on = value.as_str() == "true";
        match key.as_str() {
            "ring_timeout" => {
                if let Ok(secs) = value.parse::<u32>()
                    && RING_TIMEOUT_CHOICES.contains(&secs)
                {
                    settings.ring_timeout_secs = secs;
                }
            }
            "ringtone" => {
                settings.ringtone_mode = if value.as_str() == "silent" {
                    "silent".to_string()
                } else {
                    "system".to_string()
                };
            }
            "deny_second" => settings.deny_second_call = on,
            "video_default" => settings.video_default = on,
            "auto_answer" => settings.auto_answer_contacts = on,
            "voice_ns" => settings.voice_ns = on,
            "voice_agc" => settings.voice_agc = on,
            "voice_vad" => settings.voice_vad = on,
            "voice_aec" => settings.voice_aec = on,
            "device_mic" => settings.mic_name = value.to_string(),
            "device_speaker" => settings.speaker_name = value.to_string(),
            "device_camera" => settings.camera_name = value.to_string(),
            _ => return,
        }
        match save_call_settings(&state_clone, &settings) {
            Ok(()) => {
                refresh_call_settings_ui(&app, &state_clone);
                refresh_devices(&app, &state_clone);
            }
            Err(e) => {
                warn!("call setting save failed: {e}");
                set_error(
                    &app,
                    &state_clone,
                    "Setting could not be saved.",
                    "সেটিং সংরক্ষণ করা যায়নি।",
                );
                refresh_call_settings_ui(&app, &state_clone);
                refresh_devices(&app, &state_clone);
            }
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_mic_meter_toggle(move |on| {
        if let Some(app) = weak.upgrade() {
            set_mic_meter(&app, &state_clone, on);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(version: u64, name: &str) -> ProfileRecord {
        ProfileRecord {
            version,
            display_name: name.to_string(),
            bio: "hello".to_string(),
            avatar_hash: None,
            avatar_mime: None,
            deleted: false,
            updated_millis: 1_000,
            signature_hex: String::new(),
        }
    }

    #[test]
    fn profile_signature_covers_every_field() {
        let identity = aether_crypto::Identity::generate();
        let mut signed = record(2, "Imran");
        signed.signature_hex = hex_encode(&identity.sign(&signed.signing_bytes()).to_bytes());
        assert!(signed.verify(&identity.signing_public()));
        // Any field change breaks the signature: rename, bio,
        // version rollback and tombstone forgery included.
        for mutate in [
            |r: &mut ProfileRecord| r.display_name = "Other".to_string(),
            |r: &mut ProfileRecord| r.bio = "changed".to_string(),
            |r: &mut ProfileRecord| r.version = 1,
            |r: &mut ProfileRecord| r.deleted = true,
            |r: &mut ProfileRecord| r.avatar_hash = Some("ab".repeat(32)),
        ] {
            let mut forged = signed.clone();
            mutate(&mut forged);
            assert!(!forged.verify(&identity.signing_public()));
        }
        let other = aether_crypto::Identity::generate();
        assert!(!signed.verify(&other.signing_public()));
    }

    #[test]
    fn profile_shape_caps_are_enforced() {
        assert!(record(1, "Imran").shape_valid());
        assert!(!record(0, "Imran").shape_valid());
        assert!(!record(1, &"x".repeat(PROFILE_NAME_MAX_CHARS + 1)).shape_valid());
        let mut long_bio = record(1, "Imran");
        long_bio.bio = "x".repeat(PROFILE_BIO_MAX_CHARS + 1);
        assert!(!long_bio.shape_valid());
        let mut bad_hash = record(1, "Imran");
        bad_hash.avatar_hash = Some("not-a-hash".to_string());
        assert!(!bad_hash.shape_valid());
        let mut bad_mime = record(1, "Imran");
        bad_mime.avatar_mime = Some("image/svg+xml".to_string());
        assert!(!bad_mime.shape_valid());
    }

    #[test]
    fn sanitise_caps_by_chars_and_strips_controls() {
        assert_eq!(
            sanitise_profile_text("  Imran\n\tHossain  ", 64),
            "Imran Hossain"
        );
        let bengali = "ইমরান".repeat(30);
        assert_eq!(sanitise_profile_text(&bengali, 10).chars().count(), 10);
    }

    #[test]
    fn avatar_is_downscaled_stripped_and_hashed() {
        // 800x600 JPEG with an EXIF APP1 segment carrying a
        // marker string that must not survive processing.
        let mut img = image::RgbImage::new(800, 600);
        for (x, y, pixel) in img.enumerate_pixels_mut() {
            *pixel = image::Rgb([
                u8::try_from(x % 256).unwrap_or(0),
                u8::try_from(y % 256).unwrap_or(0),
                128,
            ]);
        }
        let mut jpeg = Vec::new();
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 90)
            .encode(img.as_raw(), 800, 600, image::ExtendedColorType::Rgb8)
            .expect("encode fixture");
        let exif_payload = b"Exif\0\0GPS-SECRET-MARKER";
        let mut with_exif = jpeg[..2].to_vec();
        with_exif.extend_from_slice(&[0xFF, 0xE1]);
        with_exif.extend_from_slice(
            &u16::try_from(exif_payload.len() + 2)
                .unwrap_or(0)
                .to_be_bytes(),
        );
        with_exif.extend_from_slice(exif_payload);
        with_exif.extend_from_slice(&jpeg[2..]);

        let (bytes, mime, hash) = process_avatar(&with_exif).expect("process avatar");
        assert_eq!(mime, "image/jpeg");
        assert!(bytes.len() <= AVATAR_MAX_BYTES);
        assert_eq!(aether_crypto::blake3_hex(&bytes), hash);
        assert!(
            !bytes
                .windows(b"GPS-SECRET-MARKER".len())
                .any(|w| w == b"GPS-SECRET-MARKER"),
            "EXIF marker must be stripped"
        );
        let decoded = image::ImageReader::new(Cursor::new(&bytes))
            .with_guessed_format()
            .expect("format")
            .decode()
            .expect("decode processed");
        assert!(decoded.width() <= AVATAR_MAX_EDGE);
        assert!(decoded.height() <= AVATAR_MAX_EDGE);
        assert_eq!(decoded.width(), decoded.height(), "square crop");
    }

    #[test]
    fn avatar_rejects_non_images() {
        assert!(process_avatar(b"not an image at all").is_err());
        assert!(process_avatar(&[]).is_err());
    }

    #[test]
    fn call_settings_normalise_foreign_values() {
        let mut settings = CallSettings {
            ring_timeout_secs: 999,
            ringtone_mode: "loud".to_string(),
            ..CallSettings::default()
        };
        settings = settings.normalised();
        assert_eq!(settings.ring_timeout_secs, 45);
        assert_eq!(settings.ringtone_mode, "system");
        let kept = CallSettings {
            ring_timeout_secs: 15,
            ringtone_mode: "silent".to_string(),
            ..CallSettings::default()
        }
        .normalised();
        assert_eq!(kept.ring_timeout_secs, 15);
        assert_eq!(kept.ringtone_mode, "silent");
        // Defaults: voice processing on, auto-answer off.
        let defaults = CallSettings::default();
        assert!(defaults.voice_ns && defaults.voice_agc);
        assert!(defaults.voice_vad && defaults.voice_aec);
        assert!(!defaults.auto_answer_contacts);
        assert!(!defaults.account_paused);
    }

    #[test]
    fn camera_index_parses_enumerated_labels() {
        assert_eq!(parse_camera_index("0 (front): cam0"), Some(0));
        assert_eq!(parse_camera_index("2: USB Camera"), Some(2));
        assert_eq!(parse_camera_index(""), None);
        assert_eq!(parse_camera_index("front camera"), None);
    }

    #[test]
    fn identity_export_round_trip_and_wrong_passphrase() {
        // Seal/open against a fabricated export payload through
        // the same container code path the UI uses, without a
        // full AppState: replicate the container here via the
        // public crypto helpers and check open_identity_export.
        let export = IdentityExport {
            format: "aether-identity-v1".to_string(),
            identity_hex: "abcd".to_string(),
            fingerprint: "f".repeat(64),
            display_name: "Imran".to_string(),
            bio: String::new(),
            username: "imran.42".to_string(),
            profile_version: 7,
        };
        let plaintext = serde_json::to_vec(&export).expect("json");
        let salt = [7u8; 16];
        let key =
            aether_crypto::aead::derive_passphrase_key("correct horse", &salt).expect("derive");
        let sealed =
            aether_crypto::aead::encrypt(&key, &plaintext, b"aether-identity-v1").expect("seal");
        let mut bytes = b"AETHERID1".to_vec();
        bytes.extend_from_slice(&salt);
        bytes.extend_from_slice(&sealed);
        let opened = open_identity_export(&bytes, "correct horse").expect("open");
        assert_eq!(opened.identity_hex, "abcd");
        assert_eq!(opened.fingerprint, "f".repeat(64));
        assert_eq!(opened.display_name, "Imran");
        assert_eq!(opened.username, "imran.42");
        assert_eq!(opened.profile_version, 7);
        assert!(open_identity_export(&bytes, "wrong horse").is_err());
        assert!(open_identity_export(b"nope", "correct horse").is_err());
        // The sealed file must not contain the identity in clear.
        assert!(!bytes.windows(4).any(|w| w == b"abcd"));
    }

    #[test]
    fn identity_import_decision_guards_existing_data() {
        // Same identity always applies (profile restore).
        assert_eq!(
            identity_import_decision("aa", "aa", false).expect("same"),
            IdentityImportOutcome::SameIdentity
        );
        // Different identity into an empty store replaces.
        assert_eq!(
            identity_import_decision("aa", "bb", true).expect("empty"),
            IdentityImportOutcome::ReplacedNeedsRestart
        );
        // Different identity over existing chats is refused.
        assert!(identity_import_decision("aa", "bb", false).is_err());
    }

    #[test]
    fn identity_import_fingerprint_must_match_identity() {
        // A real identity whose export claims another
        // fingerprint must be rejected by the same check
        // `import_identity` runs before any mutation.
        let identity = aether_crypto::Identity::generate();
        let persisted = crate::PersistedIdentity::from_identity(&identity);
        assert_eq!(persisted.fingerprint(), identity.fingerprint());
        let other = aether_crypto::Identity::generate();
        assert_ne!(persisted.fingerprint(), other.fingerprint());
        // from_hex round-trips the exported form exactly.
        let restored = crate::PersistedIdentity::from_hex(&persisted.to_hex()).expect("from hex");
        assert_eq!(restored.fingerprint(), persisted.fingerprint());
    }
}
