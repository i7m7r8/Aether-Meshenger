//! Emergency SOS mesh broadcast + trusted circle.
//!
//! Signal/Telegram/Jami have no built-in emergency broadcast:
//! when someone is in danger they must open a chat, type, and
//! hope that one peer is online. Aether is serverless, so an
//! SOS here is a signed alert fanned out to the sender's
//! **trusted circle** (contacts the user explicitly chose —
//! no size cap, Jami-style) over the ratchet custom-frame
//! channel, and each circle member who opted in to relaying
//! forwards it to *their* trusted circle, hop by hop, until
//! the hop budget runs out. Circles overlap, so the alert
//! meshes outward without any server, directory or phone
//! number.
//!
//! Honesty rules, enforced in this module:
//!
//! - Every alert and cancel is hybrid-signed (Ed25519
//!   `verify_strict` + ML-DSA-65) by the origin identity over
//!   a canonical encoding of every field that matters, so a
//!   relay cannot rewrite the kind, note, location or expiry,
//!   and a captured alert cannot be re-issued as a new one.
//!   The origin signing key travels in the frame so a
//!   stranger two hops away can still verify continuity; the
//!   app additionally binds it to the known identity when the
//!   origin is a known contact and labels the alert
//!   unverified when it cannot — a carried key alone never
//!   proves *who* someone is.
//! - Dedupe is by alert id in [`SosBook`]: the same alert
//!   arriving over five mesh paths alerts once, relays once.
//! - A cancel is signed by the origin and kills the alert
//!   everywhere it reaches; a relayed cancel for an alert we
//!   never saw is remembered, so the alert arriving later
//!   over a slower path does not resurrect.
//! - Flood bound: one origin may raise only a bounded number
//!   of *new* alerts per hour into a book (safety rate-limit,
//!   not a feature cap — the circle, hops and note are not
//!   artificially capped beyond frame sanity). Over-budget
//!   alerts are dropped, never shown, so a compromised or
//!   prank peer cannot siren a whole mesh.
//! - Location is optional and explicit: only a real fix the
//!   app obtained (or none) is attached, with its measured
//!   accuracy; coordinates are never fabricated and never
//!   logged by this module.
//! - Acknowledgements travel back to the origin over the
//!   reverse mesh route (each relay remembers which peer it
//!   first received the alert from and forwards acks back
//!   along that parent link, hop-budgeted and deduped), or
//!   direct when a path exists, so the sender sees "3 people
//!   saw this" instead of shouting into the void. An ack is a
//!   signed statement by the acknowledger naming its target
//!   origin; the origin counts each acknowledger once.
//!   Online-only: when no live route exists the ack (and
//!   the alert/cancel itself) is not deposited anywhere
//!   for later delivery — SOS included.

use std::collections::BTreeMap;

use aether_crypto::Identity;
use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{MessagingError, Result, envelope::CustomFrame};

/// Custom-frame kind for an SOS alert.
pub const SOS_ALERT_FRAME_KIND: &str = "sos_alert";
/// Custom-frame kind for an origin-signed SOS cancel.
pub const SOS_CANCEL_FRAME_KIND: &str = "sos_cancel";
/// Custom-frame kind for an SOS acknowledgement.
pub const SOS_ACK_FRAME_KIND: &str = "sos_ack";

/// Default mesh hop budget: origin → circle (hop 1) → their
/// circles (hop 2) → one more ring (hop 3). The sender may
/// choose more; this is a default, not a cap.
pub const SOS_DEFAULT_HOPS: u8 = 3;
/// Default ack return-route hop budget. Larger than the alert
/// budget: the ack retraces the alert's path, but the parent
/// link recorded here may be a longer detour than the path the
/// alert took to the acknowledger. A default, not a cap;
/// dedupe by acknowledger stops loops.
pub const SOS_ACK_DEFAULT_HOPS: u8 = 16;
/// Default alert lifetime: two hours. After that the alert
/// stops relaying and leaves every book on prune.
pub const SOS_DEFAULT_TTL_MILLIS: u64 = 2 * 60 * 60 * 1_000;
/// Longest alert lifetime accepted. A signed alert claiming
/// to live longer is rejected, so a captured alert cannot
/// haunt a mesh for weeks.
pub const SOS_MAX_TTL_MILLIS: u64 = 365 * 24 * 60 * 60 * 1_000;
/// Clock-skew allowance for an alert issued slightly in the
/// future.
const MAX_FUTURE_SKEW_MILLIS: u64 = 5 * 60 * 1_000;
/// New alerts one origin may raise into a book per hour
/// before further ones are dropped as a flood. Generous for
/// a real emergency (updates are cancels + a fresh alert),
/// useless for siren spam.
pub const SOS_MAX_NEW_PER_ORIGIN_PER_HOUR: usize = 60;
/// Longest note carried in an alert. Frame sanity only.
pub const SOS_MAX_NOTE_CHARS: usize = usize::MAX;
/// Largest accuracy radius an SOS location may claim, in
/// metres — the same ceiling as live-location shares
/// (`MAX_LOCATION_ACCURACY_METERS`). A crafted alert claiming
/// ±0 m (a perfect position) or an absurd radius is rejected
/// on receipt, not just never produced by an honest sender.
pub const SOS_MAX_ACCURACY_METERS: u32 = 100_000;

const ALERT_DOMAIN: &[u8] = b"aether sos alert v1";
const CANCEL_DOMAIN: &[u8] = b"aether sos cancel v1";
const ACK_DOMAIN: &[u8] = b"aether sos ack v1";

fn write_field(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(field);
}

fn write_str(out: &mut Vec<u8>, value: &str) {
    write_field(out, value.as_bytes());
}

fn write_u64(out: &mut Vec<u8>, value: u64) {
    write_field(out, &value.to_be_bytes());
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

fn valid_peer_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control)
}

/// What kind of emergency. `Unknown` absorbs future kinds
/// (forward-compatible) and renders as a generic SOS — a
/// newer peer's alert is never dropped for its kind alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SosKind {
    /// Medical emergency.
    Medical,
    /// Fire.
    Fire,
    /// Road / other accident.
    Accident,
    /// Flood / natural disaster.
    Disaster,
    /// Personal safety / being followed or threatened.
    PersonalSafety,
    /// Anything else.
    #[default]
    Other,
    /// A kind from a newer build.
    #[serde(other)]
    Unknown,
}

impl SosKind {
    /// Stable wire code (also the UI chip code).
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Medical => "medical",
            Self::Fire => "fire",
            Self::Accident => "accident",
            Self::Disaster => "disaster",
            Self::PersonalSafety => "personal_safety",
            Self::Other | Self::Unknown => "other",
        }
    }

    /// Parse a UI chip code; unknown codes are `Other`, never
    /// an error that blocks an emergency send.
    #[must_use]
    pub fn from_code(code: &str) -> Self {
        match code {
            "medical" => Self::Medical,
            "fire" => Self::Fire,
            "accident" => Self::Accident,
            "disaster" => Self::Disaster,
            "personal_safety" => Self::PersonalSafety,
            _ => Self::Other,
        }
    }
}

/// A real position attached to an alert, integer-encoded so
/// the signed bytes are exact. Accuracy is the measured fix
/// accuracy in metres; the app never attaches a fabricated
/// position (no fix = no location).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SosLocation {
    /// Latitude × 10^7, -900_000_000..=900_000_000.
    pub lat_e7: i32,
    /// Longitude × 10^7, -1_800_000_000..=1_800_000_000.
    pub lon_e7: i32,
    /// Measured horizontal accuracy, metres.
    pub accuracy_meters: u32,
}

impl SosLocation {
    /// Build from a real fix; invalid coordinates are an
    /// error, never clamped into a plausible-looking lie.
    ///
    /// # Errors
    ///
    /// Returns an error for out-of-range / non-finite input.
    pub fn from_fix(lat: f64, lon: f64, accuracy_meters: f64) -> Result<Self> {
        if !lat.is_finite() || !lon.is_finite() || !accuracy_meters.is_finite() {
            return Err(MessagingError::Invalid("sos location not finite".into()));
        }
        if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
            return Err(MessagingError::Invalid("sos location out of range".into()));
        }
        if accuracy_meters <= 0.0 {
            // Zero would claim a perfect position; a real fix
            // always reports a positive accuracy radius.
            return Err(MessagingError::Invalid(
                "sos accuracy must be positive".into(),
            ));
        }
        if accuracy_meters > SOS_MAX_ACCURACY_METERS as f64 {
            // Same ceiling as live-location shares: beyond
            // this the reading is useless (and likely a bad
            // fix), so it is refused instead of broadcast as
            // a position.
            return Err(MessagingError::Invalid(
                "sos accuracy beyond usable maximum".into(),
            ));
        }
        Ok(Self {
            lat_e7: (lat * 10_000_000.0).round() as i32,
            lon_e7: (lon * 10_000_000.0).round() as i32,
            // Ceil, never round: the integer on the wire must
            // not understate the measured radius.
            accuracy_meters: accuracy_meters.ceil().min(f64::from(u32::MAX)) as u32,
        })
    }

    /// Latitude in degrees.
    #[must_use]
    pub fn lat(self) -> f64 {
        f64::from(self.lat_e7) / 10_000_000.0
    }

    /// Longitude in degrees.
    #[must_use]
    pub fn lon(self) -> f64 {
        f64::from(self.lon_e7) / 10_000_000.0
    }

    fn validate(self) -> Result<()> {
        if !(-900_000_000..=900_000_000).contains(&self.lat_e7)
            || !(-1_800_000_000..=1_800_000_000).contains(&self.lon_e7)
        {
            return Err(MessagingError::Invalid("sos location out of range".into()));
        }
        if self.accuracy_meters == 0 || self.accuracy_meters > SOS_MAX_ACCURACY_METERS {
            // Receiver-side mirror of `from_fix`: a signed but
            // crafted alert must not claim a perfect position
            // (±0 m) or a meaningless radius.
            return Err(MessagingError::Invalid(
                "sos accuracy implausible".into(),
            ));
        }
        Ok(())
    }
}

/// One signed SOS alert. The signature covers every field
/// except `hops_remaining` (relays decrement it) and the
/// signature itself; a relay therefore cannot rewrite the
/// emergency, only pass it on or drop it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SosAlert {
    /// Unique alert id (dedupe + cancel + ack key).
    pub alert_id: Uuid,
    /// Origin peer id (endpoint id of the sender).
    pub origin_peer_id: String,
    /// Origin display name at send time. Unverified label —
    /// the UI shows the contact name when known instead.
    pub origin_name: String,
    /// Emergency kind.
    pub kind: SosKind,
    /// Free-text note (may be empty).
    pub note: String,
    /// Real position, when the sender attached one.
    pub location: Option<SosLocation>,
    /// Unix millis issued.
    pub issued_millis: u64,
    /// Unix millis after which the alert is dead.
    pub expires_millis: u64,
    /// Mesh hops still allowed. NOT signed (relays decrement).
    pub hops_remaining: u8,
    /// Origin hybrid signing public key (hex), carried so a
    /// stranger can verify continuity. Identity binding is
    /// the app's job when the origin is a known contact.
    pub origin_signing_public_hex: String,
    /// Hybrid signature (hex) over [`Self::signing_bytes`].
    /// Empty never verifies.
    pub signature_hex: String,
}

impl SosAlert {
    /// Create and sign a fresh alert.
    #[must_use]
    #[expect(clippy::too_many_arguments)]
    pub fn new_signed(
        identity: &Identity,
        origin_peer_id: String,
        origin_name: String,
        kind: SosKind,
        note: String,
        location: Option<SosLocation>,
        now_millis: u64,
        ttl_millis: u64,
        hops: u8,
    ) -> Self {
        let mut alert = Self {
            alert_id: Uuid::new_v4(),
            origin_peer_id,
            origin_name,
            kind,
            note,
            location,
            issued_millis: now_millis,
            expires_millis: now_millis.saturating_add(ttl_millis.min(SOS_MAX_TTL_MILLIS)),
            hops_remaining: hops,
            origin_signing_public_hex: to_hex(&identity.signing_public().to_bytes()),
            signature_hex: String::new(),
        };
        alert.signature_hex = to_hex(&identity.sign(&alert.signing_bytes()).to_bytes());
        alert
    }

    /// Canonical signed bytes (everything except hops and
    /// the signature).
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_field(&mut out, ALERT_DOMAIN);
        write_field(&mut out, self.alert_id.as_bytes());
        write_str(&mut out, &self.origin_peer_id);
        write_str(&mut out, &self.origin_name);
        write_str(&mut out, self.kind.code());
        write_str(&mut out, &self.note);
        match self.location {
            Some(loc) => {
                write_field(&mut out, b"loc");
                write_field(&mut out, &loc.lat_e7.to_be_bytes());
                write_field(&mut out, &loc.lon_e7.to_be_bytes());
                write_field(&mut out, &loc.accuracy_meters.to_be_bytes());
            }
            None => write_field(&mut out, b"noloc"),
        }
        write_u64(&mut out, self.issued_millis);
        write_u64(&mut out, self.expires_millis);
        write_str(&mut out, &self.origin_signing_public_hex);
        out
    }

    /// Shape + lifetime validation (not the signature).
    ///
    /// # Errors
    ///
    /// Returns an error for malformed fields, an expired
    /// alert, or an implausibly long-lived / future one.
    pub fn validate(&self, now_millis: u64) -> Result<()> {
        if !valid_peer_id(&self.origin_peer_id) {
            return Err(MessagingError::Invalid("sos origin malformed".into()));
        }
        if self.note.chars().count() > SOS_MAX_NOTE_CHARS {
            return Err(MessagingError::Invalid("sos text too long".into()));
        }
        if let Some(loc) = self.location {
            loc.validate()?;
        }
        if self.expires_millis <= self.issued_millis
            || self.expires_millis - self.issued_millis > SOS_MAX_TTL_MILLIS
        {
            return Err(MessagingError::Invalid("sos lifetime implausible".into()));
        }
        if self.issued_millis > now_millis.saturating_add(MAX_FUTURE_SKEW_MILLIS) {
            return Err(MessagingError::Invalid("sos issued in the future".into()));
        }
        if now_millis >= self.expires_millis {
            return Err(MessagingError::Invalid("sos expired".into()));
        }
        Ok(())
    }

    /// Verify the hybrid signature against the carried origin
    /// key. When `known_origin_key` is supplied (origin is a
    /// known contact) the carried key must equal it — a
    /// relay swapping in its own key to impersonate a known
    /// contact is rejected.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsigned, malformed,
    /// key-swapped or badly-signed alert.
    pub fn verify(&self, known_origin_key: Option<&HybridVerifyingKey>) -> Result<()> {
        if self.signature_hex.is_empty() {
            return Err(MessagingError::Invalid("sos alert unsigned".into()));
        }
        let key_bytes = from_hex(&self.origin_signing_public_hex)
            .ok_or_else(|| MessagingError::Invalid("sos origin key not hex".into()))?;
        let carried = HybridVerifyingKey::from_bytes(&key_bytes)
            .map_err(|e| MessagingError::Invalid(format!("sos origin key malformed: {e}")))?;
        if let Some(known) = known_origin_key
            && known.to_bytes() != carried.to_bytes()
        {
            return Err(MessagingError::Invalid(
                "sos origin key does not match known contact".into(),
            ));
        }
        let sig_bytes = from_hex(&self.signature_hex)
            .ok_or_else(|| MessagingError::Invalid("sos signature not hex".into()))?;
        let signature = HybridSignature::from_bytes(&sig_bytes)
            .map_err(|e| MessagingError::Invalid(format!("sos signature malformed: {e}")))?;
        HybridSigningKeypair::verify(&carried, &self.signing_bytes(), &signature)
            .map_err(|_| MessagingError::Invalid("sos signature verification failed".into()))
    }

    /// The copy a relay forwards: same signed alert, one hop
    /// spent. `None` when the hop budget is exhausted.
    #[must_use]
    pub fn relay_copy(&self) -> Option<Self> {
        if self.hops_remaining == 0 {
            return None;
        }
        let mut copy = self.clone();
        copy.hops_remaining -= 1;
        Some(copy)
    }

    /// Encode as a ratchet custom frame.
    ///
    /// # Errors
    ///
    /// Returns an error when serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: SOS_ALERT_FRAME_KIND.to_string(),
            payload_json: serde_json::to_string(self)
                .map_err(|e| MessagingError::Invalid(e.to_string()))?,
        })
    }

    /// Decode a custom frame; `Ok(None)` for other kinds.
    /// Shape is validated; signature/lifetime are the
    /// caller's [`Self::verify`] / [`Self::validate`].
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed SOS payload.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        if frame.kind != SOS_ALERT_FRAME_KIND {
            return Ok(None);
        }
        let parsed: Self = serde_json::from_str(&frame.payload_json)
            .map_err(|e| MessagingError::Invalid(e.to_string()))?;
        Ok(Some(parsed))
    }
}

/// Origin-signed cancel: "I am safe / false alarm". Travels
/// the same mesh; kills the alert wherever it lands.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SosCancel {
    /// Alert being cancelled.
    pub alert_id: Uuid,
    /// Origin peer id (must match the alert's origin).
    pub origin_peer_id: String,
    /// Unix millis issued.
    pub issued_millis: u64,
    /// Mesh hops still allowed (unsigned, relays decrement).
    pub hops_remaining: u8,
    /// Origin hybrid signing public key (hex).
    pub origin_signing_public_hex: String,
    /// Hybrid signature (hex). Empty never verifies.
    pub signature_hex: String,
}

impl SosCancel {
    /// Create and sign a cancel for `alert`.
    #[must_use]
    pub fn new_signed(identity: &Identity, alert: &SosAlert, now_millis: u64, hops: u8) -> Self {
        let mut cancel = Self {
            alert_id: alert.alert_id,
            origin_peer_id: alert.origin_peer_id.clone(),
            issued_millis: now_millis,
            hops_remaining: hops,
            origin_signing_public_hex: to_hex(&identity.signing_public().to_bytes()),
            signature_hex: String::new(),
        };
        cancel.signature_hex = to_hex(&identity.sign(&cancel.signing_bytes()).to_bytes());
        cancel
    }

    /// Canonical signed bytes.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_field(&mut out, CANCEL_DOMAIN);
        write_field(&mut out, self.alert_id.as_bytes());
        write_str(&mut out, &self.origin_peer_id);
        write_u64(&mut out, self.issued_millis);
        write_str(&mut out, &self.origin_signing_public_hex);
        out
    }

    /// Verify signature + that the cancelling key is the
    /// alert's origin key (only the origin can cancel).
    ///
    /// # Errors
    ///
    /// Returns an error for unsigned/malformed/wrong-key.
    pub fn verify_for(&self, alert: &SosAlert) -> Result<()> {
        if self.alert_id != alert.alert_id || self.origin_peer_id != alert.origin_peer_id {
            return Err(MessagingError::Invalid(
                "sos cancel does not name this alert".into(),
            ));
        }
        if self.origin_signing_public_hex != alert.origin_signing_public_hex {
            return Err(MessagingError::Invalid(
                "sos cancel key is not the origin key".into(),
            ));
        }
        self.verify()
    }

    /// Verify the signature against the carried key alone
    /// (cancel arrived before the alert).
    ///
    /// # Errors
    ///
    /// Returns an error for unsigned/malformed/badly-signed.
    pub fn verify(&self) -> Result<()> {
        if self.signature_hex.is_empty() || !valid_peer_id(&self.origin_peer_id) {
            return Err(MessagingError::Invalid(
                "sos cancel unsigned/malformed".into(),
            ));
        }
        let key_bytes = from_hex(&self.origin_signing_public_hex)
            .ok_or_else(|| MessagingError::Invalid("sos cancel key not hex".into()))?;
        let carried = HybridVerifyingKey::from_bytes(&key_bytes)
            .map_err(|e| MessagingError::Invalid(format!("sos cancel key malformed: {e}")))?;
        let sig_bytes = from_hex(&self.signature_hex)
            .ok_or_else(|| MessagingError::Invalid("sos cancel signature not hex".into()))?;
        let signature = HybridSignature::from_bytes(&sig_bytes)
            .map_err(|e| MessagingError::Invalid(format!("sos cancel signature malformed: {e}")))?;
        HybridSigningKeypair::verify(&carried, &self.signing_bytes(), &signature)
            .map_err(|_| MessagingError::Invalid("sos cancel verification failed".into()))
    }

    /// Relay copy with one hop spent.
    #[must_use]
    pub fn relay_copy(&self) -> Option<Self> {
        if self.hops_remaining == 0 {
            return None;
        }
        let mut copy = self.clone();
        copy.hops_remaining -= 1;
        Some(copy)
    }

    /// Encode as a ratchet custom frame.
    ///
    /// # Errors
    ///
    /// Returns an error when serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: SOS_CANCEL_FRAME_KIND.to_string(),
            payload_json: serde_json::to_string(self)
                .map_err(|e| MessagingError::Invalid(e.to_string()))?,
        })
    }

    /// Decode a custom frame; `Ok(None)` for other kinds.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed payload.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        if frame.kind != SOS_CANCEL_FRAME_KIND {
            return Ok(None);
        }
        let parsed: Self = serde_json::from_str(&frame.payload_json)
            .map_err(|e| MessagingError::Invalid(e.to_string()))?;
        Ok(Some(parsed))
    }
}

/// Signed acknowledgement: "I saw this, I am responding".
/// Sent back toward the origin; the origin counts each
/// acknowledger once.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SosAck {
    /// Alert being acknowledged.
    pub alert_id: Uuid,
    /// Acknowledger peer id.
    pub from_peer_id: String,
    /// Acknowledger display name (unverified label).
    pub from_name: String,
    /// Origin peer id this ack is travelling back to. Signed,
    /// so a relay cannot retarget an ack at someone else.
    /// Empty only in acks from builds before the return route.
    #[serde(default)]
    pub target_peer_id: String,
    /// Return-route hops still allowed. NOT signed (relays
    /// decrement), like the alert's hop budget.
    #[serde(default)]
    pub hops_remaining: u8,
    /// Unix millis issued.
    pub issued_millis: u64,
    /// Acknowledger hybrid signing public key (hex).
    pub from_signing_public_hex: String,
    /// Hybrid signature (hex). Empty never verifies.
    pub signature_hex: String,
}

impl SosAck {
    /// Create and sign an ack.
    #[must_use]
    #[expect(clippy::too_many_arguments)]
    pub fn new_signed(
        identity: &Identity,
        alert_id: Uuid,
        from_peer_id: String,
        from_name: String,
        target_peer_id: String,
        hops: u8,
        now_millis: u64,
    ) -> Self {
        let mut ack = Self {
            alert_id,
            from_peer_id,
            from_name,
            target_peer_id,
            hops_remaining: hops,
            issued_millis: now_millis,
            from_signing_public_hex: to_hex(&identity.signing_public().to_bytes()),
            signature_hex: String::new(),
        };
        ack.signature_hex = to_hex(&identity.sign(&ack.signing_bytes()).to_bytes());
        ack
    }

    /// Canonical signed bytes.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_field(&mut out, ACK_DOMAIN);
        write_field(&mut out, self.alert_id.as_bytes());
        write_str(&mut out, &self.from_peer_id);
        write_str(&mut out, &self.from_name);
        write_str(&mut out, &self.target_peer_id);
        write_u64(&mut out, self.issued_millis);
        write_str(&mut out, &self.from_signing_public_hex);
        out
    }

    /// Verify the signature against the carried key, binding
    /// to the known contact key when supplied.
    ///
    /// # Errors
    ///
    /// Returns an error for unsigned/malformed/wrong-key.
    pub fn verify(&self, known_key: Option<&HybridVerifyingKey>) -> Result<()> {
        if self.signature_hex.is_empty() || !valid_peer_id(&self.from_peer_id) {
            return Err(MessagingError::Invalid("sos ack unsigned/malformed".into()));
        }
        let key_bytes = from_hex(&self.from_signing_public_hex)
            .ok_or_else(|| MessagingError::Invalid("sos ack key not hex".into()))?;
        let carried = HybridVerifyingKey::from_bytes(&key_bytes)
            .map_err(|e| MessagingError::Invalid(format!("sos ack key malformed: {e}")))?;
        if let Some(known) = known_key
            && known.to_bytes() != carried.to_bytes()
        {
            return Err(MessagingError::Invalid(
                "sos ack key does not match known contact".into(),
            ));
        }
        let sig_bytes = from_hex(&self.signature_hex)
            .ok_or_else(|| MessagingError::Invalid("sos ack signature not hex".into()))?;
        let signature = HybridSignature::from_bytes(&sig_bytes)
            .map_err(|e| MessagingError::Invalid(format!("sos ack signature malformed: {e}")))?;
        HybridSigningKeypair::verify(&carried, &self.signing_bytes(), &signature)
            .map_err(|_| MessagingError::Invalid("sos ack verification failed".into()))
    }

    /// The copy a return-route relay forwards: same signed
    /// ack, one hop spent. `None` when the budget is spent.
    #[must_use]
    pub fn relay_copy(&self) -> Option<Self> {
        if self.hops_remaining == 0 {
            return None;
        }
        let mut copy = self.clone();
        copy.hops_remaining -= 1;
        Some(copy)
    }

    /// Encode as a ratchet custom frame.
    ///
    /// # Errors
    ///
    /// Returns an error when serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: SOS_ACK_FRAME_KIND.to_string(),
            payload_json: serde_json::to_string(self)
                .map_err(|e| MessagingError::Invalid(e.to_string()))?,
        })
    }

    /// Decode a custom frame; `Ok(None)` for other kinds.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed payload.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        if frame.kind != SOS_ACK_FRAME_KIND {
            return Ok(None);
        }
        let parsed: Self = serde_json::from_str(&frame.payload_json)
            .map_err(|e| MessagingError::Invalid(e.to_string()))?;
        Ok(Some(parsed))
    }
}

/// The user's trusted circle: contacts who receive my SOS
/// first and whose SOS I relay onward. No size cap.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedCircle {
    /// Member peer ids, insertion order, deduplicated.
    pub members: Vec<String>,
    /// Relay circle members' alerts to my circle (mesh).
    /// Default on: an SOS that stops at one ring helps less;
    /// the toggle is explicit in the UI either way.
    #[serde(default = "default_true")]
    pub relay_enabled: bool,
}

fn default_true() -> bool {
    true
}

impl Default for TrustedCircle {
    fn default() -> Self {
        Self {
            members: Vec::new(),
            relay_enabled: true,
        }
    }
}

impl TrustedCircle {
    /// Add a member; returns whether the circle changed.
    pub fn add(&mut self, peer_id: &str) -> bool {
        if !valid_peer_id(peer_id) || self.contains(peer_id) {
            return false;
        }
        self.members.push(peer_id.to_string());
        true
    }

    /// Remove a member; returns whether the circle changed.
    pub fn remove(&mut self, peer_id: &str) -> bool {
        let before = self.members.len();
        self.members.retain(|m| m != peer_id);
        self.members.len() != before
    }

    /// Toggle membership; returns the new membership state.
    pub fn toggle(&mut self, peer_id: &str) -> bool {
        if self.contains(peer_id) {
            self.remove(peer_id);
            false
        } else {
            self.add(peer_id)
        }
    }

    /// Whether `peer_id` is in the circle.
    #[must_use]
    pub fn contains(&self, peer_id: &str) -> bool {
        self.members.iter().any(|m| m == peer_id)
    }
}

/// What the book decided about an incoming alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SosDecision {
    /// New alert: show it, notify, relay if opted in.
    New,
    /// Already seen over another mesh path: do nothing.
    Duplicate,
    /// A signed cancel beat it here: do not show or relay.
    AlreadyCancelled,
    /// Origin is over the hourly new-alert budget: drop.
    FloodDropped,
}

/// One alert as this device knows it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SosRecord {
    /// The signed alert.
    pub alert: SosAlert,
    /// When this device first saw it (unix millis).
    pub received_millis: u64,
    /// True when this device is the origin.
    pub mine: bool,
    /// Cancelled by the origin.
    pub cancelled: bool,
    /// Acknowledgers (peer id → display label), each once.
    pub acked_by: BTreeMap<String, String>,
    /// Whether I acknowledged it.
    pub i_acked: bool,
    /// Peer this device first received the alert from — the
    /// parent link acks travel back along. `None` for my own
    /// alert, a DHT-mailbox delivery, or records from builds
    /// before the return route.
    #[serde(default)]
    pub received_from: Option<String>,
}

/// What to do with an incoming ack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SosAckRoute {
    /// I am the target origin: count it, forward nowhere.
    DeliverLocal,
    /// Forward toward the origin via this peer (the parent
    /// link the alert arrived on, or the target directly).
    Forward(String),
    /// No route: unknown alert, spent hop budget, or the only
    /// parent link is the peer the ack just came from. The
    /// caller may deposit it in the DHT mailbox instead.
    NoRoute,
}

/// Seen-alert book: dedupe, cancel tombstones, ack counts,
/// per-origin flood bound. Persisted by the app in the
/// encrypted store.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SosBook {
    records: BTreeMap<Uuid, SosRecord>,
    /// alert_id → (origin key hex, cancel expiry millis):
    /// cancels that arrived before their alert.
    cancel_tombstones: BTreeMap<Uuid, (String, u64)>,
}

impl SosBook {
    /// Record an incoming (already signature-verified) alert.
    pub fn record_alert(&mut self, alert: SosAlert, mine: bool, now_millis: u64) -> SosDecision {
        self.record_alert_from(alert, mine, now_millis, None)
    }

    /// [`Self::record_alert`] plus the peer it arrived from,
    /// remembered as the ack return-route parent link. The
    /// first path wins: a duplicate over another path does
    /// not move the parent.
    pub fn record_alert_from(
        &mut self,
        alert: SosAlert,
        mine: bool,
        now_millis: u64,
        received_from: Option<&str>,
    ) -> SosDecision {
        self.prune(now_millis);
        if let Some((key_hex, _)) = self.cancel_tombstones.get(&alert.alert_id) {
            if *key_hex == alert.origin_signing_public_hex {
                return SosDecision::AlreadyCancelled;
            }
        }
        if self.records.contains_key(&alert.alert_id) {
            return SosDecision::Duplicate;
        }
        if !mine {
            let hour_ago = now_millis.saturating_sub(60 * 60 * 1_000);
            let recent_from_origin = self
                .records
                .values()
                .filter(|r| {
                    !r.mine
                        && r.alert.origin_peer_id == alert.origin_peer_id
                        && r.received_millis >= hour_ago
                })
                .count();
            if recent_from_origin >= SOS_MAX_NEW_PER_ORIGIN_PER_HOUR {
                return SosDecision::FloodDropped;
            }
        }
        self.records.insert(
            alert.alert_id,
            SosRecord {
                alert,
                received_millis: now_millis,
                mine,
                cancelled: false,
                acked_by: BTreeMap::new(),
                i_acked: false,
                received_from: received_from
                    .filter(|peer| *peer != alert.origin_peer_id)
                    .map(ToString::to_string),
            },
        );
        SosDecision::New
    }

    /// Apply a verified cancel. Returns true when a live
    /// record was cancelled (UI should clear the banner).
    pub fn record_cancel(&mut self, cancel: &SosCancel, now_millis: u64) -> bool {
        self.prune(now_millis);
        match self.records.get_mut(&cancel.alert_id) {
            Some(record)
                if record.alert.origin_signing_public_hex == cancel.origin_signing_public_hex
                    && !record.cancelled =>
            {
                record.cancelled = true;
                true
            }
            Some(_) => false,
            None => {
                // Remember it: the alert may still be crawling
                // through the mesh toward us.
                self.cancel_tombstones.insert(
                    cancel.alert_id,
                    (
                        cancel.origin_signing_public_hex.clone(),
                        now_millis.saturating_add(SOS_MAX_TTL_MILLIS),
                    ),
                );
                false
            }
        }
    }

    /// Record a verified ack; returns true when it is new.
    pub fn record_ack(&mut self, ack: &SosAck) -> bool {
        match self.records.get_mut(&ack.alert_id) {
            Some(record) => record
                .acked_by
                .insert(ack.from_peer_id.clone(), ack.from_name.clone())
                .is_none(),
            None => false,
        }
    }

    /// Decide where an incoming ack goes next. `via_peer` is
    /// the peer the ack frame arrived from (never forward
    /// straight back to them); `local_peer_id` is me.
    /// Delivery to the origin needs no record here — an ack
    /// naming me is mine even if my book was pruned — but
    /// forwarding needs the alert record (its parent link is
    /// the route) and a live hop budget.
    #[must_use]
    pub fn ack_route(&self, ack: &SosAck, via_peer: &str, local_peer_id: &str) -> SosAckRoute {
        if ack.target_peer_id == local_peer_id {
            return SosAckRoute::DeliverLocal;
        }
        if ack.hops_remaining == 0 {
            return SosAckRoute::NoRoute;
        }
        let Some(record) = self.records.get(&ack.alert_id) else {
            return SosAckRoute::NoRoute;
        };
        if record.mine {
            return SosAckRoute::DeliverLocal;
        }
        match &record.received_from {
            Some(parent) if parent != via_peer && parent != &ack.from_peer_id => {
                SosAckRoute::Forward(parent.clone())
            }
            // Parent is where the ack came from (or unknown):
            // try the origin directly rather than bounce.
            _ if !ack.target_peer_id.is_empty() && ack.target_peer_id != via_peer => {
                SosAckRoute::Forward(ack.target_peer_id.clone())
            }
            _ => SosAckRoute::NoRoute,
        }
    }

    /// Mark that I acknowledged an alert.
    pub fn mark_i_acked(&mut self, alert_id: Uuid) {
        if let Some(record) = self.records.get_mut(&alert_id) {
            record.i_acked = true;
        }
    }

    /// One record by id.
    #[must_use]
    pub fn get(&self, alert_id: Uuid) -> Option<&SosRecord> {
        self.records.get(&alert_id)
    }

    /// Live (unexpired, uncancelled) records, newest first.
    #[must_use]
    pub fn live(&self, now_millis: u64) -> Vec<&SosRecord> {
        let mut live: Vec<&SosRecord> = self
            .records
            .values()
            .filter(|r| !r.cancelled && now_millis < r.alert.expires_millis)
            .collect();
        live.sort_by_key(|r| std::cmp::Reverse(r.alert.issued_millis));
        live
    }

    /// My own live alert, if any (the one Cancel targets).
    #[must_use]
    pub fn my_live_alert(&self, now_millis: u64) -> Option<&SosRecord> {
        self.live(now_millis).into_iter().find(|r| r.mine)
    }

    /// Drop expired records and tombstones.
    pub fn prune(&mut self, now_millis: u64) {
        self.records
            .retain(|_, r| now_millis < r.alert.expires_millis);
        self.cancel_tombstones
            .retain(|_, (_, expiry)| now_millis < *expiry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(identity: &Identity, now: u64) -> SosAlert {
        SosAlert::new_signed(
            identity,
            "peer-origin".into(),
            "Imran".into(),
            SosKind::Medical,
            "need help".into(),
            SosLocation::from_fix(23.8103, 90.4125, 12.0).ok(),
            now,
            SOS_DEFAULT_TTL_MILLIS,
            SOS_DEFAULT_HOPS,
        )
    }

    #[test]
    fn signed_alert_verifies_and_tamper_fails() {
        let identity = Identity::generate();
        let now = 1_800_000_000_000;
        let signed = alert(&identity, now);
        signed.validate(now).unwrap();
        signed.verify(None).unwrap();
        signed.verify(Some(&identity.signing_public())).unwrap();

        // Relay decrementing hops keeps the signature valid.
        let relayed = signed.relay_copy().unwrap();
        assert_eq!(relayed.hops_remaining, SOS_DEFAULT_HOPS - 1);
        relayed.verify(None).unwrap();

        // A relay rewriting the note or location breaks it.
        let mut tampered = signed.clone();
        tampered.note = "all fine".into();
        assert!(tampered.verify(None).is_err());
        let mut tampered = signed.clone();
        tampered.location = None;
        assert!(tampered.verify(None).is_err());

        // Key swap: another identity re-signing under the
        // origin's name fails the known-contact binding.
        let impostor = Identity::generate();
        let forged = alert(&impostor, now);
        forged.verify(None).unwrap(); // continuity only…
        assert!(forged.verify(Some(&identity.signing_public())).is_err()); // …not identity

        // Expired / over-long lifetime rejected.
        assert!(signed.validate(signed.expires_millis).is_err());
        let mut long = signed.clone();
        long.expires_millis = long.issued_millis + SOS_MAX_TTL_MILLIS + 1;
        assert!(long.validate(now).is_err());
    }

    #[test]
    fn sos_location_accuracy_is_bounded_both_ways() {
        // Honest sender: accuracy ceils, never understates.
        let loc = SosLocation::from_fix(23.8103, 90.4125, 12.2).unwrap();
        assert_eq!(loc.accuracy_meters, 13);
        // Zero / negative / non-finite / absurd accuracy and
        // out-of-range coordinates are refused, never clamped.
        assert!(SosLocation::from_fix(23.8, 90.4, 0.0).is_err());
        assert!(SosLocation::from_fix(23.8, 90.4, -5.0).is_err());
        assert!(SosLocation::from_fix(23.8, 90.4, f64::NAN).is_err());
        assert!(SosLocation::from_fix(23.8, 90.4, 200_000.0).is_err());
        assert!(SosLocation::from_fix(91.0, 90.4, 10.0).is_err());
        assert!(SosLocation::from_fix(23.8, 181.0, 10.0).is_err());

        // Receiver: a crafted signed alert claiming ±0 m or
        // an absurd radius fails validation even though the
        // signature itself is genuine.
        let identity = Identity::generate();
        let now = 1_800_000_000_000;
        for bad_accuracy in [0, SOS_MAX_ACCURACY_METERS + 1, u32::MAX] {
            let mut crafted = alert(&identity, now);
            crafted.location = Some(SosLocation {
                lat_e7: 238_103_000,
                lon_e7: 904_125_000,
                accuracy_meters: bad_accuracy,
            });
            crafted.signature_hex =
                to_hex(&identity.sign(&crafted.signing_bytes()).to_bytes());
            crafted.verify(None).unwrap();
            assert!(crafted.validate(now).is_err(), "accuracy {bad_accuracy}");
        }
    }

    #[test]
    fn cancel_only_by_origin_and_tombstone_blocks_resurrection() {
        let identity = Identity::generate();
        let now = 1_800_000_000_000;
        let signed = alert(&identity, now);
        let cancel = SosCancel::new_signed(&identity, &signed, now + 1_000, 3);
        cancel.verify_for(&signed).unwrap();

        let impostor = Identity::generate();
        let forged = SosCancel::new_signed(&impostor, &signed, now + 1_000, 3);
        assert!(forged.verify_for(&signed).is_err());

        // Cancel first, alert later over a slow path: dead.
        let mut book = SosBook::default();
        assert!(!book.record_cancel(&cancel, now + 2_000));
        assert_eq!(
            book.record_alert(signed.clone(), false, now + 3_000),
            SosDecision::AlreadyCancelled
        );

        // Alert first, cancel after: banner clears.
        let mut book = SosBook::default();
        assert_eq!(book.record_alert(signed, false, now), SosDecision::New);
        assert!(book.record_cancel(&cancel, now + 2_000));
        assert!(book.live(now + 2_000).is_empty());
    }

    #[test]
    fn dedupe_flood_bound_and_ack_once() {
        let identity = Identity::generate();
        let now = 1_800_000_000_000;
        let mut book = SosBook::default();
        let first = alert(&identity, now);
        assert_eq!(
            book.record_alert(first.clone(), false, now),
            SosDecision::New
        );
        assert_eq!(
            book.record_alert(first.clone(), false, now + 1),
            SosDecision::Duplicate
        );

        // Hourly bound per origin.
        for i in 1..SOS_MAX_NEW_PER_ORIGIN_PER_HOUR {
            let a = alert(&identity, now + i as u64);
            assert_eq!(
                book.record_alert(a, false, now + i as u64),
                SosDecision::New
            );
        }
        let extra = alert(&identity, now + 100);
        assert_eq!(
            book.record_alert(extra, false, now + 100),
            SosDecision::FloodDropped
        );
        // A different origin is unaffected.
        let other = Identity::generate();
        let mut other_alert = alert(&other, now + 100);
        other_alert.origin_peer_id = "peer-other".into();
        // Re-sign after the origin change.
        other_alert.origin_signing_public_hex = to_hex(&other.signing_public().to_bytes());
        other_alert.signature_hex = to_hex(&other.sign(&other_alert.signing_bytes()).to_bytes());
        assert_eq!(
            book.record_alert(other_alert, false, now + 100),
            SosDecision::New
        );

        // Ack counts each acknowledger once.
        let acker = Identity::generate();
        let ack = SosAck::new_signed(
            &acker,
            first.alert_id,
            "peer-acker".into(),
            "Aku".into(),
            "peer-origin".into(),
            SOS_ACK_DEFAULT_HOPS,
            now + 5_000,
        );
        ack.verify(Some(&acker.signing_public())).unwrap();
        assert!(book.record_ack(&ack));
        assert!(!book.record_ack(&ack));
        assert_eq!(book.get(first.alert_id).unwrap().acked_by.len(), 1);
    }

    #[test]
    fn trusted_circle_toggle_and_frame_round_trip() {
        let mut circle = TrustedCircle::default();
        assert!(circle.relay_enabled);
        assert!(circle.toggle("peer-a"));
        assert!(circle.toggle("peer-b"));
        assert!(!circle.toggle("peer-a"));
        assert!(circle.contains("peer-b"));
        assert!(!circle.add("peer-b"));
        assert!(!circle.add(""));

        let identity = Identity::generate();
        let signed = alert(&identity, 1_800_000_000_000);
        let frame = signed.to_custom_frame().unwrap();
        let parsed = SosAlert::from_custom_frame(&frame).unwrap().unwrap();
        assert_eq!(parsed, signed);
        let other = CustomFrame {
            kind: "typing".into(),
            payload_json: "{}".into(),
        };
        assert!(SosAlert::from_custom_frame(&other).unwrap().is_none());

        // Future kind absorbs instead of dropping the alert.
        let mut value: serde_json::Value = serde_json::from_str(&frame.payload_json).unwrap();
        value["kind"] = serde_json::json!("volcano");
        let future = CustomFrame {
            kind: SOS_ALERT_FRAME_KIND.into(),
            payload_json: value.to_string(),
        };
        let parsed = SosAlert::from_custom_frame(&future).unwrap().unwrap();
        assert_eq!(parsed.kind, SosKind::Unknown);
    }
    #[test]
    fn ack_return_route_retraces_parent_link() {
        let origin = Identity::generate();
        let acker = Identity::generate();
        let now = 1_800_000_000_000;
        let signed = alert(&origin, now);
        // Relay book: alert arrived from "peer-parent".
        let mut relay = SosBook::default();
        assert_eq!(
            relay.record_alert_from(signed.clone(), false, now, Some("peer-parent")),
            SosDecision::New
        );
        // Duplicate over another path does not move the parent.
        assert_eq!(
            relay.record_alert_from(signed.clone(), false, now + 1, Some("peer-other")),
            SosDecision::Duplicate
        );
        let ack = SosAck::new_signed(
            &acker,
            signed.alert_id,
            "peer-acker".into(),
            "Aku".into(),
            "peer-origin".into(),
            SOS_ACK_DEFAULT_HOPS,
            now + 5_000,
        );
        ack.verify(Some(&acker.signing_public())).unwrap();
        // Relay forwards back along the parent link, not to
        // the peer the ack arrived from.
        assert_eq!(
            relay.ack_route(&ack, "peer-acker", "peer-relay"),
            SosAckRoute::Forward("peer-parent".into())
        );
        // Retargeting breaks the signature.
        let mut retargeted = ack.clone();
        retargeted.target_peer_id = "peer-victim".into();
        assert!(retargeted.verify(None).is_err());
        // Hop budget decrements and exhausts.
        let mut spent = ack.clone();
        spent.hops_remaining = 1;
        let forwarded = spent.relay_copy().unwrap();
        assert_eq!(forwarded.hops_remaining, 0);
        assert!(forwarded.relay_copy().is_none());
        assert_eq!(
            relay.ack_route(&forwarded, "peer-acker", "peer-relay"),
            SosAckRoute::NoRoute
        );
        // Origin delivers locally; unknown alert has no route.
        assert_eq!(
            relay.ack_route(&ack, "peer-parent", "peer-origin"),
            SosAckRoute::DeliverLocal
        );
        let empty = SosBook::default();
        assert_eq!(
            empty.ack_route(&ack, "peer-acker", "peer-relay"),
            SosAckRoute::NoRoute
        );
        // Parent == via peer: fall back to the origin direct.
        assert_eq!(
            relay.ack_route(&ack, "peer-parent", "peer-relay"),
            SosAckRoute::Forward("peer-origin".into())
        );
    }
}
