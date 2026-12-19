//! Signed key-rotation statement (reinstall / new phone).
//!
//! Gap this closes: a peer who reinstalls gets a new endpoint id
//! *and* a new identity key, so to every contact they are simply
//! a stranger — nothing links the new identity to the old,
//! verified one (see `docs/audit/safety-number-change-alert.md`).
//! A rotation statement is that link, made while the old key
//! still exists:
//!
//! 1. The **new** device creates a [`KeyRotationRequest`]: its
//!    endpoint id + public identity, signed by the new identity
//!    key (proof the requester holds the new secret).
//! 2. The **old** device signs a [`KeyRotationStatement`] over
//!    the old endpoint/identity, the new endpoint/identity and
//!    the new device's signature, with a monotonic `sequence`
//!    and an expiry.
//! 3. A contact verifies both hybrid signatures, checks the old
//!    fingerprint against the identity it already pinned for
//!    that contact (a statement anchored to an unknown old key
//!    proves nothing and must not be trusted on its own), and
//!    only then links the new endpoint to the old contact.
//!
//! The same statement covers the backup-restore case where the
//! identity survives but the endpoint changes (same fingerprint,
//! new endpoint): the safety number is unchanged, so verified
//! status may carry over. When the fingerprint itself changes,
//! the statement proves continuity of *endorsement*, not that
//! the old key was uncompromised — the app still resets
//! verified and warns until the new safety number is compared
//! out of band.
//!
//! Replay / fork protection is the receiver's
//! [`KeyRotationBook`]: per old fingerprint, only a strictly
//! higher `sequence` applies; re-applying the identical
//! statement is idempotent, a lower sequence is a rollback and
//! the same sequence naming a different successor is a fork —
//! both refused. Statements also expire
//! ([`MAX_ROTATION_TTL_MILLIS`]) so a leaked statement cannot
//! resurrect a retired identity forever.
//!
//! Honest limit: this needs the old key at rotation time. A
//! phone that is already wiped/lost with no backup cannot sign,
//! and no statement can be forged for it after the fact — that
//! reinstall stays a fresh contact with a fresh safety number,
//! exactly as before.

use std::collections::BTreeMap;

use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use aether_crypto::{Identity, PublicIdentity};
use serde::{Deserialize, Serialize};

use crate::envelope::CustomFrame;
use crate::whiteboard::{canvas_base64_decode, canvas_base64_encode};
use crate::{MessagingError, Result};

/// Statement / request format version.
pub const KEY_ROTATION_VERSION: u32 = 1;
/// Text prefix for a shareable rotation request (new device).
pub const KEY_ROTATION_REQUEST_PREFIX: &str = "aether-rotation-request1:";
/// Text prefix for a shareable rotation statement (old device).
pub const KEY_ROTATION_STATEMENT_PREFIX: &str = "aether-rotation1:";
/// Longest statement lifetime accepted. A rotation is a
/// one-time handover, not a standing credential: 90 days is
/// generous for handing a statement to contacts, and bounds
/// how long a leaked copy stays usable.
pub const MAX_ROTATION_TTL_MILLIS: u64 = 90 * 24 * 60 * 60 * 1_000;
/// Default statement lifetime the app issues.
pub const DEFAULT_ROTATION_TTL_MILLIS: u64 = 30 * 24 * 60 * 60 * 1_000;
/// Clock-skew allowance for `issued_millis` in the future.
pub const ROTATION_FUTURE_SKEW_MILLIS: u64 = 5 * 60 * 1_000;
/// Anti-DoS bound on shareable text (two public identities +
/// two hybrid signatures are ~14 KiB before base64).
pub const MAX_ROTATION_TEXT_LEN: usize = 128 * 1_024;

const REQUEST_DOMAIN: &[u8] = b"aether key rotation request v1";
const STATEMENT_DOMAIN: &[u8] = b"aether key rotation statement v1";

fn hex_encode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
            out
        })
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = char::from(pair[0]).to_digit(16)?;
        let lo = char::from(pair[1]).to_digit(16)?;
        out.push(u8::try_from(hi * 16 + lo).ok()?);
    }
    Some(out)
}

fn valid_endpoint_id(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn invalid(message: &str) -> MessagingError {
    MessagingError::Invalid(format!("key rotation: {message}"))
}

fn parse_public_identity(hex: &str) -> Result<PublicIdentity> {
    let bytes = hex_decode(hex).ok_or_else(|| invalid("public identity is not hex"))?;
    PublicIdentity::from_bytes(&bytes)
        .map_err(|e| invalid(&format!("public identity does not parse: {e}")))
}

fn verify_signature(identity: &PublicIdentity, message: &[u8], signature_hex: &str) -> Result<()> {
    let verifying = HybridVerifyingKey::from_bytes(&identity.signing_public)
        .map_err(|e| invalid(&format!("signing public key does not parse: {e}")))?;
    let signature_bytes =
        hex_decode(signature_hex).ok_or_else(|| invalid("signature is not hex"))?;
    let signature = HybridSignature::from_bytes(&signature_bytes)
        .map_err(|e| invalid(&format!("signature does not parse: {e}")))?;
    HybridSigningKeypair::verify(&verifying, message, &signature)
        .map_err(|e| invalid(&format!("signature verification failed: {e}")))
}

fn check_issued(issued_millis: u64, now_millis: u64) -> Result<()> {
    if issued_millis == 0 {
        return Err(invalid("issued time is zero"));
    }
    if issued_millis > now_millis.saturating_add(ROTATION_FUTURE_SKEW_MILLIS) {
        return Err(invalid("issued time is in the future"));
    }
    Ok(())
}

/// The new device's half of a rotation: endpoint + public
/// identity, signed by the new identity key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotationRequest {
    /// Format version ([`KEY_ROTATION_VERSION`]).
    pub version: u32,
    /// New endpoint id (64 lowercase hex).
    pub new_endpoint_id: String,
    /// Hex of the new `PublicIdentity` bytes.
    pub new_public_identity_hex: String,
    /// Unix millis when the new device created the request.
    pub issued_millis: u64,
    /// Hex hybrid signature by the new identity key over the
    /// canonical request bytes.
    pub new_signature_hex: String,
}

impl KeyRotationRequest {
    /// Create and sign a request for `new_identity` reachable
    /// at `new_endpoint_id`.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed endpoint id or a zero
    /// issue time.
    pub fn create(
        new_identity: &Identity,
        new_endpoint_id: &str,
        issued_millis: u64,
    ) -> Result<Self> {
        let endpoint = new_endpoint_id.trim().to_ascii_lowercase();
        if !valid_endpoint_id(&endpoint) {
            return Err(invalid("new endpoint id must be 64 lowercase hex"));
        }
        if issued_millis == 0 {
            return Err(invalid("issued time is zero"));
        }
        let mut request = Self {
            version: KEY_ROTATION_VERSION,
            new_endpoint_id: endpoint,
            new_public_identity_hex: hex_encode(&new_identity.public_identity_bytes()),
            issued_millis,
            new_signature_hex: String::new(),
        };
        request.new_signature_hex =
            hex_encode(&new_identity.sign(&request.canonical_bytes()?).to_bytes());
        Ok(request)
    }

    fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let identity = parse_public_identity(&self.new_public_identity_hex)?;
        let mut out = REQUEST_DOMAIN.to_vec();
        out.push(0);
        field(&mut out, &self.version.to_le_bytes());
        field(&mut out, self.new_endpoint_id.as_bytes());
        field(&mut out, &identity.signing_public);
        field(&mut out, &identity.kem_public);
        field(&mut out, &self.issued_millis.to_le_bytes());
        Ok(out)
    }

    /// Verify shape, freshness and the new key's signature.
    /// Returns the parsed new public identity.
    ///
    /// # Errors
    ///
    /// Returns an error for any malformed, stale or badly
    /// signed field.
    pub fn verify(&self, now_millis: u64) -> Result<PublicIdentity> {
        if self.version != KEY_ROTATION_VERSION {
            return Err(invalid("unsupported request version"));
        }
        if !valid_endpoint_id(&self.new_endpoint_id) {
            return Err(invalid("new endpoint id must be 64 lowercase hex"));
        }
        check_issued(self.issued_millis, now_millis)?;
        // A request is a short-lived handover prompt; the old
        // device should sign it promptly, not months later
        // from a stale copy.
        if now_millis > self.issued_millis.saturating_add(MAX_ROTATION_TTL_MILLIS) {
            return Err(invalid("rotation request has expired"));
        }
        let identity = parse_public_identity(&self.new_public_identity_hex)?;
        verify_signature(&identity, &self.canonical_bytes()?, &self.new_signature_hex)?;
        Ok(identity)
    }

    /// Shareable text form (`aether-rotation-request1:…`).
    ///
    /// # Errors
    ///
    /// Returns an error if serialisation fails.
    pub fn encode_text(&self) -> Result<String> {
        Ok(format!(
            "{KEY_ROTATION_REQUEST_PREFIX}{}",
            canvas_base64_encode(&serde_json::to_vec(self)?)
        ))
    }

    /// Parse the shareable text form. Verification is separate
    /// ([`KeyRotationRequest::verify`]).
    ///
    /// # Errors
    ///
    /// Returns an error for a missing prefix, oversize text or
    /// malformed payload.
    pub fn decode_text(text: &str) -> Result<Self> {
        let text = text.trim();
        if text.len() > MAX_ROTATION_TEXT_LEN {
            return Err(invalid("rotation request text is too large"));
        }
        let body = text
            .strip_prefix(KEY_ROTATION_REQUEST_PREFIX)
            .ok_or_else(|| invalid("not a rotation request"))?;
        let bytes = canvas_base64_decode(body.trim())
            .ok_or_else(|| invalid("rotation request is not valid base64"))?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

/// A complete rotation statement: the old key endorses the
/// new endpoint/identity from a verified request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotationStatement {
    /// Format version ([`KEY_ROTATION_VERSION`]).
    pub version: u32,
    /// Monotonic per old identity; receivers refuse rollbacks
    /// and same-sequence forks (see [`KeyRotationBook`]).
    pub sequence: u64,
    /// Unix millis when the old device signed.
    pub issued_millis: u64,
    /// Unix millis after which the statement must be refused.
    pub expires_millis: u64,
    /// Old endpoint id (64 lowercase hex).
    pub old_endpoint_id: String,
    /// Hex of the old `PublicIdentity` bytes. Receivers must
    /// anchor this to the identity they already pinned; the
    /// embedded copy alone proves nothing.
    pub old_public_identity_hex: String,
    /// New endpoint id (64 lowercase hex).
    pub new_endpoint_id: String,
    /// Hex of the new `PublicIdentity` bytes.
    pub new_public_identity_hex: String,
    /// The request's issue time (bound into both signatures).
    pub new_issued_millis: u64,
    /// Hex hybrid signature by the new identity key over the
    /// canonical request bytes.
    pub new_signature_hex: String,
    /// Hex hybrid signature by the old identity key over the
    /// canonical statement bytes (which include the new
    /// signature, so neither half can be swapped).
    pub old_signature_hex: String,
}

/// What a verified statement establishes. Fingerprints are
/// derived from the embedded public identities, never taken
/// from a claimed field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedKeyRotation {
    /// Statement sequence (replay/fork bookkeeping).
    pub sequence: u64,
    /// Unix millis when the old device signed.
    pub issued_millis: u64,
    /// Unix millis after which the statement is refused.
    pub expires_millis: u64,
    /// Old endpoint id.
    pub old_endpoint_id: String,
    /// Fingerprint of the old public identity.
    pub old_fingerprint: String,
    /// Old public identity (anchor against the pinned copy).
    pub old_public_identity: PublicIdentity,
    /// New endpoint id.
    pub new_endpoint_id: String,
    /// Fingerprint of the new public identity.
    pub new_fingerprint: String,
    /// New public identity (store as the peer's keys).
    pub new_public_identity: PublicIdentity,
    /// `true` when only the endpoint moved (backup restore):
    /// the safety number is unchanged.
    pub same_identity: bool,
    /// Stable id of this exact statement (fork detection).
    pub statement_id: String,
}

impl KeyRotationStatement {
    /// Issue a statement: `old_identity` (at
    /// `old_endpoint_id`) endorses the verified `request`.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed/expired request, a
    /// no-op rotation (same endpoint *and* same identity), a
    /// zero sequence, or a lifetime outside
    /// `1..=MAX_ROTATION_TTL_MILLIS`.
    pub fn issue(
        old_identity: &Identity,
        old_endpoint_id: &str,
        request: &KeyRotationRequest,
        sequence: u64,
        issued_millis: u64,
        ttl_millis: u64,
    ) -> Result<Self> {
        let old_endpoint = old_endpoint_id.trim().to_ascii_lowercase();
        if !valid_endpoint_id(&old_endpoint) {
            return Err(invalid("old endpoint id must be 64 lowercase hex"));
        }
        if sequence == 0 {
            return Err(invalid("sequence must start at 1"));
        }
        if ttl_millis == 0 || ttl_millis > MAX_ROTATION_TTL_MILLIS {
            return Err(invalid("statement lifetime out of range"));
        }
        check_issued(issued_millis, issued_millis)?;
        let new_identity = request.verify(issued_millis)?;
        if old_endpoint == request.new_endpoint_id
            && old_identity.fingerprint() == new_identity.fingerprint()
        {
            return Err(invalid(
                "rotation is a no-op: same endpoint and same identity",
            ));
        }
        let mut statement = Self {
            version: KEY_ROTATION_VERSION,
            sequence,
            issued_millis,
            expires_millis: issued_millis.saturating_add(ttl_millis),
            old_endpoint_id: old_endpoint,
            old_public_identity_hex: hex_encode(&old_identity.public_identity_bytes()),
            new_endpoint_id: request.new_endpoint_id.clone(),
            new_public_identity_hex: request.new_public_identity_hex.clone(),
            new_issued_millis: request.issued_millis,
            new_signature_hex: request.new_signature_hex.clone(),
            old_signature_hex: String::new(),
        };
        statement.old_signature_hex =
            hex_encode(&old_identity.sign(&statement.canonical_bytes()?).to_bytes());
        Ok(statement)
    }

    fn request_view(&self) -> KeyRotationRequest {
        KeyRotationRequest {
            version: self.version,
            new_endpoint_id: self.new_endpoint_id.clone(),
            new_public_identity_hex: self.new_public_identity_hex.clone(),
            issued_millis: self.new_issued_millis,
            new_signature_hex: self.new_signature_hex.clone(),
        }
    }

    fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let old_identity = parse_public_identity(&self.old_public_identity_hex)?;
        let new_identity = parse_public_identity(&self.new_public_identity_hex)?;
        let new_signature =
            hex_decode(&self.new_signature_hex).ok_or_else(|| invalid("signature is not hex"))?;
        let mut out = STATEMENT_DOMAIN.to_vec();
        out.push(0);
        field(&mut out, &self.version.to_le_bytes());
        field(&mut out, &self.sequence.to_le_bytes());
        field(&mut out, &self.issued_millis.to_le_bytes());
        field(&mut out, &self.expires_millis.to_le_bytes());
        field(&mut out, self.old_endpoint_id.as_bytes());
        field(&mut out, &old_identity.signing_public);
        field(&mut out, &old_identity.kem_public);
        field(&mut out, self.new_endpoint_id.as_bytes());
        field(&mut out, &new_identity.signing_public);
        field(&mut out, &new_identity.kem_public);
        field(&mut out, &self.new_issued_millis.to_le_bytes());
        field(&mut out, &new_signature);
        Ok(out)
    }

    /// Verify both signatures, freshness and shape. This does
    /// **not** anchor the old identity: the caller must check
    /// [`VerifiedKeyRotation::old_fingerprint`] (and ideally
    /// the full old public identity) against the contact it
    /// already pinned before linking anything.
    ///
    /// # Errors
    ///
    /// Returns an error for any malformed, expired, future or
    /// badly signed field, and for a no-op rotation.
    pub fn verify(&self, now_millis: u64) -> Result<VerifiedKeyRotation> {
        if self.version != KEY_ROTATION_VERSION {
            return Err(invalid("unsupported statement version"));
        }
        if self.sequence == 0 {
            return Err(invalid("sequence must start at 1"));
        }
        if !valid_endpoint_id(&self.old_endpoint_id) || !valid_endpoint_id(&self.new_endpoint_id) {
            return Err(invalid("endpoint id must be 64 lowercase hex"));
        }
        check_issued(self.issued_millis, now_millis)?;
        if self.expires_millis <= self.issued_millis
            || self.expires_millis > self.issued_millis.saturating_add(MAX_ROTATION_TTL_MILLIS)
        {
            return Err(invalid("statement expiry out of range"));
        }
        if now_millis > self.expires_millis {
            return Err(invalid("rotation statement has expired"));
        }
        // The new half must still verify as a request at the
        // statement's issue time (its own freshness window is
        // judged then, not at presentation time).
        let new_identity = self.request_view().verify(self.issued_millis)?;
        let old_identity = parse_public_identity(&self.old_public_identity_hex)?;
        let old_fingerprint = old_identity.fingerprint();
        let new_fingerprint = new_identity.fingerprint();
        if self.old_endpoint_id == self.new_endpoint_id && old_fingerprint == new_fingerprint {
            return Err(invalid(
                "rotation is a no-op: same endpoint and same identity",
            ));
        }
        let canonical = self.canonical_bytes()?;
        verify_signature(&old_identity, &canonical, &self.old_signature_hex)?;
        let mut id_bytes = canonical;
        field(
            &mut id_bytes,
            &hex_decode(&self.old_signature_hex).ok_or_else(|| invalid("signature is not hex"))?,
        );
        Ok(VerifiedKeyRotation {
            sequence: self.sequence,
            issued_millis: self.issued_millis,
            expires_millis: self.expires_millis,
            old_endpoint_id: self.old_endpoint_id.clone(),
            old_fingerprint: old_fingerprint.clone(),
            old_public_identity: old_identity,
            new_endpoint_id: self.new_endpoint_id.clone(),
            new_fingerprint: new_fingerprint.clone(),
            new_public_identity: new_identity,
            same_identity: old_fingerprint == new_fingerprint,
            statement_id: blake3::hash(&id_bytes).to_hex().to_string(),
        })
    }

    /// Shareable text form (`aether-rotation1:…`).
    ///
    /// # Errors
    ///
    /// Returns an error if serialisation fails.
    pub fn encode_text(&self) -> Result<String> {
        Ok(format!(
            "{KEY_ROTATION_STATEMENT_PREFIX}{}",
            canvas_base64_encode(&serde_json::to_vec(self)?)
        ))
    }

    /// Whether `text` claims to be a rotation statement.
    #[must_use]
    pub fn is_statement_text(text: &str) -> bool {
        text.trim().starts_with(KEY_ROTATION_STATEMENT_PREFIX)
    }

    /// Parse the shareable text form. Verification is separate
    /// ([`KeyRotationStatement::verify`]).
    ///
    /// # Errors
    ///
    /// Returns an error for a missing prefix, oversize text or
    /// malformed payload.
    pub fn decode_text(text: &str) -> Result<Self> {
        let text = text.trim();
        if text.len() > MAX_ROTATION_TEXT_LEN {
            return Err(invalid("rotation statement text is too large"));
        }
        let body = text
            .strip_prefix(KEY_ROTATION_STATEMENT_PREFIX)
            .ok_or_else(|| invalid("not a rotation statement"))?;
        let bytes = canvas_base64_decode(body.trim())
            .ok_or_else(|| invalid("rotation statement is not valid base64"))?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

/// One applied rotation, per old fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedKeyRotation {
    /// Highest sequence applied for this old identity.
    pub sequence: u64,
    /// Id of the statement that was applied.
    pub statement_id: String,
    /// Successor endpoint the contact was linked to.
    pub new_endpoint_id: String,
    /// Successor fingerprint.
    pub new_fingerprint: String,
    /// Unix millis when this device applied it.
    pub applied_millis: u64,
}

/// Outcome of offering a verified statement to the book.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRotationDecision {
    /// New highest sequence: link the successor.
    Applied,
    /// The identical statement was already applied.
    AlreadyApplied,
    /// Lower sequence than one already applied: refused.
    RejectedRollback,
    /// Same sequence, different successor: the old key signed
    /// two successors — refused, never silently pick one.
    RejectedFork,
}

/// Receiver-side replay/fork book, keyed by old fingerprint.
/// Persisted by the app in the encrypted store.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotationBook {
    applied: BTreeMap<String, AppliedKeyRotation>,
}

impl KeyRotationBook {
    /// Empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The applied record for an old fingerprint, if any.
    #[must_use]
    pub fn get(&self, old_fingerprint: &str) -> Option<&AppliedKeyRotation> {
        self.applied.get(old_fingerprint)
    }

    /// Decide and, when accepted, record `verified`. Callers
    /// must anchor the old fingerprint to a known contact
    /// *before* recording, so a stranger's statement cannot
    /// poison the book for a fingerprint added later.
    pub fn check_and_record(
        &mut self,
        verified: &VerifiedKeyRotation,
        now_millis: u64,
    ) -> KeyRotationDecision {
        if let Some(existing) = self.applied.get(&verified.old_fingerprint) {
            if verified.sequence < existing.sequence {
                return KeyRotationDecision::RejectedRollback;
            }
            if verified.sequence == existing.sequence {
                return if verified.statement_id == existing.statement_id {
                    KeyRotationDecision::AlreadyApplied
                } else {
                    KeyRotationDecision::RejectedFork
                };
            }
        }
        self.applied.insert(
            verified.old_fingerprint.clone(),
            AppliedKeyRotation {
                sequence: verified.sequence,
                statement_id: verified.statement_id.clone(),
                new_endpoint_id: verified.new_endpoint_id.clone(),
                new_fingerprint: verified.new_fingerprint.clone(),
                applied_millis: now_millis,
            },
        );
        KeyRotationDecision::Applied
    }
}

/// Ratchet custom-frame kind carrying a rotation statement
/// to fellow group/channel members.
pub const KEY_ROTATION_GOSSIP_KIND: &str = "key_rotation_gossip";
/// Anti-DoS hop bound for statement gossip. Members forward
/// once per group (see [`KeyRotationGossipBook`]), so a
/// legitimate statement reaches a group in one hop from any
/// member who applied it; the bound only stops a member
/// re-injecting copies around a ring forever. It is not a
/// group-size limit.
pub const MAX_ROTATION_GOSSIP_HOPS: u32 = 16;
/// Anti-DoS bound on retained gossip dedupe entries. Entries
/// expire with their statement; eviction only means a replay
/// may be re-sent once, never that a statement is refused.
pub const MAX_ROTATION_GOSSIP_SEEN: usize = 4096;

/// One gossip copy of a rotation statement, scoped to the
/// group/channel whose membership it rewrites. Rides the
/// ratchet custom-frame channel (sealed per recipient): the
/// old↔new identity link is exactly what a passive observer
/// must not learn, so it never travels in plaintext. The
/// statement inside is self-authenticating; the forwarder is
/// not trusted, and receivers still anchor the old identity
/// to a contact they accepted before linking anything.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotationGossipFrame {
    /// Group/channel conversation the statement is relevant
    /// to (named `conversation_id` so the inbound gate's
    /// participant check applies unchanged).
    pub conversation_id: String,
    /// Shareable statement text (`aether-rotation1:…`).
    pub statement_text: String,
    /// Forwarding hops so far (0 = first sender).
    pub hop: u32,
}

impl KeyRotationGossipFrame {
    /// Validate shape: a parseable conversation id, a
    /// statement-shaped text within the size bound, and a
    /// hop count inside the anti-DoS bound. Signature and
    /// anchor checks are the receiver's, on the statement.
    ///
    /// # Errors
    ///
    /// Returns an error for any malformed field.
    pub fn validate(&self) -> Result<()> {
        if uuid::Uuid::parse_str(&self.conversation_id).is_err() {
            return Err(invalid("gossip conversation id is not a uuid"));
        }
        if !KeyRotationStatement::is_statement_text(&self.statement_text)
            || self.statement_text.len() > MAX_ROTATION_TEXT_LEN
        {
            return Err(invalid("gossip payload is not a rotation statement"));
        }
        if self.hop > MAX_ROTATION_GOSSIP_HOPS {
            return Err(invalid("gossip hop count out of range"));
        }
        Ok(())
    }

    /// Encode as a ratchet custom frame.
    ///
    /// # Errors
    ///
    /// Returns an error when validation or serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        self.validate()?;
        Ok(CustomFrame {
            kind: KEY_ROTATION_GOSSIP_KIND.to_string(),
            payload_json: serde_json::to_string(self)?,
        })
    }

    /// Decode a custom frame; `Ok(None)` for other kinds.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed gossip payload.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        if frame.kind != KEY_ROTATION_GOSSIP_KIND {
            return Ok(None);
        }
        let parsed: Self = serde_json::from_str(&frame.payload_json)?;
        parsed.validate()?;
        Ok(Some(parsed))
    }
}

/// Mailbox payload kind key-rotation gossip deposits use.
pub const KEY_ROTATION_MAILBOX_KIND: crate::dht_mailbox::MailboxPayloadKind =
    crate::dht_mailbox::MailboxPayloadKind::KeyRotationGossipFrame;

/// Encode a gossip custom frame as a DHT mailbox payload,
/// so a fellow member who is offline now still receives
/// the statement on their next online — even if every
/// live gossiper has gone offline by then — with the
/// storage keeper re-seeding the deposit until the
/// tombstone ack or statement expiry. `None` when the
/// frame is not a well-formed gossip frame, so this path
/// can never smuggle other frames. The payload is sealed
/// under the pairwise mailbox secret on the DHT: storing
/// nodes see ciphertext, never the old↔new link.
#[must_use]
pub fn key_rotation_mailbox_payload(frame: &CustomFrame) -> Option<Vec<u8>> {
    KeyRotationGossipFrame::from_custom_frame(frame).ok()??;
    serde_json::to_vec(frame).ok()
}

/// Decode a fetched mailbox payload back into the gossip
/// custom frame. `None` for malformed bytes or a
/// non-gossip kind — never surfaced to the gossip handler.
#[must_use]
pub fn parse_key_rotation_mailbox_payload(payload: &[u8]) -> Option<CustomFrame> {
    let frame: CustomFrame = serde_json::from_slice(payload).ok()?;
    KeyRotationGossipFrame::from_custom_frame(&frame)
        .ok()?
        .map(|_| frame)
}

/// Deposit TTL for a statement expiring at
/// `expires_millis`: the statement's own remaining life,
/// bounded by the mailbox maximum. `None` when already
/// expired — depositing a dead statement would only
/// resurrect it on the recipient.
#[must_use]
pub fn key_rotation_deposit_ttl_millis(expires_millis: u64, now_millis: u64) -> Option<u64> {
    let remaining = expires_millis.checked_sub(now_millis)?;
    (remaining > 0).then(|| remaining.min(crate::dht_mailbox::MAX_MAILBOX_TTL_MILLIS))
}

/// Gossip dedupe book: which `(statement, group, recipient)`
/// copies this device already queued, and which
/// `(statement, group)` copies it already forwarded, each
/// retained until the statement expires. Persisted by the
/// app in the encrypted store, so a restart does not
/// re-gossip the same statement to the whole group.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotationGossipBook {
    seen: BTreeMap<String, u64>,
}

impl KeyRotationGossipBook {
    /// Empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn prune(&mut self, now_millis: u64) {
        self.seen.retain(|_, expires| *expires > now_millis);
        while self.seen.len() > MAX_ROTATION_GOSSIP_SEEN {
            // Evict the entry expiring soonest: it is the
            // least useful replay guard left.
            let victim = self
                .seen
                .iter()
                .min_by_key(|(_, expires)| *expires)
                .map(|(key, _)| key.clone());
            match victim {
                Some(key) => {
                    self.seen.remove(&key);
                }
                None => break,
            }
        }
    }

    fn mark(&mut self, key: String, expires_millis: u64, now_millis: u64) -> bool {
        self.prune(now_millis);
        if self.seen.contains_key(&key) {
            return false;
        }
        self.seen.insert(key, expires_millis);
        self.prune(now_millis);
        true
    }

    /// Record that a copy for `recipient` in `group_id` was
    /// queued; `true` when this is the first time (send it),
    /// `false` for a duplicate (skip). Callers mark only
    /// copies they actually queued, so a member with no
    /// known address yet is retried on the next gossip round
    /// instead of being marked sent forever.
    pub fn mark_sent(
        &mut self,
        statement_id: &str,
        group_id: &str,
        recipient: &str,
        expires_millis: u64,
        now_millis: u64,
    ) -> bool {
        self.mark(
            format!("sent:{statement_id}:{group_id}:{recipient}"),
            expires_millis,
            now_millis,
        )
    }

    /// Record that this device already forwarded the
    /// statement for `group_id`; `true` on first forward.
    pub fn mark_forwarded(
        &mut self,
        statement_id: &str,
        group_id: &str,
        expires_millis: u64,
        now_millis: u64,
    ) -> bool {
        self.mark(
            format!("fwd:{statement_id}:{group_id}"),
            expires_millis,
            now_millis,
        )
    }

    /// Retained dedupe entries (diagnostics/tests).
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether no dedupe entries are retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn statement(
        old: &Identity,
        new: &Identity,
        sequence: u64,
        issued: u64,
    ) -> KeyRotationStatement {
        let request = KeyRotationRequest::create(new, &endpoint(0xbb), issued).unwrap();
        KeyRotationStatement::issue(
            old,
            &endpoint(0xaa),
            &request,
            sequence,
            issued,
            DEFAULT_ROTATION_TTL_MILLIS,
        )
        .unwrap()
    }

    #[test]
    fn request_statement_round_trip_and_text() {
        let old = Identity::generate();
        let new = Identity::generate();
        let request = KeyRotationRequest::create(&new, &endpoint(0xbb), 1_000).unwrap();
        let decoded_request =
            KeyRotationRequest::decode_text(&request.encode_text().unwrap()).unwrap();
        assert_eq!(decoded_request, request);
        assert_eq!(
            decoded_request.verify(2_000).unwrap().fingerprint(),
            new.fingerprint()
        );

        let stmt = statement(&old, &new, 1, 1_000);
        let decoded = KeyRotationStatement::decode_text(&stmt.encode_text().unwrap()).unwrap();
        assert_eq!(decoded, stmt);
        assert!(KeyRotationStatement::is_statement_text(
            &stmt.encode_text().unwrap()
        ));
        let verified = decoded.verify(2_000).unwrap();
        assert_eq!(verified.old_fingerprint, old.fingerprint());
        assert_eq!(verified.new_fingerprint, new.fingerprint());
        assert_eq!(verified.old_endpoint_id, endpoint(0xaa));
        assert_eq!(verified.new_endpoint_id, endpoint(0xbb));
        assert!(!verified.same_identity);
        assert_eq!(verified.statement_id.len(), 64);
    }

    #[test]
    fn tampering_either_half_fails() {
        let old = Identity::generate();
        let new = Identity::generate();
        let stmt = statement(&old, &new, 1, 1_000);

        // Redirect the successor endpoint: old signature breaks.
        let mut redirected = stmt.clone();
        redirected.new_endpoint_id = endpoint(0xcc);
        assert!(redirected.verify(2_000).is_err());

        // Swap in a stranger's new identity: both signatures
        // were made over the original.
        let stranger = Identity::generate();
        let mut swapped = stmt.clone();
        swapped.new_public_identity_hex = hex_encode(&stranger.public_identity_bytes());
        assert!(swapped.verify(2_000).is_err());

        // Extend the expiry: old signature breaks.
        let mut extended = stmt.clone();
        extended.expires_millis += 1_000;
        assert!(extended.verify(2_000).is_err());

        // A statement signed by a different old key anchors to
        // that key's fingerprint, never to the real contact's.
        let impostor = Identity::generate();
        let forged = statement(&impostor, &new, 1, 1_000);
        assert_ne!(
            forged.verify(2_000).unwrap().old_fingerprint,
            old.fingerprint()
        );
    }

    #[test]
    fn expiry_future_and_no_op_refused() {
        let old = Identity::generate();
        let new = Identity::generate();
        let stmt = statement(&old, &new, 1, 1_000);
        assert!(stmt.verify(stmt.expires_millis + 1).is_err());
        let future = statement(&old, &new, 1, ROTATION_FUTURE_SKEW_MILLIS + 2_000);
        assert!(future.verify(1_999).is_err());

        // Same identity + same endpoint is a no-op.
        let request = KeyRotationRequest::create(&old, &endpoint(0xaa), 1_000).unwrap();
        assert!(
            KeyRotationStatement::issue(
                &old,
                &endpoint(0xaa),
                &request,
                1,
                1_000,
                DEFAULT_ROTATION_TTL_MILLIS,
            )
            .is_err()
        );
        // Sequence and lifetime bounds.
        let request = KeyRotationRequest::create(&new, &endpoint(0xbb), 1_000).unwrap();
        assert!(
            KeyRotationStatement::issue(
                &old,
                &endpoint(0xaa),
                &request,
                0,
                1_000,
                DEFAULT_ROTATION_TTL_MILLIS,
            )
            .is_err()
        );
        assert!(
            KeyRotationStatement::issue(
                &old,
                &endpoint(0xaa),
                &request,
                1,
                1_000,
                MAX_ROTATION_TTL_MILLIS + 1,
            )
            .is_err()
        );
    }

    #[test]
    fn same_identity_endpoint_migration() {
        // Backup restore: identity survives, endpoint changes.
        let identity = Identity::generate();
        let request = KeyRotationRequest::create(&identity, &endpoint(0xbb), 1_000).unwrap();
        let stmt = KeyRotationStatement::issue(
            &identity,
            &endpoint(0xaa),
            &request,
            1,
            1_000,
            DEFAULT_ROTATION_TTL_MILLIS,
        )
        .unwrap();
        let verified = stmt.verify(2_000).unwrap();
        assert!(verified.same_identity);
        assert_eq!(verified.old_fingerprint, verified.new_fingerprint);
    }

    #[test]
    fn book_refuses_rollback_and_fork_idempotent_replay() {
        let old = Identity::generate();
        let new = Identity::generate();
        let other = Identity::generate();
        let mut book = KeyRotationBook::new();

        let first = statement(&old, &new, 2, 1_000).verify(2_000).unwrap();
        assert_eq!(
            book.check_and_record(&first, 2_000),
            KeyRotationDecision::Applied
        );
        assert_eq!(
            book.check_and_record(&first, 3_000),
            KeyRotationDecision::AlreadyApplied
        );

        let rollback = statement(&old, &other, 1, 1_000).verify(2_000).unwrap();
        assert_eq!(
            book.check_and_record(&rollback, 3_000),
            KeyRotationDecision::RejectedRollback
        );

        let fork = statement(&old, &other, 2, 1_500).verify(2_000).unwrap();
        assert_eq!(
            book.check_and_record(&fork, 3_000),
            KeyRotationDecision::RejectedFork
        );
        // The recorded successor is still the first one.
        assert_eq!(
            book.get(&old.fingerprint()).unwrap().new_fingerprint,
            new.fingerprint()
        );

        let next = statement(&old, &other, 3, 2_000).verify(2_500).unwrap();
        assert_eq!(
            book.check_and_record(&next, 3_000),
            KeyRotationDecision::Applied
        );
    }

    #[test]
    fn garbage_text_refused() {
        assert!(KeyRotationStatement::decode_text("hello").is_err());
        assert!(KeyRotationRequest::decode_text("hello").is_err());
        assert!(KeyRotationStatement::decode_text("aether-rotation1:not!base64").is_err());
        let huge = format!("aether-rotation1:{}", "A".repeat(MAX_ROTATION_TEXT_LEN));
        assert!(KeyRotationStatement::decode_text(&huge).is_err());
    }

    #[test]
    fn gossip_frame_round_trip_and_shape_refusals() {
        let old = Identity::generate();
        let new = Identity::generate();
        let text = statement(&old, &new, 1, 1_000).encode_text().unwrap();
        let group = uuid::Uuid::now_v7().to_string();
        let frame = KeyRotationGossipFrame {
            conversation_id: group.clone(),
            statement_text: text.clone(),
            hop: 0,
        };
        let custom = frame.to_custom_frame().unwrap();
        assert_eq!(custom.kind, KEY_ROTATION_GOSSIP_KIND);
        assert_eq!(
            KeyRotationGossipFrame::from_custom_frame(&custom)
                .unwrap()
                .unwrap(),
            frame
        );
        // Other kinds are not ours; malformed shapes refuse.
        let other = CustomFrame {
            kind: "capabilities".to_string(),
            payload_json: "{}".to_string(),
        };
        assert!(
            KeyRotationGossipFrame::from_custom_frame(&other)
                .unwrap()
                .is_none()
        );
        for bad in [
            KeyRotationGossipFrame {
                conversation_id: "not-a-uuid".to_string(),
                statement_text: text.clone(),
                hop: 0,
            },
            KeyRotationGossipFrame {
                conversation_id: group.clone(),
                statement_text: "hello".to_string(),
                hop: 0,
            },
            KeyRotationGossipFrame {
                conversation_id: group,
                statement_text: text,
                hop: MAX_ROTATION_GOSSIP_HOPS + 1,
            },
        ] {
            assert!(bad.to_custom_frame().is_err());
        }
    }

    #[test]
    fn gossip_mailbox_payload_round_trip_and_refusals() {
        let old = Identity::generate();
        let new = Identity::generate();
        let text = statement(&old, &new, 1, 1_000).encode_text().unwrap();
        let custom = KeyRotationGossipFrame {
            conversation_id: uuid::Uuid::now_v7().to_string(),
            statement_text: text,
            hop: 1,
        }
        .to_custom_frame()
        .unwrap();
        let payload = key_rotation_mailbox_payload(&custom).expect("gossip payload");
        assert_eq!(
            parse_key_rotation_mailbox_payload(&payload).expect("parsed"),
            custom
        );
        assert_eq!(
            KEY_ROTATION_MAILBOX_KIND,
            crate::dht_mailbox::MailboxPayloadKind::KeyRotationGossipFrame
        );
        // Non-gossip / malformed frames never enter or
        // leave the mailbox through this path.
        let smuggled = CustomFrame {
            kind: "presence".to_string(),
            payload_json: "{}".to_string(),
        };
        assert!(key_rotation_mailbox_payload(&smuggled).is_none());
        assert!(
            parse_key_rotation_mailbox_payload(&serde_json::to_vec(&smuggled).unwrap()).is_none()
        );
        assert!(parse_key_rotation_mailbox_payload(b"not json").is_none());
        assert!(parse_key_rotation_mailbox_payload(&[]).is_none());
    }

    #[test]
    fn deposit_ttl_follows_statement_expiry() {
        let now = 1_800_000_000_000;
        assert_eq!(
            key_rotation_deposit_ttl_millis(now + 2 * 60 * 60 * 1000, now),
            Some(2 * 60 * 60 * 1000)
        );
        assert_eq!(key_rotation_deposit_ttl_millis(now, now), None);
        assert_eq!(key_rotation_deposit_ttl_millis(now - 1, now), None);
        assert_eq!(
            key_rotation_deposit_ttl_millis(now + 365 * 24 * 60 * 60 * 1000, now),
            Some(crate::dht_mailbox::MAX_MAILBOX_TTL_MILLIS)
        );
    }

    #[test]
    fn gossip_book_dedupes_per_recipient_and_expires() {
        let mut book = KeyRotationGossipBook::new();
        assert!(book.mark_sent("stmt", "group", "alice", 10_000, 1_000));
        assert!(!book.mark_sent("stmt", "group", "alice", 10_000, 2_000));
        // A different recipient / group is a different copy.
        assert!(book.mark_sent("stmt", "group", "bob", 10_000, 2_000));
        assert!(book.mark_sent("stmt", "other", "alice", 10_000, 2_000));
        assert!(book.mark_forwarded("stmt", "group", 10_000, 2_000));
        assert!(!book.mark_forwarded("stmt", "group", 10_000, 3_000));
        assert_eq!(book.len(), 4);
        // Past the statement expiry the guards prune, so a
        // fresh statement reusing ids is not suppressed.
        assert!(book.mark_sent("stmt", "group", "alice", 30_000, 20_000));
        assert_eq!(book.len(), 1);
    }
}
