//! Hybrid signatures for group-call invite / roster frames.
//!
//! Per-leg WebRTC signalling already travels in a hybrid-signed
//! authenticated envelope. The roster-level frames around it did
//! not: an invite (host, group, kind, full member roster) and a
//! roster signal (join / leave / decline / screen-share) were only
//! ratchet-sealed. Ratchet sealing authenticates the pairwise
//! session, but it does not give the recipient a detached,
//! identity-bound statement of *this roster for this call to this
//! recipient*, and a captured plaintext could be re-sealed by its
//! recipient to someone else with the host claim intact.
//!
//! This module closes that gap. Every invite and roster signal is
//! signed per recipient with the sender identity hybrid key
//! (Ed25519 `verify_strict` + ML-DSA-65, both halves required via
//! `aether-crypto`), over a canonical length-prefixed encoding of
//! every field that matters:
//!
//! - invite: domain, call id, group id, call kind, host id,
//!   recipient id, the exact ordered roster, issued / expiry
//!   millis and a fresh nonce;
//! - roster signal: domain, call id, sender id, recipient id,
//!   the signal discriminant and its payload, issued / expiry
//!   millis and a fresh nonce.
//!
//! Verification is fail-closed and uses the peer signing key the
//! session was established against, never a key carried in the
//! frame. Unsigned frames (empty signature), a signature from any
//! other key, a tampered roster / host / recipient / kind /
//! signal, an expired or implausibly long-lived frame, and a
//! roster that is duplicated or missing the
//! host or the recipient are all rejected. The caller additionally
//! remembers accepted `(sender, nonce)` pairs until expiry, so a
//! signed frame cannot be replayed inside its validity window.
//! There is no unsigned fallback: if signing is impossible the
//! frame is not sent.

use std::collections::HashSet;

use aether_crypto::Identity;
use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use aether_media::{GroupCallKind, GroupCallSignal, ModerationOrder, ParticipantPresence}; // slice6
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::app_lock::{from_hex, to_hex};

/// Invite validity: covers the 45 s ring timeout plus delivery
/// slack, and no more — a captured invite dies with the ring.
pub const GROUP_INVITE_SIGNATURE_TTL_MILLIS: u64 = 60_000;
/// Roster-signal validity (join / leave / decline / share).
pub const GROUP_SIGNAL_SIGNATURE_TTL_MILLIS: u64 = 120_000;
/// Clock-skew allowance for a frame issued slightly in the future.
const MAX_FUTURE_SKEW_MILLIS: u64 = 30_000;
/// Peer ids are endpoint ids / fingerprints; anything longer is
/// not a roster member we will sign or accept.
const MAX_PEER_ID_LEN: usize = 256;

const INVITE_DOMAIN: &[u8] = b"aether group invite roster v1";
const SIGNAL_DOMAIN: &[u8] = b"aether group roster signal v1";
const COMMITMENT_DOMAIN: &[u8] = b"aether group roster commitment v1";
const AUTHORSHIP_DOMAIN: &[u8] = b"aether sframe authorship key v1";
/// Authorship-key distribution validity: same window as a
/// roster signal; re-sent fresh on join / media-key rotation,
/// so a captured copy cannot re-pin a key in a later call.
pub const GROUP_AUTHORSHIP_SIGNATURE_TTL_MILLIS: u64 = 120_000;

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

fn write_uuid(out: &mut Vec<u8>, value: Uuid) {
    write_field(out, value.as_bytes());
}

fn valid_peer_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_PEER_ID_LEN
}

fn check_window(
    issued_millis: u64,
    expires_millis: u64,
    max_ttl_millis: u64,
    now_millis: u64,
) -> Result<(), String> {
    if expires_millis <= issued_millis || expires_millis - issued_millis > max_ttl_millis {
        return Err("group frame signature window is implausible".to_string());
    }
    if issued_millis > now_millis.saturating_add(MAX_FUTURE_SKEW_MILLIS) {
        return Err("group frame issued too far in the future".to_string());
    }
    if now_millis >= expires_millis {
        return Err("group frame signature expired".to_string());
    }
    Ok(())
}

fn verify_signature(
    public: &HybridVerifyingKey,
    signing_bytes: &[u8],
    signature_hex: &str,
) -> Result<(), String> {
    if signature_hex.is_empty() {
        return Err("group frame is unsigned".to_string());
    }
    let bytes =
        from_hex(signature_hex).ok_or_else(|| "group frame signature is not hex".to_string())?;
    let signature = HybridSignature::from_bytes(&bytes)
        .map_err(|e| format!("group frame signature malformed: {e}"))?;
    HybridSigningKeypair::verify(public, signing_bytes, &signature)
        .map_err(|_| "group frame hybrid signature verification failed".to_string())
}

/// One recipient-bound, hybrid-signed group-call invite. The
/// signature covers the exact roster the host claims for this
/// call, so a member cannot be added, removed or swapped, the
/// host / group / kind cannot be rewritten, and the invite
/// cannot be forwarded to a different recipient.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedGroupInvite {
    /// Call id shared by every leg.
    pub call_id: Uuid,
    /// Group conversation id, when known.
    pub group_id: Option<Uuid>,
    /// Audio or video (neither has a participant cap).
    pub call_kind: GroupCallKind,
    /// Host peer id (the signer).
    pub host_id: String,
    /// The one device endpoint this copy was signed for.
    pub recipient_id: String,
    /// The roster identity that device belongs to (invite
    /// forking: every device of an invitee identity gets
    /// its own signed copy, the roster names the identity
    /// once). Empty on copies from pre-forking builds,
    /// where the recipient device *is* the identity.
    #[serde(default)]
    pub recipient_identity_id: String,
    /// Full roster peer ids, host included, exact order signed.
    pub members: Vec<String>,
    // slice6: roster-signed moderator set (host + group
    /// owner/admins on the roster). Signed like the roster
    /// itself, so nobody can promote themselves by editing
    /// a copy; empty on pre-moderation copies, where the
    /// host alone moderates.
    #[serde(default)]
    pub moderators: Vec<String>,
    /// Unix millis when the host signed this copy.
    pub issued_millis: u64,
    /// Unix millis after which this copy is dead.
    pub expires_millis: u64,
    /// Fresh per-copy nonce; the recipient remembers it until
    /// expiry so the copy cannot be replayed.
    pub nonce: Uuid,
    /// Hybrid signature (hex) over [`Self::signing_bytes`].
    /// Empty only in the unsigned template the sender fills in
    /// per recipient; an empty signature never verifies.
    pub signature_hex: String,
}

impl SignedGroupInvite {
    /// Unsigned template; [`Self::sign_for`] produces the only
    /// form that may go on the wire.
    #[must_use]
    pub fn unsigned(
        call_id: Uuid,
        group_id: Option<Uuid>,
        call_kind: GroupCallKind,
        host_id: String,
        members: Vec<String>,
    ) -> Self {
        Self {
            call_id,
            group_id,
            call_kind,
            host_id,
            recipient_id: String::new(),
            recipient_identity_id: String::new(),
            members,
            moderators: Vec::new(), // slice6
            issued_millis: 0,
            expires_millis: 0,
            nonce: Uuid::nil(),
            signature_hex: String::new(),
        }
    }

    /// Canonical bytes the hybrid signature covers.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_field(&mut out, INVITE_DOMAIN);
        write_uuid(&mut out, self.call_id);
        match self.group_id {
            Some(group_id) => {
                write_field(&mut out, &[1]);
                write_uuid(&mut out, group_id);
            }
            None => write_field(&mut out, &[0]),
        }
        write_field(
            &mut out,
            match self.call_kind {
                GroupCallKind::Audio => b"audio".as_slice(),
                GroupCallKind::Video => b"video".as_slice(),
            },
        );
        write_str(&mut out, &self.host_id);
        write_str(&mut out, &self.recipient_id);
        // Only forked copies (device != identity) carry the
        // identity field, so a primary-addressed copy signs
        // byte-identically to a pre-forking build's copy and
        // mixed-version rings keep verifying.
        if !self.recipient_identity_id.is_empty() {
            write_str(&mut out, &self.recipient_identity_id);
        }
        write_u64(
            &mut out,
            u64::try_from(self.members.len()).unwrap_or(u64::MAX),
        );
        for member in &self.members {
            write_str(&mut out, member);
        }
        // slice6: moderator set signed when present; an
        // empty set signs byte-identically to a
        // pre-moderation copy, and adding moderators to a
        // signed copy breaks its signature.
        if !self.moderators.is_empty() {
            write_field(&mut out, b"moderators");
            write_u64(
                &mut out,
                u64::try_from(self.moderators.len()).unwrap_or(u64::MAX),
            );
            for moderator in &self.moderators {
                write_str(&mut out, moderator);
            }
        }
        write_u64(&mut out, self.issued_millis);
        write_u64(&mut out, self.expires_millis);
        write_uuid(&mut out, self.nonce);
        out
    }

    /// Roster commitment: BLAKE3 over everything that defines
    /// *which call this roster belongs to* (call, group, kind,
    /// host, exact ordered members) and nothing per-copy
    /// (recipient, nonce, validity window). Every honest copy
    /// of one invite therefore carries the same commitment,
    /// whoever it was signed for — the value roster gossip
    /// compares. A host who signs a different roster for the
    /// same call produces a different commitment, and the two
    /// signed copies together are the equivocation proof (see
    /// `roster_gossip_app`).
    #[must_use]
    pub fn roster_commitment(&self) -> String {
        let mut out = Vec::new();
        write_field(&mut out, COMMITMENT_DOMAIN);
        write_uuid(&mut out, self.call_id);
        match self.group_id {
            Some(group_id) => {
                write_field(&mut out, &[1]);
                write_uuid(&mut out, group_id);
            }
            None => write_field(&mut out, &[0]),
        }
        write_field(
            &mut out,
            match self.call_kind {
                GroupCallKind::Audio => b"audio".as_slice(),
                GroupCallKind::Video => b"video".as_slice(),
            },
        );
        write_str(&mut out, &self.host_id);
        write_u64(
            &mut out,
            u64::try_from(self.members.len()).unwrap_or(u64::MAX),
        );
        for member in &self.members {
            write_str(&mut out, member);
        }
        // slice6: moderator set is part of which roster
        // this is; conflicting moderator sets equivocate.
        if !self.moderators.is_empty() {
            write_field(&mut out, b"moderators");
            for moderator in &self.moderators {
                write_str(&mut out, moderator);
            }
        }
        aether_crypto::blake3_hex(&out)
    }

    /// Verify this copy as *evidence*: the host really signed
    /// this roster for the named recipient. Unlike
    /// [`Self::verify`] the recipient need not be us and the
    /// copy need not still be live — a signed statement stays
    /// proof of what the host claimed after its ring window
    /// closes, which is exactly what equivocation detection
    /// needs. The validity window must still be plausible
    /// (bounded TTL), so a forged far-future copy cannot be
    /// planted as evidence.
    ///
    /// # Errors
    ///
    /// Returns the reason on any failed check.
    #[allow(dead_code)]
    pub fn verify_evidence(&self, public: &HybridVerifyingKey) -> Result<(), String> {
        self.validate_roster()?;
        if self.expires_millis <= self.issued_millis
            || self.expires_millis - self.issued_millis > GROUP_INVITE_SIGNATURE_TTL_MILLIS
        {
            return Err("group invite evidence window is implausible".to_string());
        }
        verify_signature(public, &self.signing_bytes(), &self.signature_hex)
    }

    /// The roster identity this copy was signed for: the
    /// explicit identity on forked copies, the recipient
    /// device itself on pre-forking copies.
    #[must_use]
    pub fn recipient_identity(&self) -> &str {
        if self.recipient_identity_id.is_empty() {
            &self.recipient_id
        } else {
            &self.recipient_identity_id
        }
    }

    fn validate_roster(&self) -> Result<(), String> {
        if !valid_peer_id(&self.host_id)
            || !valid_peer_id(&self.recipient_id)
            || !valid_peer_id(self.recipient_identity())
        {
            return Err("group invite host/recipient id invalid".to_string());
        }
        if self.host_id == self.recipient_identity() {
            return Err("group invite addressed to its host".to_string());
        }
        // No participant cap: any roster size signs and
        // verifies; the relay tree absorbs growth in depth.
        if self.members.len() < 2 {
            return Err("group invite roster too small".to_string());
        }
        let mut seen = HashSet::with_capacity(self.members.len());
        for member in &self.members {
            if !valid_peer_id(member) || !seen.insert(member.as_str()) {
                return Err("group invite roster has an invalid/duplicate member".to_string());
            }
        }
        if !seen.contains(self.host_id.as_str()) || !seen.contains(self.recipient_identity()) {
            return Err("group invite roster misses host or recipient".to_string());
        }
        // slice6: moderators must be roster members, once.
        let mut moderator_seen = HashSet::with_capacity(self.moderators.len());
        for moderator in &self.moderators {
            if !seen.contains(moderator.as_str()) || !moderator_seen.insert(moderator.as_str()) {
                return Err("group invite moderator is not a roster member".to_string());
            }
        }
        Ok(())
    }

    /// Sign this invite for one recipient. Fresh nonce and
    /// validity window on every copy, so fan-out copies are
    /// independent and none can be forwarded.
    ///
    /// # Errors
    ///
    /// Returns the reason when the roster itself is invalid;
    /// the caller must not send anything in that case.
    #[allow(dead_code)]
    pub fn sign_for(
        &mut self,
        identity: &Identity,
        recipient_id: &str,
        now_millis: u64,
    ) -> Result<(), String> {
        self.sign_for_device(identity, recipient_id, recipient_id, now_millis)
    }

    /// Sign this invite for one *device* of a roster
    /// identity (invite forking). The roster keeps naming
    /// the identity once; the signed copy binds the exact
    /// device endpoint it may ring, so it cannot be
    /// forwarded to the identity's other devices or anyone
    /// else.
    ///
    /// # Errors
    ///
    /// Returns the reason when the roster itself is invalid;
    /// the caller must not send anything in that case.
    pub fn sign_for_device(
        &mut self,
        identity: &Identity,
        recipient_device_id: &str,
        recipient_identity_id: &str,
        now_millis: u64,
    ) -> Result<(), String> {
        self.recipient_id = recipient_device_id.to_string();
        self.recipient_identity_id = if recipient_device_id == recipient_identity_id {
            String::new()
        } else {
            recipient_identity_id.to_string()
        };
        self.issued_millis = now_millis;
        self.expires_millis = now_millis.saturating_add(GROUP_INVITE_SIGNATURE_TTL_MILLIS);
        self.nonce = Uuid::now_v7();
        self.validate_roster()?;
        self.signature_hex = to_hex(&identity.sign(&self.signing_bytes()).to_bytes());
        Ok(())
    }

    /// Verify against the host signing key the session was
    /// established with. `expected_host_id` is the authenticated
    /// frame sender and `expected_recipient_id` is us: the signed
    /// claims must match both exactly.
    ///
    /// # Errors
    ///
    /// Returns the reason on any failed check; the caller drops
    /// the invite and does not ring.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn verify(
        &self,
        public: &HybridVerifyingKey,
        expected_host_id: &str,
        expected_recipient_id: &str,
        now_millis: u64,
    ) -> Result<(), String> {
        self.verify_for_device(
            public,
            expected_host_id,
            expected_recipient_id,
            expected_recipient_id,
            now_millis,
        )
    }

    /// Verify a forked copy: `expected_host_id` is the host
    /// *identity* (the caller has already bound the frame
    /// sender device to it through the signed device list),
    /// `expected_recipient_device_id` is this endpoint and
    /// `expected_recipient_identity_id` is our identity —
    /// the signed claims must match all three exactly, so a
    /// copy signed for our phone cannot ring our tablet and
    /// a copy naming another identity cannot ring us.
    ///
    /// # Errors
    ///
    /// Returns the reason on any failed check; the caller
    /// drops the invite and does not ring.
    pub fn verify_for_device(
        &self,
        public: &HybridVerifyingKey,
        expected_host_id: &str,
        expected_recipient_device_id: &str,
        expected_recipient_identity_id: &str,
        now_millis: u64,
    ) -> Result<(), String> {
        if self.host_id != expected_host_id {
            return Err("group invite host is not the frame sender".to_string());
        }
        if self.recipient_id != expected_recipient_device_id
            || self.recipient_identity() != expected_recipient_identity_id
        {
            return Err("group invite signed for a different recipient".to_string());
        }
        self.validate_roster()?;
        check_window(
            self.issued_millis,
            self.expires_millis,
            GROUP_INVITE_SIGNATURE_TTL_MILLIS,
            now_millis,
        )?;
        verify_signature(public, &self.signing_bytes(), &self.signature_hex)
    }
}

/// One recipient-bound, hybrid-signed roster signal (join /
/// leave / decline / screen-share). Signing these matters as
/// much as the invite: a forged or replayed `Leave` / `Decline`
/// tears down a leg or cancels a ringing invite, and a forged
/// `Join` admits a participant the roster never agreed to.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedGroupSignal {
    /// Call id this signal belongs to.
    pub call_id: Uuid,
    /// Sender peer id (the signer).
    pub sender_id: String,
    /// The one peer this copy was signed for.
    pub recipient_id: String,
    /// The roster signal itself.
    pub signal: GroupCallSignal,
    /// Unix millis when the sender signed this copy.
    pub issued_millis: u64,
    /// Unix millis after which this copy is dead.
    pub expires_millis: u64,
    /// Fresh per-copy nonce (replay cache key with the sender).
    pub nonce: Uuid,
    /// Hybrid signature (hex) over [`Self::signing_bytes`].
    pub signature_hex: String,
}

impl SignedGroupSignal {
    /// Unsigned template; [`Self::sign_for`] produces the only
    /// form that may go on the wire.
    #[must_use]
    pub fn unsigned(call_id: Uuid, signal: GroupCallSignal) -> Self {
        Self {
            call_id,
            sender_id: String::new(),
            recipient_id: String::new(),
            signal,
            issued_millis: 0,
            expires_millis: 0,
            nonce: Uuid::nil(),
            signature_hex: String::new(),
        }
    }

    /// Canonical bytes the hybrid signature covers.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_field(&mut out, SIGNAL_DOMAIN);
        write_uuid(&mut out, self.call_id);
        write_str(&mut out, &self.sender_id);
        write_str(&mut out, &self.recipient_id);
        match &self.signal {
            GroupCallSignal::Invite { call_id, kind } => {
                write_field(&mut out, b"invite");
                write_uuid(&mut out, *call_id);
                write_field(
                    &mut out,
                    match kind {
                        GroupCallKind::Audio => b"audio".as_slice(),
                        GroupCallKind::Video => b"video".as_slice(),
                    },
                );
            }
            GroupCallSignal::Join => write_field(&mut out, b"join"),
            GroupCallSignal::Ringing => write_field(&mut out, b"ringing"),
            GroupCallSignal::Leave => write_field(&mut out, b"leave"),
            GroupCallSignal::Decline => write_field(&mut out, b"decline"),
            GroupCallSignal::ScreenShare { sharing } => {
                write_field(&mut out, b"screen_share");
                write_field(&mut out, &[u8::from(*sharing)]);
            }
            GroupCallSignal::MediaState {
                muted,
                video_on,
                hand_raised,
                recording,
            } => {
                write_field(&mut out, b"media_state");
                write_field(
                    &mut out,
                    &[
                        u8::from(*muted),
                        u8::from(*video_on),
                        u8::from(*hand_raised),
                        u8::from(*recording),
                    ],
                );
            }
            // slice6: moderation order + presence, signed
            // exactly (kind, target, flag).
            GroupCallSignal::Moderation { order } => {
                write_field(&mut out, b"moderation");
                match order {
                    ModerationOrder::MuteRequest { target } => {
                        write_field(&mut out, b"mute_request");
                        write_str(&mut out, target);
                    }
                    ModerationOrder::Kick { target } => {
                        write_field(&mut out, b"kick");
                        write_str(&mut out, target);
                    }
                    ModerationOrder::LowerHand { target } => {
                        write_field(&mut out, b"lower_hand");
                        write_str(&mut out, target);
                    }
                    ModerationOrder::Pin { target, pinned } => {
                        write_field(&mut out, b"pin");
                        write_str(&mut out, target);
                        write_field(&mut out, &[u8::from(*pinned)]);
                    }
                }
            }
            GroupCallSignal::Presence { presence } => {
                write_field(&mut out, b"presence");
                write_field(
                    &mut out,
                    match presence {
                        ParticipantPresence::Active => b"active".as_slice(),
                        ParticipantPresence::SteppedAway => b"stepped_away".as_slice(),
                        ParticipantPresence::Detached => b"detached".as_slice(),
                    },
                );
            }
        }
        write_u64(&mut out, self.issued_millis);
        write_u64(&mut out, self.expires_millis);
        write_uuid(&mut out, self.nonce);
        out
    }

    fn validate_ids(&self) -> Result<(), String> {
        if !valid_peer_id(&self.sender_id)
            || !valid_peer_id(&self.recipient_id)
            || self.sender_id == self.recipient_id
        {
            return Err("group signal sender/recipient id invalid".to_string());
        }
        Ok(())
    }

    /// Sign this signal for one recipient, fresh nonce/window.
    ///
    /// # Errors
    ///
    /// Returns the reason when the ids are invalid; the caller
    /// must not send anything in that case.
    pub fn sign_for(
        &mut self,
        identity: &Identity,
        sender_id: &str,
        recipient_id: &str,
        now_millis: u64,
    ) -> Result<(), String> {
        self.sender_id = sender_id.to_string();
        self.recipient_id = recipient_id.to_string();
        self.issued_millis = now_millis;
        self.expires_millis = now_millis.saturating_add(GROUP_SIGNAL_SIGNATURE_TTL_MILLIS);
        self.nonce = Uuid::now_v7();
        self.validate_ids()?;
        self.signature_hex = to_hex(&identity.sign(&self.signing_bytes()).to_bytes());
        Ok(())
    }

    /// Verify against the sender signing key the session was
    /// established with; signed sender/recipient must match the
    /// authenticated frame sender and us exactly.
    ///
    /// # Errors
    ///
    /// Returns the reason on any failed check; the caller drops
    /// the signal.
    pub fn verify(
        &self,
        public: &HybridVerifyingKey,
        expected_sender_id: &str,
        expected_recipient_id: &str,
        now_millis: u64,
    ) -> Result<(), String> {
        if self.sender_id != expected_sender_id {
            return Err("group signal sender is not the frame sender".to_string());
        }
        if self.recipient_id != expected_recipient_id {
            return Err("group signal signed for a different recipient".to_string());
        }
        self.validate_ids()?;
        check_window(
            self.issued_millis,
            self.expires_millis,
            GROUP_SIGNAL_SIGNATURE_TTL_MILLIS,
            now_millis,
        )?;
        verify_signature(public, &self.signing_bytes(), &self.signature_hex)
    }
}

/// One recipient-bound, hybrid-signed `SFrame` authorship-key
/// announcement: the sender's per-call ephemeral Ed25519
/// public key, bound by their hybrid identity to exactly
/// this call, sender and recipient. Receivers pin the key
/// for the sender; per-frame authorship signatures under it
/// then stop a roster member sealing media as someone else
/// (see `aether_media::sframe`). The ephemeral secret never
/// leaves the sender and dies with the call, so compromise
/// is not identity compromise.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedAuthorshipKey {
    /// Call id this key authors media for.
    pub call_id: Uuid,
    /// Sender peer id (the signer and media author).
    pub sender_id: String,
    /// The one peer this copy was signed for.
    pub recipient_id: String,
    /// Ephemeral Ed25519 verifying key, hex (32 bytes).
    pub authorship_key_hex: String,
    /// Unix millis when the sender signed this copy.
    pub issued_millis: u64,
    /// Unix millis after which this copy is dead.
    pub expires_millis: u64,
    /// Fresh per-copy nonce; the recipient remembers it until
    /// expiry so the copy cannot be replayed.
    pub nonce: Uuid,
    /// Hybrid signature (hex) over [`Self::signing_bytes`].
    /// Empty only in the unsigned template; never verifies.
    pub signature_hex: String,
}

impl SignedAuthorshipKey {
    /// Unsigned template; [`Self::sign_for`] produces the only
    /// form that may go on the wire.
    #[must_use]
    pub fn unsigned(call_id: Uuid, authorship_key: [u8; 32]) -> Self {
        Self {
            call_id,
            sender_id: String::new(),
            recipient_id: String::new(),
            authorship_key_hex: to_hex(&authorship_key),
            issued_millis: 0,
            expires_millis: 0,
            nonce: Uuid::nil(),
            signature_hex: String::new(),
        }
    }

    /// Canonical bytes the hybrid signature covers.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_field(&mut out, AUTHORSHIP_DOMAIN);
        write_uuid(&mut out, self.call_id);
        write_str(&mut out, &self.sender_id);
        write_str(&mut out, &self.recipient_id);
        write_str(&mut out, &self.authorship_key_hex);
        write_u64(&mut out, self.issued_millis);
        write_u64(&mut out, self.expires_millis);
        write_uuid(&mut out, self.nonce);
        out
    }

    /// The announced authorship key, when well-formed hex of
    /// exactly 32 bytes. Validity as an Ed25519 point (weak /
    /// small-order refusal) is checked at pin time by
    /// `SframeAuthorshipConfig::apply`.
    #[must_use]
    pub fn authorship_key(&self) -> Option<[u8; 32]> {
        from_hex(&self.authorship_key_hex)?.try_into().ok()
    }

    fn validate(&self) -> Result<(), String> {
        if !valid_peer_id(&self.sender_id)
            || !valid_peer_id(&self.recipient_id)
            || self.sender_id == self.recipient_id
        {
            return Err("authorship key sender/recipient id invalid".to_string());
        }
        if self.authorship_key().is_none() {
            return Err("authorship key is not 32-byte hex".to_string());
        }
        Ok(())
    }

    /// Sign this announcement for one recipient, fresh
    /// nonce/window.
    ///
    /// # Errors
    ///
    /// Returns the reason when the ids/key are invalid; the
    /// caller must not send anything in that case.
    pub fn sign_for(
        &mut self,
        identity: &Identity,
        sender_id: &str,
        recipient_id: &str,
        now_millis: u64,
    ) -> Result<(), String> {
        self.sender_id = sender_id.to_string();
        self.recipient_id = recipient_id.to_string();
        self.issued_millis = now_millis;
        self.expires_millis = now_millis.saturating_add(GROUP_AUTHORSHIP_SIGNATURE_TTL_MILLIS);
        self.nonce = Uuid::now_v7();
        self.validate()?;
        self.signature_hex = to_hex(&identity.sign(&self.signing_bytes()).to_bytes());
        Ok(())
    }

    /// Verify against the sender signing key the session was
    /// established with; signed sender/recipient must match
    /// the authenticated frame sender and us exactly.
    ///
    /// # Errors
    ///
    /// Returns the reason on any failed check; the caller
    /// drops the announcement and pins nothing.
    pub fn verify(
        &self,
        public: &HybridVerifyingKey,
        expected_sender_id: &str,
        expected_recipient_id: &str,
        now_millis: u64,
    ) -> Result<(), String> {
        if self.sender_id != expected_sender_id {
            return Err("authorship key sender is not the frame sender".to_string());
        }
        if self.recipient_id != expected_recipient_id {
            return Err("authorship key signed for a different recipient".to_string());
        }
        self.validate()?;
        check_window(
            self.issued_millis,
            self.expires_millis,
            GROUP_AUTHORSHIP_SIGNATURE_TTL_MILLIS,
            now_millis,
        )?;
        verify_signature(public, &self.signing_bytes(), &self.signature_hex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_000_000;

    fn invite() -> (Identity, SignedGroupInvite) {
        let host = Identity::generate();
        let mut invite = SignedGroupInvite::unsigned(
            Uuid::now_v7(),
            Some(Uuid::now_v7()),
            GroupCallKind::Video,
            "host".to_string(),
            vec!["host".into(), "alice".into(), "bob".into()],
        );
        invite.sign_for(&host, "alice", NOW).unwrap();
        (host, invite)
    }

    #[test]
    fn forked_invite_copy_binds_device_and_identity() {
        let host = Identity::generate();
        let public = host.signing_public();
        let mut invite = SignedGroupInvite::unsigned(
            Uuid::now_v7(),
            Some(Uuid::now_v7()),
            GroupCallKind::Audio,
            "host".to_string(),
            vec!["host".into(), "alice".into(), "bob".into()],
        );
        // Alice's tablet: roster names alice once, the copy
        // is bound to the tablet endpoint.
        invite
            .sign_for_device(&host, "alice-tablet", "alice", NOW)
            .unwrap();
        invite
            .verify_for_device(&public, "host", "alice-tablet", "alice", NOW)
            .unwrap();
        // The tablet copy cannot ring alice's phone, and a
        // copy naming bob's identity cannot ring alice.
        assert!(
            invite
                .verify_for_device(&public, "host", "alice", "alice", NOW)
                .is_err()
        );
        assert!(
            invite
                .verify_for_device(&public, "host", "alice-tablet", "bob", NOW)
                .is_err()
        );
        // Evidence verification accepts the forked copy too
        // (roster gossip / equivocation proof).
        invite.verify_evidence(&public).unwrap();
        // A device of an identity not on the roster cannot
        // be signed for at all.
        let mut stranger = invite.clone();
        assert!(
            stranger
                .sign_for_device(&host, "mallory-tablet", "mallory", NOW)
                .is_err()
        );
    }

    #[test]
    fn signed_invite_verifies_for_its_recipient_only() {
        let (host, invite) = invite();
        let public = host.signing_public();
        invite.verify(&public, "host", "alice", NOW).unwrap();
        // Forwarded copy: signed for alice, presented to bob.
        assert!(invite.verify(&public, "host", "bob", NOW).is_err());
        // Claimed host is not the authenticated sender.
        assert!(invite.verify(&public, "mallory", "alice", NOW).is_err());
        // A stranger's key never verifies the host's roster.
        let stranger = Identity::generate();
        assert!(
            invite
                .verify(&stranger.signing_public(), "host", "alice", NOW)
                .is_err()
        );
    }

    #[test]
    fn invite_roster_tampering_breaks_the_signature() {
        let (host, invite) = invite();
        let public = host.signing_public();
        let mut added = invite.clone();
        added.members.push("mallory".into());
        assert!(added.verify(&public, "host", "alice", NOW).is_err());
        let mut removed = invite.clone();
        removed.members.retain(|m| m != "bob");
        assert!(removed.verify(&public, "host", "alice", NOW).is_err());
        let mut swapped = invite.clone();
        swapped.members.swap(1, 2);
        assert!(swapped.verify(&public, "host", "alice", NOW).is_err());
        let mut kind = invite.clone();
        kind.call_kind = GroupCallKind::Audio;
        assert!(kind.verify(&public, "host", "alice", NOW).is_err());
        let mut group = invite.clone();
        group.group_id = Some(Uuid::now_v7());
        assert!(group.verify(&public, "host", "alice", NOW).is_err());
        let mut call = invite;
        call.call_id = Uuid::now_v7();
        assert!(call.verify(&public, "host", "alice", NOW).is_err());
    }

    #[test]
    fn unsigned_expired_invites_rejected_large_roster_ok() {
        let (host, invite) = invite();
        let public = host.signing_public();
        let mut unsigned = invite.clone();
        unsigned.signature_hex.clear();
        assert!(unsigned.verify(&public, "host", "alice", NOW).is_err());
        assert!(
            invite
                .verify(
                    &public,
                    "host",
                    "alice",
                    NOW + GROUP_INVITE_SIGNATURE_TTL_MILLIS
                )
                .is_err()
        );
        // Large rosters sign fine: no fixed participant limit.
        let mut large = SignedGroupInvite::unsigned(
            Uuid::now_v7(),
            None,
            GroupCallKind::Video,
            "host".into(),
            std::iter::once("host".to_string())
                .chain(std::iter::once("alice".to_string()))
                .chain((0..60).map(|i| format!("peer{i}")))
                .collect(),
        );
        assert!(large.sign_for(&host, "alice", NOW).is_ok());
        // Duplicate roster member: signing refuses.
        let mut duplicate = SignedGroupInvite::unsigned(
            Uuid::now_v7(),
            None,
            GroupCallKind::Audio,
            "host".into(),
            vec!["host".into(), "alice".into(), "alice".into()],
        );
        assert!(duplicate.sign_for(&host, "alice", NOW).is_err());
    }

    #[test]
    fn signed_roster_signal_binds_sender_recipient_and_payload() {
        let alice = Identity::generate();
        let call_id = Uuid::now_v7();
        let mut signal = SignedGroupSignal::unsigned(call_id, GroupCallSignal::Leave);
        signal.sign_for(&alice, "alice", "host", NOW).unwrap();
        let public = alice.signing_public();
        signal.verify(&public, "alice", "host", NOW).unwrap();
        // Leave rewritten as Join, or replayed to another member.
        let mut joined = signal.clone();
        joined.signal = GroupCallSignal::Join;
        assert!(joined.verify(&public, "alice", "host", NOW).is_err());
        // Ringing ack is its own signed payload, not a Join.
        let mut ringing = SignedGroupSignal::unsigned(call_id, GroupCallSignal::Ringing);
        ringing.sign_for(&alice, "alice", "host", NOW).unwrap();
        ringing.verify(&public, "alice", "host", NOW).unwrap();
        ringing.signal = GroupCallSignal::Join;
        assert!(ringing.verify(&public, "alice", "host", NOW).is_err());
        assert!(signal.verify(&public, "alice", "bob", NOW).is_err());
        assert!(signal.verify(&public, "bob", "host", NOW).is_err());
        // Screen-share payload is inside the signature too.
        let mut share =
            SignedGroupSignal::unsigned(call_id, GroupCallSignal::ScreenShare { sharing: true });
        share.sign_for(&alice, "alice", "host", NOW).unwrap();
        let mut stopped = share.clone();
        stopped.signal = GroupCallSignal::ScreenShare { sharing: false };
        assert!(stopped.verify(&public, "alice", "host", NOW).is_err());
        // Expired / unsigned copies are dead.
        assert!(
            signal
                .verify(
                    &public,
                    "alice",
                    "host",
                    NOW + GROUP_SIGNAL_SIGNATURE_TTL_MILLIS
                )
                .is_err()
        );
        let mut unsigned = signal;
        unsigned.signature_hex.clear();
        assert!(unsigned.verify(&public, "alice", "host", NOW).is_err());
    }
    #[test]
    fn signed_authorship_key_binds_call_sender_recipient_and_key() {
        let alice = Identity::generate();
        let call_id = Uuid::now_v7();
        let mut frame = SignedAuthorshipKey::unsigned(call_id, [7_u8; 32]);
        frame.sign_for(&alice, "alice", "bob", NOW).unwrap();
        let public = alice.signing_public();
        frame.verify(&public, "alice", "bob", NOW).unwrap();
        assert_eq!(frame.authorship_key(), Some([7_u8; 32]));
        // Forwarded to another recipient, claimed by another
        // sender, or with the key / call swapped: all dead.
        assert!(frame.verify(&public, "alice", "carol", NOW).is_err());
        assert!(frame.verify(&public, "mallory", "bob", NOW).is_err());
        let mut swapped_key = frame.clone();
        swapped_key.authorship_key_hex = to_hex(&[9_u8; 32]);
        assert!(swapped_key.verify(&public, "alice", "bob", NOW).is_err());
        let mut swapped_call = frame.clone();
        swapped_call.call_id = Uuid::now_v7();
        assert!(swapped_call.verify(&public, "alice", "bob", NOW).is_err());
        // Expired / unsigned copies are dead; malformed key
        // never signs.
        assert!(
            frame
                .verify(
                    &public,
                    "alice",
                    "bob",
                    NOW + GROUP_AUTHORSHIP_SIGNATURE_TTL_MILLIS
                )
                .is_err()
        );
        let mut unsigned = frame;
        unsigned.signature_hex.clear();
        assert!(unsigned.verify(&public, "alice", "bob", NOW).is_err());
        let mut bad = SignedAuthorshipKey::unsigned(call_id, [7_u8; 32]);
        bad.authorship_key_hex = "zz".to_string();
        assert!(bad.sign_for(&alice, "alice", "bob", NOW).is_err());
    }

    #[test]
    fn commitment_matches_across_recipients_and_evidence_verifies() {
        let (host, alice_copy) = invite();
        let public = host.signing_public();
        // Bob's copy: different recipient, nonce and window,
        // same roster — same commitment.
        let mut bob_copy = SignedGroupInvite::unsigned(
            alice_copy.call_id,
            alice_copy.group_id,
            alice_copy.call_kind,
            "host".into(),
            alice_copy.members.clone(),
        );
        bob_copy.sign_for(&host, "bob", NOW + 5_000).unwrap();
        assert_eq!(alice_copy.roster_commitment(), bob_copy.roster_commitment());
        // Evidence verification accepts another recipient's
        // copy, even after its ring window closed.
        bob_copy.verify_evidence(&public).unwrap();
        assert!(
            bob_copy
                .verify(&public, "host", "alice", NOW + 5_000)
                .is_err()
        );
        // A different roster is a different commitment.
        let mut split = SignedGroupInvite::unsigned(
            alice_copy.call_id,
            alice_copy.group_id,
            alice_copy.call_kind,
            "host".into(),
            vec!["host".into(), "alice".into(), "mallory".into()],
        );
        split.sign_for(&host, "alice", NOW).unwrap();
        assert_ne!(alice_copy.roster_commitment(), split.roster_commitment());
        split.verify_evidence(&public).unwrap();
        // Tampered evidence never verifies.
        let mut forged = split;
        forged.members[2] = "bob".into();
        assert!(forged.verify_evidence(&public).is_err());
    }
}
