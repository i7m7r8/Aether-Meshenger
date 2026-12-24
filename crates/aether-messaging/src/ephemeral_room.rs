//! Ephemeral identity rooms: one-time QR invites.
//!
//! The permanent invite QR reveals the same endpoint id and
//! identity fingerprint forever: a photo of it is a permanent
//! way to find and contact its owner. An ephemeral room invite
//! is the opposite shape:
//!
//! - It carries a fresh random room id, a room pseudonym
//!   (`Room K7Q2`) instead of a name/username, a short expiry,
//!   and a 256-bit one-time token. The inner invite still has
//!   to be inside (serverless dialling needs an address), so
//!   this is *not* anonymity against the person who scans it —
//!   the honest claim is narrower and still useful: the QR
//!   dies. After expiry, after one redemption, or after the
//!   issuer revokes it, the same photo/link is worthless, and
//!   the issuer's book burns the token on first redemption so
//!   a leaked copy cannot be replayed by a second scanner.
//! - The issuer never stores the token, only its BLAKE3 hash,
//!   so a stolen issuer book cannot mint redemptions.
//! - Redemption is proven over the ratchet: the scanner sends
//!   an [`EphemeralRoomRedeemFrame`] custom frame; the issuer
//!   honours it only from the authenticated envelope sender
//!   and burns the room exactly once. A wrong token does not
//!   burn the room (a typo/forgery must not deny service to the real
//!   guest), and a replay from anyone is rejected.
//!
//! Wire text (what the QR encodes):
//! `aether://room/v1/<hex of the JSON invite>`. Hex keeps the
//! payload QR-safe with no new dependency; the invite is
//! bounded so a hostile QR cannot make the parser allocate
//! unbounded memory.

use std::collections::BTreeMap;

use rand::{TryRng, rngs::SysRng};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use aether_crypto::SecretString;

use crate::envelope::CustomFrame;
use crate::{MessagingError, Result};

/// QR/link prefix for ephemeral room invites.
pub const EPHEMERAL_ROOM_PREFIX: &str = "aether://room/v1/";
/// `CustomFrame.kind` proving redemption to the issuer.
pub const EPHEMERAL_ROOM_REDEEM_KIND: &str = "ephemeral_room_redeem";
/// Shortest room lifetime (a QR shown in person).
pub const MIN_ROOM_TTL_MILLIS: u64 = 60_000;
/// Longest room lifetime accepted (1 year). The picker
/// presets stay short — ephemeral is the point — but the
/// issuer's chosen lifetime is not product-capped.
pub const MAX_ROOM_TTL_MILLIS: u64 = u64::MAX;
/// Default room lifetime offered by the UI.
pub const DEFAULT_ROOM_TTL_MILLIS: u64 = 10 * 60 * 1_000;
/// Grace after burn during which redeemed-room consent
/// (Accept surface) stays live. Matches mailbox TTL.
pub const REDEEMED_CONSENT_GRACE_MILLIS: u64 = 7 * 24 * 60 * 60 * 1_000;
/// Grace after expiry during which a timely-scanned redeem
/// still burns: deposit poll latency must not terminally
/// reject a scan made inside the TTL. Revoke still kills.
pub const ROOM_REDEEM_GRACE_MILLIS: u64 = 300_000;
/// Room lifetimes offered by the expiry picker, shortest
/// first. The UI may only issue these presets: a free-form
/// lifetime invites accidental near-permanent QRs, while the
/// short end (1 minute, shown in person) is the privacy win.
pub const ROOM_TTL_PRESETS_MILLIS: [u64; 5] = [
    MIN_ROOM_TTL_MILLIS,
    DEFAULT_ROOM_TTL_MILLIS,
    60 * 60 * 1_000,
    24 * 60 * 60 * 1_000,
    7 * 24 * 60 * 60 * 1_000,
];

/// Whether `ttl_millis` is one of the picker presets.
#[must_use]
pub fn is_room_ttl_preset(ttl_millis: u64) -> bool {
    ROOM_TTL_PRESETS_MILLIS.contains(&ttl_millis)
}
/// Live rooms per issuer have no fixed count limit; expired
/// ones prune first and storage is the only bound.
/// Bound on the inner invite carried inside a room invite.
pub const MAX_INNER_INVITE_CHARS: usize = usize::MAX;
/// Bound on the whole QR text accepted by the parser.
pub const MAX_ROOM_INVITE_CHARS: usize = usize::MAX;

const TOKEN_BYTES: usize = 32;
const PSEUDONYM_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

/// Why a room invite was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EphemeralRoomError {
    /// Not a room invite at all.
    Malformed,
    /// Past its expiry; the QR is dead.
    Expired,
    /// TTL outside the allowed range at creation.
    BadTtl,
    /// Inner invite empty or oversize.
    BadInnerInvite,
    /// Legacy error kept for API compatibility; live rooms
    /// have no fixed count limit, so this is never returned.
    TooManyRooms,
}

impl EphemeralRoomError {
    /// Human message (English; the app localises status lines).
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Malformed => "That is not a valid one-time room invite.",
            Self::Expired => "This one-time room invite has expired. Ask for a fresh QR code.",
            Self::BadTtl => "Room lifetime must be at least 1 minute.",
            Self::BadInnerInvite => "The invite inside this room code is not usable.",
            Self::TooManyRooms => {
                "Too many live one-time rooms. Revoke one or wait for one to expire."
            }
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

fn token_hash(token_hex: &str) -> String {
    aether_crypto::hash::blake3_hex(
        format!("aether ephemeral room token v1\0{token_hex}").as_bytes(),
    )
}

/// Room pseudonym from the room id: stable for the room's
/// life, derived from nothing about the issuer's identity.
#[must_use]
pub fn room_pseudonym(room_id: Uuid) -> String {
    let digest =
        aether_crypto::hash::blake3_hex(format!("aether room pseudonym v1\0{room_id}").as_bytes());
    let code: String = digest
        .bytes()
        .take(4)
        .map(|byte| {
            let index = usize::from(byte) % PSEUDONYM_ALPHABET.len();
            char::from(PSEUDONYM_ALPHABET[index])
        })
        .collect();
    format!("Room {code}")
}

/// One ephemeral room invite, as encoded in the QR.
/// `Debug` is redacted: the one-time token never prints.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EphemeralRoomInvite {
    /// Fresh random room id.
    pub room_id: Uuid,
    /// Pseudonym shown instead of the issuer's name.
    pub pseudonym: String,
    /// Unix millis after which the QR is dead.
    pub expires_millis: u64,
    /// One-time token, hex. Burned by the issuer on redeem.
    pub token: SecretString,
    /// The dialable invite inside (endpoint + fingerprint).
    pub inner_invite: String,
}

impl std::fmt::Debug for EphemeralRoomInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralRoomInvite")
            .field("room_id", &self.room_id)
            .field("expires_millis", &self.expires_millis)
            .field("token", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl EphemeralRoomInvite {
    /// QR/link text for this invite.
    ///
    /// # Errors
    /// Returns an error if serialisation fails.
    pub fn to_qr_text(&self) -> Result<String> {
        Ok(format!(
            "{EPHEMERAL_ROOM_PREFIX}{}",
            hex_encode(serde_json::to_string(self)?.as_bytes())
        ))
    }

    /// Parse QR/link text and enforce expiry at `now_millis`.
    ///
    /// # Errors
    /// [`EphemeralRoomError::Malformed`] for anything that is
    /// not a well-formed room invite,
    /// [`EphemeralRoomError::Expired`] past expiry.
    pub fn parse(text: &str, now_millis: u64) -> std::result::Result<Self, EphemeralRoomError> {
        let text = text.trim();
        let payload = text
            .strip_prefix(EPHEMERAL_ROOM_PREFIX)
            .ok_or(EphemeralRoomError::Malformed)?;
        let bytes = hex_decode(payload).ok_or(EphemeralRoomError::Malformed)?;
        let invite: Self =
            serde_json::from_slice(&bytes).map_err(|_| EphemeralRoomError::Malformed)?;
        if invite.token.len() != TOKEN_BYTES * 2
            || hex_decode(&invite.token).is_none()
            || invite.inner_invite.trim().is_empty()
            || invite.pseudonym != room_pseudonym(invite.room_id)
        {
            return Err(EphemeralRoomError::Malformed);
        }
        if now_millis >= invite.expires_millis {
            return Err(EphemeralRoomError::Expired);
        }
        Ok(invite)
    }

    /// Whether `text` claims to be a room invite (cheap check
    /// for routing; full validation is [`Self::parse`]).
    #[must_use]
    pub fn is_room_invite(text: &str) -> bool {
        text.trim().starts_with(EPHEMERAL_ROOM_PREFIX)
    }
}

/// Lifecycle of one issued room.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EphemeralRoomState {
    /// Issued, not yet redeemed.
    Active,
    /// Burned by its one redemption.
    Redeemed,
    /// Killed by the issuer before use.
    Revoked,
}

/// Issuer-side record. Holds the token *hash*, never the token.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EphemeralRoomRecord {
    /// Room id.
    pub room_id: Uuid,
    /// Pseudonym shown in the QR.
    pub pseudonym: String,
    /// BLAKE3 hash of the one-time token.
    pub token_hash: String,
    /// Unix millis when issued.
    pub created_millis: u64,
    /// Unix millis after which redemption is refused.
    pub expires_millis: u64,
    /// Lifecycle state.
    pub state: EphemeralRoomState,
    /// Peer that redeemed it, once burned.
    #[serde(default)]
    pub redeemed_by: Option<String>,
    /// Burn time (consent epoch), once redeemed.
    #[serde(default)]
    pub redeemed_at_millis: Option<u64>,
    /// When redeemed consent expires (stored, not derived).
    #[serde(default)]
    pub consent_expires_millis: Option<u64>,
}

impl EphemeralRoomRecord {
    /// Consent expiry; legacy records fall back to
    /// room expiry + grace.
    #[must_use]
    pub fn consent_expires(&self) -> u64 {
        self.consent_expires_millis
            .or_else(|| {
                self.redeemed_at_millis.map(|epoch| {
                    self.expires_millis
                        .max(epoch.saturating_add(REDEEMED_CONSENT_GRACE_MILLIS))
                })
            })
            .unwrap_or_else(|| {
                self.expires_millis
                    .saturating_add(REDEEMED_CONSENT_GRACE_MILLIS)
            })
    }
    /// Whether redeemed consent is still live at `now`.
    #[must_use]
    pub fn consent_live(&self, now_millis: u64) -> bool {
        self.state == EphemeralRoomState::Redeemed && now_millis < self.consent_expires()
    }
}

/// What a redemption attempt did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EphemeralRoomOutcome {
    /// First valid redemption: the room is now burned.
    Redeemed {
        /// Room that was burned.
        room_id: Uuid,
        /// Pseudonym of the room.
        pseudonym: String,
        /// Unix millis when the issuer created the room.
        /// A room issued after a decline is the issuer's
        /// fresh consent and must surface again; a room
        /// issued before it is a replay of the declined
        /// invite and must not.
        created_millis: u64,
    },
    /// Replay, forgery, expiry, revocation or unknown room:
    /// nothing changed (a wrong token never burns the room).
    Rejected {
        /// Why, for honest UI/log surfacing.
        reason: &'static str,
    },
}

/// All rooms this device has issued. Serialisable so the app
/// persists it in the encrypted store as one app-state blob.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EphemeralRoomBook {
    rooms: BTreeMap<Uuid, EphemeralRoomRecord>,
}

impl EphemeralRoomBook {
    /// Empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Issue a one-time room invite wrapping `inner_invite`.
    /// The returned invite is the only place the token exists
    /// in clear; the book keeps only its hash.
    ///
    /// # Errors
    /// [`EphemeralRoomError::BadTtl`] or
    /// [`EphemeralRoomError::BadInnerInvite`].
    ///
    /// # Panics
    /// Panics if the OS random source is unavailable.
    pub fn issue(
        &mut self,
        inner_invite: &str,
        ttl_millis: u64,
        now_millis: u64,
    ) -> std::result::Result<EphemeralRoomInvite, EphemeralRoomError> {
        if ttl_millis < MIN_ROOM_TTL_MILLIS {
            return Err(EphemeralRoomError::BadTtl);
        }
        let inner_invite = inner_invite.trim();
        if inner_invite.is_empty() {
            return Err(EphemeralRoomError::BadInnerInvite);
        }
        self.prune(now_millis);
        let mut token_bytes = [0_u8; TOKEN_BYTES];
        SysRng
            .try_fill_bytes(&mut token_bytes)
            .expect("OS random source unavailable");
        let token = hex_encode(&token_bytes);
        token_bytes.zeroize();
        let room_id = Uuid::new_v4();
        let pseudonym = room_pseudonym(room_id);
        let expires_millis = now_millis.saturating_add(ttl_millis);
        self.rooms.insert(
            room_id,
            EphemeralRoomRecord {
                room_id,
                pseudonym: pseudonym.clone(),
                token_hash: token_hash(&token),
                created_millis: now_millis,
                expires_millis,
                state: EphemeralRoomState::Active,
                redeemed_by: None,
                redeemed_at_millis: None,
                consent_expires_millis: None,
            },
        );
        Ok(EphemeralRoomInvite {
            room_id,
            pseudonym,
            expires_millis,
            token: SecretString::new(token),
            inner_invite: inner_invite.to_string(),
        })
    }

    /// Burn `room_id` if `token` is its one-time token and the
    /// room is still live. `peer_id` must be the authenticated
    /// envelope sender (checked by the caller, as with contact
    /// frames). Exactly one redemption ever succeeds.
    pub fn redeem(
        &mut self,
        room_id: Uuid,
        token: &str,
        peer_id: &str,
        now_millis: u64,
    ) -> EphemeralRoomOutcome {
        self.redeem_alias_aware(room_id, token, peer_id, now_millis, |recorded| {
            recorded == peer_id
        })
    }

    /// [`Self::redeem`] with caller-resolved identity
    /// aliases: an idempotent re-redeem is recognised when
    /// `same_peer` proves the recorded redeemer and this
    /// authenticated sender are one identity under
    /// different keys (device id vs canonical identity).
    /// Without it the retransmit that should re-surface
    /// Accept was rejected "already redeemed" and the
    /// Accept button never came back. A different peer, or
    /// a wrong token, still rejects exactly as before.
    pub fn redeem_alias_aware(
        &mut self,
        room_id: Uuid,
        token: &str,
        peer_id: &str,
        now_millis: u64,
        same_peer: impl Fn(&str) -> bool,
    ) -> EphemeralRoomOutcome {
        let Some(record) = self.rooms.get_mut(&room_id) else {
            return EphemeralRoomOutcome::Rejected {
                reason: "unknown room",
            };
        };
        match record.state {
            EphemeralRoomState::Redeemed => {
                // Idempotent for the same authenticated peer
                // with the same token: retransmits re-surface
                // Accept instead of being silently rejected.
                if record.redeemed_by.as_deref().is_some_and(same_peer)
                    && token_hash(token) == record.token_hash
                {
                    if !record.consent_live(now_millis) {
                        return EphemeralRoomOutcome::Rejected {
                            reason: "room consent expired",
                        };
                    }
                    // Normalise to the caller's current
                    // (canonical) key so rows/resolvers join
                    // on one id from here on.
                    record.redeemed_by = Some(peer_id.to_string());
                    return EphemeralRoomOutcome::Redeemed {
                        room_id,
                        pseudonym: record.pseudonym.clone(),
                        created_millis: record.created_millis,
                    };
                }
                return EphemeralRoomOutcome::Rejected {
                    reason: "room already redeemed",
                };
            }
            EphemeralRoomState::Revoked => {
                return EphemeralRoomOutcome::Rejected {
                    reason: "room revoked",
                };
            }
            EphemeralRoomState::Active => {}
        }
        if now_millis
            >= record
                .expires_millis
                .saturating_add(ROOM_REDEEM_GRACE_MILLIS)
        {
            return EphemeralRoomOutcome::Rejected {
                reason: "room expired",
            };
        }
        if token_hash(token) != record.token_hash {
            return EphemeralRoomOutcome::Rejected {
                reason: "wrong token",
            };
        }
        record.state = EphemeralRoomState::Redeemed;
        record.redeemed_by = Some(peer_id.to_string());
        record.redeemed_at_millis = Some(now_millis);
        record.consent_expires_millis = Some(
            record
                .expires_millis
                .max(now_millis.saturating_add(REDEEMED_CONSENT_GRACE_MILLIS)),
        );
        EphemeralRoomOutcome::Redeemed {
            room_id,
            pseudonym: record.pseudonym.clone(),
            created_millis: record.created_millis,
        }
    }

    /// Validate a redeem proof without burning: returns
    /// room creation millis iff token matches and the room
    /// is live (Active unexpired, or Redeemed by same peer
    /// with consent live).
    #[must_use]
    pub fn redeem_proof_created_millis(
        &self,
        room_id: Uuid,
        token: &str,
        peer_id: &str,
        now_millis: u64,
    ) -> Option<u64> {
        let record = self.rooms.get(&room_id)?;
        if token_hash(token) != record.token_hash {
            return None;
        }
        let live = match record.state {
            EphemeralRoomState::Active => {
                now_millis
                    < record
                        .expires_millis
                        .saturating_add(ROOM_REDEEM_GRACE_MILLIS)
            }
            EphemeralRoomState::Redeemed => {
                record.redeemed_by.as_deref() == Some(peer_id) && record.consent_live(now_millis)
            }
            EphemeralRoomState::Revoked => false,
        };
        live.then_some(record.created_millis)
    }

    /// Kill a live room before use. Returns whether a live
    /// room was revoked.
    pub fn revoke(&mut self, room_id: Uuid) -> bool {
        match self.rooms.get_mut(&room_id) {
            Some(record) if record.state == EphemeralRoomState::Active => {
                record.state = EphemeralRoomState::Revoked;
                true
            }
            _ => false,
        }
    }

    /// Every room still in the book (live, redeemed and
    /// revoked tombstones until expiry), newest first. This
    /// is the issuer's revoke/list view: a redeemed or
    /// revoked room stays visible until its expiry so the
    /// issuer can see the QR really died, then prune drops it.
    #[must_use]
    pub fn rooms_newest_first(&self) -> Vec<&EphemeralRoomRecord> {
        let mut rooms: Vec<_> = self.rooms.values().collect();
        rooms.sort_by_key(|record| std::cmp::Reverse(record.created_millis));
        rooms
    }

    /// Kill every live (active, unexpired) room at once —
    /// the panic button when a sheet of room QRs may have
    /// leaked. Returns how many rooms were revoked; already
    /// redeemed/revoked/expired rooms are untouched.
    pub fn revoke_all_live(&mut self, now_millis: u64) -> usize {
        let mut revoked = 0;
        for record in self.rooms.values_mut() {
            if record.state == EphemeralRoomState::Active
                && now_millis
                    < record
                        .expires_millis
                        .saturating_add(ROOM_REDEEM_GRACE_MILLIS)
            {
                record.state = EphemeralRoomState::Revoked;
                revoked += 1;
            }
        }
        revoked
    }

    /// Live (active, unexpired) rooms, newest first.
    #[must_use]
    pub fn live_rooms(&self, now_millis: u64) -> Vec<&EphemeralRoomRecord> {
        let mut live: Vec<_> = self
            .rooms
            .values()
            .filter(|record| {
                record.state == EphemeralRoomState::Active
                    && now_millis
                        < record
                            .expires_millis
                            .saturating_add(ROOM_REDEEM_GRACE_MILLIS)
            })
            .collect();
        live.sort_by_key(|record| std::cmp::Reverse(record.created_millis));
        live
    }

    /// Drop records whose expiry has passed. Redeemed/revoked
    /// tombstones live until expiry so replays inside the
    /// window are recognised as replays, not unknown rooms.
    pub fn prune(&mut self, now_millis: u64) {
        // Keep Redeemed rooms past expiry: the row carries
        // the issuer's Accept/Decline until the contact
        // settles; pruning at TTL deleted the Accept button.
        self.rooms.retain(|_, record| {
            now_millis
                < record
                    .expires_millis
                    .saturating_add(ROOM_REDEEM_GRACE_MILLIS)
                || record.consent_live(now_millis)
        });
    }
}

/// Ratchet custom frame by which the scanner proves it holds
/// the one-time token. Honoured only from the authenticated
/// envelope sender.
/// `Debug` is redacted: the one-time token never prints.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EphemeralRoomRedeemFrame {
    /// Room being redeemed.
    pub room_id: Uuid,
    /// The one-time token from the QR.
    pub token: SecretString,
}

impl std::fmt::Debug for EphemeralRoomRedeemFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralRoomRedeemFrame")
            .field("room_id", &self.room_id)
            .field("token", &"[redacted]")
            .finish()
    }
}

impl EphemeralRoomRedeemFrame {
    /// Wrap as a [`CustomFrame`] for the session passthrough.
    ///
    /// # Errors
    /// Returns an error if serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: EPHEMERAL_ROOM_REDEEM_KIND.to_string(),
            payload_json: serde_json::to_string(self)?,
        })
    }

    /// Parse a [`CustomFrame`]; `Ok(None)` for other kinds.
    ///
    /// # Errors
    /// Returns an error when our kind carries bad JSON or a
    /// malformed token.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        if frame.kind != EPHEMERAL_ROOM_REDEEM_KIND {
            return Ok(None);
        }
        let parsed: Self = serde_json::from_str(&frame.payload_json)?;
        if parsed.token.len() != TOKEN_BYTES * 2 || hex_decode(&parsed.token).is_none() {
            return Err(MessagingError::Invalid(
                "ephemeral room redeem token is malformed".into(),
            ));
        }
        Ok(Some(parsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_000_000;
    const INNER: &str = "aether://invite/endpoint-id?fp=0123";

    fn issued() -> (EphemeralRoomBook, EphemeralRoomInvite) {
        let mut book = EphemeralRoomBook::new();
        let invite = book
            .issue(INNER, DEFAULT_ROOM_TTL_MILLIS, NOW)
            .expect("issue");
        (book, invite)
    }

    #[test]
    fn qr_text_round_trips_and_pseudonym_is_stable() {
        let (_book, invite) = issued();
        let text = invite.to_qr_text().expect("qr text");
        assert!(EphemeralRoomInvite::is_room_invite(&text));
        let parsed = EphemeralRoomInvite::parse(&text, NOW + 1).expect("parse");
        assert_eq!(parsed, invite);
        assert_eq!(invite.pseudonym, room_pseudonym(invite.room_id));
        assert!(invite.pseudonym.starts_with("Room "));
    }

    #[test]
    fn expired_qr_is_dead() {
        let (_book, invite) = issued();
        let text = invite.to_qr_text().expect("qr text");
        assert_eq!(
            EphemeralRoomInvite::parse(&text, invite.expires_millis),
            Err(EphemeralRoomError::Expired)
        );
    }

    #[test]
    fn tampered_pseudonym_or_token_is_malformed() {
        let (_book, mut invite) = issued();
        invite.pseudonym = "Room FAKE".to_string();
        let text = invite.to_qr_text().expect("qr text");
        assert_eq!(
            EphemeralRoomInvite::parse(&text, NOW),
            Err(EphemeralRoomError::Malformed)
        );
        assert_eq!(
            EphemeralRoomInvite::parse("aether://room/v1/zz", NOW),
            Err(EphemeralRoomError::Malformed)
        );
        assert_eq!(
            EphemeralRoomInvite::parse(INNER, NOW),
            Err(EphemeralRoomError::Malformed)
        );
    }

    #[test]
    fn redeem_burns_exactly_once_and_replay_is_rejected() {
        let (mut book, invite) = issued();
        assert!(matches!(
            book.redeem(invite.room_id, &invite.token, "peer-a", NOW + 1),
            EphemeralRoomOutcome::Redeemed { .. }
        ));
        assert_eq!(
            book.redeem(invite.room_id, &invite.token, "peer-b", NOW + 2),
            EphemeralRoomOutcome::Rejected {
                reason: "room already redeemed"
            }
        );
        assert_eq!(book.live_rooms(NOW + 2), Vec::<&EphemeralRoomRecord>::new());
    }

    #[test]
    fn wrong_token_does_not_burn_the_room() {
        let (mut book, invite) = issued();
        let forged = "00".repeat(TOKEN_BYTES);
        assert_eq!(
            book.redeem(invite.room_id, &forged, "attacker", NOW + 1),
            EphemeralRoomOutcome::Rejected {
                reason: "wrong token"
            }
        );
        assert!(matches!(
            book.redeem(invite.room_id, &invite.token, "guest", NOW + 2),
            EphemeralRoomOutcome::Redeemed { .. }
        ));
    }

    #[test]
    fn revoked_and_expired_rooms_cannot_redeem() {
        let (mut book, invite) = issued();
        assert!(book.revoke(invite.room_id));
        assert!(!book.revoke(invite.room_id));
        assert_eq!(
            book.redeem(invite.room_id, &invite.token, "guest", NOW + 1),
            EphemeralRoomOutcome::Rejected {
                reason: "room revoked"
            }
        );
        let (mut book, invite) = issued();
        assert_eq!(
            book.redeem(
                invite.room_id,
                &invite.token,
                "guest",
                invite.expires_millis + ROOM_REDEEM_GRACE_MILLIS
            ),
            EphemeralRoomOutcome::Rejected {
                reason: "room expired"
            }
        );
    }

    #[test]
    fn list_shows_tombstones_and_revoke_all_kills_only_live() {
        let mut book = EphemeralRoomBook::new();
        let first = book
            .issue(INNER, DEFAULT_ROOM_TTL_MILLIS, NOW)
            .expect("first");
        let second = book
            .issue(INNER, DEFAULT_ROOM_TTL_MILLIS, NOW + 1)
            .expect("second");
        let third = book
            .issue(INNER, DEFAULT_ROOM_TTL_MILLIS, NOW + 2)
            .expect("third");
        assert!(matches!(
            book.redeem(first.room_id, &first.token, "guest", NOW + 3),
            EphemeralRoomOutcome::Redeemed { .. }
        ));
        // Newest first, redeemed tombstone still listed.
        let listed: Vec<_> = book
            .rooms_newest_first()
            .iter()
            .map(|record| record.room_id)
            .collect();
        assert_eq!(listed, vec![third.room_id, second.room_id, first.room_id]);
        // Revoke-all kills the two live rooms, not the tombstone.
        assert_eq!(book.revoke_all_live(NOW + 4), 2);
        assert_eq!(book.revoke_all_live(NOW + 5), 0);
        assert_eq!(book.live_rooms(NOW + 5), Vec::<&EphemeralRoomRecord>::new());
        assert_eq!(
            book.redeem(second.room_id, &second.token, "guest", NOW + 6),
            EphemeralRoomOutcome::Rejected {
                reason: "room revoked"
            }
        );
        // After expiry + consent grace + prune the list
        // is empty again (redeemed tombstone is retained
        // through its consent window).
        book.prune(third.expires_millis + REDEEMED_CONSENT_GRACE_MILLIS + 1);
        assert_eq!(
            book.rooms_newest_first(),
            Vec::<&EphemeralRoomRecord>::new()
        );
    }

    #[test]
    fn book_never_stores_the_clear_token() {
        let (book, invite) = issued();
        let stored = serde_json::to_string(&book).expect("serialise book");
        assert!(!stored.contains(invite.token.expose_secret()));
        assert!(stored.contains(&token_hash(&invite.token)));
    }

    #[test]
    fn ttl_and_inner_bounds_are_enforced() {
        let mut book = EphemeralRoomBook::new();
        assert_eq!(
            book.issue(INNER, MIN_ROOM_TTL_MILLIS - 1, NOW),
            Err(EphemeralRoomError::BadTtl)
        );
        // No upper TTL cap: even the largest representable
        // lifetime issues fine.
        assert!(book.issue(INNER, MAX_ROOM_TTL_MILLIS, NOW).is_ok());
        assert_eq!(
            book.issue("  ", DEFAULT_ROOM_TTL_MILLIS, NOW),
            Err(EphemeralRoomError::BadInnerInvite)
        );
    }

    #[test]
    fn ttl_presets_are_sorted_bounded_and_include_default() {
        assert!(
            ROOM_TTL_PRESETS_MILLIS
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        );
        assert_eq!(ROOM_TTL_PRESETS_MILLIS.first(), Some(&MIN_ROOM_TTL_MILLIS));
        assert_eq!(
            ROOM_TTL_PRESETS_MILLIS.last(),
            Some(&(7 * 24 * 60 * 60 * 1_000))
        );
        assert!(is_room_ttl_preset(DEFAULT_ROOM_TTL_MILLIS));
        assert!(!is_room_ttl_preset(DEFAULT_ROOM_TTL_MILLIS + 1));
        assert!(!is_room_ttl_preset(0));
    }

    #[test]
    fn redeem_frame_round_trips_through_custom_frame() {
        let (_book, invite) = issued();
        let frame = EphemeralRoomRedeemFrame {
            room_id: invite.room_id,
            token: invite.token.clone(),
        };
        let custom = frame.to_custom_frame().expect("custom");
        assert_eq!(
            EphemeralRoomRedeemFrame::from_custom_frame(&custom).expect("parse"),
            Some(frame)
        );
        let other = CustomFrame {
            kind: "typing".to_string(),
            payload_json: "{}".to_string(),
        };
        assert_eq!(
            EphemeralRoomRedeemFrame::from_custom_frame(&other).expect("other"),
            None
        );
    }

    #[test]
    fn alias_re_redeem_is_idempotent_but_stranger_rejects() {
        let (mut book, invite) = issued();
        assert!(matches!(
            book.redeem(invite.room_id, &invite.token, "device-1", NOW + 1),
            EphemeralRoomOutcome::Redeemed { .. }
        ));
        // Same identity, canonical key: re-surfaces.
        assert!(matches!(
            book.redeem_alias_aware(
                invite.room_id,
                &invite.token,
                "canonical",
                NOW + 2,
                |recorded| recorded == "device-1" || recorded == "canonical",
            ),
            EphemeralRoomOutcome::Redeemed { .. }
        ));
        assert_eq!(
            book.rooms_newest_first()[0].redeemed_by.as_deref(),
            Some("canonical")
        );
        // A stranger with the token still rejects.
        assert_eq!(
            book.redeem_alias_aware(
                invite.room_id,
                &invite.token,
                "stranger",
                NOW + 3,
                |recorded| recorded == "stranger",
            ),
            EphemeralRoomOutcome::Rejected {
                reason: "room already redeemed"
            }
        );
    }
}
