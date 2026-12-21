//! Stories over the public DHT mailbox: encrypted BEP 44
//! chunks on the BitTorrent mainline DHT, fetched when an
//! audience member next comes online.
//!
//! A story normally fans out live over each contact's
//! ratchet; that loses it for everyone offline for the whole
//! 24 hours. This module is the serverless second path,
//! built on the generic segmented mailbox
//! ([`crate::dht_mailbox`]): the story payload (frame header
//! plus, for photo/video, the raw medium streamed from disk)
//! is split into BEP 44 chunks, AEAD-sealed under
//! pairwise-derived keys, and published to the public
//! mainline DHT with the root manifest last as the commit
//! point. Payload size has no artificial cap — chained
//! segment manifests cover arbitrarily large media, bounded
//! only by the `u32` chunk index (~3.7 TiB) and by publish /
//! fetch time growing linearly with chunk count.
//!
//! Story deposits use their own manifest-slot domain
//! (direction ids are domain-separated below), so they never
//! collide with message/SOS deposits in the generic mailbox
//! slots: [`STORY_DHT_SLOTS`] unacked story deposits per
//! author→recipient direction can be in flight, further
//! stories queue in the author's encrypted outbox. The
//! recipient polls the slots while online, verifies the
//! payload hash segment by segment, ingests through the
//! story book's privacy gates, and tombstones the slot as
//! the delivery ack; the author republishes unacked deposits
//! while online (storage-keeper cadence) and stops on ack.
//!
//! Honest limits are the mailbox's: BEP 44 retention is
//! best-effort (items commonly expire from storing nodes
//! after ~2 h without republish), so an author who posts and
//! stays offline for many hours can lose copies before a
//! recipient returns — the 24 h story expiry is an upper
//! bound the recipient enforces, not a storage promise. An
//! established session (pairwise secret) and DHT discovery
//! are required; storing nodes see ciphertext sizes, timing,
//! slot targets, and publisher/lookup IPs.

use std::fmt;
use std::io::{Read, Write};
use std::time::Duration;

use aether_p2p::RendezvousDht;
use uuid::Uuid;

use crate::dht_mailbox::{
    MAILBOX_EPOCH_MILLIS, MAILBOX_MAX_SKEW_MILLIS, MAILBOX_POLL_INTERVAL_MILLIS,
    MAILBOX_REPUBLISH_INTERVAL_MILLIS, MailboxManifest, MailboxPayloadKind, MailboxPublishReceipt,
    MailboxStreamingDeposit, ManifestSlotState, ack_manifest_slot, fetch_payload_to_writer,
    mailbox_epoch, publish_payload_streaming, read_manifest_slot,
};
use crate::stories::STORY_TTL_MILLIS;

/// Manifest slots per author→recipient direction.
/// Deliberately not the generic mailbox slot count:
/// story slot reads are serial per author, so widening
/// with the message mailbox (16) would tax every story
/// poll 32 sequential lookups per author. Four unacked
/// stories per recipient is the story shape; message
/// bursts needed the wider mailbox, stories do not.
pub const STORY_DHT_SLOTS: u8 = 4;
/// Slot-key epoch length (generic mailbox epoch).
pub const STORY_DHT_EPOCH_MILLIS: u64 = MAILBOX_EPOCH_MILLIS;
/// Recipient poll cadence while online.
pub const STORY_DHT_POLL_INTERVAL_MILLIS: u64 = MAILBOX_POLL_INTERVAL_MILLIS;
/// Author republish cadence while online.
pub const STORY_DHT_REPUBLISH_INTERVAL_MILLIS: u64 = MAILBOX_REPUBLISH_INTERVAL_MILLIS;
/// Longest story deposit lifetime: the story lifetime
/// itself. A story deposit must never outlive the story
/// (the generic mailbox would allow 30 days), so publish
/// refuses a longer TTL and fetch refuses a manifest
/// claiming one.
pub const STORY_DHT_MAX_TTL_MILLIS: u64 = STORY_TTL_MILLIS;

/// Per-lookup timeout ceiling. Callers pass seconds; a
/// buggy or hostile timeout must not pin the poll task
/// (and with it every later story deposit) indefinitely.
const MAX_LOOKUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Errors from the story DHT mailbox (generic mailbox error).
pub type StoryDhtError = crate::dht_mailbox::MailboxError;
/// Result type for this module.
pub type Result<T> = crate::dht_mailbox::Result<T>;
/// Story deposit manifest (generic mailbox root manifest;
/// `message_id` is the deposit id, kind is `StoryFrame`).
pub type StoryDhtManifest = MailboxManifest;
/// What a story manifest slot currently holds.
pub type StoryManifestSlotState = ManifestSlotState;

/// Domain-separated direction id: story slots derive from
/// `story:<peer>` so they never share a target with generic
/// message/SOS mailbox slots for the same pair.
fn story_peer(peer: &str) -> String {
    format!("story:{peer}")
}

/// Whether both peer ids may name a story direction:
/// non-empty, bounded, no control characters, and no
/// `:` — the domain prefix separator. A peer id carrying
/// the separator could alias another direction's slot
/// domain (`story:` + `a:b` vs a generic-mailbox peer
/// literally named `story:a` paired with `story:b`), and
/// an empty peer would derive keys for the bare prefix,
/// which the generic layer cannot distinguish from a
/// real direction. Real endpoint ids satisfy this.
fn valid_story_peers(from_peer: &str, to_peer: &str) -> bool {
    fn valid_peer(peer: &str) -> bool {
        !peer.is_empty()
            && peer.len() <= 256
            && !peer.contains(':')
            && !peer.chars().any(char::is_control)
    }
    valid_peer(from_peer) && valid_peer(to_peer) && from_peer != to_peer
}

/// Whether a manifest's claimed lifetime fits a story:
/// positive and at most the story lifetime plus clock
/// skew (publish enforces the TTL, this is the
/// receiver-side mirror for a crafted manifest).
fn story_manifest_lifetime_ok(manifest: &MailboxManifest) -> bool {
    manifest.expires_millis > manifest.created_millis
        && manifest.expires_millis - manifest.created_millis
            <= STORY_DHT_MAX_TTL_MILLIS.saturating_add(MAILBOX_MAX_SKEW_MILLIS)
}

fn invalid(message: &str) -> StoryDhtError {
    StoryDhtError::Invalid(message.to_string())
}

/// Mailbox epoch containing `now_millis`.
#[must_use]
pub fn story_dht_epoch(now_millis: u64) -> u64 {
    mailbox_epoch(now_millis)
}

/// Parameters for one story deposit publish round.
#[derive(Clone, Copy)]
pub struct StoryDhtDeposit<'a> {
    /// Pairwise session secret.
    pub secret: &'a [u8; 32],
    /// Author peer id.
    pub from_peer: &'a str,
    /// Audience member peer id.
    pub to_peer: &'a str,
    /// Manifest slot occupied.
    pub slot: u8,
    /// Deposit id (unique per publish; derives chunk slots).
    pub deposit_id: Uuid,
    /// Publish time (Unix millis).
    pub now_millis: u64,
    /// Recipient-enforced TTL (millis, ≤ story lifetime).
    pub ttl_millis: u64,
    /// Seq of the previous publish round (0 if none).
    pub last_seq: i64,
}

impl fmt::Debug for StoryDhtDeposit<'_> {
    /// Redacted: the pairwise secret is a bearer key for
    /// the whole direction and must never reach a log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoryDhtDeposit")
            .field("secret", &"[redacted]")
            .field("from_peer", &self.from_peer)
            .field("to_peer", &self.to_peer)
            .field("slot", &self.slot)
            .field("deposit_id", &self.deposit_id)
            .field("now_millis", &self.now_millis)
            .field("ttl_millis", &self.ttl_millis)
            .field("last_seq", &self.last_seq)
            .finish()
    }
}

/// Stream-publish a story payload (frame header + medium)
/// from `reader`: chunks first, segment manifests next, root
/// manifest last and only when everything before it stored
/// somewhere. Returns the receipt, the seq to persist, and
/// the root manifest (`None` when a record stored nowhere
/// and nothing partial became visible).
///
/// # Errors
/// Bad slot/peers/TTL, reader IO failure, crypto or DHT
/// transport failure; `min_stored_at == 0` is soft failure.
pub async fn publish_story_deposit(
    dht: &RendezvousDht,
    deposit: StoryDhtDeposit<'_>,
    reader: &mut impl Read,
) -> Result<(MailboxPublishReceipt, i64, Option<StoryDhtManifest>)> {
    if !valid_story_peers(deposit.from_peer, deposit.to_peer) {
        return Err(invalid("story mailbox peers out of shape"));
    }
    if deposit.slot >= STORY_DHT_SLOTS {
        return Err(invalid("story mailbox slot out of range"));
    }
    if deposit.deposit_id.is_nil() {
        return Err(invalid("story deposit id is nil"));
    }
    if deposit.ttl_millis == 0 || deposit.ttl_millis > STORY_DHT_MAX_TTL_MILLIS {
        return Err(invalid("story deposit TTL out of range"));
    }
    let from_peer = story_peer(deposit.from_peer);
    let to_peer = story_peer(deposit.to_peer);
    publish_payload_streaming(
        dht,
        MailboxStreamingDeposit {
            secret: deposit.secret,
            from_peer: &from_peer,
            to_peer: &to_peer,
            slot: deposit.slot,
            message_id: deposit.deposit_id,
            kind: MailboxPayloadKind::StoryFrame,
            now_millis: deposit.now_millis,
            ttl_millis: deposit.ttl_millis,
            last_seq: deposit.last_seq,
            // slice9 residual: story deposits are not direct
            // media; legacy manifest shape (None).
            media_kind: None,
        },
        reader,
    )
    .await
}

/// Read one story manifest slot. A manifest whose kind is
/// not `StoryFrame`, whose slot/id disagree with the slot
/// read, or whose claimed lifetime outlives a story reads
/// as `Invalid` here — never `Empty`, which a caller could
/// mistake for an ack, and never trusted as a story. It
/// cannot occur in the story slot domain unless the
/// pairwise secret leaked or a pair member crafted it.
#[allow(clippy::too_many_arguments)]
pub async fn read_story_manifest_slot(
    dht: &RendezvousDht,
    secret: &[u8; 32],
    from_peer: &str,
    to_peer: &str,
    epoch: u64,
    slot: u8,
    now_millis: u64,
    timeout: Duration,
) -> StoryManifestSlotState {
    if !valid_story_peers(from_peer, to_peer) || slot >= STORY_DHT_SLOTS {
        return ManifestSlotState::Invalid;
    }
    match read_manifest_slot(
        dht,
        secret,
        &story_peer(from_peer),
        &story_peer(to_peer),
        epoch,
        slot,
        now_millis,
        timeout.min(MAX_LOOKUP_TIMEOUT),
    )
    .await
    {
        ManifestSlotState::Manifest(manifest)
            if manifest.kind != MailboxPayloadKind::StoryFrame
                || manifest.slot != slot
                || manifest.message_id.is_nil()
                || !story_manifest_lifetime_ok(&manifest) =>
        {
            ManifestSlotState::Invalid
        }
        state => state,
    }
}

/// Fetch a whole story deposit into `writer` (a spool file),
/// segment by segment with per-segment and whole-payload
/// hash verification. `Ok(None)` = a segment/chunk is
/// missing from the DHT; retry next poll and discard the
/// partial spool. RAM holds at most one segment.
///
/// # Errors
/// Invalid manifest, corrupt/tampered records, hash
/// mismatch, or writer IO failure.
#[allow(clippy::too_many_arguments)]
pub async fn fetch_story_deposit(
    dht: &RendezvousDht,
    secret: &[u8; 32],
    from_peer: &str,
    to_peer: &str,
    epoch: u64,
    manifest: &StoryDhtManifest,
    timeout: Duration,
    writer: &mut impl Write,
) -> Result<Option<u64>> {
    if !valid_story_peers(from_peer, to_peer) {
        return Err(invalid("story mailbox peers out of shape"));
    }
    if manifest.kind != MailboxPayloadKind::StoryFrame
        || manifest.slot >= STORY_DHT_SLOTS
        || manifest.message_id.is_nil()
        || !story_manifest_lifetime_ok(manifest)
    {
        return Err(invalid("mailbox deposit is not a live story"));
    }
    fetch_payload_to_writer(
        dht,
        secret,
        &story_peer(from_peer),
        &story_peer(to_peer),
        epoch,
        manifest,
        timeout.min(MAX_LOOKUP_TIMEOUT),
        writer,
    )
    .await
}

/// Tombstone a fetched story slot: the delivery ack the
/// author polls for. The tombstone names `deposit_id` and
/// the author only retires that exact deposit, so a stale
/// ack replayed into a reused slot retires nothing; a DHT
/// outsider cannot forge one (pair-derived signing seed).
/// Best-effort; returns storing-node count.
///
/// # Errors
/// Bad peers/slot/id, crypto or DHT transport failure.
#[allow(clippy::too_many_arguments)]
pub async fn ack_story_manifest_slot(
    dht: &RendezvousDht,
    secret: &[u8; 32],
    from_peer: &str,
    to_peer: &str,
    epoch: u64,
    slot: u8,
    deposit_id: Uuid,
    now_millis: u64,
) -> Result<MailboxPublishReceipt> {
    if !valid_story_peers(from_peer, to_peer) {
        return Err(invalid("story mailbox peers out of shape"));
    }
    if slot >= STORY_DHT_SLOTS || deposit_id.is_nil() {
        return Err(invalid("story ack slot/id out of range"));
    }
    ack_manifest_slot(
        dht,
        secret,
        &story_peer(from_peer),
        &story_peer(to_peer),
        epoch,
        slot,
        deposit_id,
        now_millis,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dht_mailbox::{manifest_signing_seed, seal_payload};

    #[test]
    fn story_slots_are_domain_separated_from_generic_mailbox() {
        let secret = [7u8; 32];
        let epoch = story_dht_epoch(1_700_000_000_000);
        assert_ne!(
            manifest_signing_seed(&secret, &story_peer("alice"), &story_peer("bob"), epoch, 0),
            manifest_signing_seed(&secret, "alice", "bob", epoch, 0)
        );
        assert_ne!(story_peer("alice"), story_peer("bob"));
    }

    #[test]
    fn story_kind_seals_and_round_trips_through_generic_mailbox() {
        let secret = [7u8; 32];
        let now = 1_700_000_000_000;
        let sealed = seal_payload(
            &secret,
            &story_peer("alice"),
            &story_peer("bob"),
            0,
            story_dht_epoch(now),
            Uuid::now_v7(),
            MailboxPayloadKind::StoryFrame,
            b"story payload",
            now,
            24 * 60 * 60 * 1000,
            None,
        )
        .unwrap();
        assert_eq!(sealed.manifest.kind, MailboxPayloadKind::StoryFrame);
        assert!(sealed.manifest.is_live(now));
        assert!(story_manifest_lifetime_ok(&sealed.manifest));
    }

    #[test]
    fn story_peers_cannot_alias_the_slot_domain() {
        assert!(valid_story_peers("alice", "bob"));
        assert!(!valid_story_peers("", "bob"));
        assert!(!valid_story_peers("alice", ""));
        assert!(!valid_story_peers("alice", "alice"));
        // The domain separator in a peer id could alias a
        // generic-mailbox direction; control chars and
        // overlong ids are refused too.
        assert!(!valid_story_peers("story:alice", "bob"));
        assert!(!valid_story_peers("alice", "bo:b"));
        assert!(!valid_story_peers("alice\n", "bob"));
        assert!(!valid_story_peers(&"a".repeat(257), "bob"));
    }

    #[test]
    fn story_manifest_lifetime_is_bounded_by_the_story() {
        let now = 1_700_000_000_000;
        let mut manifest = MailboxManifest {
            message_id: Uuid::now_v7(),
            kind: MailboxPayloadKind::StoryFrame,
            slot: 0,
            created_millis: now,
            expires_millis: now + STORY_DHT_MAX_TTL_MILLIS,
            chunk_count: 1,
            sealed_len: 29,
            sealed_hash: [0; 32],
            payload_len: 1,
            segment_count: 0,
            media_kind: None,
        };
        assert!(story_manifest_lifetime_ok(&manifest));
        manifest.expires_millis = now + 30 * 24 * 60 * 60 * 1000;
        assert!(!story_manifest_lifetime_ok(&manifest));
        manifest.expires_millis = now;
        assert!(!story_manifest_lifetime_ok(&manifest));
    }

    #[test]
    fn deposit_debug_never_prints_the_secret() {
        let secret = [7u8; 32];
        let deposit = StoryDhtDeposit {
            secret: &secret,
            from_peer: "alice",
            to_peer: "bob",
            slot: 0,
            deposit_id: Uuid::now_v7(),
            now_millis: 1,
            ttl_millis: 1,
            last_seq: 0,
        };
        let shown = format!("{deposit:?}");
        assert!(shown.contains("[redacted]"), "{shown}");
        assert!(!shown.contains("7, 7"), "{shown}");
    }
}
