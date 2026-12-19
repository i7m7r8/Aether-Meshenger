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

use std::io::{Read, Write};
use std::time::Duration;

use aether_p2p::RendezvousDht;
use uuid::Uuid;

use crate::dht_mailbox::{
    MAILBOX_EPOCH_MILLIS, MAILBOX_POLL_INTERVAL_MILLIS, MAILBOX_REPUBLISH_INTERVAL_MILLIS,
    MANIFEST_SLOTS, MailboxManifest, MailboxPayloadKind, MailboxPublishReceipt,
    MailboxStreamingDeposit, ManifestSlotState, ack_manifest_slot, fetch_payload_to_writer,
    mailbox_epoch, publish_payload_streaming, read_manifest_slot,
};

/// Manifest slots per author→recipient direction.
pub const STORY_DHT_SLOTS: u8 = MANIFEST_SLOTS;
/// Slot-key epoch length (generic mailbox epoch).
pub const STORY_DHT_EPOCH_MILLIS: u64 = MAILBOX_EPOCH_MILLIS;
/// Recipient poll cadence while online.
pub const STORY_DHT_POLL_INTERVAL_MILLIS: u64 = MAILBOX_POLL_INTERVAL_MILLIS;
/// Author republish cadence while online.
pub const STORY_DHT_REPUBLISH_INTERVAL_MILLIS: u64 = MAILBOX_REPUBLISH_INTERVAL_MILLIS;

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

/// Mailbox epoch containing `now_millis`.
#[must_use]
pub fn story_dht_epoch(now_millis: u64) -> u64 {
    mailbox_epoch(now_millis)
}

/// Parameters for one story deposit publish round.
#[derive(Clone, Copy, Debug)]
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
        },
        reader,
    )
    .await
}

/// Read one story manifest slot. A manifest whose kind is
/// not `StoryFrame` reads as empty here (it cannot occur in
/// the story slot domain unless the pairwise secret leaked,
/// and is never trusted as a story).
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
    match read_manifest_slot(
        dht,
        secret,
        &story_peer(from_peer),
        &story_peer(to_peer),
        epoch,
        slot,
        now_millis,
        timeout,
    )
    .await
    {
        ManifestSlotState::Manifest(manifest)
            if manifest.kind != MailboxPayloadKind::StoryFrame =>
        {
            ManifestSlotState::Empty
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
    if manifest.kind != MailboxPayloadKind::StoryFrame {
        return Err(StoryDhtError::Invalid(
            "mailbox deposit is not a story".to_string(),
        ));
    }
    fetch_payload_to_writer(
        dht,
        secret,
        &story_peer(from_peer),
        &story_peer(to_peer),
        epoch,
        manifest,
        timeout,
        writer,
    )
    .await
}

/// Tombstone a fetched story slot: the delivery ack the
/// author polls for. Best-effort; returns storing-node count.
///
/// # Errors
/// Crypto or DHT transport failure.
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
        )
        .unwrap();
        assert_eq!(sealed.manifest.kind, MailboxPayloadKind::StoryFrame);
        assert!(sealed.manifest.is_live(now));
    }
}
