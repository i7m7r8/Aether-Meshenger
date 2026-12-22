//! DHT publish/fetch for public-channel descriptors: the
//! discovery half of "public channel" that used to be link/QR
//! only, with the signed descriptor type existing but zero
//! publish/fetch callers.
//!
//! # Design / privacy
//!
//! The descriptor ([`SignedChannelDescriptor`], hybrid-signed
//! by the owner identity, join secret stripped) is ~6.5 KiB,
//! far past the 1000-byte BEP 44 value cap, so it rides the
//! same chunked slots as first-contact records
//! ([`publish_chunked`]/[`fetch_chunked`]: manifest last as
//! the commit point, hash-checked chunks). Slots are derived
//! from a hash of the **channel id** — a joiner knows the id
//! from the link/QR before knowing who the owner is, which is
//! the whole point of fetching. The slot seed is therefore
//! publicly derivable and anyone can write the slots; the
//! inner hybrid signature, the signed publish/expiry stamps
//! and the channel-id match on fetch are the authentication,
//! exactly as with identity records. A squatter can at worst
//! deny service (garbage in the slots reads `Invalid`, never
//! as a channel) or replay a descriptor inside its signed
//! lifetime.
//!
//! Private channels publish **nothing**: [`publish_descriptor`]
//! refuses before any DHT put, and the app layer additionally
//! gates on owner + hidden-presence. Going private cannot
//! recall descriptor copies already stored; they stop
//! verifying at their signed expiry
//! ([`CHANNEL_DESCRIPTOR_TTL_MILLIS`] after the last publish).
//!
//! Honest limits: anyone who knows the channel id can fetch
//! the descriptor and learn title/description/owner endpoint
//! id/join policy/comments flag — that is what public means.
//! There is no directory or global search: discovery still
//! starts from a link/QR or a known id. Without an expected
//! owner fingerprint the descriptor is only self-consistent
//! (anyone can mint a channel); the joiner pins the owner
//! identity TOFU-style, unverified, like a first invite.
//! Joining still needs the link secret: the descriptor never
//! carries it, so fetching alone grants nothing.

use std::time::Duration;

use aether_crypto::Identity;
use aether_p2p::{DhtRecordStore, RecordReceipt};

use crate::channels_v2::{
    CHANNEL_DESCRIPTOR_TTL_MILLIS, ChannelFrame, ChannelMeta, ChannelState, ChannelVisibility,
    SignedChannelDescriptor,
};
use crate::first_contact_dht::{
    ChunkedFetch, FirstContactError, FirstContactRecordKind, Result, fetch_chunked,
    first_contact_epoch, publish_chunked,
};

const SLOT_CONTEXT: &str = "aether channel descriptor slot v1";

/// Slot key material for one channel: hex of a domain-separated
/// hash of the channel id, in the 64-hex shape the chunked
/// record layer keys slots by. The raw id never appears in a
/// DHT target derivation input visible to storing nodes beyond
/// what the descriptor itself publishes.
#[must_use]
pub fn descriptor_slot_key(channel_id: &str) -> String {
    let hash = blake3::derive_key(SLOT_CONTEXT, channel_id.as_bytes());
    hash.iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Publish a public channel's signed descriptor for the
/// current epoch. Returns the weakest chunk receipt
/// (`stored_at == 0` = reached nobody; retry, never report as
/// published).
///
/// The caller must be the channel owner: `meta.owner_id` is
/// the owner's endpoint id and `owner` their identity — this
/// layer cannot bind the two namespaces, so the app checks
/// `meta.owner_id == local peer` before calling.
///
/// # Errors
/// Private channel (refused before any DHT put), signing
/// failure, or DHT transport failure.
pub async fn publish_descriptor(
    dht: &dyn DhtRecordStore,
    meta: &ChannelMeta,
    owner: &Identity,
    now_millis: u64,
) -> Result<RecordReceipt> {
    if meta.visibility != ChannelVisibility::Public {
        return Err(FirstContactError::Invalid(
            "private channels publish no descriptor".into(),
        ));
    }
    let descriptor = SignedChannelDescriptor::sign(meta, owner, now_millis)
        .map_err(|e| FirstContactError::Invalid(e.to_string()))?;
    publish_chunked(
        dht,
        &descriptor_slot_key(&meta.channel_id),
        FirstContactRecordKind::ChannelDescriptor,
        0,
        first_contact_epoch(now_millis),
        &descriptor.to_bytes(),
        now_millis,
        now_millis.saturating_add(CHANNEL_DESCRIPTOR_TTL_MILLIS),
        now_millis,
    )
    .await
}

/// Outcome of fetching a public channel's descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DescriptorFetch {
    /// Verified descriptor (hybrid signature + signed
    /// freshness + channel-id match, and owner fingerprint
    /// match when one was expected).
    Found(Box<SignedChannelDescriptor>),
    /// DHT answered: no record in the fetch epoch window.
    /// The channel
    /// may be private, never published, or its descriptor
    /// expired — indistinguishable, and the UI must say so
    /// rather than claiming the channel does not exist.
    NotFound,
    /// Bytes present but failed validation (squatter garbage,
    /// stale/replayed, wrong channel, wrong owner).
    Invalid,
    /// No answer in time; says nothing about existence.
    TimedOut,
}

/// Fetch + verify a public channel's descriptor by channel
/// id, current epoch then the two before it: epochs are a
/// day and the signed TTL is two days, so a descriptor
/// published late in an epoch is still valid two epochs
/// later — fetching only current+previous made it
/// unreachable before its signed expiry whenever the owner
/// stayed offline. The signed expiry still gates every
/// candidate. Pass
/// `expected_owner_fingerprint` when the joiner already knows
/// the owner (accepted contact / pinned identity); without it
/// the result is self-consistent only.
///
/// # Errors
/// Only a malformed (empty) channel id.
pub async fn fetch_descriptor(
    dht: &dyn DhtRecordStore,
    channel_id: &str,
    expected_owner_fingerprint: Option<&str>,
    now_millis: u64,
    timeout: Duration,
) -> Result<DescriptorFetch> {
    if channel_id.is_empty() {
        return Err(FirstContactError::Invalid(
            "channel descriptor fetch needs a channel id".into(),
        ));
    }
    let epoch = first_contact_epoch(now_millis);
    let mut saw_invalid = false;
    let mut saw_timeout = false;
    for candidate in [epoch, epoch.saturating_sub(1), epoch.saturating_sub(2)] {
        match fetch_chunked(
            dht,
            &descriptor_slot_key(channel_id),
            FirstContactRecordKind::ChannelDescriptor,
            0,
            candidate,
            now_millis,
            timeout,
        )
        .await?
        {
            ChunkedFetch::Found { payload, .. } => {
                match parse_descriptor(&payload, channel_id, expected_owner_fingerprint, now_millis)
                {
                    Ok(descriptor) => return Ok(DescriptorFetch::Found(Box::new(descriptor))),
                    Err(_) => saw_invalid = true,
                }
            }
            ChunkedFetch::NotFound => {}
            ChunkedFetch::Invalid(_) => saw_invalid = true,
            ChunkedFetch::TimedOut => saw_timeout = true,
        }
        if candidate == 0 {
            break;
        }
    }
    Ok(if saw_invalid {
        DescriptorFetch::Invalid
    } else if saw_timeout {
        DescriptorFetch::TimedOut
    } else {
        DescriptorFetch::NotFound
    })
}

/// Parse + fully verify descriptor bytes fetched for
/// `channel_id`. The id match matters: a valid descriptor for
/// another channel lifted into these slots (the seed is
/// public) must never read as this channel.
///
/// # Errors
/// Malformed, wrong channel, stale, or bad signature.
pub fn parse_descriptor(
    payload: &[u8],
    channel_id: &str,
    expected_owner_fingerprint: Option<&str>,
    now_millis: u64,
) -> Result<SignedChannelDescriptor> {
    let descriptor = SignedChannelDescriptor::from_bytes(payload)
        .map_err(|e| FirstContactError::Invalid(e.to_string()))?;
    if descriptor.meta.channel_id != channel_id {
        return Err(FirstContactError::Invalid(
            "channel descriptor is for a different channel".into(),
        ));
    }
    descriptor
        .verify(expected_owner_fingerprint, now_millis)
        .map_err(|e| FirstContactError::Invalid(e.to_string()))?;
    Ok(descriptor)
}

/// Build the join-request frame a descriptor fetch enables:
/// the descriptor names the owner endpoint to send it to, the
/// link secret (never in the descriptor) is what the admin
/// side checks. Re-verifies freshness so a cached descriptor
/// cannot be joined through after expiry.
///
/// # Errors
/// Stale/forged descriptor or an empty secret/peer.
pub fn descriptor_join_request(
    descriptor: &SignedChannelDescriptor,
    peer_id: &str,
    presented_secret: &str,
    now_millis: u64,
) -> Result<ChannelFrame> {
    if peer_id.is_empty() || presented_secret.is_empty() {
        return Err(FirstContactError::Invalid(
            "channel join needs a peer id and the link secret".into(),
        ));
    }
    descriptor
        .verify(None, now_millis)
        .map_err(|e| FirstContactError::Invalid(e.to_string()))?;
    Ok(ChannelFrame::join_request(
        descriptor.meta.channel_id.clone(),
        peer_id.to_string(),
        presented_secret.to_string(),
    ))
}

/// Local channel state seeded from a fetched descriptor, for
/// the joiner: real title/policy/comments/owner instead of
/// the private+approval defaults a legacy registration would
/// invent. The joiner is **not** a subscriber yet (approval /
/// group key still owed) and the join secret stays empty —
/// this state can never mint a join link. The caller marks
/// the joiner subscribed only when the join decision / group
/// key actually lands.
#[must_use]
pub fn joiner_state(descriptor: &SignedChannelDescriptor) -> ChannelState {
    ChannelState::new(descriptor.meta.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channels_v2::{ChannelAction, JoinPolicy};
    use aether_p2p::FakeDhtStore;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn meta(visibility: ChannelVisibility) -> ChannelMeta {
        ChannelMeta {
            channel_id: "chan-1".into(),
            title: "News BD".into(),
            description: "Daily".into(),
            owner_id: "owner-endpoint".into(),
            visibility,
            join_policy: JoinPolicy::Approval,
            comments_enabled: false,
            join_secret: "s3cret".into(),
            created_millis: 1,
        }
    }

    const NOW: u64 = 1_700_000_000_000;

    #[test]
    fn public_descriptor_publishes_and_fetches_exact_counts() {
        block_on(async {
            let store = FakeDhtStore::new();
            let owner = Identity::generate();
            let receipt = publish_descriptor(&store, &meta(ChannelVisibility::Public), &owner, NOW)
                .await
                .unwrap();
            assert!(receipt.stored_at > 0);
            // Exact record geometry: ceil(bytes/1000) chunks +
            // 1 manifest, nothing else touches the DHT.
            let descriptor =
                SignedChannelDescriptor::sign(&meta(ChannelVisibility::Public), &owner, NOW)
                    .unwrap();
            let chunks = descriptor.to_bytes().len().div_ceil(1000);
            assert_eq!(chunks, 7, "descriptor geometry changed; recount");
            let stats = store.stats();
            assert_eq!(stats.puts, (chunks + 1) as u64);
            assert_eq!(stats.stored_puts, (chunks + 1) as u64);
            assert_eq!(stats.dropped_puts, 0);
            assert_eq!(store.record_count(), chunks + 1);

            let fetched = fetch_descriptor(
                &store,
                "chan-1",
                Some(&owner.fingerprint()),
                NOW + 1_000,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
            let DescriptorFetch::Found(found) = fetched else {
                panic!("expected Found, got {fetched:?}");
            };
            assert_eq!(found.meta.title, "News BD");
            assert_eq!(found.meta.owner_id, "owner-endpoint");
            assert_eq!(found.meta.join_policy, JoinPolicy::Approval);
            assert!(!found.meta.comments_enabled);
            assert!(found.meta.join_secret.is_empty());
            assert_eq!(found.owner_fingerprint(), owner.fingerprint());
            // Fetch geometry: 1 manifest + every chunk, once.
            assert_eq!(store.stats().gets, (chunks + 1) as u64);
        });
    }

    #[test]
    fn private_channel_publishes_nothing_at_all() {
        block_on(async {
            let store = FakeDhtStore::new();
            let owner = Identity::generate();
            assert!(
                publish_descriptor(&store, &meta(ChannelVisibility::Private), &owner, NOW)
                    .await
                    .is_err()
            );
            let stats = store.stats();
            assert_eq!(stats.puts, 0);
            assert_eq!(stats.immutable_puts, 0);
            assert_eq!(store.record_count(), 0);
            // And a fetch for it is an honest NotFound.
            assert_eq!(
                fetch_descriptor(&store, "chan-1", None, NOW, Duration::from_secs(1))
                    .await
                    .unwrap(),
                DescriptorFetch::NotFound
            );
        });
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn fetch_rejects_lifted_stale_and_wrong_owner_descriptors() {
        block_on(async {
            let store = FakeDhtStore::new();
            let owner = Identity::generate();
            // A valid descriptor for chan-2 planted in chan-1's
            // slots (public seed): never reads as chan-1.
            let mut other = meta(ChannelVisibility::Public);
            other.channel_id = "chan-2".into();
            let planted = SignedChannelDescriptor::sign(&other, &owner, NOW).unwrap();
            publish_chunked(
                &store,
                &descriptor_slot_key("chan-1"),
                FirstContactRecordKind::ChannelDescriptor,
                0,
                first_contact_epoch(NOW),
                &planted.to_bytes(),
                NOW,
                NOW + CHANNEL_DESCRIPTOR_TTL_MILLIS,
                NOW,
            )
            .await
            .unwrap();
            assert_eq!(
                fetch_descriptor(&store, "chan-1", None, NOW, Duration::from_secs(1))
                    .await
                    .unwrap(),
                DescriptorFetch::Invalid
            );

            // Genuine publish, then: wrong expected owner and
            // post-expiry fetches both fail closed.
            let store = FakeDhtStore::new();
            publish_descriptor(&store, &meta(ChannelVisibility::Public), &owner, NOW)
                .await
                .unwrap();
            let stranger = Identity::generate();
            assert_eq!(
                fetch_descriptor(
                    &store,
                    "chan-1",
                    Some(&stranger.fingerprint()),
                    NOW,
                    Duration::from_secs(1),
                )
                .await
                .unwrap(),
                DescriptorFetch::Invalid
            );
            // Past the signed expiry the record's epoch has
            // rotated out of the fetch window: an honest
            // NotFound, never a stale Found. (A replay inside
            // the window still fails parse-level expiry.)
            assert_eq!(
                fetch_descriptor(
                    &store,
                    "chan-1",
                    None,
                    NOW + CHANNEL_DESCRIPTOR_TTL_MILLIS + 1,
                    Duration::from_secs(1),
                )
                .await
                .unwrap(),
                DescriptorFetch::NotFound
            );
            let stale =
                SignedChannelDescriptor::sign(&meta(ChannelVisibility::Public), &owner, NOW)
                    .unwrap();
            assert!(
                parse_descriptor(
                    &stale.to_bytes(),
                    "chan-1",
                    None,
                    NOW + CHANNEL_DESCRIPTOR_TTL_MILLIS,
                )
                .is_err()
            );
            // Published late in an epoch, fetched two epochs
            // later but inside the signed TTL: still Found
            // (the fetch window covers the whole TTL).
            let store = FakeDhtStore::new();
            let epoch_millis = crate::first_contact_dht::FIRST_CONTACT_EPOCH_MILLIS;
            let late = (NOW / epoch_millis + 1) * epoch_millis - 1_000;
            publish_descriptor(&store, &meta(ChannelVisibility::Public), &owner, late)
                .await
                .unwrap();
            let fetched = fetch_descriptor(
                &store,
                "chan-1",
                None,
                late + CHANNEL_DESCRIPTOR_TTL_MILLIS - 1_000,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
            assert!(
                matches!(fetched, DescriptorFetch::Found(_)),
                "descriptor inside signed TTL must stay fetchable, got {fetched:?}"
            );
            // Offline DHT is TimedOut, never a claimed absence.
            store.set_offline(true);
            assert_eq!(
                fetch_descriptor(&store, "chan-1", None, NOW, Duration::from_secs(1))
                    .await
                    .unwrap(),
                DescriptorFetch::TimedOut
            );
        });
    }

    #[test]
    fn join_via_descriptor_needs_link_secret_and_seeds_state() {
        let owner = Identity::generate();
        let descriptor =
            SignedChannelDescriptor::sign(&meta(ChannelVisibility::Public), &owner, NOW).unwrap();
        let frame = descriptor_join_request(&descriptor, "alice", "s3cret", NOW + 1).unwrap();
        assert_eq!(frame.action, ChannelAction::JoinRequest);
        assert_eq!(frame.channel_id, "chan-1");
        // Admin side accepts exactly this frame's secret under
        // approval policy; a wrong secret is refused.
        let mut admin = ChannelState::new(meta(ChannelVisibility::Public));
        assert_eq!(
            admin.apply_remote_frame("owner-endpoint", "alice", &frame),
            "pending approval"
        );
        let wrong = descriptor_join_request(&descriptor, "mallory", "wrong", NOW + 1).unwrap();
        assert_eq!(
            admin.apply_remote_frame("owner-endpoint", "mallory", &wrong),
            "invalid or revoked channel link"
        );
        // No secret, no join frame; expired descriptor, no join.
        assert!(descriptor_join_request(&descriptor, "alice", "", NOW + 1).is_err());
        assert!(
            descriptor_join_request(
                &descriptor,
                "alice",
                "s3cret",
                NOW + CHANNEL_DESCRIPTOR_TTL_MILLIS,
            )
            .is_err()
        );
        // Joiner seed: real meta, not yet a subscriber, and
        // the empty secret means it cannot mint a join link
        // that anyone could join through.
        let seeded = joiner_state(&descriptor);
        assert_eq!(seeded.meta.as_ref().unwrap().title, "News BD");
        assert!(!seeded.subscribers.contains("alice"));
        assert!(seeded.is_admin("owner-endpoint"));
        let mut seeded = seeded;
        assert!(matches!(
            seeded.request_join("mallory", ""),
            crate::channels_v2::JoinOutcome::Rejected(_)
        ));
    }
}
