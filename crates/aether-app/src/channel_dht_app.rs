//! App wiring for public-channel DHT descriptors
//! (`aether_messaging::channel_dht`): owner-side publish
//! (toggle + periodic first-contact round), joiner-side
//! fetch + join-request queue.
//!
//! Privacy gates, in order: private channels publish nothing
//! (core refuses before any DHT put); only the owner
//! publishes (an admin republishing under their own identity
//! would fork the descriptor's owner binding); hidden
//! presence publishes nothing (a descriptor names the owner
//! endpoint id + title — an announcement, gated like the
//! identity record; existing copies expire on their signed
//! TTL). DHT discovery off publishes/fetches nothing and the
//! UI says so instead of faking it.
//!
//! Join honesty: fetching a descriptor grants nothing — the
//! link secret is still checked admin-side, approval policy
//! still applies, and the group key still arrives from an
//! admin. The descriptor only tells the joiner who the owner
//! is (endpoint id + identity keys, pinned TOFU/unverified
//! like a first invite) and what the channel claims to be.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use aether_messaging::channel_dht::{
    DescriptorFetch, descriptor_join_request, fetch_descriptor, publish_descriptor,
};
use aether_messaging::channels_v2::{ChannelState, ChannelVisibility, JoinPolicy, signing_bytes};
use aether_p2p::DhtRecordStore;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{AppState, channel_app, contact_presence, now_millis, rendezvous_app};

/// Encrypted-store key: per-channel publish ledger so the
/// periodic round republishes once per epoch (fetch tries
/// current + previous epoch) or when the meta changes, not
/// every round.
const APP_STATE_LEDGER: &str = "channel_descriptor_ledger_v1";
/// Encrypted-store key: join requests waiting for a session
/// with the channel owner. Carries the link secret, so it
/// lives only in the encrypted store, like channel state.
const APP_STATE_PENDING_JOINS: &str = "channel_pending_joins_v1";
/// Descriptor fetch timeout per epoch.
const FETCH_TIMEOUT: Duration = Duration::from_secs(20);
/// A queued join request lives at most this long: the link
/// secret it carries must not sit in the store forever for a
/// channel the user forgot, and a descriptor/approval that
/// has not landed in a week needs a fresh link anyway.
const PENDING_JOIN_TTL_MILLIS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Re-send a queued join request at most this often until
/// the subscription actually lands: one handed-to-address
/// send is not a delivery receipt, so dropping the row on
/// first send lost joins whenever the owner was offline.
const PENDING_JOIN_RESEND_MILLIS: u64 = 60 * 60 * 1000;
/// Bound on queued joins (each carries a link secret).
const MAX_PENDING_JOINS: usize = 32;

#[derive(Clone, Serialize, Deserialize)]
struct LedgerEntry {
    meta_hash: String,
    epoch: u64,
    published_millis: u64,
}

#[derive(Serialize, Deserialize)]
struct PendingJoin {
    channel_id: String,
    owner_id: String,
    secret: String,
    created_millis: u64,
    /// Last time the join frame was handed to the owner's
    /// address (not a delivery receipt — see
    /// [`PENDING_JOIN_RESEND_MILLIS`]).
    #[serde(default)]
    last_sent_millis: u64,
}

impl Drop for PendingJoin {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.secret);
    }
}

/// Drop expired pending joins and cap the queue (newest
/// kept). Pure so the expiry/cap policy is unit-tested
/// without a store.
fn prune_pending_joins(pending: Vec<PendingJoin>, now_millis: u64) -> Vec<PendingJoin> {
    let mut pending: Vec<PendingJoin> = pending
        .into_iter()
        .filter(|join| now_millis.saturating_sub(join.created_millis) < PENDING_JOIN_TTL_MILLIS)
        .collect();
    if pending.len() > MAX_PENDING_JOINS {
        let excess = pending.len() - MAX_PENDING_JOINS;
        pending.drain(..excess);
    }
    pending
}

/// Outcome of one publish attempt, for honest UI copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishOutcome {
    /// Stored at this many Nostr relays (0 = reached nobody).
    Published(u32),
    /// Private channel: nothing published, by design.
    Private,
    /// Local peer is not the owner: only the owner publishes.
    NotOwner,
    /// DHT discovery is off in Settings.
    DhtOff,
    /// Hidden presence: announcement gated.
    Hidden,
    /// Publish attempted and failed / stored nowhere.
    Failed,
}

impl PublishOutcome {
    /// EN/BN status line for the channel-settings card.
    #[must_use]
    pub fn line(self, bn: bool) -> String {
        match self {
            Self::Published(stored_at) => {
                channel_app::descriptor_publish_line(true, Some(stored_at), bn)
            }
            Self::Private => channel_app::descriptor_publish_line(false, None, bn),
            Self::NotOwner if bn => {
                "শুধু মালিক পাবলিক বর্ণনা প্রকাশ করতে পারেন।".to_string()
            }
            Self::NotOwner => "Only the owner can publish the public descriptor.".to_string(),
            Self::DhtOff if bn => {
                "Nostr relay আবিষ্কার বন্ধ, তাই পাবলিক বর্ণনা প্রকাশ হয়নি। সেটিংসে Nostr relay চালু করুন; লিংক/QR যোগদান তবু চলবে।"
                    .to_string()
            }
            Self::DhtOff => {
                "Nostr relay discovery is off, so the public descriptor was not published. Turn Nostr relay discovery on in Settings; link/QR joining still works."
                    .to_string()
            }
            Self::Hidden if bn => {
                "লুকানো উপস্থিতি চালু, তাই পাবলিক বর্ণনা প্রকাশ হয়নি। আগের বর্ণনা থাকলে মেয়াদ শেষে অকার্যকর হবে।"
                    .to_string()
            }
            Self::Hidden => {
                "Hidden presence is on, so the public descriptor was not published. Any earlier descriptor stops working at expiry."
                    .to_string()
            }
            Self::Failed => channel_app::descriptor_publish_line(true, None, bn),
        }
    }
}

fn meta_hash(channel: &ChannelState) -> Option<String> {
    channel
        .meta
        .as_ref()
        .map(|meta| aether_crypto::hash::blake3_hex(&signing_bytes(meta)))
}

fn load_ledger(state: &AppState) -> HashMap<String, LedgerEntry> {
    state
        .store
        .get_app_state(APP_STATE_LEDGER)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_ledger(state: &AppState, ledger: &HashMap<String, LedgerEntry>) {
    if let Err(e) = state.store.put_app_state(APP_STATE_LEDGER, ledger) {
        warn!("could not save channel descriptor ledger: {e}");
    }
}

/// Publish every owned public channel whose descriptor is
/// due (meta changed or new epoch). Private and non-owned
/// channels are counted, never published. Called from the
/// first-contact round with its shared DHT store; the
/// hidden-presence gate is re-read here so a flip mid-round
/// still gates.
pub async fn publish_owned_public(state: &Arc<AppState>, dht: &dyn DhtRecordStore) {
    if contact_presence::hidden_presence(state) || !state.dht_enabled() {
        return;
    }
    let now = now_millis();
    let epoch = aether_messaging::first_contact_dht::first_contact_epoch(now);
    let book = channel_app::load_book(&state.store);
    let mut ledger = load_ledger(state);
    let mut ledger_dirty = false;
    let (mut published, mut private, mut not_owner, mut failed) = (0u32, 0u32, 0u32, 0u32);
    for (channel_id, channel) in &book {
        // Re-read the gates per channel: a hidden-presence
        // or DHT-off flip mid-round must stop the remaining
        // announcements, not just the next round.
        if contact_presence::hidden_presence(state) || !state.dht_enabled() {
            break;
        }
        let Some(meta) = &channel.meta else { continue };
        if meta.visibility != ChannelVisibility::Public {
            private += 1;
            continue;
        }
        if meta.owner_id != state.local_peer_id || !channel.is_owner(&state.local_peer_id) {
            not_owner += 1;
            continue;
        }
        let Some(hash) = meta_hash(channel) else {
            continue;
        };
        // Same descriptor already published this epoch is
        // skipped only while that publish is fresh (<12 h,
        // half the epoch): DHT copies expire, so an old
        // publish in the same epoch still needs a refresh.
        if ledger.get(channel_id).is_some_and(|entry| {
            entry.meta_hash == hash
                && entry.epoch == epoch
                && now.saturating_sub(entry.published_millis) < 12 * 60 * 60 * 1000
        }) {
            continue;
        }
        let Ok(identity) = state.identity.identity() else {
            failed += 1;
            continue;
        };
        match publish_descriptor(dht, meta, &identity, now).await {
            Ok(receipt) if receipt.stored_at > 0 => {
                published += 1;
                ledger.insert(
                    channel_id.clone(),
                    LedgerEntry {
                        meta_hash: hash,
                        epoch,
                        published_millis: now,
                    },
                );
                ledger_dirty = true;
                info!(
                    "channel descriptor published for {channel_id} (stored on {} relays)",
                    receipt.stored_at
                );
            }
            Ok(_) => {
                failed += 1;
                warn!("channel descriptor for {channel_id} stored nowhere; will retry");
            }
            Err(e) => {
                failed += 1;
                warn!("channel descriptor publish for {channel_id} failed: {e}");
            }
        }
    }
    if ledger_dirty {
        save_ledger(state, &ledger);
    }
    if published + failed > 0 {
        info!(
            "channel descriptors: {published} published, {failed} failed, \
             {private} private skipped, {not_owner} not-owned skipped"
        );
    }
}

/// Publish one channel's descriptor now (settings toggle).
/// Synchronous for the background toggle handler; never call
/// on the UI thread or inside the runtime.
#[must_use]
pub fn publish_one(state: &AppState, channel_id: &str) -> PublishOutcome {
    let Some(channel) = channel_app::state_for(&state.store, channel_id) else {
        return PublishOutcome::Failed;
    };
    let Some(meta) = channel.meta.clone() else {
        return PublishOutcome::Failed;
    };
    if meta.visibility != ChannelVisibility::Public {
        return PublishOutcome::Private;
    }
    if meta.owner_id != state.local_peer_id || !channel.is_owner(&state.local_peer_id) {
        return PublishOutcome::NotOwner;
    }
    if contact_presence::hidden_presence(state) {
        return PublishOutcome::Hidden;
    }
    if !state.dht_enabled() {
        return PublishOutcome::DhtOff;
    }
    let Some(dht) = rendezvous_app::dht_client(state) else {
        return PublishOutcome::Failed;
    };
    let Ok(identity) = state.identity.identity() else {
        return PublishOutcome::Failed;
    };
    let now = now_millis();
    let store: aether_p2p::SharedDhtStore = Arc::new(dht);
    match state
        .runtime
        .block_on(publish_descriptor(&*store, &meta, &identity, now))
    {
        Ok(receipt) if receipt.stored_at > 0 => {
            if let Some(hash) = meta_hash(&channel) {
                let mut ledger = load_ledger(state);
                ledger.insert(
                    channel_id.to_string(),
                    LedgerEntry {
                        meta_hash: hash,
                        epoch: aether_messaging::first_contact_dht::first_contact_epoch(now),
                        published_millis: now,
                    },
                );
                save_ledger(state, &ledger);
            }
            PublishOutcome::Published(receipt.stored_at)
        }
        Ok(_) => PublishOutcome::Failed,
        Err(e) => {
            warn!("channel descriptor publish for {channel_id} failed: {e}");
            PublishOutcome::Failed
        }
    }
}

fn load_pending_joins(state: &AppState) -> Vec<PendingJoin> {
    state
        .store
        .get_app_state(APP_STATE_PENDING_JOINS)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_pending_joins(state: &AppState, pending: &[PendingJoin]) {
    if let Err(e) = state.store.put_app_state(APP_STATE_PENDING_JOINS, &pending) {
        warn!("could not save pending channel joins: {e}");
    }
}

/// Send queued join requests whose owner session + address
/// now exist. A row stays queued until the subscription
/// actually lands (a handed-to-address send is not a
/// delivery receipt — dropping the row then lost the join
/// whenever the owner was offline), re-sent at most hourly,
/// and expires after [`PENDING_JOIN_TTL_MILLIS`].
pub fn flush_pending_joins(state: &AppState) {
    let pending = load_pending_joins(state);
    if pending.is_empty() {
        return;
    }
    let now = now_millis();
    let mut remaining = Vec::new();
    for mut join in prune_pending_joins(pending, now) {
        let already = channel_app::state_for(&state.store, &join.channel_id)
            .is_some_and(|channel| channel.subscribers.contains(&state.local_peer_id));
        if already {
            continue;
        }
        let due = join.last_sent_millis == 0
            || now.saturating_sub(join.last_sent_millis) >= PENDING_JOIN_RESEND_MILLIS;
        let sent = due
            && state.session.has_session(&join.owner_id)
            && state.peer_addr(&join.owner_id).is_some()
            && Uuid::parse_str(&join.channel_id).is_ok_and(|channel_uuid| {
                let frame = aether_messaging::channels_v2::ChannelFrame::join_request(
                    join.channel_id.clone(),
                    state.local_peer_id.clone(),
                    join.secret.clone(),
                );
                frame.to_custom_frame().is_ok_and(|custom| {
                    let envelope = aether_messaging::envelope::Envelope::for_custom(
                        state.local_peer_id.clone(),
                        channel_uuid,
                        custom,
                    );
                    crate::send_envelope_to_peer_hops(
                        state,
                        &join.owner_id,
                        &envelope,
                        aether_messaging::route_hops::HopScope::Message,
                    )
                    .iter()
                    .any(|hop| hop.outcome == aether_messaging::route_hops::HopOutcome::Sent)
                })
            });
        if sent {
            join.last_sent_millis = now;
            info!(
                "channel join request sent for {} to owner {} (kept queued until subscribed)",
                join.channel_id, join.owner_id
            );
        }
        remaining.push(join);
    }
    save_pending_joins(state, &remaining);
}

/// Join a public channel from its link: fetch + verify the
/// signed descriptor from Nostr relays, seed local state, pin the
/// owner identity (TOFU, unverified), queue the join request
/// and start the owner session. Returns an honest EN status
/// line for the log; the placeholder channel row is the
/// visible feedback.
///
/// # Errors
/// Bad link, DHT off, descriptor not found / invalid /
/// timed out, owner identity mismatch, or already subscribed.
#[expect(clippy::too_many_lines)] // fetch, verify, seed and queue one join flow
pub fn join_via_link(state: &AppState, link: &str) -> anyhow::Result<String> {
    let (channel_id, secret) = ChannelState::parse_join_link(link)
        .ok_or_else(|| anyhow::anyhow!("invalid channel link"))?;
    let channel_uuid =
        Uuid::parse_str(&channel_id).map_err(|_| anyhow::anyhow!("invalid channel link"))?;
    if let Some(existing) = channel_app::state_for(&state.store, &channel_id)
        && existing.subscribers.contains(&state.local_peer_id)
        && existing
            .meta
            .as_ref()
            .is_some_and(|meta| meta.owner_id != state.local_peer_id)
    {
        anyhow::bail!("you are already subscribed to this channel");
    }
    if !state.dht_enabled() {
        anyhow::bail!(
            "Nostr relay discovery is off, so this public channel cannot be looked up — turn Nostr relay discovery on in Settings, or ask an admin to invite you directly."
        );
    }
    let Some(dht) = rendezvous_app::dht_client(state) else {
        anyhow::bail!("channel lookup unavailable — the Nostr relays could not be reached");
    };
    let store: aether_p2p::SharedDhtStore = Arc::new(dht);
    let now = now_millis();
    let fetched = state.runtime.block_on(fetch_descriptor(
        &*store,
        &channel_id,
        None,
        now,
        FETCH_TIMEOUT,
    ))?;
    let descriptor = match fetched {
        DescriptorFetch::Found(descriptor) => *descriptor,
        DescriptorFetch::NotFound => anyhow::bail!(
            "this channel was not found on the Nostr relays — it may be private, its descriptor may have expired, or the owner has not published it yet. Ask an admin to invite you directly."
        ),
        DescriptorFetch::Invalid => anyhow::bail!(
            "this channel's relay descriptor failed verification and was rejected — ask an admin for a fresh link or a direct invite."
        ),
        DescriptorFetch::TimedOut => {
            anyhow::bail!("channel lookup timed out — check your connection and try again.")
        }
    };
    let owner_id = descriptor.meta.owner_id.clone();
    if owner_id == state.local_peer_id {
        anyhow::bail!("that channel link is your own channel");
    }
    // A previously pinned owner identity outranks the
    // descriptor: a descriptor naming a different identity
    // for a known owner endpoint is a squat/fork, refused.
    if let Some(expected) = state.expected_fingerprint(&owner_id)
        && expected != descriptor.owner_fingerprint()
    {
        anyhow::bail!(
            "this channel descriptor names a different owner identity than the one pinned for that owner — refused. Compare safety numbers with the owner out of band."
        );
    }
    // Build (and thereby re-verify) the join frame before
    // mutating any local state.
    let _frame = descriptor_join_request(&descriptor, &state.local_peer_id, &secret, now)?;
    crate::record_expected_fingerprint(state, &owner_id, &descriptor.owner_fingerprint());
    crate::note_peer_identity(state, &owner_id, &descriptor.owner)?;
    channel_app::seed_from_descriptor(&state.store, &descriptor);
    // Placeholder rows so the pending channel is visible and
    // the group-key handout authorises the owner sender; the
    // key frame overwrites both with the real roster.
    if crate::conversation_record(state, channel_uuid).is_none() {
        let _ = state
            .store
            .put_conversation(&aether_store::ConversationRecord {
                id: channel_id.clone(),
                kind: "channel".to_string(),
                title: descriptor.meta.title.clone(),
                members: vec![owner_id.clone(), state.local_peer_id.clone()],
                last_message_millis: 0,
                unread_count: 0,
                muted: false,
                folder: None,
                archived: false,
                disappearing_timer_secs: None,
                is_saved_messages: false,
                pinned_message_ids: Vec::new(),
            });
    }
    if state
        .store
        .get_group_record(&channel_id)
        .ok()
        .flatten()
        .is_none()
    {
        let _ = state.store.put_group_record(&aether_store::GroupRecord {
            id: channel_id.clone(),
            name: descriptor.meta.title.clone(),
            members: vec![owner_id.clone(), state.local_peer_id.clone()],
            admins: vec![owner_id.clone()],
            owner_id: Some(owner_id.clone()),
            is_channel: true,
            created_millis: now,
        });
    }
    let mut pending = load_pending_joins(state);
    pending.retain(|join| join.channel_id != channel_id);
    pending.push(PendingJoin {
        channel_id: channel_id.clone(),
        owner_id: owner_id.clone(),
        secret,
        created_millis: now,
        last_sent_millis: 0,
    });
    save_pending_joins(state, &prune_pending_joins(pending, now));
    if let Ok(mut current) = state.current_conversation.lock() {
        *current = Some(channel_uuid);
    }
    // Start the owner session (identity already pinned from
    // the descriptor, so the id-only dial path applies), then
    // send the join request if the session already exists;
    // otherwise the periodic round flushes it.
    if let Err(e) = crate::establish_peer_session(state, &owner_id) {
        info!("channel join: owner session setup deferred: {e}");
    }
    flush_pending_joins(state);
    let policy = match descriptor.meta.join_policy {
        JoinPolicy::Open => "open join: the group key arrives from an admin once the request lands",
        JoinPolicy::Approval => {
            "admin approval required: you join once an admin accepts the request"
        }
    };
    Ok(format!(
        "join request queued for public channel {:?} ({policy}); owner identity pinned unverified — compare the safety number out of band",
        descriptor.meta.title
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_outcome_lines_are_honest_en_bn() {
        assert!(
            PublishOutcome::Published(3)
                .line(false)
                .contains("stored on 3 relays")
        );
        assert!(
            PublishOutcome::Published(3)
                .line(true)
                .contains("3টি রিলেতে")
        );
        assert!(
            PublishOutcome::Private
                .line(false)
                .contains("nothing is published")
        );
        assert!(PublishOutcome::Private.line(true).contains("কিছুই প্রকাশ"));
        assert!(
            PublishOutcome::DhtOff
                .line(false)
                .contains("Nostr relay discovery is off")
        );
        assert!(
            PublishOutcome::DhtOff
                .line(true)
                .contains("Nostr relay আবিষ্কার বন্ধ")
        );
        assert!(
            PublishOutcome::Hidden
                .line(false)
                .contains("Hidden presence")
        );
        assert!(PublishOutcome::Hidden.line(true).contains("লুকানো উপস্থিতি"));
        assert!(PublishOutcome::Failed.line(false).contains("not reached"));
        assert!(PublishOutcome::NotOwner.line(true).contains("শুধু মালিক"));
    }

    fn pending(channel: &str, created_millis: u64) -> PendingJoin {
        PendingJoin {
            channel_id: channel.to_string(),
            owner_id: "owner".to_string(),
            secret: "s3cret".to_string(),
            created_millis,
            last_sent_millis: 0,
        }
    }

    #[test]
    fn pending_joins_expire_and_cap_exactly() {
        let now = 100 * PENDING_JOIN_TTL_MILLIS;
        let kept = prune_pending_joins(
            vec![
                pending("fresh", now - 1_000),
                pending("edge", now - PENDING_JOIN_TTL_MILLIS + 1),
                pending("expired", now - PENDING_JOIN_TTL_MILLIS),
                pending("ancient", 1),
            ],
            now,
        );
        let ids: Vec<&str> = kept.iter().map(|join| join.channel_id.as_str()).collect();
        assert_eq!(ids, ["fresh", "edge"]);
        // Cap keeps the newest MAX_PENDING_JOINS exactly.
        let many: Vec<PendingJoin> = (0..MAX_PENDING_JOINS + 5)
            .map(|i| pending(&format!("chan-{i}"), now - 1_000))
            .collect();
        let kept = prune_pending_joins(many, now);
        assert_eq!(kept.len(), MAX_PENDING_JOINS);
        assert_eq!(kept[0].channel_id, "chan-5");
        assert_eq!(
            kept[MAX_PENDING_JOINS - 1].channel_id,
            format!("chan-{}", MAX_PENDING_JOINS + 4)
        );
    }
}
