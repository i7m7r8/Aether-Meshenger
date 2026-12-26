//! Channel app wiring: `channels_v2` state persisted in the
//! encrypted store (`app_state` key `channels_v2`), wire-frame
//! dispatch, and honest EN/BN summaries for the Signal-style UI.
//!
//! Serverless honesty: public = hybrid-signed descriptor
//! published as a chunked BEP 44 record under the channel id
//! (`channel_dht_app`) + link-secret join, no
//! directory/search index; private = nothing published, ever;
//! no fixed subscriber limit (per-subscriber fan-out, reach
//! adapts to members' devices and networks); view counts
//! self-reported.

use std::collections::HashMap;
use std::fmt::Write as _;

use aether_crypto::SecretString;
use aether_messaging::channel_dht::joiner_state;
use aether_messaging::channels_v2::{
    ChannelAction, ChannelFrame, ChannelMeta, ChannelRole, ChannelState, ChannelVisibility,
    JoinPolicy, SignedChannelDescriptor,
};
use aether_messaging::envelope::CustomFrame;
use aether_store::Store;
use tracing::warn;

/// Encrypted-store key for the channel-state map.
pub const APP_STATE_CHANNELS: &str = "channels_v2";

/// All known channel states by channel id.
pub type ChannelBook = HashMap<String, ChannelState>;

/// Load the channel book (empty on missing/unreadable: channel
/// metadata must never block startup).
#[must_use]
pub fn load_book(store: &Store) -> ChannelBook {
    load_book_checked(store).unwrap_or_default()
}

/// `None` = stored book unreadable/corrupt: mutators must
/// not save a fresh one-entry book over every channel's
/// join secret/roster. Readers use [`load_book`].
fn load_book_checked(store: &Store) -> Option<ChannelBook> {
    match store.get_app_state(APP_STATE_CHANNELS) {
        Ok(book) => Some(book.unwrap_or_default()),
        Err(e) => {
            warn!("channel book corrupt ({e}); refusing to overwrite");
            None
        }
    }
}

/// Persist the channel book into the encrypted store.
pub fn save_book(store: &Store, book: &ChannelBook) {
    if let Err(e) = store.put_app_state(APP_STATE_CHANNELS, book) {
        warn!("could not save channel states: {e}");
    }
}

/// Register a freshly created channel. Default is the safe
/// type: private + approval + comments on; the owner can switch
/// to public/open in channel settings. `join_secret` must be
/// caller-generated CSPRNG hex (never derived from the title).
pub fn register_created(
    store: &Store,
    channel_id: &str,
    title: &str,
    owner_id: &str,
    subscribers: &[String],
    join_secret: SecretString,
    created_millis: u64,
) {
    let Some(mut book) = load_book_checked(store) else {
        return;
    };
    let mut state = ChannelState::new(ChannelMeta {
        channel_id: channel_id.to_string(),
        title: title.to_string(),
        description: String::new(),
        owner_id: owner_id.to_string(),
        visibility: ChannelVisibility::Private,
        join_policy: JoinPolicy::Approval,
        comments_enabled: true,
        join_secret,
        created_millis,
    });
    for sub in subscribers {
        state.subscribers.insert(sub.clone());
    }
    book.insert(channel_id.to_string(), state);
    save_book(store, &book);
}

/// State for one channel, if known.
#[must_use]
pub fn state_for(store: &Store, channel_id: &str) -> Option<ChannelState> {
    load_book(store).remove(channel_id)
}

/// Register state for a channel that predates v2 state (legacy
/// or converted from a group): private + approval defaults,
/// existing members/admins carried over, caller-supplied CSPRNG
/// join secret. No-op when state already exists. Returns the
/// (possibly pre-existing) state.
pub fn ensure_registered(
    store: &Store,
    channel_id: &str,
    title: &str,
    owner_id: &str,
    members: &[String],
    admins: &[String],
    join_secret: SecretString,
    created_millis: u64,
) -> ChannelState {
    let mut book = load_book_checked(store);
    if let Some(existing) = book.as_ref().and_then(|b| b.get(channel_id)) {
        return existing.clone();
    }
    let mut state = ChannelState::new(ChannelMeta {
        channel_id: channel_id.to_string(),
        title: title.to_string(),
        description: String::new(),
        owner_id: owner_id.to_string(),
        visibility: ChannelVisibility::Private,
        join_policy: JoinPolicy::Approval,
        comments_enabled: true,
        join_secret,
        created_millis,
    });
    for member in members {
        state.subscribers.insert(member.clone());
    }
    for admin in admins {
        state.admins.insert(admin.clone());
        state.subscribers.insert(admin.clone());
    }
    if let Some(book) = &mut book {
        book.insert(channel_id.to_string(), state.clone());
        save_book(store, book);
    }
    state
}

/// Mutate one channel's state and persist. Returns `false`
/// (nothing saved) when the channel is unknown or `change`
/// refuses (e.g. caller is not owner/admin — the core checks).
pub fn update<F: FnOnce(&mut ChannelState) -> bool>(
    store: &Store,
    channel_id: &str,
    change: F,
) -> bool {
    let Some(mut book) = load_book_checked(store) else {
        return false;
    };
    let Some(state) = book.get_mut(channel_id) else {
        return false;
    };
    if !change(state) {
        return false;
    }
    save_book(store, &book);
    true
}

/// Drop one channel's state entirely (the local user left
/// it): join secret, subscriber list and view records go
/// with it. Returns whether state was held.
pub fn remove_state(store: &Store, channel_id: &str) -> bool {
    let Some(mut book) = load_book_checked(store) else {
        return false;
    };
    let removed = book.remove(channel_id).is_some();
    if removed {
        save_book(store, &book);
    }
    removed
}

/// Seed local state from a fetched public descriptor (the
/// joiner side): real title/policy/comments/owner, joiner not
/// yet a subscriber, empty join secret. An existing state
/// that already carries a join secret (we administer this
/// channel) is never overwritten by a fetched descriptor.
/// Returns the stored state.
pub fn seed_from_descriptor(store: &Store, descriptor: &SignedChannelDescriptor) -> ChannelState {
    let mut book = load_book_checked(store);
    if let Some(existing) = book
        .as_ref()
        .and_then(|b| b.get(&descriptor.meta.channel_id))
        && existing
            .meta
            .as_ref()
            .is_some_and(|meta| !meta.join_secret.is_empty())
    {
        return existing.clone();
    }
    let mut seeded = joiner_state(descriptor);
    // Keep any roster facts a previous seed/approval already
    // taught us (subscribers/admins/bans/views); only the
    // meta is refreshed from the verified descriptor.
    if let Some(existing) = book
        .as_ref()
        .and_then(|b| b.get(&descriptor.meta.channel_id))
    {
        seeded.admins.extend(existing.admins.iter().cloned());
        seeded
            .subscribers
            .extend(existing.subscribers.iter().cloned());
        seeded.banned.clone_from(&existing.banned);
        seeded.views.clone_from(&existing.views);
        seeded
            .reported_view_counts
            .clone_from(&existing.reported_view_counts);
    }
    if let Some(book) = &mut book {
        book.insert(descriptor.meta.channel_id.clone(), seeded.clone());
        save_book(store, book);
    }
    seeded
}

/// Mark the local peer subscribed after an approved join
/// decision lands (the group key travels separately). No-op
/// for unknown channels or banned peers.
pub fn note_join_approved(store: &Store, channel_id: &str, local_peer: &str) -> bool {
    update(store, channel_id, |channel| {
        if channel.banned.contains(local_peer) {
            return false;
        }
        channel.pending_join.remove(local_peer);
        channel.subscribers.insert(local_peer.to_string());
        true
    })
}

/// Honest EN/BN line for a descriptor publish outcome.
/// `stored_at == 0` reached nobody and must never read as
/// published; private channels publish nothing by design.
#[must_use]
pub fn descriptor_publish_line(public: bool, stored_at: Option<u32>, bn: bool) -> String {
    match (public, stored_at, bn) {
        (false, _, true) => {
            "প্রাইভেট চ্যানেল: Nostr রিলেতে কিছুই প্রকাশ করা হয় না। আগের পাবলিক বর্ণনা থাকলে তা মেয়াদ শেষে (সর্বোচ্চ ২ দিন) অকার্যকর হবে।"
                .to_string()
        }
        (false, _, false) => {
            "Private channel: nothing is published to Nostr relays. Any earlier public descriptor stops working at expiry (within 2 days)."
                .to_string()
        }
        (true, Some(stored_at), true) if stored_at > 0 => format!(
            "পাবলিক বর্ণনা Nostr রিলেতে প্রকাশিত ({stored_at}টি রিলেতে সংরক্ষিত)। লিংক/QR থাকলে যে কেউ চ্যানেলটি খুঁজে যোগদানের অনুরোধ পাঠাতে পারবেন; কোনো ডিরেক্টরি বা গ্লোবাল সার্চ নেই।"
        ),
        (true, Some(stored_at), false) if stored_at > 0 => format!(
            "Public descriptor published to Nostr relays (stored on {stored_at} relays). Anyone with the link/QR can find the channel and request to join; there is no directory or global search."
        ),
        (true, _, true) => {
            "পাবলিক বর্ণনা এখনো Nostr রিলেতে পৌঁছায়নি — অনলাইনে থাকলে আবার চেষ্টা হবে। ততক্ষণ লিংক/QR দিয়েই যোগদান চলবে।"
                .to_string()
        }
        (true, _, false) => {
            "Public descriptor has not reached Nostr relays yet — it retries while you are online. Joining by link/QR still works meanwhile."
                .to_string()
        }
    }
}

/// Join-decision frame to send the requester after an
/// approve/reject, so their side learns the outcome (the group
/// key itself travels separately on approve).
#[must_use]
pub fn decision_frame(
    channel_id: &str,
    caller: &str,
    approved: bool,
    created_millis: u64,
) -> ChannelFrame {
    ChannelFrame {
        action: ChannelAction::JoinDecision,
        channel_id: channel_id.to_string(),
        peer_id: caller.to_string(),
        join_secret: None,
        post_id: None,
        view_count: None,
        approved: Some(approved),
        created_millis,
    }
}

/// Result of applying one inbound channel frame.
pub struct ChannelFrameOutcome {
    /// Short outcome string for logging/UI.
    pub outcome: &'static str,
    /// `(channel_id, post_id, new_count)` when a view report
    /// grew the count on this (admin) device: the caller
    /// broadcasts the aggregate count to subscribers.
    pub view_grew: Option<(String, String, u64)>,
}

/// Apply an inbound channel frame from authenticated `peer`.
/// Returns `Some(outcome)` when the frame was a channel frame
/// (handled or honestly ignored), `None` for other kinds.
/// State changes persist immediately. `local_peer` gates view
/// recording: only admins record who viewed (see core).
#[must_use]
pub fn handle_frame(
    store: &Store,
    local_peer: &str,
    peer: &str,
    custom: &CustomFrame,
) -> Option<ChannelFrameOutcome> {
    let frame = ChannelFrame::from_custom_frame(custom).ok()??;
    let mut book = load_book(store);
    let Some(state) = book.get_mut(&frame.channel_id) else {
        return Some(ChannelFrameOutcome {
            outcome: "ignored: unknown channel",
            view_grew: None,
        });
    };
    let outcome = state.apply_remote_frame(local_peer, peer, &frame);
    let view_grew = (outcome == "view recorded")
        .then(|| {
            frame.post_id.as_ref().map(|post_id| {
                (
                    frame.channel_id.clone(),
                    post_id.clone(),
                    state.view_count(post_id) as u64,
                )
            })
        })
        .flatten();
    save_book(store, &book);
    Some(ChannelFrameOutcome { outcome, view_grew })
}

/// Honest one-line channel summary for list/header, EN or BN:
/// type, subscriber count, pending approvals, role. No
/// fixed subscriber limit is shown: capacity is dynamic,
/// set by members' devices and networks (Jami-style).
#[must_use]
pub fn summary_line(state: &ChannelState, local_peer: &str, bn: bool) -> String {
    let Some(meta) = &state.meta else {
        return String::new();
    };
    let kind = match (meta.visibility, bn) {
        (ChannelVisibility::Public, true) => "পাবলিক চ্যানেল",
        (ChannelVisibility::Public, false) => "Public channel",
        (ChannelVisibility::Private, true) => "প্রাইভেট চ্যানেল",
        (ChannelVisibility::Private, false) => "Private channel",
    };
    let role = match (state.role_of(local_peer), bn) {
        (Some(ChannelRole::Owner), true) => "মালিক",
        (Some(ChannelRole::Owner), false) => "Owner",
        (Some(ChannelRole::Admin), true) => "অ্যাডমিন",
        (Some(ChannelRole::Admin), false) => "Admin",
        (Some(ChannelRole::Subscriber), true) => "সাবস্ক্রাইবার",
        (Some(ChannelRole::Subscriber), false) => "Subscriber",
        (None, _) => "",
    };
    let subs = if bn {
        format!("{} জন সাবস্ক্রাইবার", state.subscriber_count())
    } else {
        format!("{} subscribers", state.subscriber_count())
    };
    let mut line = format!("{kind} · {subs}");
    if !role.is_empty() {
        line.push_str(" · ");
        line.push_str(role);
    }
    if state.pending_count() > 0 {
        if bn {
            let _ = write!(line, " · {}টি যোগদানের অনুরোধ অপেক্ষমাণ", state.pending_count());
        } else {
            let _ = write!(line, " · {} join requests pending", state.pending_count());
        }
    }
    if meta.comments_enabled {
        line.push_str(if bn {
            " · মন্তব্য চালু"
        } else {
            " · comments on"
        });
    }
    // Honesty: counts are subscriber self-reports, and only
    // admins ever learn who viewed.
    line.push_str(if bn {
        " · ভিউ সাবস্ক্রাইবারদের নিজের রিপোর্ট"
    } else {
        " · views self-reported"
    });
    line
}

/// Summary for a channel id, or empty when unknown (legacy
/// channel created before v2 state existed).
#[must_use]
pub fn summary_for(store: &Store, channel_id: &str, local_peer: &str, bn: bool) -> String {
    load_book(store)
        .get(channel_id)
        .map_or_else(String::new, |s| summary_line(s, local_peer, bn))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> ChannelState {
        let mut s = ChannelState::new(ChannelMeta {
            channel_id: "c1".into(),
            title: "News".into(),
            description: String::new(),
            owner_id: "owner".into(),
            visibility: ChannelVisibility::Public,
            join_policy: JoinPolicy::Open,
            comments_enabled: true,
            join_secret: "s".into(),
            created_millis: 1,
        });
        s.subscribers.insert("alice".into());
        s.pending_join.insert("bob".into());
        s
    }

    #[test]
    fn decision_frame_and_update_gate() {
        let frame = decision_frame("c1", "owner", true, 7);
        assert_eq!(frame.action, ChannelAction::JoinDecision);
        assert_eq!(frame.approved, Some(true));
        assert!(frame.join_secret.is_none());
    }

    #[test]
    fn descriptor_publish_line_is_honest_en_bn() {
        let en = descriptor_publish_line(true, Some(4), false);
        assert!(en.contains("stored on 4 relays"));
        assert!(en.contains("no directory or global search"));
        let bn = descriptor_publish_line(true, Some(4), true);
        assert!(bn.contains("4টি রিলেতে"));
        assert!(bn.contains("গ্লোবাল সার্চ নেই"));
        // Stored nowhere never reads as published.
        assert!(descriptor_publish_line(true, Some(0), false).contains("not reached"));
        assert!(descriptor_publish_line(true, None, true).contains("পৌঁছায়নি"));
        // Private publishes nothing, expiry stated honestly.
        assert!(descriptor_publish_line(false, None, false).contains("nothing is published"));
        assert!(descriptor_publish_line(false, None, true).contains("কিছুই প্রকাশ করা হয় না"));
    }

    #[test]
    fn summary_is_honest_en_bn() {
        let s = state();
        let en = summary_line(&s, "owner", false);
        assert!(en.contains("Public channel"));
        assert!(en.contains("2 subscribers"));
        assert!(!en.contains("max"));
        assert!(en.contains("1 join requests pending"));
        assert!(en.contains("views self-reported"));
        let bn = summary_line(&s, "alice", true);
        assert!(!bn.contains("সর্বোচ্চ"));
        assert!(bn.contains("পাবলিক চ্যানেল"));
        assert!(bn.contains("সাবস্ক্রাইবার"));
    }
}
