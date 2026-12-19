//! Story DHT health UI wiring.
//!
//! Surfaces the real state of this device's story deposits
//! on the public DHT (core mailbox:
//! `aether_messaging::story_dht_mailbox`, app outbox:
//! `story_dht_outbox` in the encrypted store) in the
//! connection constellation overlay, next to the general
//! DHT storage-health line.
//!
//! Honesty rules: every count is read from the persisted
//! outbox — queued (never published), published and still
//! awaiting the recipient's ack tombstone, waiting out a
//! retry backoff, expiring soon. Replication depth is only
//! shown when a publish receipt actually recorded it
//! (`last_min_stored_at`); older outbox rows without that
//! field say nothing about replication instead of inventing
//! a number. DHT discovery off and "nothing waiting" are
//! stated plainly. No server, no peer custody: deposits are
//! encrypted BEP 44 chunks on public mainline DHT nodes,
//! re-seeded while this device is online, and retention is
//! best-effort — the note under the line says so.

use std::collections::HashSet;

use serde::Deserialize;
use slint::SharedString;
use uuid::Uuid;

use crate::{AppState, AppWindow, is_bn, now_millis};

/// Encrypted-store key of the story DHT outbox. Kept in
/// sync with `story_dht_app::APP_STATE_OUTBOX`; read here
/// through a minimal mirror so the health line works even
/// while the mailbox wiring is being integrated.
const APP_STATE_OUTBOX: &str = "story_dht_outbox";

/// Republish cadence for unacked story deposits (mirrors
/// `STORY_DHT_REPUBLISH_INTERVAL_MILLIS` in the core
/// mailbox): a published deposit older than this is due a
/// re-seed on the next node tick while online.
const REPUBLISH_INTERVAL_MILLIS: u64 = 30 * 60 * 1000;

/// A deposit expiring within this window is flagged, so
/// the user can see a story is about to leave the DHT.
const EXPIRING_SOON_MILLIS: u64 = 2 * 60 * 60 * 1000;

/// Minimal mirror of one persisted story DHT outbox entry.
/// Unknown fields are ignored, so newer outbox rows (with
/// receipt fields) and older rows (without) both read.
#[derive(Clone, Debug, Deserialize)]
struct OutboxEntryMirror {
    to_peer: String,
    story_id: Uuid,
    #[serde(default)]
    slot: Option<u8>,
    #[serde(default)]
    last_published_millis: u64,
    #[serde(default)]
    next_attempt_millis: u64,
    expires_millis: u64,
    /// Weakest replication depth the last publish receipt
    /// measured (minimum storing nodes across chunks).
    /// Absent on rows written before receipts were kept.
    #[serde(default)]
    last_min_stored_at: Option<usize>,
    /// Chunk count of the last publish, when recorded.
    #[serde(default)]
    chunk_count: Option<u64>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct OutboxMirror {
    #[serde(default)]
    entries: Vec<OutboxEntryMirror>,
}

/// Aggregated, measured story-DHT health. Counts only —
/// no figure here is estimated.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StoryDhtHealth {
    /// Live (unexpired) deposits, one per story×recipient.
    pub deposits: usize,
    /// Distinct stories those deposits belong to.
    pub stories: usize,
    /// Distinct recipients still to fetch/ack.
    pub recipients: usize,
    /// Never published yet and due now.
    pub queued: usize,
    /// Waiting out a retry backoff after a failed round.
    pub retry_waiting: usize,
    /// Published at least once, ack not seen yet.
    pub published_awaiting_ack: usize,
    /// Published deposits due a re-seed (older than the
    /// republish cadence) on the next online tick.
    pub reseed_due: usize,
    /// Deposits expiring within [`EXPIRING_SOON_MILLIS`].
    pub expiring_soon: usize,
    /// Expired deposits still in the book (pruned on the
    /// next maintenance round; never counted as live).
    pub expired: usize,
    /// Weakest measured replication depth across published
    /// deposits that recorded a receipt.
    pub weakest_min_stored_at: Option<usize>,
    /// Total chunks across deposits that recorded a count.
    pub known_chunks: u64,
    /// Soonest retry time among backoff-waiting deposits.
    pub next_retry_millis: Option<u64>,
    /// Soonest expiry among live deposits.
    pub next_expiry_millis: Option<u64>,
}

/// Aggregate the outbox mirror at `now`. Pure, so the
/// honesty rules are unit-testable without a store.
pub(crate) fn summarise(entries: &[OutboxEntryMirror], now: u64) -> StoryDhtHealth {
    let mut health = StoryDhtHealth::default();
    let mut stories = HashSet::new();
    let mut recipients = HashSet::new();
    for entry in entries {
        if now > entry.expires_millis {
            health.expired += 1;
            continue;
        }
        health.deposits += 1;
        stories.insert(entry.story_id);
        recipients.insert(entry.to_peer.as_str());
        if entry.next_attempt_millis > now {
            health.retry_waiting += 1;
            health.next_retry_millis = Some(
                health
                    .next_retry_millis
                    .map_or(entry.next_attempt_millis, |next| {
                        next.min(entry.next_attempt_millis)
                    }),
            );
        } else if entry.last_published_millis == 0 {
            health.queued += 1;
        }
        if entry.last_published_millis > 0 {
            health.published_awaiting_ack += 1;
            if now.saturating_sub(entry.last_published_millis) >= REPUBLISH_INTERVAL_MILLIS {
                health.reseed_due += 1;
            }
            if let Some(stored_at) = entry.last_min_stored_at {
                health.weakest_min_stored_at = Some(
                    health
                        .weakest_min_stored_at
                        .map_or(stored_at, |weakest| weakest.min(stored_at)),
                );
            }
        }
        if entry.expires_millis.saturating_sub(now) <= EXPIRING_SOON_MILLIS {
            health.expiring_soon += 1;
        }
        health.next_expiry_millis = Some(
            health
                .next_expiry_millis
                .map_or(entry.expires_millis, |next| next.min(entry.expires_millis)),
        );
        if let Some(chunks) = entry.chunk_count {
            health.known_chunks = health.known_chunks.saturating_add(chunks);
        }
        // Slot presence is part of the mirror for forward
        // compatibility; a slotless live deposit is simply
        // still queued, which the counts above already say.
        let _ = entry.slot;
    }
    health.stories = stories.len();
    health.recipients = recipients.len();
    health
}

/// Short human duration for retry/expiry distances.
fn human_duration(millis: u64, bn: bool) -> String {
    let minutes = millis.div_ceil(60_000);
    if minutes < 60 {
        if bn {
            format!("{minutes} মিনিট")
        } else {
            format!("{minutes} min")
        }
    } else {
        let hours = minutes.div_ceil(60);
        if bn {
            format!("{hours} ঘণ্টা")
        } else {
            format!("{hours} h")
        }
    }
}

/// The health line itself (EN or BN). States DHT-off and
/// empty states plainly; otherwise reports measured counts
/// only, with replication depth only when a receipt
/// recorded it.
pub(crate) fn health_summary(
    bn: bool,
    dht_enabled: bool,
    health: &StoryDhtHealth,
    now: u64,
) -> String {
    if !dht_enabled {
        return if bn {
            if health.deposits > 0 {
                format!(
                    "DHT আবিষ্কার বন্ধ — {}টি স্টোরি ডিপোজিট এই ডিভাইসে অপেক্ষা করছে, কিন্তু DHT চালু না হলে প্রকাশ বা রি-সিড হবে না।",
                    health.deposits
                )
            } else {
                "DHT আবিষ্কার বন্ধ — স্টোরি শুধু অনলাইন যোগাযোগদের কাছেই সরাসরি যাবে।".to_string()
            }
        } else if health.deposits > 0 {
            format!(
                "DHT discovery is off — {} story deposit(s) wait on this device, but nothing publishes or re-seeds until DHT is on.",
                health.deposits
            )
        } else {
            "DHT discovery is off — stories go only directly to online contacts.".to_string()
        };
    }
    if health.deposits == 0 {
        return if bn {
            "কোনো স্টোরি DHT-তে অপেক্ষা করছে না। অফলাইন দর্শকের জন্য পোস্ট করলেই এনক্রিপ্ট করা কপি পাবলিক DHT-তে যাবে।"
                .to_string()
        } else {
            "No story is waiting on the DHT. Post one and encrypted copies go to the public DHT for offline audience members."
                .to_string()
        };
    }
    let mut parts: Vec<String> = Vec::new();
    if bn {
        parts.push(format!(
            "{}টি স্টোরির {}টি ডিপোজিট, {} জন দর্শকের জন্য",
            health.stories, health.deposits, health.recipients
        ));
        if health.published_awaiting_ack > 0 {
            parts.push(format!(
                "{}টি প্রকাশিত, প্রাপকের ack-এর অপেক্ষায়",
                health.published_awaiting_ack
            ));
        }
        if health.queued > 0 {
            parts.push(format!("{}টি প্রকাশের অপেক্ষায়", health.queued));
        }
        if health.retry_waiting > 0 {
            let when = health
                .next_retry_millis
                .map(|next| human_duration(next.saturating_sub(now), true))
                .unwrap_or_default();
            parts.push(format!(
                "{}টি আবার চেষ্টার অপেক্ষায় (পরেরটা ~{when} পরে)",
                health.retry_waiting
            ));
        }
        if health.reseed_due > 0 {
            parts.push(format!(
                "{}টি রি-সিডের সময় হয়েছে — অনলাইন টিকেই আবার সিড হবে",
                health.reseed_due
            ));
        }
        if let Some(stored_at) = health.weakest_min_stored_at {
            parts.push(format!(
                "সবচেয়ে দুর্বল কপি অন্তত {stored_at}টি DHT নোডে আছে (শেষ প্রকাশে মাপা)"
            ));
        }
        if health.known_chunks > 0 {
            parts.push(format!("মোট {}টি এনক্রিপ্ট করা চাঙ্ক", health.known_chunks));
        }
        if health.expiring_soon > 0 {
            parts.push(format!("{}টির মেয়াদ ২ ঘণ্টার মধ্যে শেষ", health.expiring_soon));
        }
    } else {
        parts.push(format!(
            "{} deposit(s) for {} stor{} across {} recipient(s)",
            health.deposits,
            health.stories,
            if health.stories == 1 { "y" } else { "ies" },
            health.recipients
        ));
        if health.published_awaiting_ack > 0 {
            parts.push(format!(
                "{} published, awaiting recipient ack",
                health.published_awaiting_ack
            ));
        }
        if health.queued > 0 {
            parts.push(format!("{} queued to publish", health.queued));
        }
        if health.retry_waiting > 0 {
            let when = health
                .next_retry_millis
                .map(|next| human_duration(next.saturating_sub(now), false))
                .unwrap_or_default();
            parts.push(format!(
                "{} waiting to retry (next in ~{when})",
                health.retry_waiting
            ));
        }
        if health.reseed_due > 0 {
            parts.push(format!(
                "{} due a re-seed on the next online tick",
                health.reseed_due
            ));
        }
        if let Some(stored_at) = health.weakest_min_stored_at {
            parts.push(format!(
                "weakest copy on at least {stored_at} DHT node(s) (measured at last publish)"
            ));
        }
        if health.known_chunks > 0 {
            parts.push(format!(
                "{} encrypted chunk(s) in total",
                health.known_chunks
            ));
        }
        if health.expiring_soon > 0 {
            parts.push(format!("{} expiring within 2 h", health.expiring_soon));
        }
    }
    parts.join(" · ")
}

/// Paint the story DHT health line from the encrypted
/// outbox. Called from the node-pill refresh, so it tracks
/// the same cadence as the general DHT storage health.
pub(crate) fn refresh(app: &AppWindow, state: &AppState) {
    let book = state
        .store
        .get_app_state::<OutboxMirror>(APP_STATE_OUTBOX)
        .ok()
        .flatten()
        .unwrap_or_default();
    let now = now_millis();
    let health = summarise(&book.entries, now);
    app.set_story_dht_health(SharedString::from(health_summary(
        is_bn(state),
        state.dht_enabled(),
        &health,
        now,
    )));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        story: u128,
        peer: &str,
        published: u64,
        next_attempt: u64,
        expires: u64,
    ) -> OutboxEntryMirror {
        OutboxEntryMirror {
            to_peer: peer.to_string(),
            story_id: Uuid::from_u128(story),
            slot: Some(0),
            last_published_millis: published,
            next_attempt_millis: next_attempt,
            expires_millis: expires,
            last_min_stored_at: None,
            chunk_count: None,
        }
    }

    #[test]
    fn counts_are_measured_from_the_outbox_only() {
        let now = 1_700_000_000_000;
        let mut published = entry(1, "bob", now - 31 * 60_000, 0, now + 3_600_000);
        published.last_min_stored_at = Some(4);
        published.chunk_count = Some(120);
        let entries = vec![
            published,
            entry(1, "carol", 0, 0, now + 86_400_000),
            entry(2, "bob", 0, now + 300_000, now + 86_400_000),
            entry(3, "dave", now - 60_000, 0, now - 1),
        ];
        let health = summarise(&entries, now);
        assert_eq!(health.deposits, 3);
        assert_eq!(health.stories, 2);
        assert_eq!(health.recipients, 3);
        assert_eq!(health.queued, 1);
        assert_eq!(health.retry_waiting, 1);
        assert_eq!(health.published_awaiting_ack, 1);
        assert_eq!(health.reseed_due, 1);
        assert_eq!(health.expiring_soon, 1);
        assert_eq!(health.expired, 1);
        assert_eq!(health.weakest_min_stored_at, Some(4));
        assert_eq!(health.known_chunks, 120);
        let line = health_summary(false, true, &health, now);
        assert!(line.contains("awaiting recipient ack"), "{line}");
        assert!(line.contains("at least 4 DHT node(s)"), "{line}");
        let bn = health_summary(true, true, &health, now);
        assert!(bn.contains("ডিপোজিট"), "{bn}");
    }

    #[test]
    fn no_receipt_means_no_replication_claim() {
        let now = 1_700_000_000_000;
        let entries = vec![entry(1, "bob", now - 60_000, 0, now + 86_400_000)];
        let health = summarise(&entries, now);
        assert_eq!(health.weakest_min_stored_at, None);
        let line = health_summary(false, true, &health, now);
        assert!(!line.contains("DHT node(s) (measured"), "{line}");
    }

    #[test]
    fn dht_off_and_empty_states_are_plain() {
        let now = 1_700_000_000_000;
        let empty = StoryDhtHealth::default();
        assert!(health_summary(false, true, &empty, now).contains("No story is waiting"));
        assert!(health_summary(false, false, &empty, now).contains("DHT discovery is off"));
        assert!(health_summary(true, false, &empty, now).contains("DHT আবিষ্কার বন্ধ"));
        let waiting = summarise(&[entry(1, "bob", 0, 0, now + 86_400_000)], now);
        assert!(
            health_summary(false, false, &waiting, now).contains("nothing publishes"),
            "queued deposits must not claim DHT delivery while DHT is off"
        );
    }

    #[test]
    fn old_outbox_rows_without_receipt_fields_still_read() {
        // Row shape written before receipt fields existed,
        // with extra fields the mirror must ignore.
        let json = r#"{"entries":[{"to_peer":"bob",
            "deposit_id":"00000000-0000-7000-8000-000000000001",
            "story_id":"00000000-0000-7000-8000-000000000002",
            "slot":1,"epoch":42,"last_seq":7,
            "last_published_millis":1000,"next_attempt_millis":0,
            "expires_millis":9999999999999,
            "frame":{"peer_id":"me"},"media_path":null}]}"#;
        let book: OutboxMirror = serde_json::from_str(json).expect("mirror reads old rows");
        assert_eq!(book.entries.len(), 1);
        assert_eq!(book.entries[0].last_min_stored_at, None);
    }
}
