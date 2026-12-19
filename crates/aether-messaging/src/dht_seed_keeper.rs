//! DHT seed keeper: one schedule over every BEP 44 record
//! this device must keep alive on the public mainline DHT.
//! Owner directive (2026-12-19, latest): public DHT mailbox
//! plus expiry auto-seed helper preserved; only peer-custody
//! offline delivery removed. Restored over the online-only
//! tombstone. Families: generic mailbox (message + SOS,
//! re-seeded by `dht_storage_check::ensure_seeded`), story
//! deposits ([`story_reseed_due`]), rendezvous/prekey
//! announcements. Pure scheduling, no IO. Honest limit:
//! keeper runs only while the app is online periodically;
//! BEP 44 retention is best-effort.

use crate::dht_storage_check::{
    SeedEntry, StorageAction, StorageCheckEnv, StorageHealth, StorageHealthBook, assess,
};
use crate::prekey_dht::rendezvous_reannounce_delay_millis;
use crate::story_dht_mailbox::STORY_DHT_REPUBLISH_INTERVAL_MILLIS;

/// Which DHT record family a keeper decision belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedKind {
    /// Generic mailbox deposit (message or SOS frame).
    Mailbox,
    /// Story deposit for an offline audience member.
    Story,
    /// Rendezvous/prekey announcement for this device.
    Rendezvous,
}

/// Whether a story deposit must be (re)published now:
/// never published, epoch rolled over, or cadence elapsed
/// — never past expiry (re-seeding never extends it).
#[must_use]
pub fn story_reseed_due(
    last_published_millis: u64,
    published_epoch: u64,
    current_epoch: u64,
    next_attempt_millis: u64,
    expires_millis: u64,
    now_millis: u64,
) -> bool {
    // Strictly before expiry, matching the mailbox
    // `is_expired`/`is_live` boundary: at the expiry
    // instant the deposit is already dead and re-seeding
    // it would resurrect it past its promised lifetime.
    now_millis < expires_millis
        && now_millis >= next_attempt_millis
        && (last_published_millis == 0
            || published_epoch != current_epoch
            // Future publish stamp (clock rollback): age
            // is unknown, copies may have churned out.
            || last_published_millis > now_millis
            || now_millis.saturating_sub(last_published_millis)
                >= STORY_DHT_REPUBLISH_INTERVAL_MILLIS)
}

/// Next keeper wake across all families, Unix millis.
/// `None` when idle. Earliest deadline wins.
#[must_use]
pub fn next_keeper_wake_millis(
    mailbox: &[SeedEntry],
    health: &StorageHealthBook,
    story_deadlines: &[(u64, u64)],
    rendezvous_pending: bool,
    env: StorageCheckEnv,
    now_millis: u64,
) -> Option<u64> {
    let mut wake: Option<u64> = None;
    let mut consider = |at: u64| wake = Some(wake.map_or(at, |c: u64| c.min(at)));
    for entry in mailbox {
        let fallback = StorageHealth::new(entry.message_id, None);
        let record = health.get(entry.message_id).unwrap_or(&fallback);
        match assess(entry, record, env, now_millis) {
            // A wait already in the past is due now, never
            // a wake time the scheduler sleeps through.
            StorageAction::Wait { until_millis } => consider(until_millis.max(now_millis)),
            // Expired is work due (retire + mark failed),
            // not idle: sleeping past it leaves the deposit
            // neither seeded nor honestly failed.
            StorageAction::CheckNow { .. } | StorageAction::ReseedNow | StorageAction::Expired => {
                consider(now_millis);
            }
        }
    }
    for &(next_attempt, expires) in story_deadlines {
        if now_millis < expires {
            consider(next_attempt.max(now_millis).min(expires));
        } else {
            consider(now_millis);
        }
    }
    if rendezvous_pending {
        consider(now_millis.saturating_add(rendezvous_reannounce_delay_millis(now_millis)));
    }
    wake
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;
    const NOW: u64 = 1_700_000_000_000;
    #[test]
    fn story_reseed_due_covers_first_epoch_cadence_and_expiry() {
        assert!(story_reseed_due(0, 1, 1, 0, NOW + 1, NOW));
        assert!(story_reseed_due(NOW, 1, 2, 0, NOW + 1, NOW));
        assert!(story_reseed_due(
            NOW - STORY_DHT_REPUBLISH_INTERVAL_MILLIS,
            1,
            1,
            0,
            NOW + 1,
            NOW
        ));
        assert!(!story_reseed_due(NOW, 1, 1, 0, NOW + 1, NOW));
        assert!(!story_reseed_due(0, 1, 1, 0, NOW - 1, NOW));
        // At the expiry instant the deposit is dead.
        assert!(!story_reseed_due(0, 1, 1, 0, NOW, NOW));
        // Future publish stamp (clock rollback) is due.
        assert!(story_reseed_due(
            NOW + 60_000,
            1,
            1,
            0,
            NOW + 86_400_000,
            NOW
        ));
    }
    #[test]
    fn wake_is_earliest_across_families_and_none_when_idle() {
        let env = StorageCheckEnv::default();
        assert_eq!(
            next_keeper_wake_millis(&[], &StorageHealthBook::default(), &[], false, env, NOW),
            None
        );
        let entry = SeedEntry {
            message_id: Uuid::now_v7(),
            to_peer: "bob".into(),
            last_seq: 1,
            last_published_millis: 0,
            expires_millis: NOW + 86_400_000,
            records: Vec::new(),
        };
        let mut book = StorageHealthBook::default();
        book.records
            .push(StorageHealth::new(entry.message_id, Some(0)));
        assert_eq!(
            next_keeper_wake_millis(
                std::slice::from_ref(&entry),
                &book,
                &[(NOW + 60_000, NOW + 86_400_000)],
                true,
                env,
                NOW
            ),
            Some(NOW)
        );
        assert_eq!(
            next_keeper_wake_millis(
                &[],
                &StorageHealthBook::default(),
                &[(NOW + 60_000, NOW + 86_400_000)],
                false,
                env,
                NOW
            ),
            Some(NOW + 60_000)
        );
        // Expired work wakes now for retirement, in both
        // families; it is never reported idle.
        let mut expired = entry.clone();
        expired.expires_millis = NOW;
        assert_eq!(
            next_keeper_wake_millis(&[expired], &book, &[], false, env, NOW),
            Some(NOW)
        );
        assert_eq!(
            next_keeper_wake_millis(
                &[],
                &StorageHealthBook::default(),
                &[(NOW + 60_000, NOW)],
                false,
                env,
                NOW
            ),
            Some(NOW)
        );
    }
}
