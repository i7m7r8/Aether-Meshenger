//! DHT storage health surface: replication/expiry line in
//! the connection constellation, plus keeper tick decisions.
//! Core policy/IO: `aether_messaging::dht_storage_check`;
//! outbox/seed/health persistence and the node-loop keeper
//! round live in `crate::dht_mailbox_app`.
//!
//! Owner directive (2026-12-19, latest): the DHT mailbox +
//! expiry auto-seed helper are preserved — this surface is
//! restored over the earlier online-only tombstone. Only
//! peer-custody offline delivery stays removed.

use aether_messaging::dht_storage_check::{
    SeedEntry, StorageAction, StorageCheckEnv, StorageHealth, StorageHealthBook,
    StorageHealthSummary, assess, health_summary, summarise,
};
use slint::SharedString;

use crate::AppWindow;

/// Paint the health line from live seed entries + the
/// persisted health book.
pub(crate) fn refresh(app: &AppWindow, bn: bool, entries: &[SeedEntry], book: &StorageHealthBook) {
    app.set_dht_storage_health(SharedString::from(health_summary(
        &summarise(entries, book),
        bn,
    )));
}

/// Paint from a precomputed summary (the node pill reads
/// the encrypted seed/health books once per repaint).
pub(crate) fn refresh_summary(app: &AppWindow, bn: bool, summary: &StorageHealthSummary) {
    app.set_dht_storage_health(SharedString::from(health_summary(summary, bn)));
}

/// Entries due a keeper round now, instant re-seeds first,
/// then urgent checks, routine checks, and expiry retire
/// last. `Wait` entries are not due. The node loop
/// (`dht_mailbox_app::keeper_tick`) runs `ensure_seeded`
/// per due entry, persists outbox + seed + health
/// encrypted, and drops acked/expired deposits.
pub(crate) fn due_actions(
    entries: &[SeedEntry],
    book: &StorageHealthBook,
    env: StorageCheckEnv,
    now_millis: u64,
) -> Vec<(uuid::Uuid, StorageAction)> {
    let mut due: Vec<(u8, uuid::Uuid, StorageAction)> = entries
        .iter()
        .filter_map(|entry| {
            let health = book
                .get(entry.message_id)
                .cloned()
                .unwrap_or_else(|| StorageHealth::new(entry.message_id, None));
            let action = assess(entry, &health, env, now_millis);
            let rank = match action {
                StorageAction::ReseedNow => 0,
                StorageAction::CheckNow { urgent: true } => 1,
                StorageAction::CheckNow { urgent: false } => 2,
                StorageAction::Expired => 3,
                StorageAction::Wait { .. } => return None,
            };
            Some((rank, entry.message_id, action))
        })
        .collect();
    due.sort_by_key(|(rank, _, _)| *rank);
    due.into_iter()
        .map(|(_, id, action)| (id, action))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reseed_outranks_routine_check() {
        let now = 1_700_000_000_000;
        let mk = |id: u128| SeedEntry {
            message_id: uuid::Uuid::from_u128(id),
            to_peer: "bob".into(),
            last_seq: 1,
            last_published_millis: now,
            expires_millis: now + 86_400_000,
            records: Vec::new(),
        };
        let entries = vec![mk(1), mk(2)];
        let mut book = StorageHealthBook::default();
        let mut missing = StorageHealth::new(uuid::Uuid::from_u128(2), Some(8));
        missing.missing_chunks = 1;
        book.records.push(missing);
        let due = due_actions(&entries, &book, StorageCheckEnv::default(), now);
        assert_eq!(due.len(), 2);
        assert_eq!(due[0].1, StorageAction::ReseedNow);
        assert_eq!(due[0].0, uuid::Uuid::from_u128(2));
        assert_eq!(due[1].1, StorageAction::CheckNow { urgent: false });
    }

    #[test]
    fn offline_env_makes_nothing_due_except_expiry() {
        let now = 1_700_000_000_000;
        let mut expired = SeedEntry {
            message_id: uuid::Uuid::from_u128(3),
            to_peer: "bob".into(),
            last_seq: 1,
            last_published_millis: now - 86_400_000,
            expires_millis: now - 1,
            records: Vec::new(),
        };
        let live = SeedEntry {
            expires_millis: now + 86_400_000,
            ..expired.clone()
        };
        expired.message_id = uuid::Uuid::from_u128(4);
        let offline = StorageCheckEnv {
            online: false,
            dht_enabled: true,
        };
        let due = due_actions(
            &[live, expired],
            &StorageHealthBook::default(),
            offline,
            now,
        );
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].1, StorageAction::Expired);
    }
}
