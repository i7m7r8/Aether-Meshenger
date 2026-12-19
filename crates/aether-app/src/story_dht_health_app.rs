//! Story DHT health surface — folded into
//! `story_dht_app::health_summary` (painted from
//! `refresh_node_pill` via `set_story_dht_health`).
//!
//! This file is intentionally not a module: the measured
//! counts (live deposits, published, chunks, soonest
//! expiry) are computed from the encrypted story outbox in
//! `story_dht_app.rs` itself, next to the deposit logic
//! that maintains them. The DHT mailbox is preserved per
//! the owner's latest directive — see
//! `docs/audit/dht-mailbox-guard.md`. Do not tombstone the
//! story DHT files.
