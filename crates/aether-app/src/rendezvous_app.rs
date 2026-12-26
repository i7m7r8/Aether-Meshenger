//! Rendezvous + signed-prekey app lifecycle.
//!
//! Drives the tested cores (`aether_messaging::prekeys`,
//! `aether_messaging::prekey_dht`, `aether_p2p::rendezvous`) from
//! the app: own prekey store persisted in the encrypted store,
//! rotating-infohash rendezvous announce on a battery-aware
//! timer (online presence), bundle fetch over the direct
//! connection
//! (pre-session JSON frames, like the identity exchange), and
//! encapsulation into the session handshake so the prekey secret
//! mixes into the ratchet root.
//!
//! Honesty rules: nothing here runs when DHT discovery is off in
//! Settings (no `RendezvousDht` is built, no announce);
//! bundle fetch over an existing direct address still works with
//! DHT off, because it reveals nothing new. A fetched bundle is
//! verified (signature, expected fingerprint, freshness) before
//! encapsulation; a full one-time-prekey bundle only ever
//! travels over the live direct connection. The signed-only
//! identity record published for CGNAT first contact lives in
//! `first_contact_app`. Sessions
//! established without
//! a bundle are legacy long-term-KEM only and are flagged as such
//! (`MessagingSession::peer_used_one_time_prekey`), never silent.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aether_crypto::Identity;
use aether_crypto::aead::derive_key;
use aether_messaging::prekey_dht::{
    announce_rendezvous_candidates,
    lookup_rendezvous,
    rendezvous_reannounce_delay_millis, // dial-p0
};
use aether_messaging::prekeys::{
    ONE_TIME_ALLOCATION_TTL_MILLIS, PrekeyBundle, PrekeyEncapsulation, PrekeyStore,
    RENDEZVOUS_EPOCH_MILLIS, RendezvousPurpose, encapsulate_to_bundle,
};
use aether_messaging::username::{Username, UsernamePrivacy};
use aether_messaging::username_dht::{
    UsernameClaim, UsernameLookup, lookup_username, lookup_username_candidates,
    publish_username_claim,
};
use aether_p2p::{DhtStatus, Node, RendezvousDht};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::battery_node::{MAX_ANNOUNCE_INTERVAL, NodeMode, NodeSchedule, jittered_interval};
use crate::{AppState, hex_decode, hex_encode, now_millis, parse_host_port_list};

/// Encrypted-store key for the own prekey-store snapshot (hex).
const APP_STATE_PREKEY_STORE: &str = "prekey_store";
/// Encrypted-store key for cached public-DHT routing nodes
/// (previous session's routing table, `Vec<String>` of
/// `IPv4:port`). Bootstrap must not depend solely on the
/// well-known router hostnames resolving at launch.
const APP_STATE_DHT_BOOTSTRAP_CACHE: &str = "dht_bootstrap_cache_v1";
/// slice1: persisted published username (tombstone owed
/// across restarts, incl. hidden-at-restart).
const APP_STATE_PUBLISHED_USERNAME: &str = "published_username";

fn persist_published_username(state: &AppState, name: Option<&String>) {
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_PUBLISHED_USERNAME, &name.cloned())
    {
        warn!("persist published username failed: {e}");
    }
}

/// Build the rendezvous DHT client through the rotating
/// router window plus cached routing nodes from the last
/// session. `Err` when nothing resolves (DNS/network not
/// ready): callers leave the slot empty and retry next tick
/// instead of caching a permanently isolated client.
fn build_rendezvous_dht(state: &AppState) -> Result<RendezvousDht, String> {
    // Custom Nostr relays govern ALL relay traffic
    // (mailbox/inbox/deposits/username), not only endpoint
    // discovery: >=1 valid custom relay replaces public
    // defaults here too.
    let custom_raw = state
        .extra_settings
        .lock()
        .map_or_default(|extra| extra.custom_bootstrap_nodes.clone());
    let custom: Vec<String> = parse_host_port_list(&custom_raw)
        .into_iter()
        .filter(|e| aether_p2p::nostr::is_valid_relay_url(e))
        .collect();
    if !custom.is_empty() {
        return RendezvousDht::with_bootstrap(&custom).map_err(|e| e.to_string());
    }
    let cached = state
        .store
        .get_app_state::<Vec<String>>(APP_STATE_DHT_BOOTSTRAP_CACHE)
        .ok()
        .flatten()
        .unwrap_or_default();
    RendezvousDht::new_with_cached(&cached).map_err(|e| e.to_string())
}

/// Persist the live routing table for the next launch's
/// bootstrap. Only a non-empty table overwrites the cache:
/// an unbootstrapped client must never erase the last good
/// join path.
async fn persist_bootstrap_cache(
    state: &AppState,
    dht: &RendezvousDht,
    pkarr: Option<&aether_p2p::DhtDiscovery>,
) {
    let nodes = dht.to_bootstrap().await;
    if nodes.is_empty() {
        return;
    }
    // The rendezvous table just proved these nodes answer on
    // this network; hand them to the pkarr supervisor so its
    // next rebuild joins through proven nodes instead of
    // only re-resolving router hostnames.
    if let Some(pkarr) = pkarr {
        pkarr.update_cached_bootstrap(&nodes);
    }
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_DHT_BOOTSTRAP_CACHE, &nodes)
    {
        warn!("could not persist DHT bootstrap cache: {e}");
    }
}
/// Bundle-request frame kind (pre-session, like identity exchange).
pub const BUNDLE_REQUEST_KIND: &str = "aether-prekey-bundle-request-v1";
/// Bundle-response frame kind.
pub const BUNDLE_RESPONSE_KIND: &str = "aether-prekey-bundle-response-v1";
/// One-time prekeys allocated per bundle handout. One is consumed
/// per initiation; a small batch covers retries without wasting
/// the pool.
const BUNDLE_ONE_TIME_COUNT: usize = 3;
/// Minimum spacing between bundle requests to the same peer.
const BUNDLE_REQUEST_SPACING_MILLIS: u64 = 5_000;
/// DHT lookup timeout for rendezvous queries. With the
/// 900 ms per-request timeout and the 400 ms early-exit
/// grace, a warm-table query answers in the first response
/// wave; 4 s only bounds the no-answer case, where the old
/// 10 s parked the whole refresh cycle (and the presence
/// heartbeat behind it) on peers who are simply offline.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(4);
/// Bound for one routing-table warm query per refresh cycle
/// (see `RendezvousDht::warm_routing`).
const WARM_ROUTING_TIMEOUT: Duration = Duration::from_secs(2);
/// Retry spacing after a failed announce cycle. The node tick
/// runs about once a second; a failed announce must retry soon
/// (presence goes stale otherwise) but never spin against a
/// dead DHT.
const ANNOUNCE_RETRY_MILLIS: u64 = 5_000;
/// Hard bound for one background announce/refresh cycle.
/// Every DHT operation inside is individually bounded, but
/// they compose (announce epochs × put timeout, username
/// lifecycle, per-contact lookup chunks), and a cycle that
/// never ends held `cycle_in_flight` forever: every later
/// tick returned early, so announce/refresh silently died
/// until app restart — "DHT goes offline after a while".
/// On timeout the cycle counts as failed (see the rebuild
/// watchdog below) and the flag clears.
const CYCLE_TIMEOUT: Duration = Duration::from_secs(150);
/// A cycle still flagged in flight this long after it
/// started is presumed dead (panic in the spawned task —
/// the timeout above cannot clear the flag then) and the
/// next tick takes over instead of returning early forever.
const CYCLE_STALE_MILLIS: u64 = 240_000;
/// Consecutive failed cycles (announce failed and/or routing
/// warm found no answering node, with no success signal)
/// after which the rendezvous DHT client is dropped and
/// rebuilt from scratch on the next tick: fresh socket,
/// fresh bootstrap-window rotation, cached routing nodes.
/// A client whose routing table collapsed or whose NAT
/// mapping died otherwise retries the same dead table
/// forever — it never comes back online by itself.
const REBUILD_AFTER_FAILED_CYCLES: u32 = 3;
/// Self-probe lookup timeout (own signed record, network
/// only): long enough for a cold-table query to answer,
/// short enough that a dead DHT is re-probed on cadence.
const SELF_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Whether a flagged-in-flight cycle is old enough to be
/// presumed dead and taken over.
fn cycle_is_stale(started_millis: u64, now: u64) -> bool {
    started_millis != 0 && now.saturating_sub(started_millis) >= CYCLE_STALE_MILLIS
}

/// Failure accounting for the rebuild watchdog: returns
/// `(consecutive failures to store, drop-and-rebuild now)`.
/// Any success signal resets the count; only an unbroken
/// run of failed cycles rebuilds, so one transient outage
/// never churns the client.
fn note_cycle_outcome(consecutive_failed: u32, success: bool) -> (u32, bool) {
    if success {
        return (0, false);
    }
    let failures = consecutive_failed.saturating_add(1);
    if failures >= REBUILD_AFTER_FAILED_CYCLES {
        (0, true)
    } else {
        (failures, false)
    }
}

/// Feed a first-contact inbox poll outcome into the same
/// rebuild watchdog: an all-timed-out poll is DHT failure
/// evidence the rendezvous cycle alone may never see.
pub(crate) fn note_first_contact_poll(state: &Arc<AppState>, all_timed_out: bool) {
    if let Ok(mut guard) = state.rendezvous.lock() {
        let (failures, rebuild) =
            note_cycle_outcome(guard.consecutive_failed_cycles, !all_timed_out);
        guard.consecutive_failed_cycles = failures;
        if rebuild {
            warn!("first-contact polls all timed out repeatedly; dropping DHT client");
            guard.dht = None;
            guard.last_success_millis = 0;
            guard.last_announce_millis = 0;
            guard.status = "rendezvous DHT rebuilding after repeated failures".to_string();
        }
    }
}

/// Self-probe cadence. While the pkarr DHT status is not
/// Ready (starting / unavailable), probe often so recovery
/// is noticed within a minute instead of latching
/// "offline" until some unrelated lookup happens to run.
/// While Ready, probe rarely: the query traverses the
/// pkarr client's routing table and refreshes its socket's
/// NAT mapping, which is the keepalive that client
/// otherwise lacks (no bucket sweep — its table goes stale
/// after ~15 min idle and the next real lookup pays, or
/// times out on, the cold table).
fn self_probe_interval_millis(ready: bool, mode: NodeMode) -> u64 {
    let thrifty = matches!(mode, NodeMode::Saver | NodeMode::Critical);
    match (ready, thrifty) {
        (false, false) => 45_000,
        (false, true) => 120_000,
        (true, false) => 10 * 60_000,
        (true, true) => 20 * 60_000,
    }
}
/// Most unauthenticated rendezvous candidates merged per peer.
/// Enough for IP/port churn fallbacks; a poisoned infohash
/// cannot flood the persisted dial set or push the genuine
/// known addresses out of it.
const MAX_CANDIDATES_PER_PEER: usize = 8;
/// Concurrent peer candidate lookups per refresh cycle, so a
/// large contact list cannot serialise lookup timeouts
/// across the node tick. Each lookup is a handful of small
/// UDP queries and answers early-exit, so 16 in flight is
/// still trivial traffic — and halves the time until the
/// last contact's presence is known.
const REFRESH_CONCURRENCY: usize = 16;
// Peer candidate refresh cadence comes from the battery
// schedule (`NodeSchedule::candidate_refresh_interval`),
// decoupled from the announce cadence: announce runs on
// the battery schedule (5-30 min), and candidate refresh
// used to ride along with it — a peer whose IP/port
// churned (WiFi -> mobile data, CGNAT remap) left every
// queued message dialling its stale invite address for up
// to half an hour ("Online retry" forever) even though the
// peer was online and announcing fresh candidates. The
// fast round is 30 s (foreground / call / pending mail /
// unconstrained), which bounds how long a peer who just
// came online stays undiscovered; background saver /
// critical / metered stretch the round to minutes instead
// of paying three DHT lookups per contact every 30 s on a
// dying battery. Lookups are read-only `get_peers`, and
// repeat resolutions inside the window are served by the
// p2p lookup cache.

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleRequestFrame {
    kind: String,
    peer_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleResponseFrame {
    kind: String,
    peer_id: String,
    bundle_hex: String,
}

/// A fetched, verified peer bundle, held until the next
/// session initiation consumes it.
struct FetchedBundle {
    bundle: PrekeyBundle,
    fetched_at_millis: u64,
}

/// Whether a held bundle is too old to encapsulate to: past
/// the one-time-prekey allocation TTL the peer may have
/// recycled its one-time prekeys to another initiator, so
/// using the held copy could collide with that initiation.
/// A stale bundle is dropped and re-requested instead of
/// silently reusing possibly-recycled one-time prekeys.
#[must_use]
fn fetched_bundle_stale(fetched_at_millis: u64, now: u64) -> bool {
    now.saturating_sub(fetched_at_millis) >= ONE_TIME_ALLOCATION_TTL_MILLIS
}

/// Rendezvous lifecycle state, owned by `AppState`.
pub struct RendezvousState {
    dht: Option<RendezvousDht>,
    /// Last *successful* announce cycle (both purposes).
    last_announce_millis: u64,
    /// Ports the last successful announce advertised. A
    /// reflexive-port change (STUN re-probe landing seconds
    /// after a network-change announce, startup probe
    /// retries) makes the next tick due at once instead of
    /// leaving contacts dialling the old mapping for a whole
    /// cadence.
    last_announced_ports: Vec<u16>,
    /// Last announce attempt, for failure-retry spacing.
    last_announce_attempt_millis: u64,
    fetched: HashMap<String, FetchedBundle>,
    bundle_requested_at: HashMap<String, u64>,
    /// Last bundle handout per requesting peer (anti-drain
    /// throttle for non-accepted requesters).
    bundle_served_at: HashMap<String, u64>,
    /// Username currently published in Everyone mode, if any.
    /// A change (rename/delete/privacy) forces the next tick to
    /// publish the new claim or a tombstone for the old one.
    published_username: Option<String>,
    /// slice1 (V4 P1): persisted `published_username` loaded
    /// once, so hidden-at-restart still tombstones the
    /// claim a previous boot published.
    published_username_loaded: bool,
    last_username_publish_millis: u64,
    /// slice1: value-policy refresh ledger (rendezvous
    /// announce + username claim judged by their own class
    /// intervals, not scattered literals).
    refresh_ledger: aether_p2p::RefreshLedger,
    /// slice1: anti-flap refcount of peers announcing on
    /// the DHT (one value per purpose): losing one purpose
    /// or one whole refresh round does not toggle a peer's
    /// DHT-presence off.
    announcing_presence: aether_p2p::PresenceRefcount,
    /// Last peer-candidate refresh round (battery schedule's
    /// candidate-refresh cadence); independent of announce.
    last_candidate_refresh_millis: u64,
    /// An announce/refresh cycle is running on a background
    /// task. The cycle is never awaited on the node tick:
    /// announce + per-peer lookups take seconds, and awaiting
    /// them inline stalled incoming frames, presence
    /// heartbeats and queue flushes for the whole round —
    /// every minute, once candidate refresh got its own
    /// fast clock.
    cycle_in_flight: bool,
    /// When the in-flight cycle started (watchdog takeover
    /// clock; see [`CYCLE_STALE_MILLIS`]).
    cycle_started_millis: u64,
    /// Monotonic cycle generation: a taken-over (presumed
    /// dead) cycle finishing late must not clear the new
    /// cycle's flag or drop its freshly rebuilt client.
    cycle_generation: u64,
    /// Unbroken run of failed cycles (rebuild watchdog; see
    /// [`REBUILD_AFTER_FAILED_CYCLES`]).
    consecutive_failed_cycles: u32,
    /// Last pkarr self-probe (see [`self_probe_interval_millis`]).
    last_self_probe_millis: u64,
    /// Last cycle where the public DHT demonstrably answered
    /// this client (announce stored or routing warm found
    /// nodes). Combined-health input for the node pill: the
    /// rendezvous client and the pkarr client are separate
    /// sockets/tables, so either one's recent success proves
    /// public-DHT connectivity.
    last_success_millis: u64,
    /// Last honest status line for diagnostics/UI.
    status: String,
}

impl Default for RendezvousState {
    fn default() -> Self {
        Self::new()
    }
}

impl RendezvousState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            dht: None,
            last_announce_millis: 0,
            last_announced_ports: Vec::new(),
            last_announce_attempt_millis: 0,
            fetched: HashMap::new(),
            bundle_requested_at: HashMap::new(),
            bundle_served_at: HashMap::new(),
            published_username: None,
            published_username_loaded: false,
            last_username_publish_millis: 0,
            refresh_ledger: aether_p2p::RefreshLedger::new(),
            // Grace covers two fast refresh rounds (30 s)
            // plus lookup timeouts; saver rounds are partial
            // and never fed as complete (see refresh fn).
            announcing_presence: aether_p2p::PresenceRefcount::new(120_000),
            last_candidate_refresh_millis: 0,
            cycle_in_flight: false,
            cycle_started_millis: 0,
            cycle_generation: 0,
            consecutive_failed_cycles: 0,
            last_self_probe_millis: 0,
            last_success_millis: 0,
            status: "rendezvous not started".to_string(),
        }
    }

    /// Last honest rendezvous status line (Settings surface,
    /// via [`status_text`]).
    #[must_use]
    pub fn status(&self) -> &str {
        &self.status
    }
}

/// Honest prekey status for the Settings surface (Signal-style
/// "prekeys" row): counts and windows only, never key material.
/// `signed_prekey_id` is `None` only before the store is
/// installed at startup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools)] // independent status facts for Settings
pub struct PrekeyStatus {
    pub signed_prekey_id: Option<u32>,
    pub signed_created_at_millis: u64,
    pub signed_expires_at_millis: u64,
    pub rotation_due: bool,
    pub previous_retained: bool,
    pub one_time_total: usize,
    pub one_time_unallocated: usize,
    pub one_time_allocated: usize,
    pub dht_enabled: bool,
    pub fetched_bundles: usize,
    /// slice1: hidden presence (listen-only): no DHT
    /// announce/publish of own presence records.
    pub hidden_presence: bool,
}

/// Snapshot the own prekey pool + rendezvous publish state.
#[must_use]
pub fn status_snapshot(state: &AppState, now: u64) -> PrekeyStatus {
    let mut status = state
        .session
        .with_prekey_store(|prekeys| PrekeyStatus {
            signed_prekey_id: Some(prekeys.signed_prekey_id()),
            signed_created_at_millis: prekeys.signed_prekey_created_at_millis(),
            signed_expires_at_millis: prekeys.signed_prekey_expires_at_millis(),
            rotation_due: prekeys.needs_rotation(now),
            previous_retained: prekeys.has_previous_signed_prekey(),
            one_time_total: prekeys.one_time_count(),
            one_time_unallocated: prekeys.unallocated_one_time_count(),
            one_time_allocated: prekeys.allocated_one_time_count(),
            ..PrekeyStatus::default()
        })
        .unwrap_or_default();
    status.dht_enabled = state.dht_enabled();
    status.hidden_presence = crate::contact_presence::hidden_presence(state);
    if let Ok(guard) = state.rendezvous.lock() {
        status.fetched_bundles = guard.fetched.len();
    }
    status
}

fn days(millis: u64) -> u64 {
    millis / (24 * 60 * 60 * 1000)
}

/// `(en, bn)` status lines for Settings. Never claims a publish
/// that did not happen: DHT off and never-published are stated
/// plainly, and a low/empty one-time pool is flagged because new
/// sessions then fall back to signed-prekey only.
#[must_use]
pub fn format_status(status: &PrekeyStatus, now: u64) -> (String, String) {
    let Some(id) = status.signed_prekey_id else {
        return (
            "Prekeys are not ready yet.".to_string(),
            "প্রিকি এখনো তৈরি নয়।".to_string(),
        );
    };
    let age_days = days(now.saturating_sub(status.signed_created_at_millis));
    let expiry = if now >= status.signed_expires_at_millis {
        (
            "expired — rotation pending".to_string(),
            "মেয়াদ শেষ — রোটেশন বাকি".to_string(),
        )
    } else {
        let left = days(status.signed_expires_at_millis - now);
        (
            format!("expires in {left} day(s)"),
            format!("{left} দিনে মেয়াদ শেষ"),
        )
    };
    let rotation = if status.rotation_due {
        (" · rotation due", " · রোটেশন দরকার")
    } else {
        ("", "")
    };
    let previous = if status.previous_retained {
        (" · previous generation retained", " · আগের প্রজন্ম রাখা আছে")
    } else {
        ("", "")
    };
    let pool_warning = if status.one_time_unallocated == 0 {
        (
            " · no one-time prekeys left — new sessions use the signed prekey only",
            " · একবারের প্রিকি শেষ — নতুন সেশন শুধু স্বাক্ষরিত প্রিকি ব্যবহার করবে",
        )
    } else {
        ("", "")
    };
    // slice1: hidden presence is listen-only — say exactly
    // what stops and what keeps working, including that
    // already-published copies expire rather than vanish.
    let publish = if status.hidden_presence {
        (
            "Hidden presence (Nobody): listen-only. Your endpoint, rendezvous, identity and username records are not announced or refreshed on the DHT, so new contacts cannot discover you there; lookups, inbox polling and messaging still work. Records published before hiding expire on their own (up to ~2 days for identity/membership).".to_string(),
            "লুকানো উপস্থিতি (কেউ না): শুধু শোনা মোড। আপনার এন্ডপয়েন্ট, রঁদেভু, পরিচয় ও ব্যবহারকারীর নামের রেকর্ড DHT-তে ঘোষণা বা রিফ্রেশ হয় না, তাই নতুন যোগাযোগ সেখানে আপনাকে খুঁজে পাবে না; লুকআপ, ইনবক্স দেখা ও বার্তা চলবে। লুকানোর আগে প্রকাশিত রেকর্ড নিজে নিজে মেয়াদ শেষ হবে (পরিচয়/সদস্যতা সর্বোচ্চ ~২ দিন)।".to_string(),
        )
    } else if status.dht_enabled {
        (
            "A signed identity record (signed prekey only; one-time prekeys are not included in it) is published on the DHT so contacts who cannot dial you can still send a sealed contact request.".to_string(),
            "DHT-তে স্বাক্ষরিত পরিচয় রেকর্ড (শুধু স্বাক্ষরিত প্রিকি; একবারের প্রিকি এতে থাকে না) প্রকাশিত হয়, যাতে যারা সরাসরি ডায়াল করতে পারে না তারাও সিল করা যোগাযোগের অনুরোধ পাঠাতে পারে।".to_string(),
        )
    } else {
        (
            "DHT discovery is off; contacts fetch your bundle directly while you are online."
                .to_string(),
            "DHT আবিষ্কার বন্ধ; আপনি অনলাইনে থাকলে যোগাযোগরা সরাসরি আপনার বান্ডল নেয়।".to_string(),
        )
    };
    (
        format!(
            "Signed prekey #{id} · {age_days} day(s) old · {}{}{}\nOne-time prekeys: {} ready · {} handed out · {} total{}\n{}\nPeer bundles held: {}",
            expiry.0,
            rotation.0,
            previous.0,
            status.one_time_unallocated,
            status.one_time_allocated,
            status.one_time_total,
            pool_warning.0,
            publish.0,
            status.fetched_bundles,
        ),
        format!(
            "স্বাক্ষরিত প্রিকি #{id} · {age_days} দিন পুরনো · {}{}{}\nএকবারের প্রিকি: {}টি তৈরি · {}টি দেওয়া হয়েছে · মোট {}টি{}\n{}\nপিয়ার বান্ডল আছে: {}টি",
            expiry.1,
            rotation.1,
            previous.1,
            status.one_time_unallocated,
            status.one_time_allocated,
            status.one_time_total,
            pool_warning.1,
            publish.1,
            status.fetched_bundles,
        ),
    )
}

/// `(en, bn)` prekey status for the Settings surface.
#[must_use]
pub fn status_text(state: &AppState) -> (String, String) {
    let now = now_millis();
    let (en, bn) = format_status(&status_snapshot(state, now), now);
    // The rendezvous lifecycle's own honest status line rides
    // along: "rendezvous off / DHT failed to start / ..." is
    // exactly what Settings must not hide behind prekey counts.
    let (rendezvous, username_age_mins) = state.rendezvous.lock().map_or_default(|guard| {
        // Username claim age from its last successful
        // publish, so Settings never implies a fresher
        // claim than the DHT actually holds.
        let age = (guard.last_username_publish_millis > 0)
            .then(|| now.saturating_sub(guard.last_username_publish_millis) / 60_000);
        (guard.status().to_string(), age)
    });
    if rendezvous.is_empty() && username_age_mins.is_none() {
        return (en, bn);
    }
    let username_en = username_age_mins.map_or_else(String::new, |mins| {
        format!("\nUsername claim last published {mins} minute(s) ago.")
    });
    let username_bangla = username_age_mins.map_or_else(String::new, |mins| {
        format!("\nব্যবহারকারীর নামের দাবি শেষ প্রকাশিত {mins} মিনিট আগে।")
    });
    (
        format!("{en}\nRendezvous: {rendezvous}{username_en}"),
        format!("{bn}\nরঁদেভু: {rendezvous}{username_bangla}"),
    )
}

/// Load the own prekey store from the encrypted store, or create
/// and persist a fresh one. A snapshot for a different identity
/// (identity reset) is replaced, never reused.
pub fn load_or_create_prekey_store(
    store: &aether_store::Store,
    identity: &Identity,
    now: u64,
) -> PrekeyStore {
    let loaded = store
        .get_app_state::<String>(APP_STATE_PREKEY_STORE)
        .ok()
        .flatten()
        .and_then(|hex| hex_decode(&zeroize::Zeroizing::new(hex)).ok())
        .and_then(|bytes| PrekeyStore::from_bytes(&zeroize::Zeroizing::new(bytes)).ok())
        .filter(|prekeys| prekeys.owner_fingerprint() == identity.fingerprint());
    if let Some(mut prekeys) = loaded {
        prekeys.maintain(now);
        persist_prekey_snapshot(store, &prekeys.to_bytes());
        prekeys
    } else {
        let prekeys = PrekeyStore::new(identity, now);
        persist_prekey_snapshot(store, &prekeys.to_bytes());
        prekeys
    }
}

/// Persist a prekey-store snapshot into the encrypted store.
pub fn persist_prekey_snapshot(store: &aether_store::Store, snapshot: &[u8]) {
    let hex = zeroize::Zeroizing::new(hex_encode(snapshot));
    if let Err(e) = store.put_app_state(APP_STATE_PREKEY_STORE, &*hex) {
        warn!("could not persist prekey store: {e}");
    }
}

/// Endpoint secret seed, derived exactly as `bind_node` derives
/// the node secret, so BEP 44 records are signed by the endpoint
/// id contacts already know.
pub(crate) fn endpoint_secret(store_key: &[u8; 32]) -> zeroize::Zeroizing<[u8; 32]> {
    derive_key(store_key, b"aether node", b"aether node secret v1")
}

/// Whether an announce cycle is due: first run, epoch
/// boundary approach, or the battery schedule's announce cadence,
/// whichever the rendezvous timer dictates (floored at 30 s by
/// `rendezvous_reannounce_delay_millis`, capped by the battery
/// invariant of 30 min).
fn announce_due(last_millis: u64, now: u64, battery_announce: Duration) -> bool {
    if last_millis == 0 {
        return true;
    }
    // Epoch continuity outranks battery stretching: crossing
    // into the 10-minute early-announce window (or the epoch
    // boundary itself) since the last announce is due now,
    // even at saver/critical cadence. Otherwise a 30-minute
    // cadence can announce just before the window, skip the
    // next epoch's infohash entirely, and leave contacts
    // resolving the new epoch to nobody for up to half an
    // hour. One extra announce per 6 h epoch is noise.
    let epoch_start = last_millis - (last_millis % RENDEZVOUS_EPOCH_MILLIS);
    let early_wake = epoch_start + RENDEZVOUS_EPOCH_MILLIS - 10 * 60 * 1000;
    let boundary = epoch_start + RENDEZVOUS_EPOCH_MILLIS;
    if (early_wake > last_millis && now >= early_wake)
        || (boundary > last_millis && now >= boundary)
    {
        return true;
    }
    let rendezvous_delay = rendezvous_reannounce_delay_millis(last_millis);
    let battery_delay = u64::try_from(battery_announce.as_millis()).unwrap_or(u64::MAX);
    // The slower of the two cadences wins, but never past the
    // 30-minute DHT TTL invariant the battery policy guarantees.
    let delay = rendezvous_delay.max(battery_delay.min(30 * 60 * 1000));
    now.saturating_sub(last_millis) >= delay
}

/// Deterministic per-device jitter seed from our fingerprint,
/// so a fleet that came online together does not announce /
/// refresh in lockstep forever (the battery policy's
/// `jittered_interval` existed but nothing called it).
fn jitter_seed(state: &AppState) -> u64 {
    u64::from_str_radix(state.fingerprint.get(..16).unwrap_or_default(), 16)
        .unwrap_or(state.fingerprint.len() as u64)
}

/// Whether a due announce cycle may run now: a username change
/// is immediate (the old claim must be withdrawn), otherwise a
/// failed cycle retries after [`ANNOUNCE_RETRY_MILLIS`] instead
/// of waiting out the whole announce cadence with stale
/// presence, and never spins on the 1 s node tick.
fn announce_attempt_due(last_attempt_millis: u64, now: u64, username_changed: bool) -> bool {
    username_changed
        || last_attempt_millis == 0
        || now.saturating_sub(last_attempt_millis) >= ANNOUNCE_RETRY_MILLIS
}

/// Connection-watchdog hook: the network changed under us,
/// so the last announce advertised the old network's
/// addresses. Forget the announce clocks so the very next
/// tick re-announces rendezvous presence/prekey infohashes
/// from the new network instead of waiting out the battery
/// cadence (15-30 min) with a stale record peers dial into
/// a void.
pub(crate) fn force_reannounce(state: &AppState) {
    if let Ok(mut guard) = state.rendezvous.lock() {
        guard.last_announce_millis = 0;
        guard.last_announced_ports.clear();
        guard.last_announce_attempt_millis = 0;
        guard.last_success_millis = 0;
        // Drop the client too: BEP 5 write tokens are bound
        // to the requester IP, and mainline reuses the cached
        // iterative query (tokens included) for up to 5 min —
        // after an IP change every announce retry was
        // deterministically rejected as bad-token while the
        // cached tokens aged out. The next tick rebuilds
        // from the persisted routing cache with a fresh
        // socket and fresh tokens.
        guard.dht = None;
        // Our network changed, so same-/24 judgements about
        // peer candidates changed too: refresh them next tick.
        guard.last_candidate_refresh_millis = 0;
        // slice1: forget refresh ledgers so the next
        // (unhidden) tick re-announces/republishes at once.
        guard
            .refresh_ledger
            .forget(aether_p2p::DhtValueClass::RendezvousAnnounce);
        guard
            .refresh_ledger
            .forget(aether_p2p::DhtValueClass::UsernameClaim);
    }
}

/// Shared BEP 44 client for the DHT mailbox modules (generic,
/// story, group media): the rendezvous state's client, started
/// lazily exactly as the announce tick starts it. `None` when
/// DHT discovery is off or the client cannot start — callers
/// stay queued, never fake a publish.
pub(crate) fn dht_client(state: &AppState) -> Option<RendezvousDht> {
    if !state.dht_enabled() {
        return None;
    }
    // urgent-rx: build/lock failures were swallowed by
    // `.ok()` — inbox poll silently never ran while the
    // pill showed DHT Connected from another client.
    let mut guard = match state.rendezvous.lock() {
        Ok(guard) => guard,
        Err(e) => {
            warn!("dht_client: rendezvous lock poisoned: {e}; DHT mailbox/inbox unavailable");
            return None;
        }
    };
    if guard.dht.is_none() {
        match build_rendezvous_dht(state) {
            Ok(dht) => guard.dht = Some(dht),
            Err(e) => {
                warn!(
                    "dht_client: DHT client build failed: {e}; inbox poll/deposits unavailable this round"
                );
                return None;
            }
        }
    }
    guard.dht.clone()
}

/// Combined-health input: the rendezvous client proved
/// public-DHT connectivity recently (announce stored or
/// routing warm answered). Window covers the slowest
/// announce cadence (30 min invariant) plus slack, so a
/// saver-mode device does not flap offline between cycles;
/// network change / rebuild clears it immediately.
pub(crate) fn rendezvous_recently_ok(state: &AppState, now: u64) -> bool {
    state.rendezvous.lock().is_ok_and(|guard| {
        guard.last_success_millis != 0
            && now.saturating_sub(guard.last_success_millis) <= 35 * 60 * 1000
    })
}

/// Clear the background-cycle flag (every early return after
/// the flag is set, and the end of the spawned cycle) — but
/// only for the cycle that still owns it: after a watchdog
/// takeover the generation has moved on, and the presumed
/// -dead cycle finishing late must not clear the new
/// cycle's flag.
fn clear_cycle(state: &AppState, generation: u64) {
    if let Ok(mut guard) = state.rendezvous.lock()
        && guard.cycle_generation == generation
    {
        guard.cycle_in_flight = false;
    }
}

/// Keepalive / recovery probe for the pkarr DHT client:
/// resolve our own signed record over the network (cache
/// bypassed, so a hit proves the DHT actually answered).
/// The outcome drives the DHT status through the normal
/// lookup path — a recovered DHT flips the pill back to
/// Connected by itself, and the query warms the pkarr
/// routing table + NAT mapping before they go stale.
/// Runs on its own task; the tick only checks the clock.
fn maybe_self_probe(state: &Arc<AppState>, node: &Node, schedule: &NodeSchedule, now: u64) {
    if !state.dht_enabled() {
        return;
    }
    let Some(pkarr) = node.dht_discovery().cloned() else {
        return;
    };
    let ready = matches!(pkarr.status(), DhtStatus::Ready);
    let interval = self_probe_interval_millis(ready, schedule.mode);
    {
        let Ok(mut guard) = state.rendezvous.lock() else {
            return;
        };
        if guard.last_self_probe_millis != 0
            && now.saturating_sub(guard.last_self_probe_millis) < interval
        {
            return;
        }
        guard.last_self_probe_millis = now;
    }
    let Ok(own_id) = state.local_peer_id.parse::<iroh::EndpointId>() else {
        return;
    };
    tokio::spawn(async move {
        let found = pkarr
            .lookup_info_fresh_with_timeout(own_id, SELF_PROBE_TIMEOUT)
            .await;
        if found.is_some() {
            info!("DHT self-probe: own record resolved, DHT answering");
        } else {
            // NotFound also proves the DHT answered (status
            // flips Ready in the lookup path); Unavailable
            // keeps the honest offline state and the next
            // probe retries on cadence.
            info!("DHT self-probe: own record not resolved (see DHT status)");
        }
    });
}

/// dial-p0: dial over `candidates` failed — negative-cache
/// them, invalidate the cached rendezvous answers for this
/// peer (both purposes, epoch window) and requery in the
/// background, so the next resolve does not re-serve the
/// dead set for its cache TTL. No fingerprint (unpinned,
/// identity not yet exchanged) still negative-caches via
/// the node dial path; there is simply no infohash to
/// invalidate yet.
pub(crate) fn note_peer_dial_failure(state: &AppState, peer_id: &str, candidates: &[SocketAddr]) {
    let fingerprint = state.expected_fingerprint(peer_id).or_else(|| {
        state
            .peer_public_identity(peer_id)
            .map(|id| id.fingerprint())
    });
    let Some(fingerprint) = fingerprint else {
        return;
    };
    let Some(dht) = dht_client(state) else {
        return;
    };
    let now = now_millis();
    let mut infohashes = Vec::new();
    for purpose in [RendezvousPurpose::Presence, RendezvousPurpose::PrekeyBundle] {
        if let Ok(epochs) = aether_messaging::prekeys::lookup_infohashes(&fingerprint, now, purpose)
        {
            infohashes.extend(epochs.into_iter().map(|(_, hash)| hash));
        }
    }
    dht.note_dial_failure(&infohashes, candidates, LOOKUP_TIMEOUT);
}

/// dial-p0: peer universe for candidate refresh. Pinned
/// peers carry their fingerprint; extra (accepted /
/// pending / contact) peers carry theirs when a public
/// identity is recorded, and `None` when not — those
/// unpinned peers were previously skipped entirely, so a
/// peer whose identity had not arrived yet never got the
/// signed-record lookup (which needs only the endpoint
/// id) or the pending-contact session trigger. Refused
/// (declined/blocked) extras stay excluded. Pure, for tests.
fn merge_refresh_peers(
    pinned: Vec<(String, String)>,
    extra: Vec<(String, Option<String>, bool)>,
) -> Vec<(String, Option<String>)> {
    let mut by_peer: HashMap<String, Option<String>> = HashMap::new();
    for (peer_id, fingerprint) in pinned {
        by_peer.insert(peer_id, Some(fingerprint));
    }
    for (peer_id, fingerprint, refused) in extra {
        if refused || by_peer.contains_key(&peer_id) {
            continue;
        }
        by_peer.insert(peer_id, fingerprint);
    }
    by_peer.into_iter().collect()
}

/// One lifecycle tick from the node task: maintain the prekey
/// store, and when due (and DHT is on) announce rendezvous
/// presence/prekey infohashes. Also refreshes dial candidates
/// for known peers we have no live address for. No prekey
/// advertisement is published: bundles move only over the
/// live direct connection.
#[expect(clippy::too_many_lines)] // one cohesive announce/refresh cycle
pub fn tick(state: &Arc<AppState>, node: &Node, schedule: &NodeSchedule) {
    // Jittered per device, capped at the announce invariant:
    // +10% jitter must never stretch past 30 minutes.
    let seed = jitter_seed(state);
    let battery_announce =
        jittered_interval(schedule.announce_interval, seed).min(MAX_ANNOUNCE_INTERVAL);
    let candidate_refresh_millis = u64::try_from(
        jittered_interval(schedule.candidate_refresh_interval, seed ^ 0xA37E_5EED).as_millis(),
    )
    .unwrap_or(30_000)
    .max(1_000);
    // slice1: sync hidden gate BEFORE the offline early
    // return — a settings flip to Nobody while offline must
    // park the pkarr publish task now, not whenever the
    // network returns (initial state is also born hidden
    // at node build from persisted settings).
    let hidden = crate::contact_presence::hidden_presence(state);
    if let Some(pkarr) = node.dht_discovery() {
        pkarr.set_listen_only(hidden);
        // slice1: register the live gate clone so a
        // settings flip syncs it immediately (V4 P1).
        crate::contact_presence::register_shared_discovery(pkarr.clone());
    }
    if schedule.mode == NodeMode::Offline {
        // No network: announce/lookup queries can only fail
        // and wake the radio. The connection watchdog forces
        // a re-announce the tick the network returns, so
        // presence recovery is not delayed by pausing here.
        if let Ok(mut guard) = state.rendezvous.lock() {
            guard.status = "offline (announce paused)".to_string();
        }
        return;
    }
    let now = now_millis();
    // pkarr keepalive/recovery probe, independent of the
    // announce/refresh clocks below: a DHT that went
    // unavailable must be re-proven (and flip back online)
    // on its own, not wait for an unrelated lookup.
    maybe_self_probe(state, node, schedule, now);
    // slice1: hidden presence gates every own-presence DHT
    // publish, not just heartbeats. Sync the pkarr endpoint
    // record gate every tick (cheap atomic; covers settings
    // flips, synced privacy snapshots and node rebuilds),
    // and treat the username claim as undesired while
    // hidden so the lifecycle withdraws it. Lookups,
    // candidate refresh and inbox polling continue:
    // listen-only, not offline.
    // Prekey upkeep is local and cheap; run it on the announce
    // cadence so rotation/replenishment never lags a session.
    let (username_setting, username_privacy) = username_setting(state);
    let desired_published = (!hidden
        && username_privacy.may_publish_dht()
        && Username::parse(&username_setting).is_ok())
    .then(|| username_setting.clone());
    // Current dialable ports, for the ports-changed due
    // check below and the announce cycle itself. Bound
    // may be 0 (unproven): never index the list, never
    // invent the canonical port.
    let bound_port = node.bound_port();
    let mapped_port = node.mapped_addr().map(|addr| addr.port());
    let v6_bound_port = node.v6_bound_port();
    let (mut ports, _) = node.announce_plan();
    if let Some(v6) = v6_bound_port
        && !ports.contains(&v6)
    {
        ports.push(v6);
    }
    let (due, refresh_due, generation) = {
        let Ok(mut guard) = state.rendezvous.lock() else {
            return;
        };
        // Watchdog: a cycle flagged in flight far past its
        // hard timeout is dead (panic in the spawned task);
        // take over instead of returning early forever,
        // which silently killed announce/refresh until app
        // restart. The generation bump stops the dead cycle
        // from clearing this cycle's flag if it ever returns.
        let stale_takeover =
            guard.cycle_in_flight && cycle_is_stale(guard.cycle_started_millis, now);
        if guard.cycle_in_flight && !stale_takeover {
            // A background cycle is already running; do not
            // record attempt clocks for a cycle that will not
            // run, or its retry/refresh would be skipped.
            return;
        }
        if stale_takeover {
            warn!(
                "rendezvous cycle in flight for {}s; presumed dead, taking over",
                now.saturating_sub(guard.cycle_started_millis) / 1000
            );
            guard.cycle_in_flight = false;
        }
        // slice1 (V4 P1): restore persisted published
        // username once per boot.
        if !guard.published_username_loaded {
            guard.published_username_loaded = true;
            if let Ok(Some(saved)) = state
                .store
                .get_app_state::<Option<String>>(APP_STATE_PUBLISHED_USERNAME)
            {
                guard.published_username = saved;
            }
        }
        // A username/privacy change must not wait for the
        // announce cadence: the old claim keeps resolving to us
        // until its tombstone lands.
        let username_changed = guard.published_username != desired_published;
        // Reflexive ports changed since the last successful
        // announce (STUN re-probe landing after the
        // network-change tick, startup probe retries): the
        // stored announcement names a dead mapping, so
        // re-announce now instead of at cadence end.
        let ports_changed = guard.last_announce_millis != 0 && guard.last_announced_ports != ports;
        // slice1: while hidden the only due announce work is
        // a username withdrawal (username_changed with
        // desired=None); rendezvous announce itself is
        // gated. The value-policy ledger also guards the
        // announce class against duplicate refresh inside
        // its own interval (change/ports force through).
        let ledger_due = guard.refresh_ledger.due(
            aether_p2p::DhtValueClass::RendezvousAnnounce,
            now,
            username_changed || ports_changed,
        );
        let due = (username_changed
            || (!hidden
                && ledger_due
                && (ports_changed
                    || announce_due(guard.last_announce_millis, now, battery_announce))))
            && announce_attempt_due(guard.last_announce_attempt_millis, now, username_changed);
        if due {
            // Record the attempt, not success: marking success
            // here meant one failed announce (DHT unreachable,
            // start failure) left presence stale for the whole
            // 15-30 min cadence with no retry.
            guard.last_announce_attempt_millis = now;
        }
        // Candidate refresh has its own clock (battery
        // schedule): peer endpoint churn must not wait out
        // the announce cadence, and a saver/critical battery
        // must not pay a 30 s lookup round per contact.
        // A watchdog takeover refreshes at once: the dead
        // cycle recorded the refresh clock but never
        // delivered the round.
        let refresh_due = stale_takeover
            || guard.last_candidate_refresh_millis == 0
            || now.saturating_sub(guard.last_candidate_refresh_millis) >= candidate_refresh_millis;
        if refresh_due {
            guard.last_candidate_refresh_millis = now;
        }
        let generation = if due || refresh_due {
            guard.cycle_generation = guard.cycle_generation.saturating_add(1);
            guard.cycle_in_flight = true;
            guard.cycle_started_millis = now;
            guard.cycle_generation
        } else {
            guard.cycle_generation
        };
        (due, refresh_due, generation)
    };
    if !due && !refresh_due {
        return;
    }
    state
        .session
        .with_prekey_store(|prekeys| prekeys.maintain(now));
    if !state.dht_enabled() {
        if due && let Ok(mut guard) = state.rendezvous.lock() {
            guard.dht = None;
            guard.last_announce_attempt_millis = 0;
            guard.status = "rendezvous off (DHT discovery disabled)".to_string();
        }
        clear_cycle(state, generation);
        return;
    }
    let dht = {
        let Ok(mut guard) = state.rendezvous.lock() else {
            clear_cycle(state, generation);
            return;
        };
        if guard.dht.is_none() {
            match build_rendezvous_dht(state) {
                Ok(dht) => guard.dht = Some(dht),
                Err(e) => {
                    guard.status = format!("rendezvous DHT failed to start: {e}");
                    warn!("{}", guard.status);
                    guard.cycle_in_flight = false;
                    return;
                }
            }
        }
        guard.dht.clone()
    };
    let Some(dht) = dht else {
        clear_cycle(state, generation);
        return;
    };
    // The cycle itself (announce queries + per-peer lookups,
    // seconds of DHT round-trips) runs on a background task,
    // never awaited here: this tick is called from the node
    // loop, and awaiting the round inline stalled incoming
    // frames, presence heartbeats and queue flushes until it
    // finished. `cycle_in_flight` (set above, cleared by the
    // task) keeps rounds from overlapping.
    let pkarr = node.dht_discovery().cloned();
    let schedule = schedule.clone();
    let state = Arc::clone(state);
    tokio::spawn(async move {
        // Hard-bounded (see `CYCLE_TIMEOUT`): a cycle that
        // never ends must count as failed and clear the
        // in-flight flag, never wedge announce/refresh
        // until restart. `cycle_ok` is any proof the DHT
        // answered (announce stored, routing warm found
        // nodes); `cycle_failed` is any hard failure signal.
        let cycle = async {
            // slice1 (V4 P0-2): re-read live settings at
            // cycle start — the tick snapshot may predate a
            // flip to hidden. Rechecks before each port
            // announce narrow the window; a flip landing
            // while an announce query is in flight cannot
            // recall that one (honest TOCTOU limit).
            let hidden = crate::contact_presence::hidden_presence(&state);
            // Honest cycle accounting: when an announce was
            // due, only the announce outcome counts — a
            // routing-warm answer must not mask a persistently
            // failing announce (pill Connected, watchdog never
            // rebuilds, nothing stored). Warm only proves
            // reachability on refresh-only cycles.
            let mut announce_ok = !due;
            let mut warm_ok = false;
            if due && hidden {
                // slice1: listen-only. No rendezvous announce
                // at all; the only publish allowed is the
                // username withdrawal tombstone inside the
                // lifecycle. Success = nothing of ours is
                // claimed published any more; a failed
                // withdrawal keeps `published_username` set,
                // so the next tick retries it.
                let lifecycle_note = username_lifecycle(
                    &state,
                    &dht,
                    ports.first().copied().unwrap_or(0),
                    now,
                    &username_setting,
                    username_privacy,
                    hidden,
                )
                .await;
                announce_ok = state
                    .rendezvous
                    .lock()
                    .is_ok_and(|guard| guard.published_username.is_none());
                let status =
                    format!("listen-only (hidden presence): announce gated; {lifecycle_note}");
                info!("rendezvous tick: {status}");
                if let Ok(mut guard) = state.rendezvous.lock() {
                    guard.status = status;
                }
            } else if due {
                // Announce every reflexive sample port under
                // both purposes: storing nodes keep one
                // candidate per (IP, port), so contacts get
                // the dialable mapping(s), not
                // `publicIP:42420`. Purposes run concurrently
                // (different infohashes), ports within a
                // purpose sequentially: mainline keys put
                // queries by target only, so concurrent
                // same-infohash announces overwrote each
                // other — only one port was ever sent, all
                // tasks still reported Ok, and the survivor
                // was often a dead probe-sample port.
                let mut announces = tokio::task::JoinSet::new();
                for purpose in [RendezvousPurpose::Presence, RendezvousPurpose::PrekeyBundle] {
                    let dht = dht.clone();
                    let fingerprint = state.fingerprint.clone();
                    let ports = ports.clone();
                    let state = Arc::clone(&state);
                    let (bound, mapped, v6) = (bound_port, mapped_port, v6_bound_port);
                    announces.spawn(async move {
                        // dial-p0: one announce per purpose:
                        // bound + mapped candidates, proven
                        // v6 listener only. (Was: every STUN
                        // sample port, each minting a
                        // Franken-candidate; then an assumed
                        // canonical/v6 port when bound was 0.)
                        let mut results = Vec::new();
                        if !crate::contact_presence::hidden_presence(&state) {
                            let result = announce_rendezvous_candidates(
                                &dht,
                                &fingerprint,
                                purpose,
                                bound,
                                mapped,
                                v6,
                                now,
                            )
                            .await;
                            results.push((bound, result));
                        }
                        let _ = &ports;
                        (purpose, results)
                    });
                }
                let mut notes = Vec::new();
                let mut purposes_ok = 0usize;
                let mut announced_ports: Vec<u16> = Vec::new();
                while let Some(joined) = announces.join_next().await {
                    match joined {
                        Ok((purpose, results)) => {
                            let mut any_port_stored = false;
                            for (port, result) in results {
                                match result {
                                    Ok(epochs) => {
                                        any_port_stored = true;
                                        if purpose == RendezvousPurpose::Presence {
                                            // dial-p0: bound+mapped both announced.
                                            for live_port in &ports {
                                                if !announced_ports.contains(live_port) {
                                                    announced_ports.push(*live_port);
                                                }
                                            }
                                            let _ = port;
                                        }
                                        notes.push(format!(
                                            "announced {purpose:?} port {port} epochs {epochs:?}"
                                        ));
                                    }
                                    Err(e) => {
                                        notes.push(format!(
                                            "announce {purpose:?} port {port} failed: {e}"
                                        ));
                                    }
                                }
                            }
                            if any_port_stored {
                                purposes_ok += 1;
                            }
                        }
                        Err(e) => {
                            notes.push(format!("announce task failed: {e}"));
                        }
                    }
                }
                // Partial success is success: one stored port
                // per purpose makes us findable; requiring
                // every sample port kept `last_announce`
                // unset and re-ran the full announce set
                // every retry spacing forever.
                announce_ok = purposes_ok == 2;
                if announce_ok && let Ok(mut guard) = state.rendezvous.lock() {
                    guard.last_announce_millis = now;
                    guard.last_announced_ports = announced_ports;
                    guard.last_success_millis = now_millis();
                    // slice1: ledger records only stored
                    // announces, judged by the announce
                    // class's own refresh interval.
                    guard
                        .refresh_ledger
                        .note_published(aether_p2p::DhtValueClass::RendezvousAnnounce, now);
                }
                notes.push(
                    username_lifecycle(
                        &state,
                        &dht,
                        ports.first().copied().unwrap_or(0),
                        now,
                        &username_setting,
                        username_privacy,
                        hidden,
                    )
                    .await,
                );
                let status = notes.join("; ");
                info!("rendezvous tick: {status}");
                if let Ok(mut guard) = state.rendezvous.lock() {
                    guard.status = status;
                }
            }
            if refresh_due {
                // Warm the routing table concurrently with the
                // candidate refresh: a client that only queries
                // when a message/call needs a peer pays the
                // cold-table cost on that first lookup. Two
                // bounded find_node queries per refresh cycle
                // keep the closest buckets live and the DHT
                // socket's NAT mapping fresh. An announce-only
                // cycle does not also pay a full candidate round:
                // the refresh clock above is the battery policy's.
                let ((), warm_nodes) = tokio::join!(
                    refresh_peer_candidates(&state, &dht, pkarr.as_ref(), now, &schedule),
                    dht.warm_routing(WARM_ROUTING_TIMEOUT),
                );
                if warm_nodes == 0 {
                    warn!("rendezvous routing warm found no answering DHT nodes");
                } else {
                    warm_ok = true;
                    // Pill success signal only when no announce
                    // was due (see accounting note above).
                    if !due && let Ok(mut guard) = state.rendezvous.lock() {
                        guard.last_success_millis = now_millis();
                    }
                }
            }
            if due {
                // Persist the routing table on the announce
                // cadence, not every refresh round: it was an
                // encrypted-store write every 30 s.
                persist_bootstrap_cache(&state, &dht, pkarr.as_ref()).await;
            }
            // Announce-due cycles are judged by the announce;
            // refresh-only cycles by the routing warm.
            if due { announce_ok } else { warm_ok }
        };
        let success = if let Ok(ok) = tokio::time::timeout(CYCLE_TIMEOUT, cycle).await {
            ok
        } else {
            warn!(
                "rendezvous cycle timed out after {}s; counting as failed",
                CYCLE_TIMEOUT.as_secs()
            );
            false
        };
        // Rebuild watchdog: an unbroken run of failed cycles
        // drops the client so the next tick rebuilds it
        // (fresh socket, rotated bootstrap window, cached
        // routing nodes) and re-announces at once, instead
        // of retrying a dead routing table forever. A single
        // failure only shortens the refresh retry — the
        // full candidate cadence (up to 10 min saver/metered)
        // must not delay recovery once the DHT answers again.
        // Generation-gated: a taken-over cycle must not drop
        // the new cycle's client.
        if let Ok(mut guard) = state.rendezvous.lock()
            && guard.cycle_generation == generation
        {
            let (failures, rebuild) = note_cycle_outcome(guard.consecutive_failed_cycles, success);
            guard.consecutive_failed_cycles = failures;
            if rebuild {
                warn!(
                    "rendezvous DHT failed {REBUILD_AFTER_FAILED_CYCLES} cycles in a row; \
                     dropping client for rebuild"
                );
                guard.dht = None;
                guard.last_success_millis = 0;
                guard.last_announce_millis = 0;
                guard.last_announced_ports.clear();
                guard.last_announce_attempt_millis = 0;
                guard.last_candidate_refresh_millis = 0;
                guard.status = "rendezvous DHT rebuilding after repeated failures".to_string();
            } else if !success {
                let retry_millis = if matches!(schedule.mode, NodeMode::Saver | NodeMode::Critical)
                {
                    120_000
                } else {
                    30_000
                };
                if candidate_refresh_millis > retry_millis {
                    guard.last_candidate_refresh_millis =
                        now_millis().saturating_sub(candidate_refresh_millis - retry_millis);
                }
            }
        }
        clear_cycle(&state, generation);
    });
}

/// Current `(username, privacy)` from settings. Unknown stored
/// privacy parses as contacts-only, never silently public.
fn username_setting(state: &AppState) -> (String, UsernamePrivacy) {
    state.extra_settings.lock().map_or_default(|extra| {
        (
            extra.username.clone(),
            UsernamePrivacy::from_stored(&extra.username_privacy),
        )
    })
}

/// Everyone-mode username lifecycle, run on the announce
/// cadence (and immediately on change): publish/refresh the
/// signed claim + announce while privacy is Everyone; publish a
/// tombstone for the previously published name when it changes,
/// is deleted, or privacy leaves Everyone. Returns an honest
/// status note; `stored_at == 0` is never reported as published
/// and leaves state unchanged so the next tick retries.
async fn username_lifecycle(
    state: &AppState,
    dht: &RendezvousDht,
    port: u16,
    now: u64,
    username_setting: &str,
    privacy: UsernamePrivacy,
    hidden: bool,
) -> String {
    // slice1 (V4 P0-2): live settings win over the
    // caller's snapshot.
    let hidden = hidden || crate::contact_presence::hidden_presence(state);
    // slice1: hidden presence withdraws the claim (the
    // tombstone below is the one allowed publish); a claim
    // asserting "online at this address" must not refresh
    // while the user chose Nobody.
    let desired =
        (!hidden && privacy.may_publish_dht() && Username::parse(username_setting).is_ok())
            .then(|| username_setting.to_string());
    let previous = state
        .rendezvous
        .lock()
        .ok()
        .and_then(|guard| guard.published_username.clone());
    let secret = endpoint_secret(&state.store_key);
    // Withdraw the old name first when it no longer matches.
    if let Some(old) = &previous
        && desired.as_deref() != Some(old.as_str())
        && let Ok(old_username) = Username::parse(old)
    {
        let tombstone =
            UsernameClaim::tombstone(old_username, state.fingerprint.clone(), &secret, now);
        match publish_username_claim(dht, &tombstone, &secret, port).await {
            Ok(receipt) if receipt.stored_at > 0 => {
                persist_published_username(state, None);
                if let Ok(mut guard) = state.rendezvous.lock() {
                    guard.published_username = None;
                    guard
                        .refresh_ledger
                        .forget(aether_p2p::DhtValueClass::UsernameClaim);
                }
            }
            Ok(_) => {
                return format!("username {old} withdrawal stored nowhere; will retry");
            }
            Err(e) => return format!("username {old} withdrawal failed: {e}"),
        }
    }
    let Some(desired_name) = desired else {
        return if hidden {
            "username not published (hidden presence)".to_string()
        } else {
            "username not published (privacy is not Everyone)".to_string()
        };
    };
    let Ok(username) = Username::parse(&desired_name) else {
        return "username not published (invalid username)".to_string();
    };
    // slice1: claim refresh judged by the UsernameClaim
    // class interval via the ledger; a changed name forces
    // through, an unchanged fresh claim is not republished
    // on every announce cycle.
    let claim_due = state.rendezvous.lock().is_ok_and(|guard| {
        guard.refresh_ledger.due(
            aether_p2p::DhtValueClass::UsernameClaim,
            now,
            guard.published_username.as_deref() != Some(desired_name.as_str()),
        )
    });
    if !claim_due {
        return format!("username {desired_name} claim fresh (refresh not due)");
    }
    // slice1 (V4 P0-2): final recheck before claim publish.
    if crate::contact_presence::hidden_presence(state) {
        return "username not published (hidden presence)".to_string();
    }
    let claim = UsernameClaim::new(username, state.fingerprint.clone(), &secret, now);
    match publish_username_claim(dht, &claim, &secret, port).await {
        Ok(receipt) if receipt.stored_at > 0 => {
            persist_published_username(state, Some(&desired_name));
            if let Ok(mut guard) = state.rendezvous.lock() {
                guard.published_username = Some(desired_name.clone());
                guard.last_username_publish_millis = now;
                guard
                    .refresh_ledger
                    .note_published(aether_p2p::DhtValueClass::UsernameClaim, now);
            }
            format!(
                "username {desired_name} published (stored_at {})",
                receipt.stored_at
            )
        }
        Ok(_) => format!("username {desired_name} publish stored nowhere; will retry"),
        Err(e) => format!("username {desired_name} publish failed: {e}"),
    }
}

/// A resolved bare username: verified-self-consistent claim plus
/// currently-announcing dial candidates (may be empty when the
/// owner is offline; the endpoint id still dials via DHT
/// address lookup). Intent is NOT verified — squatting is
/// possible, the contact stays unverified, safety-number check
/// is owed.
pub struct ResolvedUsername {
    pub claim: UsernameClaim,
    pub candidates: Vec<std::net::SocketAddrV4>,
    /// IPv6 dial candidates from the dual-stack BEP 32 walk
    /// (peers6), same unauthenticated-claim contract.
    pub candidates6: Vec<std::net::SocketAddrV6>,
}

/// Resolve a bare username in Everyone mode. Errors are honest
/// user-facing reasons (DHT off / not found / invalid / timeout),
/// never a fake "offline".
///
/// # Errors
/// When DHT discovery is off, the username does not resolve, the
/// slot holds an invalid claim, or the lookup times out.
pub async fn resolve_username(
    state: &AppState,
    username: &Username,
) -> anyhow::Result<ResolvedUsername> {
    if !state.dht_enabled() {
        anyhow::bail!(
            "Nostr relay discovery is off, so a username alone cannot be looked up — ask them for their username link or QR code, or turn Nostr relay discovery on in Settings."
        );
    }
    let dht = {
        let Ok(mut guard) = state.rendezvous.lock() else {
            anyhow::bail!("username lookup unavailable");
        };
        if guard.dht.is_none() {
            guard.dht = build_rendezvous_dht(state).ok();
        }
        guard.dht.clone()
    };
    let Some(dht) = dht else {
        anyhow::bail!("username lookup unavailable — the DHT could not start");
    };
    let now = now_millis();
    // Claim slot and announce candidates are independent
    // DHT queries; serially they cost the sum of two
    // iterative lookups (up to 2× LOOKUP_TIMEOUT) before
    // the user sees anything. Concurrently the resolve
    // costs the slower one — and with a cached claim the
    // candidates query (itself get_peers-cached in p2p)
    // is usually the only network wait left. The price is
    // one wasted get_peers when the name does not resolve:
    // a handful of small UDP queries on a user-initiated
    // action, worth the latency.
    let (lookup, candidates) = tokio::join!(
        lookup_username(&dht, username, now, LOOKUP_TIMEOUT),
        lookup_username_candidates(&dht, username, LOOKUP_TIMEOUT),
    );
    match lookup {
        UsernameLookup::Found(claim) => Ok(ResolvedUsername {
            claim: *claim,
            candidates: candidates.peers,
            candidates6: candidates.peers6,
        }),
        UsernameLookup::NotFound => anyhow::bail!(
            "Username {username} was not found — they may not publish it to everyone, may have changed it, or their claim expired. Ask for their username link or QR code."
        ),
        UsernameLookup::Invalid => anyhow::bail!(
            "Username {username} resolved to an invalid claim and was rejected — ask them for their username link or QR code instead."
        ),
        UsernameLookup::TimedOut => anyhow::bail!(
            "Username {username} lookup timed out — check your connection and try again, or ask for their username link or QR code."
        ),
    }
}

/// Merge fresh rendezvous candidates ahead of a peer's known
/// addresses, ranked and capped, preserving relay URLs.
/// Candidates are unauthenticated, so only the first
/// [`MAX_CANDIDATES_PER_PEER`] (online-first ranked, signed
/// pkarr addresses ahead of unauthenticated rendezvous ones,
/// from the lookup) are taken: enough churn fallbacks that one
/// stale/poisoned address cannot wedge dialling, bounded so
/// poison cannot evict the genuine known set. `None` when
/// there is nothing dialable to remember.
fn merged_candidate_addr(
    endpoint_id: iroh::EndpointId,
    existing: Option<&iroh::EndpointAddr>,
    candidates: Vec<aether_p2p::endpoints::ProvenancedCandidate>,
    local_ipv4: &[std::net::Ipv4Addr],
    now_millis: u64,
) -> Option<(
    iroh::EndpointAddr,
    Vec<aether_p2p::endpoints::ProvenancedCandidate>,
)> {
    // dial-p0: provenance/age/corroboration ranking.
    // Signed-record and rendezvous claims for the same
    // address corroborate each other; known addresses are
    // Stored claims stamped old (age bucket last) so fresh
    // claims win without evicting the fallback set.
    let known: Vec<aether_p2p::endpoints::ProvenancedCandidate> = existing.map_or_default(|addr| {
        addr.ip_addrs()
            .copied()
            .map(|a| {
                aether_p2p::endpoints::ProvenancedCandidate::new(
                    a,
                    aether_p2p::endpoints::CandidateProvenance::Stored,
                    0, // dial-p0: unknown age, never synthetic
                )
            })
            .collect()
    });
    if candidates.is_empty() && known.is_empty() {
        return None;
    }
    let fresh = aether_p2p::endpoints::rank_provenanced(
        candidates,
        now_millis,
        aether_p2p::endpoints::AddrSource::Dht,
        local_ipv4,
        MAX_CANDIDATES_PER_PEER,
    );
    let merged = aether_p2p::endpoints::rank_provenanced(
        fresh.into_iter().chain(known),
        now_millis,
        aether_p2p::endpoints::AddrSource::Dht,
        local_ipv4,
        MAX_CANDIDATES_PER_PEER * 2,
    );
    if merged.is_empty() {
        return None;
    }
    let mut addr = iroh::EndpointAddr::new(endpoint_id);
    if let Some(existing) = existing {
        for relay in existing.relay_urls().take(16) {
            addr = addr.with_relay_url(relay.clone());
        }
    }
    for candidate in &merged {
        addr = addr.with_ip_addr(candidate.addr);
    }
    // dial-p0: candidates travel with the address to
    // persistence + node dial ordering.
    Some((addr, merged))
}

/// For known peers with an expected fingerprint, read
/// rendezvous candidates from the DHT and merge them ahead of
/// the known addresses. Every peer is refreshed, not only
/// peers with no address: a persisted address goes stale on
/// IP/port churn, and refreshing only address-less peers left
/// that stale endpoint in place forever. Candidates are
/// unauthenticated: they only become dial addresses for the
/// known endpoint id, and the identity handshake verifies who
/// actually answers. Lookups run with bounded concurrency so
/// many contacts cannot serialise lookup timeouts.
#[expect(clippy::too_many_lines)] // one cohesive candidate-refresh round
async fn refresh_peer_candidates(
    state: &Arc<AppState>,
    dht: &RendezvousDht,
    pkarr: Option<&aether_p2p::DhtDiscovery>,
    now: u64,
    schedule: &NodeSchedule,
) {
    // Thrifty rounds (saver/critical/metered) skip peers
    // already proven reachable — fresh authenticated
    // heartbeat plus a live session means the dial address
    // works; re-resolving it on the DHT is pure radio cost.
    // Fast rounds still refresh everyone: address churn is
    // caught within one round while the user is active.
    let thrifty = matches!(
        schedule.mode,
        NodeMode::Saver | NodeMode::Critical | NodeMode::Offline
    ) || schedule.defer_bulk_transfers;
    // Peer universe: pinned fingerprints ∪ accepted /
    // pending-outgoing book entries ∪ unblocked store
    // contacts. Refreshing only pinned fingerprints meant a
    // contact added by v1 invite / bare id — and the
    // accepting side, who never added the requester — never
    // got candidate refresh, the DHT-online heartbeat, or
    // the session trigger, even after acceptance. For
    // unpinned peers the rendezvous fingerprint comes from
    // the recorded public identity; candidates stay
    // unauthenticated and the handshake still verifies, so
    // this is not a TOFU pin.
    // dial-p0: unpinned peers without a recorded identity
    // stay in the universe with fingerprint `None` (signed
    // lookup + pending trigger still run); see
    // `merge_refresh_peers`.
    let peers: Vec<(String, Option<String>)> = {
        let pinned: Vec<(String, String)> =
            state
                .expected_fingerprints
                .lock()
                .map_or_default(|fingerprints| {
                    fingerprints
                        .iter()
                        .map(|(peer_id, fingerprint)| (peer_id.clone(), fingerprint.clone()))
                        .collect()
                });
        let mut extra_ids: Vec<String> = Vec::new();
        if let Ok(book) = state.contact_book.lock() {
            extra_ids.extend(book.accepted_peers());
            extra_ids.extend(
                book.pending_outgoing()
                    .into_iter()
                    .map(|entry| entry.peer_id.clone()),
            );
        }
        if let Ok(contacts) = state.store.list_contacts() {
            extra_ids.extend(
                contacts
                    .into_iter()
                    .filter(|contact| !contact.blocked)
                    .map(|contact| contact.peer_id.clone()),
            );
        }
        let extra = extra_ids
            .into_iter()
            .map(|peer_id| {
                let refused = state.contact_book.lock().is_ok_and(|book| {
                    matches!(
                        book.state(&peer_id),
                        Some(
                            aether_messaging::contact::ContactState::Declined
                                | aether_messaging::contact::ContactState::Blocked
                        )
                    )
                });
                let fingerprint = state
                    .peer_public_identity(&peer_id)
                    .map(|identity| identity.fingerprint());
                (peer_id, fingerprint, refused)
            })
            .collect();
        merge_refresh_peers(pinned, extra)
    };
    let peers: Vec<(String, Option<String>)> = if thrifty {
        peers
            .into_iter()
            .filter(|(peer_id, _)| {
                !(state.session.has_session(peer_id)
                    && crate::contact_presence::peer_freshly_present(state, peer_id))
            })
            .collect()
    } else {
        peers
    };
    let local_ipv4 = aether_p2p::discovery::local_ipv4_addrs();
    // slice1: per-peer announcing sources (value id per
    // purpose) + lookup-error flag for the anti-flap
    // refcount. Fed per-owner, so thrifty/subset rounds
    // are safe and lookup-error peers are excluded — an
    // errored lookup is no evidence of absence (V4 P1).
    let mut observed_announcing: Vec<(String, Vec<u64>, bool)> = Vec::new();
    for chunk in peers.chunks(REFRESH_CONCURRENCY) {
        let mut online_peers: Vec<String> = Vec::new();
        let mut lookups = tokio::task::JoinSet::new();
        for (peer_id, fingerprint) in chunk {
            let Ok(endpoint_id) = peer_id.parse::<iroh::EndpointId>() else {
                continue;
            };
            let dht = dht.clone();
            let pkarr = pkarr.cloned();
            let peer_id = peer_id.clone();
            let fingerprint = fingerprint.clone();
            lookups.spawn(async move {
                // Both purposes plus the signed pkarr record,
                // concurrently — sequentially this was up to
                // 20 s of lookup timeouts per peer. Peers
                // announce Presence and PrekeyBundle infohashes;
                // a peer whose presence record expired / was
                // poisoned while its prekey record was live
                // stayed undialable if only one was read. The
                // pkarr record is signed by the endpoint key
                // and carries the peer's reflexive addresses;
                // it was never merged here, so once a stale
                // rendezvous candidate existed the dial path
                // never fell back to the signed record and
                // dialled the dead address forever. Signed
                // addresses go first, rendezvous candidates
                // after (deduplicated by the merge ranking).
                // dial-p0: no fingerprint yet -> no rendezvous
                // infohash can be derived, but the signed
                // record lookup below still runs.
                let lookup_purpose = |purpose: RendezvousPurpose| {
                    let dht = dht.clone();
                    let fingerprint = fingerprint.clone();
                    async move {
                        match &fingerprint {
                            Some(fingerprint) => {
                                lookup_rendezvous(&dht, fingerprint, purpose, now, LOOKUP_TIMEOUT)
                                    .await
                            }
                            None => Ok(aether_p2p::RendezvousLookup::default()),
                        }
                    }
                };
                let (presence, prekey, (signed, signed_relays, signed_authored)) = tokio::join!(
                    lookup_purpose(RendezvousPurpose::Presence),
                    lookup_purpose(RendezvousPurpose::PrekeyBundle),
                    async {
                        match &pkarr {
                            Some(pkarr) => {
                                let lookup =
                                    pkarr.lookup_with_timeout(endpoint_id, LOOKUP_TIMEOUT).await;
                                let authored = lookup.authored_at_millis();
                                lookup.into_endpoint_addr().map_or_default(|addr| {
                                    (
                                        addr.ip_addrs().copied().collect::<Vec<_>>(),
                                        addr.relay_urls().cloned().collect::<Vec<_>>(),
                                        authored,
                                    )
                                })
                            }
                            None => (Vec::new(), Vec::new(), None),
                        }
                    },
                );
                // dial-p0: provenance travels with each claim;
                // duplicates across sources are corroboration,
                // not waste, so they are kept for the merge.
                let mut candidates: Vec<aether_p2p::endpoints::ProvenancedCandidate> = signed
                    .into_iter()
                    .map(|addr| {
                        aether_p2p::endpoints::ProvenancedCandidate::new(
                            addr,
                            aether_p2p::endpoints::CandidateProvenance::SignedRecord,
                            // Authored time, not lookup time.
                            aether_p2p::endpoints::ProvenancedCandidate::claim_observed_at(
                                aether_p2p::endpoints::CandidateProvenance::SignedRecord,
                                now,
                                signed_authored,
                            ),
                        )
                    })
                    .collect();
                // Only a rendezvous announcement is evidence
                // the peer is online now; the signed pkarr
                // record persists while they are offline, and
                // counting it as online force-heartbeated and
                // session-spawned against offline peers every
                // refresh round.
                let mut announcing = false;
                // slice1: which purposes announced (value ids
                // for the presence refcount: 1=Presence,
                // 2=PrekeyBundle).
                let mut announcing_sources: Vec<u64> = Vec::new();
                let mut lookup_error = None;
                for (source, result) in [(1_u64, presence), (2_u64, prekey)] {
                    match result {
                        Ok(lookup) => {
                            if !lookup.peers.is_empty() || !lookup.peers6.is_empty() {
                                announcing = true;
                                announcing_sources.push(source);
                            }
                            for peer in lookup.peers {
                                candidates.push(aether_p2p::endpoints::ProvenancedCandidate::new(
                                    SocketAddr::V4(peer),
                                    aether_p2p::endpoints::CandidateProvenance::Rendezvous,
                                    // Announce-window midpoint,
                                    // not lookup-fresh.
                                    aether_p2p::endpoints::ProvenancedCandidate::claim_observed_at(
                                        aether_p2p::endpoints::CandidateProvenance::Rendezvous,
                                        now,
                                        None,
                                    ),
                                ));
                            }
                            // Dual-stack peers6 candidates join
                            // the same dial set; identity is
                            // verified in the handshake either
                            // way.
                            for peer in lookup.peers6 {
                                candidates.push(aether_p2p::endpoints::ProvenancedCandidate::new(
                                    SocketAddr::V6(peer),
                                    aether_p2p::endpoints::CandidateProvenance::Rendezvous,
                                    // Announce-window midpoint,
                                    // not lookup-fresh.
                                    aether_p2p::endpoints::ProvenancedCandidate::claim_observed_at(
                                        aether_p2p::endpoints::CandidateProvenance::Rendezvous,
                                        now,
                                        None,
                                    ),
                                ));
                            }
                        }
                        Err(e) => lookup_error = Some(e),
                    }
                }
                (
                    peer_id,
                    endpoint_id,
                    candidates,
                    signed_relays,
                    announcing,
                    announcing_sources,
                    lookup_error,
                )
            });
        }
        while let Some(joined) = lookups.join_next().await {
            let Ok((
                peer_id,
                endpoint_id,
                candidates,
                signed_relays,
                announcing,
                announcing_sources,
                lookup_error,
            )) = joined
            else {
                continue;
            };
            // slice1: record announcing sources even when
            // the candidate merge below is skipped.
            observed_announcing.push((peer_id.clone(), announcing_sources, lookup_error.is_some()));
            // A pending contact (request sent, no session)
            // must keep trying to establish even when this
            // round found no candidates: the known invite
            // address plus the relay fallback inside
            // identity/handshake send are still routes, and
            // skipping here left "Waiting for secure
            // session — contact request retrying" parked
            // forever while both peers showed DHT Connected.
            let pending_contact = state.contact_book.lock().is_ok_and(|book| {
                matches!(
                    book.state(&peer_id),
                    Some(
                        aether_messaging::contact::ContactState::PendingOutgoing
                            | aether_messaging::contact::ContactState::PendingIncoming
                    )
                )
            });
            if candidates.is_empty() && !pending_contact {
                if let Some(e) = lookup_error {
                    warn!("rendezvous lookup for {peer_id} failed: {e}");
                }
                continue;
            }
            if announcing {
                online_peers.push(peer_id.clone());
            }
            {
                let existing = state.peer_addr(&peer_id);
                if let Some((addr, provenanced)) = merged_candidate_addr(
                    endpoint_id,
                    existing.as_ref(),
                    candidates,
                    &local_ipv4,
                    now,
                )
                // dial-p0
                {
                    // Register even when the bare set is
                    // unchanged: provenance/age may be fresher.
                    let mut addr = addr;
                    for relay in signed_relays.iter().take(16) {
                        if !addr.relay_urls().any(|known| known == relay) {
                            addr = addr.with_relay_url(relay.clone());
                        }
                    }
                    state.remember_peer_candidates(&peer_id, &addr, provenanced);
                    if existing.as_ref() != Some(&addr) {
                        info!(
                            "rendezvous candidates for {peer_id} refreshed ({} dial addresses, handshake will verify)",
                            addr.ip_addrs().count()
                        );
                    }
                }
                // The peer is announcing on the DHT (online
                // now) but no session exists: this is the
                // moment bundle fetch + handshake can
                // succeed. Without this trigger the fresh
                // candidates sat unused and the peer stayed
                // session-less until a message send — calls
                // blocked at preflight. Deterministic
                // initiator only (no glare); worker thread
                // because establishment blocks on the node
                // task this tick runs on.
                // Pending contacts initiate regardless of
                // the deterministic-initiator tiebreak and
                // regardless of `announcing`: the receiver
                // has not added the requester, so it never
                // refreshes or initiates toward them — if
                // the requester's id sorts after the
                // receiver's, the tiebreak meant *nobody*
                // initiated and the request never left.
                // Glare is already handled on receipt, and
                // signed-record candidates without an
                // announcement still dial (identity +
                // handshake relay-fall-back on failure).
                if (announcing || pending_contact)
                    && !state.session.has_session(&peer_id)
                    && (pending_contact || state.local_peer_id.as_str() < peer_id.as_str())
                {
                    let state = Arc::clone(state);
                    std::thread::spawn(move || {
                        if !has_fetched_bundle(&state, &peer_id) && request_bundle(&state, &peer_id)
                        {
                            // Short grace for the bundle
                            // response so the initiation
                            // mixes the PQXDH prekey secret
                            // instead of the flagged legacy
                            // root merely because the
                            // response was in flight.
                            for _ in 0..25 {
                                if has_fetched_bundle(&state, &peer_id)
                                    || state.session.has_session(&peer_id)
                                {
                                    break;
                                }
                                std::thread::sleep(Duration::from_millis(100));
                            }
                            if !has_fetched_bundle(&state, &peer_id)
                                && !state.session.has_session(&peer_id)
                            {
                                // Request went out, no verified
                                // bundle came back in the grace
                                // window: exact chip blocker.
                                // Establishment below may
                                // overwrite with its own outcome.
                                crate::session_blocker_app::record(
                                    &peer_id,
                                    crate::session_blocker_app::SessionBlocker::BundleFailed,
                                );
                            }
                        }
                        if let Err(e) = crate::establish_peer_session(&state, &peer_id) {
                            warn!("session establishment for DHT-online {peer_id} deferred: {e}");
                        }
                    });
                }
            }
        }
        if !online_peers.is_empty() {
            // Peers in this chunk are announcing online now
            // and their dial addresses are fresh: heartbeat
            // them at once so presence shows online and the
            // outbound dial punches our NAT mapping open for
            // their simultaneous dial. Targeted to those
            // peers: beating every contact here bypassed the
            // battery heartbeat cadence entirely (a 30 s
            // refresh round meant 30 s heartbeats at saver).
            // Per chunk, not after every chunk: with many
            // contacts the last chunk's offline timeouts used
            // to delay the first chunk's presence by seconds.
            crate::contact_presence::send_presence_heartbeats_to(
                state,
                &online_peers,
                crate::contact_presence::current_presence_state(),
            );
        }
    }
    // slice1: feed per-owner observations to the anti-flap
    // refcount (lookup-error peers excluded). A peer
    // missing this round but inside grace is still
    // DHT-present: heartbeat it once more instead of
    // flapping. Expired-after-grace peers are logged once,
    // never faked offline in UI (heartbeats own that).
    let _ = thrifty;
    let (expired, grace_present) = state.rendezvous.lock().map_or_else(
        |_| (Vec::new(), Vec::new()),
        |mut guard| {
            let mut expired = Vec::new();
            let mut grace_present = Vec::new();
            for (peer, sources, had_error) in &observed_announcing {
                if *had_error {
                    continue;
                }
                let was_present = guard.announcing_presence.is_present(peer);
                let present = guard
                    .announcing_presence
                    .observe_owner_at(peer, sources, now);
                if was_present && !present {
                    expired.push(peer.clone());
                } else if present && sources.is_empty() {
                    grace_present.push(peer.clone());
                }
            }
            (expired, grace_present)
        },
    );
    for peer in &expired {
        info!("rendezvous presence expired after grace for {peer}");
    }
    if !grace_present.is_empty() {
        crate::contact_presence::send_presence_heartbeats_to(
            state,
            &grace_present,
            crate::contact_presence::current_presence_state(),
        );
    }
}

/// Ask a peer for a fresh prekey bundle over the direct
/// connection (pre-session frame). Throttled per peer; returns
/// whether a request was sent.
pub fn request_bundle(state: &AppState, peer_id: &str) -> bool {
    let now = now_millis();
    {
        let Ok(guard) = state.rendezvous.lock() else {
            return false;
        };
        if guard
            .bundle_requested_at
            .get(peer_id)
            .is_some_and(|at| now.saturating_sub(*at) < BUNDLE_REQUEST_SPACING_MILLIS)
        {
            return false;
        }
    }
    // No address / failed send must not burn the spacing
    // window: recording the attempt before dialling meant one
    // transient failure (peer address not yet resolved, dial
    // timeout) suppressed every bundle request for a minute,
    // and session establishment kept falling back / failing
    // with no bundle ever fetched. Only a request that
    // actually went out starts the spacing clock.
    let Some(addr) = state.peer_addr(peer_id) else {
        crate::session_blocker_app::record(
            peer_id,
            crate::session_blocker_app::SessionBlocker::BundleFailed,
        );
        return false;
    };
    let frame = BundleRequestFrame {
        kind: BUNDLE_REQUEST_KIND.to_string(),
        peer_id: state.local_peer_id.clone(),
    };
    let sent = match serde_json::to_vec(&frame) {
        // Direct first, volunteer relay on failure: the
        // bundle fetch is pre-session bootstrap, and a
        // direct-only fetch never lands behind CGNAT.
        Ok(bytes) => {
            // Prekey bundle is pre-session messaging
            // bootstrap, not swarm sync: Messaging purpose
            // so Unknown/Pending peers may open it.
            state.send_envelope_with(
                &addr,
                &bytes,
                aether_p2p::ChannelPurpose::Messaging,
                aether_p2p::DialIntent::Background,
            ) || crate::relay_forward_app::send_bootstrap_via_relay(state, peer_id, &bytes)
        }
        Err(_) => false,
    };
    if sent && let Ok(mut guard) = state.rendezvous.lock() {
        guard.bundle_requested_at.insert(peer_id.to_string(), now);
    }
    if !sent {
        // Direct and relay both refused the bundle request.
        crate::session_blocker_app::record(
            peer_id,
            crate::session_blocker_app::SessionBlocker::BundleFailed,
        );
    }
    sent
}

/// Whether a verified prekey bundle fetched from `peer_id`
/// is currently held (not yet consumed by an initiation).
/// The pre-call auto-handshake polls this for a short grace
/// window after `request_bundle`, so the session it starts
/// mixes the PQXDH prekey secret instead of falling back to
/// the flagged legacy root merely because the bundle
/// response was still in flight.
pub fn has_fetched_bundle(state: &AppState, peer_id: &str) -> bool {
    let now = now_millis();
    state.rendezvous.lock().is_ok_and(|mut guard| {
        // A stale held bundle does not count as held (its
        // one-time prekeys may have been recycled): prune it
        // so the caller's re-request path runs instead of
        // waiting on a bundle initiation would refuse.
        if guard
            .fetched
            .get(peer_id)
            .is_some_and(|held| fetched_bundle_stale(held.fetched_at_millis, now))
        {
            guard.fetched.remove(peer_id);
        }
        guard.fetched.contains_key(peer_id)
    })
}

/// Handle a bundle request/response frame. Returns `true` when
/// the kind matched (handled or honestly rejected).
#[expect(clippy::too_many_lines)] // one cohesive frame dispatch
pub async fn handle_frame(
    state: &Arc<AppState>,
    node: &Node,
    peer: &iroh::EndpointId,
    kind: &str,
    value: serde_json::Value,
) -> bool {
    let peer_id = peer.to_string();
    match kind {
        BUNDLE_REQUEST_KIND => {
            let Ok(frame) = serde_json::from_value::<BundleRequestFrame>(value) else {
                return true;
            };
            if frame.peer_id != peer_id {
                warn!("bundle request from {peer_id} names {}", frame.peer_id);
                return true;
            }
            // Only known contacts get a bundle: one-time prekeys
            // are a finite pool, and strangers must not drain it.
            let known = state.peer_addr(&peer_id).is_some()
                || state.expected_fingerprint(&peer_id).is_some()
                || state.peer_public_identity(&peer_id).is_some();
            if !known {
                warn!("bundle request from unknown peer {peer_id} refused");
                return true;
            }
            // Anti-drain: bundle fetch is pre-contact by design
            // (it is how a requester starts a session), but each
            // handout allocates one-time prekeys. A non-accepted
            // requester gets at most one handout a minute;
            // accepted contacts are never throttled.
            if !crate::peer_is_accepted_contact(state, &peer_id) {
                let now = now_millis();
                let throttled = state.rendezvous.lock().is_ok_and(|mut guard| {
                    let last = guard.bundle_served_at.get(&peer_id).copied();
                    if last.is_some_and(|at| now.saturating_sub(at) < 60_000) {
                        true
                    } else {
                        guard.bundle_served_at.insert(peer_id.clone(), now);
                        false
                    }
                });
                if throttled {
                    warn!("bundle request from {peer_id} throttled (non-accepted)");
                    return true;
                }
            }
            let identity = match state.identity.identity() {
                Ok(identity) => identity,
                Err(e) => {
                    warn!("bundle handout skipped, identity unavailable: {e}");
                    return true;
                }
            };
            let now = now_millis();
            let bundle = state.session.with_prekey_store(|prekeys| {
                prekeys.maintain(now);
                prekeys.bundle(&identity, now, BUNDLE_ONE_TIME_COUNT)
            });
            if let Some(Ok(bundle)) = bundle {
                let response = BundleResponseFrame {
                    kind: BUNDLE_RESPONSE_KIND.to_string(),
                    peer_id: state.local_peer_id.clone(),
                    bundle_hex: hex_encode(&bundle.to_bytes()),
                };
                if let Ok(bytes) = serde_json::to_vec(&response) {
                    let addr = state
                        .peer_addr(&peer_id)
                        .unwrap_or_else(|| iroh::EndpointAddr::new(*peer));
                    // Direct node send, never `send_envelope_async`:
                    // this handler runs on the node task, and
                    // queueing a send request for that same task
                    // and awaiting it deadlocked for the full
                    // timeout — the bundle response never left.
                    let direct = tokio::time::timeout(
                        Duration::from_secs(8),
                        // Bundle response: Messaging purpose
                        // (pre-session bootstrap, as request).
                        node.send_to_with(
                            addr,
                            &bytes,
                            aether_p2p::ChannelPurpose::Messaging,
                            aether_p2p::DialIntent::Background,
                        ),
                    )
                    .await
                    .is_ok_and(|result| result.is_ok());
                    if !direct {
                        crate::relay_forward_app::send_bootstrap_via_relay(state, &peer_id, &bytes);
                    }
                }
            }
            true
        }
        BUNDLE_RESPONSE_KIND => {
            let Ok(frame) = serde_json::from_value::<BundleResponseFrame>(value) else {
                return true;
            };
            if frame.peer_id != peer_id {
                warn!("bundle response from {peer_id} names {}", frame.peer_id);
                return true;
            }
            let now = now_millis();
            let bundle = hex_decode(&frame.bundle_hex)
                .ok()
                .and_then(|bytes| PrekeyBundle::from_bytes(&bytes).ok());
            let Some(bundle) = bundle else {
                warn!("prekey bundle from {peer_id} malformed");
                return true;
            };
            let expected = state.expected_fingerprint(&peer_id);
            if let Err(e) = bundle.verify(now, expected.as_deref()) {
                warn!("prekey bundle from {peer_id} rejected: {e}");
                return true;
            }
            info!(
                "prekey bundle fetched from {peer_id} ({} one-time prekeys)",
                bundle.one_time_prekeys.len()
            );
            if let Ok(mut guard) = state.rendezvous.lock() {
                // The request was answered: clear its spacing
                // entry so a later stale/expired bundle can be
                // re-requested at once instead of waiting out
                // the minute with no usable bundle.
                guard.bundle_requested_at.remove(&peer_id);
                guard.fetched.insert(
                    peer_id.clone(),
                    FetchedBundle {
                        bundle,
                        fetched_at_millis: now,
                    },
                );
            }
            // A bundle arriving while no session exists is the
            // missing piece session establishment was waiting
            // for (e.g. the legacy Initiate's Respond was lost
            // and the in-flight marker expired): start the
            // handshake now instead of leaving the peer
            // session-less until the user happens to send
            // another message — calls block on exactly that.
            if !state.session.has_session(&peer_id)
                && state.peer_public_identity(&peer_id).is_some()
            {
                // On a worker thread, never inline:
                // `establish_peer_session` blocks on the node
                // task (identity send / DHT lookup), and this
                // handler runs *on* that task.
                let state = Arc::clone(state);
                std::thread::spawn(move || {
                    if let Err(e) = crate::establish_peer_session(&state, &peer_id) {
                        warn!(
                            "session establishment after bundle fetch from {peer_id} deferred: {e}"
                        );
                    }
                });
            }
            true
        }
        _ => false,
    }
}

/// Encapsulate to the peer's fetched bundle, if a fresh one is
/// held. Consumes the cached bundle (its one-time prekeys are
/// allocated to us; reusing the copy for a second initiation
/// could collide). Returns the prekey secret + encapsulation for
/// `establish_session_with_prekey`, or `None` when no usable
/// bundle is held (caller falls back to the flagged legacy
/// handshake and requests a bundle for next time).
pub fn take_encapsulation(
    state: &AppState,
    peer_id: &str,
) -> Option<(Zeroizing<[u8; 32]>, PrekeyEncapsulation)> {
    let now = now_millis();
    let fetched = {
        let mut guard = state.rendezvous.lock().ok()?;
        guard.fetched.remove(peer_id)?
    };
    if fetched_bundle_stale(fetched.fetched_at_millis, now) {
        // Held past the one-time allocation TTL: the peer may
        // have recycled those one-time prekeys, so this copy
        // must not be encapsulated to. Drop it and ask for a
        // fresh bundle; the caller falls back for this
        // initiation exactly as with no bundle held.
        warn!(
            "held prekey bundle from {peer_id} stale ({} ms old); requesting fresh bundle",
            now.saturating_sub(fetched.fetched_at_millis)
        );
        request_bundle(state, peer_id);
        return None;
    }
    let expected = state.expected_fingerprint(peer_id);
    match encapsulate_to_bundle(&fetched.bundle, now, expected.as_deref()) {
        Ok(pair) => {
            if fetched.bundle.one_time_prekeys.is_empty() {
                warn!(
                    "session with {peer_id} uses signed prekey only (no one-time prekey); flagged, not silent"
                );
            }
            Some(pair)
        }
        Err(e) => {
            // The held bundle was consumed and proved unusable
            // (expired / rotated): ask for a fresh one now, or
            // every later initiation repeats the legacy
            // fallback with nothing ever re-fetching.
            warn!("prekey encapsulation to {peer_id} failed: {e}; requesting a fresh bundle");
            request_bundle(state, peer_id);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn announce_due_respects_battery_and_boundary() {
        let epoch_start = 1_800_000_000_000 - (1_800_000_000_000 % (6 * 60 * 60 * 1000));
        // First run always due.
        assert!(announce_due(0, epoch_start, Duration::from_mins(15)));
        // Mid-epoch, 5 min after last, 15-min cadence: not due.
        assert!(!announce_due(
            epoch_start + 60_000,
            epoch_start + 6 * 60_000,
            Duration::from_mins(15)
        ));
        // 16 min after last: due.
        assert!(announce_due(
            epoch_start + 60_000,
            epoch_start + 17 * 60_000,
            Duration::from_mins(15)
        ));
        // Critical battery (30 min) stretches past 15 min…
        assert!(!announce_due(
            epoch_start + 60_000,
            epoch_start + 17 * 60_000,
            Duration::from_mins(30)
        ));
        // …but never past the 30-min invariant.
        assert!(announce_due(
            epoch_start + 60_000,
            epoch_start + 32 * 60_000,
            Duration::from_hours(1)
        ));
    }

    #[test]
    fn announce_due_at_epoch_window_even_on_critical_battery() {
        let epoch = RENDEZVOUS_EPOCH_MILLIS;
        let epoch_start = 1_800_000_000_000 - (1_800_000_000_000 % epoch);
        let critical = Duration::from_mins(30);
        // Announced 20 min before the boundary (before the
        // early window, so only the old epoch was announced);
        // 11 min later the early window opens: due now, not
        // after the remaining 19 min of critical cadence.
        let last = epoch_start + epoch - 20 * 60_000;
        assert!(!announce_due(last, last + 9 * 60_000, critical));
        assert!(announce_due(last, last + 11 * 60_000, critical));
        // Announced inside the early window; crossing the
        // boundary itself is due again for the new epoch.
        let last = epoch_start + epoch - 5 * 60_000;
        assert!(announce_due(last, epoch_start + epoch + 1_000, critical));
    }

    #[test]
    fn announce_failure_retries_soon_without_spinning() {
        // First attempt and username change: immediate.
        assert!(announce_attempt_due(0, 1_000, false));
        assert!(announce_attempt_due(1_000, 2_000, true));
        // Failed cycle: no spin on the 1 s tick, retry at 5 s
        // instead of waiting out the 15-30 min cadence stale.
        assert!(!announce_attempt_due(1_000, 2_000, false));
        assert!(!announce_attempt_due(
            1_000,
            1_000 + ANNOUNCE_RETRY_MILLIS - 1,
            false
        ));
        assert!(announce_attempt_due(
            1_000,
            1_000 + ANNOUNCE_RETRY_MILLIS,
            false
        ));
    }

    #[test]
    fn merged_candidates_put_fresh_ahead_of_stale_and_cap_poison() {
        // dial-p0: candidates carry provenance + age.
        fn provenanced(addrs: Vec<SocketAddr>) -> Vec<aether_p2p::endpoints::ProvenancedCandidate> {
            addrs
                .into_iter()
                .map(|addr| {
                    aether_p2p::endpoints::ProvenancedCandidate::new(
                        addr,
                        aether_p2p::endpoints::CandidateProvenance::Rendezvous,
                        10_000_000,
                    )
                })
                .collect()
        }
        let endpoint_id: iroh::EndpointId = "55".repeat(32).parse().unwrap();
        let stale: SocketAddr = "93.184.216.34:11111".parse().unwrap();
        let existing = iroh::EndpointAddr::new(endpoint_id).with_ip_addr(stale);
        let fresh: SocketAddr = "93.184.216.34:42420".parse().unwrap();
        let (merged, ranked) = merged_candidate_addr(
            endpoint_id,
            Some(&existing),
            provenanced(vec![fresh]),
            &[],
            10_000_000,
        )
        .unwrap();
        // Dial order is the ranked provenanced vec that
        // travels with the address to persistence + node
        // dial ordering. `EndpointAddr::ip_addrs` is a
        // sorted set (here :11111 sorts before :42420), so
        // its iteration order says nothing about which
        // endpoint dials first.
        assert_eq!(
            ranked.first().map(|candidate| candidate.addr),
            Some(fresh),
            "fresh endpoint dials first"
        );
        let ranked_addrs: Vec<SocketAddr> = ranked.iter().map(|candidate| candidate.addr).collect();
        assert!(
            ranked_addrs.iter().position(|addr| *addr == fresh)
                < ranked_addrs.iter().position(|addr| *addr == stale),
            "fresh ranks ahead of stale: {ranked_addrs:?}"
        );
        let addrs: Vec<SocketAddr> = merged.ip_addrs().copied().collect();
        assert!(addrs.contains(&fresh), "fresh address merged");
        assert!(addrs.contains(&stale), "known address kept as fallback");
        // Poison flood: at most MAX_CANDIDATES_PER_PEER fresh
        // addresses merge, known fallback survives.
        let poison: Vec<SocketAddr> = (0..64u16)
            .map(|i| SocketAddr::from((std::net::Ipv4Addr::new(93, 184, 216, 35), 20_000 + i)))
            .collect();
        let (merged, _) = merged_candidate_addr(
            endpoint_id,
            Some(&existing),
            provenanced(poison),
            &[],
            10_000_000,
        )
        .unwrap();
        assert!(merged.ip_addrs().count() <= MAX_CANDIDATES_PER_PEER + 1);
        assert!(merged.ip_addrs().any(|addr| *addr == stale));
        // Known-set flood: 128 stale globals must not
        // re-fill the dial set around one fresh candidate.
        let mut flooded = iroh::EndpointAddr::new(endpoint_id);
        for i in 0..128u16 {
            flooded = flooded.with_ip_addr(SocketAddr::from((
                std::net::Ipv4Addr::new(93, 184, 217, u8::try_from(i).unwrap_or(0)),
                42420,
            )));
        }
        let (merged, _) = merged_candidate_addr(
            endpoint_id,
            Some(&flooded),
            provenanced(vec![fresh]),
            &[],
            10_000_000,
        )
        .unwrap();
        assert!(merged.ip_addrs().count() <= MAX_CANDIDATES_PER_PEER * 2);
        assert!(merged.ip_addrs().any(|addr| *addr == fresh));
        // Nothing dialable: no fake address remembered.
        assert!(merged_candidate_addr(endpoint_id, None, Vec::new(), &[], 10_000_000).is_none());
        // LAN-poison flood must not evict the live global
        // candidate from the cap (rank before truncate).
        let mut flood: Vec<SocketAddr> = (0..64u16)
            .map(|i| SocketAddr::from((std::net::Ipv4Addr::new(192, 168, 0, 50), 20_000 + i)))
            .collect();
        flood.push(fresh);
        let local = vec![std::net::Ipv4Addr::new(192, 168, 0, 5)];
        let (merged, ranked) = merged_candidate_addr(
            endpoint_id,
            Some(&existing),
            provenanced(flood),
            &local,
            10_000_000,
        )
        .unwrap();
        assert!(
            ranked.iter().any(|candidate| candidate.addr == fresh),
            "global candidate survives LAN flood in the ranked dial set"
        );
        assert!(
            merged.ip_addrs().any(|addr| *addr == fresh),
            "global candidate survives LAN flood in the merged address"
        );
        // Dial order is the ranked provenanced vec (see the
        // fresh-vs-stale assertion above): `EndpointAddr`
        // stores `ip_addrs` as a sorted set, so its first
        // entry is the numerically smallest address
        // (the stale :11111 fallback), not the first dial.
        assert_eq!(
            ranked.first().map(|candidate| candidate.addr),
            Some(fresh),
            "global candidate survives LAN flood and dials first"
        );
    }

    // dial-p0 test
    #[test]
    fn unpinned_peer_without_identity_still_refreshes() {
        let peers = merge_refresh_peers(
            vec![("pinned".to_string(), "aa".repeat(32))],
            vec![
                ("unpinned-known".to_string(), Some("bb".repeat(32)), false),
                ("unpinned-unknown".to_string(), None, false),
                ("refused".to_string(), None, true),
                ("pinned".to_string(), None, false),
            ],
        );
        assert_eq!(peers.len(), 3);
        assert!(peers.contains(&("unpinned-unknown".to_string(), None)));
        assert!(!peers.iter().any(|(peer, _)| peer == "refused"));
        // Pinned fingerprint wins over the extra entry.
        assert!(
            peers
                .iter()
                .any(|(peer, fp)| peer == "pinned" && fp.as_deref() == Some(&*"aa".repeat(32)))
        );
    }

    #[test]
    fn prekey_status_text_is_honest_en_bn() {
        let day = 24 * 60 * 60 * 1000;
        let now = 100 * day;
        // Not installed yet.
        let (en, bn) = format_status(&PrekeyStatus::default(), now);
        assert!(en.contains("not ready"));
        assert!(bn.contains("তৈরি নয়"));
        // DHT off, empty pool: both flagged, no publish claim.
        let status = PrekeyStatus {
            signed_prekey_id: Some(42),
            signed_created_at_millis: now - 3 * day,
            signed_expires_at_millis: now + 11 * day,
            one_time_total: 20,
            one_time_allocated: 20,
            ..PrekeyStatus::default()
        };
        let (en, bn) = format_status(&status, now);
        assert!(en.contains("#42") && en.contains("3 day(s) old"));
        assert!(en.contains("no one-time prekeys left"));
        assert!(en.contains("fetch your bundle directly"));
        assert!(bn.contains("স্বাক্ষরিত প্রিকি #42"));
        assert!(bn.contains("একবারের প্রিকি শেষ"));
        // DHT on: signed identity record claim, honestly scoped.
        let online = PrekeyStatus {
            dht_enabled: true,
            one_time_unallocated: 17,
            ..status
        };
        let (en, bn) = format_status(&online, now);
        assert!(en.contains("signed identity record"));
        assert!(bn.contains("স্বাক্ষরিত পরিচয় রেকর্ড"));
        // The identity record honestly excludes one-time
        // prekeys, but with a healthy pool there is no
        // "no one-time prekeys left" pool warning.
        assert!(en.contains("one-time prekeys are not included in it"));
        assert!(bn.contains("একবারের প্রিকি এতে থাকে না"));
        assert!(!en.contains("no one-time"));
    }

    #[test]
    fn cycle_watchdog_stale_and_rebuild_accounting() {
        // A running cycle is not stale; a wedged one is.
        assert!(!cycle_is_stale(0, 10_000_000));
        assert!(!cycle_is_stale(
            1_000_000,
            1_000_000 + CYCLE_STALE_MILLIS - 1
        ));
        assert!(cycle_is_stale(1_000_000, 1_000_000 + CYCLE_STALE_MILLIS));
        // Success resets; only an unbroken failure run rebuilds.
        assert_eq!(note_cycle_outcome(2, true), (0, false));
        assert_eq!(note_cycle_outcome(0, false), (1, false));
        assert_eq!(note_cycle_outcome(1, false), (2, false));
        assert_eq!(
            note_cycle_outcome(REBUILD_AFTER_FAILED_CYCLES - 1, false),
            (0, true)
        );
    }

    #[test]
    fn self_probe_cadence_recovers_fast_and_keeps_alive_slow() {
        // Not Ready: re-probe within a minute (saver: two).
        assert_eq!(self_probe_interval_millis(false, NodeMode::Full), 45_000);
        assert_eq!(self_probe_interval_millis(false, NodeMode::Saver), 120_000);
        // Ready: keepalive only, well inside the ~15 min
        // routing-table staleness horizon.
        assert_eq!(
            self_probe_interval_millis(true, NodeMode::Balanced),
            10 * 60_000
        );
        assert_eq!(
            self_probe_interval_millis(true, NodeMode::Critical),
            20 * 60_000
        );
    }

    #[test]
    fn fetched_bundle_stale_at_one_time_allocation_ttl() {
        let fetched = 1_000_000;
        assert!(!fetched_bundle_stale(fetched, fetched));
        assert!(!fetched_bundle_stale(
            fetched,
            fetched + ONE_TIME_ALLOCATION_TTL_MILLIS - 1
        ));
        assert!(fetched_bundle_stale(
            fetched,
            fetched + ONE_TIME_ALLOCATION_TTL_MILLIS
        ));
        // Clock skew backwards never marks a fresh bundle stale.
        assert!(!fetched_bundle_stale(fetched, fetched - 1));
    }

    #[test]
    fn endpoint_secret_matches_node_derivation() {
        let store_key = [7u8; 32];
        let secret = endpoint_secret(&store_key);
        let expected = iroh::SecretKey::from_bytes(&derive_key(
            &store_key,
            b"aether node",
            b"aether node secret v1",
        ));
        assert_eq!(
            iroh::SecretKey::from_bytes(&secret).public(),
            expected.public()
        );
    }
}
