//! Battery-aware node policy: how often this device announces
//! itself, heartbeats its peers, and scans the LAN, as a
//! function of battery, charging, metered-ness, and urgency.
//!
//! A serverless messenger's node work is never free: every
//! DHT announce, presence heartbeat and LAN scan wakes the
//! radio. On a charging phone on Wi-Fi that cost is noise and
//! the node should be maximally findable (and may help other
//! peers). On a phone at 12% on metered mobile data the same
//! cadence is how the app earns an uninstall. This module is
//! the pure policy that maps the device state to a
//! `NodeSchedule`; the caller owns the timers and re-evaluates
//! whenever the platform reports a battery or network change.
//!
//! One invariant is not negotiable: the announce interval
//! never exceeds `MAX_ANNOUNCE_INTERVAL` (30 minutes). The
//! published DHT record has a one-hour TTL (see
//! `DHT_RECORD_TTL_SECS` in `aether-p2p`), so announcing at
//! least twice per TTL means one failed publish still leaves
//! a live record. Saving battery by announcing hourly would
//! save the battery of a node nobody can find.
//!
//! Urgency (app in foreground, a call in progress, messages
//! waiting to send) shortens the *heartbeat* only. It never
//! re-enables helping other peers or bulk transfers on a
//! critical battery: the user's own traffic goes first, and
//! generosity resumes when the charger does.
//!
//! Everything here is deterministic over caller-supplied
//! state — no clock, no platform calls, no I/O — so the
//! policy is unit-testable off-device. Interval jitter is a
//! seeded hash, not randomness, for the same reason.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Longest allowed announce interval. Half the one-hour DHT
/// record TTL, so a single failed publish cannot let the
/// record expire. No battery state overrides this.
pub const MAX_ANNOUNCE_INTERVAL: Duration = Duration::from_mins(30);

/// A transfer at or above this size counts as bulk for
/// [`NodeSchedule::defer_bulk_transfers`]: large files and
/// media backfill wait for better battery/network conditions,
/// while text, voice notes, stickers and small photos (all
/// well under 1 MiB) are never deferred.
pub const BULK_TRANSFER_THRESHOLD_BYTES: u64 = 1024 * 1024;

/// What kind of network the node is on, as reported by the
/// platform.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeNetwork {
    /// Wired connection.
    Ethernet,
    /// Wi-Fi connection.
    Wifi,
    /// Mobile data connection.
    Cellular,
    /// The platform did not say.
    #[default]
    Unknown,
    /// No connection. The caller pauses its timers; the
    /// schedule's intervals are the cadence to resume at.
    Offline,
}

/// How hard the node works. Ordered from most to least
/// active; see [`NodeMode::rank`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeMode {
    /// Charging or high battery on an unmetered network:
    /// maximally findable, may help other peers.
    Full,
    /// Normal battery: regular cadence, no peer-helping
    /// unless charging.
    Balanced,
    /// Low battery, battery-saver, or metered constraints:
    /// slow cadence, bulk transfers deferred.
    Saver,
    /// Critical battery: slowest cadence the announce
    /// invariant allows, one dial at a time.
    Critical,
    /// No network: timers paused by the caller.
    Offline,
}

impl NodeMode {
    /// Activity rank: higher works harder. `Offline` ranks
    /// below `Critical` — a critical node still announces, an
    /// offline one cannot.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Full => 4,
            Self::Balanced => 3,
            Self::Saver => 2,
            Self::Critical => 1,
            Self::Offline => 0,
        }
    }

    /// Short label for status/diagnostics text.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Balanced => "balanced",
            Self::Saver => "saver",
            Self::Critical => "critical",
            Self::Offline => "offline",
        }
    }
}

/// Why the schedule landed where it did, for diagnostics and
/// honest status text ("announcing less often — battery
/// saver"). A schedule can carry several reasons.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodePolicyReason {
    /// The device is charging.
    Charging,
    /// No battery is reported (desktop on mains power).
    MainsPower,
    /// Battery is comfortably high.
    BatteryHigh,
    /// Battery is in the middle range.
    BatteryMedium,
    /// Battery is low.
    BatteryLow,
    /// Battery is critical.
    BatteryCritical,
    /// OS battery-saver mode is on.
    PowerSaver,
    /// The connection is metered.
    MeteredNetwork,
    /// The connection is cellular.
    CellularNetwork,
    /// The app is in the foreground; presence should be fresh.
    Foreground,
    /// A call is in progress.
    ActiveCall,
    /// Outbound messages are waiting to be delivered.
    PendingOutbound,
    /// There is no network.
    Offline,
}

/// The device state the policy decides from. Defaults
/// describe a desktop: no battery reported, unknown network,
/// background, nothing urgent.
///
/// The bools are independent platform facts (charging,
/// saver, metered, foreground, call, pending), not states of
/// one machine, so `struct_excessive_bools` is allowed here.
#[expect(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePowerContext {
    /// Charge level, 0–100 (clamped). `None` means the
    /// platform reports no battery — treated as mains power,
    /// not as empty.
    pub battery_percent: Option<u8>,
    /// Whether the device is charging.
    pub charging: bool,
    /// Whether OS battery-saver mode is on.
    pub power_saver: bool,
    /// Network kind.
    pub network: NodeNetwork,
    /// Whether the connection is metered (data-capped),
    /// whatever its kind: metered Wi-Fi counts.
    pub metered: bool,
    /// Whether the app is in the foreground.
    pub foreground: bool,
    /// Whether a call is in progress.
    pub active_call: bool,
    /// Whether outbound messages are waiting for delivery.
    pub pending_outbound: bool,
}

/// The schedule the node's timers should run at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSchedule {
    /// The mode this schedule came from.
    pub mode: NodeMode,
    /// How often to re-announce (republish) our DHT record.
    /// Never longer than `MAX_ANNOUNCE_INTERVAL`.
    pub announce_interval: Duration,
    /// How often to heartbeat connected peers (presence /
    /// keepalive).
    pub heartbeat_interval: Duration,
    /// How often to re-resolve contacts' dial candidates on
    /// the public DHT (per peer: presence + prekey
    /// `get_peers` plus the signed pkarr record) and warm
    /// the routing table. This used to be a fixed 30 s round
    /// for every contact whatever the battery — the single
    /// biggest background radio cost in the app. Foreground /
    /// call / pending-outbound keep the fast 30 s round (a
    /// peer who just came online is found near-instantly);
    /// background saver/critical stretch it to minutes.
    #[serde(default = "default_candidate_refresh_interval")]
    pub candidate_refresh_interval: Duration,
    /// Maximum simultaneous outbound dials. Zero offline.
    pub max_concurrent_dials: u8,
    /// Whether this node may spend its battery/bandwidth
    /// helping other peers (relaying, answering lookups for
    /// others) when such help is implemented. A policy gate,
    /// not a claim that any given help path exists yet.
    pub may_help_peers: bool,
    /// Whether this node may volunteer for the *signalling*
    /// relay tier: first-contact bootstrap, contact
    /// request/accept and small sealed messaging frames under
    /// a hard-capped relay policy (see `relay_forward_app`).
    /// This tier stays on over metered links and in Saver —
    /// a bootstrap exchange is a few KiB, and gating it off
    /// on mobile data meant no phone on a carrier network
    /// ever volunteered, so the public relay swarm was empty
    /// exactly where CGNAT makes it necessary. It still
    /// stops for the user's explicit battery-saver, a
    /// critical battery, or offline. Bulk/call-media
    /// volunteering remains [`Self::may_help_peers`] only.
    #[serde(default)]
    pub may_help_signalling: bool,
    /// Whether bulk transfers (large files, media backfill)
    /// should wait for better conditions. Small messages are
    /// never deferred by this flag.
    pub defer_bulk_transfers: bool,
    /// Why this schedule, for diagnostics.
    pub reasons: Vec<NodePolicyReason>,
}

fn default_candidate_refresh_interval() -> Duration {
    Duration::from_secs(30)
}

impl Default for NodeSchedule {
    /// Desktop/mains schedule until the first platform read.
    fn default() -> Self {
        schedule_for(&NodePowerContext::default())
    }
}

impl NodeSchedule {
    /// Whether a transfer of `size_bytes` must wait under this
    /// schedule: only bulk-sized transfers defer, and only
    /// when the policy says so (saver/critical/metered).
    /// Small messages are never deferred by battery policy.
    #[must_use]
    pub fn should_defer_bulk(&self, size_bytes: u64) -> bool {
        self.defer_bulk_transfers && size_bytes >= BULK_TRANSFER_THRESHOLD_BYTES
    }

    /// Honest one-line status for Settings, or `None` when the
    /// node runs unconstrained (nothing to explain). Saver /
    /// critical / offline say exactly what slowed down and the
    /// visible price; no mode claims background delivery the
    /// app does not provide.
    #[must_use]
    pub fn status_line(&self, bn: bool) -> Option<String> {
        let announce_min = self.announce_interval.as_secs() / 60;
        match self.mode {
            // Metered Balanced defers bulk without slowing the
            // node: say so, or a queued large file looks stuck.
            NodeMode::Full | NodeMode::Balanced if self.defer_bulk_transfers => Some(if bn {
                "মিটার্ড নেটওয়ার্ক: 1 MiB-এর বড় ফাইল/মিডিয়া অপেক্ষা করবে, ছোট মেসেজ সঙ্গে সঙ্গে যাবে।"
                    .to_string()
            } else {
                "Metered network: files/media over 1 MiB wait for better conditions; small messages go immediately."
                    .to_string()
            }),
            NodeMode::Full | NodeMode::Balanced => None,
            NodeMode::Saver | NodeMode::Critical => Some(if bn {
                format!(
                    "ব্যাটারি বাঁচাতে node ধীরে চলছে ({}): Nostr রিলে announce প্রায় প্রতি {announce_min} মিনিটে, presence heartbeat ও peer lookup ধীর — মাঝে মাঝে last-seen দেখাতে পারে। 1 MiB-এর বড় ফাইল/মিডিয়া অপেক্ষা করবে, ছোট মেসেজ সঙ্গে সঙ্গে যাবে। অ্যাপ বন্ধ থাকলে কোনো background service node চালু রাখে না; delivery UnifiedPush wake বা পরের বার অ্যাপ খোলার উপর নির্ভর করে।",
                    self.mode.label()
                )
            } else {
                format!(
                    "Node slowed to save battery ({}): Nostr relay announce about every {announce_min} min, presence heartbeats and peer lookups stretched — peers may see last-seen between beats. Files/media over 1 MiB wait for better conditions; small messages go immediately. No background service keeps the node running while the app is closed; delivery then depends on a UnifiedPush wake or the next app open.",
                    self.mode.label()
                )
            }),
            NodeMode::Offline => Some(if bn {
                "অফলাইন: node timer থেমে আছে, নেটওয়ার্ক ফিরলে আবার শুরু হবে।".to_string()
            } else {
                "Offline: node timers paused, resuming when the network returns.".to_string()
            }),
        }
    }
}

/// Tunable battery thresholds (percent). Defaults are the
/// shipped behaviour. Thresholds are normalised on use, so a
/// misordered configuration degrades to a sane one instead of
/// to a node that is critical at 90%.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatteryNodePolicy {
    /// At or below this (and not charging): [`NodeMode::Critical`].
    pub critical_percent: u8,
    /// At or below this (and not charging): [`NodeMode::Saver`].
    pub low_percent: u8,
    /// At or below this (and not charging): [`NodeMode::Balanced`];
    /// above it, [`NodeMode::Full`].
    pub medium_percent: u8,
}

impl Default for BatteryNodePolicy {
    fn default() -> Self {
        Self {
            critical_percent: 15,
            low_percent: 30,
            medium_percent: 50,
        }
    }
}

/// Base cadence per mode, before urgency/metered modifiers:
/// (announce, heartbeat, candidate refresh, dials, defer bulk).
fn base_cadence(mode: NodeMode) -> (Duration, Duration, Duration, u8, bool) {
    match mode {
        // Announce matches the rendezvous 5-minute reannounce
        // cadence when nothing constrains us: the announcement
        // is how a cold contact finds us online, so it stays
        // fresh against NAT remap / storing-node churn.
        // Heartbeat 15 s keeps presence near-instant while
        // unconstrained (TTL is 180 s, so this is freshness,
        // not survival).
        NodeMode::Full => (
            Duration::from_mins(5),
            Duration::from_secs(15),
            Duration::from_secs(30),
            8,
            false,
        ),
        NodeMode::Balanced => (
            Duration::from_mins(10),
            Duration::from_secs(60),
            Duration::from_secs(60),
            4,
            false,
        ),
        NodeMode::Saver => (
            MAX_ANNOUNCE_INTERVAL,
            Duration::from_mins(3),
            Duration::from_mins(5),
            2,
            true,
        ),
        NodeMode::Critical => (
            MAX_ANNOUNCE_INTERVAL,
            Duration::from_mins(5),
            Duration::from_mins(10),
            1,
            true,
        ),
        // Timers are paused offline; these are resume values.
        NodeMode::Offline => (
            MAX_ANNOUNCE_INTERVAL,
            Duration::from_mins(5),
            Duration::from_mins(10),
            0,
            true,
        ),
    }
}

impl BatteryNodePolicy {
    /// Thresholds clamped to 0–100 and ordered
    /// critical ≤ low ≤ medium.
    fn normalized(self) -> (u8, u8, u8) {
        let critical = self.critical_percent.min(100);
        let low = self.low_percent.min(100).max(critical);
        let medium = self.medium_percent.min(100).max(low);
        (critical, low, medium)
    }

    /// Decide the schedule for a device state.
    #[must_use]
    pub fn schedule(&self, context: &NodePowerContext) -> NodeSchedule {
        let (critical, low, medium) = self.normalized();
        let level = context.battery_percent.map(|l| l.min(100));
        let mut reasons = Vec::new();

        if context.network == NodeNetwork::Offline {
            reasons.push(NodePolicyReason::Offline);
            return Self::build(NodeMode::Offline, context, reasons);
        }

        // Battery first: it sets the ceiling on activity.
        let mut mode = match level {
            None => {
                reasons.push(NodePolicyReason::MainsPower);
                NodeMode::Full
            }
            Some(level) if context.charging => {
                reasons.push(NodePolicyReason::Charging);
                // Charging at a low level is still a low
                // battery until it recovers; charging high is
                // effectively mains.
                if level > medium {
                    NodeMode::Full
                } else {
                    NodeMode::Balanced
                }
            }
            Some(level) if level <= critical => {
                reasons.push(NodePolicyReason::BatteryCritical);
                NodeMode::Critical
            }
            Some(level) if level <= low => {
                reasons.push(NodePolicyReason::BatteryLow);
                NodeMode::Saver
            }
            Some(level) if level <= medium => {
                reasons.push(NodePolicyReason::BatteryMedium);
                NodeMode::Balanced
            }
            Some(_) => {
                reasons.push(NodePolicyReason::BatteryHigh);
                NodeMode::Full
            }
        };

        // Battery-saver is the user's explicit instruction:
        // at most Saver, and Critical when the battery is
        // also critical — even while charging, saver means
        // saver until the user turns it off.
        if context.power_saver {
            reasons.push(NodePolicyReason::PowerSaver);
            let cap = if level.is_some_and(|l| l <= critical) && !context.charging {
                NodeMode::Critical
            } else {
                NodeMode::Saver
            };
            if cap.rank() < mode.rank() {
                mode = cap;
            }
        }

        // Metered data downgrades one step (Full -> Balanced):
        // announces are tiny and stay, but the node stops
        // behaving like bandwidth is free. It never pushes a
        // node below Saver on its own — battery does that.
        if context.metered {
            reasons.push(NodePolicyReason::MeteredNetwork);
            if mode == NodeMode::Full {
                mode = NodeMode::Balanced;
            }
        }
        if context.network == NodeNetwork::Cellular {
            reasons.push(NodePolicyReason::CellularNetwork);
        }
        if context.foreground {
            reasons.push(NodePolicyReason::Foreground);
        }
        if context.active_call {
            reasons.push(NodePolicyReason::ActiveCall);
        }
        if context.pending_outbound {
            reasons.push(NodePolicyReason::PendingOutbound);
        }

        Self::build(mode, context, reasons)
    }

    fn build(
        mode: NodeMode,
        context: &NodePowerContext,
        reasons: Vec<NodePolicyReason>,
    ) -> NodeSchedule {
        let (announce, mut heartbeat, mut candidate_refresh, mut dials, mut defer_bulk) =
            base_cadence(mode);

        if mode != NodeMode::Offline {
            // Metered/cellular background heartbeats cost data
            // and radio wakeups; stretch them. Foreground and
            // urgency below may shorten them again — the user
            // looking at the app outranks the saving.
            if context.metered || context.network == NodeNetwork::Cellular {
                heartbeat = (heartbeat * 2).min(Duration::from_mins(10));
                candidate_refresh = (candidate_refresh * 2).min(Duration::from_mins(10));
            }
            if context.metered {
                defer_bulk = true;
                dials = dials.min(2);
            }
            // Urgency shortens the heartbeat only. It never
            // touches announce (already within the invariant),
            // peer-helping, or bulk deferral.
            if context.active_call {
                heartbeat = heartbeat.min(Duration::from_secs(15));
                candidate_refresh = candidate_refresh.min(Duration::from_secs(30));
                dials = dials.max(1);
            } else if context.pending_outbound {
                heartbeat = heartbeat.min(Duration::from_secs(15));
                // Queued mail is waiting on a peer address:
                // resolving candidates fast is the delivery.
                candidate_refresh = candidate_refresh.min(Duration::from_secs(30));
                dials = dials.max(1);
            } else if context.foreground {
                let cap = if mode == NodeMode::Critical {
                    Duration::from_secs(60)
                } else {
                    Duration::from_secs(15)
                };
                heartbeat = heartbeat.min(cap);
                let candidate_cap = match mode {
                    NodeMode::Critical => Duration::from_mins(2),
                    NodeMode::Saver => Duration::from_secs(60),
                    _ => Duration::from_secs(30),
                };
                candidate_refresh = candidate_refresh.min(candidate_cap);
            }
        }

        // Helping other peers is for nodes with energy and
        // bandwidth to spare: Full mode, or charging on an
        // unmetered network in Balanced. Never metered, never
        // battery-saver, never critical.
        let may_help_peers = !context.metered
            && !context.power_saver
            && (mode == NodeMode::Full || (mode == NodeMode::Balanced && context.charging));
        // Signalling tier: metered and Saver still help (the
        // relay policy caps make the cost a few KiB per
        // session); explicit battery-saver, critical battery
        // and offline do not.
        let may_help_signalling = !context.power_saver
            && matches!(mode, NodeMode::Full | NodeMode::Balanced | NodeMode::Saver);

        NodeSchedule {
            mode,
            // The invariant, enforced at the exit regardless
            // of what the table above ever becomes.
            announce_interval: announce.min(MAX_ANNOUNCE_INTERVAL),
            heartbeat_interval: heartbeat,
            candidate_refresh_interval: candidate_refresh,
            max_concurrent_dials: dials,
            may_help_peers,
            may_help_signalling,
            defer_bulk_transfers: defer_bulk,
            reasons,
        }
    }
}

/// Schedule under the default policy. See
/// [`BatteryNodePolicy::schedule`].
#[must_use]
pub fn schedule_for(context: &NodePowerContext) -> NodeSchedule {
    BatteryNodePolicy::default().schedule(context)
}

/// Deterministically jitter an interval by ±10% from a seed
/// (for example a hash of the endpoint id), so a fleet of
/// nodes that all came online together does not announce in
/// lockstep forever. Same seed, same jitter: timers stay
/// stable across re-evaluations instead of drifting.
#[must_use]
pub fn jittered_interval(base: Duration, seed: u64) -> Duration {
    // splitmix64: tiny, well-distributed, no dependency.
    let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    // 900..=1100 permille of the base interval.
    let permille = 900 + (z % 201);
    let millis = u128::from(u64::try_from(base.as_millis()).unwrap_or(u64::MAX));
    let jittered = millis * u128::from(permille) / 1000;
    Duration::from_millis(u64::try_from(jittered).unwrap_or(u64::MAX))
}

/// Whether a periodic task is due: never run (`None`) is due,
/// a clock that moved backwards is due (re-announcing early
/// is harmless; sleeping through a clock change is not), and
/// otherwise the interval must have fully elapsed.
#[must_use]
pub fn is_due(last_run_ms: Option<u64>, now_ms: u64, interval: Duration) -> bool {
    match last_run_ms {
        None => true,
        Some(last) if now_ms < last => true,
        Some(last) => {
            let interval_ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX);
            now_ms - last >= interval_ms
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(level: Option<u8>) -> NodePowerContext {
        NodePowerContext {
            battery_percent: level,
            network: NodeNetwork::Wifi,
            ..NodePowerContext::default()
        }
    }

    #[test]
    fn desktop_on_mains_is_full_and_may_help() {
        let schedule = schedule_for(&context(None));
        assert_eq!(schedule.mode, NodeMode::Full);
        assert_eq!(schedule.announce_interval, Duration::from_mins(5));
        assert_eq!(schedule.heartbeat_interval, Duration::from_secs(15));
        assert!(schedule.may_help_peers);
        assert!(!schedule.defer_bulk_transfers);
        assert!(schedule.reasons.contains(&NodePolicyReason::MainsPower));
    }

    #[test]
    fn battery_levels_map_to_modes() {
        assert_eq!(schedule_for(&context(Some(90))).mode, NodeMode::Full);
        assert_eq!(schedule_for(&context(Some(40))).mode, NodeMode::Balanced);
        assert_eq!(schedule_for(&context(Some(25))).mode, NodeMode::Saver);
        // Low battery (not saver mode) still helps signalling.
        assert!(schedule_for(&context(Some(25))).may_help_signalling);
        assert!(!schedule_for(&context(Some(25))).may_help_peers);
        assert_eq!(schedule_for(&context(Some(10))).mode, NodeMode::Critical);
        // Critical still announces within the TTL invariant.
        let critical = schedule_for(&context(Some(5)));
        assert_eq!(critical.announce_interval, MAX_ANNOUNCE_INTERVAL);
        assert_eq!(critical.max_concurrent_dials, 1);
        assert!(!critical.may_help_peers);
        assert!(!critical.may_help_signalling);
        assert!(critical.defer_bulk_transfers);
    }

    #[test]
    fn charging_recovers_but_saver_still_means_saver() {
        let mut ctx = context(Some(10));
        ctx.charging = true;
        assert_eq!(schedule_for(&ctx).mode, NodeMode::Balanced);
        ctx.battery_percent = Some(85);
        assert_eq!(schedule_for(&ctx).mode, NodeMode::Full);
        // Battery-saver caps even a charging, full battery.
        ctx.power_saver = true;
        let schedule = schedule_for(&ctx);
        assert_eq!(schedule.mode, NodeMode::Saver);
        assert!(!schedule.may_help_peers);
        // Explicit battery-saver stops even signalling help.
        assert!(!schedule.may_help_signalling);
        assert!(schedule.reasons.contains(&NodePolicyReason::PowerSaver));
    }

    #[test]
    fn metered_downgrades_and_defers_bulk() {
        let mut ctx = context(Some(95));
        ctx.metered = true;
        ctx.network = NodeNetwork::Cellular;
        let schedule = schedule_for(&ctx);
        assert_eq!(schedule.mode, NodeMode::Balanced);
        assert!(schedule.defer_bulk_transfers);
        assert!(!schedule.may_help_peers);
        // Metered still volunteers for capped signalling
        // relay: mobile data is where CGNAT needs it most.
        assert!(schedule.may_help_signalling);
        assert!(schedule.max_concurrent_dials <= 2);
        // Background metered heartbeat is stretched.
        assert_eq!(schedule.heartbeat_interval, Duration::from_secs(120));
        assert!(schedule.reasons.contains(&NodePolicyReason::MeteredNetwork));
    }

    #[test]
    fn urgency_shortens_heartbeat_only() {
        let mut ctx = context(Some(8)); // critical battery
        ctx.pending_outbound = true;
        let schedule = schedule_for(&ctx);
        assert_eq!(schedule.mode, NodeMode::Critical);
        assert_eq!(schedule.heartbeat_interval, Duration::from_secs(15));
        // Urgency does not re-enable generosity.
        assert!(!schedule.may_help_peers);
        assert!(schedule.defer_bulk_transfers);
        assert_eq!(schedule.announce_interval, MAX_ANNOUNCE_INTERVAL);

        ctx.pending_outbound = false;
        ctx.active_call = true;
        assert_eq!(
            schedule_for(&ctx).heartbeat_interval,
            Duration::from_secs(15)
        );
        ctx.active_call = false;
        ctx.foreground = true;
        // Foreground on critical: fresher, but not full rate.
        assert_eq!(
            schedule_for(&ctx).heartbeat_interval,
            Duration::from_secs(60)
        );
    }

    #[test]
    fn candidate_refresh_adapts_to_battery_and_urgency() {
        // Unconstrained: the fast 30 s round, unchanged.
        assert_eq!(
            schedule_for(&context(None)).candidate_refresh_interval,
            Duration::from_secs(30)
        );
        // Background saver/critical: minutes, not 30 s rounds
        // of three DHT lookups per contact.
        assert_eq!(
            schedule_for(&context(Some(25))).candidate_refresh_interval,
            Duration::from_mins(5)
        );
        assert_eq!(
            schedule_for(&context(Some(10))).candidate_refresh_interval,
            Duration::from_mins(10)
        );
        // Metered background stretches further.
        let mut ctx = context(Some(25));
        ctx.metered = true;
        ctx.network = NodeNetwork::Cellular;
        assert_eq!(
            schedule_for(&ctx).candidate_refresh_interval,
            Duration::from_mins(10)
        );
        // Foreground saver: fresher, not full rate.
        ctx.metered = false;
        ctx.network = NodeNetwork::Wifi;
        ctx.foreground = true;
        assert_eq!(
            schedule_for(&ctx).candidate_refresh_interval,
            Duration::from_secs(60)
        );
        // Pending mail / a call resolve candidates fast even
        // on a critical battery: that lookup is the delivery.
        let mut ctx = context(Some(8));
        ctx.pending_outbound = true;
        assert_eq!(
            schedule_for(&ctx).candidate_refresh_interval,
            Duration::from_secs(30)
        );
        ctx.pending_outbound = false;
        ctx.active_call = true;
        assert_eq!(
            schedule_for(&ctx).candidate_refresh_interval,
            Duration::from_secs(30)
        );
    }

    #[test]
    fn bulk_deferral_only_for_large_transfers_under_constraint() {
        let saver = schedule_for(&context(Some(25)));
        assert!(saver.defer_bulk_transfers);
        // Small traffic is never deferred, even in Saver.
        assert!(!saver.should_defer_bulk(0));
        assert!(!saver.should_defer_bulk(BULK_TRANSFER_THRESHOLD_BYTES - 1));
        assert!(saver.should_defer_bulk(BULK_TRANSFER_THRESHOLD_BYTES));
        assert!(saver.should_defer_bulk(100 * 1024 * 1024));
        // Unconstrained schedules defer nothing, however large.
        let full = schedule_for(&context(Some(95)));
        assert!(!full.should_defer_bulk(100 * 1024 * 1024));
        // Metered defers bulk even at a full battery.
        let mut ctx = context(Some(95));
        ctx.metered = true;
        assert!(schedule_for(&ctx).should_defer_bulk(BULK_TRANSFER_THRESHOLD_BYTES));
    }

    #[test]
    fn offline_pauses_and_never_helps() {
        let mut ctx = context(Some(90));
        ctx.network = NodeNetwork::Offline;
        ctx.active_call = true;
        let schedule = schedule_for(&ctx);
        assert_eq!(schedule.mode, NodeMode::Offline);
        assert_eq!(schedule.max_concurrent_dials, 0);
        assert!(!schedule.may_help_peers);
        assert!(!schedule.may_help_signalling);
        assert!(schedule.reasons.contains(&NodePolicyReason::Offline));
    }

    #[test]
    fn announce_invariant_holds_across_the_grid() {
        for level in [None, Some(0), Some(15), Some(30), Some(50), Some(100)] {
            for charging in [false, true] {
                for power_saver in [false, true] {
                    for metered in [false, true] {
                        for network in [
                            NodeNetwork::Wifi,
                            NodeNetwork::Cellular,
                            NodeNetwork::Offline,
                        ] {
                            let ctx = NodePowerContext {
                                battery_percent: level,
                                charging,
                                power_saver,
                                metered,
                                network,
                                foreground: true,
                                active_call: true,
                                pending_outbound: true,
                            };
                            let schedule = schedule_for(&ctx);
                            assert!(
                                schedule.announce_interval <= MAX_ANNOUNCE_INTERVAL,
                                "announce invariant broken for {ctx:?}"
                            );
                            if metered || power_saver {
                                assert!(!schedule.may_help_peers, "{ctx:?}");
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn heartbeat_ceiling_fits_presence_fresh_window() {
        // The receiver keeps a peer fresh for two announced
        // beats + 30 s, capped at PRESENCE_MAX_FRESH_MILLIS.
        // If any battery mode ever beats slower than that cap
        // allows, one lost beat flaps the peer to last-seen
        // between beats — pin the two policies together.
        let cap_millis = aether_messaging::presence::PRESENCE_MAX_FRESH_MILLIS;
        for level in [None, Some(0), Some(15), Some(30), Some(50), Some(100)] {
            for charging in [false, true] {
                for power_saver in [false, true] {
                    for metered in [false, true] {
                        for network in [
                            NodeNetwork::Wifi,
                            NodeNetwork::Cellular,
                            NodeNetwork::Offline,
                        ] {
                            for foreground in [false, true] {
                                let ctx = NodePowerContext {
                                    battery_percent: level,
                                    charging,
                                    power_saver,
                                    metered,
                                    network,
                                    foreground,
                                    ..NodePowerContext::default()
                                };
                                let heartbeat = schedule_for(&ctx).heartbeat_interval;
                                let heartbeat_millis =
                                    u64::try_from(heartbeat.as_millis()).unwrap_or(u64::MAX);
                                assert!(
                                    heartbeat_millis * 2 + 30_000 <= cap_millis,
                                    "heartbeat {heartbeat:?} outruns presence window for {ctx:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
        // The slowest real cadence is critical + metered
        // background, and it is exactly the sized-for case.
        let mut ctx = context(Some(8));
        ctx.metered = true;
        ctx.network = NodeNetwork::Cellular;
        assert_eq!(
            schedule_for(&ctx).heartbeat_interval,
            Duration::from_mins(10)
        );
    }

    #[test]
    fn misordered_thresholds_are_normalised() {
        let policy = BatteryNodePolicy {
            critical_percent: 60,
            low_percent: 20,
            medium_percent: 10,
        };
        // Normalised to critical=low=medium=60: 90% is Full,
        // 50% is Critical, nothing panics or inverts.
        assert_eq!(policy.schedule(&context(Some(90))).mode, NodeMode::Full);
        assert_eq!(policy.schedule(&context(Some(50))).mode, NodeMode::Critical);
    }

    #[test]
    fn jitter_is_bounded_and_deterministic() {
        let base = Duration::from_mins(15);
        for seed in 0..64_u64 {
            let jittered = jittered_interval(base, seed);
            assert!(jittered >= Duration::from_secs(810));
            assert!(jittered <= Duration::from_secs(990));
            assert_eq!(jittered, jittered_interval(base, seed));
        }
        // Different seeds actually spread.
        let spread: std::collections::HashSet<Duration> =
            (0..64_u64).map(|s| jittered_interval(base, s)).collect();
        assert!(spread.len() > 32);
    }

    #[test]
    fn due_checks_handle_never_and_clock_rewind() {
        let interval = Duration::from_secs(60);
        assert!(is_due(None, 0, interval));
        assert!(!is_due(Some(10_000), 40_000, interval));
        assert!(is_due(Some(10_000), 70_000, interval));
        assert!(is_due(Some(70_000), 10_000, interval));
    }

    #[test]
    fn status_line_is_honest_and_only_when_constrained() {
        assert!(schedule_for(&context(None)).status_line(false).is_none());
        let mut ctx = context(Some(10));
        ctx.power_saver = true;
        let line = schedule_for(&ctx).status_line(false).unwrap();
        assert!(line.contains("save battery"), "{line}");
        assert!(line.contains("No background service"), "{line}");
        assert!(
            schedule_for(&ctx)
                .status_line(true)
                .unwrap()
                .contains("ব্যাটারি")
        );
    }
}
