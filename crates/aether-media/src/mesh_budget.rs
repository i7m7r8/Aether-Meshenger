//! Mesh fan-out uplink budget: adaptive group video.
//!
//! A group call encodes once and copies packets to every leg,
//! so the real uplink cost is `encode_bitrate × (n-1)`, not
//! the encode bitrate. A per-leg adaptive controller that
//! each believes it owns the whole uplink oversubscribes by
//! exactly the fan-out factor — the classic reason mesh group
//! video collapses when the third person joins.
//!
//! This module is the missing accountant. Given one measured
//! total-uplink estimate and the live legs, it decides:
//!
//! - audio is reserved for **every stream copy** first
//!   (voice never starves because video multiplied). On a
//!   relay-tree leg one leg carries many participants'
//!   streams, so each leg declares how many stream copies
//!   it uploads ([`LegDemand::stream_copies`]); dividing
//!   by leg count alone would oversubscribe an internal
//!   relay by the joined-source count;
//! - the remaining budget is divided by the copy count to get
//!   a per-copy encode budget, mapped onto the shared
//!   [`QUALITY_LADDER`] as a rung cap the 1:1 controller must
//!   respect via `user_max_bitrate_bps`;
//! - a weak leg (lossy / high-RTT) does **not** drag the
//!   encode rung down for everyone: it gets a frame-drop
//!   fraction for its own copy instead (skip non-keyframes),
//!   because encode-once means one rung serves all legs;
//! - when even 180p × copies does not fit, the honest answer
//!   is audio-only encode, stated as such — never a rung the
//!   uplink cannot carry.
//!
//! [`MeshBudgetController`] adds the time dimension: smoothed
//! uplink (falls believed fast, rises slow), downgrades
//! immediate (a join multiplies cost instantly), upgrades
//! only after stability + dwell so the rung does not flap as
//! people join/leave or the estimate wobbles.
//!
//! Deterministic integer arithmetic, caller-supplied
//! timestamps, no I/O — unit-testable off-device, same rules
//! as [`crate::adaptive`].

use serde::{Deserialize, Serialize};

use crate::adaptive::{AUDIO_ONLY_RUNG, MIN_AUDIO_BITRATE_BPS, QUALITY_LADDER};

/// Fraction of the measured uplink actually budgeted
/// (permille). The rest is headroom for bursts, RTCP, ICE
/// consent, signalling and the estimate being wrong.
pub const MESH_HEADROOM_PERMILLE: u64 = 850;
/// Per-leg audio reserve: Opus voice plus RTP/UDP/IP overhead
/// and RTCP. Reserved for every connected leg before video
/// sees a single bit.
pub const LEG_AUDIO_RESERVE_BPS: u64 = 48_000;
/// Uplink assumed before any measurement exists. Conservative:
/// a 4-way call starts at 360p-per-copy and climbs on
/// evidence, instead of starting at 720p×3 into an unmeasured
/// phone uplink.
pub const UNKNOWN_UPLINK_BPS: u64 = 2_400_000;
/// Loss (permille) at/above which a leg is "weak" and gets
/// frame-dropping on its copy rather than dragging the rung.
pub const WEAK_LEG_LOSS_PERMILLE: u16 = 100;
/// RTT (ms) at/above which a leg is weak.
pub const WEAK_LEG_RTT_MS: u32 = 400;

/// One mesh leg's demand/health as the app knows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegDemand {
    /// Peer id of the leg.
    pub peer_id: String,
    /// Media is flowing on this leg. Invited/connecting legs
    /// still reserve audio (they are about to cost) but a
    /// failed/left leg must not be passed at all.
    pub connected: bool,
    /// This leg receives our video (camera on, video call).
    pub wants_video: bool,
    /// Stream copies uploaded on this leg: 1 for a mesh
    /// leg carrying only our own stream; on a relay-tree
    /// leg, every joined source we send that neighbour
    /// (our own plus forwarded streams). The uplink is
    /// divided by the sum over legs, audio reserved per
    /// copy. Values below 1 are treated as 1 (a live leg
    /// always carries at least our own stream).
    #[serde(default = "default_stream_copies")]
    pub stream_copies: usize,
    /// Measured packet loss on this leg, permille, if known.
    pub packet_loss_permille: Option<u16>,
    /// Measured round-trip time on this leg, ms, if known.
    pub round_trip_ms: Option<u32>,
}

/// Measured health of one mesh leg, as fed by the app's
/// per-leg `getStats` poll. `None` fields are unknown, never
/// invented zeroes: a leg with no measurement is not weak.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegHealth {
    /// Measured packet loss on this leg, permille, if known.
    pub packet_loss_permille: Option<u16>,
    /// Measured round-trip time on this leg, ms, if known.
    pub round_trip_ms: Option<u32>,
}

/// Serde default for [`LegDemand::stream_copies`] in
/// payloads written before the field existed.
const fn default_stream_copies() -> usize {
    1
}

impl LegDemand {
    /// Stamp measured health onto this demand.
    pub fn apply_health(&mut self, health: LegHealth) {
        self.packet_loss_permille = health.packet_loss_permille;
        self.round_trip_ms = health.round_trip_ms;
    }

    /// A healthy connected video leg with no measurements yet.
    #[must_use]
    pub fn healthy(peer_id: &str) -> Self {
        Self {
            peer_id: peer_id.to_string(),
            connected: true,
            wants_video: true,
            stream_copies: 1,
            packet_loss_permille: None,
            round_trip_ms: None,
        }
    }

    /// Whether this leg is weak enough to frame-drop its copy.
    #[must_use]
    pub fn is_weak(&self) -> bool {
        self.packet_loss_permille
            .is_some_and(|loss| loss >= WEAK_LEG_LOSS_PERMILLE)
            || self.round_trip_ms.is_some_and(|rtt| rtt >= WEAK_LEG_RTT_MS)
    }

    /// Fraction of this leg's video frames to drop, permille
    /// (0 = send everything). Scales with loss so a 10%-loss
    /// leg sheds a quarter of its frames and a 30%-loss leg
    /// sheds most non-keyframes, protecting its audio and
    /// everyone else's rung. Keyframes are never dropped by
    /// this policy — the caller drops only delta frames, and
    /// caps the effective rate below 1000 by construction.
    #[must_use]
    pub fn frame_drop_permille(&self) -> u16 {
        if !self.is_weak() {
            return 0;
        }
        let loss = u32::from(self.packet_loss_permille.unwrap_or(0).min(1000));
        let by_loss: u16 = match loss {
            0..=99 => 250, // weak by RTT alone: gentle shed
            100..=199 => 400,
            200..=299 => 600,
            _ => 800,
        };
        by_loss.min(800)
    }
}

/// How the fan-out fits the uplink right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MeshBudgetMode {
    /// No legs: nothing to send.
    Idle,
    /// Video rung fits with headroom to spare.
    Full,
    /// Video fits only at a reduced rung because of fan-out:
    /// the same uplink would carry a higher rung 1:1. This is
    /// the honest mesh tax, and the UI should say so.
    FanoutReduced,
    /// Even the lowest video rung × copies does not fit:
    /// encode audio-only rather than melting the uplink.
    AudioOnly,
    /// Audio reserves alone exceed the uplink: the call is
    /// failing, not adapting. Surfaced, never hidden.
    OverBudget,
}

/// One allocation decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshBudget {
    /// Live legs the budget was divided over.
    pub copies: usize,
    /// Total stream copies across those legs (the divisor
    /// the uplink was actually split by; equals `copies`
    /// for plain mesh, larger for a relay-tree internal
    /// node forwarding other participants' streams).
    #[serde(default)]
    pub stream_copies: usize,
    /// Total uplink the decision was made against (measured
    /// or [`UNKNOWN_UPLINK_BPS`]).
    pub uplink_bps: u64,
    /// Whether `uplink_bps` was measured (`false` = assumed).
    pub uplink_measured: bool,
    /// Audio reserved across all legs.
    pub audio_reserve_bps: u64,
    /// Per-copy total budget (audio + video) to hand the
    /// encode controller as `user_max_bitrate_bps`.
    pub per_copy_budget_bps: u64,
    /// Per-copy video budget after that leg's audio reserve.
    pub per_copy_video_bps: u64,
    /// Highest [`QUALITY_LADDER`] rung the fan-out can carry.
    pub rung_cap: usize,
    /// Predicted total uplink at the capped rung:
    /// `(rung video + audio reserve) × copies`. Never above
    /// the headroomed uplink except in
    /// [`MeshBudgetMode::OverBudget`].
    pub predicted_uplink_bps: u64,
    /// How it fits.
    pub mode: MeshBudgetMode,
    /// Weak legs and the frame-drop fraction for their copy,
    /// `(peer_id, drop_permille)`, sorted by peer id.
    pub weak_legs: Vec<(String, u16)>,
}

impl MeshBudget {
    /// Status line for the call screen. Honest about the mesh
    /// tax and about unmeasured uplinks; never "unlimited".
    #[must_use]
    pub fn status_line(&self) -> String {
        // `rung_cap` is a public/deserialisable field: an
        // out-of-range value must not panic the call screen.
        let rung = QUALITY_LADDER
            .get(self.rung_cap)
            .map_or("audio only", |rung| rung.label);
        match self.mode {
            MeshBudgetMode::Idle => String::new(),
            MeshBudgetMode::Full => format!(
                "Sending {rung} to {} {}",
                self.copies,
                if self.copies == 1 { "person" } else { "people" }
            ),
            MeshBudgetMode::FanoutReduced => format!(
                "Sending {rung} to {} people — mesh upload is shared, so quality steps down as people join",
                self.copies
            ),
            MeshBudgetMode::AudioOnly => {
                "Upload cannot carry video to everyone — audio only".to_string()
            }
            MeshBudgetMode::OverBudget => {
                "Upload is too weak for this many people — audio may break up".to_string()
            }
        }
    }
}

/// Allocate one uplink across the live legs. Pure: same
/// inputs, same decision. `uplink_bps: None` = unmeasured,
/// budgeted at [`UNKNOWN_UPLINK_BPS`] and flagged as such.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "single pure allocation decision; splitting would scatter the budget invariants"
)]
pub fn allocate_mesh_budget(uplink_bps: Option<u64>, legs: &[LegDemand]) -> MeshBudget {
    // Duplicate entries for one peer are one leg, however
    // the caller assembled the list: counting a peer twice
    // would halve the rung for a bookkeeping bug, and
    // listing it twice in `weak_legs` would double-shed
    // its copy. Merge deterministically, worst health wins.
    let mut by_peer: std::collections::BTreeMap<&str, LegDemand> =
        std::collections::BTreeMap::new();
    for leg in legs {
        match by_peer.get_mut(leg.peer_id.as_str()) {
            Some(existing) => {
                existing.connected |= leg.connected;
                existing.wants_video |= leg.wants_video;
                existing.stream_copies = existing.stream_copies.max(leg.stream_copies);
                existing.packet_loss_permille =
                    existing.packet_loss_permille.max(leg.packet_loss_permille);
                existing.round_trip_ms = existing.round_trip_ms.max(leg.round_trip_ms);
            }
            None => {
                by_peer.insert(leg.peer_id.as_str(), leg.clone());
            }
        }
    }
    let legs: Vec<LegDemand> = by_peer.into_values().collect();
    let legs = legs.as_slice();
    let copies = legs.len();
    // The divisor is stream copies, not legs: a relay leg
    // carrying 40 forwarded sources costs 40 copies of
    // audio reserve and rung bitrate on this uplink.
    let stream_copies = legs
        .iter()
        .fold(0_usize, |total, leg| {
            total.saturating_add(leg.stream_copies.max(1))
        })
        .max(copies);
    let (uplink, measured) = match uplink_bps {
        Some(bps) => (bps, true),
        None => (UNKNOWN_UPLINK_BPS, false),
    };
    // Frame-drop is a video policy; an audio-only leg has
    // no video copy to shed.
    let mut weak_legs: Vec<(String, u16)> = legs
        .iter()
        .filter(|leg| leg.wants_video && leg.is_weak())
        .map(|leg| (leg.peer_id.clone(), leg.frame_drop_permille()))
        .collect();
    weak_legs.sort();
    if copies == 0 {
        return MeshBudget {
            copies: 0,
            stream_copies: 0,
            uplink_bps: uplink,
            uplink_measured: measured,
            audio_reserve_bps: 0,
            per_copy_budget_bps: 0,
            per_copy_video_bps: 0,
            rung_cap: AUDIO_ONLY_RUNG,
            predicted_uplink_bps: 0,
            mode: MeshBudgetMode::Idle,
            weak_legs,
        };
    }
    let copies_u64 = u64::try_from(stream_copies).unwrap_or(u64::MAX);
    let audio_reserve = LEG_AUDIO_RESERVE_BPS.saturating_mul(copies_u64);
    let usable = u64::try_from(u128::from(uplink) * u128::from(MESH_HEADROOM_PERMILLE) / 1000)
        .unwrap_or(u64::MAX);
    if audio_reserve > usable {
        // Even voice does not fit. Per-copy budget is what
        // there is; rung is audio-only; mode says failing.
        let per_copy = usable / copies_u64;
        return MeshBudget {
            copies,
            stream_copies,
            uplink_bps: uplink,
            uplink_measured: measured,
            audio_reserve_bps: audio_reserve,
            per_copy_budget_bps: per_copy,
            per_copy_video_bps: 0,
            rung_cap: AUDIO_ONLY_RUNG,
            predicted_uplink_bps: audio_reserve,
            mode: MeshBudgetMode::OverBudget,
            weak_legs,
        };
    }
    let video_total = usable - audio_reserve;
    let any_video = legs.iter().any(|leg| leg.wants_video);
    let per_copy_video = if any_video {
        video_total / copies_u64
    } else {
        0
    };
    // Highest rung whose video fits the per-copy video budget.
    let mut rung_cap = AUDIO_ONLY_RUNG;
    if any_video {
        for (index, rung) in QUALITY_LADDER.iter().enumerate().skip(1) {
            if rung.video_bitrate_bps <= per_copy_video {
                rung_cap = index;
            }
        }
    }
    let mode = if !any_video || rung_cap == AUDIO_ONLY_RUNG {
        MeshBudgetMode::AudioOnly
    } else {
        // Would the same usable uplink carry a higher rung
        // for a single copy? Then fan-out is the binding
        // constraint and the UI should name it.
        let single_copy_video = usable.saturating_sub(LEG_AUDIO_RESERVE_BPS);
        let mut single_rung = AUDIO_ONLY_RUNG;
        for (index, rung) in QUALITY_LADDER.iter().enumerate().skip(1) {
            if rung.video_bitrate_bps <= single_copy_video {
                single_rung = index;
            }
        }
        if single_rung > rung_cap {
            MeshBudgetMode::FanoutReduced
        } else {
            MeshBudgetMode::Full
        }
    };
    let predicted = (QUALITY_LADDER[rung_cap].video_bitrate_bps + LEG_AUDIO_RESERVE_BPS)
        .saturating_mul(copies_u64);
    MeshBudget {
        copies,
        stream_copies,
        uplink_bps: uplink,
        uplink_measured: measured,
        audio_reserve_bps: audio_reserve,
        per_copy_budget_bps: LEG_AUDIO_RESERVE_BPS + per_copy_video,
        per_copy_video_bps: per_copy_video,
        rung_cap,
        predicted_uplink_bps: predicted,
        mode,
        weak_legs,
    }
}

/// Stateful controller over [`allocate_mesh_budget`]:
/// smoothed uplink + rung hysteresis. Feed it the measured
/// uplink (or `None`) and the live legs whenever either
/// changes (join/leave, stats tick); apply `rung_cap` /
/// `per_copy_budget_bps` to the encode controller and
/// `weak_legs` frame-drop to the fan-out.
#[derive(Clone, Debug)]
pub struct MeshBudgetController {
    smoothed_uplink_bps: Option<u64>,
    current_rung_cap: Option<usize>,
    stable_upgrade_samples: u32,
    last_change_ms: Option<u64>,
    /// Consecutive better samples before the rung cap rises.
    pub upgrade_stable_samples: u32,
    /// Minimum ms between rung-cap rises.
    pub min_dwell_ms: u64,
}

impl Default for MeshBudgetController {
    fn default() -> Self {
        Self::new()
    }
}

impl MeshBudgetController {
    /// Fresh controller: first update decides immediately.
    #[must_use]
    pub fn new() -> Self {
        Self {
            smoothed_uplink_bps: None,
            current_rung_cap: None,
            stable_upgrade_samples: 0,
            last_change_ms: None,
            upgrade_stable_samples: 3,
            min_dwell_ms: 5_000,
        }
    }

    /// Forget everything (call ended / network changed: the
    /// old uplink estimate says nothing about the new path).
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// One tick. Downgrades (including join-multiplied cost)
    /// apply at once; upgrades need stability + dwell. The
    /// returned budget's `rung_cap` is the held cap, and
    /// `per_copy_budget_bps` is trimmed to that rung so the
    /// encode controller cannot spend past it between ticks.
    pub fn update(
        &mut self,
        measured_uplink_bps: Option<u64>,
        legs: &[LegDemand],
        now_ms: u64,
    ) -> MeshBudget {
        // Asymmetric smoothing, same doctrine as adaptive:
        // collapse believed at once, rises slowly. A
        // reported 0 is the transport saying "unknown"
        // (`availableOutgoingBitrate` is 0/absent without
        // congestion feedback), not a measured collapse:
        // believing it would pin the call audio-only and
        // then take a rung per dwell period to recover.
        if let Some(measured) = measured_uplink_bps.filter(|bps| *bps > 0) {
            self.smoothed_uplink_bps = Some(match self.smoothed_uplink_bps {
                None => measured,
                Some(previous) if measured <= previous / 2 => measured,
                Some(previous) if measured < previous => {
                    u64::try_from((u128::from(previous) + 3 * u128::from(measured)) / 4)
                        .unwrap_or(measured)
                }
                Some(previous) => {
                    u64::try_from((3 * u128::from(previous) + u128::from(measured)) / 4)
                        .unwrap_or(measured)
                }
            });
        }
        let mut budget = allocate_mesh_budget(self.smoothed_uplink_bps, legs);
        if legs.is_empty() {
            // Transient empty demand (tree repair moved
            // every leg, last peer briefly gone) must not
            // reset the held rung to audio-only: recovery
            // is one rung per dwell period, so a one-tick
            // gap would cost ~30 s of degraded video.
            // Call end / network change use `reset`.
            return budget;
        }
        let target = budget.rung_cap;
        let held = match self.current_rung_cap {
            None => {
                self.current_rung_cap = Some(target);
                self.last_change_ms = Some(now_ms);
                target
            }
            Some(current) if target < current => {
                // Downgrade now — a join just multiplied the
                // cost, or the uplink collapsed.
                self.current_rung_cap = Some(target);
                self.stable_upgrade_samples = 0;
                self.last_change_ms = Some(now_ms);
                target
            }
            Some(current) if target > current => {
                self.stable_upgrade_samples = self.stable_upgrade_samples.saturating_add(1);
                let dwell_ok = self
                    .last_change_ms
                    .is_none_or(|last| now_ms < last || now_ms - last >= self.min_dwell_ms);
                if self.stable_upgrade_samples >= self.upgrade_stable_samples.max(1) && dwell_ok {
                    // One rung at a time.
                    let next = current + 1;
                    self.current_rung_cap = Some(next);
                    self.stable_upgrade_samples = 0;
                    self.last_change_ms = Some(now_ms);
                    next
                } else {
                    current
                }
            }
            Some(current) => {
                self.stable_upgrade_samples = 0;
                current
            }
        };
        if held < budget.rung_cap {
            budget.rung_cap = held;
            // Trim per-copy spend to the held rung (+ audio
            // reserve, + a little probing room below the next
            // rung so throughput measurement can still climb).
            let rung_video = QUALITY_LADDER[held].video_bitrate_bps;
            let probe_cap = QUALITY_LADDER
                .get(held + 1)
                .map_or(rung_video, |next| next.video_bitrate_bps);
            budget.per_copy_video_bps = budget.per_copy_video_bps.min(probe_cap);
            budget.per_copy_budget_bps = LEG_AUDIO_RESERVE_BPS + budget.per_copy_video_bps;
            let copies_u64 = u64::try_from(budget.stream_copies).unwrap_or(0);
            budget.predicted_uplink_bps =
                (rung_video + LEG_AUDIO_RESERVE_BPS).saturating_mul(copies_u64);
            if held == AUDIO_ONLY_RUNG && budget.mode != MeshBudgetMode::OverBudget {
                budget.mode = MeshBudgetMode::AudioOnly;
            }
        }
        // Audio floor sanity: per-copy budget never below the
        // minimum intelligible audio rate while legs exist.
        if budget.copies > 0 {
            budget.per_copy_budget_bps = budget.per_copy_budget_bps.max(MIN_AUDIO_BITRATE_BPS);
        }
        budget
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legs(n: usize) -> Vec<LegDemand> {
        (0..n)
            .map(|i| LegDemand::healthy(&format!("peer{i}")))
            .collect()
    }

    #[test]
    fn fanout_divides_the_uplink() {
        // 8 Mbps uplink: 1 copy carries 720p+, 3 copies share.
        let one = allocate_mesh_budget(Some(8_000_000), &legs(1));
        assert!(one.rung_cap >= 4, "1 copy: {}", one.rung_cap);
        let three = allocate_mesh_budget(Some(8_000_000), &legs(3));
        assert!(three.rung_cap < one.rung_cap);
        assert_eq!(three.mode, MeshBudgetMode::FanoutReduced);
        // Predicted spend never exceeds headroomed uplink.
        assert!(three.predicted_uplink_bps <= 8_000_000 * 850 / 1000);
        assert!(three.status_line().contains("mesh upload is shared"));
    }

    #[test]
    fn audio_reserved_for_every_leg_first() {
        // 500 kbps, 3 legs: audio reserve 144k, video gets
        // the rest divided — 180p per copy at best.
        let budget = allocate_mesh_budget(Some(500_000), &legs(3));
        assert_eq!(budget.audio_reserve_bps, 3 * LEG_AUDIO_RESERVE_BPS);
        assert!(budget.rung_cap <= 1);
        assert!(budget.per_copy_budget_bps >= MIN_AUDIO_BITRATE_BPS);
    }

    #[test]
    fn too_weak_is_audio_only_then_over_budget() {
        // 300 kbps / 3 copies: no video rung fits per copy.
        let budget = allocate_mesh_budget(Some(300_000), &legs(3));
        assert_eq!(budget.rung_cap, AUDIO_ONLY_RUNG);
        assert_eq!(budget.mode, MeshBudgetMode::AudioOnly);
        // 100 kbps cannot even reserve audio for 3 legs.
        let budget = allocate_mesh_budget(Some(100_000), &legs(3));
        assert_eq!(budget.mode, MeshBudgetMode::OverBudget);
        assert!(budget.status_line().contains("too weak"));
    }

    #[test]
    fn unmeasured_uplink_is_conservative_and_flagged() {
        let budget = allocate_mesh_budget(None, &legs(3));
        assert!(!budget.uplink_measured);
        assert_eq!(budget.uplink_bps, UNKNOWN_UPLINK_BPS);
        // 2.4 Mbps assumed / 3 copies: 360p, never 720p.
        assert_eq!(budget.rung_cap, 2);
    }

    #[test]
    fn weak_leg_frame_drops_instead_of_dragging_rung() {
        let mut demand = legs(3);
        demand[1].packet_loss_permille = Some(250);
        demand[2].round_trip_ms = Some(600);
        let budget = allocate_mesh_budget(Some(20_000_000), &demand);
        // Rung is decided by budget alone, not the weak legs.
        let healthy = allocate_mesh_budget(Some(20_000_000), &legs(3));
        assert_eq!(budget.rung_cap, healthy.rung_cap);
        assert_eq!(budget.weak_legs.len(), 2);
        assert_eq!(budget.weak_legs[0], ("peer1".to_string(), 600));
        assert_eq!(budget.weak_legs[1], ("peer2".to_string(), 250));
    }

    #[test]
    fn idle_and_no_video_legs() {
        let budget = allocate_mesh_budget(Some(8_000_000), &[]);
        assert_eq!(budget.mode, MeshBudgetMode::Idle);
        assert_eq!(budget.status_line(), "");
        let mut audio_legs = legs(2);
        for leg in &mut audio_legs {
            leg.wants_video = false;
        }
        let budget = allocate_mesh_budget(Some(8_000_000), &audio_legs);
        assert_eq!(budget.rung_cap, AUDIO_ONLY_RUNG);
        assert_eq!(budget.per_copy_video_bps, 0);
    }

    #[test]
    fn join_downgrades_immediately_upgrade_waits() {
        let mut controller = MeshBudgetController::new();
        let first = controller.update(Some(8_000_000), &legs(1), 0);
        assert!(first.rung_cap >= 4);
        // Two people join: cost triples, cap drops at once.
        let joined = controller.update(Some(8_000_000), &legs(3), 100);
        assert!(joined.rung_cap < first.rung_cap);
        // They leave again: cap does not bounce straight back.
        let left = controller.update(Some(8_000_000), &legs(1), 200);
        assert_eq!(left.rung_cap, joined.rung_cap);
        // Stability + dwell, then one rung at a time.
        let _ = controller.update(Some(8_000_000), &legs(1), 6_000);
        let climbed = controller.update(Some(8_000_000), &legs(1), 7_000);
        assert_eq!(climbed.rung_cap, joined.rung_cap + 1);
    }

    #[test]
    fn status_line_tolerates_out_of_range_rung_cap() {
        let mut budget = allocate_mesh_budget(Some(8_000_000), &legs(1));
        budget.rung_cap = usize::MAX;
        assert_ne!(budget.status_line(), "");
    }

    #[test]
    fn relay_stream_copies_divide_not_just_legs() {
        // One relay leg carrying 10 forwarded sources costs
        // 10 copies: same decision as 10 mesh legs, not 1.
        let mut relay_leg = legs(1);
        relay_leg[0].stream_copies = 10;
        let relay = allocate_mesh_budget(Some(8_000_000), &relay_leg);
        let mesh = allocate_mesh_budget(Some(8_000_000), &legs(10));
        assert_eq!(relay.copies, 1);
        assert_eq!(relay.stream_copies, 10);
        assert_eq!(relay.rung_cap, mesh.rung_cap);
        assert_eq!(relay.audio_reserve_bps, mesh.audio_reserve_bps);
        assert_eq!(relay.predicted_uplink_bps, mesh.predicted_uplink_bps);
        // Duplicate leg entries merge instead of double
        // counting; worst health wins, listed once.
        let mut dup = legs(2);
        dup.push(dup[0].clone());
        dup[2].packet_loss_permille = Some(250);
        let budget = allocate_mesh_budget(Some(20_000_000), &dup);
        assert_eq!(budget.copies, 2);
        assert_eq!(budget.stream_copies, 2);
        assert_eq!(budget.weak_legs.len(), 1);
    }

    #[test]
    fn empty_tick_and_zero_uplink_do_not_reset_rung() {
        let mut controller = MeshBudgetController::new();
        let first = controller.update(Some(8_000_000), &legs(1), 0);
        assert!(first.rung_cap >= 4);
        // Repair gap: no legs for one tick.
        let idle = controller.update(Some(8_000_000), &[], 100);
        assert_eq!(idle.mode, MeshBudgetMode::Idle);
        // Reported 0 uplink is "unknown", not a collapse.
        let back = controller.update(Some(0), &legs(1), 200);
        assert_eq!(back.rung_cap, first.rung_cap);
    }

    #[test]
    fn uplink_collapse_believed_at_once() {
        let mut controller = MeshBudgetController::new();
        let _ = controller.update(Some(20_000_000), &legs(3), 0);
        let collapsed = controller.update(Some(600_000), &legs(3), 2_000);
        assert!(collapsed.rung_cap <= 1);
    }
}
