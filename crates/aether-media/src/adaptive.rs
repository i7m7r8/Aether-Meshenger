//! Adaptive call quality: a bitrate/resolution ladder driven by
//! `getStats`-like samples, the network kind, and the battery.
//!
//! This module is the decision layer only. It does not read
//! `WebRTC` stats itself and it does not touch the encoder: the
//! caller periodically builds a [`StatsSample`] from whatever
//! stats source it has (candidate-pair
//! `availableOutgoingBitrate`, remote-inbound `roundTripTime` /
//! jitter / `packetsLost`, outbound-rtp byte and packet
//! counters — see [`StatsSample::from_counters`]) plus a
//! [`CallContext`] describing the device, feeds both to an
//! [`AdaptiveController`], and applies the returned
//! [`AdaptationDecision`] to the encoder (rung dimensions, fps,
//! video and audio target bitrates).
//!
//! Policy, in one paragraph: audio is budgeted first and video
//! gets what is left, so a collapsing link degrades to
//! audio-only instead of to unintelligible audio. Downgrades
//! are immediate and may skip rungs; upgrades move one rung at
//! a time and only after several consecutive good samples and
//! a minimum dwell time, so quality does not flap on a noisy
//! link. A metered connection and a low battery cap the ladder
//! even when the link could carry more, because spending the
//! user's data allowance or last battery on 4K is not the
//! call's decision to make. When no bitrate estimate exists
//! the ceiling is a conservative 720p rather than an optimistic
//! guess: the controller can always climb once real samples
//! arrive.
//!
//! Everything here is deterministic integer arithmetic over
//! caller-supplied timestamps — no clock, no randomness, no
//! I/O — so the whole policy is unit-testable off-device.

use serde::{Deserialize, Serialize};

/// What kind of network the call is running over, as reported
/// by the platform. `Unknown` is honest: it applies no network
/// cap beyond the measured bitrate, but it also gets no
/// optimistic assumption when the bitrate is unmeasured.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkKind {
    /// Wired connection.
    Ethernet,
    /// Wi-Fi connection.
    Wifi,
    /// Mobile data connection.
    Cellular,
    /// The platform did not say.
    #[default]
    Unknown,
    /// No connection. The decision is audio-only; whether the
    /// call itself survives is the transport's problem, not
    /// this module's.
    Offline,
}

/// What the one video track is carrying. Screen share prefers
/// legible resolution over frame rate, so its fps is capped
/// lower than camera video at the same rung.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallContent {
    /// Camera video.
    #[default]
    Camera,
    /// Screen share.
    ScreenShare,
}

/// Battery state as reported by the platform. `level_percent`
/// is `None` when the platform reports no battery (a desktop
/// on mains power): that is treated as unconstrained, not as
/// empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatteryInput {
    /// Charge level, 0–100. Values above 100 are clamped.
    pub level_percent: Option<u8>,
    /// Whether the device is charging (or on mains power).
    pub charging: bool,
    /// Whether the OS battery-saver mode is on.
    pub power_saver: bool,
}

impl BatteryInput {
    /// A device with no battery constraint (desktop / mains).
    #[must_use]
    pub const fn mains() -> Self {
        Self {
            level_percent: None,
            charging: true,
            power_saver: false,
        }
    }
}

impl Default for BatteryInput {
    fn default() -> Self {
        Self::mains()
    }
}

/// The device-side facts a quality decision must respect.
/// Defaults describe an unconstrained camera call: unknown
/// network, unmetered, mains power, video on, up to 4K60.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallContext {
    /// Network the call is running over.
    pub network: NetworkKind,
    /// Whether the connection is metered (data-capped). Caps
    /// the ladder regardless of `network`: metered Wi-Fi (a
    /// phone hotspot) counts.
    pub metered: bool,
    /// Battery state.
    pub battery: BatteryInput,
    /// Camera or screen share.
    pub content: CallContent,
    /// Whether video is enabled at all (camera on / sharing).
    /// `false` forces the audio-only rung.
    pub video_enabled: bool,
    /// Widest frame the device/user allows, in pixels.
    pub max_width: u32,
    /// Tallest frame the device/user allows, in pixels.
    pub max_height: u32,
    /// Highest frame rate the device/user allows.
    pub max_fps: u32,
    /// User-set total bitrate ceiling in bits per second, if
    /// any (for example a "data saver" setting).
    pub user_max_bitrate_bps: Option<u64>,
}

impl Default for CallContext {
    fn default() -> Self {
        Self {
            network: NetworkKind::Unknown,
            metered: false,
            battery: BatteryInput::mains(),
            content: CallContent::Camera,
            video_enabled: true,
            max_width: 3840,
            max_height: 2160,
            max_fps: 60,
            user_max_bitrate_bps: None,
        }
    }
}

/// One `getStats`-like sample. Every measurement is optional:
/// stats sources differ, and a missing field must degrade the
/// decision gracefully instead of being invented. Timestamps
/// are caller-supplied milliseconds and are expected to be
/// monotonic within a call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsSample {
    /// When the sample was taken, in milliseconds (any
    /// monotonic epoch the caller chooses).
    pub taken_at_ms: u64,
    /// Estimated available outgoing bitrate in bits per
    /// second (candidate-pair `availableOutgoingBitrate`).
    pub available_outgoing_bps: Option<u64>,
    /// Round-trip time in milliseconds.
    pub round_trip_ms: Option<u32>,
    /// Jitter in milliseconds.
    pub jitter_ms: Option<u32>,
    /// Packet loss in permille (0–1000; 50 means 5%).
    /// Values above 1000 are clamped.
    pub packet_loss_permille: Option<u16>,
}

/// Cumulative counters, as `getStats` reports them, for
/// deriving a [`StatsSample`] from two snapshots.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterSnapshot {
    /// When the snapshot was taken, in milliseconds.
    pub taken_at_ms: u64,
    /// Cumulative bytes sent (outbound-rtp `bytesSent`).
    pub bytes_sent: u64,
    /// Cumulative packets sent (outbound-rtp `packetsSent`).
    pub packets_sent: u64,
    /// Cumulative packets reported lost by the peer
    /// (remote-inbound-rtp `packetsLost`).
    pub packets_lost: u64,
    /// Round-trip time in milliseconds, if reported.
    pub round_trip_ms: Option<u32>,
    /// Jitter in milliseconds, if reported.
    pub jitter_ms: Option<u32>,
    /// Estimated available outgoing bitrate in bits per
    /// second, if reported.
    pub available_outgoing_bps: Option<u64>,
}

impl StatsSample {
    /// Derive a sample from two cumulative counter snapshots.
    ///
    /// Packet loss is computed from the deltas. The measured
    /// send bitrate is deliberately *not* substituted for
    /// `available_outgoing_bps`: how fast we sent is not how
    /// fast the link could go, and treating it as capacity
    /// would pin the ladder wherever it already is. Counters
    /// that went backwards (a restarted transport) yield no
    /// loss figure rather than a wrapped-around one.
    #[must_use]
    pub fn from_counters(previous: &CounterSnapshot, current: &CounterSnapshot) -> Self {
        let loss = match (
            current.packets_sent.checked_sub(previous.packets_sent),
            current.packets_lost.checked_sub(previous.packets_lost),
        ) {
            (Some(sent), Some(lost)) => loss_permille(sent, lost),
            _ => None,
        };
        Self {
            taken_at_ms: current.taken_at_ms,
            available_outgoing_bps: current.available_outgoing_bps,
            round_trip_ms: current.round_trip_ms,
            jitter_ms: current.jitter_ms,
            packet_loss_permille: loss,
        }
    }
}

/// Packet-loss permille from sent/lost counts, or `None` when
/// nothing was sent (loss is then unknown, not zero).
#[must_use]
pub fn loss_permille(packets_sent: u64, packets_lost: u64) -> Option<u16> {
    if packets_sent == 0 {
        return None;
    }
    let permille = u128::from(packets_lost) * 1000 / u128::from(packets_sent);
    Some(u16::try_from(permille.min(1000)).unwrap_or(1000))
}

/// Estimate available outgoing bitrate from measured throughput
/// when the transport reports no congestion-control estimate.
/// slice7: GCC over TWCC is wired into every peer connection
/// and its estimate reaches the ladder as
/// `available_outgoing_bps`, so this is now only a fallback
/// for the first samples before TWCC feedback lands (or a
/// peer that negotiates no transport-cc).
///
/// Measured send rate is a *lower bound* on capacity, not
/// capacity itself. The old fallback claimed 175% of what
/// was sent on a clean link, which overshot badly once a
/// real estimator existed to contradict it; the probe is
/// demoted to 110% — enough to climb slowly while GCC
/// warms up, never enough to double-divide its budget.
/// As loss rises the factor drops below 100%, because loss
/// at the current rate is evidence the link is already
/// oversubscribed. `None` when the window is empty, counters
/// reset, or nothing was sent (no evidence, no estimate).
#[must_use]
pub fn estimate_available_bps(
    previous: &CounterSnapshot,
    current: &CounterSnapshot,
) -> Option<u64> {
    let window_ms = current.taken_at_ms.checked_sub(previous.taken_at_ms)?;
    if window_ms == 0 {
        return None;
    }
    let bytes = current.bytes_sent.checked_sub(previous.bytes_sent)?;
    if bytes == 0 {
        return None;
    }
    let sent_bps = u128::from(bytes) * 8 * 1000 / u128::from(window_ms);
    let loss = match (
        current.packets_sent.checked_sub(previous.packets_sent),
        current.packets_lost.checked_sub(previous.packets_lost),
    ) {
        (Some(sent), Some(lost)) => loss_permille(sent, lost).unwrap_or(0),
        _ => 0,
    };
    // Probe factor in permille of the measured rate.
    // slice7: demoted probe (was 1750/1250/1000/850/700).
    let factor: u128 = match loss {
        0..=20 => 1100,
        21..=50 => 1000,
        51..=100 => 900,
        101..=200 => 800,
        _ => 650,
    };
    u64::try_from(sent_bps * factor / 1000).ok()
}

impl StatsSample {
    /// [`StatsSample::from_counters`], plus the throughput
    /// estimate from [`estimate_available_bps`] when the
    /// transport reported no available-bitrate figure of its
    /// own. A reported figure always wins.
    #[must_use]
    pub fn from_counters_with_estimate(
        previous: &CounterSnapshot,
        current: &CounterSnapshot,
    ) -> Self {
        let mut sample = Self::from_counters(previous, current);
        if sample.available_outgoing_bps.is_none() {
            sample.available_outgoing_bps = estimate_available_bps(previous, current);
        }
        sample
    }
}

/// What the network-change detector decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkChangeAction {
    /// Nothing that needs an ICE restart (first sighting, a
    /// metered-flag flip, or a change inside the cooldown).
    None,
    /// The path the call is on is gone or different: restart
    /// ICE (new ufrag, re-gather candidates) and reset the
    /// quality controller's link estimate.
    IceRestart,
}

/// Detects network changes that invalidate a call's ICE path:
/// Wi-Fi↔cellular handover, offline→online, or a new local
/// address (DHCP/roam). A metered-flag flip alone does not
/// restart ICE — the path is the same, only the quality cap
/// changes. Restarts are rate-limited by a cooldown so a
/// flapping interface cannot restart-storm the call; a change
/// swallowed by the cooldown is remembered and fires when the
/// cooldown expires if the network still differs from the one
/// the call was last restarted onto.
#[derive(Clone, Debug)]
pub struct NetworkChangeDetector {
    kind: Option<NetworkKind>,
    local_addr: Option<String>,
    restart_cooldown_ms: u64,
    last_restart_ms: Option<u64>,
    pending: bool,
}

impl Default for NetworkChangeDetector {
    fn default() -> Self {
        Self::new(5_000)
    }
}

impl NetworkChangeDetector {
    /// A detector with the given minimum milliseconds between
    /// ICE restarts.
    #[must_use]
    pub fn new(restart_cooldown_ms: u64) -> Self {
        Self {
            kind: None,
            local_addr: None,
            restart_cooldown_ms,
            last_restart_ms: None,
            pending: false,
        }
    }

    /// Feed the platform's current network facts. `local_addr`
    /// is the device's current local IP/interface identity when
    /// known; `None` means unknown and never triggers by
    /// itself.
    pub fn observe(
        &mut self,
        kind: NetworkKind,
        local_addr: Option<&str>,
        now_ms: u64,
    ) -> NetworkChangeAction {
        // An address/interface identity is short; anything
        // longer is a caller bug and is treated as unknown
        // rather than retained and compared forever.
        let local_addr = local_addr.filter(|addr| addr.len() <= 255);
        let first = self.kind.is_none();
        let kind_changed = self.kind.is_some_and(|previous| previous != kind);
        let addr_changed = match (self.local_addr.as_deref(), local_addr) {
            (Some(previous), Some(current)) => previous != current,
            _ => false,
        };
        // Going offline is not itself a restart (there is
        // nothing to gather on); coming back is.
        let came_back = self.kind == Some(NetworkKind::Offline) && kind != NetworkKind::Offline;
        if !first && (came_back || addr_changed || (kind_changed && kind != NetworkKind::Offline)) {
            self.pending = true;
        }
        self.kind = Some(kind);
        if local_addr.is_some() {
            self.local_addr = local_addr.map(str::to_string);
        }
        if self.pending && kind != NetworkKind::Offline {
            let cooldown_ok = self
                .last_restart_ms
                .is_none_or(|last| now_ms < last || now_ms - last >= self.restart_cooldown_ms);
            if cooldown_ok {
                self.pending = false;
                self.last_restart_ms = Some(now_ms);
                return NetworkChangeAction::IceRestart;
            }
        }
        NetworkChangeAction::None
    }
}

/// One rung of the quality ladder. Rung 0 is audio-only
/// (zero dimensions, zero video bitrate).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityRung {
    /// Short label for status text ("720p", "audio-only", …).
    pub label: &'static str,
    /// Frame width in pixels (0 for audio-only).
    pub width: u32,
    /// Frame height in pixels (0 for audio-only).
    pub height: u32,
    /// Frames per second (0 for audio-only).
    pub fps: u32,
    /// Target video bitrate in bits per second.
    pub video_bitrate_bps: u64,
}

/// The quality ladder, lowest first. The top rungs match the
/// named tiers in `video_send` (720p 2.5 Mbps, 1080p 8 Mbps,
/// 4K 25 Mbps, 4K60 50 Mbps); the lower rungs exist so a weak
/// link degrades through legible video before giving up to
/// audio-only.
pub const QUALITY_LADDER: [QualityRung; 8] = [
    QualityRung {
        label: "audio-only",
        width: 0,
        height: 0,
        fps: 0,
        video_bitrate_bps: 0,
    },
    QualityRung {
        label: "180p",
        width: 320,
        height: 180,
        fps: 15,
        video_bitrate_bps: 150_000,
    },
    QualityRung {
        label: "360p",
        width: 640,
        height: 360,
        fps: 24,
        video_bitrate_bps: 400_000,
    },
    QualityRung {
        label: "480p",
        width: 854,
        height: 480,
        fps: 30,
        video_bitrate_bps: 800_000,
    },
    QualityRung {
        label: "720p",
        width: 1280,
        height: 720,
        fps: 30,
        video_bitrate_bps: 2_500_000,
    },
    QualityRung {
        label: "1080p",
        width: 1920,
        height: 1080,
        fps: 30,
        video_bitrate_bps: 8_000_000,
    },
    QualityRung {
        label: "4k",
        width: 3840,
        height: 2160,
        fps: 30,
        video_bitrate_bps: 25_000_000,
    },
    QualityRung {
        label: "4k60",
        width: 3840,
        height: 2160,
        fps: 60,
        video_bitrate_bps: 50_000_000,
    },
];

/// Index of the audio-only rung.
pub const AUDIO_ONLY_RUNG: usize = 0;
/// Lowest audio target bitrate (Opus voice stays intelligible
/// here; below this the call is failing, not adapting).
pub const MIN_AUDIO_BITRATE_BPS: u64 = 12_000;
/// Highest audio target bitrate (screen-share / music
/// content on a budget that clearly carries it; voice stays
/// at voice rates — this is adaptation, not a usage cap).
pub const MAX_AUDIO_BITRATE_BPS: u64 = 128_000;

/// Tunable policy constants. The defaults are the shipped
/// behaviour; a settings screen may override them, but the
/// invariants (audio first, downgrade fast, upgrade slowly,
/// metered and battery caps) are not configurable away.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptivePolicy {
    /// Total bitrate ceiling on a metered connection.
    pub metered_cap_bps: u64,
    /// Total bitrate ceiling on cellular, metered or not:
    /// even "unlimited" plans throttle, and 4K over mobile
    /// data is rarely what the user meant.
    pub cellular_cap_bps: u64,
    /// Consecutive good samples required before an upgrade.
    pub upgrade_stable_samples: u32,
    /// Minimum milliseconds between quality changes before
    /// an upgrade is allowed (downgrades ignore this).
    pub min_dwell_ms: u64,
    /// Bitrate ceiling assumed when no estimate exists yet.
    /// Conservative on purpose: start at 720p, climb on
    /// evidence.
    pub unknown_bitrate_ceiling_bps: u64,
}

impl Default for AdaptivePolicy {
    fn default() -> Self {
        Self {
            metered_cap_bps: 1_200_000,
            cellular_cap_bps: 12_000_000,
            upgrade_stable_samples: 3,
            min_dwell_ms: 5_000,
            unknown_bitrate_ceiling_bps: 3_000_000,
        }
    }
}

/// Why the decision landed where it did. For status text and
/// diagnostics: the call screen can say "720p — metered
/// connection" instead of silently looking worse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdaptationReason {
    /// First decision of the call; no hysteresis applied.
    Initial,
    /// Holding the current rung; it is what the link supports.
    Steady,
    /// Upgraded one rung after a stable run of good samples.
    Upgraded,
    /// The measured available bitrate is the binding limit.
    NetworkBudget,
    /// Loss, latency or jitter forced headroom below the raw
    /// bitrate estimate.
    PacketLossOrLatency,
    /// Loss or latency is severe; quality was cut hard to
    /// protect audio.
    SevereDegradation,
    /// The metered-connection cap is binding.
    MeteredCap,
    /// The cellular cap is binding.
    CellularCap,
    /// Low battery or battery-saver mode is binding.
    BatterySaver,
    /// A user/device limit (size, fps, bitrate) is binding.
    UserLimit,
    /// Video is disabled; audio-only by request.
    VideoDisabled,
    /// No network; audio-only until connectivity returns.
    Offline,
    /// A higher rung looks possible but the stability/dwell
    /// requirements for upgrading are not met yet.
    HeldForStability,
}

/// The highest rung the current sample and context allow,
/// before hysteresis. See [`quality_ceiling`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QualityCeiling {
    /// Index into [`QUALITY_LADDER`].
    pub rung_index: usize,
    /// Effective total budget (audio + video) in bits per
    /// second after headroom factors and caps.
    pub effective_budget_bps: u64,
    /// The binding constraint.
    pub reason: AdaptationReason,
}

/// A decision to apply to the encoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdaptationDecision {
    /// Index into [`QUALITY_LADDER`].
    pub rung_index: usize,
    /// The rung itself (dimensions and nominal bitrate).
    pub rung: QualityRung,
    /// Frame rate to encode at (rung fps, possibly capped by
    /// the context or by screen-share policy).
    pub fps: u32,
    /// Video target bitrate: the rung bitrate, trimmed to the
    /// budget left after audio when the budget is tighter.
    pub target_video_bitrate_bps: u64,
    /// Audio target bitrate, budgeted before video.
    pub target_audio_bitrate_bps: u64,
    /// Effective total budget the decision was made against.
    pub effective_budget_bps: u64,
    /// Whether the rung changed with this decision. The caller
    /// reconfigures the encoder only when this is true (or on
    /// the first decision).
    pub changed: bool,
    /// Why this rung.
    pub reason: AdaptationReason,
}

/// Headroom factor (permille of the raw estimate to actually
/// budget) from loss, latency and jitter. A clean link still
/// keeps 10% spare for bursts and audio; a lossy or laggy one
/// is budgeted far below its headline estimate, because the
/// estimate is exactly what loss is busy invalidating.
fn headroom_permille(sample: &StatsSample) -> u64 {
    let mut factor: u64 = 900;
    if let Some(loss) = sample.packet_loss_permille {
        let loss = u64::from(loss.min(1000));
        factor = factor.min(match loss {
            0..=20 => 900,
            21..=50 => 800,
            51..=100 => 650,
            101..=200 => 500,
            _ => 350,
        });
    }
    if let Some(rtt) = sample.round_trip_ms {
        factor = factor.min(match rtt {
            0..=150 => 900,
            151..=250 => 800,
            251..=400 => 650,
            _ => 500,
        });
    }
    if let Some(jitter) = sample.jitter_ms {
        factor = factor.min(match jitter {
            0..=30 => 900,
            31..=50 => 800,
            _ => 650,
        });
    }
    factor
}

/// Whether the sample is bad enough to cut quality hard
/// regardless of the bitrate estimate: at 20% loss or 800 ms
/// round-trip, video is stealing packets from audio.
fn severe_rung_cap(sample: &StatsSample) -> Option<usize> {
    let loss = sample.packet_loss_permille.map(|l| l.min(1000));
    if loss.is_some_and(|l| l >= 400) {
        return Some(AUDIO_ONLY_RUNG);
    }
    if loss.is_some_and(|l| l >= 200) || sample.round_trip_ms.is_some_and(|rtt| rtt >= 800) {
        return Some(1); // 180p: keep a face, protect the voice.
    }
    None
}

/// Highest rung the battery allows, or `None` for no cap.
/// Charging lifts the level-based caps; an explicitly enabled
/// battery-saver still caps at 720p even while charging,
/// because the user asked for saving, not for a loophole.
fn battery_rung_cap(battery: BatteryInput) -> Option<usize> {
    let level = battery.level_percent.map(|l| l.min(100));
    if battery.power_saver && !battery.charging {
        return Some(3); // 480p
    }
    if !battery.charging {
        match level {
            Some(0..=15) => return Some(2),  // 360p
            Some(16..=30) => return Some(4), // 720p
            _ => {}
        }
    }
    if battery.power_saver {
        return Some(4); // 720p while charging with saver on.
    }
    None
}

/// Highest rung whose video bitrate plus minimum audio fits
/// the budget. Audio is reserved first, always.
fn rung_for_budget(budget_bps: u64) -> usize {
    let mut chosen = AUDIO_ONLY_RUNG;
    for (index, rung) in QUALITY_LADDER.iter().enumerate().skip(1) {
        if rung.video_bitrate_bps + MIN_AUDIO_BITRATE_BPS <= budget_bps {
            chosen = index;
        }
    }
    chosen
}

/// Highest rung fitting the context's size/fps/user-bitrate
/// limits, or `None` when nothing binds.
fn user_rung_cap(context: &CallContext, budget_bps: u64) -> Option<usize> {
    let mut cap: Option<usize> = None;
    for (index, rung) in QUALITY_LADDER.iter().enumerate().skip(1) {
        let fits = rung.width <= context.max_width
            && rung.height <= context.max_height
            && rung.fps <= context.max_fps.max(1);
        if !fits {
            cap = Some(cap.map_or(index - 1, |c: usize| c.min(index - 1)));
            break;
        }
    }
    if let Some(user_max) = context.user_max_bitrate_bps
        && user_max < budget_bps
    {
        let by_bitrate = rung_for_budget(user_max);
        cap = Some(cap.map_or(by_bitrate, |c| c.min(by_bitrate)));
    }
    cap
}

/// Compute the quality ceiling for one sample and context:
/// the best rung allowed right now, ignoring hysteresis.
/// [`AdaptiveController`] is what callers normally use; this
/// is exposed for one-shot decisions (call setup) and tests.
#[must_use]
pub fn quality_ceiling(
    policy: &AdaptivePolicy,
    sample: &StatsSample,
    context: &CallContext,
) -> QualityCeiling {
    if !context.video_enabled {
        return QualityCeiling {
            rung_index: AUDIO_ONLY_RUNG,
            effective_budget_bps: sample
                .available_outgoing_bps
                .unwrap_or(policy.unknown_bitrate_ceiling_bps),
            reason: AdaptationReason::VideoDisabled,
        };
    }
    if context.network == NetworkKind::Offline {
        return QualityCeiling {
            rung_index: AUDIO_ONLY_RUNG,
            effective_budget_bps: 0,
            reason: AdaptationReason::Offline,
        };
    }

    let raw = sample
        .available_outgoing_bps
        .unwrap_or(policy.unknown_bitrate_ceiling_bps);
    let factor = headroom_permille(sample);
    let mut budget = u64::try_from(u128::from(raw) * u128::from(factor) / 1000).unwrap_or(u64::MAX);
    let mut reason = if factor < 900 {
        AdaptationReason::PacketLossOrLatency
    } else {
        AdaptationReason::NetworkBudget
    };

    if context.metered && policy.metered_cap_bps < budget {
        budget = policy.metered_cap_bps;
        reason = AdaptationReason::MeteredCap;
    }
    if context.network == NetworkKind::Cellular && policy.cellular_cap_bps < budget {
        budget = policy.cellular_cap_bps;
        if !context.metered {
            reason = AdaptationReason::CellularCap;
        }
    }

    let mut rung_index = rung_for_budget(budget);

    if let Some(cap) = battery_rung_cap(context.battery)
        && cap < rung_index
    {
        rung_index = cap;
        reason = AdaptationReason::BatterySaver;
    }
    if let Some(cap) = user_rung_cap(context, budget)
        && cap < rung_index
    {
        rung_index = cap;
        reason = AdaptationReason::UserLimit;
    }
    if let Some(cap) = severe_rung_cap(sample)
        && cap < rung_index
    {
        rung_index = cap;
        reason = AdaptationReason::SevereDegradation;
    }

    QualityCeiling {
        rung_index,
        effective_budget_bps: budget,
        reason,
    }
}

/// Audio target for a budget and content. Voice is cheap and
/// is the last thing degraded; screen share (which may carry
/// music or a video's audio) gets the top rate when the
/// budget clearly allows it.
fn audio_bitrate_for(budget_bps: u64, content: CallContent) -> u64 {
    match budget_bps {
        0..=99_999 => MIN_AUDIO_BITRATE_BPS,
        100_000..=299_999 => 16_000,
        300_000..=799_999 => 24_000,
        800_000..=4_999_999 => {
            if content == CallContent::ScreenShare {
                48_000
            } else {
                32_000
            }
        }
        _ => {
            if content == CallContent::ScreenShare {
                MAX_AUDIO_BITRATE_BPS
            } else {
                32_000
            }
        }
    }
}

/// Stateful controller: feed it samples as they arrive, apply
/// the decisions. Downgrades are immediate; upgrades require
/// stability. One controller per call (per sending leg in a
/// group call).
#[derive(Clone, Debug)]
pub struct AdaptiveController {
    policy: AdaptivePolicy,
    current_rung: usize,
    started: bool,
    smoothed_available_bps: Option<u64>,
    stable_good_samples: u32,
    last_change_ms: Option<u64>,
}

impl AdaptiveController {
    /// A controller with the given policy, starting unset:
    /// the first update jumps straight to the ceiling.
    #[must_use]
    pub fn new(policy: AdaptivePolicy) -> Self {
        Self {
            policy,
            current_rung: AUDIO_ONLY_RUNG,
            started: false,
            smoothed_available_bps: None,
            stable_good_samples: 0,
            last_change_ms: None,
        }
    }

    /// A controller starting at a known rung (for example the
    /// tier the call was set up with), clamped to the ladder.
    /// The first update still applies hysteresis from there.
    #[must_use]
    pub fn with_starting_rung(policy: AdaptivePolicy, rung_index: usize) -> Self {
        Self {
            current_rung: rung_index.min(QUALITY_LADDER.len() - 1),
            started: true,
            ..Self::new(policy)
        }
    }

    /// The rung currently in effect.
    #[must_use]
    pub fn current_rung(&self) -> QualityRung {
        QUALITY_LADDER[self.current_rung]
    }

    /// Forget all state; the next update is a fresh start.
    pub fn reset(&mut self) {
        *self = Self::new(self.policy);
    }

    /// The network path changed (ICE restart): the old link's
    /// bitrate estimate says nothing about the new one, so it
    /// is forgotten and the next update re-decides from the
    /// conservative unknown ceiling instead of sending the old
    /// rung into an unmeasured link.
    pub fn on_network_change(&mut self) {
        self.reset();
    }

    /// Smooth the available-bitrate estimate asymmetrically:
    /// falls are believed quickly, rises slowly. A single
    /// optimistic sample must not trigger an upgrade the next
    /// sample reverses.
    fn smooth(&mut self, sample: &StatsSample) -> StatsSample {
        let mut effective = *sample;
        // A reported 0 is the transport saying "unknown"
        // (`availableOutgoingBitrate` is 0/absent without
        // TWCC/REMB feedback), not a measured collapse to
        // zero: believing it pins the call audio-only and
        // recovery then takes one rung per dwell period.
        // Treat it as no estimate, like `None`.
        if sample.available_outgoing_bps == Some(0) {
            effective.available_outgoing_bps = self.smoothed_available_bps;
            return effective;
        }
        if let Some(measured) = sample.available_outgoing_bps {
            let smoothed = match self.smoothed_available_bps {
                None => measured,
                Some(previous) if measured <= previous / 2 => {
                    // A collapse is believed at once: smoothing
                    // it would keep sending video into a link
                    // that has already halved.
                    measured
                }
                Some(previous) if measured < previous => {
                    // Weight an ordinary fall 3:1.
                    u64::try_from((u128::from(previous) + 3 * u128::from(measured)) / 4)
                        .unwrap_or(measured)
                }
                Some(previous) => {
                    // Weight the rise 1:3.
                    u64::try_from((3 * u128::from(previous) + u128::from(measured)) / 4)
                        .unwrap_or(measured)
                }
            };
            self.smoothed_available_bps = Some(smoothed);
            effective.available_outgoing_bps = Some(smoothed);
        } else if let Some(previous) = self.smoothed_available_bps {
            // No estimate this sample: keep the last smoothed
            // one rather than resetting to the unknown ceiling.
            effective.available_outgoing_bps = Some(previous);
        }
        effective
    }

    /// Feed one sample and context; get the decision to apply.
    pub fn update(&mut self, sample: &StatsSample, context: &CallContext) -> AdaptationDecision {
        let effective = self.smooth(sample);
        let ceiling = quality_ceiling(&self.policy, &effective, context);
        let now = sample.taken_at_ms;

        let (changed, reason) = if !self.started {
            self.started = true;
            self.current_rung = ceiling.rung_index;
            self.last_change_ms = Some(now);
            (true, AdaptationReason::Initial)
        } else if ceiling.rung_index < self.current_rung {
            // Downgrade: immediately, as far as needed.
            self.current_rung = ceiling.rung_index;
            self.stable_good_samples = 0;
            self.last_change_ms = Some(now);
            (true, ceiling.reason)
        } else if ceiling.rung_index > self.current_rung {
            self.stable_good_samples = self.stable_good_samples.saturating_add(1);
            let dwell_ok = self
                .last_change_ms
                .is_none_or(|last| now < last || now - last >= self.policy.min_dwell_ms);
            if self.stable_good_samples >= self.policy.upgrade_stable_samples.max(1) && dwell_ok {
                // One rung at a time, however good it looks.
                self.current_rung += 1;
                self.stable_good_samples = 0;
                self.last_change_ms = Some(now);
                (true, AdaptationReason::Upgraded)
            } else {
                (false, AdaptationReason::HeldForStability)
            }
        } else {
            self.stable_good_samples = 0;
            (false, AdaptationReason::Steady)
        };

        self.decision(ceiling.effective_budget_bps, context, changed, reason)
    }

    fn decision(
        &self,
        budget_bps: u64,
        context: &CallContext,
        changed: bool,
        reason: AdaptationReason,
    ) -> AdaptationDecision {
        let rung = QUALITY_LADDER[self.current_rung];
        let audio = audio_bitrate_for(budget_bps, context.content);
        let video = if self.current_rung == AUDIO_ONLY_RUNG {
            0
        } else {
            // Resolution is the rung; bitrate fills the budget
            // up to the next rung's nominal rate. Capping at
            // this rung's nominal rate would pin measured
            // throughput there and the ladder could never
            // probe its way to the next rung (720p -> 1080p
            // is a 3.2x jump).
            let cap = QUALITY_LADDER
                .get(self.current_rung + 1)
                .map_or(rung.video_bitrate_bps, |next| next.video_bitrate_bps);
            cap.min(budget_bps.saturating_sub(audio))
        };
        let content_fps_cap = match context.content {
            CallContent::Camera => 60,
            CallContent::ScreenShare => 30,
        };
        AdaptationDecision {
            rung_index: self.current_rung,
            rung,
            fps: rung.fps.min(context.max_fps.max(1)).min(content_fps_cap),
            target_video_bitrate_bps: video,
            target_audio_bitrate_bps: audio,
            effective_budget_bps: budget_bps,
            changed,
            reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(at_ms: u64, available_bps: u64) -> StatsSample {
        StatsSample {
            taken_at_ms: at_ms,
            available_outgoing_bps: Some(available_bps),
            ..StatsSample::default()
        }
    }

    fn wifi() -> CallContext {
        CallContext {
            network: NetworkKind::Wifi,
            ..CallContext::default()
        }
    }

    #[test]
    fn ladder_is_monotonic_and_matches_named_tiers() {
        for pair in QUALITY_LADDER.windows(2) {
            assert!(pair[1].video_bitrate_bps > pair[0].video_bitrate_bps);
            assert!(pair[1].width >= pair[0].width);
        }
        assert_eq!(QUALITY_LADDER[4].label, "720p");
        assert_eq!(QUALITY_LADDER[4].video_bitrate_bps, 2_500_000);
        assert_eq!(QUALITY_LADDER[5].video_bitrate_bps, 8_000_000);
        assert_eq!(QUALITY_LADDER[7].video_bitrate_bps, 50_000_000);
    }

    #[test]
    fn good_link_reaches_1080p_and_great_link_4k() {
        let policy = AdaptivePolicy::default();
        // 20 Mbps estimate, 10% headroom: 18 Mbps budget.
        let ceiling = quality_ceiling(&policy, &sample(0, 20_000_000), &wifi());
        assert_eq!(ceiling.rung_index, 5);
        assert_eq!(ceiling.reason, AdaptationReason::NetworkBudget);
        let ceiling = quality_ceiling(&policy, &sample(0, 60_000_000), &wifi());
        assert_eq!(ceiling.rung_index, 7);
        // Unknown estimate: conservative 720p, never a guess up.
        let unknown = StatsSample::default();
        let ceiling = quality_ceiling(&policy, &unknown, &wifi());
        assert_eq!(ceiling.rung_index, 4);
    }

    #[test]
    fn loss_and_latency_force_headroom() {
        let policy = AdaptivePolicy::default();
        let mut lossy = sample(0, 20_000_000);
        lossy.packet_loss_permille = Some(80); // 8% loss
        let ceiling = quality_ceiling(&policy, &lossy, &wifi());
        assert_eq!(ceiling.effective_budget_bps, 13_000_000);
        assert_eq!(ceiling.reason, AdaptationReason::PacketLossOrLatency);
        // Severe loss cuts to 180p, extreme loss to audio-only,
        // whatever the headline bitrate claims.
        lossy.packet_loss_permille = Some(250);
        assert_eq!(quality_ceiling(&policy, &lossy, &wifi()).rung_index, 1);
        lossy.packet_loss_permille = Some(500);
        let ceiling = quality_ceiling(&policy, &lossy, &wifi());
        assert_eq!(ceiling.rung_index, AUDIO_ONLY_RUNG);
        assert_eq!(ceiling.reason, AdaptationReason::SevereDegradation);
    }

    #[test]
    fn metered_and_cellular_caps_bind() {
        let policy = AdaptivePolicy::default();
        let mut context = wifi();
        context.metered = true;
        let ceiling = quality_ceiling(&policy, &sample(0, 100_000_000), &context);
        // 1.2 Mbps metered cap: 480p (800k) fits, 720p does not.
        assert_eq!(ceiling.rung_index, 3);
        assert_eq!(ceiling.reason, AdaptationReason::MeteredCap);
        context.metered = false;
        context.network = NetworkKind::Cellular;
        let ceiling = quality_ceiling(&policy, &sample(0, 100_000_000), &context);
        assert_eq!(ceiling.rung_index, 5); // 1080p under the 12 Mbps cap
        assert_eq!(ceiling.reason, AdaptationReason::CellularCap);
    }

    #[test]
    fn battery_caps_bind_and_charging_lifts_them() {
        let policy = AdaptivePolicy::default();
        let mut context = wifi();
        context.battery = BatteryInput {
            level_percent: Some(10),
            charging: false,
            power_saver: false,
        };
        let ceiling = quality_ceiling(&policy, &sample(0, 100_000_000), &context);
        assert_eq!(ceiling.rung_index, 2); // 360p at 10%
        assert_eq!(ceiling.reason, AdaptationReason::BatterySaver);
        context.battery.charging = true;
        assert_eq!(
            quality_ceiling(&policy, &sample(0, 100_000_000), &context).rung_index,
            7
        );
        // Battery-saver while charging still caps at 720p.
        context.battery.power_saver = true;
        assert_eq!(
            quality_ceiling(&policy, &sample(0, 100_000_000), &context).rung_index,
            4
        );
    }

    #[test]
    fn user_limits_and_video_off_are_respected() {
        let policy = AdaptivePolicy::default();
        let mut context = wifi();
        context.max_width = 1280;
        context.max_height = 720;
        let ceiling = quality_ceiling(&policy, &sample(0, 100_000_000), &context);
        assert_eq!(ceiling.rung_index, 4);
        assert_eq!(ceiling.reason, AdaptationReason::UserLimit);
        context.video_enabled = false;
        let ceiling = quality_ceiling(&policy, &sample(0, 100_000_000), &context);
        assert_eq!(ceiling.rung_index, AUDIO_ONLY_RUNG);
        assert_eq!(ceiling.reason, AdaptationReason::VideoDisabled);
        context.video_enabled = true;
        context.network = NetworkKind::Offline;
        assert_eq!(
            quality_ceiling(&policy, &sample(0, 100_000_000), &context).reason,
            AdaptationReason::Offline
        );
    }

    #[test]
    fn tiny_budget_is_audio_only_with_audio_budgeted_first() {
        let mut controller = AdaptiveController::new(AdaptivePolicy::default());
        // 100 kbps estimate -> 90 kbps budget: no video rung
        // fits after reserving audio.
        let decision = controller.update(&sample(0, 100_000), &wifi());
        assert_eq!(decision.rung_index, AUDIO_ONLY_RUNG);
        assert_eq!(decision.target_video_bitrate_bps, 0);
        assert!(decision.target_audio_bitrate_bps >= MIN_AUDIO_BITRATE_BPS);
        assert!(decision.changed);
        assert_eq!(decision.reason, AdaptationReason::Initial);
    }

    #[test]
    fn downgrade_is_immediate_and_can_skip_rungs() {
        let mut controller = AdaptiveController::new(AdaptivePolicy::default());
        let first = controller.update(&sample(0, 60_000_000), &wifi());
        assert_eq!(first.rung_index, 7);
        // One bad sample 100 ms later: straight down, no dwell.
        let dropped = controller.update(&sample(100, 500_000), &wifi());
        assert!(dropped.changed);
        assert_eq!(dropped.rung_index, 2); // 360p
        assert_eq!(dropped.reason, AdaptationReason::NetworkBudget);
    }

    #[test]
    fn upgrade_needs_stability_dwell_and_moves_one_rung() {
        let mut controller = AdaptiveController::with_starting_rung(AdaptivePolicy::default(), 3);
        // Excellent samples, but too soon after the (implicit)
        // start and not yet stable: held.
        let held = controller.update(&sample(0, 60_000_000), &wifi());
        assert!(!held.changed);
        assert_eq!(held.reason, AdaptationReason::HeldForStability);
        assert_eq!(held.rung_index, 3);
        // Dwell is measured from the last change; the starting
        // rung has none, so stability alone gates here.
        let held = controller.update(&sample(1_000, 60_000_000), &wifi());
        assert!(!held.changed);
        let upgraded = controller.update(&sample(2_000, 60_000_000), &wifi());
        assert!(upgraded.changed);
        assert_eq!(upgraded.rung_index, 4); // one rung, not to 4k60
        assert_eq!(upgraded.reason, AdaptationReason::Upgraded);
        // Immediately after a change, dwell blocks the next
        // upgrade even with stable samples.
        for at in [2_500, 3_500, 4_500] {
            let decision = controller.update(&sample(at, 60_000_000), &wifi());
            assert!(!decision.changed, "upgraded inside dwell at {at}");
        }
        let upgraded = controller.update(&sample(7_500, 60_000_000), &wifi());
        assert!(upgraded.changed);
        assert_eq!(upgraded.rung_index, 5);
    }

    #[test]
    fn screen_share_caps_fps_and_gets_top_audio() {
        let mut controller = AdaptiveController::new(AdaptivePolicy::default());
        let mut context = wifi();
        context.content = CallContent::ScreenShare;
        let decision = controller.update(&sample(0, 60_000_000), &context);
        assert_eq!(decision.rung_index, 7);
        assert_eq!(decision.fps, 30);
        assert_eq!(decision.target_audio_bitrate_bps, MAX_AUDIO_BITRATE_BPS);
    }

    #[test]
    fn counters_derive_loss_and_survive_reset() {
        let previous = CounterSnapshot {
            taken_at_ms: 0,
            bytes_sent: 1_000_000,
            packets_sent: 10_000,
            packets_lost: 100,
            ..CounterSnapshot::default()
        };
        let current = CounterSnapshot {
            taken_at_ms: 1_000,
            bytes_sent: 2_000_000,
            packets_sent: 11_000,
            packets_lost: 150,
            ..CounterSnapshot::default()
        };
        // 50 lost of 1000 sent in the window: 5%.
        assert_eq!(
            StatsSample::from_counters(&previous, &current).packet_loss_permille,
            Some(50)
        );
        // Counter reset: loss unknown, not wrapped garbage.
        let reset = CounterSnapshot {
            taken_at_ms: 2_000,
            ..CounterSnapshot::default()
        };
        assert_eq!(
            StatsSample::from_counters(&current, &reset).packet_loss_permille,
            None
        );
        assert_eq!(loss_permille(0, 0), None);
        assert_eq!(loss_permille(10, 50), Some(1000));
    }
    #[test]
    fn throughput_estimate_probes_clean_and_backs_off_lossy() {
        let previous = CounterSnapshot {
            taken_at_ms: 0,
            bytes_sent: 0,
            packets_sent: 0,
            packets_lost: 0,
            ..CounterSnapshot::default()
        };
        // 125 kB in 1 s = 1 Mbps sent, no loss: slice7 demoted probe to 1.1 Mbps.
        let clean = CounterSnapshot {
            taken_at_ms: 1_000,
            bytes_sent: 125_000,
            packets_sent: 1_000,
            packets_lost: 0,
            ..CounterSnapshot::default()
        };
        assert_eq!(estimate_available_bps(&previous, &clean), Some(1_100_000));
        // 15% loss at the same rate: estimate below sent rate.
        let lossy = CounterSnapshot {
            packets_lost: 150,
            ..clean
        };
        assert_eq!(estimate_available_bps(&previous, &lossy), Some(800_000));
        // No evidence: no estimate.
        assert_eq!(estimate_available_bps(&clean, &clean), None);
        // Reported figure wins over the estimate.
        let reported = CounterSnapshot {
            available_outgoing_bps: Some(9_000_000),
            ..clean
        };
        assert_eq!(
            StatsSample::from_counters_with_estimate(&previous, &reported).available_outgoing_bps,
            Some(9_000_000)
        );
        assert_eq!(
            StatsSample::from_counters_with_estimate(&previous, &clean).available_outgoing_bps,
            Some(1_100_000)
        );
    }

    #[test]
    fn network_change_detector_restarts_on_handover_not_metered() {
        let mut detector = NetworkChangeDetector::default();
        // First sighting: no restart.
        assert_eq!(
            detector.observe(NetworkKind::Wifi, Some("192.168.0.5"), 0),
            NetworkChangeAction::None
        );
        // Same network: no restart.
        assert_eq!(
            detector.observe(NetworkKind::Wifi, Some("192.168.0.5"), 1_000),
            NetworkChangeAction::None
        );
        // Wi-Fi -> cellular: restart.
        assert_eq!(
            detector.observe(NetworkKind::Cellular, Some("10.0.0.5"), 2_000),
            NetworkChangeAction::IceRestart
        );
        // Flap back inside the 5 s cooldown: held, then fires.
        assert_eq!(
            detector.observe(NetworkKind::Wifi, Some("192.168.0.5"), 3_000),
            NetworkChangeAction::None
        );
        assert_eq!(
            detector.observe(NetworkKind::Wifi, Some("192.168.0.5"), 7_500),
            NetworkChangeAction::IceRestart
        );
        // Offline: no restart while down; back online: restart.
        assert_eq!(
            detector.observe(NetworkKind::Offline, None, 20_000),
            NetworkChangeAction::None
        );
        assert_eq!(
            detector.observe(NetworkKind::Wifi, Some("192.168.0.5"), 21_000),
            NetworkChangeAction::IceRestart
        );
        // New local address on the same kind (roam/DHCP): restart.
        assert_eq!(
            detector.observe(NetworkKind::Wifi, Some("192.168.1.9"), 30_000),
            NetworkChangeAction::IceRestart
        );
    }

    #[test]
    fn network_change_forgets_link_estimate() {
        let mut controller = AdaptiveController::new(AdaptivePolicy::default());
        assert_eq!(
            controller
                .update(&sample(0, 60_000_000), &wifi())
                .rung_index,
            7
        );
        controller.on_network_change();
        // Unknown new link: conservative 720p, not the old 4k60.
        let decision = controller.update(
            &StatsSample {
                taken_at_ms: 1_000,
                ..StatsSample::default()
            },
            &wifi(),
        );
        assert_eq!(decision.rung_index, 4);
        assert_eq!(decision.reason, AdaptationReason::Initial);
    }
    #[test]
    fn zero_available_bitrate_is_unknown_not_collapse() {
        let mut controller = AdaptiveController::new(AdaptivePolicy::default());
        assert_eq!(
            controller
                .update(&sample(0, 60_000_000), &wifi())
                .rung_index,
            7
        );
        // Stats reporting 0 (no congestion feedback) must
        // not crash the ladder to audio-only.
        let decision = controller.update(&sample(100, 0), &wifi());
        assert_eq!(decision.rung_index, 7);
        // Oversized local-address strings are ignored by
        // the change detector, never retained/compared.
        let mut detector = NetworkChangeDetector::default();
        let long = "x".repeat(10_000);
        assert_eq!(
            detector.observe(NetworkKind::Wifi, Some(&long), 0),
            NetworkChangeAction::None
        );
        assert_eq!(
            detector.observe(NetworkKind::Wifi, Some("192.168.0.5"), 1_000),
            NetworkChangeAction::None
        );
    }

    #[test]
    fn video_bitrate_fills_budget_between_rungs() {
        let mut controller = AdaptiveController::new(AdaptivePolicy::default());
        // ~5.6 Mbps estimate -> ~5 Mbps budget: 720p rung, but
        // encode well above its 2.5 Mbps nominal so throughput
        // probing can reach the 1080p rung.
        let decision = controller.update(&sample(0, 5_600_000), &wifi());
        assert_eq!(decision.rung_index, 4);
        assert!(decision.target_video_bitrate_bps > 4_500_000);
        assert!(decision.target_video_bitrate_bps <= 8_000_000);
    }
}
