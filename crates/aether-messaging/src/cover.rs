//! Opt-in metadata cover traffic (innovation beyond Signal).
//!
//! Signal pads message *sizes* but a network observer still sees
//! *when* a device talks: silence, then a burst, is a strong
//! signal. Cover traffic fills long silence gaps with decoy
//! frames that are indistinguishable on the wire from a small
//! real frame (same ratchet encryption, same 256-byte padding
//! bucket — see `aether_crypto::padding`), so an observer sees
//! a steadier cadence instead of exact activity timing.
//!
//! Honest limits, stated in the Settings note too:
//! - The peer knows a decoy is a decoy (the marker is inside
//!   the encrypted frame); this hides timing from *network
//!   observers*, not from the contact.
//! - IP addresses / endpoint identity stay visible to the
//!   network; cover traffic is not Tor and not a mixnet.
//! - It costs battery and data, so it is off by default,
//!   budget-capped per day, and pauses on metered links and
//!   low battery (gates supplied by the app layer).
//! - A determined observer correlating both ends over long
//!   periods can still learn a lot; this raises the cost of
//!   timing analysis, it does not defeat it.

use serde::{Deserialize, Serialize};

/// Custom-frame kind for a decoy. Receivers drop it silently:
/// no message, no notification, no repaint, no receipt.
pub const COVER_DECOY_KIND: &str = "cover_decoy";

/// User-chosen cover level. Off by default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverLevel {
    /// No decoys ever.
    #[default]
    Off,
    /// A decoy roughly every 5–10 minutes of silence.
    Light,
    /// A decoy roughly every 1–3 minutes of silence.
    Standard,
}

impl CoverLevel {
    /// Parse the stored settings code (0/1/2); unknown = off
    /// (fail closed: never spend the user's data by accident).
    #[must_use]
    pub fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Light,
            2 => Self::Standard,
            _ => Self::Off,
        }
    }

    /// Stored settings code.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Light => 1,
            Self::Standard => 2,
        }
    }

    /// (min, max) silence gap in millis before a decoy is due.
    /// The actual gap is jittered inside this range so the
    /// cadence itself is not a fingerprint.
    fn gap_range_millis(self) -> Option<(u64, u64)> {
        match self {
            Self::Off => None,
            Self::Light => Some((5 * 60_000, 10 * 60_000)),
            Self::Standard => Some((60_000, 3 * 60_000)),
        }
    }

    /// Hard daily decoy cap regardless of cadence.
    fn daily_cap(self) -> u32 {
        match self {
            Self::Off => 0,
            Self::Light => 200,
            Self::Standard => 900,
        }
    }
}

/// Environment gates the app layer evaluates each tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoverGates {
    /// Link is metered (mobile data / hotspot): pause.
    pub metered: bool,
    /// Battery saver on or battery low and not charging: pause.
    pub battery_constrained: bool,
    /// A call is live: real traffic already covers timing.
    pub in_call: bool,
}

impl CoverGates {
    /// All-clear gates (unmetered, battery fine, no call).
    pub const CLEAR: Self = Self {
        metered: false,
        battery_constrained: false,
        in_call: false,
    };

    fn blocked(self) -> bool {
        self.metered || self.battery_constrained || self.in_call
    }
}

/// Pure cover scheduler. The app feeds it ticks, real-traffic
/// events and a random seed; it answers "send a decoy now?".
#[derive(Clone, Debug)]
pub struct CoverScheduler {
    level: CoverLevel,
    /// Next jittered silence gap for this cycle.
    next_gap_millis: u64,
    /// Last time any real (or decoy) frame went out.
    last_traffic_millis: u64,
    /// Decoys sent in the current day window.
    sent_today: u32,
    /// Start of the current day window.
    day_start_millis: u64,
    /// xorshift state for gap jitter (not cryptographic; the
    /// decoy payload itself uses the OS RNG in the app layer).
    rng_state: u64,
}

impl CoverScheduler {
    /// New scheduler; `seed` should come from the OS RNG.
    #[must_use]
    pub fn new(level: CoverLevel, seed: u64, now_millis: u64) -> Self {
        let mut scheduler = Self {
            level,
            next_gap_millis: u64::MAX,
            last_traffic_millis: now_millis,
            sent_today: 0,
            day_start_millis: now_millis,
            // xorshift must never be zero.
            rng_state: seed | 1,
        };
        scheduler.roll_gap();
        scheduler
    }

    /// Change level live; resets the silence clock so enabling
    /// cover does not fire an instant decoy burst.
    pub fn set_level(&mut self, level: CoverLevel, now_millis: u64) {
        self.level = level;
        self.last_traffic_millis = now_millis;
        self.roll_gap();
    }

    /// Current level.
    #[must_use]
    pub fn level(&self) -> CoverLevel {
        self.level
    }

    /// Decoys sent in the current day window (for honest UI).
    #[must_use]
    pub fn sent_today(&self) -> u32 {
        self.sent_today
    }

    /// Record real traffic: cover only fills *silence*, so any
    /// real frame restarts the gap. This is what keeps the
    /// cost near zero for active users.
    pub fn note_real_traffic(&mut self, now_millis: u64) {
        self.last_traffic_millis = now_millis;
        self.roll_gap();
    }

    /// Should a decoy go out at `now_millis`? On `true` the
    /// caller sends exactly one decoy to one reachable contact
    /// and the scheduler accounts for it immediately, so a
    /// failed send still counts against the budget (no retry
    /// storm against an offline peer).
    pub fn due(&mut self, now_millis: u64, gates: CoverGates) -> bool {
        if now_millis.saturating_sub(self.day_start_millis) >= 86_400_000 {
            self.day_start_millis = now_millis;
            self.sent_today = 0;
        }
        if gates.blocked() || self.sent_today >= self.level.daily_cap() {
            return false;
        }
        let Some(_) = self.level.gap_range_millis() else {
            return false;
        };
        if now_millis.saturating_sub(self.last_traffic_millis) < self.next_gap_millis {
            return false;
        }
        self.sent_today += 1;
        self.last_traffic_millis = now_millis;
        self.roll_gap();
        true
    }

    fn roll_gap(&mut self) {
        let Some((min, max)) = self.level.gap_range_millis() else {
            self.next_gap_millis = u64::MAX;
            return;
        };
        // xorshift64* — jitter only, never key material.
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        let span = max - min;
        self.next_gap_millis = min + (x.wrapping_mul(0x2545_F491_4F6C_DD1D) % (span + 1));
    }
}

/// Decoy payload: random-looking hex so the encrypted frame
/// has no compressible structure. `random` is OS-RNG bytes
/// from the caller; 48 bytes → 96 hex chars keeps the whole
/// custom frame inside the 256-byte padding bucket, exactly
/// like a typing/receipt frame.
#[must_use]
pub fn decoy_payload_json(random: &[u8; 48]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(110);
    out.push_str("{\"n\":\"");
    for byte in random {
        let _ = write!(out, "{byte:02x}");
    }
    out.push_str("\"}");
    out
}

/// Is this custom-frame kind a cover decoy (drop silently)?
#[must_use]
pub fn is_cover_decoy(kind: &str) -> bool {
    kind == COVER_DECOY_KIND
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_never_fires_and_unknown_code_is_off() {
        assert_eq!(CoverLevel::from_code(9), CoverLevel::Off);
        let mut s = CoverScheduler::new(CoverLevel::Off, 42, 0);
        assert!(!s.due(86_400_000, CoverGates::CLEAR));
    }

    #[test]
    fn fires_only_after_jittered_silence_gap() {
        let mut s = CoverScheduler::new(CoverLevel::Standard, 7, 0);
        assert!(!s.due(59_000, CoverGates::CLEAR));
        // By the max gap a decoy must be due.
        assert!(s.due(3 * 60_000, CoverGates::CLEAR));
        assert_eq!(s.sent_today(), 1);
        // Immediately after, silence clock restarted.
        assert!(!s.due(3 * 60_000 + 1_000, CoverGates::CLEAR));
    }

    #[test]
    fn real_traffic_restarts_the_gap() {
        let mut s = CoverScheduler::new(CoverLevel::Standard, 7, 0);
        s.note_real_traffic(170_000);
        assert!(!s.due(180_000, CoverGates::CLEAR));
    }

    #[test]
    fn gates_and_daily_cap_block() {
        let mut s = CoverScheduler::new(CoverLevel::Light, 3, 0);
        let metered = CoverGates {
            metered: true,
            ..CoverGates::CLEAR
        };
        assert!(!s.due(20 * 60_000, metered));
        let in_call = CoverGates {
            in_call: true,
            ..CoverGates::CLEAR
        };
        assert!(!s.due(20 * 60_000, in_call));
        assert!(s.due(20 * 60_000, CoverGates::CLEAR));

        // Daily cap reached: no more decoys this window.
        let mut s = CoverScheduler::new(CoverLevel::Light, 3, 0);
        s.sent_today = CoverLevel::Light.daily_cap();
        assert!(!s.due(20 * 60_000, CoverGates::CLEAR));
        // Next day window rolls over and cover resumes.
        assert!(s.due(86_400_000 + 20 * 60_000, CoverGates::CLEAR));
        assert_eq!(s.sent_today(), 1);
    }

    #[test]
    fn decoy_payload_shape_and_kind() {
        let payload = decoy_payload_json(&[0xab; 48]);
        assert!(payload.starts_with("{\"n\":\"abab"));
        assert!(payload.len() < 128);
        assert!(is_cover_decoy(COVER_DECOY_KIND));
        assert!(!is_cover_decoy("seen_event"));
    }
}
