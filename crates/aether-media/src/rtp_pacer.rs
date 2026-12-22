//! RTP send pacing: spread one encoded frame's packets over
//! time instead of bursting them onto the link at once.
//!
//! Why this exists (Jami core analysis, clean-room): a VP8
//! keyframe at 2 Mbit/s is tens of kilobytes; writing every
//! fragment back-to-back makes an instantaneous burst many
//! times the negotiated bitrate. On a carrier NAT / shallow
//! bottleneck queue that burst is what creates the queueing
//! delay spike and tail drop that then looks like "the call
//! freezes every few seconds". Jami's daemon paces RTP out
//! of a bounded queue (`RtpPacer`); Aether previously wrote
//! fragments in a tight loop. This module is Aether's own
//! pure-Rust equivalent: a deterministic, clock-injected
//! leaky-bucket scheduler the pipeline asks for per-packet
//! release times.
//!
//! Design rules, so pacing can never hurt more than bursting:
//! - The pacing rate is never below the rate that drains the
//!   current frame inside one frame interval, so pacing adds
//!   at most ~one frame interval of spread, never a growing
//!   backlog (see [`pacing_rate_bps`]).
//! - The queue is bounded by delay, not just bytes: a packet
//!   whose release would be later than `max_queue_delay`
//!   after enqueue is dropped and counted, never sent stale
//!   (a late video packet is worse than a lost one; the
//!   receiver conceals / requests a keyframe).
//! - Keyframe packets are never dropped by the pacer: losing
//!   one invalidates the whole GOP, so they bypass the delay
//!   bound (still spaced, just not shed).
//! - Idle time earns no credit beyond one packet: after a
//!   pause the first packet leaves immediately, the rest are
//!   spaced — no post-idle burst.

use std::collections::VecDeque;
use std::time::Duration;

/// Default bound on how long a paced packet may wait in the
/// queue before it is shed as stale.
pub const DEFAULT_MAX_QUEUE_DELAY: Duration = Duration::from_millis(200);

/// Pacing headroom over the encoder target bitrate: pacing
/// exactly at target would add a full frame interval of
/// delay to every frame even when the link is empty.
pub const PACING_HEADROOM_PERMILLE: u64 = 1_500;

/// The rate to pace one frame at: `headroom × target`, but
/// never so slow that this frame cannot drain within one
/// frame interval at `fps`, and never zero.
#[must_use]
pub fn pacing_rate_bps(target_bps: u64, frame_bytes: usize, fps: u32) -> u64 {
    let headroom = target_bps.saturating_mul(PACING_HEADROOM_PERMILLE) / 1_000;
    let drain_in_one_interval = (frame_bytes as u64)
        .saturating_mul(8)
        .saturating_mul(u64::from(fps.max(1)));
    headroom.max(drain_in_one_interval).max(1)
}

/// One packet waiting for its release time. Generic over the
/// payload so the pipeline can queue `Bytes` fragments and
/// tests can queue plain markers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacedPacket<T> {
    /// The packet payload, opaque to the pacer.
    pub payload: T,
    /// When the packet may leave, in the caller's monotonic
    /// microsecond clock.
    pub release_us: u64,
    /// Keyframe packets are exempt from stale-drop.
    pub keyframe: bool,
}

/// Counters proving what the pacer did (diagnostics honesty:
/// a shed packet is counted, never silent).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PacerStats {
    /// Packets accepted into the queue.
    pub enqueued: u64,
    /// Packets released to the sender.
    pub released: u64,
    /// Non-keyframe packets shed for exceeding the delay bound.
    pub dropped_stale: u64,
    /// Largest queue depth (packets) ever observed.
    pub peak_queue_packets: usize,
    /// Largest queued byte total ever observed.
    pub peak_queue_bytes: usize,
}

/// Bounded leaky-bucket RTP pacer. All times are monotonic
/// microseconds supplied by the caller (clock-injected, so
/// the scheduling math is unit-testable without sleeping).
#[derive(Debug)]
pub struct RtpPacer<T> {
    rate_bps: u64,
    max_queue_delay_us: u64,
    queue: VecDeque<PacedPacket<T>>,
    queued_bytes: usize,
    /// Earliest release time for the next enqueued packet.
    next_release_us: u64,
    stats: PacerStats,
}

impl<T> RtpPacer<T> {
    /// A pacer at `rate_bps` with the default delay bound.
    #[must_use]
    pub fn new(rate_bps: u64) -> Self {
        Self::with_max_delay(rate_bps, DEFAULT_MAX_QUEUE_DELAY)
    }

    /// A pacer at `rate_bps` shedding non-keyframe packets
    /// that would wait longer than `max_queue_delay`.
    #[must_use]
    pub fn with_max_delay(rate_bps: u64, max_queue_delay: Duration) -> Self {
        Self {
            rate_bps: rate_bps.max(1),
            max_queue_delay_us: u64::try_from(max_queue_delay.as_micros()).unwrap_or(u64::MAX),
            queue: VecDeque::new(),
            queued_bytes: 0,
            next_release_us: 0,
            stats: PacerStats::default(),
        }
    }

    /// Retarget the pacing rate (adaptive bitrate change).
    /// Already-queued packets keep their release times; only
    /// future spacing changes.
    pub fn set_rate_bps(&mut self, rate_bps: u64) {
        self.rate_bps = rate_bps.max(1);
    }

    /// Current pacing rate.
    #[must_use]
    pub fn rate_bps(&self) -> u64 {
        self.rate_bps
    }

    /// Microseconds one packet of `bytes` occupies on the
    /// link at the pacing rate.
    #[must_use]
    pub fn spacing_us(&self, bytes: usize) -> u64 {
        // ceil(bytes * 8 * 1e6 / rate), saturating.
        let bits_us = (bytes as u128).saturating_mul(8).saturating_mul(1_000_000);
        let rate = u128::from(self.rate_bps);
        u64::try_from(bits_us.div_ceil(rate)).unwrap_or(u64::MAX)
    }

    /// Queue one packet of `bytes` wire size at `now_us`.
    /// Returns `false` when the packet is shed as stale
    /// (release would exceed the delay bound and it is not a
    /// keyframe packet). The first packet after idle is
    /// released immediately — idle earns no burst credit
    /// beyond that one packet.
    pub fn enqueue(&mut self, payload: T, bytes: usize, keyframe: bool, now_us: u64) -> bool {
        let release_us = self.next_release_us.max(now_us);
        if !keyframe && release_us.saturating_sub(now_us) > self.max_queue_delay_us {
            self.stats.dropped_stale = self.stats.dropped_stale.saturating_add(1);
            return false;
        }
        self.next_release_us = release_us.saturating_add(self.spacing_us(bytes));
        self.queued_bytes = self.queued_bytes.saturating_add(bytes);
        self.queue.push_back(PacedPacket {
            payload,
            release_us,
            keyframe,
        });
        self.stats.enqueued = self.stats.enqueued.saturating_add(1);
        self.stats.peak_queue_packets = self.stats.peak_queue_packets.max(self.queue.len());
        self.stats.peak_queue_bytes = self.stats.peak_queue_bytes.max(self.queued_bytes);
        true
    }

    /// Release time of the head packet, if any.
    #[must_use]
    pub fn next_release_us(&self) -> Option<u64> {
        self.queue.front().map(|packet| packet.release_us)
    }

    /// Pop the head packet if it is due at `now_us`.
    /// `bytes` must be the wire size given at enqueue, for
    /// queue accounting.
    pub fn pop_ready(&mut self, now_us: u64, bytes: usize) -> Option<PacedPacket<T>> {
        if self.queue.front().is_some_and(|p| p.release_us <= now_us) {
            self.queued_bytes = self.queued_bytes.saturating_sub(bytes);
            self.stats.released = self.stats.released.saturating_add(1);
            self.queue.pop_front()
        } else {
            None
        }
    }

    /// How long the caller should sleep before the head
    /// packet is due (`None` when the queue is empty).
    #[must_use]
    pub fn wait_until_ready(&self, now_us: u64) -> Option<Duration> {
        self.next_release_us()
            .map(|release| Duration::from_micros(release.saturating_sub(now_us)))
    }

    /// Drop every queued packet (source switch / call end).
    /// The next enqueue is released immediately.
    pub fn clear(&mut self) {
        self.queue.clear();
        self.queued_bytes = 0;
        self.next_release_us = 0;
    }

    /// Packets currently queued.
    #[must_use]
    pub fn queued_packets(&self) -> usize {
        self.queue.len()
    }

    /// Wire bytes currently queued.
    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    /// Counters since construction.
    #[must_use]
    pub fn stats(&self) -> PacerStats {
        self.stats
    }
}

/// Convenience for the pipeline's blocking send loop: the
/// sleep to insert before packet `index` of a frame so the
/// frame's packets are spread at `rate_bps`, capped so the
/// whole frame never spreads beyond `max_spread`. Returns
/// zero for the first packet.
#[must_use]
pub fn inter_packet_delay(
    packet_bytes: usize,
    rate_bps: u64,
    already_spread: Duration,
    max_spread: Duration,
) -> Duration {
    if already_spread >= max_spread {
        return Duration::ZERO;
    }
    let pacer = RtpPacer::<()>::new(rate_bps);
    let spacing = Duration::from_micros(pacer.spacing_us(packet_bytes));
    spacing.min(max_spread.saturating_sub(already_spread))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_packet_immediate_rest_spaced() {
        // 1 Mbit/s, 1250-byte packets => 10 ms spacing.
        let mut pacer = RtpPacer::new(1_000_000);
        assert!(pacer.enqueue("a", 1250, false, 1_000_000));
        assert!(pacer.enqueue("b", 1250, false, 1_000_000));
        assert!(pacer.enqueue("c", 1250, false, 1_000_000));
        assert_eq!(pacer.next_release_us(), Some(1_000_000));
        assert_eq!(pacer.pop_ready(1_000_000, 1250).unwrap().payload, "a");
        assert!(pacer.pop_ready(1_005_000, 1250).is_none());
        assert_eq!(pacer.pop_ready(1_010_000, 1250).unwrap().payload, "b");
        assert_eq!(pacer.pop_ready(1_020_000, 1250).unwrap().payload, "c");
        assert_eq!(pacer.stats().released, 3);
        assert_eq!(pacer.queued_bytes(), 0);
    }

    #[test]
    fn idle_earns_no_burst_credit() {
        let mut pacer = RtpPacer::new(1_000_000);
        assert!(pacer.enqueue(1, 1250, false, 0));
        assert_eq!(pacer.pop_ready(0, 1250).unwrap().payload, 1);
        // Ten idle seconds later: first packet immediate,
        // second still spaced a full interval.
        assert!(pacer.enqueue(2, 1250, false, 10_000_000));
        assert!(pacer.enqueue(3, 1250, false, 10_000_000));
        assert_eq!(pacer.pop_ready(10_000_000, 1250).unwrap().payload, 2);
        assert!(pacer.pop_ready(10_000_000, 1250).is_none());
        assert_eq!(pacer.next_release_us(), Some(10_010_000));
    }

    #[test]
    fn stale_non_keyframe_shed_keyframe_kept() {
        // Very slow rate: spacing 1 s per packet, bound 200 ms.
        let mut pacer = RtpPacer::new(10_000);
        assert!(pacer.enqueue("first", 1250, false, 0));
        assert!(!pacer.enqueue("stale", 1250, false, 0));
        assert!(pacer.enqueue("key", 1250, true, 0));
        assert_eq!(pacer.stats().dropped_stale, 1);
        assert_eq!(pacer.queued_packets(), 2);
    }

    #[test]
    fn pacing_rate_drains_frame_within_interval() {
        // 100 kbit/s target but a 25 KB keyframe at 30 fps:
        // rate must rise so the frame drains in 1/30 s.
        let rate = pacing_rate_bps(100_000, 25_000, 30);
        assert_eq!(rate, 25_000 * 8 * 30);
        // Small frame: headroom over target wins.
        assert_eq!(pacing_rate_bps(2_000_000, 1_000, 30), 3_000_000);
        assert!(pacing_rate_bps(0, 0, 0) >= 1);
    }

    #[test]
    fn inter_packet_delay_capped_by_spread_budget() {
        let delay = inter_packet_delay(
            1250,
            1_000_000,
            Duration::from_millis(25),
            Duration::from_millis(33),
        );
        assert_eq!(delay, Duration::from_millis(8));
        assert_eq!(
            inter_packet_delay(
                1250,
                1_000_000,
                Duration::from_millis(33),
                Duration::from_millis(33)
            ),
            Duration::ZERO
        );
    }

    #[test]
    fn clear_resets_schedule() {
        let mut pacer = RtpPacer::new(10_000);
        assert!(pacer.enqueue(1, 1250, false, 0));
        pacer.clear();
        assert_eq!(pacer.queued_packets(), 0);
        assert!(pacer.enqueue(2, 1250, false, 5_000));
        assert_eq!(pacer.next_release_us(), Some(5_000));
    }
}
