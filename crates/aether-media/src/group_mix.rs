//! Group-call media mixing core: remote-audio mixing and
//! per-leg video tiles for the mesh group call.
//!
//! The mesh has no SFU, so every phone receives one Opus
//! stream per remote participant and must mix them locally
//! before the speaker, and decode one VP8 stream per remote
//! participant into that participant's tile. This module is
//! the deterministic part of that:
//!
//! - [`AudioMixer`]: one bounded frame queue per peer
//!   (48 kHz stereo, 20 ms frames — the pipeline's Opus
//!   format). [`AudioMixer::mix_frame`] pops at most one
//!   frame per peer, sums with headroom gain and soft
//!   clipping, and returns one frame for the speaker. A peer
//!   that runs ahead drops its oldest frames (counted, never
//!   unbounded latency); a peer that falls behind simply
//!   contributes silence for that tick — mixing never waits
//!   on the slowest leg.
//! - [`rms_level`]: the level measure fed to the group
//!   core's active-speaker tracking, for remote peers and
//!   the local microphone alike.
//! - [`TileStore`]: the latest decoded frame per remote
//!   peer, with a generation counter per tile so the UI
//!   repaints only tiles that actually changed.
//!
//! Per-peer volume is applied here (ramped, soft-clipped
//! — see `audio_quality::apply_gain_ramp`), so one loud
//! participant can be turned down without touching the
//! others. Jitter buffering and loss concealment happen
//! before the mixer, per leg (`audio_quality::JitterBuffer`
//! in the pipeline's leg loops); this queue is only the
//! 20 ms tick alignment. Honest limits: plain sum mixing,
//! no echo cancellation between legs (the mic-path
//! residual suppressor covers the local speaker→mic path).
//!
//! The call itself has no participant cap, but per-source
//! state on this phone is a device resource: the mixer
//! and tile store bound how many distinct sources they
//! hold ([`MAX_MIXER_PEERS`] / [`MAX_TILE_PEERS`], evicting
//! the quietest / least-recently-updated source) and
//! reject oversized ids/frames, so a peer minting source
//! tags — or a roster far beyond what one phone can
//! decode — cannot grow these maps until OOM. Sources
//! beyond the bound are not mixed/shown on this device;
//! the call and everyone else's audio continue.

use std::collections::{BTreeMap, VecDeque};

use crate::audio_quality::{apply_gain_ramp, clamp_gain};
use crate::pipeline::OPUS_FRAME_SAMPLES_STEREO;
use crate::spatial::{SpatialVoice, seat_for};
use crate::video::VideoFrame;

/// Frames buffered per peer before the oldest is dropped:
/// 5 × 20 ms = 100 ms of jitter headroom. More would trade
/// lip-sync and responsiveness for smoothness; a mesh leg
/// that is consistently later than that is a bad leg, and
/// dropping keeps it from dragging everyone else late.
pub const MIXER_QUEUE_FRAMES: usize = 5;

/// Distinct sources the mixer holds at once (queue +
/// spatial state each). Past this, the quietest source
/// is evicted for a new one: 256 queues × 5 frames ×
/// 1920 samples is ~5 MiB, and mixing more simultaneous
/// voices than this is not intelligible anyway. This
/// bounds per-source allocation on this device; it is
/// not a call participant cap.
pub const MAX_MIXER_PEERS: usize = 256;
/// Distinct tiles the store holds at once. Decoded tiles
/// are the largest per-source allocation in the call
/// (megabytes each at 4K); past this the
/// least-recently-updated tile is evicted. The UI only
/// ever displays `video_subscriptions`' bounded tile
/// set, so retaining every source ever decoded is waste
/// and, under churn, a leak.
pub const MAX_TILE_PEERS: usize = 64;
/// Largest decoded tile frame retained: 3840×2160 RGBA.
/// A larger frame is not a rung this pipeline produces;
/// storing it would let one source pin unbounded memory.
pub const MAX_TILE_FRAME_BYTES: usize = 3840 * 2160 * 4;

/// Whether `peer_id` may key per-source state: non-empty
/// and taggable as a relay source (see
/// `relay_tree::valid_relay_peer_id`).
fn valid_source_id(peer_id: &str) -> bool {
    crate::relay_tree::valid_relay_peer_id(peer_id)
}

/// RMS level of interleaved PCM, normalised to 0.0..=1.0
/// against full-scale i16. Empty input is silence (0.0),
/// never NaN.
#[must_use]
pub fn rms_level(pcm: &[i16]) -> f32 {
    if pcm.is_empty() {
        return 0.0;
    }
    let sum: f64 = pcm
        .iter()
        .map(|&sample| {
            let normalised = f64::from(sample) / f64::from(i16::MAX);
            normalised * normalised
        })
        .sum();
    // RMS of normalised samples is in 0..=1; a frame length
    // is far below f64's exact-integer range.
    #[expect(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
    let level = (sum / pcm.len() as f64).sqrt() as f32;
    level.clamp(0.0, 1.0)
}

/// Soft-clip one summed sample: linear near zero, smoothly
/// saturating toward full scale. Hard clipping a sum of
/// voices sounds harsh; this keeps two loud speakers
/// intelligible instead of square-waved.
fn soft_clip(sum: i64) -> i16 {
    // i64 throughout: with no participant cap the summed
    // sample count is unbounded, and an i32 sum would
    // overflow (panic in debug, wrap in release) once
    // enough full-scale voices mixed at once.
    // tanh: linear near zero (tanh x ≈ x, so quiet mixes
    // keep their level) and smoothly saturating at full
    // scale. The previous x/(1+|x|) halved a full-scale
    // sum (-6 dB), so two loud voices mixed *quieter*
    // than one voice alone after the 1/sqrt(n) headroom.
    #[expect(clippy::cast_precision_loss)]
    let x = sum as f64 / f64::from(i16::MAX);
    let y = x.tanh();
    #[expect(clippy::cast_possible_truncation)] // |y| < 1, scaled to i16 range
    let sample = (y * f64::from(i16::MAX)) as i32;
    i16::try_from(sample.clamp(i32::from(i16::MIN), i32::from(i16::MAX))).unwrap_or(0)
}

struct PeerQueue {
    frames: VecDeque<Vec<i16>>,
    level: f32,
    dropped: u64,
    /// Per-peer volume: target gain and the gain the
    /// last mixed frame ended at (for click-free ramps).
    gain: f32,
    previous_gain: f32,
    /// Whether any frame has been mixed yet; a volume
    /// set before the first frame applies immediately
    /// instead of ramping from unity.
    started: bool,
    /// Spatial-room rendering state (delay line + pan
    /// ramp) for this peer's seat.
    spatial: SpatialVoice,
}

impl Default for PeerQueue {
    fn default() -> Self {
        Self {
            frames: VecDeque::new(),
            level: 0.0,
            dropped: 0,
            gain: 1.0,
            previous_gain: 1.0,
            started: false,
            spatial: SpatialVoice::new(),
        }
    }
}

/// Remote-audio mixer: one bounded queue per peer, mixed
/// 20 ms at a time. Not internally synchronised — the
/// pipeline holds it behind a mutex; push and mix are both
/// O(frame) and never block.
#[derive(Default)]
pub struct AudioMixer {
    peers: BTreeMap<String, PeerQueue>,
    mixed_frames: u64,
    /// Spatial audio rooms on/off (see `spatial`).
    spatial_audio: bool,
}

impl AudioMixer {
    /// Empty mixer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue one decoded 48 kHz stereo frame from `peer_id`.
    /// Frames of the wrong length are normalised (truncated /
    /// silence-padded) to one Opus frame, matching the mic
    /// path, so a misbehaving decoder cannot desync the mix.
    /// When the peer's queue is full the oldest frame drops
    /// (counted in [`Self::dropped_frames`]).
    pub fn push(&mut self, peer_id: &str, pcm: &[i16]) {
        if !valid_source_id(peer_id) {
            return;
        }
        // Normalise into an exact-size frame: resizing the
        // caller's Vec in place would retain its capacity,
        // so one oversized buffer per queued frame could
        // pin far more than a frame's worth of memory.
        let mut frame = vec![0_i16; OPUS_FRAME_SAMPLES_STEREO];
        let take = pcm.len().min(OPUS_FRAME_SAMPLES_STEREO);
        frame[..take].copy_from_slice(&pcm[..take]);
        let pcm = frame;
        let level = rms_level(&pcm);
        if !self.peers.contains_key(peer_id) && self.peers.len() >= MAX_MIXER_PEERS {
            self.evict_quietest();
        }
        let queue = self.peers.entry(peer_id.to_string()).or_default();
        queue.level = level;
        if queue.frames.len() >= MIXER_QUEUE_FRAMES {
            queue.frames.pop_front();
            queue.dropped = queue.dropped.saturating_add(1);
        }
        queue.frames.push_back(pcm);
    }

    /// Evict the quietest source (empty queue first, then
    /// lowest level, peer id breaks ties) to make room at
    /// [`MAX_MIXER_PEERS`]. Deterministic for a given
    /// mixer state.
    fn evict_quietest(&mut self) {
        let victim = self
            .peers
            .iter()
            .min_by(|(a_id, a), (b_id, b)| {
                b.frames
                    .is_empty()
                    .cmp(&a.frames.is_empty())
                    .then_with(|| {
                        a.level
                            .partial_cmp(&b.level)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .then_with(|| a_id.cmp(b_id))
            })
            .map(|(peer_id, _)| peer_id.clone());
        if let Some(victim) = victim {
            self.peers.remove(&victim);
        }
    }

    /// Mix one 20 ms frame from every peer that has one
    /// queued. `None` when nobody has audio — the caller
    /// plays nothing rather than silence, so the speaker
    /// stream idles instead of being fed zeros.
    pub fn mix_frame(&mut self) -> Option<Vec<i16>> {
        // Seats come from the whole known roster (sorted
        // peer id), not just who is talking this tick, so
        // a voice does not jump seats when others pause.
        let roster = self.peers.len();
        let spatial = self.spatial_audio;
        let active: Vec<Vec<i16>> = self
            .peers
            .values_mut()
            .enumerate()
            .filter_map(|(index, queue)| {
                let Some(mut frame) = queue.frames.pop_front() else {
                    // No frame this tick: decay the reported
                    // level toward silence. A peer who stops
                    // sending must not keep reporting their
                    // last loud level to active-speaker
                    // tracking forever.
                    queue.level *= 0.75;
                    return None;
                };
                // Per-peer volume, ramped from the last
                // frame's ending gain: no clicks, and a
                // muted peer (gain 0) contributes silence
                // without leaving the mix.
                apply_gain_ramp(&mut frame, queue.previous_gain, queue.gain);
                queue.previous_gain = queue.gain;
                queue.started = true;
                if spatial {
                    queue.spatial.render(&mut frame, seat_for(index, roster));
                }
                Some(frame)
            })
            .collect();
        if active.is_empty() {
            return None;
        }
        self.mixed_frames = self.mixed_frames.saturating_add(1);
        if active.len() == 1 {
            // One talker: pass through (per-peer volume
            // already applied above; at unity gain that is
            // untouched) so a 2-person group sounds exactly
            // like the 1:1 path.
            return active.into_iter().next();
        }
        // Headroom: scale by 1/sqrt(n) so uncorrelated voices
        // keep roughly constant loudness, then soft-clip the
        // peaks the scaling cannot prevent.
        #[expect(clippy::cast_precision_loss)] // n <= MAX_MIXER_PEERS
        let gain = 1.0 / (active.len() as f64).sqrt();
        let mut mixed = vec![0i16; OPUS_FRAME_SAMPLES_STEREO];
        for (index, out) in mixed.iter_mut().enumerate() {
            let sum: i64 = active
                .iter()
                .map(|frame| i64::from(frame.get(index).copied().unwrap_or(0)))
                .sum();
            #[expect(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
            let scaled = (sum as f64 * gain) as i64;
            *out = soft_clip(scaled);
        }
        Some(mixed)
    }

    /// Set one peer's volume gain (0.0 mute …
    /// `MAX_PEER_GAIN` boost, clamped). Works before the
    /// peer's first frame arrives — the queue is created
    /// so the setting is not lost.
    pub fn set_peer_volume(&mut self, peer_id: &str, gain: f32) {
        if !valid_source_id(peer_id) {
            return;
        }
        if !self.peers.contains_key(peer_id) && self.peers.len() >= MAX_MIXER_PEERS {
            // A volume preset must not evict an actively
            // talking source; only an idle queue may go.
            let idle = self
                .peers
                .iter()
                .find(|(_, queue)| queue.frames.is_empty())
                .map(|(peer_id, _)| peer_id.clone());
            match idle {
                Some(victim) => {
                    self.peers.remove(&victim);
                }
                None => return,
            }
        }
        let queue = self.peers.entry(peer_id.to_string()).or_default();
        queue.gain = clamp_gain(gain);
        if !queue.started {
            queue.previous_gain = queue.gain;
        }
    }

    /// One peer's current volume gain (1.0 if never set).
    #[must_use]
    pub fn peer_volume(&self, peer_id: &str) -> f32 {
        self.peers.get(peer_id).map_or(1.0, |queue| queue.gain)
    }

    /// Turn spatial audio rooms on/off. Takes effect on
    /// the next mixed frame; pan ramps make the switch
    /// click-free.
    pub fn set_spatial_audio(&mut self, enabled: bool) {
        self.spatial_audio = enabled;
    }

    /// Whether spatial audio rooms are on.
    #[must_use]
    pub fn spatial_audio(&self) -> bool {
        self.spatial_audio
    }

    /// Latest RMS level per peer (0.0..=1.0), for the group
    /// core's active-speaker tracking.
    #[must_use]
    pub fn levels(&self) -> Vec<(String, f32)> {
        self.peers
            .iter()
            .map(|(peer_id, queue)| (peer_id.clone(), queue.level))
            .collect()
    }

    /// Forget a peer (leg left / failed): queued audio and
    /// level are dropped so a departed voice cannot linger
    /// in the mix.
    pub fn remove_peer(&mut self, peer_id: &str) {
        self.peers.remove(peer_id);
    }

    /// Peers with a queue (audio seen at least once).
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Frames mixed so far (ticks that produced audio).
    #[must_use]
    pub fn mixed_frames(&self) -> u64 {
        self.mixed_frames
    }

    /// Oldest-frame drops across all peers (jitter overflow).
    #[must_use]
    pub fn dropped_frames(&self) -> u64 {
        self.peers
            .values()
            .fold(0_u64, |total, queue| total.saturating_add(queue.dropped))
    }
}

/// Latest decoded video frame per remote peer, with a
/// per-tile generation counter. The UI asks for tiles in
/// the group core's tile order (active speaker first) and
/// repaints a tile only when its generation moved.
#[derive(Default)]
pub struct TileStore {
    /// peer id -> (frame, generation, last-set tick).
    tiles: BTreeMap<String, (VideoFrame, u64, u64)>,
    tick: u64,
}

impl TileStore {
    /// Empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Store `peer_id`'s newest decoded frame; returns the
    /// tile's new generation. Invalid source ids, empty
    /// dimensions, oversized frames
    /// ([`MAX_TILE_FRAME_BYTES`]) and absurd format labels
    /// are refused — the existing tile (if any) is kept
    /// and its generation returned, `0` when there is
    /// none — so one source cannot pin unbounded decoded
    /// memory. Past [`MAX_TILE_PEERS`] distinct tiles the
    /// least-recently-updated tile is evicted.
    pub fn set(&mut self, peer_id: &str, frame: VideoFrame) -> u64 {
        if !valid_source_id(peer_id)
            || frame.width == 0
            || frame.height == 0
            || frame.data.is_empty()
            || frame.data.len() > MAX_TILE_FRAME_BYTES
            || frame.format.len() > 32
        {
            return self.tiles.get(peer_id).map_or(0, |entry| entry.1);
        }
        self.tick = self.tick.saturating_add(1);
        let tick = self.tick;
        // No clone of the incoming frame on first insert:
        // a decoded tile can be megabytes at 4K.
        if let Some(entry) = self.tiles.get_mut(peer_id) {
            entry.0 = frame;
            entry.1 = entry.1.saturating_add(1);
            entry.2 = tick;
            entry.1
        } else {
            if self.tiles.len() >= MAX_TILE_PEERS {
                let victim = self
                    .tiles
                    .iter()
                    .min_by(|(a_id, a), (b_id, b)| a.2.cmp(&b.2).then_with(|| a_id.cmp(b_id)))
                    .map(|(peer_id, _)| peer_id.clone());
                if let Some(victim) = victim {
                    self.tiles.remove(&victim);
                }
            }
            self.tiles.insert(peer_id.to_string(), (frame, 1, tick));
            1
        }
    }

    /// One peer's latest frame + generation, if any decoded.
    #[must_use]
    pub fn get(&self, peer_id: &str) -> Option<(&VideoFrame, u64)> {
        self.tiles.get(peer_id).map(|(frame, seq, _)| (frame, *seq))
    }

    /// Peers with a decoded tile, sorted.
    #[must_use]
    pub fn peers(&self) -> Vec<String> {
        self.tiles.keys().cloned().collect()
    }

    /// Drop a peer's tile (leg left): the UI must not keep
    /// showing a departed participant's last frame as live.
    pub fn remove_peer(&mut self, peer_id: &str) {
        self.tiles.remove(peer_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(value: i16) -> Vec<i16> {
        vec![value; OPUS_FRAME_SAMPLES_STEREO]
    }

    #[test]
    fn single_peer_passes_through_untouched() {
        let mut mixer = AudioMixer::new();
        mixer.push("a", &frame(12_000));
        assert_eq!(mixer.mix_frame(), Some(frame(12_000)));
        assert_eq!(mixer.mix_frame(), None);
        assert_eq!(mixer.mixed_frames(), 1);
    }

    #[test]
    fn two_peers_sum_with_headroom_and_never_clip_hard() {
        let mut mixer = AudioMixer::new();
        mixer.push("a", &frame(30_000));
        mixer.push("b", &frame(30_000));
        let output = mixer.mix_frame().unwrap();
        // Louder than one voice, below full scale, no wrap.
        assert!(output.iter().all(|&s| s > 20_000 && s < i16::MAX));
        // Opposite phases cancel.
        mixer.push("a", &frame(10_000));
        mixer.push("b", &frame(-10_000));
        assert!(mixer.mix_frame().unwrap().iter().all(|&s| s == 0));
    }

    #[test]
    fn queue_is_bounded_and_drops_are_counted() {
        let mut mixer = AudioMixer::new();
        for i in 0..(MIXER_QUEUE_FRAMES + 3) {
            mixer.push("a", &frame(i16::try_from(i).unwrap()));
        }
        assert_eq!(mixer.dropped_frames(), 3);
        // Oldest surviving frame is the 4th pushed (value 3).
        assert_eq!(mixer.mix_frame().unwrap()[0], 3);
    }

    #[test]
    fn per_peer_volume_mutes_and_boosts_independently() {
        let mut mixer = AudioMixer::new();
        mixer.set_peer_volume("loud", 0.0);
        assert_eq!(mixer.peer_volume("loud"), 0.0);
        assert_eq!(mixer.peer_volume("never-set"), 1.0);
        mixer.push("loud", &frame(20_000));
        mixer.push("quiet", &frame(1_000));
        let output = mixer.mix_frame().unwrap();
        // Loud peer muted: only the quiet voice remains
        // (headroom-scaled), nowhere near the loud level.
        assert!(output.iter().all(|s| s.abs() < 2_000), "{output:?}");
        // Boost is clamped, never wrapping.
        mixer.set_peer_volume("quiet", 99.0);
        assert_eq!(
            mixer.peer_volume("quiet"),
            crate::audio_quality::MAX_PEER_GAIN
        );
        mixer.push("quiet", &frame(30_000));
        let boosted = mixer.mix_frame().unwrap();
        assert!(boosted[0] < 30_000);
        assert!(*boosted.last().unwrap() > 30_000);
        mixer.push("quiet", &frame(30_000));
        let boosted = mixer.mix_frame().unwrap();
        assert!(boosted.iter().all(|s| *s >= 30_000));
        assert!(*boosted.last().unwrap() > 30_000);
    }

    #[test]
    fn levels_and_removal() {
        let mut mixer = AudioMixer::new();
        mixer.push("loud", &frame(16_384));
        mixer.push("quiet", &frame(0));
        let levels = mixer.levels();
        assert!(levels.iter().any(|(p, l)| p == "loud" && *l > 0.4));
        assert!(levels.iter().any(|(p, l)| p == "quiet" && *l == 0.0));
        mixer.remove_peer("loud");
        assert_eq!(mixer.peer_count(), 1);
        // Wrong-length frames are normalised, not rejected.
        mixer.push("quiet", &[100; 10]);
        assert_eq!(mixer.mix_frame().unwrap().len(), OPUS_FRAME_SAMPLES_STEREO);
    }

    #[test]
    fn rms_level_bounds() {
        assert_eq!(rms_level(&[]), 0.0);
        assert_eq!(rms_level(&frame(0)), 0.0);
        assert!(rms_level(&frame(i16::MAX)) > 0.99);
    }

    #[test]
    fn spatial_room_seats_voices_apart() {
        // Two talkers, spatial on: "a" seats left, "b"
        // right, so the mix leans both ways at once —
        // each ear dominated by its own side's voice.
        // Distinct levels make the sides identifiable.
        let mut mixer = AudioMixer::new();
        mixer.set_spatial_audio(true);
        assert!(mixer.spatial_audio());
        for _ in 0..3 {
            mixer.push("a", &frame(12_000));
            mixer.push("b", &frame(4_000));
            let output = mixer.mix_frame().unwrap();
            // Last pair: delay lines are full by now.
            let left = i32::from(output[output.len() - 2]);
            let right = i32::from(output[output.len() - 1]);
            assert!(left > right, "left seat louder: {left} vs {right}");
            assert!(right > 0, "right seat still present: {right}");
        }
        // Off again: plain sum, both ears equal.
        mixer.set_spatial_audio(false);
        mixer.push("a", &frame(12_000));
        mixer.push("b", &frame(4_000));
        let output = mixer.mix_frame().unwrap();
        assert_eq!(output[output.len() - 2], output[output.len() - 1]);
    }

    #[test]
    fn soft_clip_handles_unbounded_voice_sums() {
        // Far past i32 range: saturates, never wraps/panics.
        assert!(soft_clip(i64::from(i32::MAX) * 4) > 30_000);
        assert!(soft_clip(i64::from(i32::MIN) * 4) < -30_000);
        assert_eq!(soft_clip(0), 0);
    }

    #[test]
    fn mixer_bounds_sources_and_decays_stale_levels() {
        let mut mixer = AudioMixer::new();
        // Invalid source ids never allocate a queue.
        mixer.push("", &frame(10_000));
        mixer.push(&"x".repeat(256), &frame(10_000));
        mixer.set_peer_volume(&"x".repeat(256), 0.0);
        assert_eq!(mixer.peer_count(), 0);
        // Distinct sources are bounded; the quietest is
        // evicted for a new talker.
        for i in 0..MAX_MIXER_PEERS {
            mixer.push(&format!("peer{i:04}"), &frame(0));
        }
        assert_eq!(mixer.peer_count(), MAX_MIXER_PEERS);
        mixer.push("new-talker", &frame(20_000));
        assert_eq!(mixer.peer_count(), MAX_MIXER_PEERS);
        assert!(mixer.levels().iter().any(|(peer, _)| peer == "new-talker"));
        // A source that stops sending decays to silence
        // instead of reporting its last loud level forever.
        let mut mixer = AudioMixer::new();
        mixer.push("loud", &frame(30_000));
        let _ = mixer.mix_frame();
        let before = mixer.levels()[0].1;
        assert!(before > 0.8);
        for _ in 0..20 {
            assert!(mixer.mix_frame().is_none());
        }
        assert!(mixer.levels()[0].1 < 0.01);
    }

    #[test]
    fn tile_store_bounds_sources_and_frame_size() {
        let small = VideoFrame {
            width: 2,
            height: 2,
            format: "RGBA".to_string(),
            data: vec![0; 16],
        };
        let mut tiles = TileStore::new();
        for i in 0..MAX_TILE_PEERS {
            assert_eq!(tiles.set(&format!("peer{i:03}"), small.clone()), 1);
        }
        assert_eq!(tiles.peers().len(), MAX_TILE_PEERS);
        // Refresh peer001, then a new tile evicts the
        // least-recently-updated (peer000), not peer001.
        assert_eq!(tiles.set("peer001", small.clone()), 2);
        assert_eq!(tiles.set("new-peer", small.clone()), 1);
        assert_eq!(tiles.peers().len(), MAX_TILE_PEERS);
        assert!(tiles.get("peer000").is_none());
        assert!(tiles.get("peer001").is_some());
        // Oversized / malformed frames are refused and the
        // existing tile survives.
        let huge = VideoFrame {
            width: 3840,
            height: 2160,
            format: "RGBA".to_string(),
            data: vec![0; MAX_TILE_FRAME_BYTES + 1],
        };
        assert_eq!(tiles.set("peer001", huge), 2);
        assert_eq!(tiles.get("peer001").unwrap().0.data.len(), 16);
        assert_eq!(tiles.set("", small), 0);
    }

    #[test]
    fn tile_store_generations_and_removal() {
        let mut tiles = TileStore::new();
        let frame = VideoFrame {
            width: 2,
            height: 2,
            format: "RGBA".to_string(),
            data: vec![0; 16],
        };
        assert_eq!(tiles.set("a", frame.clone()), 1);
        assert_eq!(tiles.set("a", frame.clone()), 2);
        assert_eq!(tiles.set("b", frame), 1);
        assert_eq!(tiles.peers(), vec!["a".to_string(), "b".to_string()]);
        assert_eq!(tiles.get("a").unwrap().1, 2);
        tiles.remove_peer("a");
        assert!(tiles.get("a").is_none());
    }
}
