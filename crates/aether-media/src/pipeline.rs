//! Call media pipeline: wires the real capture/playback backends
//! into one call's WebRTC tracks.
//!
//! What runs, once started:
//!
//! - Microphone thread: [`MicSource::capture_frame`] (20 ms PCM)
//!   -> resample to 48 kHz stereo -> Opus encode -> one RTP
//!   packet (`payload type 111`, the default-codec Opus PT)
//!   per frame -> `TrackLocalStaticRTP::write_rtp` on the audio
//!   track. Mute skips the encode/send but keeps draining the
//!   microphone so un-muting is instant.
//! - Remote-audio task: the [`RemoteTrackSink`] receiver ->
//!   Opus decode -> resample to the speaker's negotiated format
//!   -> [`SpeakerSink::play_pcm`]. The same task reassembles the
//!   sink's `"video"` payloads into VP8 frames, but the frames
//!   are decoded on a separate video decode task (see
//!   `remote_video_decode_loop`) — a slow video decode must
//!   never stall the 20 ms audio frames this task is draining,
//!   or a video call's audio starves behind its own video.
//! - Camera thread: [`VideoCapture`] (or [`ScreenCapture`] while
//!   screen sharing) -> the latest frame is kept as the local
//!   preview ([`MediaPipeline::local_preview_png`], RGBA PNG for
//!   the UI's self-view). The same frames are also VP8-encoded
//!   and sent on the call's video track as RFC 7741 packets
//!   (`Vp8Encoder` + `Vp8Payloader`, one keyframe every 5 s on
//!   desktop, every 1 s on Android — the pure-Rust encoder on
//!   desktop, the `MediaCodec` hardware encoder on Android).
//!   Camera-off stops the source; toggling screen share
//!   switches the source (and forces a keyframe).
//! - Remote video: the sink's `"video"` payloads are reassembled
//!   into VP8 frames (in the remote-audio task, in packet order)
//!   and decoded on the video decode task
//!   ([`MediaPipeline::remote_video_frame`], I420 on desktop,
//!   RGBA on Android, for the UI); a frame that arrives before
//!   any keyframe is counted as needs-keyframe and dropped; a
//!   corrupt frame is counted and dropped — neither ever
//!   produces a fake frame.
//!
//! Keyframe recovery (the PLI/FIR mechanism, carried over
//! slice7 RTCP feedback, with the authenticated
//! call-signalling channel as fallback): the
//! sequence/timestamp/marker-aware VP8 assembler
//! (`vp8_reorder`) NACKs missing fragments (responder
//! cache retransmits) and PLIs when a frame is abandoned
//! past the reorder deadline; the sender's PLI pump calls
//! [`MediaPipeline::request_local_keyframe`]. A receiver
//! whose decoder drops interframes also reports through
//! [`MediaPipeline::take_keyframe_request_due`] (throttled)
//! and the app sends `CallSignaling::KeyframeRequest` —
//! recovery in one round trip instead of waiting out the
//! encoder's periodic keyframe (every 5 s on desktop,
//! every 1 s on Android, still the backstop). RTCP
//! feedback is direct-leg only: relay-forwarded sources
//! share a leg track/SSRC with multiplexed per-source
//! sequence counters, so NACK/PLI there would be
//! misattributed (see `route_remote_video`). Audio over
//! WebRTC is complete; video transport is real on
//! desktop and on Android.
//!
//! When a backend is missing (no microphone, no speaker, no
//! camera), that leg is skipped and the failure is recorded in
//! [`MediaPipeline::last_error`] — the call itself still starts,
//! and the app can show the warning instead of pretending the
//! leg works.

use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use rtc::rtp::Packet as RtpPacket;
use rtc::rtp::header::Header as RtpHeader;
use webrtc::media_stream::Track;
use webrtc::media_stream::track_local::TrackLocal;
use webrtc::media_stream::track_local::static_rtp::TrackLocalStaticRTP;

use crate::adaptive::AdaptationDecision;
#[cfg(target_os = "android")]
use crate::android_vp8::{
    VP8_CLOCK_RATE, VP8_PAYLOAD_TYPE, VP8_RTP_MTU, Vp8Decoder, Vp8Encoder, Vp8FrameAssembler,
    parse_vp8_keyframe_dimensions,
};
use crate::audio::{
    MicSource,
    OPUS_SAMPLE_RATE,
    OpusAudio,
    SpeakerSink,
    create_mic,
    create_mic_named,
    create_speaker,
    create_speaker_named,
    opus_loss_percent, // slice7:
};
use crate::audio_quality::{
    EchoSuppressor, JitterBuffer, JitterStats, Playout, apply_gain_ramp, clamp_gain,
};
#[cfg(target_os = "android")]
use crate::capture::create_camera_back;
use crate::capture::{
    CaptureError, ScreenCapture, ScreenCaptureAdapter, VideoCapture, create_camera,
    create_screen_capture,
};

/// Camera selector for the back lens on Android (index 0 is the
/// front camera there; higher indices select by raw id, and the
/// back camera needs its own constructor). Never used on desktop.
#[cfg(target_os = "android")]
const CAMERA_BACK_INDEX: u32 = u32::MAX;

/// Next camera selector for a device with `count` cameras. One
/// camera (or none) keeps the current choice; otherwise wrap.
#[cfg(not(target_os = "android"))]
#[must_use]
fn next_camera_index(current: u32, count: usize) -> u32 {
    if count <= 1 {
        return current;
    }
    let count = u32::try_from(count).unwrap_or(u32::MAX);
    if current >= count {
        0
    } else {
        (current + 1) % count
    }
}
use crate::group_mix::{AudioMixer, TileStore, rms_level};
use crate::relay_tree::{tag_payload, untag_payload};
use crate::rtp_pacer::{inter_packet_delay, pacing_rate_bps};
use crate::sframe::{SframeAuthorshipConfig, SframeContext};
#[cfg(target_os = "android")]
use crate::video::rgba_to_i420;
use crate::video::{VideoConfig, VideoFrame};
use crate::voice_processing::{VoiceProcessingToggles, VoiceProcessor}; // slice7:
#[cfg(not(target_os = "android"))]
use crate::vp8::{
    VP8_CLOCK_RATE, VP8_PAYLOAD_TYPE, VP8_RTP_MTU, Vp8DecodeError, Vp8Decoder, Vp8Encoder,
    Vp8FrameAssembler,
};
use crate::vp8_reorder::Vp8ReorderAssembler; // slice7:
use crate::webrtc::{RemoteTrackPayload, RemoteTrackSink};

/// RTP payload type for Opus in the default codec set.
pub const OPUS_PAYLOAD_TYPE: u8 = 111;
/// RTP timestamp step per 20 ms Opus frame at 48 kHz.
pub const OPUS_RTP_TIMESTAMP_STEP: u32 = 960;

/// Minimum spacing between accepted keyframe requests, in
/// both directions (asking and being asked). A keyframe is
/// the largest frame the encoder produces; one per second
/// recovers a lost reference fast without letting loss —
/// or a hostile peer — turn the stream into all keyframes.
pub const KEYFRAME_REQUEST_MIN_INTERVAL_MILLIS: u64 = 1_000;

/// `SFrame` kind byte for Opus audio payloads (bound into
/// the AEAD AAD, so audio cannot be spliced onto video).
pub const SFRAME_KIND_AUDIO: u8 = 1;
/// `SFrame` kind byte for VP8 video payloads.
pub const SFRAME_KIND_VIDEO: u8 = 2;

/// Resource bounds for group/relay state. A roster is
/// authenticated, but its size is still peer-influenced:
/// without caps, distinct legs/sources each allocate tracks,
/// decoders, assemblers (up to 8 MiB each) and tasks until
/// OOM. The caps are far above any call this device can
/// actually mix/forward; excess legs/sources are refused,
/// never queued.
const MAX_GROUP_LEGS: usize = 128;
const MAX_RELAY_NEIGHBORS: usize = 128;
const MAX_RELAY_ROSTER: usize = 4096;
const MAX_PEER_VOLUMES: usize = 4096;
const MAX_SOURCES_PER_LEG: usize = 128;
const MAX_PEER_ID_BYTES: usize = 1024;
/// Largest RTP payload the pipeline will process/forward
/// (matches the remote-track sink cap, plus relay tag /
/// `SFrame` overhead headroom for forwarding).
const MAX_PIPELINE_PAYLOAD_BYTES: usize = 32 * 1024;
/// Aggregate assembled-video cap across sources.
const MAX_TOTAL_ASSEMBLED_BYTES: usize = 64 * 1024 * 1024;
/// Bound on one track write: a wedged write must not hold
/// the mic thread (and the mute lock) or stall a remote
/// loop forever, past `stop`.
const TRACK_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

fn peer_id_ok(peer_id: &str) -> bool {
    !peer_id.is_empty() && peer_id.len() <= MAX_PEER_ID_BYTES
}

/// Write one RTP packet with a timeout, from a blocking
/// thread. Returns whether the write succeeded.
fn block_on_write_rtp(
    runtime: &tokio::runtime::Handle,
    track: &Arc<TrackLocalStaticRTP>,
    packet: RtpPacket,
) -> bool {
    let track = Arc::clone(track);
    runtime
        .block_on(async move {
            tokio::time::timeout(TRACK_WRITE_TIMEOUT, track.write_rtp(packet)).await
        })
        .is_ok_and(|result| result.is_ok())
}

/// Factory that builds a screen capturer (Android's
/// `MediaProjection` bridge) when the pipeline switches to screen
/// sharing.
pub type ScreenCaptureFactory =
    Arc<dyn Fn() -> std::result::Result<Box<dyn ScreenCapture>, CaptureError> + Send + Sync>;

/// Configuration for one pipeline.
pub struct PipelineConfig {
    /// Video configuration (quality preset -> capture size/fps).
    pub video: VideoConfig,
    /// Whether the call has video at all (audio-only calls pass
    /// `false` and get no camera thread).
    pub video_enabled: bool,
    /// The call's VP8 video track, when one was created. The
    /// camera thread VP8-encodes captured frames onto it (the
    /// pure-Rust encoder on desktop, the `MediaCodec` hardware
    /// encoder on Android). `None` means preview only, never a
    /// fake send.
    pub video_track: Option<Arc<TrackLocalStaticRTP>>,
    /// Factory for the screen capturer, when the app supplies
    /// one (Android's `MediaProjection` bridge). `None` means the
    /// default [`create_screen_capture`] (desktop xcap).
    pub screen_capture_factory: Option<ScreenCaptureFactory>,
    // slice7: user voice-processing toggles + selected
    // camera, consumed by the mic/video loops (settings
    // device/voice pickers were dead code before this).
    pub voice_processing: VoiceProcessingToggles,
    pub camera_index: u32,
    /// slice13: enumerated mic/speaker names from Settings
    /// (empty = system default). A named device that is gone
    /// falls back to the default with a recorded warning.
    pub mic_name: String,
    pub speaker_name: String,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            video: VideoConfig::default(),
            video_enabled: true,
            video_track: None,
            screen_capture_factory: None,
            voice_processing: VoiceProcessingToggles::default(), // slice7:
            camera_index: 0,                                     // slice7:
            mic_name: String::new(),                             // slice13
            speaker_name: String::new(),                         // slice13
        }
    }
}

/// One locally encoded media packet offered to the
/// volunteer-relay tap (see [`MediaPipeline::set_media_tap`]):
/// the exact RTP payload the WebRTC track carries, with its
/// sequence/timestamp/marker, so a relayed copy is
/// indistinguishable from the direct one at the receiver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayMediaPacket {
    /// `"audio"` (Opus) or `"video"` (VP8 fragment).
    pub kind: &'static str,
    /// RTP sequence number on the tap's own per-kind counter.
    pub sequence: u16,
    /// RTP timestamp of the frame this packet belongs to.
    pub timestamp: u32,
    /// RTP marker (last fragment of a video frame).
    pub marker: bool,
    /// Encoded codec payload (never raw PCM/RGBA).
    pub payload: Vec<u8>,
}

/// Callback receiving every locally encoded packet while a
/// volunteer call-relay session is armed. Must never block:
/// it runs on the mic/video capture threads.
pub type MediaTap = Arc<dyn Fn(RelayMediaPacket) + Send + Sync>;

/// Live counters for a pipeline.
#[derive(Clone, Copy, Debug, Default)]
pub struct PipelineStats {
    /// Opus RTP packets sent on the audio track.
    pub sent_audio_packets: u64,
    /// VP8 RTP packets sent on the video track.
    pub sent_video_packets: u64,
    /// VP8 frames sent on the video track.
    pub sent_video_frames: u64,
    /// Captured frames dropped because the encoder could not
    /// take them in time (never queued — a drop is a counter,
    /// not a freeze).
    pub video_frames_dropped: u64,
    /// Remote audio payloads received and decoded.
    pub remote_audio_frames: u64,
    /// Remote video payloads received (VP8, counted on arrival).
    pub remote_video_frames: u64,
    /// Remote video payload bytes received.
    pub remote_video_bytes: u64,
    /// Remote VP8 frames reassembled and decoded.
    pub remote_video_decoded: u64,
    /// Remote VP8 frames dropped as corrupt.
    pub remote_video_errors: u64,
    /// Remote VP8 interframes dropped for want of a keyframe.
    pub remote_video_needs_keyframe: u64,
    /// Microphone `capture_frame` failures. The mic loop
    /// retries after each one; a call with these and zero sent
    /// packets never produced outbound audio.
    pub mic_capture_errors: u64,
    /// Opus encode failures in the mic loop. The resampler's
    /// integer frame count is not always a valid Opus frame
    /// size, so frames are normalised to 20 ms before encoding
    /// (see [`opus_frame_20ms`]); this should stay 0.
    pub mic_encode_errors: u64,
    /// Remote Opus payloads that failed to decode.
    pub remote_audio_decode_errors: u64,
    /// Remote audio frames actually handed to the speaker.
    /// `remote_audio_frames` counts arrival + decode; this
    /// counts playback — the two differ when the speaker is
    /// missing or its writes fail.
    pub remote_audio_played: u64,
    /// Speaker `play_pcm` failures.
    pub speaker_playback_errors: u64,
    /// Completed remote VP8 frames dropped because the video
    /// decode task's queue was full. Video may drop frames;
    /// audio never waits on video.
    pub remote_video_decode_dropped: u64,
    /// Whether a microphone was opened.
    pub has_mic: bool,
    /// Whether a speaker was opened.
    pub has_speaker: bool,
    /// Extra mesh legs attached for a group call (0 in 1:1).
    pub group_legs: u64,
    /// Audio frames produced by the group mixer.
    pub group_mixed_frames: u64,
    /// RTP packets fanned out to extra group legs.
    pub group_fanout_packets: u64,
    /// RTP packets forwarded along relay-tree edges for
    /// other participants (packet copy, no re-encode).
    pub relay_forwarded_packets: u64,
    /// Adaptive ladder rung in effect (`None` until the first
    /// adaptation decision is applied).
    pub adaptive_rung: Option<usize>,
    /// Adaptive Opus target bitrate in bits per second
    /// (0 until adaptation runs).
    pub adaptive_audio_bps: u64,
    /// Adaptive VP8 target bitrate in bits per second
    /// (0 until adaptation runs / audio-only rung).
    pub adaptive_video_bps: u64,
    /// Lost remote audio frames concealed (Opus FEC/PLC)
    /// instead of leaving a hole in speech.
    pub remote_audio_concealed: u64,
    /// Measured remote-audio inter-arrival jitter, ms
    /// (primary leg; 0 until packets arrive).
    pub audio_jitter_ms: f32,
    /// Adaptive jitter-buffer target delay, ms (primary
    /// leg; grows under jitter, shrinks when calm).
    pub audio_target_delay_ms: u32,
    /// Mic frames where residual echo suppression
    /// engaged (gain below unity).
    pub echo_suppressed_frames: u64,
    /// Local payloads sealed with `SFrame` before the relay tag.
    pub sframe_sealed_packets: u64,
    /// Remote payloads opened with `SFrame` at this receiver.
    pub sframe_opened_packets: u64,
    /// Remote payloads dropped by `SFrame` (plaintext downgrade,
    /// tamper, re-attribution, replay, unknown epoch).
    pub sframe_dropped_packets: u64,
    /// Remote payloads whose per-frame Ed25519 authorship
    /// signature verified against the pinned author key.
    pub sframe_authorship_verified_packets: u64,
    /// Encoded packets offered to the volunteer-relay tap.
    pub relay_tap_packets: u64,
    /// Remote packets dropped as exact duplicates (the same
    /// packet arriving direct and via volunteer relay).
    pub duplicate_remote_packets: u64,
    // slice7: RTCP PLI sent to a remote video sender /
    // received from a peer (real RTCP, not signalling).
    pub pli_sent: u64,
    pub pli_received: u64,
}

/// The adaptation decision currently applied to this
/// pipeline, with the loss figure that accompanied it (the
/// mic loop feeds it to Opus FEC).
#[derive(Clone, Copy, Debug)]
pub struct AppliedAdaptation {
    /// The ladder decision.
    pub decision: AdaptationDecision,
    /// Measured packet loss in permille, when known.
    pub loss_permille: Option<u16>,
}

/// One call's media pipeline. Cheap to share (`Arc`); `stop`
/// is idempotent and the spawned threads exit on their own.
pub struct MediaPipeline {
    stop: Arc<AtomicBool>,
    muted: Arc<AtomicBool>,
    /// Serialises the mute flag with the mic loop's send: the
    /// loop holds this across mute-check → encode → `write_rtp`
    /// → sent-count, and [`Self::set_muted`] takes it to flip
    /// the flag. Without it a mute landing between the check and
    /// the send lets one last packet out after mute (and the
    /// sent-packet count can still move after `set_muted`
    /// returns). The capture itself stays outside the lock, so
    /// muting never stops the mic being drained.
    mute_lock: std::sync::Mutex<()>,
    camera_off: Arc<AtomicBool>,
    /// Selected camera for the video loop: 0 = default/front on
    /// Android, [`CAMERA_BACK_INDEX`] = back on Android, a
    /// listed camera index on desktop. Changed live by
    /// [`Self::switch_camera`]; the loop reopens the source.
    camera_index: AtomicU32,
    // slice6: full media gate (connected ∧ active ∧ ¬hold
    /// ∧ transport Live), computed by the call core and
    /// pushed here; capture loops send nothing while shut,
    /// whatever the individual mute/camera flags say.
    media_gate_open: Arc<AtomicBool>,
    // slice6: video thread started (at start, or later by
    /// `enable_video` after add-video consent).
    video_thread_started: AtomicBool,
    screen_sharing: Arc<AtomicBool>,
    local_preview: Arc<Mutex<Option<VideoFrame>>>,
    remote_video: Arc<Mutex<Option<VideoFrame>>>,
    /// Generation counter for the remote video frame: bumped
    /// every time a decoded remote frame is stored. The app's
    /// call-screen refresh watches it so the remote image is
    /// repainted the moment a new frame arrives, instead of at
    /// the fixed 500 ms poll (2 fps) that used to cap remote
    /// video.
    remote_video_seq: AtomicU64,
    sent_audio_packets: AtomicU64,
    sent_video_packets: AtomicU64,
    sent_video_frames: AtomicU64,
    video_frames_dropped: AtomicU64,
    remote_audio_frames: AtomicU64,
    remote_video_frames: AtomicU64,
    remote_video_bytes: AtomicU64,
    remote_video_decoded: AtomicU64,
    remote_video_errors: AtomicU64,
    remote_video_needs_keyframe: AtomicU64,
    /// A peer asked (authenticated signalling) for a fresh
    /// keyframe; consumed by the video loop on the next
    /// frame it actually sends.
    local_keyframe_requested: AtomicBool,
    /// Last accepted peer keyframe request, caller-supplied
    /// millis (0 = none): rate-limits a peer (or a replayed
    /// signal) forcing keyframe spam, which is the most
    /// expensive frame the encoder makes.
    last_local_keyframe_request_millis: AtomicU64,
    /// `remote_video_needs_keyframe` value already reported
    /// to the app as a due keyframe request.
    keyframe_need_reported: AtomicU64,
    /// Last due keyframe request handed to the app,
    /// caller-supplied millis (0 = none): the receiver-side
    /// throttle, so a burst of dropped interframes asks
    /// once, not per frame.
    last_keyframe_request_due_millis: AtomicU64,
    mic_capture_errors: AtomicU64,
    mic_encode_errors: AtomicU64,
    remote_audio_decode_errors: AtomicU64,
    remote_audio_played: AtomicU64,
    speaker_playback_errors: AtomicU64,
    remote_video_decode_dropped: AtomicU64,
    has_mic: AtomicBool,
    has_speaker: AtomicBool,
    last_error: Mutex<Option<String>>,
    /// The latest screen-share-specific failure, if any: the
    /// capture could not be opened, or it produced no frames
    /// (the user declined the system screen-capture dialog).
    /// `None` when sharing never failed or is not running. The
    /// app shows this on the call screen while sharing.
    screen_error: Mutex<Option<String>>,
    remote_task: Mutex<Option<tokio::task::AbortHandle>>,
    /// Abort handle for the remote-video decode task (see
    /// [`remote_video_decode_loop`]); aborted together with
    /// `remote_task` by [`Self::stop`].
    remote_video_task: Mutex<Option<tokio::task::AbortHandle>>,
    /// Group-call fan-out: extra audio tracks (one per extra
    /// mesh leg) the mic loop writes every encoded packet to,
    /// each with its own SSRC. Empty in a 1:1 call.
    fanout_audio: Arc<Mutex<Vec<FanoutAudioTrack>>>,
    /// Primary leg's audio track + SSRC, kept so relay
    /// forwarding can write other participants' streams
    /// onto it (the mic loop owns its own clone).
    primary_audio_track: Mutex<Option<(Arc<TrackLocalStaticRTP>, u32)>>,
    /// Primary leg's video track + SSRC, same purpose.
    primary_video_track: Mutex<Option<(Arc<TrackLocalStaticRTP>, u32)>>,
    /// Relay-tree state: local id + tree neighbours.
    /// Empty local id = relay mode off (1:1 / mesh).
    relay: Mutex<RelayState>,
    /// Packets forwarded for other participants.
    relay_forwarded_packets: AtomicU64,
    sframe_sealed_packets: AtomicU64,
    sframe_opened_packets: AtomicU64,
    sframe_dropped_packets: AtomicU64,
    sframe_authorship_verified_packets: AtomicU64,
    /// Group-call fan-out: extra video tracks with per-track
    /// RTP sequence state; the video sender encodes once and
    /// writes the same VP8 fragments to every track.
    fanout_video: Arc<Mutex<Vec<FanoutVideoTrack>>>,
    /// Remote-audio mixer for group legs (see `group_mix`).
    mixer: Arc<Mutex<AudioMixer>>,
    /// True once a group leg is attached: the primary leg's
    /// remote audio also routes through the mixer, so every
    /// voice reaches the speaker through one 20 ms tick
    /// instead of interleaved direct writes.
    group_mixing: Arc<AtomicBool>,
    /// Peer id the primary leg's audio/level/tile are filed
    /// under once group mixing starts.
    primary_peer: Mutex<String>,
    /// Latest decoded frame per remote group peer.
    tiles: Arc<Mutex<TileStore>>,
    /// Local microphone RMS level (active-speaker input).
    local_level: Mutex<f32>,
    /// Speaker handle shared with the mixer task.
    speaker: Mutex<Option<Arc<dyn SpeakerSink>>>,
    /// Abort handles for per-leg remote tasks, by peer.
    leg_tasks: Mutex<std::collections::BTreeMap<String, Vec<tokio::task::AbortHandle>>>,
    /// Whether the mixer tick task is running.
    mixer_task_started: AtomicBool,
    group_fanout_packets: AtomicU64,
    /// Weak-leg frame-drop for the primary leg (permille of
    /// delta frames shed; 0 = healthy). Set from the mesh
    /// budget's `weak_legs` — see `set_leg_frame_drops`.
    primary_frame_drop_permille: AtomicU16,
    /// Encoded frames seen, for the primary leg's
    /// deterministic drop pattern.
    primary_frame_index: AtomicU64,
    /// Delta frames shed on weak legs (primary + fan-out).
    weak_leg_frames_dropped: AtomicU64,
    /// Latest adaptive-quality decision; the mic and video
    /// loops read it every frame and reconfigure their
    /// encoders when it changes.
    adaptation: Mutex<Option<AppliedAdaptation>>,
    /// Per-peer volume gains by peer id (0.0 mute …
    /// 2.0 boost). The 1:1 path reads the primary peer's
    /// gain; group legs read theirs through the mixer,
    /// which `set_peer_volume` keeps in sync.
    peer_volumes: Mutex<std::collections::BTreeMap<String, f32>>,
    /// Residual echo suppressor on the mic path, fed
    /// every far-end frame handed to the speaker.
    echo: Arc<Mutex<EchoSuppressor>>,
    /// Concealed lost frames across all legs.
    remote_audio_concealed: AtomicU64,
    /// Latest primary-leg jitter-buffer counters.
    jitter_stats: Mutex<JitterStats>,
    /// Runtime the pipeline's tasks run on, kept so relay
    /// arming can start the mixer task even when no extra
    /// leg was ever attached.
    runtime: Mutex<Option<tokio::runtime::Handle>>,
    /// Volunteer call-relay tap (1:1 only; `None` normally).
    media_tap: Mutex<Option<MediaTap>>,
    tap_audio_sequence: AtomicU64,
    tap_video_sequence: AtomicU64,
    relay_tap_packets: AtomicU64,
    duplicate_remote_packets: AtomicU64,
    voice_processing: Mutex<VoiceProcessingToggles>, // slice7:
    pli_sent: AtomicU64,                             // slice7:
    pli_received: AtomicU64,                         // slice7:
    /// slice7: tracks (by `Arc` identity) that already
    /// have a PLI-receive pump, so re-adding a fan-out leg
    /// cannot stack pumps that double-count PLIs.
    pli_pump_tracks: Mutex<std::collections::BTreeSet<usize>>,
    /// Remote sink clone for relay injection
    /// ([`Self::inject_remote_media`]).
    remote_sink: Mutex<Option<RemoteTrackSink>>,
}

/// One extra leg's audio track in the capture fan-out /
/// relay registry, keyed by the leg's peer id so relay
/// forwarding can address exactly one neighbour.
struct FanoutAudioTrack {
    peer_id: String,
    track: Arc<TrackLocalStaticRTP>,
    ssrc: u32,
}

/// Relay-tree forwarding state (see `relay_tree`): who we
/// are, who our tree neighbours are, and the per
/// (target neighbour, source, kind) RTP sequence counters
/// forwarding rewrites — interleaved sources on one track
/// must each keep a contiguous sequence for the next
/// hop's jitter buffer / assembler.
#[derive(Default)]
struct RelayState {
    local_id: String,
    neighbors: std::collections::BTreeSet<String>,
    /// Media-source peer ids the app currently allows
    /// (joined, present participants — see
    /// `GroupCallSession::media_source_peer_ids` in
    /// `group_call.rs`). While relay mode is armed an
    /// empty roster allows *nobody*: fail closed, never a
    /// legacy fall-back to trusting the leg peer. An
    /// invented/left/stepped-away source id is refused
    /// before it can allocate decoder/replay/sequence
    /// state or be forwarded around the tree.
    roster: std::collections::BTreeSet<String>,
    sequences: std::collections::BTreeMap<(String, String, String), u16>,
    /// `SFrame` E2E context for this group call, when the
    /// host-distributed call secret has arrived. `None`
    /// before that (and in 1:1 calls): payloads travel
    /// tagged but unsealed inside per-leg DTLS-SRTP only.
    /// Once armed, sealing is mandatory — a seal failure
    /// drops the packet, never sends it plaintext — and
    /// unsealed remote payloads are refused, not decoded.
    sframe: Option<SframeContext>,
    /// Authorship configuration handed over before (or
    /// after) the `SFrame` context exists: applied when the
    /// context is created and immediately when already
    /// armed, so key-distribution order cannot silently
    /// leave authorship off.
    sframe_authorship: Option<SframeAuthorshipConfig>,
    /// Direct (1:1) `SFrame` mode: `(local_id, peer_id)`
    /// when this pipeline seals/opens untagged payloads
    /// under a secret derived from the pairwise hybrid
    /// session (see `sframe::derive_direct_call_secret`).
    /// Mutually exclusive with relay-tree mode on one
    /// pipeline: group and direct arming refuse each
    /// other's state rather than sealing one call's media
    /// under another call's key or source id.
    direct: Option<(String, String)>,
}

impl RelayState {
    /// slice6-falsify-fix (P0-3): the single source gate
    /// for both decode (`open_remote_codec`) and relay
    /// forwarding (`forward_relay_packet`).
    ///
    /// Relay armed (`local_id` set): the source must be on
    /// the app-supplied allowed-source roster, *including
    /// when the source is the leg peer itself*. The old
    /// `source == leg_peer` unconditional pass let a
    /// stepped-away / detached / reconnecting / kicked
    /// neighbour keep injecting and being forwarded under
    /// its own tag after `media_source_peer_ids` had
    /// already excluded it — the roster gate was bypassed
    /// by exactly the peer it most needed to stop.
    ///
    /// Relay unarmed is the explicit 1:1 exception: there
    /// is no roster, the only possible author is the leg
    /// peer, and a tagged source naming anyone else is an
    /// injection attempt. (Direct-SFrame 1:1 mode is
    /// checked separately in `open_remote_codec` and never
    /// reaches this gate.)
    fn source_allowed(&self, leg_peer: &str, source: &str) -> bool {
        if self.local_id.is_empty() {
            source == leg_peer
        } else {
            source != self.local_id && self.roster.contains(source)
        }
    }
}

/// One extra video track in the group fan-out, with its own
/// RTP sequence counter (SSRCs and sequences are per-track;
/// timestamps and payloads are shared with the primary).
struct FanoutVideoTrack {
    peer_id: String,
    track: Arc<TrackLocalStaticRTP>,
    ssrc: u32,
    sequence: u16,
    /// Weak-leg shed fraction (permille of delta frames).
    drop_permille: u16,
    /// Frames seen on this leg, for the drop pattern.
    frame_index: u64,
    /// RTP timestamp of the frame being written; a change
    /// starts a new frame and a new drop decision, so a
    /// shed frame loses every fragment, never half of one.
    current_timestamp: Option<u32>,
    /// Whether the current frame is being shed.
    dropping_current: bool,
}

/// Deterministic Bresenham shed pattern: exactly
/// `permille`/1000 of frames, spread evenly, no RNG state.
/// Keyframes are never shed — the caller checks that first.
#[must_use]
pub fn should_drop_frame(frame_index: u64, permille: u16) -> bool {
    let permille = u128::from(permille.min(1000));
    (u128::from(frame_index) + 1) * permille / 1000 > u128::from(frame_index) * permille / 1000
}

impl MediaPipeline {
    /// A pipeline with every counter at zero and no threads,
    /// tasks or backends opened yet: `start` spawns onto it,
    /// the tests drive the loops against it directly.
    fn new_idle() -> Self {
        Self {
            stop: Arc::new(AtomicBool::new(false)),
            muted: Arc::new(AtomicBool::new(false)),
            mute_lock: std::sync::Mutex::new(()),
            camera_off: Arc::new(AtomicBool::new(false)),
            camera_index: AtomicU32::new(0),
            // slice6-falsify-fix: gate starts SHUT. The old
            // default-open let capture send from pipeline
            // birth until the first poll pushed a verdict
            // (pre-connect / hold / stepped-away leak).
            media_gate_open: Arc::new(AtomicBool::new(false)),
            video_thread_started: AtomicBool::new(false), // slice6
            screen_sharing: Arc::new(AtomicBool::new(false)),
            local_preview: Arc::new(Mutex::new(None)),
            remote_video: Arc::new(Mutex::new(None)),
            remote_video_seq: AtomicU64::new(0),
            sent_audio_packets: AtomicU64::new(0),
            sent_video_packets: AtomicU64::new(0),
            sent_video_frames: AtomicU64::new(0),
            video_frames_dropped: AtomicU64::new(0),
            remote_audio_frames: AtomicU64::new(0),
            remote_video_frames: AtomicU64::new(0),
            remote_video_bytes: AtomicU64::new(0),
            remote_video_decoded: AtomicU64::new(0),
            remote_video_errors: AtomicU64::new(0),
            remote_video_needs_keyframe: AtomicU64::new(0),
            local_keyframe_requested: AtomicBool::new(false),
            last_local_keyframe_request_millis: AtomicU64::new(0),
            keyframe_need_reported: AtomicU64::new(0),
            last_keyframe_request_due_millis: AtomicU64::new(0),
            mic_capture_errors: AtomicU64::new(0),
            mic_encode_errors: AtomicU64::new(0),
            remote_audio_decode_errors: AtomicU64::new(0),
            remote_audio_played: AtomicU64::new(0),
            speaker_playback_errors: AtomicU64::new(0),
            remote_video_decode_dropped: AtomicU64::new(0),
            has_mic: AtomicBool::new(false),
            has_speaker: AtomicBool::new(false),
            last_error: Mutex::new(None),
            screen_error: Mutex::new(None),
            remote_task: Mutex::new(None),
            remote_video_task: Mutex::new(None),
            fanout_audio: Arc::new(Mutex::new(Vec::new())),
            primary_audio_track: Mutex::new(None),
            primary_video_track: Mutex::new(None),
            relay: Mutex::new(RelayState::default()),
            relay_forwarded_packets: AtomicU64::new(0),
            sframe_sealed_packets: AtomicU64::new(0),
            sframe_opened_packets: AtomicU64::new(0),
            sframe_dropped_packets: AtomicU64::new(0),
            sframe_authorship_verified_packets: AtomicU64::new(0),
            fanout_video: Arc::new(Mutex::new(Vec::new())),
            mixer: Arc::new(Mutex::new(AudioMixer::new())),
            group_mixing: Arc::new(AtomicBool::new(false)),
            primary_peer: Mutex::new(String::new()),
            tiles: Arc::new(Mutex::new(TileStore::new())),
            local_level: Mutex::new(0.0),
            speaker: Mutex::new(None),
            leg_tasks: Mutex::new(std::collections::BTreeMap::new()),
            mixer_task_started: AtomicBool::new(false),
            group_fanout_packets: AtomicU64::new(0),
            primary_frame_drop_permille: AtomicU16::new(0),
            primary_frame_index: AtomicU64::new(0),
            weak_leg_frames_dropped: AtomicU64::new(0),
            adaptation: Mutex::new(None),
            peer_volumes: Mutex::new(std::collections::BTreeMap::new()),
            echo: Arc::new(Mutex::new(EchoSuppressor::new())),
            remote_audio_concealed: AtomicU64::new(0),
            jitter_stats: Mutex::new(JitterStats::default()),
            runtime: Mutex::new(None),
            media_tap: Mutex::new(None),
            tap_audio_sequence: AtomicU64::new(0),
            tap_video_sequence: AtomicU64::new(0),
            relay_tap_packets: AtomicU64::new(0),
            duplicate_remote_packets: AtomicU64::new(0),
            voice_processing: Mutex::new(VoiceProcessingToggles::default()), // slice7:
            pli_sent: AtomicU64::new(0),                                     // slice7:
            pli_received: AtomicU64::new(0),                                 // slice7:
            pli_pump_tracks: Mutex::new(std::collections::BTreeSet::new()),  // slice7:
            remote_sink: Mutex::new(None),
        }
    }

    /// Start the pipeline for one call: microphone -> `audio_track`,
    /// `sink` -> speaker, camera/screen -> local preview.
    /// `runtime` is the handle the mic thread uses to drive the
    /// async `write_rtp` calls. Missing backends are skipped with
    /// a recorded warning, never faked; the returned pipeline is
    /// usable (and stoppable) even when nothing could be opened.
    pub async fn start(
        runtime: &tokio::runtime::Handle,
        audio_track: Arc<TrackLocalStaticRTP>,
        sink: RemoteTrackSink,
        config: PipelineConfig,
    ) -> Arc<Self> {
        // slice6-falsify-fix: no verdict supplied = shut.
        Self::start_with_media_gate(runtime, audio_track, sink, config, false).await
    }

    /// Open the configured speaker, falling back to the
    /// system default (with the failure recorded) when a
    /// chosen device is gone.
    fn open_speaker(pipeline: &Arc<Self>, config: &PipelineConfig) -> Option<Arc<dyn SpeakerSink>> {
        // slice13: Settings speaker choice, default fallback.
        let speaker_result =
            create_speaker_named(Some(config.speaker_name.as_str())).or_else(|error| {
                if config.speaker_name.is_empty() {
                    Err(error)
                } else {
                    pipeline.set_error(format!(
                        "chosen speaker unavailable ({error}); using system default"
                    ));
                    create_speaker()
                }
            });
        let speaker: Option<Arc<dyn SpeakerSink>> = match speaker_result {
            Ok(speaker) => {
                pipeline.has_speaker.store(true, Ordering::Release);
                Some(Arc::from(speaker))
            }
            Err(error) => {
                pipeline.set_error(format!("no speaker for remote audio: {error}"));
                None
            }
        };
        if let Ok(mut guard) = pipeline.speaker.lock() {
            guard.clone_from(&speaker);
        }
        speaker
    }

    /// slice6-falsify-fix: start with the call core's gate
    /// verdict installed BEFORE any capture thread spawns,
    /// so a flowing call does not flap and a shut call
    /// never sends a birth frame.
    pub async fn start_with_media_gate(
        runtime: &tokio::runtime::Handle,
        audio_track: Arc<TrackLocalStaticRTP>,
        sink: RemoteTrackSink,
        config: PipelineConfig,
        media_gate_open: bool,
    ) -> Arc<Self> {
        let pipeline = Arc::new(Self::new_idle());
        pipeline
            .media_gate_open
            .store(media_gate_open, Ordering::Release);
        pipeline
            .camera_index
            .store(config.camera_index, Ordering::Release);
        if let Ok(mut guard) = pipeline.voice_processing.lock() {
            *guard = config.voice_processing; // slice7:
        }
        if let Ok(mut guard) = pipeline.runtime.lock() {
            *guard = Some(runtime.clone());
        }
        {
            let ssrc = audio_track.ssrcs().await.into_iter().next().unwrap_or(0);
            if let Ok(mut guard) = pipeline.primary_audio_track.lock() {
                *guard = Some((Arc::clone(&audio_track), ssrc));
            }
            if let Some(video_track) = &config.video_track {
                let ssrc = video_track.ssrcs().await.into_iter().next().unwrap_or(0);
                if let Ok(mut guard) = pipeline.primary_video_track.lock() {
                    *guard = Some((Arc::clone(video_track), ssrc));
                }
                // slice7: PLI-receive pump for the primary leg.
                pipeline.spawn_pli_pump(runtime, Arc::clone(video_track));
            }
        }
        let speaker = Self::open_speaker(&pipeline, &config);
        // Remote-video decode task: VP8 decode runs there, never
        // in the remote-audio loop — a slow video decode must not
        // stall the 20 ms audio frames that loop is draining (a
        // MediaCodec input wait is up to 10 ms per frame on
        // Android, a software decode far more on desktop). The
        // channel holds 2 completed frames; the loop drops (and
        // counts) a frame when it is full — video may drop
        // frames, audio never waits on video.
        let (video_frame_tx, video_frame_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
        {
            let pipeline = Arc::clone(&pipeline);
            let pipeline_for_task = Arc::clone(&pipeline);
            let handle = runtime.spawn(async move {
                remote_video_decode_loop(pipeline_for_task, video_frame_rx).await;
            });
            if let Ok(mut guard) = pipeline.remote_video_task.lock() {
                *guard = Some(handle.abort_handle());
            }
        }
        // Remote-media task: sink -> Opus decode -> speaker, and
        // sink -> VP8 reassemble -> decode task -> remote video frame.
        {
            let pipeline = Arc::clone(&pipeline);
            let pipeline_for_task = Arc::clone(&pipeline);
            let speaker = speaker.clone();
            if let Ok(mut guard) = pipeline.remote_sink.lock() {
                *guard = Some(sink.clone());
            }
            let handle = runtime.spawn(async move {
                remote_media_loop(pipeline_for_task, sink, speaker, video_frame_tx).await;
            });
            if let Ok(mut guard) = pipeline.remote_task.lock() {
                *guard = Some(handle.abort_handle());
            }
        }
        // Microphone thread: capture -> Opus encode -> RTP.
        // slice13: Settings mic choice, default fallback.
        let mic_result = create_mic_named(Some(config.mic_name.as_str())).or_else(|error| {
            if config.mic_name.is_empty() {
                Err(error)
            } else {
                pipeline.set_error(format!(
                    "chosen microphone unavailable ({error}); using system default"
                ));
                create_mic()
            }
        });
        match mic_result {
            Ok(mic) => {
                pipeline.has_mic.store(true, Ordering::Release);
                let pipeline = Arc::clone(&pipeline);
                let handle = runtime.clone();
                let ssrc = audio_track.ssrcs().await.into_iter().next().unwrap_or(0);
                std::thread::spawn(move || {
                    mic_loop(pipeline, mic, audio_track, ssrc, &handle);
                });
            }
            Err(error) => {
                pipeline.set_error(format!("no microphone for this call: {error}"));
            }
        }
        // Camera / screen thread.
        if config.video_enabled {
            pipeline.video_thread_started.store(true, Ordering::Release); // slice6
            let pipeline = Arc::clone(&pipeline);
            // The resolved tier's capture size, not just the
            // named preset: a device-capped tier narrows this
            // below the preset (see `video_send`).
            let (width, height, fps) = config.video.capture_dimensions();
            let handle = runtime.clone();
            std::thread::spawn(move || {
                video_loop(pipeline, config, width, height, fps, &handle);
            });
        }
        pipeline
    }

    /// Test-only pipeline with no threads or tasks: the
    /// end-to-end audio tests drive [`mic_loop`] /
    /// [`remote_media_loop`] against it directly, so they can
    /// inject a fake microphone / speaker instead of the real
    /// backends `start` opens. Production code never uses this.
    #[cfg(test)]
    pub(crate) fn new_for_test() -> Arc<Self> {
        // slice6-falsify-fix: test pipelines drive the loops
        // directly and opt into an open gate explicitly;
        // production `new_idle`/`start` stay shut.
        let pipeline = Self::new_idle();
        pipeline.media_gate_open.store(true, Ordering::Release);
        Arc::new(pipeline)
    }

    /// Stop the pipeline: threads and the remote tasks exit on
    /// their own; idempotent.
    pub fn stop(&self) {
        // slice6-falsify-fix: a stopped pipeline must not
        // retain an open gate / latched share for any
        // late loop iteration or reuse check.
        self.set_media_gate(false);
        let _ = self.set_screen_sharing(false);
        self.stop.store(true, Ordering::Release);
        if let Ok(guard) = self.remote_task.lock()
            && let Some(handle) = guard.as_ref()
        {
            handle.abort();
        }
        if let Ok(guard) = self.remote_video_task.lock()
            && let Some(handle) = guard.as_ref()
        {
            handle.abort();
        }
        if let Ok(mut guard) = self.leg_tasks.lock() {
            for handles in guard.values() {
                for handle in handles {
                    handle.abort();
                }
            }
            guard.clear();
        }
        self.group_mixing.store(false, Ordering::Release);
    }

    /// Whether `stop` has been called.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    /// Arm/disarm the volunteer call-relay tap: every locally
    /// encoded Opus/VP8 packet is also offered to `tap`, so
    /// the app can carry it over a bound volunteer relay
    /// session when ICE cannot connect (hard CGNAT both
    /// sides). The WebRTC track write is unchanged; the tap
    /// is a copy, never a replacement, and the receiver
    /// drops exact duplicates when both paths deliver.
    pub fn set_media_tap(&self, tap: Option<MediaTap>) {
        if let Ok(mut guard) = self.media_tap.lock() {
            *guard = tap;
        }
    }

    /// Offer one encoded packet to the tap, if armed.
    fn tap_media(&self, kind: &'static str, timestamp: u32, marker: bool, payload: &[u8]) {
        let tap = self.media_tap.lock().ok().and_then(|guard| guard.clone());
        let Some(tap) = tap else { return };
        let counter = if kind == "video" {
            &self.tap_video_sequence
        } else {
            &self.tap_audio_sequence
        };
        #[expect(clippy::cast_possible_truncation)]
        let sequence = counter.fetch_add(1, Ordering::Release) as u16;
        self.relay_tap_packets.fetch_add(1, Ordering::Release);
        tap(RelayMediaPacket {
            kind,
            sequence,
            timestamp,
            marker,
            payload: payload.to_vec(),
        });
    }

    /// Inject one remote encoded packet that arrived over a
    /// volunteer relay session into the same decode path as
    /// WebRTC remote-track media. Exact duplicates of a
    /// packet already received direct are dropped in the
    /// remote loop, so arming both paths is safe.
    pub fn inject_remote_media(
        &self,
        kind: &str,
        payload: Vec<u8>,
        sequence: u16,
        timestamp: u32,
        marker: bool,
    ) {
        if self.is_stopped() || (kind != "audio" && kind != "video") {
            return;
        }
        let sink = self.remote_sink.lock().ok().and_then(|guard| guard.clone());
        if let Some(sink) = sink {
            sink.send_rtp_marker(kind, payload, sequence, timestamp, marker);
        }
    }

    /// Mute / unmute the microphone (the mic thread checks this
    /// every frame). Takes the mute lock, so a mute can never
    /// land mid-send: once this returns, no packet can be sent
    /// while muted and the sent-packet count is stable.
    pub fn set_muted(&self, muted: bool) {
        let _gate = self
            .mute_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.muted.store(muted, Ordering::Release);
    }

    /// Whether the microphone is muted.
    #[must_use]
    pub fn is_muted(&self) -> bool {
        self.muted.load(Ordering::Acquire)
    }

    /// Turn the camera off / on (the video thread stops / restarts
    /// the source).
    pub fn set_camera_off(&self, off: bool) {
        self.camera_off.store(off, Ordering::Release);
    }

    /// Whether the camera is off.
    #[must_use]
    pub fn is_camera_off(&self) -> bool {
        self.camera_off.load(Ordering::Acquire)
    }

    /// The camera selector the video loop is using.
    #[must_use]
    pub fn current_camera_index(&self) -> u32 {
        self.camera_index.load(Ordering::Acquire)
    }

    /// Switch to the next camera (Android: front <-> back;
    /// desktop: next listed camera). Returns the new selector.
    /// The video loop notices within one frame and reopens the
    /// source; with one camera the choice does not change.
    pub fn switch_camera(&self) -> u32 {
        let current = self.camera_index.load(Ordering::Acquire);
        #[cfg(target_os = "android")]
        let next = if current == CAMERA_BACK_INDEX {
            0
        } else {
            CAMERA_BACK_INDEX
        };
        #[cfg(not(target_os = "android"))]
        let next = next_camera_index(current, crate::capture::list_cameras().len());
        self.camera_index.store(next, Ordering::Release);
        next
    }

    // slice6: push the call core's media gate. While shut
    /// (hold, stepped away, reconnecting, not connected)
    /// mic and camera capture send nothing.
    /// Set whether capture media may flow at all.
    pub fn set_media_gate(&self, open: bool) {
        // slice6-falsify-fix: serialise the flip with the
        // mic/video send critical sections (same lock as
        // mute). Without it a gate closing between the
        // loop's check and `write_rtp` let one last packet
        // out after hold/stepped-away returned.
        let _gate = self
            .mute_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.media_gate_open.store(open, Ordering::Release);
    }

    /// Whether the media gate is open.
    #[must_use]
    pub fn media_gate_open(&self) -> bool {
        self.media_gate_open.load(Ordering::Acquire)
    }

    // slice6: start the camera/screen thread on a pipeline
    /// that began audio-only (add-video consent accepted).
    /// Idempotent: a second call changes nothing. The
    /// track must already be added to the peer connection;
    /// renegotiation is the caller's job.
    /// Enable video sending mid-call. Returns whether this
    /// call started the video thread.
    pub async fn enable_video(
        self: &Arc<Self>,
        runtime: &tokio::runtime::Handle,
        track: Arc<TrackLocalStaticRTP>,
        mut config: PipelineConfig,
    ) -> bool {
        if self.is_stopped() || self.video_thread_started.swap(true, Ordering::AcqRel) {
            return false;
        }
        let ssrc = track.ssrcs().await.into_iter().next().unwrap_or(0);
        if let Ok(mut guard) = self.primary_video_track.lock() {
            *guard = Some((Arc::clone(&track), ssrc));
        }
        // slice7: PLI-receive pump for the added-video leg.
        self.spawn_pli_pump(runtime, Arc::clone(&track));
        config.video_enabled = true;
        config.video_track = Some(track);
        self.camera_index
            .store(config.camera_index, Ordering::Release);
        self.set_camera_off(false);
        let pipeline = Arc::clone(self);
        let (width, height, fps) = config.video.capture_dimensions();
        let handle = runtime.clone();
        std::thread::spawn(move || {
            video_loop(pipeline, config, width, height, fps, &handle);
        });
        true
    }

    /// Switch the video source between camera and screen
    /// share. slice6-falsify-fix: starting a share while
    /// the media gate is shut is refused (not latched), so
    /// returning from stepped-away/hold cannot resurrect a
    /// share the roster was told was released. Returns
    /// whether the requested state is now in effect.
    #[must_use]
    pub fn set_screen_sharing(&self, sharing: bool) -> bool {
        let _gate = self
            .mute_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if sharing && !self.media_gate_open.load(Ordering::Acquire) {
            return false;
        }
        self.screen_sharing.store(sharing, Ordering::Release);
        true
    }

    /// Whether screen sharing is on.
    #[must_use]
    pub fn is_screen_sharing(&self) -> bool {
        self.screen_sharing.load(Ordering::Acquire)
    }

    // slice7: the VP8 assembler abandoned a frame (gap past
    // the reorder deadline): count the keyframe need (the
    // app's signalling `KeyframeRequest` fallback reads it
    // via `take_keyframe_request_due`) and send a real RTCP
    // PLI naming `media_ssrc` on the leg the frame arrived
    // on, throttled per source stream inside the sink (one
    // group leg's PLI must not suppress another's).
    // `pli_sent` counts PLIs handed to a registered remote
    // video track; when no track is registered yet the
    // signalling fallback is the only path and nothing is
    // counted as sent.
    pub fn note_video_keyframe_need(
        self: &Arc<Self>,
        sink: &RemoteTrackSink,
        media_ssrc: Option<u32>,
    ) {
        self.remote_video_needs_keyframe
            .fetch_add(1, Ordering::Release);
        if !sink.claim_pli(
            media_ssrc,
            wall_millis(),
            KEYFRAME_REQUEST_MIN_INTERVAL_MILLIS,
        ) {
            return;
        }
        let sink = sink.clone();
        let pipeline = Arc::clone(self);
        let send = async move {
            if sink.send_picture_loss_indication_for(media_ssrc).await {
                pipeline.pli_sent.fetch_add(1, Ordering::Release);
            }
        };
        let runtime = self.runtime.lock().ok().and_then(|guard| guard.clone());
        match runtime {
            Some(handle) => {
                handle.spawn(send);
            }
            None => {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(send);
                }
            }
        }
    }

    // slice7: whether relay forwarding can multiplex
    // several sources onto one leg track/SSRC (roster
    // beyond a pair). On such a leg every source carries
    // its own sequence counter on the shared SSRC, and
    // the rtc NACK responder cache is keyed by
    // (SSRC, sequence) with a circular buffer that a
    // foreign source's packet overwrites/clears — a NACK
    // can retransmit a different source's packet and can
    // never be attributed safely. NACK is therefore
    // suppressed on multiplexed legs (PLI for the leg
    // peer's own stream stays correct and is the repair
    // path there); 1:1 and two-person group legs keep
    // full NACK repair. Per-source SSRCs bound in SDP
    // (one encoding per roster slot + renegotiation on
    // roster change) are the real fix and need the
    // signalling design, not a silent SSRC invention the
    // responder never buffers.
    fn relay_multiplexed(&self) -> bool {
        self.relay.lock().is_ok_and(|relay| {
            relay.roster.len() > 1 || (relay.roster.is_empty() && relay.neighbors.len() > 1)
        })
    }

    // slice7: send the assembler's missing-sequence list
    // as a real RTCP NACK naming `media_ssrc` on the leg
    // it arrived on (repeat-throttled inside the
    // assembler), unless the leg is relay-multiplexed
    // (see `relay_multiplexed`).
    pub fn send_assembler_nack(
        self: &Arc<Self>,
        sink: &RemoteTrackSink,
        media_ssrc: Option<u32>,
        missing: Vec<u16>,
    ) {
        if missing.is_empty() || self.relay_multiplexed() {
            return;
        }
        let sink = sink.clone();
        let send = async move {
            let _ = sink.send_nack_for(media_ssrc, &missing).await;
        };
        let runtime = self.runtime.lock().ok().and_then(|guard| guard.clone());
        match runtime {
            Some(handle) => {
                handle.spawn(send);
            }
            None => {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(send);
                }
            }
        }
    }

    // slice7: spawn the PLI-receive pump for one local
    // video track: a peer's RTCP PLI (marked for delivery
    // by the interceptor chain) forces the next sent frame
    // to be a keyframe, rate-limited inside
    // `request_local_keyframe`. One pump per track (a
    // re-added fan-out leg must not stack pumps); it exits
    // when the track unbinds / the pipeline stops. A PLI
    // naming a different media SSRC is for a relay-
    // forwarded source, not this encoder: it must not
    // force a local keyframe (the originator's periodic
    // keyframe / its own leg's PLI is that repair path),
    // and it is not counted as received for this stream.
    // SSRC 0 (unnamed, some stacks) is accepted.
    pub fn spawn_pli_pump(
        self: &Arc<Self>,
        runtime: &tokio::runtime::Handle,
        track: Arc<TrackLocalStaticRTP>,
    ) {
        use webrtc::media_stream::track_local::TrackLocalEvent;
        let identity = Arc::as_ptr(&track) as usize;
        if let Ok(mut guard) = self.pli_pump_tracks.lock()
            && !guard.insert(identity)
        {
            return;
        }
        let pipeline = Arc::clone(self);
        runtime.spawn(async move {
            let own_ssrcs = track.ssrcs().await;
            while !pipeline.is_stopped() {
                let Some(event) = track.poll().await else {
                    break;
                };
                if let TrackLocalEvent::OnRtcpPacket(packets) = event
                    && packets.iter().any(|packet| {
                        packet
                            .as_any()
                            .downcast_ref::<rtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication>()
                            .is_some_and(|pli| {
                                pli.media_ssrc == 0
                                    || own_ssrcs.is_empty()
                                    || own_ssrcs.contains(&pli.media_ssrc)
                            })
                    })
                {
                    pipeline.pli_received.fetch_add(1, Ordering::Release);
                    let _ = pipeline.request_local_keyframe(wall_millis());
                }
            }
            if let Ok(mut guard) = pipeline.pli_pump_tracks.lock() {
                guard.remove(&identity);
            }
        });
    }

    /// A peer's authenticated keyframe request arrived
    /// (PLI/FIR equivalent): force the next sent video frame
    /// to be a keyframe. Rate-limited to one accepted
    /// request per [`KEYFRAME_REQUEST_MIN_INTERVAL_MILLIS`]
    /// so a peer cannot make the encoder emit its most
    /// expensive frame continuously; returns whether this
    /// request was accepted. The flag is consumed by the
    /// video loop only on a frame it actually sends, so a
    /// request landing while the camera is off or the
    /// ladder is audio-only still takes effect on the first
    /// frame after video resumes.
    #[must_use]
    pub fn request_local_keyframe(&self, now_millis: u64) -> bool {
        let last = self
            .last_local_keyframe_request_millis
            .load(Ordering::Acquire);
        if last != 0 && now_millis.saturating_sub(last) < KEYFRAME_REQUEST_MIN_INTERVAL_MILLIS {
            return false;
        }
        self.last_local_keyframe_request_millis
            .store(now_millis.max(1), Ordering::Release);
        self.local_keyframe_requested.store(true, Ordering::Release);
        true
    }

    /// Whether the receiver should ask the peer for a
    /// keyframe now: the decoder has dropped interframes
    /// for want of one since the last ask, and the throttle
    /// interval has passed. Calling this consumes the
    /// pending need only when it returns `true`; a throttled
    /// need stays pending for the next poll instead of
    /// being forgotten. The app polls this on its call
    /// tick and sends `CallSignaling::KeyframeRequest` to
    /// the live peer when it fires.
    #[must_use]
    pub fn take_keyframe_request_due(&self, now_millis: u64) -> bool {
        let needs = self.remote_video_needs_keyframe.load(Ordering::Acquire);
        if needs <= self.keyframe_need_reported.load(Ordering::Acquire) {
            return false;
        }
        let last = self
            .last_keyframe_request_due_millis
            .load(Ordering::Acquire);
        if last != 0 && now_millis.saturating_sub(last) < KEYFRAME_REQUEST_MIN_INTERVAL_MILLIS {
            return false;
        }
        self.keyframe_need_reported.store(needs, Ordering::Release);
        self.last_keyframe_request_due_millis
            .store(now_millis.max(1), Ordering::Release);
        true
    }

    /// Consume a pending peer keyframe request (video loop,
    /// on a frame about to be encoded).
    fn take_local_keyframe_request(&self) -> bool {
        self.local_keyframe_requested.swap(false, Ordering::AcqRel)
    }

    /// Apply an adaptive-quality decision: the mic loop
    /// retargets Opus (bitrate + FEC from `loss_permille`),
    /// the video loop rescales/paces to the rung and
    /// retargets the VP8 encoder (audio-only rung stops video
    /// sending; local preview keeps running). Cheap and
    /// idempotent — call it on every controller update.
    pub fn apply_adaptation(&self, decision: AdaptationDecision, loss_permille: Option<u16>) {
        if let Ok(mut guard) = self.adaptation.lock() {
            *guard = Some(AppliedAdaptation {
                decision,
                loss_permille,
            });
        }
    }

    /// The adaptation decision currently in effect, if any.
    #[must_use]
    pub fn current_adaptation(&self) -> Option<AppliedAdaptation> {
        self.adaptation.lock().ok().and_then(|guard| *guard)
    }

    /// The latest local camera/screen frame, if any.
    #[must_use]
    pub fn local_preview(&self) -> Option<VideoFrame> {
        self.local_preview.lock().ok()?.clone()
    }

    /// The latest decoded remote video frame, if any: I420 on
    /// desktop, RGBA on Android (the `MediaCodec` decoder outputs
    /// YUV, converted to RGBA for the UI).
    #[must_use]
    pub fn remote_video_frame(&self) -> Option<VideoFrame> {
        self.remote_video.lock().ok()?.clone()
    }

    /// slice12: remote video dimensions without cloning the
    /// frame (PiP aspect ratio).
    #[must_use]
    pub fn remote_video_dimensions(&self) -> Option<(u32, u32)> {
        self.remote_video
            .lock()
            .ok()?
            .as_ref()
            .map(|frame| (frame.width, frame.height))
    }

    /// Generation counter for the latest decoded remote video
    /// frame: bumped every time a frame is stored, so the UI can
    /// repaint on arrival instead of polling on a timer.
    #[must_use]
    pub fn remote_video_seq(&self) -> u64 {
        self.remote_video_seq.load(Ordering::Acquire)
    }

    /// Name the primary leg's peer, so once group mixing
    /// starts its audio level and video tile are filed under
    /// the real peer id (active-speaker + tile order need it).
    pub fn set_primary_peer(&self, peer_id: &str) {
        if !peer_id_ok(peer_id) {
            return;
        }
        if let Ok(mut guard) = self.primary_peer.lock() {
            peer_id.clone_into(&mut guard);
        }
        // A volume set before the peer was named must
        // reach the mixer under the real peer id.
        let gain = self.peer_volume(peer_id);
        if let Ok(mut mixer) = self.mixer.lock() {
            mixer.set_peer_volume(peer_id, gain);
        }
    }

    /// Peer id of the primary leg (empty until named).
    #[must_use]
    pub fn primary_peer_id(&self) -> String {
        self.primary_peer
            .lock()
            .map_or_else(|_| String::new(), |guard| guard.clone())
    }

    /// Set one peer's call volume: 0.0 mute, 1.0 unity,
    /// up to 2.0 boost (clamped). Applies to the 1:1
    /// primary leg and to that peer's group-mix leg,
    /// ramped per frame so it never clicks. Safe to call
    /// before the leg exists — the setting is kept.
    pub fn set_peer_volume(&self, peer_id: &str, gain: f32) {
        if !peer_id_ok(peer_id) {
            return;
        }
        let gain = clamp_gain(gain);
        if let Ok(mut guard) = self.peer_volumes.lock() {
            if !guard.contains_key(peer_id) && guard.len() >= MAX_PEER_VOLUMES {
                return;
            }
            guard.insert(peer_id.to_string(), gain);
        }
        if let Ok(mut mixer) = self.mixer.lock() {
            mixer.set_peer_volume(peer_id, gain);
        }
    }

    /// One peer's call volume gain (1.0 if never set).
    #[must_use]
    pub fn peer_volume(&self, peer_id: &str) -> f32 {
        self.peer_volumes
            .lock()
            .ok()
            .and_then(|guard| guard.get(peer_id).copied())
            .unwrap_or(1.0)
    }

    /// Turn spatial audio rooms on/off for the group
    /// mix (see `spatial`). Safe before any leg exists;
    /// applies from the next mixed frame.
    pub fn set_spatial_audio(&self, enabled: bool) {
        if let Ok(mut mixer) = self.mixer.lock() {
            mixer.set_spatial_audio(enabled);
        }
    }

    /// Whether spatial audio rooms are on.
    #[must_use]
    pub fn spatial_audio(&self) -> bool {
        self.mixer.lock().is_ok_and(|mixer| mixer.spatial_audio())
    }

    /// Add one extra mesh leg's audio track to the capture
    /// fan-out: every Opus packet the mic encodes is written
    /// to this track too (its own SSRC, shared sequence /
    /// timestamp). Encode happens once — fan-out is packet
    /// copies, not re-encodes.
    pub async fn add_fanout_audio_track(&self, peer_id: &str, track: Arc<TrackLocalStaticRTP>) {
        if !peer_id_ok(peer_id) || self.is_stopped() {
            return;
        }
        let ssrc = track.ssrcs().await.into_iter().next().unwrap_or(0);
        if let Ok(mut guard) = self.fanout_audio.lock() {
            if !guard.iter().any(|leg| leg.peer_id == peer_id) && guard.len() >= MAX_GROUP_LEGS {
                self.set_error("group leg limit reached; fan-out leg refused".to_string());
                return;
            }
            guard.retain(|leg| leg.peer_id != peer_id);
            guard.push(FanoutAudioTrack {
                peer_id: peer_id.to_string(),
                track,
                ssrc,
            });
        }
    }

    /// Arm relay-tree mode: local capture is source-tagged
    /// and remote streams are forwarded to every tree
    /// neighbour except the one they arrived from. Called
    /// by the app whenever the tree changes (join / leave
    /// repair); neighbours are the only legs held, however
    /// large the roster grows.
    pub fn set_relay_neighbors(self: &Arc<Self>, local_id: &str, neighbors: &[String]) {
        if !peer_id_ok(local_id) {
            return;
        }
        if let Ok(mut relay) = self.relay.lock() {
            if relay.direct.is_some() {
                // One pipeline, one call mode: a direct
                // (1:1) pipeline must never start tagging /
                // forwarding as a relay tree mid-call.
                return;
            }
            relay.local_id = local_id.to_string();
            relay.neighbors = neighbors
                .iter()
                .filter(|n| n.as_str() != local_id && peer_id_ok(n))
                .take(MAX_RELAY_NEIGHBORS)
                .cloned()
                .collect();
            // Sequence counters for departed neighbours /
            // sources are dropped so the map stays bounded
            // by live degree x live sources.
            let live = relay.neighbors.clone();
            relay
                .sequences
                .retain(|(target, _, _), _| live.contains(target));
        }
        // Group mixing routes primary audio through the
        // mixer: only enable it once the mixer tick is
        // actually running, or remote audio would be pushed
        // into a mixer nobody drains (silence). Arming relay
        // before any leg attaches used to do exactly that.
        if self.ensure_mixer_task() {
            self.group_mixing.store(true, Ordering::Release);
        }
    }

    /// Start the mixer tick task if it is not running and a
    /// runtime is known. Returns whether it is running.
    fn ensure_mixer_task(self: &Arc<Self>) -> bool {
        if self.mixer_task_started.load(Ordering::Acquire) {
            return true;
        }
        let runtime = self.runtime.lock().ok().and_then(|guard| guard.clone());
        let Some(runtime) = runtime else {
            return false;
        };
        if !self.mixer_task_started.swap(true, Ordering::AcqRel) {
            let pipeline = Arc::clone(self);
            runtime.spawn(async move {
                mixer_loop(pipeline).await;
            });
        }
        true
    }

    /// Set the signed-roster remote peer ids allowed as
    /// media sources (see `RelayState::roster`). Sequence
    /// counters for sources no longer on the roster are
    /// pruned with it.
    pub fn set_relay_roster(&self, roster: &[String]) {
        if let Ok(mut relay) = self.relay.lock() {
            relay.roster = roster
                .iter()
                .filter(|peer| peer.as_str() != relay.local_id && peer_id_ok(peer))
                .take(MAX_RELAY_ROSTER)
                .cloned()
                .collect();
            let allowed = relay.roster.clone();
            // slice6-falsify-fix: an empty roster while
            // armed allows nobody (see `source_allowed`),
            // so its sequence counters are pruned too —
            // the old non-empty guard kept a departed
            // source's forwarding state alive indefinitely.
            relay
                .sequences
                .retain(|(_, source, _), _| allowed.contains(source));
        }
    }

    /// Whether relay-tree mode is armed.
    #[must_use]
    pub fn relay_enabled(&self) -> bool {
        self.relay
            .lock()
            .is_ok_and(|relay| !relay.local_id.is_empty())
    }

    /// Arm `SFrame` E2E sealing for this group call with the
    /// host-distributed call secret. Call after
    /// `set_relay_neighbors`. Re-arming the exact same
    /// `(call, epoch, secret)` is a no-op so a repeated key
    /// frame cannot reset counters/replay state; a newer
    /// epoch in the same call rotates (previous epoch stays
    /// openable for in-flight packets); a different call, or
    /// the same epoch under a different secret, replaces the
    /// context outright — silently keeping the old context
    /// would seal this call's media under another call's
    /// key (readable by that call's members) or refuse every
    /// genuine packet. A stale epoch in the same call is
    /// refused. Returns whether sealing is armed for
    /// exactly this `(call, epoch, secret)` afterwards.
    #[must_use]
    pub fn arm_sframe(
        &self,
        call_id: [u8; 16],
        epoch: u32,
        secret: zeroize::Zeroizing<[u8; 32]>,
    ) -> bool {
        if epoch == 0 || call_id == [0_u8; 16] || *secret == [0_u8; 32] {
            // Never report armed for a key `seal` would
            // refuse (epoch 0 / nil call / all-zero secret
            // whose derived keys anyone could compute).
            return false;
        }
        let Ok(mut relay) = self.relay.lock() else {
            return false;
        };
        if relay.direct.is_some() {
            return false;
        }
        if let Some(context) = relay.sframe.as_mut() {
            if context.is_current(call_id, epoch, &secret) {
                return true;
            }
            if context.call_id() == call_id && epoch > context.epoch() {
                return context.rotate(epoch, secret).is_ok();
            }
            if context.call_id() == call_id && epoch < context.epoch() {
                return false;
            }
            // Different call, or same call+epoch under a
            // different secret: fall through and replace.
            // Counter/replay reset is safe here because the
            // sender keys differ (call id and secret are
            // both bound into key derivation), so no
            // `(key, nonce)` pair repeats and no packet
            // accepted under the old key can replay under
            // the new one.
        }
        let mut context = SframeContext::new(call_id, epoch, secret);
        if let Some(config) = &relay.sframe_authorship {
            // A config that fails validation must not arm a
            // membership-only context the app believes is
            // authorship-checked; on replacement the old
            // context stays armed rather than half-switching.
            if config.apply(&mut context).is_err() {
                return false;
            }
        }
        relay.sframe = Some(context);
        true
    }

    /// Whether `SFrame` sealing is armed for this call.
    #[must_use]
    pub fn sframe_armed(&self) -> bool {
        self.relay.lock().is_ok_and(|relay| relay.sframe.is_some())
    }

    /// Arm direct (1:1) `SFrame` sealing: local payloads
    /// seal untagged under `secret` (derived from the
    /// pairwise hybrid session by
    /// `sframe::derive_direct_call_secret`, epoch 1) and
    /// remote payloads must open under the peer's sender
    /// key — plaintext, relay-tagged, tampered and
    /// replayed payloads are dropped, never decoded.
    /// This is the post-quantum media layer over the
    /// classical DTLS-SRTP transport; the app arms it only
    /// when the peer negotiated it in hybrid-signed
    /// signalling, so an older peer's call stays plain
    /// DTLS-SRTP instead of breaking.
    ///
    /// Re-arming the exact same `(local, peer, call,
    /// secret)` is a no-op (counters/replay state must not
    /// reset under one sender key). Anything else —
    /// relay-tree mode already armed, a group `SFrame`
    /// context or authorship config present, a different
    /// peer/call/secret on this pipeline, unusable ids —
    /// is refused and installs nothing: switching mode or
    /// peer mid-pipeline would seal one call's media
    /// under another call's key. Returns whether direct
    /// sealing is armed for exactly this call afterwards.
    #[must_use]
    pub fn arm_direct_sframe(
        &self,
        local_id: &str,
        peer_id: &str,
        call_id: [u8; 16],
        secret: zeroize::Zeroizing<[u8; 32]>,
    ) -> bool {
        if call_id == [0_u8; 16]
            || *secret == [0_u8; 32]
            || local_id == peer_id
            || !peer_id_ok(local_id)
            || !peer_id_ok(peer_id)
            || local_id.len() > crate::sframe::MAX_SFRAME_SOURCE_ID_BYTES
            || peer_id.len() > crate::sframe::MAX_SFRAME_SOURCE_ID_BYTES
            || local_id.as_bytes().contains(&0)
            || peer_id.as_bytes().contains(&0)
        {
            return false;
        }
        let Ok(mut relay) = self.relay.lock() else {
            return false;
        };
        if let Some((local, peer)) = &relay.direct {
            return local == local_id
                && peer == peer_id
                && relay
                    .sframe
                    .as_ref()
                    .is_some_and(|context| context.is_current(call_id, 1, &secret));
        }
        if !relay.local_id.is_empty() || relay.sframe.is_some() || relay.sframe_authorship.is_some()
        {
            return false;
        }
        relay.sframe = Some(SframeContext::new(call_id, 1, secret));
        relay.direct = Some((local_id.to_string(), peer_id.to_string()));
        drop(relay);
        self.set_primary_peer(peer_id);
        true
    }

    /// Whether direct (1:1) `SFrame` sealing is armed.
    #[must_use]
    pub fn direct_sframe_armed(&self) -> bool {
        self.relay
            .lock()
            .is_ok_and(|relay| relay.direct.is_some() && relay.sframe.is_some())
    }

    /// Arm per-frame Ed25519 authorship (see
    /// `sframe::SframeAuthorshipConfig`): local payloads
    /// are signed, payloads from pinned authors must carry
    /// a valid signature, and with `require` unpinned
    /// authors are refused. Safe before or after
    /// `arm_sframe` — the configuration is stored and
    /// applied to the context when it is created, and
    /// epoch rotation keeps it. Returns false (installing
    /// nothing) when a pinned key is invalid.
    #[must_use]
    pub fn arm_sframe_authorship(&self, config: SframeAuthorshipConfig) -> bool {
        let Ok(mut relay) = self.relay.lock() else {
            return false;
        };
        if relay.direct.is_some() {
            // Direct mode has exactly one possible author
            // per direction and no authorship signature on
            // the wire; arming one here would make every
            // genuine packet fail at the peer.
            return false;
        }
        if let Some(context) = relay.sframe.as_mut() {
            if config.apply(context).is_err() {
                return false;
            }
        } else {
            // Validate now so a bad key fails at arm time,
            // not silently when the host secret arrives.
            let mut probe = SframeContext::new([0; 16], 1, zeroize::Zeroizing::new([0; 32]));
            if config.apply(&mut probe).is_err() {
                return false;
            }
        }
        relay.sframe_authorship = Some(config);
        true
    }

    /// Tag a locally captured payload with our own id in
    /// relay mode, sealing it with `SFrame` first when armed;
    /// seal it untagged in direct (1:1) mode; unchanged
    /// bytes otherwise (an unnegotiated 1:1 call stays
    /// plain Opus / VP8 inside DTLS-SRTP). `None` means
    /// drop the packet: sealing/tagging failed and sending
    /// it plaintext or untagged would leak or
    /// misattribute it.
    #[must_use]
    pub fn tag_local_payload(&self, kind: u8, payload: &Bytes) -> Option<Bytes> {
        let Ok(mut relay) = self.relay.lock() else {
            return None;
        };
        if let Some((local_id, _)) = relay.direct.clone() {
            let context = relay.sframe.as_mut()?;
            return if let Ok(sealed) = context.seal(&local_id, kind, payload) {
                self.sframe_sealed_packets.fetch_add(1, Ordering::Release);
                Some(Bytes::from(sealed))
            } else {
                self.sframe_dropped_packets.fetch_add(1, Ordering::Release);
                None
            };
        }
        if relay.local_id.is_empty() {
            return Some(payload.clone());
        }
        let local_id = relay.local_id.clone();
        let sealed = match relay.sframe.as_mut() {
            Some(context) => {
                if let Ok(sealed) = context.seal(&local_id, kind, payload) {
                    self.sframe_sealed_packets.fetch_add(1, Ordering::Release);
                    sealed
                } else {
                    self.sframe_dropped_packets.fetch_add(1, Ordering::Release);
                    return None;
                }
            }
            None => payload.to_vec(),
        };
        tag_payload(&local_id, &sealed).map(Bytes::from)
    }

    /// Open one demuxed remote codec payload. Unarmed
    /// (1:1 / secret not yet arrived): bytes pass through.
    /// Armed: only a valid `SFrame` payload from `source`
    /// opens — plaintext, tampered, re-attributed and
    /// replayed packets return `None` and are counted,
    /// never decoded. Forwarding is unaffected: it already
    /// copied the sealed bytes along the tree.
    fn open_remote_codec<'a>(
        &self,
        leg_peer: &str,
        source: &str,
        kind: u8,
        codec: &'a [u8],
    ) -> Option<std::borrow::Cow<'a, [u8]>> {
        let Ok(mut relay) = self.relay.lock() else {
            return None;
        };
        if let Some((_, peer_id)) = relay.direct.clone() {
            // Direct mode: exactly one author exists. A
            // relay-tagged payload (`source` naming someone
            // other than the leg peer) is an injection
            // attempt, and an untagged payload must open
            // under the peer's sender key — plaintext from
            // a downgraded/broken peer is dropped, never
            // decoded.
            if source != leg_peer {
                self.sframe_dropped_packets.fetch_add(1, Ordering::Release);
                return None;
            }
            let context = relay.sframe.as_mut()?;
            return if let Ok(plaintext) = context.open(&peer_id, kind, codec) {
                self.sframe_opened_packets.fetch_add(1, Ordering::Release);
                Some(std::borrow::Cow::Owned(plaintext))
            } else {
                self.sframe_dropped_packets.fetch_add(1, Ordering::Release);
                None
            };
        }
        // Source gate, before any per-source state is
        // allocated downstream (Opus decoder + jitter buffer
        // per audio source, VP8 assembler + decode task per
        // video source): see `RelayState::source_allowed`.
        // Armed relay requires roster membership even for
        // the leg peer's own stream; only the unarmed 1:1
        // exception trusts `source == leg_peer`. Without
        // this, one peer could mint unbounded distinct
        // relay tags and grow those maps/tasks until OOM,
        // and a neighbour the roster gate had excluded
        // (stepped away / detached / reconnecting / left)
        // could keep decoding into the mix under its own
        // tag. Packets arriving before the first roster is
        // supplied are dropped; the stream's next packets
        // pass once the app arms neighbours + roster.
        let source_allowed = relay.source_allowed(leg_peer, source);
        if !source_allowed {
            self.sframe_dropped_packets.fetch_add(1, Ordering::Release);
            return None;
        }
        match relay.sframe.as_mut() {
            None => Some(std::borrow::Cow::Borrowed(codec)),
            Some(context) => {
                if let Ok(plaintext) = context.open(source, kind, codec) {
                    self.sframe_opened_packets.fetch_add(1, Ordering::Release);
                    if context.authorship_pinned(source) {
                        self.sframe_authorship_verified_packets
                            .fetch_add(1, Ordering::Release);
                    }
                    Some(std::borrow::Cow::Owned(plaintext))
                } else {
                    self.sframe_dropped_packets.fetch_add(1, Ordering::Release);
                    None
                }
            }
        }
    }

    /// Drop one neighbour leg's fan-out tracks (tree
    /// repair / leave): capture and forwarding stop
    /// writing to it immediately.
    pub fn remove_fanout_leg(&self, peer_id: &str) {
        if let Ok(mut guard) = self.fanout_audio.lock() {
            guard.retain(|leg| leg.peer_id != peer_id);
        }
        if let Ok(mut guard) = self.fanout_video.lock() {
            guard.retain(|leg| leg.peer_id != peer_id);
        }
    }

    /// Forward one received relay packet to every tree
    /// neighbour except the leg it arrived on (and except
    /// its source). `tagged_payload` keeps its source tag
    /// across the hop; the RTP sequence is rewritten per
    /// (target, source, kind) so each source stays
    /// contiguous on the shared track, timestamp and
    /// marker are preserved. Packet copy only — no
    /// decode, no re-encode, exactly an SFU's job spread
    /// over the participants. Returns packets written.
    pub async fn forward_relay_packet(
        &self,
        from_neighbor: &str,
        kind: &str,
        tagged_payload: &[u8],
        timestamp: u32,
        marker: bool,
    ) -> u64 {
        if (kind != "audio" && kind != "video") || tagged_payload.len() > MAX_PIPELINE_PAYLOAD_BYTES
        {
            return 0;
        }
        let Some((source, _)) = untag_payload(tagged_payload) else {
            return 0;
        };
        let source = source.to_string();
        let targets: Vec<String> = match self.relay.lock() {
            Ok(relay) => {
                // slice6-falsify-fix (P0-3): forwarding uses
                // the same gate as decode. Relay armed
                // requires roster membership even when the
                // source is the arriving leg peer — the old
                // `source == from_neighbor` pass amplified
                // an excluded neighbour's media around the
                // whole tree. Unarmed relay forwards nothing.
                if relay.local_id.is_empty() || !relay.source_allowed(from_neighbor, &source) {
                    return 0;
                }
                relay
                    .neighbors
                    .iter()
                    .filter(|n| n.as_str() != from_neighbor && n.as_str() != source)
                    .cloned()
                    .collect()
            }
            Err(_) => return 0,
        };
        let primary_peer = self
            .primary_peer
            .lock()
            .map_or_else(|_| String::new(), |guard| guard.clone());
        let mut written = 0_u64;
        for target in targets {
            let leg = if target == primary_peer {
                if kind == "video" {
                    self.primary_video_track
                        .lock()
                        .ok()
                        .and_then(|guard| guard.clone())
                } else {
                    self.primary_audio_track
                        .lock()
                        .ok()
                        .and_then(|guard| guard.clone())
                }
            } else if kind == "video" {
                self.fanout_video.lock().ok().and_then(|guard| {
                    guard
                        .iter()
                        .find(|leg| leg.peer_id == target)
                        .map(|leg| (Arc::clone(&leg.track), leg.ssrc))
                })
            } else {
                self.fanout_audio.lock().ok().and_then(|guard| {
                    guard
                        .iter()
                        .find(|leg| leg.peer_id == target)
                        .map(|leg| (Arc::clone(&leg.track), leg.ssrc))
                })
            };
            let Some((track, ssrc)) = leg else {
                continue;
            };
            let sequence = match self.relay.lock() {
                Ok(mut relay) => {
                    let entry = relay
                        .sequences
                        .entry((target.clone(), source.clone(), kind.to_string()))
                        .or_insert(0);
                    let sequence = *entry;
                    *entry = entry.wrapping_add(1);
                    sequence
                }
                Err(_) => continue,
            };
            let packet = RtpPacket {
                header: RtpHeader {
                    version: 2,
                    padding: false,
                    extension: false,
                    marker,
                    payload_type: if kind == "video" {
                        VP8_PAYLOAD_TYPE
                    } else {
                        OPUS_PAYLOAD_TYPE
                    },
                    sequence_number: sequence,
                    timestamp,
                    ssrc,
                    csrc: Vec::new(),
                    extension_profile: 0,
                    extensions: Vec::new(),
                    extensions_padding: 0,
                },
                payload: Bytes::copy_from_slice(tagged_payload),
            };
            let write = tokio::time::timeout(TRACK_WRITE_TIMEOUT, track.write_rtp(packet)).await;
            if write.is_ok_and(|result| result.is_ok()) {
                written += 1;
                self.relay_forwarded_packets.fetch_add(1, Ordering::Release);
            }
        }
        written
    }

    /// Add one extra mesh leg's video track to the capture
    /// fan-out: the VP8 encoder runs once per captured frame
    /// and the same fragments are written to every track
    /// (per-track SSRC + sequence).
    pub async fn add_fanout_video_track(
        self: &Arc<Self>,
        peer_id: &str,
        track: Arc<TrackLocalStaticRTP>,
    ) {
        // slice7: Arc receiver for the PLI pump
        if !peer_id_ok(peer_id) || self.is_stopped() {
            return;
        }
        let ssrc = track.ssrcs().await.into_iter().next().unwrap_or(0);
        if let Ok(mut guard) = self.fanout_video.lock() {
            if !guard.iter().any(|leg| leg.peer_id == peer_id) && guard.len() >= MAX_GROUP_LEGS {
                self.set_error("group leg limit reached; fan-out leg refused".to_string());
                return;
            }
            guard.retain(|leg| leg.peer_id != peer_id);
            // slice7: PLI-receive pump for this fan-out leg.
            if let Some(runtime) = self.runtime.lock().ok().and_then(|g| g.clone()) {
                self.spawn_pli_pump(&runtime, Arc::clone(&track));
            }
            guard.push(FanoutVideoTrack {
                peer_id: peer_id.to_string(),
                track,
                ssrc,
                sequence: 0,
                drop_permille: 0,
                frame_index: 0,
                current_timestamp: None,
                dropping_current: false,
            });
        }
    }

    /// Apply the mesh budget's weak-leg shed fractions:
    /// `(peer_id, drop_permille)` for every weak leg; legs
    /// absent from the list are healthy again (0). The
    /// primary leg sheds on its own track, extra legs on
    /// their fan-out copies — a weak leg never drags the
    /// shared encode rung down for everyone else.
    pub fn set_leg_frame_drops(&self, weak_legs: &[(String, u16)]) {
        let primary = self
            .primary_peer
            .lock()
            .map_or_else(|_| String::new(), |guard| guard.clone());
        let primary_drop = weak_legs
            .iter()
            .find(|(peer_id, _)| *peer_id == primary)
            .map_or(0, |(_, permille)| (*permille).min(1000));
        self.primary_frame_drop_permille
            .store(primary_drop, Ordering::Release);
        if let Ok(mut guard) = self.fanout_video.lock() {
            for leg in guard.iter_mut() {
                leg.drop_permille = weak_legs
                    .iter()
                    .find(|(peer_id, _)| *peer_id == leg.peer_id)
                    .map_or(0, |(_, permille)| (*permille).min(1000));
            }
        }
    }

    /// Delta frames shed on weak legs so far.
    #[must_use]
    pub fn weak_leg_frames_dropped(&self) -> u64 {
        self.weak_leg_frames_dropped.load(Ordering::Acquire)
    }

    /// Whether this encoded frame is shed on the primary
    /// leg. Advances the primary frame counter exactly once
    /// per encoded frame; keyframes always go through.
    fn primary_sheds_frame(&self, keyframe: bool) -> bool {
        let index = self.primary_frame_index.fetch_add(1, Ordering::AcqRel);
        if keyframe {
            return false;
        }
        let shed = should_drop_frame(
            index,
            self.primary_frame_drop_permille.load(Ordering::Acquire),
        );
        if shed {
            self.weak_leg_frames_dropped.fetch_add(1, Ordering::Release);
        }
        shed
    }

    /// Attach one extra mesh leg's remote media: its Opus
    /// stream is decoded into the group mixer, its VP8
    /// stream decoded into its tile. The first attach also
    /// switches the primary leg's remote audio into the
    /// mixer and starts the 20 ms mixer tick, so all voices
    /// reach the speaker mixed, never interleaved.
    pub fn attach_remote_leg(
        self: &Arc<Self>,
        runtime: &tokio::runtime::Handle,
        peer_id: &str,
        sink: RemoteTrackSink,
    ) {
        if !peer_id_ok(peer_id) || self.is_stopped() {
            return;
        }
        if let Ok(guard) = self.leg_tasks.lock()
            && !guard.contains_key(peer_id)
            && guard.len() >= MAX_GROUP_LEGS
        {
            self.set_error("group leg limit reached; remote leg refused".to_string());
            return;
        }
        if let Ok(mut guard) = self.runtime.lock() {
            *guard = Some(runtime.clone());
        }
        self.group_mixing.store(true, Ordering::Release);
        self.ensure_mixer_task();
        let (video_frame_tx, video_frame_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
        let pipeline = Arc::clone(self);
        let peer = peer_id.to_string();
        let decode = runtime.spawn(async move {
            leg_video_decode_loop(pipeline, peer, video_frame_rx).await;
        });
        let pipeline = Arc::clone(self);
        let peer = peer_id.to_string();
        let media = runtime.spawn(async move {
            leg_media_loop(pipeline, peer, sink, video_frame_tx).await;
        });
        if let Ok(mut guard) = self.leg_tasks.lock() {
            // Re-attaching the same peer (tree repair) must
            // abort the previous leg's tasks, not orphan
            // them: orphaned loops would keep decoding the
            // old sink into the mixer/tiles alongside the
            // new leg for the rest of the call.
            if let Some(previous) = guard.insert(
                peer_id.to_string(),
                vec![decode.abort_handle(), media.abort_handle()],
            ) {
                for handle in previous {
                    handle.abort();
                }
            }
        }
    }

    /// Detach a leg (left / failed): stop its tasks, drop
    /// its queued audio, level and tile, so a departed
    /// participant neither lingers in the mix nor stays on
    /// screen as a frozen "live" tile.
    pub fn detach_remote_leg(&self, peer_id: &str) {
        self.remove_fanout_leg(peer_id);
        if let Ok(mut guard) = self.leg_tasks.lock()
            && let Some(handles) = guard.remove(peer_id)
        {
            for handle in handles {
                handle.abort();
            }
        }
        if let Ok(mut mixer) = self.mixer.lock() {
            mixer.remove_peer(peer_id);
        }
        if let Ok(mut tiles) = self.tiles.lock() {
            tiles.remove_peer(peer_id);
        }
    }

    /// Whether group mixing is live (a leg was attached).
    #[must_use]
    pub fn group_mixing(&self) -> bool {
        self.group_mixing.load(Ordering::Acquire)
    }

    /// Latest remote RMS level per peer, for active-speaker
    /// tracking in the group core.
    #[must_use]
    pub fn audio_levels(&self) -> Vec<(String, f32)> {
        self.mixer
            .lock()
            .map_or_else(|_| Vec::new(), |guard| guard.levels())
    }

    /// Latest local microphone RMS level (0.0 while muted:
    /// the mic loop only measures frames it sends).
    #[must_use]
    pub fn local_audio_level(&self) -> f32 {
        self.local_level.lock().map_or(0.0, |guard| *guard)
    }

    /// Peers with a decoded video tile, sorted.
    #[must_use]
    pub fn remote_tile_peers(&self) -> Vec<String> {
        self.tiles
            .lock()
            .map_or_else(|_| Vec::new(), |guard| guard.peers())
    }

    /// Generation counter of one peer's tile (0 = no tile).
    #[must_use]
    pub fn remote_tile_seq(&self, peer_id: &str) -> u64 {
        self.tiles
            .lock()
            .ok()
            .and_then(|guard| guard.get(peer_id).map(|(_, seq)| seq))
            .unwrap_or(0)
    }

    /// One peer's tile as a downscaled PNG for the UI grid.
    /// `None` until that leg's video has actually decoded.
    #[must_use]
    pub fn remote_tile_png_scaled(&self, peer_id: &str, max_width: u32) -> Option<Vec<u8>> {
        let frame = self
            .tiles
            .lock()
            .ok()?
            .get(peer_id)
            .map(|(frame, _)| frame.clone())?;
        let rgba = if frame.format == "RGBA" {
            frame
        } else {
            crate::video::i420_to_rgba_frame(&frame)?
        };
        let scaled = crate::video::scale_rgba_to_fit(&rgba, max_width, u32::MAX);
        frame_to_png(&scaled)
    }

    /// The latest local frame as a PNG (RGBA8), for the UI's
    /// self-view. `None` when no frame has been captured yet or
    /// encoding fails.
    #[must_use]
    pub fn local_preview_png(&self) -> Option<Vec<u8>> {
        frame_to_png(&self.local_preview()?)
    }

    /// The latest local frame as a PNG (RGBA8), downscaled to
    /// at most `max_width` pixels wide, for the UI's self-view.
    /// A 1080p frame is far bigger than the self-view needs;
    /// the full-size PNG is a waste of memory on every refresh.
    /// `None` when no frame has been captured yet or encoding
    /// fails.
    #[must_use]
    pub fn local_preview_png_scaled(&self, max_width: u32) -> Option<Vec<u8>> {
        let frame = self.local_preview()?;
        let scaled = crate::video::scale_rgba_to_fit(&frame, max_width, u32::MAX);
        frame_to_png(&scaled)
    }

    /// The latest decoded remote frame as a PNG (RGBA8), for the
    /// UI's remote-video area. `None` when no remote frame has
    /// been decoded yet or encoding fails. I420 frames (desktop)
    /// are converted to RGBA first; RGBA frames (Android) are
    /// encoded directly. Any other format is rejected, never
    /// misread as RGBA.
    #[must_use]
    pub fn remote_video_png(&self) -> Option<Vec<u8>> {
        self.remote_preview_png_scaled(u32::MAX)
    }

    /// The latest decoded remote frame as a PNG (RGBA8),
    /// downscaled to at most `max_width` pixels wide, for the
    /// UI's remote-video area. Same conversion as
    /// [`Self::remote_video_png`], scaled for the display size.
    #[must_use]
    pub fn remote_preview_png_scaled(&self, max_width: u32) -> Option<Vec<u8>> {
        let frame = self.remote_video_frame()?;
        let rgba = if frame.format == "RGBA" {
            frame
        } else {
            crate::video::i420_to_rgba_frame(&frame)?
        };
        let scaled = crate::video::scale_rgba_to_fit(&rgba, max_width, u32::MAX);
        frame_to_png(&scaled)
    }

    /// Live counters for this pipeline.
    #[must_use]
    pub fn stats(&self) -> PipelineStats {
        PipelineStats {
            sent_audio_packets: self.sent_audio_packets.load(Ordering::Acquire),
            sent_video_packets: self.sent_video_packets.load(Ordering::Acquire),
            sent_video_frames: self.sent_video_frames.load(Ordering::Acquire),
            video_frames_dropped: self.video_frames_dropped.load(Ordering::Acquire),
            remote_audio_frames: self.remote_audio_frames.load(Ordering::Acquire),
            remote_video_frames: self.remote_video_frames.load(Ordering::Acquire),
            remote_video_bytes: self.remote_video_bytes.load(Ordering::Acquire),
            remote_video_decoded: self.remote_video_decoded.load(Ordering::Acquire),
            remote_video_errors: self.remote_video_errors.load(Ordering::Acquire),
            remote_video_needs_keyframe: self.remote_video_needs_keyframe.load(Ordering::Acquire),
            mic_capture_errors: self.mic_capture_errors.load(Ordering::Acquire),
            mic_encode_errors: self.mic_encode_errors.load(Ordering::Acquire),
            remote_audio_decode_errors: self.remote_audio_decode_errors.load(Ordering::Acquire),
            remote_audio_played: self.remote_audio_played.load(Ordering::Acquire),
            speaker_playback_errors: self.speaker_playback_errors.load(Ordering::Acquire),
            remote_video_decode_dropped: self.remote_video_decode_dropped.load(Ordering::Acquire),
            has_mic: self.has_mic.load(Ordering::Acquire),
            has_speaker: self.has_speaker.load(Ordering::Acquire),
            group_legs: self.leg_tasks.lock().map_or(0, |guard| guard.len() as u64),
            group_mixed_frames: self.mixer.lock().map_or(0, |guard| guard.mixed_frames()),
            group_fanout_packets: self.group_fanout_packets.load(Ordering::Acquire),
            relay_forwarded_packets: self.relay_forwarded_packets.load(Ordering::Acquire),
            adaptive_rung: self.current_adaptation().map(|a| a.decision.rung_index),
            adaptive_audio_bps: self
                .current_adaptation()
                .map_or(0, |a| a.decision.target_audio_bitrate_bps),
            adaptive_video_bps: self
                .current_adaptation()
                .map_or(0, |a| a.decision.target_video_bitrate_bps),
            remote_audio_concealed: self.remote_audio_concealed.load(Ordering::Acquire),
            audio_jitter_ms: self
                .jitter_stats
                .lock()
                .map_or(0.0, |guard| guard.jitter_ms),
            audio_target_delay_ms: self
                .jitter_stats
                .lock()
                .map_or(0, |guard| guard.target_delay_ms),
            echo_suppressed_frames: self
                .echo
                .lock()
                .map_or(0, |guard| guard.suppressed_frames()),
            sframe_sealed_packets: self.sframe_sealed_packets.load(Ordering::Acquire),
            sframe_opened_packets: self.sframe_opened_packets.load(Ordering::Acquire),
            sframe_dropped_packets: self.sframe_dropped_packets.load(Ordering::Acquire),
            sframe_authorship_verified_packets: self
                .sframe_authorship_verified_packets
                .load(Ordering::Acquire),
            relay_tap_packets: self.relay_tap_packets.load(Ordering::Acquire),
            duplicate_remote_packets: self.duplicate_remote_packets.load(Ordering::Acquire),
            pli_sent: self.pli_sent.load(Ordering::Acquire), // slice7:
            pli_received: self.pli_received.load(Ordering::Acquire), // slice7:
        }
    }

    /// One-line audio diagnosis for the call screen, from live
    /// counters — never invented: every clause reads a value the
    /// pipeline measured. The app shows this while a call is
    /// live so a silent audio failure is visible instead of a
    /// bare "Connected". Counter meanings: `sent_audio_packets`
    /// proves the mic / encode / track-write path works locally
    /// (packets handed to the driver before DTLS finishes are
    /// counted too — they prove nothing about delivery);
    /// `remote_audio_frames` proves the peer's audio arrived and
    /// decoded; `remote_audio_played` proves it reached the
    /// speaker. Examples: "Mic on · sent 120 pkts · Heard 90
    /// frames, played 90", "No microphone · No audio heard from
    /// peer yet", "Peer audio arrived (40 frames) but the
    /// speaker never played it (3 playback errors)". The
    /// pipeline's `last_error` is appended only to the
    /// microphone-failing clause, where the mic loop is what
    /// wrote it; elsewhere it may hold a video warning, and
    /// the audio line stays audio.
    #[must_use]
    pub fn audio_status_text(&self) -> String {
        let stats = self.stats();
        let mut parts: Vec<String> = Vec::new();
        if stats.has_mic {
            if stats.sent_audio_packets == 0 {
                if stats.mic_capture_errors > 0 || stats.mic_encode_errors > 0 {
                    let mut clause = format!(
                        "Microphone failing ({} capture, {} encode errors) — nothing sent",
                        stats.mic_capture_errors, stats.mic_encode_errors
                    );
                    if let Some(error) = self.last_error() {
                        use std::fmt::Write as _;
                        let _ = write!(clause, " · {error}");
                    }
                    parts.push(clause);
                } else {
                    parts.push("Mic on · nothing sent yet".to_string());
                }
            } else {
                parts.push(format!("Mic on · sent {} pkts", stats.sent_audio_packets));
            }
        } else {
            parts.push("No microphone".to_string());
        }
        if self.is_muted() {
            parts.push("Muted".to_string());
        }
        if stats.remote_audio_frames == 0 {
            if stats.remote_audio_decode_errors > 0 {
                parts.push(format!(
                    "Peer audio arriving but failing to decode ({} errors)",
                    stats.remote_audio_decode_errors
                ));
            } else {
                parts.push("No audio heard from peer yet".to_string());
            }
        } else if stats.remote_audio_played == 0 {
            if stats.has_speaker {
                parts.push(format!(
                    "Peer audio arrived ({} frames) but the speaker never played it ({} playback errors)",
                    stats.remote_audio_frames, stats.speaker_playback_errors
                ));
            } else {
                parts.push(format!(
                    "No speaker — peer audio arrived ({} frames) but cannot play",
                    stats.remote_audio_frames
                ));
            }
        } else {
            parts.push(format!(
                "Heard {} frames, played {}",
                stats.remote_audio_frames, stats.remote_audio_played
            ));
        }
        if stats.remote_audio_concealed > 0 {
            parts.push(format!(
                "concealed {} lost frames · jitter {:.0} ms · buffer {} ms",
                stats.remote_audio_concealed, stats.audio_jitter_ms, stats.audio_target_delay_ms
            ));
        }
        parts.join(" · ")
    }

    /// The latest backend warning, if any (e.g. no microphone).
    /// `None` means every leg that was attempted opened cleanly.
    #[must_use]
    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok()?.clone()
    }

    fn set_error(&self, message: String) {
        if let Ok(mut guard) = self.last_error.lock() {
            *guard = Some(message);
        }
    }

    /// The latest screen-share-specific failure, if any: the
    /// capture could not be opened, or it produced no frames
    /// (the user declined the system screen-capture dialog).
    /// `None` when sharing never failed or is not running.
    #[must_use]
    pub fn screen_share_error(&self) -> Option<String> {
        self.screen_error.lock().ok()?.clone()
    }

    fn set_screen_error(&self, message: String) {
        if let Ok(mut guard) = self.screen_error.lock() {
            *guard = Some(message);
        }
    }

    fn clear_screen_error(&self) {
        if let Ok(mut guard) = self.screen_error.lock() {
            *guard = None;
        }
    }
}

/// Encode one RGBA frame as a PNG. `None` when the frame is not
/// RGBA, its data is the wrong length, or encoding fails.
fn frame_to_png(frame: &VideoFrame) -> Option<Vec<u8>> {
    if frame.format != "RGBA" {
        return None;
    }
    png_rgba(frame.width, frame.height, &frame.data)
}

/// Encode RGBA8888 bytes as a PNG. `None` when the data is too
/// short for the size or the encoder fails.
fn png_rgba(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let expected = usize::try_from(width)
        .ok()?
        .checked_mul(usize::try_from(height).ok()?)?
        .checked_mul(4)?;
    if rgba.len() < expected {
        return None;
    }
    let mut buf = Vec::new();
    let mut encoder = png::Encoder::new(&mut buf, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().ok()?;
    writer.write_image_data(&rgba[..expected]).ok()?;
    writer.finish().ok()?;
    Some(buf)
}

/// Microphone loop: capture 20 ms frames, resample to 48 kHz
/// stereo, Opus-encode, and write one RTP packet per frame.
/// Runs on a plain thread until `stop` is set; every failure is
/// a 20 ms sleep and a retry, never a hot spin or a fake frame.
//
// The loop owns the mic and the audio track for the thread's
// lifetime (they are moved into the spawned thread), so passing
// them by value is the point, not a needless copy.
// `pub(crate)`: the end-to-end audio tests in `webrtc.rs` drive
// this loop directly with a fake microphone.
/// Apply the latest adaptive bitrate/loss verdict to the
/// Opus encoder, on change only.
fn apply_audio_adaptation(
    pipeline: &MediaPipeline,
    opus: &mut OpusAudio,
    last_loss_percent: &mut u8,
    applied_audio: &mut Option<(u64, u8)>,
) {
    if let Some(adaptation) = pipeline.current_adaptation() {
        // slice7: unknown loss holds the last measured
        // percent (see `opus_loss_percent`); it must not
        // reset FEC off / DTX on mid-call whenever a
        // stats sample has no receiver report.
        let loss_percent = opus_loss_percent(adaptation.loss_permille, *last_loss_percent);
        *last_loss_percent = loss_percent;
        let target = (adaptation.decision.target_audio_bitrate_bps, loss_percent);
        if *applied_audio != Some(target) {
            *applied_audio = Some(target);
            let bps = u32::try_from(target.0).unwrap_or(32_000);
            let _ = opus.set_bitrate_bps(bps);
            let _ = opus.set_expected_loss_percent(target.1);
        }
    }
}

/// Count a microphone capture failure and keep the exact
/// backend error (first failure, then every fiftieth) — a
/// bare count cannot tell a starved `AAudio` stream from a
/// disconnected device. Sleeps a frame so a failing mic is
/// not spun on silently.
fn note_mic_capture_error(pipeline: &MediaPipeline, error: &crate::MediaError) {
    let previous = pipeline.mic_capture_errors.fetch_add(1, Ordering::Release);
    if previous == 0 || previous % 50 == 49 {
        pipeline.set_error(format!("microphone capture failing: {error}"));
    }
    std::thread::sleep(std::time::Duration::from_millis(20));
}

#[expect(clippy::needless_pass_by_value)]
pub(crate) fn mic_loop(
    pipeline: Arc<MediaPipeline>,
    mut mic: Box<dyn MicSource>,
    audio_track: Arc<TrackLocalStaticRTP>,
    ssrc: u32,
    runtime: &tokio::runtime::Handle,
) {
    let Ok(mut opus) = OpusAudio::new() else {
        pipeline.set_error("Opus encoder could not be created".to_string());
        return;
    };
    // slice7: before any receiver report lands the link
    // state is unknown, not clean: start protective (FEC
    // on, DTX off at 5% expected loss, matching the SDP
    // useinbandfec claim) and let the first measured
    // report relax it. Starting at 0% left the call's
    // first seconds — the loss-prone ICE/DTLS warm-up —
    // with no FEC at all.
    let mut last_loss_percent: u8 = 5;
    let _ = opus.set_expected_loss_percent(last_loss_percent);
    let mut sequence: u16 = 0;
    let mut timestamp: u32 = 0;
    // Last adaptive (audio bps, loss %) applied to the Opus
    // encoder, so reconfiguration happens on change only.
    let mut applied_audio: Option<(u64, u8)> = None;
    // VAD + noise gate + AGC state for this mic (see
    // `voice_processing.rs`); lives across frames so the
    // noise floor and gain slew are continuous.
    let toggles = pipeline
        .voice_processing
        .lock()
        .map_or_else(|_| VoiceProcessingToggles::default(), |guard| *guard);
    let mut voice = VoiceProcessor::with_toggles(toggles); // slice7:
    while !pipeline.is_stopped() {
        apply_audio_adaptation(
            &pipeline,
            &mut opus,
            &mut last_loss_percent,
            &mut applied_audio,
        );
        let frame = match mic.capture_frame() {
            Ok(frame) => frame,
            Err(error) => {
                note_mic_capture_error(&pipeline, &error);
                continue;
            }
        };
        // Re-read per frame: a microphone reopen (route change,
        // fallback-ladder step) may negotiate a different rate
        // or channel count mid-call, and resampling from the
        // format reported at open would garble every frame
        // after it.
        let in_rate = mic.input_sample_rate();
        let in_channels = mic.input_channels();
        // The mute gate spans the mute check, the encode and the
        // send: `set_muted` takes the same lock, so a mute can
        // never land between the check and the send and let one
        // last packet out after mute. The capture above stays
        // outside the lock, so a muted mic keeps being drained.
        let _gate = pipeline
            .mute_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if pipeline.is_muted() || !pipeline.media_gate_open() {
            continue; // slice6 media gate
        }
        let pcm = resample_to_48k_stereo(&frame, in_rate, in_channels);
        // Normalise to exactly one 20 ms Opus frame first: the
        // resampler's integer frame count is not always a valid
        // Opus frame size (a 22 050 Hz mic resamples to 957
        // frames), and `encode_pcm` rejects those — without this
        // a device that always resamples short loses every
        // outbound frame with no error anywhere.
        let mut pcm = opus_frame_20ms(pcm);
        // Residual echo suppression: attenuate the share
        // of the mic signal explained by the far end we
        // just played (loudspeaker → mic). Platform AEC
        // (Android call mode) is primary; this is the
        // safety net where there is none, and it leaves
        // uncorrelated near-end speech alone.
        if toggles.aec
            && let Ok(mut echo) = pipeline.echo.lock()
        {
            echo.process(&mut pcm);
        }
        // Voice processing after echo suppression (which
        // needs the un-gated mic): VAD, soft noise gate
        // between speech, slow AGC, limiter — before Opus
        // encode, so the peer hears normalised level and
        // the speaking indicator below matches it.
        voice.process(&mut pcm);
        if let Ok(mut level) = pipeline.local_level.lock() {
            *level = rms_level(&pcm);
        }
        let Ok(packet) = opus.encode_pcm(&pcm) else {
            pipeline.mic_encode_errors.fetch_add(1, Ordering::Release);
            continue;
        };
        // Relay-tree mode: prefix our source tag so every
        // hop (and the final receiver) knows whose voice
        // this is on a shared leg track.
        let Some(packet) = pipeline.tag_local_payload(SFRAME_KIND_AUDIO, &Bytes::from(packet))
        else {
            // SFrame armed but sealing failed: drop, never
            // send plaintext into the relay tree.
            continue;
        };
        let rtp = RtpPacket {
            header: RtpHeader {
                version: 2,
                padding: false,
                extension: false,
                marker: false,
                payload_type: OPUS_PAYLOAD_TYPE,
                sequence_number: sequence,
                timestamp,
                ssrc,
                csrc: Vec::new(),
                extension_profile: 0,
                extensions: Vec::new(),
                extensions_padding: 0,
            },
            payload: packet,
        };
        sequence = sequence.wrapping_add(1);
        timestamp = timestamp.wrapping_add(OPUS_RTP_TIMESTAMP_STEP);
        let payload = rtp.payload.clone();
        // Volunteer-relay copy of the exact encoded packet
        // (armed only for a 1:1 call with a relay session).
        pipeline.tap_media(
            "audio",
            timestamp.wrapping_sub(OPUS_RTP_TIMESTAMP_STEP),
            false,
            &payload,
        );
        let sent = block_on_write_rtp(runtime, &audio_track, rtp);
        if sent {
            pipeline.sent_audio_packets.fetch_add(1, Ordering::Release);
        }
        send_fanout_audio(
            &pipeline,
            runtime,
            &payload,
            sequence.wrapping_sub(1),
            timestamp.wrapping_sub(OPUS_RTP_TIMESTAMP_STEP),
        );
        if !sent {
            // The track is not bound yet (no remote description)
            // or the call just ended: wait a frame and retry.
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

/// Group fan-out: the same encoded packet to every extra
/// leg's track (own SSRC). A leg whose track is not bound
/// yet just misses this frame.
fn send_fanout_audio(
    pipeline: &MediaPipeline,
    runtime: &tokio::runtime::Handle,
    payload: &Bytes,
    sequence_number: u16,
    timestamp: u32,
) {
    let fanout: Vec<(Arc<TrackLocalStaticRTP>, u32)> = pipeline.fanout_audio.lock().map_or_else(
        |_| Vec::new(),
        |guard| {
            guard
                .iter()
                .map(|leg| (Arc::clone(&leg.track), leg.ssrc))
                .collect()
        },
    );
    for (track, leg_ssrc) in fanout {
        let leg_rtp = RtpPacket {
            header: RtpHeader {
                version: 2,
                padding: false,
                extension: false,
                marker: false,
                payload_type: OPUS_PAYLOAD_TYPE,
                sequence_number,
                timestamp,
                ssrc: leg_ssrc,
                csrc: Vec::new(),
                extension_profile: 0,
                extensions: Vec::new(),
                extensions_padding: 0,
            },
            payload: payload.clone(),
        };
        if block_on_write_rtp(runtime, &track, leg_rtp) {
            pipeline
                .group_fanout_packets
                .fetch_add(1, Ordering::Release);
        }
    }
}

/// One playout tick for a remote audio stream: ask the
/// jitter buffer what is due, decode it (or conceal the
/// loss — Opus FEC from the next packet first, PLC as
/// fallback), and return 48 kHz stereo PCM. `None` when
/// nothing is due. Counters are updated here so the 1:1
/// and group-leg loops cannot drift apart in what they
/// report. `record_stats` is true for the primary leg,
/// whose jitter counters the call screen shows.
fn playout_pcm(
    pipeline: &MediaPipeline,
    buffer: &mut JitterBuffer,
    opus: &mut OpusAudio,
    now_ms: u64,
    record_stats: bool,
) -> Option<Vec<i16>> {
    let playout = buffer.pop_due(now_ms);
    if record_stats && let Ok(mut guard) = pipeline.jitter_stats.lock() {
        *guard = buffer.stats();
    }
    match playout {
        Playout::Frame { payload, .. } => {
            if let Ok(pcm) = opus.decode_frame(&payload) {
                pipeline.remote_audio_frames.fetch_add(1, Ordering::Release);
                Some(opus_frame_20ms(pcm))
            } else {
                pipeline
                    .remote_audio_decode_errors
                    .fetch_add(1, Ordering::Release);
                None
            }
        }
        Playout::Conceal { next_payload, .. } => {
            // FEC uses real transmitted data about the
            // lost frame; PLC extrapolates. Either beats
            // a 20 ms hole. The next packet is not
            // consumed by FEC decoding and still plays
            // normally on its own tick.
            let concealed = next_payload
                .as_deref()
                .and_then(|next| opus.decode_fec(next).ok())
                .or_else(|| opus.decode_plc().ok());
            if let Some(pcm) = concealed {
                pipeline
                    .remote_audio_concealed
                    .fetch_add(1, Ordering::Release);
                Some(opus_frame_20ms(pcm))
            } else {
                pipeline
                    .remote_audio_decode_errors
                    .fetch_add(1, Ordering::Release);
                None
            }
        }
        Playout::Wait | Playout::Idle => None,
    }
}

/// Remote-media loop: sink payloads -> Opus decode -> speaker
/// for audio, and sink payloads -> VP8 reassemble -> the video
/// decode task ([`remote_video_decode_loop`]) for video. Audio
/// is the priority here: VP8 decode runs on its own task
/// because a decode that stalls this loop stalls the 20 ms
/// audio frames behind it in the sink (a `MediaCodec` input wait
/// is up to 10 ms per frame on Android, a software decode far
/// more on desktop — enough, in a video call, to fill the
/// 128-message sink, block the audio pump, and drop remote
/// audio). Runs on the runtime until `stop` is set or the sink
/// closes.
//
// The task owns the sink and the speaker for its lifetime (they
// are moved into the spawned task), so passing them by value is
// the point, not a needless copy.
// `pub(crate)`: the end-to-end audio tests in `webrtc.rs` drive
// this loop directly with a fake speaker.
/// Per-source receive state on a relay leg: one leg
/// carries many participants' streams, each source keeps
/// its own jitter buffer / Opus decoder / VP8 assembler
/// so interleaved streams never corrupt each other.
struct SourceAudio {
    jitter: JitterBuffer,
    opus: OpusAudio,
    synthetic_sequence: u16,
}

/// Split one received payload into `(source, codec
/// payload, tagged bytes for forwarding)`. Tagged
/// payloads name their originator; untagged payloads are
/// the leg peer's own stream (pre-relay packets / 1:1)
/// and are tagged with the leg peer for forwarding.
fn relay_source<'a>(leg_peer: &str, payload: &'a [u8]) -> (String, &'a [u8], Option<Vec<u8>>) {
    match untag_payload(payload) {
        Some((source, codec)) => (source.to_string(), codec, Some(payload.to_vec())),
        None => (
            leg_peer.to_string(),
            payload,
            tag_payload(leg_peer, payload),
        ),
    }
}

/// Per-source tile decode channels, spawned on demand for
/// forwarded participants.
type TileTxMap = std::collections::BTreeMap<String, tokio::sync::mpsc::Sender<Vec<u8>>>;

/// Whether `source` is our own stream coming back around
/// the relay tree (a loop: never decode or re-forward it).
fn is_own_stream(pipeline: &MediaPipeline, source: &str) -> bool {
    let local_id = pipeline
        .relay
        .lock()
        .map_or_else(|_| String::new(), |relay| relay.local_id.clone());
    !local_id.is_empty() && source == local_id
}

/// Forward one received packet along the relay tree when
/// relay mode is on and the packet could be source-tagged.
async fn forward_relay_if_enabled(
    pipeline: &MediaPipeline,
    leg_peer: &str,
    received: &RemoteTrackPayload,
    tagged: Option<&Vec<u8>>,
) {
    if pipeline.relay_enabled()
        && let Some(tagged) = tagged
    {
        pipeline
            .forward_relay_packet(
                leg_peer,
                &received.kind,
                tagged,
                received.timestamp.unwrap_or(0),
                received.marker,
            )
            .await;
    }
}

// slice7: wall-clock millis for PLI throttling / keyframe
// request timestamps (the pipeline's other clocks are
// caller-supplied; RTCP feedback has no caller).
fn wall_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Per-source VP8 assemblers (slice7): the sequence-aware
/// assembler for packets carrying RTP header facts, plus
/// the legacy S-bit assembler for headerless injection
/// (tests / local relay), with legacy bytes held so
/// assembly can be capped (see [`route_remote_video`]).
struct SourceAssembler {
    seq: Vp8ReorderAssembler,
    legacy: Vp8FrameAssembler,
    legacy_bytes: usize,
    /// SSRC the sequence assembler is synchronised to;
    /// a change resets it (new sequence space).
    ssrc: Option<u32>,
}

impl Default for SourceAssembler {
    fn default() -> Self {
        Self {
            // slice7: PLI re-raise aligned with the
            // pipeline PLI throttle (1 s), not the
            // assembler's 500 ms default.
            seq: Vp8ReorderAssembler::new(crate::vp8_reorder::Vp8ReorderConfig {
                pli_repeat_ms: KEYFRAME_REQUEST_MIN_INTERVAL_MILLIS,
                ..crate::vp8_reorder::Vp8ReorderConfig::default()
            }),
            legacy: Vp8FrameAssembler::default(),
            legacy_bytes: 0,
            ssrc: None,
        }
    }
}

type AssemblerMap = std::collections::BTreeMap<String, SourceAssembler>;

/// Largest VP8 frame assembled from the network. A 4K60
/// keyframe at the ladder's top bitrate is a few MiB; a
/// peer that never starts a new frame must not grow the
/// assembler's buffer without bound.
const MAX_ASSEMBLED_VIDEO_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// slice7: route one completed VP8 frame: the leg peer's
/// own frames go to `video_frame_tx`, a forwarded
/// participant's frames go to their own tile decode task,
/// spawned on demand.
fn dispatch_video_frame(
    pipeline: &Arc<MediaPipeline>,
    leg_peer: &str,
    source: &str,
    frame: Vec<u8>,
    tile_txs: &mut TileTxMap,
    video_frame_tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
) {
    if source == leg_peer {
        match video_frame_tx.try_send(frame) {
            Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                pipeline
                    .remote_video_decode_dropped
                    .fetch_add(1, Ordering::Release);
            }
        }
    } else {
        // Forwarded participant: decode into their own
        // tile, spawned on demand.
        if !tile_txs.contains_key(source) && tile_txs.len() >= MAX_SOURCES_PER_LEG {
            pipeline
                .remote_video_decode_dropped
                .fetch_add(1, Ordering::Release);
            return;
        }
        let tx = tile_txs.entry(source.to_string()).or_insert_with(|| {
            let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
            let pipeline = Arc::clone(pipeline);
            let peer = source.to_string();
            tokio::spawn(async move {
                leg_video_decode_loop(pipeline, peer, rx).await;
            });
            tx
        });
        if tx.try_send(frame).is_err() {
            pipeline
                .remote_video_decode_dropped
                .fetch_add(1, Ordering::Release);
        }
    }
}

/// Reassemble one remote video payload and route complete
/// frames. slice7: packets carrying RTP header facts go
/// through the sequence/timestamp/marker-aware assembler
/// (reorder buffer + deadline + dup/late drop + gap
/// detection; an abandoned frame sends a real RTCP PLI on
/// this leg and counts the signalling-fallback need);
/// headerless injection keeps the legacy S-bit assembler.
#[expect(clippy::too_many_arguments)]
fn route_remote_video(
    pipeline: &Arc<MediaPipeline>,
    leg_peer: &str,
    source: &str,
    codec: &[u8],
    rtp: Option<(u16, u32, bool, Option<u32>)>,
    now_millis: u64,
    sink: &RemoteTrackSink,
    assemblers: &mut AssemblerMap,
    tile_txs: &mut TileTxMap,
    video_frame_tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
) {
    if codec.len() > MAX_PIPELINE_PAYLOAD_BYTES {
        pipeline.remote_video_errors.fetch_add(1, Ordering::Release);
        return;
    }
    if !assemblers.contains_key(source) && assemblers.len() >= MAX_SOURCES_PER_LEG {
        pipeline.remote_video_errors.fetch_add(1, Ordering::Release);
        return;
    }
    pipeline.remote_video_frames.fetch_add(1, Ordering::Release);
    pipeline
        .remote_video_bytes
        .fetch_add(codec.len() as u64, Ordering::Release);
    // Aggregate cap across sources: per-source caps alone
    // still allow sources x 8 MiB of partial frames.
    let total_assembled: usize = assemblers
        .values()
        .map(|assembler| {
            assembler
                .seq
                .buffered_bytes()
                .saturating_add(assembler.legacy_bytes)
        })
        .fold(0usize, usize::saturating_add);
    if total_assembled > MAX_TOTAL_ASSEMBLED_BYTES {
        pipeline.remote_video_errors.fetch_add(1, Ordering::Release);
        return;
    }
    let assembler = assemblers.entry(source.to_string()).or_default();
    let frames = if let Some((sequence, timestamp, marker, ssrc)) = rtp {
        // slice7: SSRC change = new sequence space; reset
        // instead of NACKing the old stream's tail forever.
        if ssrc.is_some() && assembler.ssrc.is_some() && assembler.ssrc != ssrc {
            assembler.seq.reset();
        }
        if ssrc.is_some() {
            assembler.ssrc = ssrc;
        }
        let output = assembler
            .seq
            .feed(sequence, timestamp, marker, codec, now_millis);
        // slice7 feedback attribution: RTCP NACK/PLI only
        // for the leg peer's own stream. Relay-forwarded
        // sources share the leg track/SSRC with per-source
        // sequence counters multiplexed onto it, so a NACK
        // naming a forwarded source's sequence could make
        // the responder retransmit a different source's
        // packet with the same sequence, and a PLI would
        // force the relay peer's encoder, not the
        // originator's. Forwarded-source loss therefore
        // counts the keyframe need (signalling fallback /
        // periodic keyframe) and sends no misleading RTCP.
        // One SDP-bound SSRC per source is the real fix
        // and needs renegotiation design; until then PLI
        // names the leg peer's own SSRC exactly and NACK
        // is suppressed on multiplexed legs (see
        // `relay_multiplexed`).
        if output.pli_requested {
            if source == leg_peer {
                pipeline.note_video_keyframe_need(sink, assembler.ssrc);
            } else {
                pipeline
                    .remote_video_needs_keyframe
                    .fetch_add(1, Ordering::Release);
            }
        }
        if source == leg_peer && !output.nack.is_empty() {
            pipeline.send_assembler_nack(sink, assembler.ssrc, output.nack);
        }
        output.frames.into_iter().map(|frame| frame.data).collect()
    } else {
        assembler.legacy_bytes = assembler.legacy_bytes.saturating_add(codec.len());
        if assembler.legacy_bytes > MAX_ASSEMBLED_VIDEO_FRAME_BYTES {
            // Frame never terminates: drop the partial frame
            // and the assembler state with it, count it, and
            // resync on the next frame start.
            assembler.legacy = Vp8FrameAssembler::default();
            assembler.legacy_bytes = 0;
            pipeline.remote_video_errors.fetch_add(1, Ordering::Release);
            return;
        }
        match assembler.legacy.feed(codec) {
            Some(frame) => {
                assembler.legacy_bytes = codec.len();
                vec![frame]
            }
            None => Vec::new(),
        }
    };
    for frame in frames {
        dispatch_video_frame(pipeline, leg_peer, source, frame, tile_txs, video_frame_tx);
    }
}

/// slice7: deadline-poll every source assembler on the
/// media loops' 20 ms tick, so a gap that outlives the
/// reorder deadline abandons its frame and PLIs promptly
/// even when no further packet arrives to notice it.
fn poll_assemblers(
    pipeline: &Arc<MediaPipeline>,
    leg_peer: &str,
    now_millis: u64,
    sink: &RemoteTrackSink,
    assemblers: &mut AssemblerMap,
    tile_txs: &mut TileTxMap,
    video_frame_tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
) {
    let sources: Vec<String> = assemblers.keys().cloned().collect();
    for source in sources {
        let Some(assembler) = assemblers.get_mut(&source) else {
            continue;
        };
        let output = assembler.seq.poll(now_millis);
        // slice7 feedback attribution: RTCP NACK/PLI only
        // for the leg peer's own stream. Relay-forwarded
        // sources share the leg track/SSRC with per-source
        // sequence counters multiplexed onto it, so a NACK
        // naming a forwarded source's sequence could make
        // the responder retransmit a different source's
        // packet with the same sequence, and a PLI would
        // force the relay peer's encoder, not the
        // originator's. Forwarded-source loss therefore
        // counts the keyframe need (signalling fallback /
        // periodic keyframe) and sends no misleading RTCP.
        // One SDP-bound SSRC per source is the real fix
        // and needs renegotiation design; until then PLI
        // names the leg peer's own SSRC exactly and NACK
        // is suppressed on multiplexed legs (see
        // `relay_multiplexed`).
        if output.pli_requested {
            if source == leg_peer {
                pipeline.note_video_keyframe_need(sink, assembler.ssrc);
            } else {
                pipeline
                    .remote_video_needs_keyframe
                    .fetch_add(1, Ordering::Release);
            }
        }
        if source == leg_peer && !output.nack.is_empty() {
            pipeline.send_assembler_nack(sink, assembler.ssrc, output.nack);
        }
        for frame in output.frames {
            dispatch_video_frame(
                pipeline,
                leg_peer,
                &source,
                frame.data,
                tile_txs,
                video_frame_tx,
            );
        }
    }
}

/// Queue one remote audio payload into its source's jitter
/// buffer, creating the per-source Opus decoder on first
/// use. `error_message` is surfaced if that decoder cannot
/// be created (the packet is then dropped).
fn queue_remote_audio(
    pipeline: &MediaPipeline,
    sources: &mut std::collections::BTreeMap<String, SourceAudio>,
    source: &str,
    codec: &[u8],
    sequence: Option<u16>,
    started: std::time::Instant,
    error_message: &str,
) {
    if codec.len() > MAX_PIPELINE_PAYLOAD_BYTES {
        return;
    }
    if !sources.contains_key(source) {
        if sources.len() >= MAX_SOURCES_PER_LEG {
            return;
        }
        if let Ok(opus) = OpusAudio::new() {
            sources.insert(
                source.to_string(),
                SourceAudio {
                    jitter: JitterBuffer::new(),
                    opus,
                    synthetic_sequence: 0,
                },
            );
        } else {
            pipeline.set_error(error_message.to_string());
            return;
        }
    }
    let Some(state) = sources.get_mut(source) else {
        return;
    };
    let sequence = sequence.unwrap_or(state.synthetic_sequence);
    state.synthetic_sequence = sequence.wrapping_add(1);
    #[expect(clippy::cast_possible_truncation)]
    let arrival_ms = started.elapsed().as_millis() as u64;
    state.jitter.push(sequence, codec.to_vec(), arrival_ms);
}

/// Play one mixed/decoded PCM frame on the speaker: echo
/// reference first, then resample to the device rate.
fn play_pcm_to_speaker(
    pipeline: &MediaPipeline,
    speaker: &Arc<dyn SpeakerSink>,
    speaker_rate: u32,
    speaker_channels: u16,
    pcm: &[i16],
) {
    if let Ok(mut echo) = pipeline.echo.lock() {
        echo.push_reference(pcm);
    }
    let pcm = resample_from_48k_stereo(pcm, speaker_rate, speaker_channels);
    match speaker.play_pcm(&pcm) {
        Ok(()) => {
            pipeline.remote_audio_played.fetch_add(1, Ordering::Release);
        }
        Err(error) => {
            pipeline
                .speaker_playback_errors
                .fetch_add(1, Ordering::Release);
            pipeline.set_error(format!("speaker playback failed: {error}"));
        }
    }
}

#[expect(clippy::too_many_lines)]
pub(crate) async fn remote_media_loop(
    pipeline: Arc<MediaPipeline>,
    sink: RemoteTrackSink,
    speaker: Option<Arc<dyn SpeakerSink>>,
    video_frame_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
) {
    let (speaker_rate, speaker_channels) = speaker.as_ref().map_or((OPUS_SAMPLE_RATE, 2), |s| {
        (s.output_sample_rate(), s.output_channels())
    });
    // Per-source state: in relay-tree mode this leg carries
    // many participants' streams; in 1:1 there is exactly
    // one source (the leg peer, untagged).
    let mut sources: std::collections::BTreeMap<String, SourceAudio> =
        std::collections::BTreeMap::new();
    let mut assemblers: AssemblerMap = std::collections::BTreeMap::new();
    let mut tile_txs: std::collections::BTreeMap<String, tokio::sync::mpsc::Sender<Vec<u8>>> =
        std::collections::BTreeMap::new();
    let started = std::time::Instant::now();
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(20));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut previous_gain: Option<f32> = None;
    // Exact-duplicate window: the same encoded packet can
    // arrive direct (WebRTC) and via a volunteer relay
    // session; decoding both would double audio and corrupt
    // VP8 assembly. Keyed by kind+timestamp+payload hash —
    // sequence numbers differ between the two paths.
    let mut seen_remote: std::collections::VecDeque<u64> = std::collections::VecDeque::new();
    while !pipeline.is_stopped() {
        tokio::select! {
            received = sink.recv() => {
                let Some(received) = received else {
                    return;
                };
                if (received.kind != "audio" && received.kind != "video")
                    || received.payload.len() > MAX_PIPELINE_PAYLOAD_BYTES
                {
                    continue;
                }
                {
                    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
                    for byte in received.kind.bytes()
                        .chain(received.timestamp.unwrap_or(0).to_be_bytes())
                        .chain(received.payload.iter().copied())
                    {
                        hash ^= u64::from(byte);
                        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                    }
                    if seen_remote.contains(&hash) {
                        pipeline
                            .duplicate_remote_packets
                            .fetch_add(1, Ordering::Release);
                        continue;
                    }
                    seen_remote.push_back(hash);
                    if seen_remote.len() > 1024 {
                        seen_remote.pop_front();
                    }
                }
                let primary_peer = pipeline
                    .primary_peer
                    .lock()
                    .map_or_else(|_| String::new(), |guard| guard.clone());
                let leg_peer = if primary_peer.is_empty() {
                    "primary".to_string()
                } else {
                    primary_peer.clone()
                };
                let (source, codec, tagged) = relay_source(&leg_peer, &received.payload);
                if is_own_stream(&pipeline, &source) {
                    continue;
                }
                // Verify before forwarding: opening here
                // authenticates SFrame + authorship and marks
                // replay, so garbage/forged/replayed packets
                // die on this leg instead of being amplified
                // around the tree for every receiver to drop.
                let kind_byte = if received.kind == "video" {
                    SFRAME_KIND_VIDEO
                } else {
                    SFRAME_KIND_AUDIO
                };
                let Some(codec) = pipeline.open_remote_codec(&leg_peer, &source, kind_byte, codec)
                else {
                    continue;
                };
                forward_relay_if_enabled(&pipeline, &leg_peer, &received, tagged.as_ref()).await;
                if received.kind == "video" {
                    route_remote_video(
                        &pipeline,
                        &leg_peer,
                        &source,
                        &codec,
                        received
                            .sequence
                            .zip(received.timestamp)
                            .map(|(seq, ts)| (seq, ts, received.marker, received.ssrc)),
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                        &sink,
                        &mut assemblers,
                        &mut tile_txs,
                        &video_frame_tx,
                    );
                    continue;
                }
                queue_remote_audio(
                    &pipeline,
                    &mut sources,
                    &source,
                    &codec,
                    received.sequence,
                    started,
                    "Opus decoder could not be created",
                );
            }
            _ = tick.tick() => {
                #[expect(clippy::cast_possible_truncation)]
                let now_ms = started.elapsed().as_millis() as u64;
                let primary_peer = pipeline
                    .primary_peer
                    .lock()
                    .map_or_else(|_| String::new(), |guard| guard.clone());
                // slice7: assembler reorder-deadline poll.
                poll_assemblers(
                    &pipeline,
                    if primary_peer.is_empty() { "primary" } else { &primary_peer },
                    now_ms,
                    &sink,
                    &mut assemblers,
                    &mut tile_txs,
                    &video_frame_tx,
                );
                let only_source = sources.len() == 1;
                for (source, state) in &mut sources {
                    let record_stats =
                        source == &primary_peer || (primary_peer.is_empty() && only_source);
                    let Some(mut pcm) = playout_pcm(
                        &pipeline,
                        &mut state.jitter,
                        &mut state.opus,
                        now_ms,
                        record_stats,
                    ) else {
                        continue;
                    };
                    if pipeline.group_mixing.load(Ordering::Acquire) {
                        if let Ok(mut mixer) = pipeline.mixer.lock() {
                            mixer.set_peer_volume(source, pipeline.peer_volume(source));
                            mixer.push(source, &pcm);
                        }
                        continue;
                    }
                    let gain = pipeline.peer_volume(source);
                    apply_gain_ramp(&mut pcm, previous_gain.unwrap_or(gain), gain);
                    previous_gain = Some(gain);
                    let Some(speaker) = speaker.as_ref() else {
                        continue;
                    };
                    play_pcm_to_speaker(&pipeline, speaker, speaker_rate, speaker_channels, &pcm);
                }
            }
        }
    }
}

/// Remote-video decode task: reassembled VP8 frames arrive on
/// `rx` from [`remote_media_loop`] and are decoded here, so a
/// slow decode never stalls the audio frames that loop is also
/// draining. Owns the VP8 decoder for the call's lifetime;
/// exits when the channel closes (the loop task ending) or the
/// pipeline stops. A frame that arrives before any keyframe is
/// counted as needs-keyframe and dropped; a corrupt frame is
/// counted and dropped — neither ever produces a fake frame.
async fn remote_video_decode_loop(
    pipeline: Arc<MediaPipeline>,
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
) {
    #[cfg(not(target_os = "android"))]
    let mut vp8_decoder = Vp8Decoder::new();
    #[cfg(target_os = "android")]
    let mut vp8_decoder = match Vp8Decoder::new() {
        Ok(decoder) => Some(decoder),
        Err(error) => {
            pipeline.set_error(format!("VP8 decoder unavailable: {error}"));
            None
        }
    };
    while !pipeline.is_stopped() {
        let Some(frame) = rx.recv().await else {
            return;
        };
        #[cfg(not(target_os = "android"))]
        match vp8_decoder.decode(&frame) {
            Ok(Some(decoded)) => {
                pipeline
                    .remote_video_decoded
                    .fetch_add(1, Ordering::Release);
                if pipeline.group_mixing.load(Ordering::Acquire) {
                    let peer = pipeline
                        .primary_peer
                        .lock()
                        .map_or_else(|_| String::new(), |guard| guard.clone());
                    if !peer.is_empty()
                        && let Ok(mut tiles) = pipeline.tiles.lock()
                    {
                        tiles.set(&peer, decoded.clone());
                    }
                }
                if let Ok(mut guard) = pipeline.remote_video.lock() {
                    *guard = Some(decoded);
                }
                pipeline.remote_video_seq.fetch_add(1, Ordering::Release);
            }
            // An invisible alt-ref update: references moved,
            // nothing to show — still decoded.
            Ok(None) => {
                pipeline
                    .remote_video_decoded
                    .fetch_add(1, Ordering::Release);
            }
            Err(Vp8DecodeError::NeedKeyframe) => {
                pipeline
                    .remote_video_needs_keyframe
                    .fetch_add(1, Ordering::Release);
            }
            Err(_) => {
                pipeline.remote_video_errors.fetch_add(1, Ordering::Release);
            }
        }
        #[cfg(target_os = "android")]
        if let Some(decoded) =
            decode_remote_video_frame_android(&pipeline, &mut vp8_decoder, &frame)
        {
            if pipeline.group_mixing.load(Ordering::Acquire) {
                let peer = pipeline
                    .primary_peer
                    .lock()
                    .map_or_else(|_| String::new(), |guard| guard.clone());
                if !peer.is_empty() {
                    if let Ok(mut tiles) = pipeline.tiles.lock() {
                        tiles.set(&peer, decoded.clone());
                    }
                }
            }
            if let Ok(mut guard) = pipeline.remote_video.lock() {
                *guard = Some(decoded);
            }
            pipeline.remote_video_seq.fetch_add(1, Ordering::Release);
        }
    }
}

/// Decode one reassembled remote VP8 frame on Android with the
/// MediaCodec decoder and store the latest RGBA frame for the
/// UI. Called from the video decode task (see
/// [`remote_video_decode_loop`]), not the audio loop, so the
/// codec's input wait (up to 10 ms per frame) never stalls
/// remote audio. `decoder` is `None` when the device has no
/// VP8 decoder (every frame then counts as an error, never a
/// fake frame). Only a frame that is actually stored counts as
/// decoded: `Ok(None)` means the decoder has not produced
/// output for this frame yet (normal one-frame latency), not a
/// decoded frame — counting it used to make the status line say
/// "Peer video is live" while no frame had ever been displayed.
/// Output buffers the decoder produced but could not convert
/// (unknown colour format) are counted as errors, so a black
/// remote video shows up in the counters instead of vanishing.
#[cfg(target_os = "android")]
fn decode_remote_video_frame_android(
    pipeline: &MediaPipeline,
    decoder: &mut Option<Vp8Decoder>,
    frame: &[u8],
) -> Option<VideoFrame> {
    // Whether the decoder has seen a keyframe yet, read before
    // decoding (the decode below may configure it).
    let had_keyframe = decoder.as_ref().is_some_and(|codec| codec.is_configured());
    let is_keyframe = parse_vp8_keyframe_dimensions(frame).is_some();
    match decoder.as_mut().map(|codec| codec.decode(frame)) {
        Some(Ok(Some(decoded))) => {
            pipeline
                .remote_video_decoded
                .fetch_add(1, Ordering::Release);
            return Some(VideoFrame {
                width: decoded.width,
                height: decoded.height,
                format: "RGBA".to_string(),
                data: decoded.rgba,
            });
        }
        Some(Ok(None)) => {
            // No output yet: an interframe before any keyframe
            // is a missing keyframe; a configured decoder that
            // has not produced output yet is a decode still in
            // progress — it counts as neither decoded nor an
            // error, or the status line claims live video for a
            // frame that was never displayed.
            if !is_keyframe && !had_keyframe {
                pipeline
                    .remote_video_needs_keyframe
                    .fetch_add(1, Ordering::Release);
            }
        }
        Some(Err(_)) | None => {
            pipeline.remote_video_errors.fetch_add(1, Ordering::Release);
        }
    }
    // Frames the decoder produced but could not convert (see
    // `Vp8Decoder::take_dropped_outputs`): errors, never
    // silent.
    let dropped = decoder
        .as_mut()
        .map_or(0, |codec| codec.take_dropped_outputs());
    if dropped > 0 {
        pipeline
            .remote_video_errors
            .fetch_add(dropped, Ordering::Release);
    }
    None
}

/// Write one VP8 fragment to every group fan-out video
/// track (per-track SSRC + sequence, shared timestamp and
/// marker). The encoder ran once; this is packet copies.
fn fanout_video_fragment(
    pipeline: &MediaPipeline,
    fragment: &Bytes,
    marker: bool,
    timestamp: u32,
    keyframe: bool,
    runtime: &tokio::runtime::Handle,
) {
    // Assign sequences / shed decisions under the lock,
    // then write after releasing it: a stuck leg write must
    // not block leg removal or drop-fraction updates.
    let mut writes: Vec<(Arc<TrackLocalStaticRTP>, RtpPacket)> = Vec::new();
    {
        let Ok(mut guard) = pipeline.fanout_video.lock() else {
            return;
        };
        for leg in guard.iter_mut() {
            if leg.current_timestamp != Some(timestamp) {
                // New frame on this leg: one shed decision for
                // every fragment of it. Keyframes never shed.
                leg.current_timestamp = Some(timestamp);
                leg.dropping_current =
                    !keyframe && should_drop_frame(leg.frame_index, leg.drop_permille);
                leg.frame_index = leg.frame_index.wrapping_add(1);
                if leg.dropping_current {
                    pipeline
                        .weak_leg_frames_dropped
                        .fetch_add(1, Ordering::Release);
                }
            }
            if leg.dropping_current {
                continue;
            }
            let packet = RtpPacket {
                header: RtpHeader {
                    version: 2,
                    padding: false,
                    extension: false,
                    marker,
                    payload_type: VP8_PAYLOAD_TYPE,
                    sequence_number: leg.sequence,
                    timestamp,
                    ssrc: leg.ssrc,
                    csrc: Vec::new(),
                    extension_profile: 0,
                    extensions: Vec::new(),
                    extensions_padding: 0,
                },
                payload: fragment.clone(),
            };
            leg.sequence = leg.sequence.wrapping_add(1);
            writes.push((Arc::clone(&leg.track), packet));
        }
    }
    for (track, packet) in writes {
        if block_on_write_rtp(runtime, &track, packet) {
            pipeline
                .group_fanout_packets
                .fetch_add(1, Ordering::Release);
        }
    }
}

/// Group mixer tick: every 20 ms, mix one frame from all
/// legs and play it. Runs only while group mixing is live;
/// silence ticks play nothing.
async fn mixer_loop(pipeline: Arc<MediaPipeline>) {
    let (speaker_rate, speaker_channels) = pipeline
        .speaker
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .map_or((OPUS_SAMPLE_RATE, 2), |speaker| {
            (speaker.output_sample_rate(), speaker.output_channels())
        });
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(20));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while !pipeline.is_stopped() {
        tick.tick().await;
        if !pipeline.group_mixing.load(Ordering::Acquire) {
            continue;
        }
        let mixed = pipeline
            .mixer
            .lock()
            .ok()
            .and_then(|mut mixer| mixer.mix_frame());
        let Some(pcm) = mixed else { continue };
        let speaker = pipeline.speaker.lock().ok().and_then(|guard| guard.clone());
        let Some(speaker) = speaker else { continue };
        if let Ok(mut echo) = pipeline.echo.lock() {
            echo.push_reference(&pcm);
        }
        let pcm = resample_from_48k_stereo(&pcm, speaker_rate, speaker_channels);
        match speaker.play_pcm(&pcm) {
            Ok(()) => {
                pipeline.remote_audio_played.fetch_add(1, Ordering::Release);
            }
            Err(error) => {
                pipeline
                    .speaker_playback_errors
                    .fetch_add(1, Ordering::Release);
                pipeline.set_error(format!("speaker playback failed: {error}"));
            }
        }
    }
}

/// One extra group leg's remote media: Opus decode into the
/// mixer, VP8 reassembly to the leg's decode task. Mirrors
/// `remote_media_loop` minus the speaker — the mixer tick
/// owns playback for every leg including the primary.
async fn leg_media_loop(
    pipeline: Arc<MediaPipeline>,
    peer_id: String,
    sink: RemoteTrackSink,
    video_frame_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
) {
    // Per-source state: this leg carries its peer's own
    // stream plus every stream the peer forwards for the
    // subtree behind it.
    let mut sources: std::collections::BTreeMap<String, SourceAudio> =
        std::collections::BTreeMap::new();
    let mut assemblers: AssemblerMap = std::collections::BTreeMap::new();
    let mut tile_txs: std::collections::BTreeMap<String, tokio::sync::mpsc::Sender<Vec<u8>>> =
        std::collections::BTreeMap::new();
    let started = std::time::Instant::now();
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(20));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while !pipeline.is_stopped() {
        tokio::select! {
            received = sink.recv() => {
                let Some(received) = received else {
                    return;
                };
                if (received.kind != "audio" && received.kind != "video")
                    || received.payload.len() > MAX_PIPELINE_PAYLOAD_BYTES
                {
                    continue;
                }
                let (source, codec, tagged) = relay_source(&peer_id, &received.payload);
                if is_own_stream(&pipeline, &source) {
                    continue;
                }
                // Verify before forwarding (see primary loop).
                let kind_byte = if received.kind == "video" {
                    SFRAME_KIND_VIDEO
                } else {
                    SFRAME_KIND_AUDIO
                };
                let Some(codec) = pipeline.open_remote_codec(&peer_id, &source, kind_byte, codec)
                else {
                    continue;
                };
                forward_relay_if_enabled(&pipeline, &peer_id, &received, tagged.as_ref()).await;
                if received.kind == "video" {
                    route_remote_video(
                        &pipeline,
                        &peer_id,
                        &source,
                        &codec,
                        received
                            .sequence
                            .zip(received.timestamp)
                            .map(|(seq, ts)| (seq, ts, received.marker, received.ssrc)),
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                        &sink,
                        &mut assemblers,
                        &mut tile_txs,
                        &video_frame_tx,
                    );
                    continue;
                }
                queue_remote_audio(
                    &pipeline,
                    &mut sources,
                    &source,
                    &codec,
                    received.sequence,
                    started,
                    "Opus decoder could not be created for a group leg",
                );
            }
            _ = tick.tick() => {
                #[expect(clippy::cast_possible_truncation)]
                let now_ms = started.elapsed().as_millis() as u64;
                // slice7: assembler reorder-deadline poll.
                poll_assemblers(
                    &pipeline,
                    &peer_id,
                    now_ms,
                    &sink,
                    &mut assemblers,
                    &mut tile_txs,
                    &video_frame_tx,
                );
                for (source, state) in &mut sources {
                    let Some(pcm) = playout_pcm(
                        &pipeline,
                        &mut state.jitter,
                        &mut state.opus,
                        now_ms,
                        false,
                    ) else {
                        continue;
                    };
                    if let Ok(mut mixer) = pipeline.mixer.lock() {
                        mixer.set_peer_volume(source, pipeline.peer_volume(source));
                        mixer.push(source, &pcm);
                    }
                }
            }
        }
    }
}

/// One extra group leg's VP8 decode task: decoded frames go
/// to that peer's tile (and nowhere else — tiles never
/// overwrite each other).
async fn leg_video_decode_loop(
    pipeline: Arc<MediaPipeline>,
    peer_id: String,
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
) {
    #[cfg(not(target_os = "android"))]
    let mut vp8_decoder = Vp8Decoder::new();
    #[cfg(target_os = "android")]
    let mut vp8_decoder = match Vp8Decoder::new() {
        Ok(decoder) => Some(decoder),
        Err(error) => {
            pipeline.set_error(format!("VP8 decoder unavailable for a group leg: {error}"));
            None
        }
    };
    while !pipeline.is_stopped() {
        let Some(frame) = rx.recv().await else {
            return;
        };
        #[cfg(not(target_os = "android"))]
        match vp8_decoder.decode(&frame) {
            Ok(Some(decoded)) => {
                pipeline
                    .remote_video_decoded
                    .fetch_add(1, Ordering::Release);
                if let Ok(mut tiles) = pipeline.tiles.lock() {
                    tiles.set(&peer_id, decoded);
                }
            }
            Ok(None) => {
                pipeline
                    .remote_video_decoded
                    .fetch_add(1, Ordering::Release);
            }
            Err(Vp8DecodeError::NeedKeyframe) => {
                pipeline
                    .remote_video_needs_keyframe
                    .fetch_add(1, Ordering::Release);
            }
            Err(_) => {
                pipeline.remote_video_errors.fetch_add(1, Ordering::Release);
            }
        }
        #[cfg(target_os = "android")]
        if let Some(decoded) =
            decode_remote_video_frame_android(&pipeline, &mut vp8_decoder, &frame)
        {
            if let Ok(mut tiles) = pipeline.tiles.lock() {
                tiles.set(&peer_id, decoded);
            }
        }
    }
}

/// Desktop-only sender for the VP8 video track: owns the
/// encoder, the RFC 7741 packetiser and the RTP sequence /
/// timestamp state for one call. Created lazily on the first
/// captured frame, so the encoder matches the frame's actual
/// size (capture negotiates down from the request).
#[cfg(not(target_os = "android"))]
struct VideoTrackSender {
    track: Arc<TrackLocalStaticRTP>,
    ssrc: u32,
    sequence: u16,
    timestamp: u32,
    encoder: Option<Vp8Encoder>,
    payloader: rtc::rtp::codec::vp8::Vp8Payloader,
}

#[cfg(not(target_os = "android"))]
impl VideoTrackSender {
    fn new(track: Arc<TrackLocalStaticRTP>, ssrc: u32) -> Self {
        let mut payloader = rtc::rtp::codec::vp8::Vp8Payloader::default();
        // Picture IDs let a receiver detect loss inside a frame
        // (2 bytes per packet); the assembler does not need them
        // yet, but a future loss-aware receiver will.
        payloader.enable_picture_id = true;
        Self {
            track,
            ssrc,
            sequence: 0,
            timestamp: 0,
            encoder: None,
            payloader,
        }
    }

    /// Ask the encoder for a keyframe on the next frame (after a
    /// source switch, so the peer resyncs instead of waiting for
    /// the periodic keyframe). No-op before the encoder exists.
    fn request_keyframe(&mut self) {
        if let Some(encoder) = self.encoder.as_mut() {
            encoder.request_keyframe();
        }
    }

    /// Create the encoder on first use and retarget it on a
    /// material adaptive bitrate change. Returns the desired
    /// bitrate, or `None` when creation failed (recorded).
    fn ensure_encoder(
        &mut self,
        pipeline: &MediaPipeline,
        frame: &VideoFrame,
        video: &VideoConfig,
        fps: u32,
    ) -> Option<u32> {
        if self.encoder.is_none() {
            let bitrate_bps = if video.max_bitrate_kbps == 0 {
                2_000_000
            } else {
                video.max_bitrate_kbps.saturating_mul(1000)
            };
            match Vp8Encoder::new(frame.width, frame.height, fps, bitrate_bps) {
                Ok(encoder) => self.encoder = Some(encoder),
                Err(error) => {
                    pipeline.set_error(format!("VP8 encoder could not be created: {error}"));
                    return None;
                }
            }
        }
        // Adaptive retarget: a material bitrate change (>25%)
        // reconfigures the encoder; small wobble does not
        // (desktop rebuild / Android parameter churn).
        let desired_bps = if video.max_bitrate_kbps == 0 {
            2_000_000
        } else {
            video.max_bitrate_kbps.saturating_mul(1000)
        };
        if let Some(encoder) = self.encoder.as_mut() {
            let current = encoder.bitrate_bps();
            let material =
                current == 0 || desired_bps.abs_diff(current) * 4 > current.max(desired_bps);
            if material
                && desired_bps != current
                && let Err(error) = encoder.set_bitrate_bps(desired_bps)
            {
                pipeline.set_error(format!("VP8 bitrate change failed: {error}"));
            }
        }
        Some(desired_bps)
    }

    /// VP8-encode one captured frame and send it on the video
    /// track as RFC 7741 packets (marker on the last packet of
    /// the frame). A frame rate control skips is not an error;
    /// an encoder failure is recorded and the send skipped.
    fn send(
        &mut self,
        pipeline: &MediaPipeline,
        frame: &VideoFrame,
        video: &VideoConfig,
        fps: u32,
        runtime: &tokio::runtime::Handle,
    ) {
        use rtc::rtp::packetizer::Payloader;
        let Some(desired_bps) = self.ensure_encoder(pipeline, frame, video, fps) else {
            return;
        };
        let Some(encoder) = self.encoder.as_mut() else {
            return;
        };
        let vp8_frame = match encoder.encode(frame) {
            Ok(Some(vp8_frame)) => vp8_frame,
            Ok(None) => return, // rate control skipped this frame
            Err(error) => {
                pipeline.set_error(format!("VP8 encode failed: {error}"));
                return;
            }
        };
        let Ok(fragments) = self
            .payloader
            .payload(VP8_RTP_MTU, &Bytes::from(vp8_frame.data))
        else {
            pipeline.set_error("VP8 packetisation failed".to_string());
            return;
        };
        let count = fragments.len();
        let primary_sheds = pipeline.primary_sheds_frame(vp8_frame.keyframe);
        // RTP pacing: spread this frame's fragments at a
        // headroom rate instead of bursting them onto the
        // link at once (burst = queueing-delay spike + tail
        // drop on carrier NAT). Spread is capped at one
        // frame interval, so pacing never adds a growing
        // backlog. See `rtp_pacer.rs`.
        let frame_bytes: usize = fragments.iter().map(bytes::Bytes::len).sum();
        let pace_rate = pacing_rate_bps(u64::from(desired_bps), frame_bytes, fps);
        let max_spread = std::time::Duration::from_micros(1_000_000 / u64::from(fps.max(1)));
        let mut spread = std::time::Duration::ZERO;
        let mut prev_fragment_bytes = 0_usize;
        for (index, fragment) in fragments.into_iter().enumerate() {
            if index > 0 {
                let delay = inter_packet_delay(prev_fragment_bytes, pace_rate, spread, max_spread);
                if !delay.is_zero() {
                    std::thread::sleep(delay);
                    spread += delay;
                }
            }
            prev_fragment_bytes = fragment.len();
            let Some(fragment) = pipeline.tag_local_payload(SFRAME_KIND_VIDEO, &fragment) else {
                continue;
            };
            if !primary_sheds {
                let packet = RtpPacket {
                    header: RtpHeader {
                        version: 2,
                        padding: false,
                        extension: false,
                        marker: index + 1 == count,
                        payload_type: VP8_PAYLOAD_TYPE,
                        sequence_number: self.sequence,
                        timestamp: self.timestamp,
                        ssrc: self.ssrc,
                        csrc: Vec::new(),
                        extension_profile: 0,
                        extensions: Vec::new(),
                        extensions_padding: 0,
                    },
                    payload: fragment.clone(),
                };
                self.sequence = self.sequence.wrapping_add(1);
                if block_on_write_rtp(runtime, &self.track, packet) {
                    pipeline.sent_video_packets.fetch_add(1, Ordering::Release);
                }
            }
            pipeline.tap_media("video", self.timestamp, index + 1 == count, &fragment);
            fanout_video_fragment(
                pipeline,
                &fragment,
                index + 1 == count,
                self.timestamp,
                vp8_frame.keyframe,
                runtime,
            );
        }
        self.timestamp = self.timestamp.wrapping_add(VP8_CLOCK_RATE / fps.max(1));
        pipeline.sent_video_frames.fetch_add(1, Ordering::Release);
    }
}

/// Android sender for the VP8 video track: the MediaCodec
/// hardware encoder (`android_vp8`), the RFC 7741 packetiser
/// and the RTP sequence / timestamp state for one call.
/// Created lazily on the first captured frame, so the encoder
/// matches the frame's actual size (capture negotiates down
/// from the request); recreated when the frame size changes
/// (source switch), with a keyframe forced so the peer resyncs
/// immediately.
#[cfg(target_os = "android")]
struct VideoTrackSender {
    track: Arc<TrackLocalStaticRTP>,
    ssrc: u32,
    sequence: u16,
    timestamp: u32,
    encoder: Option<Vp8Encoder>,
    payloader: rtc::rtp::codec::vp8::Vp8Payloader,
    /// When the call started, for monotonic presentation
    /// timestamps (the camera gives no pts of its own).
    started: std::time::Instant,
}

#[cfg(target_os = "android")]
impl VideoTrackSender {
    fn new(track: Arc<TrackLocalStaticRTP>, ssrc: u32) -> Self {
        let mut payloader = rtc::rtp::codec::vp8::Vp8Payloader::default();
        // Picture IDs let a receiver detect loss inside a frame
        // (2 bytes per packet); the assembler does not need them
        // yet, but a future loss-aware receiver will.
        payloader.enable_picture_id = true;
        Self {
            track,
            ssrc,
            sequence: 0,
            timestamp: 0,
            encoder: None,
            payloader,
            started: std::time::Instant::now(),
        }
    }

    /// Ask the encoder for a keyframe on the next frame (after a
    /// source switch, so the peer resyncs instead of waiting for
    /// the periodic keyframe). No-op before the encoder exists.
    fn request_keyframe(&mut self) {
        if let Some(encoder) = self.encoder.as_mut() {
            encoder.request_keyframe();
        }
    }

    /// VP8-encode one captured frame and send it on the video
    /// track as RFC 7741 packets (marker on the last packet of
    /// the frame). The frame is RGBA (the capture format); it is
    /// converted to planar I420 first. A frame the encoder
    /// cannot take within 10 ms is dropped and counted, never
    /// queued; an encoder failure is recorded and the send
    /// skipped.
    #[expect(clippy::too_many_lines)]
    fn send(
        &mut self,
        pipeline: &MediaPipeline,
        frame: &VideoFrame,
        video: &VideoConfig,
        fps: u32,
        runtime: &tokio::runtime::Handle,
    ) {
        use rtc::rtp::packetizer::Payloader;
        if self
            .encoder
            .as_ref()
            .is_some_and(|encoder| encoder.dimensions() != (frame.width, frame.height))
        {
            // Source switch or renegotiated size: the encoder
            // was configured for the old size. Drop it; the
            // block below recreates it (and forces a keyframe).
            self.encoder = None;
        }
        if self.encoder.is_none() {
            let bitrate_bps = if video.max_bitrate_kbps == 0 {
                2_000_000
            } else {
                video.max_bitrate_kbps.saturating_mul(1000)
            };
            match Vp8Encoder::new(frame.width, frame.height, fps, bitrate_bps) {
                Ok(mut encoder) => {
                    encoder.request_keyframe();
                    self.encoder = Some(encoder);
                }
                Err(error) => {
                    pipeline.set_error(format!("VP8 encoder could not be created: {error}"));
                    return;
                }
            }
        }
        // Adaptive retarget: a material bitrate change (>25%)
        // reconfigures the encoder; small wobble does not
        // (desktop rebuild / Android parameter churn).
        let desired_bps = if video.max_bitrate_kbps == 0 {
            2_000_000
        } else {
            video.max_bitrate_kbps.saturating_mul(1000)
        };
        if let Some(encoder) = self.encoder.as_mut() {
            let current = encoder.bitrate_bps();
            let material =
                current == 0 || desired_bps.abs_diff(current) * 4 > current.max(desired_bps);
            if material
                && desired_bps != current
                && let Err(error) = encoder.set_bitrate_bps(desired_bps)
            {
                pipeline.set_error(format!("VP8 bitrate change failed: {error}"));
            }
        }
        let Some(encoder) = self.encoder.as_mut() else {
            return;
        };
        let Some((y, u, v)) = rgba_to_i420(frame) else {
            pipeline.set_error("captured frame is not RGBA — cannot VP8-encode it".to_string());
            return;
        };
        let pts_us = i64::try_from(self.started.elapsed().as_micros()).unwrap_or(0);
        let encoded = match encoder.encode_yuv420_planar(&y, &u, &v, pts_us) {
            Ok(frames) => frames,
            Err(error) => {
                pipeline.set_error(format!("VP8 encode failed: {error}"));
                return;
            }
        };
        if encoded.is_empty() {
            // Encoder busy: drop the frame, count it, keep going.
            pipeline
                .video_frames_dropped
                .fetch_add(1, Ordering::Release);
            return;
        }
        for encoded_frame in encoded {
            let Ok(fragments) = self
                .payloader
                .payload(VP8_RTP_MTU, &Bytes::from(encoded_frame.data))
            else {
                pipeline.set_error("VP8 packetisation failed".to_string());
                return;
            };
            let count = fragments.len();
            let primary_sheds = pipeline.primary_sheds_frame(encoded_frame.is_keyframe);
            // RTP pacing, same contract as the desktop
            // sender: spread fragments at a headroom rate,
            // capped at one frame interval (`rtp_pacer.rs`).
            let frame_bytes: usize = fragments.iter().map(|fragment| fragment.len()).sum();
            let pace_rate = pacing_rate_bps(u64::from(desired_bps), frame_bytes, fps);
            let max_spread = std::time::Duration::from_micros(1_000_000 / u64::from(fps.max(1)));
            let mut spread = std::time::Duration::ZERO;
            let mut prev_fragment_bytes = 0_usize;
            for (index, fragment) in fragments.into_iter().enumerate() {
                if index > 0 {
                    let delay =
                        inter_packet_delay(prev_fragment_bytes, pace_rate, spread, max_spread);
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                        spread += delay;
                    }
                }
                prev_fragment_bytes = fragment.len();
                let Some(fragment) = pipeline.tag_local_payload(SFRAME_KIND_VIDEO, &fragment)
                else {
                    continue;
                };
                if !primary_sheds {
                    let packet = RtpPacket {
                        header: RtpHeader {
                            version: 2,
                            padding: false,
                            extension: false,
                            marker: index + 1 == count,
                            payload_type: VP8_PAYLOAD_TYPE,
                            sequence_number: self.sequence,
                            timestamp: self.timestamp,
                            ssrc: self.ssrc,
                            csrc: Vec::new(),
                            extension_profile: 0,
                            extensions: Vec::new(),
                            extensions_padding: 0,
                        },
                        payload: fragment.clone(),
                    };
                    self.sequence = self.sequence.wrapping_add(1);
                    if block_on_write_rtp(runtime, &self.track, packet) {
                        pipeline.sent_video_packets.fetch_add(1, Ordering::Release);
                    }
                }
                pipeline.tap_media("video", self.timestamp, index + 1 == count, &fragment);
                fanout_video_fragment(
                    pipeline,
                    &fragment,
                    index + 1 == count,
                    self.timestamp,
                    encoded_frame.is_keyframe,
                    runtime,
                );
            }
            pipeline.sent_video_frames.fetch_add(1, Ordering::Release);
        }
        self.timestamp = self.timestamp.wrapping_add(VP8_CLOCK_RATE / fps.max(1));
    }
}

/// Rotate a captured frame upright for portrait display.
///
/// Phone sensors are mounted landscape and Camera2 buffers
/// arrive in sensor orientation, so the raw frame is sideways
/// on a portrait phone: the self-view preview showed the
/// caller rotated 90° and the peer received the same sideways
/// picture. Rotating once here — before both the preview and
/// the encoder — fixes both, and a 90/270° rotation swaps the
/// dimensions, turning the landscape sensor size (1920x1080)
/// into the portrait frame (1080x1920) a phone call actually
/// is. Screen capture and desktop cameras report 0° and pass
/// through untouched; non-RGBA frames are never reinterpreted.
fn upright_frame(frame: VideoFrame, rotation_degrees: i32) -> VideoFrame {
    if rotation_degrees.rem_euclid(360) == 0 || frame.format != "RGBA" {
        return frame;
    }
    let (data, width, height) = crate::rotation::rotate_rgba_degrees(
        &frame.data,
        frame.width,
        frame.height,
        rotation_degrees,
    );
    VideoFrame {
        width,
        height,
        format: frame.format,
        data,
    }
}

/// Orient an adaptive-ladder bounding box to the frame's
/// aspect: a portrait frame (upright phone camera) scaled into
/// a landscape rung box would be shrunk to a narrow strip
/// (1080x1920 into 1280x720 fits as 405x720), so swap the box
/// when the orientations disagree. Same pixel budget, correct
/// aspect, no distortion either way.
fn orient_box_to_frame(
    box_width: u32,
    box_height: u32,
    frame_width: u32,
    frame_height: u32,
) -> (u32, u32) {
    let frame_portrait = frame_height > frame_width;
    let box_portrait = box_height > box_width;
    if frame_portrait == box_portrait {
        (box_width, box_height)
    } else {
        (box_height, box_width)
    }
}

// slice6: whether the video source must be off.
// Camera-off alone never stops a screen share; a shut
// media gate stops camera and screen alike.
fn video_source_off(camera_off: bool, media_gate_open: bool, want_screen: bool) -> bool {
    !media_gate_open || (camera_off && !want_screen)
}

/// Video loop: own the camera (or screen) source, keep the
/// latest frame as the local preview, and switch sources when
/// the flags change. Runs on a plain thread until `stop` is set.
/// A source that fails to open is retried once a second and the
/// failure recorded; the loop never produces a fake frame.
/// Captured frames are also VP8-encoded onto the call's video
/// track when one was configured (pure-Rust encoder on desktop,
/// `MediaCodec` hardware encoder on Android).
//
// The loop owns the pipeline and the config for the thread's
// lifetime (they are moved into the spawned thread), so passing
// them by value is the point, not a needless copy.
#[expect(clippy::needless_pass_by_value)]
// The loop owns the source lifecycle (open / switch / retry /
// stop) as one state machine; splitting it would scatter that
// state across helpers and make the transitions harder to
// follow, so the length is accepted.
#[expect(clippy::too_many_lines)]
fn video_loop(
    pipeline: Arc<MediaPipeline>,
    config: PipelineConfig,
    width: u32,
    height: u32,
    fps: u32,
    runtime: &tokio::runtime::Handle,
) {
    let mut video_sender = config.video_track.as_ref().map(|track| {
        let track = Arc::clone(track);
        let ssrc = runtime
            .block_on(track.ssrcs())
            .into_iter()
            .next()
            .unwrap_or(0);
        VideoTrackSender::new(track, ssrc)
    });
    let mut source: Option<Box<dyn VideoCapture>> = None;
    let mut source_is_screen = false;
    // Camera selector the open source was created with, so a
    // live switch reopens the camera even without a screen flip.
    let mut opened_camera_index: Option<u32> = None;
    // Rotation that makes the current source's frames upright
    // in portrait (phone sensor orientation; 0 for screen /
    // desktop). Read once per source open, applied per frame.
    let mut source_rotation_degrees = 0;
    let mut last_open_attempt = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(2))
        .unwrap_or_else(std::time::Instant::now);
    // Screen-share failure tracking: an opened screen source
    // that never produces a frame means the user declined the
    // system screen-capture dialog (on Android there is no
    // callback for that — the activity just finishes).
    let mut screen_opened_at: Option<std::time::Instant> = None;
    // Adaptive pacing: when the last frame was sent, so a
    // lower rung's fps actually reduces the send rate instead
    // of only relabelling it.
    let mut last_video_sent: Option<std::time::Instant> = None;
    let mut screen_frames: u64 = 0;
    let mut screen_timeout_reported = false;
    while !pipeline.is_stopped() {
        let want_screen = pipeline.is_screen_sharing();
        // slice6 completion: camera-off does not stop a
        // screen share, but the media gate (hold /
        // stepped-away / reconnecting / not connected)
        // stops BOTH sources. The old expression let a
        // share keep capturing and sending through every
        // gate closure.
        let want_off = video_source_off(
            pipeline.is_camera_off(),
            pipeline.media_gate_open(),
            want_screen,
        );
        if want_off {
            if let Some(mut source) = source.take() {
                source.stop();
            }
            source_is_screen = false;
            opened_camera_index = None;
            source_rotation_degrees = 0;
            screen_opened_at = None;
            screen_frames = 0;
            screen_timeout_reported = false;
            pipeline.clear_screen_error();
            if let Ok(mut preview) = pipeline.local_preview.lock() {
                *preview = None;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            continue;
        }
        let want_camera = pipeline.current_camera_index();
        let need_new_source = match source.as_ref() {
            None => true,
            Some(_) => {
                source_is_screen != want_screen
                    || (!want_screen && opened_camera_index != Some(want_camera))
            }
        };
        if need_new_source {
            if let Some(mut old) = source.take() {
                old.stop();
            }
            opened_camera_index = None;
            if source_is_screen {
                // A fresh source gets a fresh error state: the
                // old share's failure does not follow the camera.
                pipeline.clear_screen_error();
                screen_opened_at = None;
                screen_frames = 0;
                screen_timeout_reported = false;
            }
            source_is_screen = want_screen;
            // Do not hammer a failing device: at most one open
            // attempt per second.
            let since_attempt = last_open_attempt.elapsed();
            if since_attempt < std::time::Duration::from_secs(1) {
                std::thread::sleep(std::time::Duration::from_secs(1).saturating_sub(since_attempt));
            }
            last_open_attempt = std::time::Instant::now();
            let opened: std::result::Result<Box<dyn VideoCapture>, CaptureError> = if want_screen {
                match &config.screen_capture_factory {
                    Some(factory) => factory().map(|capture| {
                        Box::new(ScreenCaptureAdapter::new(capture)) as Box<dyn VideoCapture>
                    }),
                    None => create_screen_capture().map(|capture| {
                        Box::new(ScreenCaptureAdapter::new(capture)) as Box<dyn VideoCapture>
                    }),
                }
            } else {
                #[cfg(target_os = "android")]
                {
                    if want_camera == CAMERA_BACK_INDEX {
                        create_camera_back()
                    } else {
                        create_camera(want_camera)
                    }
                }
                #[cfg(not(target_os = "android"))]
                {
                    create_camera(want_camera) // slice7: selected camera
                }
            };
            match opened.and_then(|mut opened| {
                // `ScreenCaptureAdapter` forwards width/height away
                // and passes only the fps to the screen capturer.
                opened.start(width, height, fps).map(|()| opened)
            }) {
                Ok(opened) => {
                    source_rotation_degrees = opened.upright_rotation_degrees();
                    source = Some(opened);
                    opened_camera_index = if want_screen { None } else { Some(want_camera) };
                    if want_screen {
                        screen_opened_at = Some(std::time::Instant::now());
                        screen_frames = 0;
                        screen_timeout_reported = false;
                    }
                    // A new source means new content (and maybe
                    // a new size): force a keyframe so the peer
                    // resyncs at once instead of waiting for the
                    // encoder's periodic one.
                    if let Some(sender) = video_sender.as_mut() {
                        sender.request_keyframe();
                    }
                }
                Err(error) => {
                    pipeline.set_error(format!(
                        "could not open {}: {error}",
                        if want_screen {
                            "screen capture"
                        } else {
                            "camera"
                        }
                    ));
                    if want_screen {
                        pipeline
                            .set_screen_error(format!("could not open screen capture: {error}"));
                    }
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    continue;
                }
            }
        }
        // A screen source that opened but never produces a frame
        // means the user declined the system capture dialog:
        // say so after 5 s instead of showing a share that is
        // not live.
        if want_screen
            && source.is_some()
            && screen_frames == 0
            && let Some(opened_at) = screen_opened_at
            && opened_at.elapsed() > std::time::Duration::from_secs(5)
            && !screen_timeout_reported
        {
            screen_timeout_reported = true;
            let message = "Screen share produced no frames — the system screen-capture permission may have been declined. Stop sharing and try again.".to_string();
            pipeline.set_screen_error(message.clone());
            pipeline.set_error(message);
        }
        match source.as_mut().map(|source| source.next_frame()) {
            Some(Ok(Some(frame))) => {
                // Upright before preview AND encode, so the
                // self-view and the peer see the same portrait
                // picture instead of a sideways landscape one.
                let frame = upright_frame(frame, source_rotation_degrees);
                if source_is_screen {
                    // Frames flowing means the share is live:
                    // clear any earlier failure (open retry, or
                    // a timeout that fired before the first
                    // frame arrived).
                    pipeline.clear_screen_error();
                    screen_frames = screen_frames.saturating_add(1);
                }
                if let Some(sender) = video_sender.as_mut() {
                    // Adaptive ladder: rung box + fps + bitrate
                    // override the static tier; audio-only rung
                    // sends no video (preview below still runs).
                    let adaptation = pipeline.current_adaptation();
                    let audio_only = adaptation.is_some_and(|a| a.decision.rung_index == 0);
                    let (box_width, box_height, send_fps) = match adaptation {
                        Some(a) if a.decision.rung_index > 0 => (
                            a.decision.rung.width.min(width).max(2),
                            a.decision.rung.height.min(height).max(2),
                            a.decision.fps.clamp(1, fps.max(1)),
                        ),
                        _ => (width, height, fps),
                    };
                    let (box_width, box_height) =
                        orient_box_to_frame(box_width, box_height, frame.width, frame.height);
                    let pace_ok = last_video_sent.is_none_or(|last| {
                        last.elapsed()
                            >= std::time::Duration::from_millis(u64::from(1000 / send_fps.max(1)))
                    });
                    if !audio_only && pace_ok {
                        last_video_sent = Some(std::time::Instant::now());
                        // Scale down to the rung/tier box before
                        // encoding (screen frames arrive at
                        // display size; camera frames at capture
                        // size, which a downgrade must shrink).
                        // Even dimensions: VP8 encoders need them.
                        let even_w = box_width & !1;
                        let even_h = box_height & !1;
                        let scaled = if frame.format == "RGBA"
                            && (frame.width > even_w || frame.height > even_h)
                        {
                            Some(crate::video::scale_rgba_to_fit(&frame, even_w, even_h))
                        } else {
                            None
                        };
                        let to_send = scaled.as_ref().unwrap_or(&frame);
                        let mut send_config = config.video;
                        if let Some(a) = adaptation {
                            send_config.max_bitrate_kbps =
                                u32::try_from(a.decision.target_video_bitrate_bps / 1000)
                                    .unwrap_or(0)
                                    .max(1);
                        }
                        if pipeline.take_local_keyframe_request() {
                            sender.request_keyframe();
                        }
                        // slice6-falsify-fix: recheck the gate
                        // under the send lock and hold it
                        // across encode+send, exactly like the
                        // mic loop: a gate/share flip landing
                        // during capture must not let this
                        // frame out after the flip returns.
                        let _gate = pipeline
                            .mute_lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if !video_source_off(
                            pipeline.is_camera_off(),
                            pipeline.media_gate_open(),
                            pipeline.is_screen_sharing(),
                        ) {
                            sender.send(&pipeline, to_send, &send_config, send_fps, runtime);
                        }
                    }
                }
                if let Ok(mut preview) = pipeline.local_preview.lock() {
                    *preview = Some(frame);
                }
            }
            Some(Ok(None)) | None => {
                std::thread::sleep(std::time::Duration::from_millis(u64::from(
                    1000 / fps.max(1),
                )));
            }
            Some(Err(error)) => {
                pipeline.set_error(format!("capture error: {error}"));
                if source_is_screen {
                    pipeline.set_screen_error(format!("screen capture error: {error}"));
                }
                if let Some(mut old) = source.take() {
                    old.stop();
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
    }
    if let Some(mut source) = source.take() {
        source.stop();
    }
}

/// Resample interleaved PCM from `in_rate` / `in_channels` to
/// 48 kHz stereo, the Opus format. Mono is duplicated to both
/// channels; more than two channels keep the first two. Linear
/// interpolation; exact (a copy, up to channel mapping) when the
/// input is already 48 kHz stereo.
#[must_use]
pub fn resample_to_48k_stereo(pcm: &[i16], in_rate: u32, in_channels: u16) -> Vec<i16> {
    resample_pcm(pcm, in_rate, in_channels, OPUS_SAMPLE_RATE, 2)
}

/// Resample interleaved 48 kHz stereo PCM to `out_rate` /
/// `out_channels` (the speaker's negotiated format). Stereo to
/// mono averages the channels; mono duplicates.
#[must_use]
pub fn resample_from_48k_stereo(pcm: &[i16], out_rate: u32, out_channels: u16) -> Vec<i16> {
    resample_pcm(pcm, OPUS_SAMPLE_RATE, 2, out_rate, out_channels)
}

/// Interleaved i16 samples in one 20 ms Opus frame: 960
/// samples per channel at 48 kHz stereo.
pub const OPUS_FRAME_SAMPLES_STEREO: usize = 960 * 2;

/// Normalise resampled PCM to exactly one 20 ms Opus frame:
/// truncate a longer frame, pad a shorter one with silence.
/// The resampler's integer frame count is not always a valid
/// Opus frame size — a 22 050 Hz mic resamples 20 ms to 957
/// frames, and Opus only accepts 120/240/480/960/1920/2880
/// samples per channel — so `OpusAudio::encode_pcm` rejects
/// those frames outright. Without this, a device whose mic
/// always resamples short loses every outbound frame with no
/// error anywhere. Padding with silence keeps the stream
/// continuous and the sequence / timestamps aligned.
#[must_use]
pub fn opus_frame_20ms(pcm: Vec<i16>) -> Vec<i16> {
    if pcm.len() == OPUS_FRAME_SAMPLES_STEREO {
        return pcm;
    }
    let mut pcm = pcm;
    pcm.resize(OPUS_FRAME_SAMPLES_STEREO, 0);
    pcm
}

/// Resample interleaved PCM between two rates / channel counts.
/// Linear interpolation on fixed-point positions.
fn resample_pcm(
    pcm: &[i16],
    in_rate: u32,
    in_channels: u16,
    out_rate: u32,
    out_channels: u16,
) -> Vec<i16> {
    // Channel counts come from device negotiation; cap
    // them so a bogus backend report cannot turn one 20 ms
    // frame into a huge allocation. Real devices are at
    // most 7.1.
    let in_channels = usize::from(in_channels.clamp(1, 32));
    let out_channels = usize::from(out_channels.clamp(1, 32));
    if pcm.is_empty() || in_rate == 0 || out_rate == 0 {
        return Vec::new();
    }
    let frames_in = pcm.len() / in_channels;
    if frames_in == 0 {
        return Vec::new();
    }
    if in_rate == out_rate && in_channels == out_channels {
        return pcm.to_vec();
    }
    // Saturating throughout, and the output is capped at a
    // generous multiple of the input: legitimate ratios are
    // at most 8 kHz -> 48 kHz (6x) or 48 kHz -> 192 kHz
    // (4x), so a larger claim is a bogus rate report, not
    // audio to allocate for.
    let frames_out = usize::try_from(
        u128::try_from(frames_in).unwrap_or(0) * u128::from(out_rate) / u128::from(in_rate),
    )
    .unwrap_or(usize::MAX)
    .min(frames_in.saturating_mul(16).max(1))
    .max(1);
    let mut out = Vec::with_capacity(frames_out.saturating_mul(out_channels));
    for out_frame in 0..frames_out {
        // Fixed-point source position: out_frame * in_rate / out_rate.
        let pos_fp = (u64::try_from(out_frame)
            .unwrap_or(u64::MAX)
            .saturating_mul(u64::from(in_rate))
            .saturating_mul(65_536))
            / u64::from(out_rate);
        let index = (pos_fp >> 16) as usize;
        let frac = (pos_fp & 0xFFFF) as i32;
        let index = index.min(frames_in - 1);
        let next = (index + 1).min(frames_in - 1);
        for out_channel in 0..out_channels {
            let sample = if out_channels == 1 && in_channels >= 2 {
                // Stereo -> mono: average the first two channels.
                let left = sample_at(pcm, in_channels, index, 0, next, frac);
                let right = sample_at(pcm, in_channels, index, 1, next, frac);
                i32::midpoint(left, right)
            } else {
                let in_channel = out_channel.min(in_channels - 1);
                sample_at(pcm, in_channels, index, in_channel, next, frac)
            };
            out.push(i16::try_from(sample).unwrap_or(if sample < 0 { i16::MIN } else { i16::MAX }));
        }
    }
    out
}

/// One interpolated sample: `pcm` at `frame`/`next`, channel
/// `channel`, fractional position `frac` / 65536.
fn sample_at(
    pcm: &[i16],
    in_channels: usize,
    frame: usize,
    channel: usize,
    next: usize,
    frac: i32,
) -> i32 {
    let a = i32::from(pcm[frame.saturating_mul(in_channels).saturating_add(channel)]);
    let b = i32::from(pcm[next.saturating_mul(in_channels).saturating_add(channel)]);
    a + (b - a) * frac / 65_536
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(target_os = "android"))]
    use crate::capture::ChannelScreenCapture;
    #[cfg(not(target_os = "android"))]
    use crate::video::TestPatternSource;
    #[cfg(not(target_os = "android"))]
    use crate::webrtc::add_video_track;
    use crate::webrtc::{add_audio_track, create_peer_connection};
    #[cfg(not(target_os = "android"))]
    use rtc::rtp::packetizer::Payloader;

    #[test]
    fn upright_frame_rotates_sensor_frame_to_portrait() {
        // 2x1 landscape sensor frame (red, green): a back
        // sensor's 90° rotation makes it 1x2 portrait, red on
        // top; a front sensor's 270° puts green on top.
        let frame = VideoFrame {
            width: 2,
            height: 1,
            format: "RGBA".to_string(),
            data: vec![255, 0, 0, 255, 0, 255, 0, 255],
        };
        let upright = upright_frame(frame.clone(), 90);
        assert_eq!((upright.width, upright.height), (1, 2));
        assert_eq!(&upright.data[..4], &[255, 0, 0, 255]);
        let upright = upright_frame(frame.clone(), 270);
        assert_eq!((upright.width, upright.height), (1, 2));
        assert_eq!(&upright.data[..4], &[0, 255, 0, 255]);
        // No rotation (screen/desktop) and non-RGBA frames pass
        // through byte-identical.
        assert_eq!(upright_frame(frame.clone(), 0).data, frame.data);
        let i420 = VideoFrame {
            format: "I420".to_string(),
            ..frame
        };
        assert_eq!(upright_frame(i420.clone(), 90).data, i420.data);
    }

    #[test]
    fn orient_box_matches_frame_aspect() {
        // Portrait phone frame into a landscape rung box: swap,
        // so 1080x1920 scales to 720x1280, not a 405x720 strip.
        assert_eq!(orient_box_to_frame(1280, 720, 1080, 1920), (720, 1280));
        // Landscape frame into a portrait box swaps back.
        assert_eq!(orient_box_to_frame(720, 1280, 1920, 1080), (1280, 720));
        // Matching orientations are untouched.
        assert_eq!(orient_box_to_frame(1280, 720, 1920, 1080), (1280, 720));
        assert_eq!(orient_box_to_frame(720, 1280, 1080, 1920), (720, 1280));
    }

    #[test]
    fn remote_source_gate_refuses_invented_sources() {
        // Unarmed 1:1 exception: the leg peer's own stream
        // passes, a tagged source naming anyone else is
        // refused before any per-source decoder/assembler/
        // task state is allocated for it.
        let pipeline = MediaPipeline::new_for_test();
        assert!(
            pipeline
                .open_remote_codec("peer-a", "peer-a", SFRAME_KIND_AUDIO, &[1, 2, 3])
                .is_some()
        );
        assert!(
            pipeline
                .open_remote_codec("peer-a", "invented-1", SFRAME_KIND_AUDIO, &[1, 2, 3])
                .is_none()
        );
        // Armed relay + roster: roster sources pass, others
        // still do not.
        pipeline.set_relay_neighbors("me", &["peer-a".to_string()]);
        pipeline.set_relay_roster(&["peer-a".to_string(), "peer-b".to_string()]);
        assert!(
            pipeline
                .open_remote_codec("peer-a", "peer-b", SFRAME_KIND_AUDIO, &[1, 2, 3])
                .is_some()
        );
        assert!(
            pipeline
                .open_remote_codec("peer-a", "invented-2", SFRAME_KIND_AUDIO, &[1, 2, 3])
                .is_none()
        );
        // slice6-falsify-fix (P0-3): once the app excludes
        // the leg peer itself from the allowed-source
        // roster (stepped away / detached / reconnecting /
        // left), its own stream is refused too — no
        // `source == leg_peer` bypass — while a forwarded
        // roster source arriving on that same leg still
        // passes.
        pipeline.set_relay_roster(&["peer-b".to_string()]);
        assert!(
            pipeline
                .open_remote_codec("peer-a", "peer-a", SFRAME_KIND_AUDIO, &[1, 2, 3])
                .is_none(),
            "excluded leg peer must not decode under its own tag"
        );
        assert!(
            pipeline
                .open_remote_codec("peer-a", "peer-b", SFRAME_KIND_AUDIO, &[1, 2, 3])
                .is_some(),
            "forwarded roster source still passes on the excluded leg"
        );
        // Armed with an empty roster fails closed for
        // everyone, leg peer included.
        pipeline.set_relay_roster(&[]);
        assert!(
            pipeline
                .open_remote_codec("peer-a", "peer-a", SFRAME_KIND_AUDIO, &[1, 2, 3])
                .is_none()
        );
        assert!(
            pipeline
                .open_remote_codec("peer-a", "peer-b", SFRAME_KIND_AUDIO, &[1, 2, 3])
                .is_none()
        );
    }

    // slice6-falsify-fix (P0-3): forwarding must apply the
    // same roster gate as decode — an excluded leg peer's
    // own packets are not amplified around the tree, a
    // forwarded roster source is.
    #[tokio::test]
    async fn relay_forwarding_refuses_excluded_leg_peer_source() {
        let pipeline = MediaPipeline::new_for_test();
        let pc = Box::pin(create_peer_connection(None)).await.unwrap();
        let track = add_audio_track(&pc).await.unwrap();
        pipeline.add_fanout_audio_track("peer-c", track).await;
        pipeline.set_relay_neighbors("me", &["peer-a".to_string(), "peer-c".to_string()]);
        // peer-a is the arriving leg but NOT an allowed
        // source (stepped away / detached / reconnecting);
        // peer-b is an allowed forwarded source.
        pipeline.set_relay_roster(&["peer-b".to_string(), "peer-c".to_string()]);
        let own = tag_payload("peer-a", &[1, 2, 3]).unwrap();
        assert_eq!(
            pipeline
                .forward_relay_packet("peer-a", "audio", &own, 960, false)
                .await,
            0,
            "excluded leg peer's own stream must not be forwarded"
        );
        let forwarded = tag_payload("peer-b", &[4, 5, 6]).unwrap();
        assert_eq!(
            pipeline
                .forward_relay_packet("peer-a", "audio", &forwarded, 960, false)
                .await,
            1,
            "forwarded roster source is written to the other neighbour"
        );
        // Empty roster while armed: nothing forwards.
        pipeline.set_relay_roster(&[]);
        assert_eq!(
            pipeline
                .forward_relay_packet("peer-a", "audio", &forwarded, 1_920, false)
                .await,
            0
        );
    }

    #[test]
    fn direct_sframe_seals_untagged_and_refuses_plaintext() {
        let call = [7_u8; 16];
        let session = [42_u8; 32];
        let alice = MediaPipeline::new_for_test();
        let bob = MediaPipeline::new_for_test();
        let alice_secret =
            crate::sframe::derive_direct_call_secret(&session, call, "alice", "bob").unwrap();
        let bob_secret =
            crate::sframe::derive_direct_call_secret(&session, call, "bob", "alice").unwrap();
        assert!(alice.arm_direct_sframe("alice", "bob", call, alice_secret.clone()));
        assert!(bob.arm_direct_sframe("bob", "alice", call, bob_secret));
        assert!(alice.direct_sframe_armed() && bob.direct_sframe_armed());
        // Re-arming the identical call is a no-op, not a
        // counter reset; a different peer/call is refused.
        assert!(alice.arm_direct_sframe("alice", "bob", call, alice_secret));
        assert!(!alice.arm_direct_sframe(
            "alice",
            "carol",
            call,
            crate::sframe::derive_direct_call_secret(&session, call, "alice", "carol").unwrap()
        ));
        // Group arming on a direct pipeline is refused.
        assert!(!alice.arm_sframe(call, 1, zeroize::Zeroizing::new([9_u8; 32])));
        alice.set_relay_neighbors("alice", &["bob".to_string()]);
        assert!(!alice.relay_enabled());

        // Sealed, untagged, opens only as the peer.
        let sealed = alice
            .tag_local_payload(SFRAME_KIND_AUDIO, &Bytes::from_static(b"opus-frame"))
            .unwrap();
        assert!(crate::sframe::is_sealed(&sealed));
        assert_eq!(
            bob.open_remote_codec("alice", "alice", SFRAME_KIND_AUDIO, &sealed)
                .unwrap()
                .as_ref(),
            b"opus-frame"
        );
        // Replay, plaintext downgrade and relay-tagged
        // injection are all dropped.
        assert!(
            bob.open_remote_codec("alice", "alice", SFRAME_KIND_AUDIO, &sealed)
                .is_none()
        );
        assert!(
            bob.open_remote_codec("alice", "alice", SFRAME_KIND_AUDIO, b"raw-opus")
                .is_none()
        );
        assert!(
            bob.open_remote_codec("alice", "mallory", SFRAME_KIND_AUDIO, &sealed)
                .is_none()
        );
        // Reply direction works under bob's sender key.
        let reply = bob
            .tag_local_payload(SFRAME_KIND_AUDIO, &Bytes::from_static(b"reply"))
            .unwrap();
        assert_eq!(
            alice
                .open_remote_codec("bob", "bob", SFRAME_KIND_AUDIO, &reply)
                .unwrap()
                .as_ref(),
            b"reply"
        );
    }

    #[test]
    fn weak_leg_drop_pattern_sheds_exact_fraction() {
        for permille in [0_u16, 250, 400, 600, 800, 1000] {
            let shed = (0..1000)
                .filter(|i| should_drop_frame(*i, permille))
                .count();
            assert_eq!(shed, usize::from(permille), "permille {permille}");
        }
        // Spread, not bunched: 250 permille sheds every 4th.
        let shed: Vec<u64> = (0..12).filter(|i| should_drop_frame(*i, 250)).collect();
        assert_eq!(shed, vec![3, 7, 11]);
    }

    #[test]
    fn resample_passthrough_48k_stereo() {
        let pcm = vec![100i16, -100, 200, -200];
        assert_eq!(resample_to_48k_stereo(&pcm, 48_000, 2), pcm);
    }

    #[test]
    fn resample_mono_duplicates_to_stereo() {
        let pcm = vec![100i16, 200, 300];
        assert_eq!(
            resample_to_48k_stereo(&pcm, 48_000, 1),
            vec![100, 100, 200, 200, 300, 300]
        );
    }

    #[test]
    fn resample_44k_to_48k_keeps_length_ratio_and_tone() {
        // 20 ms of 440 Hz mono at 44.1 kHz = 882 samples.
        let pcm: Vec<i16> = (0..882)
            .map(|n| {
                #[expect(clippy::cast_precision_loss)]
                // `n` is 0..882; the loss is far below the sample
                // scale and this is test data.
                let phase = n as f32 * 440.0 * 2.0 * std::f32::consts::PI / 44_100.0;
                #[expect(clippy::cast_possible_truncation)]
                let sample = (phase.sin() * 12_000.0) as i16;
                sample
            })
            .collect();
        let out = resample_to_48k_stereo(&pcm, 44_100, 1);
        // 20 ms at 48 kHz stereo = 960 frames * 2 channels.
        assert_eq!(out.len(), 960 * 2);
        assert!(out.iter().any(|&s| s.abs() > 5000));
        // Stereo channels agree (mono source duplicated).
        assert_eq!(out[0], out[1]);
    }

    #[test]
    fn resample_stereo_to_mono_averages() {
        let pcm = vec![1000i16, -1000, 2000, -2000];
        assert_eq!(resample_from_48k_stereo(&pcm, 48_000, 1), vec![0, 0]);
    }

    #[test]
    fn resample_empty_stays_empty() {
        assert_eq!(resample_to_48k_stereo(&[], 48_000, 2), [] as [i16; 0]);
        assert_eq!(resample_from_48k_stereo(&[], 48_000, 1), [] as [i16; 0]);
    }

    #[test]
    fn opus_frame_20ms_pads_short_resampled_frame() {
        // A 22 050 Hz mic resamples 20 ms to 957 frames — not
        // a valid Opus frame size, so the un-normalised frame
        // would fail every encode and the call would send
        // nothing. The helper pads it to 960 frames of which
        // the tail is silence, and the padded frame encodes.
        let pcm = resample_to_48k_stereo(&vec![1000i16; 440], 22_050, 1);
        assert_eq!(pcm.len(), 957 * 2);
        let framed = opus_frame_20ms(pcm);
        assert_eq!(framed.len(), 960 * 2);
        assert!(framed[957 * 2..].iter().all(|&s| s == 0));
        let mut opus = OpusAudio::new().unwrap();
        let encoded = opus.encode_pcm(&framed).unwrap();
        assert_ne!(encoded.len(), 0);
    }

    #[test]
    fn opus_frame_20ms_truncates_long_frames() {
        let pcm = vec![7i16; 2000];
        let framed = opus_frame_20ms(pcm);
        assert_eq!(framed.len(), 960 * 2);
        assert!(framed.iter().all(|&s| s == 7));
    }

    #[test]
    fn opus_frame_20ms_leaves_exact_frames_alone() {
        let pcm = vec![3i16; 960 * 2];
        assert_eq!(opus_frame_20ms(pcm.clone()), pcm);
    }

    /// Fake speaker for the pipeline tests: records every PCM
    /// sample handed to it, so a test can prove a decoded frame
    /// was actually played, not just counted.
    struct FakeSpeaker {
        recorded: Arc<Mutex<Vec<i16>>>,
    }

    impl FakeSpeaker {
        fn new() -> Self {
            Self {
                recorded: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn recorded(&self) -> Arc<Mutex<Vec<i16>>> {
            Arc::clone(&self.recorded)
        }
    }

    impl SpeakerSink for FakeSpeaker {
        fn play_pcm(&self, samples: &[i16]) -> crate::Result<()> {
            if let Ok(mut guard) = self.recorded.lock() {
                guard.extend_from_slice(samples);
            }
            Ok(())
        }

        fn output_name(&self) -> Option<&str> {
            Some("test speaker")
        }
    }

    #[tokio::test]
    async fn pipeline_counts_audio_decode_errors_and_played() {
        // No real devices are opened here. The previous version
        // of this test called `MediaPipeline::start`, which opens
        // the machine's default mic/speaker, and asserted
        // `remote_audio_played == 0` because "the sandbox has no
        // speaker". That assumption is false on macOS: CoreAudio
        // always presents default input/output devices, even on
        // a headless runner, so the frame was really played and
        // the assertion failed (run #229: played 1, sent 2
        // pkts). The remote-audio loop is driven directly on a
        // test-only pipeline instead, with the speaker chosen
        // explicitly, so both directions are deterministic on
        // every platform.
        //
        // Phase 1 — no speaker: the valid packet decodes and
        // counts as arrived, the invalid packet counts as a
        // decode error, and nothing counts as played.
        let pipeline = MediaPipeline::new_for_test();
        let sink = RemoteTrackSink::new();
        let sender = sink.sender();
        let (video_frame_tx, video_frame_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
        drop(video_frame_rx);
        let loop_pipeline = Arc::clone(&pipeline);
        let handle = tokio::spawn(async move {
            remote_media_loop(loop_pipeline, sink, None, video_frame_tx).await;
        });
        let mut opus = OpusAudio::new().unwrap();
        let packet = opus.encode_pcm(&vec![0i16; 960 * 2]).unwrap();
        sender
            .send(crate::webrtc::RemoteTrackPayload::new("audio", packet))
            .await
            .unwrap();
        // One undecodable payload (invalid Opus TOC byte):
        // counted as a decode error, never as a frame.
        sender
            .send(crate::webrtc::RemoteTrackPayload::new("audio", vec![0xFF]))
            .await
            .unwrap();
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(5) {
            let stats = pipeline.stats();
            if stats.remote_audio_frames >= 1 && stats.remote_audio_decode_errors >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let stats = pipeline.stats();
        assert_eq!(stats.remote_audio_frames, 1, "stats: {stats:?}");
        assert_eq!(stats.remote_audio_decode_errors, 1, "stats: {stats:?}");
        assert_eq!(stats.remote_audio_played, 0, "stats: {stats:?}");
        pipeline.stop();
        handle.abort();
        // Phase 2 — a recording speaker: the same valid packet
        // must count as played, proving `remote_audio_played`
        // tracks real playback, not just arrival.
        let speaker = Arc::new(FakeSpeaker::new());
        let recorded = speaker.recorded();
        let pipeline = MediaPipeline::new_for_test();
        let sink = RemoteTrackSink::new();
        let sender = sink.sender();
        let (video_frame_tx, video_frame_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
        drop(video_frame_rx);
        let loop_pipeline = Arc::clone(&pipeline);
        let speaker_for_loop = Arc::clone(&speaker) as Arc<dyn SpeakerSink>;
        let handle = tokio::spawn(async move {
            remote_media_loop(loop_pipeline, sink, Some(speaker_for_loop), video_frame_tx).await;
        });
        let mut opus = OpusAudio::new().unwrap();
        let packet = opus.encode_pcm(&vec![0i16; 960 * 2]).unwrap();
        sender
            .send(crate::webrtc::RemoteTrackPayload::new("audio", packet))
            .await
            .unwrap();
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(5) {
            if pipeline.stats().remote_audio_played >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let stats = pipeline.stats();
        assert_eq!(stats.remote_audio_frames, 1, "stats: {stats:?}");
        // The decoded frame reached the speaker. The clockpace
        // keeps running after it, so the jitter buffer may already
        // have played one concealment (PLC) frame too — that is
        // real speaker output, so played counts it as well.
        assert!(stats.remote_audio_played >= 1, "stats: {stats:?}");
        assert_eq!(stats.remote_audio_decode_errors, 0, "stats: {stats:?}");
        let recorded = recorded.lock().expect("test speaker lock");
        assert!(
            recorded.len() >= 960 * 2,
            "recorded {} samples",
            recorded.len()
        );
        assert!(recorded.iter().all(|&s| s.abs() < 1000));
        pipeline.stop();
        handle.abort();
    }

    /// Loss concealment + per-peer volume through the real
    /// remote loop: a dropped sequence number is concealed
    /// (FEC/PLC), not a hole, and a muted peer volume
    /// silences playback without stopping the stream.
    #[tokio::test]
    async fn pipeline_conceals_loss_and_applies_peer_volume() {
        let speaker = Arc::new(FakeSpeaker::new());
        let recorded = speaker.recorded();
        let pipeline = MediaPipeline::new_for_test();
        pipeline.set_primary_peer("peer-a");
        pipeline.set_peer_volume("peer-a", 0.0);
        assert_eq!(pipeline.peer_volume("peer-a"), 0.0);
        let sink = RemoteTrackSink::new();
        let sender = sink.sender();
        let (video_frame_tx, video_frame_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
        drop(video_frame_rx);
        let loop_pipeline = Arc::clone(&pipeline);
        let speaker_for_loop = Arc::clone(&speaker) as Arc<dyn SpeakerSink>;
        let handle = tokio::spawn(async move {
            remote_media_loop(loop_pipeline, sink, Some(speaker_for_loop), video_frame_tx).await;
        });
        let mut opus = OpusAudio::new().unwrap();
        opus.set_expected_loss_percent(20).unwrap();
        let tone: Vec<i16> = (0i16..960)
            .flat_map(|n| {
                let phase = f32::from(n) * 440.0 * 2.0 * std::f32::consts::PI / 48_000.0;
                #[expect(clippy::cast_possible_truncation)]
                let sample = (phase.sin() * 12_000.0) as i16;
                [sample, sample]
            })
            .collect();
        // Sequences 0,1,3,4,5 — 2 is lost on the wire.
        for sequence in [0u16, 1, 3, 4, 5] {
            let packet = opus.encode_pcm(&tone).unwrap();
            sender
                .send(crate::webrtc::RemoteTrackPayload::with_rtp(
                    "audio",
                    packet,
                    sequence,
                    u32::from(sequence) * 960,
                ))
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(5) {
            let stats = pipeline.stats();
            if stats.remote_audio_concealed >= 1 && stats.remote_audio_played >= 6 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let stats = pipeline.stats();
        assert_eq!(stats.remote_audio_frames, 5, "stats: {stats:?}");
        assert!(stats.remote_audio_concealed >= 1, "stats: {stats:?}");
        assert!(stats.remote_audio_played >= 6, "stats: {stats:?}");
        // Volume 0: the loud tone played as silence.
        let recorded = recorded.lock().expect("test speaker lock");
        assert!(!recorded.is_empty());
        assert!(
            recorded.iter().all(|s| s.abs() < 100),
            "muted peer volume must silence playback"
        );
        drop(recorded);
        pipeline.stop();
        handle.abort();
    }

    #[tokio::test]
    async fn pipeline_audio_status_text_names_the_broken_leg() {
        // Same platform trap as the test above, and the same
        // root cause — not a second bug. The previous version
        // called `MediaPipeline::start` and assumed the machine
        // had no mic or speaker, but macOS always has both, so
        // the status correctly read "Mic on · sent 2 pkts ·
        // Heard 1 frames, played 1" and the "No microphone" /
        // "No speaker" assertions failed (run #229). The loop is
        // driven directly on a test-only pipeline with no
        // devices at all, so the broken legs are real on every
        // platform and the text must name them.
        let pipeline = MediaPipeline::new_for_test();
        let sink = RemoteTrackSink::new();
        let sender = sink.sender();
        let (video_frame_tx, video_frame_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
        drop(video_frame_rx);
        let loop_pipeline = Arc::clone(&pipeline);
        let handle = tokio::spawn(async move {
            remote_media_loop(loop_pipeline, sink, None, video_frame_tx).await;
        });
        // Feed one valid Opus packet so the "arrived" branch is
        // exercised: the text must name both missing legs and
        // the arrival, instead of saying nothing while the call
        // is silent.
        let mut opus = OpusAudio::new().unwrap();
        let packet = opus.encode_pcm(&vec![0i16; 960 * 2]).unwrap();
        sender
            .send(crate::webrtc::RemoteTrackPayload::new("audio", packet))
            .await
            .unwrap();
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(5) {
            if pipeline.stats().remote_audio_frames >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let text = pipeline.audio_status_text();
        assert!(text.contains("No microphone"), "status: {text}");
        assert!(text.contains("No speaker"), "status: {text}");
        assert!(text.contains("arrived"), "status: {text}");
        pipeline.stop();
        handle.abort();
    }

    /// Audio frames keep flowing while remote video decodes:
    /// the audio loop and the video decode task are separate,
    /// so a video call's audio is never queued behind a VP8
    /// decode. Six Opus packets and two VP8 frames are fed
    /// interleaved; all six audio frames must be counted and
    /// the first VP8 frame must decode.
    #[tokio::test]
    #[cfg(not(target_os = "android"))]
    async fn pipeline_audio_flows_while_video_decodes() {
        let runtime = tokio::runtime::Handle::current();
        let pc = Box::pin(create_peer_connection(None)).await.unwrap();
        let audio_track = add_audio_track(&pc).await.unwrap();
        let sink = RemoteTrackSink::new();
        let sender = sink.sender();
        let config = PipelineConfig {
            video_enabled: false,
            ..PipelineConfig::default()
        };
        let pipeline = MediaPipeline::start(&runtime, audio_track, sink, config).await;
        let mut opus = OpusAudio::new().unwrap();
        let audio_packet = opus.encode_pcm(&vec![0i16; 960 * 2]).unwrap();
        let mut audio_seq = 0_u16;
        let mut next_audio = || {
            let seq = audio_seq;
            audio_seq += 1;
            crate::webrtc::RemoteTrackPayload::with_rtp(
                "audio",
                audio_packet.clone(),
                seq,
                u32::from(seq) * 960,
            )
        };
        let mut encoder = Vp8Encoder::new(320, 240, 30, 500_000).unwrap();
        let mut payloader = rtc::rtp::codec::vp8::Vp8Payloader::default();
        let mut source = TestPatternSource::new(320, 240);
        sender.send(next_audio()).await.unwrap();
        for _ in 0..2 {
            let frame = source.next_frame();
            let vp8_frame = encoder.encode(&frame).unwrap().unwrap();
            let fragments = payloader
                .payload(VP8_RTP_MTU, &Bytes::from(vp8_frame.data))
                .unwrap();
            for fragment in fragments {
                sender
                    .send(crate::webrtc::RemoteTrackPayload::new(
                        "video",
                        fragment.to_vec(),
                    ))
                    .await
                    .unwrap();
            }
            sender.send(next_audio()).await.unwrap();
        }
        for _ in 0..3 {
            sender.send(next_audio()).await.unwrap();
        }
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(5) {
            let stats = pipeline.stats();
            if stats.remote_audio_frames >= 6 && stats.remote_video_decoded >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let stats = pipeline.stats();
        assert_eq!(stats.remote_audio_frames, 6, "stats: {stats:?}");
        assert_eq!(stats.remote_video_decoded, 1, "stats: {stats:?}");
        assert!(pipeline.remote_video_frame().is_some());
        pipeline.stop();
        pc.close().await.unwrap();
    }

    #[tokio::test]
    async fn pipeline_starts_and_stops_without_devices() {
        // Headless sandbox: no mic/speaker/camera. The pipeline
        // must still start, record the missing backends honestly,
        // and stop cleanly.
        let runtime = tokio::runtime::Handle::current();
        let pc = Box::pin(create_peer_connection(None)).await.unwrap();
        let audio_track = add_audio_track(&pc).await.unwrap();
        let sink = RemoteTrackSink::new();
        let config = PipelineConfig {
            video_enabled: false,
            ..PipelineConfig::default()
        };
        let pipeline = MediaPipeline::start(&runtime, audio_track, sink, config).await;
        assert!(!pipeline.is_stopped());
        pipeline.set_muted(true);
        assert!(pipeline.is_muted());
        pipeline.set_muted(false);
        pipeline.set_camera_off(true);
        assert!(pipeline.is_camera_off());
        pipeline.set_media_gate(true);
        assert!(pipeline.set_screen_sharing(true));
        assert!(pipeline.is_screen_sharing());
        assert!(pipeline.local_preview_png().is_none());
        pipeline.stop();
        assert!(pipeline.is_stopped());
        pipeline.stop();
        pc.close().await.unwrap();
    }

    #[tokio::test]
    async fn pipeline_counts_remote_audio_and_video() {
        let runtime = tokio::runtime::Handle::current();
        let pc = Box::pin(create_peer_connection(None)).await.unwrap();
        let audio_track = add_audio_track(&pc).await.unwrap();
        let sink = RemoteTrackSink::new();
        let sender = sink.sender();
        let config = PipelineConfig {
            video_enabled: false,
            ..PipelineConfig::default()
        };
        let pipeline = MediaPipeline::start(&runtime, audio_track, sink, config).await;
        // One real Opus packet (20 ms silence) + one video payload.
        let mut opus = OpusAudio::new().unwrap();
        let packet = opus.encode_pcm(&vec![0i16; 960 * 2]).unwrap();
        sender
            .send(crate::webrtc::RemoteTrackPayload::new("audio", packet))
            .await
            .unwrap();
        sender
            .send(crate::webrtc::RemoteTrackPayload::new(
                "video",
                vec![0u8; 128],
            ))
            .await
            .unwrap();
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(5) {
            let stats = pipeline.stats();
            if stats.remote_audio_frames >= 1 && stats.remote_video_frames >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let stats = pipeline.stats();
        assert_eq!(stats.remote_audio_frames, 1);
        assert_eq!(stats.remote_video_frames, 1);
        assert_eq!(stats.remote_video_bytes, 128);
        pipeline.stop();
        pc.close().await.unwrap();
    }

    /// Remote VP8 payloads are reassembled and decoded into a
    /// remote video frame (desktop only): real frames encoded
    /// with `Vp8Encoder`, packetized the way RTP would, fed into
    /// the sink, and the pipeline must surface the decoded I420
    /// frame. No camera and no network involved.
    #[tokio::test]
    #[cfg(not(target_os = "android"))]
    async fn pipeline_decodes_packetized_remote_vp8() {
        let runtime = tokio::runtime::Handle::current();
        let pc = Box::pin(create_peer_connection(None)).await.unwrap();
        let audio_track = add_audio_track(&pc).await.unwrap();
        let sink = RemoteTrackSink::new();
        let sender = sink.sender();
        let config = PipelineConfig {
            video_enabled: false,
            ..PipelineConfig::default()
        };
        let pipeline = MediaPipeline::start(&runtime, audio_track, sink, config).await;
        // Two frames: the first only completes when the second
        // starts (S-bit framing), so send both and expect the
        // first to decode.
        let mut encoder = Vp8Encoder::new(320, 240, 30, 500_000).unwrap();
        let mut payloader = rtc::rtp::codec::vp8::Vp8Payloader::default();
        let mut source = TestPatternSource::new(320, 240);
        for _ in 0..2 {
            let frame = source.next_frame();
            let vp8_frame = encoder.encode(&frame).unwrap().unwrap();
            let fragments = payloader
                .payload(VP8_RTP_MTU, &Bytes::from(vp8_frame.data))
                .unwrap();
            for fragment in fragments {
                sender
                    .send(crate::webrtc::RemoteTrackPayload::new(
                        "video",
                        fragment.to_vec(),
                    ))
                    .await
                    .unwrap();
            }
        }
        let start = std::time::Instant::now();
        let decoded = loop {
            if let Some(frame) = pipeline.remote_video_frame() {
                break Some(frame);
            }
            if start.elapsed() > std::time::Duration::from_secs(5) {
                break None;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        let frame = decoded.expect("remote VP8 frame must decode");
        assert_eq!((frame.width, frame.height), (320, 240));
        assert_eq!(frame.format, "I420");
        assert_eq!(frame.data.len(), VideoFrame::i420_len(320, 240));
        // The decoded frame must also PNG-encode for the UI's
        // remote-video area (I420 -> RGBA conversion inside).
        assert!(pipeline.remote_video_png().is_some());
        let stats = pipeline.stats();
        assert!(stats.remote_video_frames >= 2, "stats: {stats:?}");
        assert_eq!(stats.remote_video_decoded, 1);
        assert_eq!(stats.remote_video_errors, 0);
        assert_eq!(stats.remote_video_needs_keyframe, 0);
        pipeline.stop();
        pc.close().await.unwrap();
    }

    /// Remote VP8 in the production configuration: the sender's
    /// `VideoTrackSender` enables picture IDs, so every packet
    /// carries the extension — the earlier test only covered the
    /// default payloader (picture IDs off), so a depacketiser
    /// slip in the production config would break every real call
    /// while the tests stayed green. Two picture-ID frames in,
    /// one decoded frame out, plus the PNG the call screen
    /// actually paints and a bumped frame sequence.
    #[tokio::test]
    #[cfg(not(target_os = "android"))]
    async fn pipeline_decodes_picture_id_remote_vp8() {
        let runtime = tokio::runtime::Handle::current();
        let pc = Box::pin(create_peer_connection(None)).await.unwrap();
        let audio_track = add_audio_track(&pc).await.unwrap();
        let sink = RemoteTrackSink::new();
        let sender = sink.sender();
        let config = PipelineConfig {
            video_enabled: false,
            ..PipelineConfig::default()
        };
        let pipeline = MediaPipeline::start(&runtime, audio_track, sink, config).await;
        assert_eq!(pipeline.remote_video_seq(), 0);
        let mut encoder = Vp8Encoder::new(320, 240, 30, 500_000).unwrap();
        let mut payloader = rtc::rtp::codec::vp8::Vp8Payloader::default();
        payloader.enable_picture_id = true;
        let mut source = TestPatternSource::new(320, 240);
        for _ in 0..2 {
            let frame = source.next_frame();
            let vp8_frame = encoder.encode(&frame).unwrap().unwrap();
            let fragments = payloader
                .payload(VP8_RTP_MTU, &Bytes::from(vp8_frame.data))
                .unwrap();
            for fragment in fragments {
                sender
                    .send(crate::webrtc::RemoteTrackPayload::new(
                        "video",
                        fragment.to_vec(),
                    ))
                    .await
                    .unwrap();
            }
        }
        let start = std::time::Instant::now();
        let decoded = loop {
            if let Some(frame) = pipeline.remote_video_frame() {
                break Some(frame);
            }
            if start.elapsed() > std::time::Duration::from_secs(5) {
                break None;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        let frame = decoded.expect("picture-ID remote VP8 frame must decode");
        assert_eq!((frame.width, frame.height), (320, 240));
        assert_eq!(frame.format, "I420");
        assert_eq!(
            pipeline.remote_video_seq(),
            1,
            "one frame stored, seq bumped once"
        );
        // The frame the call screen paints: I420 -> RGBA -> PNG,
        // decoded back here so the test proves the pixels the UI
        // would show (not just that some bytes came out).
        let png = pipeline
            .remote_preview_png_scaled(640)
            .expect("remote frame must PNG-encode for the UI");
        let mut png_decoder = png::Decoder::new(std::io::Cursor::new(&png[..]));
        png_decoder.set_transformations(png::Transformations::normalize_to_color8());
        let mut reader = png_decoder.read_info().expect("PNG must parse");
        let mut pixels = vec![0u8; reader.output_buffer_size().expect("PNG output size")];
        let info = reader.next_frame(&mut pixels).expect("PNG must decode");
        assert_eq!((info.width, info.height), (320, 240));
        assert_eq!(info.color_type, png::ColorType::Rgba);
        // The test pattern is a gradient, never black: the
        // painted pixels must carry real luma.
        let luma: u64 = pixels.iter().step_by(4).map(|b| u64::from(*b)).sum();
        let count = u64::try_from(pixels.len() / 4).unwrap_or(1);
        assert!(luma / count > 20, "painted remote frame is not black");
        let stats = pipeline.stats();
        assert_eq!(stats.remote_video_decoded, 1, "stats: {stats:?}");
        assert_eq!(stats.remote_video_errors, 0, "stats: {stats:?}");
        pipeline.stop();
        pc.close().await.unwrap();
    }

    /// Remote video follows a mid-call size change: the peer
    /// starts screen sharing at a different size (or stops and
    /// the camera comes back at its size), the sender forces a
    /// keyframe at the new size, and the pipeline's remote frame
    /// must follow it — the Android decoder rebuilds for the new
    /// size (see `android_vp8::Vp8Decoder::decode`), the desktop
    /// decoder follows the keyframe natively, and either way the
    /// call screen must show the new size, not stay stuck on
    /// the old one (or black).
    #[tokio::test]
    #[cfg(not(target_os = "android"))]
    async fn pipeline_remote_video_follows_size_change() {
        let runtime = tokio::runtime::Handle::current();
        let pc = Box::pin(create_peer_connection(None)).await.unwrap();
        let audio_track = add_audio_track(&pc).await.unwrap();
        let sink = RemoteTrackSink::new();
        let sender = sink.sender();
        let config = PipelineConfig {
            video_enabled: false,
            ..PipelineConfig::default()
        };
        let pipeline = MediaPipeline::start(&runtime, audio_track, sink, config).await;
        let mut payloader = rtc::rtp::codec::vp8::Vp8Payloader::default();
        payloader.enable_picture_id = true;
        // Camera-size stream: 320x240, two frames (first
        // completes on the second).
        let mut encoder = Vp8Encoder::new(320, 240, 30, 500_000).unwrap();
        let mut source = TestPatternSource::new(320, 240);
        for _ in 0..2 {
            let frame = source.next_frame();
            let vp8_frame = encoder.encode(&frame).unwrap().unwrap();
            for fragment in payloader
                .payload(VP8_RTP_MTU, &Bytes::from(vp8_frame.data))
                .unwrap()
            {
                sender
                    .send(crate::webrtc::RemoteTrackPayload::new(
                        "video",
                        fragment.to_vec(),
                    ))
                    .await
                    .unwrap();
            }
        }
        let start = std::time::Instant::now();
        loop {
            if pipeline
                .remote_video_frame()
                .is_some_and(|frame| frame.width == 320)
            {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "camera-size remote frame never decoded"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        // Screen-size stream: a fresh encoder at 160x120, so its
        // first frame is a keyframe at the new size — exactly
        // what the sender emits after a source switch.
        let mut screen_encoder = Vp8Encoder::new(160, 120, 30, 500_000).unwrap();
        let mut screen_source = TestPatternSource::new(160, 120);
        for index in 0..2 {
            let frame = screen_source.next_frame();
            let vp8_frame = screen_encoder.encode(&frame).unwrap().unwrap();
            if index == 0 {
                assert!(vp8_frame.keyframe, "source switch starts with a keyframe");
            }
            for fragment in payloader
                .payload(VP8_RTP_MTU, &Bytes::from(vp8_frame.data))
                .unwrap()
            {
                sender
                    .send(crate::webrtc::RemoteTrackPayload::new(
                        "video",
                        fragment.to_vec(),
                    ))
                    .await
                    .unwrap();
            }
        }
        let start = std::time::Instant::now();
        loop {
            if pipeline
                .remote_video_frame()
                .is_some_and(|frame| frame.width == 160 && frame.height == 120)
            {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "screen-size remote frame never decoded; still showing {:?}",
                pipeline
                    .remote_video_frame()
                    .map(|frame| (frame.width, frame.height))
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            pipeline.remote_video_seq() >= 2,
            "sequence bumped for each stored frame"
        );
        assert!(
            pipeline.remote_preview_png_scaled(640).is_some(),
            "new-size frame PNG-encodes for the UI"
        );
        assert_eq!(pipeline.stats().remote_video_errors, 0);
        pipeline.stop();
        pc.close().await.unwrap();
    }

    #[test]
    fn keyframe_requests_are_throttled_both_ways() {
        let pipeline = MediaPipeline::new_idle();
        assert!(!pipeline.take_keyframe_request_due(10_000));
        pipeline
            .remote_video_needs_keyframe
            .store(3, Ordering::Release);
        assert!(pipeline.take_keyframe_request_due(10_000));
        assert!(!pipeline.take_keyframe_request_due(10_500));
        // New need inside the throttle window stays pending
        // (not forgotten) and fires after it.
        pipeline
            .remote_video_needs_keyframe
            .store(5, Ordering::Release);
        assert!(!pipeline.take_keyframe_request_due(10_500));
        assert!(pipeline.take_keyframe_request_due(11_000));
        // Sender side: first request accepted and consumed
        // once; a second inside the window is refused.
        assert!(pipeline.request_local_keyframe(20_000));
        assert!(pipeline.take_local_keyframe_request());
        assert!(!pipeline.take_local_keyframe_request());
        assert!(!pipeline.request_local_keyframe(20_500));
        assert!(pipeline.request_local_keyframe(21_000));
    }

    /// A remote interframe with no keyframe is counted as
    /// needs-keyframe and never produces a frame.
    #[tokio::test]
    #[cfg(not(target_os = "android"))]
    async fn pipeline_counts_remote_vp8_needing_keyframe() {
        let runtime = tokio::runtime::Handle::current();
        let pc = Box::pin(create_peer_connection(None)).await.unwrap();
        let audio_track = add_audio_track(&pc).await.unwrap();
        let sink = RemoteTrackSink::new();
        let sender = sink.sender();
        let config = PipelineConfig {
            video_enabled: false,
            ..PipelineConfig::default()
        };
        let pipeline = MediaPipeline::start(&runtime, audio_track, sink, config).await;
        // Encode a keyframe and discard it (never sent), then
        // send two interframes: the first interframe completes
        // when the second starts, and the decoder — which never
        // saw a keyframe — reports NeedKeyframe for it. The
        // second interframe never completes (no third frame), so
        // exactly one needs-keyframe is counted and nothing
        // decodes.
        let mut encoder = Vp8Encoder::new(320, 240, 30, 500_000).unwrap();
        let mut payloader = rtc::rtp::codec::vp8::Vp8Payloader::default();
        let mut source = TestPatternSource::new(320, 240);
        let _key = encoder.encode(&source.next_frame()).unwrap().unwrap();
        for _ in 0..2 {
            let frame = source.next_frame();
            let vp8_frame = encoder.encode(&frame).unwrap().unwrap();
            assert!(!vp8_frame.keyframe);
            let fragments = payloader
                .payload(VP8_RTP_MTU, &Bytes::from(vp8_frame.data))
                .unwrap();
            for fragment in fragments {
                sender
                    .send(crate::webrtc::RemoteTrackPayload::new(
                        "video",
                        fragment.to_vec(),
                    ))
                    .await
                    .unwrap();
            }
        }
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(5) {
            if pipeline.stats().remote_video_needs_keyframe >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let stats = pipeline.stats();
        assert_eq!(stats.remote_video_needs_keyframe, 1, "stats: {stats:?}");
        assert_eq!(stats.remote_video_decoded, 0);
        assert!(pipeline.remote_video_frame().is_none());
        pipeline.stop();
        pc.close().await.unwrap();
    }

    /// The video-track sender VP8-encodes a captured frame and
    /// writes RFC 7741 packets to the track (desktop only). The
    /// track is not bound to a peer here, so packet delivery is
    /// not asserted — only that a frame was encoded and offered
    /// to the track without error. The send runs on a blocking
    /// thread, like the real video loop: it `block_on`s the
    /// track write, which panics inside an async context.
    #[tokio::test]
    #[cfg(not(target_os = "android"))]
    async fn video_track_sender_encodes_a_frame() {
        let runtime = tokio::runtime::Handle::current();
        let pc = Box::pin(create_peer_connection(None)).await.unwrap();
        let video_track = add_video_track(&pc).await.unwrap();
        let pipeline = {
            let audio_track = add_audio_track(&pc).await.unwrap();
            let sink = RemoteTrackSink::new();
            let config = PipelineConfig {
                video_enabled: false,
                ..PipelineConfig::default()
            };
            MediaPipeline::start(&runtime, audio_track, sink, config).await
        };
        let ssrc = video_track.ssrcs().await.into_iter().next().unwrap_or(0);
        let mut sender = VideoTrackSender::new(video_track, ssrc);
        let mut source = TestPatternSource::new(320, 240);
        let frame = source.next_frame();
        let pipeline_for_send = Arc::clone(&pipeline);
        let video = VideoConfig::default();
        tokio::task::spawn_blocking(move || {
            sender.send(&pipeline_for_send, &frame, &video, 30, &runtime);
        })
        .await
        .unwrap();
        assert_eq!(pipeline.stats().sent_video_frames, 1);
        // The sandbox has no microphone, so the pipeline records
        // that — but nothing about the VP8 send may have failed.
        assert!(
            !pipeline
                .last_error()
                .is_some_and(|error| error.contains("VP8")),
            "{:?}",
            pipeline.last_error()
        );
        pipeline.stop();
        pc.close().await.unwrap();
    }

    #[tokio::test]
    #[cfg(not(target_os = "android"))]
    async fn screen_share_flows_through_vp8_track() {
        let runtime = tokio::runtime::Handle::current();
        let pc = Box::pin(create_peer_connection(None)).await.unwrap();
        let audio_track = add_audio_track(&pc).await.unwrap();
        let video_track = add_video_track(&pc).await.unwrap();
        let sink = RemoteTrackSink::new();
        // A fake screen source: the test pushes RGBA frames into
        // the channel, exactly as Android's MediaProjection
        // bridge does (`ChannelScreenCapture`).
        let (tx, rx) = std::sync::mpsc::sync_channel::<VideoFrame>(2);
        let rx = std::sync::Mutex::new(Some(rx));
        let factory = std::sync::Arc::new(move || {
            let Some(rx) = rx.lock().ok().and_then(|mut guard| guard.take()) else {
                return Err(CaptureError::Unavailable(
                    "test screen source already taken".to_string(),
                ));
            };
            Ok(Box::new(ChannelScreenCapture::new(rx)) as Box<dyn ScreenCapture>)
        });
        let config = PipelineConfig {
            video_enabled: true,
            video_track: Some(video_track),
            screen_capture_factory: Some(factory),
            ..PipelineConfig::default()
        };
        let pipeline = MediaPipeline::start(&runtime, audio_track, sink, config).await;
        pipeline.set_media_gate(true); // slice6-falsify-fix
        assert!(pipeline.set_screen_sharing(true));
        // Push frames until the pipeline has encoded at least
        // one onto the video track. The track is unbound, so
        // `write_rtp` fails — the sender still counts the
        // encoded frame (see `VideoTrackSender::send`).
        let frame = VideoFrame {
            width: 320,
            height: 240,
            format: "RGBA".to_string(),
            data: vec![128; 320 * 240 * 4],
        };
        let start = std::time::Instant::now();
        while pipeline.stats().sent_video_frames == 0
            && start.elapsed() < std::time::Duration::from_secs(10)
        {
            let _ = tx.try_send(frame.clone());
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            pipeline.stats().sent_video_frames >= 1,
            "screen frames never reached the VP8 track"
        );
        assert_eq!(pipeline.screen_share_error(), None);
        assert!(pipeline.local_preview_png_scaled(320).is_some());
        // Stopping the share switches back to the camera; there
        // is none in this sandbox, so the loop records an error
        // and retries — it must not panic or wedge, and the old
        // share's (non-)error must not follow the camera.
        let _ = pipeline.set_screen_sharing(false);
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert!(!pipeline.is_stopped());
        assert_eq!(pipeline.screen_share_error(), None);
        pipeline.stop();
        pc.close().await.unwrap();
    }

    #[tokio::test]
    #[cfg(not(target_os = "android"))]
    async fn screen_share_open_failure_is_reported() {
        let runtime = tokio::runtime::Handle::current();
        let pc = Box::pin(create_peer_connection(None)).await.unwrap();
        let audio_track = add_audio_track(&pc).await.unwrap();
        let sink = RemoteTrackSink::new();
        // A factory that always fails: starting a share must
        // surface a screen-share error instead of pretending
        // to share.
        let factory = std::sync::Arc::new(|| {
            Err(CaptureError::Unavailable(
                "no screen capture in this test".to_string(),
            ))
        });
        let config = PipelineConfig {
            video_enabled: true,
            screen_capture_factory: Some(factory),
            ..PipelineConfig::default()
        };
        let pipeline = MediaPipeline::start(&runtime, audio_track, sink, config).await;
        pipeline.set_media_gate(true); // slice6-falsify-fix
        assert!(pipeline.set_screen_sharing(true));
        let start = std::time::Instant::now();
        while pipeline.screen_share_error().is_none()
            && start.elapsed() < std::time::Duration::from_secs(5)
        {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let error = pipeline.screen_share_error();
        assert!(
            error
                .as_deref()
                .is_some_and(|error| error.contains("could not open screen capture")),
            "screen-share error not recorded: {error:?}"
        );
        pipeline.stop();
        pc.close().await.unwrap();
    }
    #[test]
    fn slice6_screen_share_respects_media_gate() {
        // Camera on, gate open: source runs either way.
        assert!(!video_source_off(false, true, false));
        assert!(!video_source_off(false, true, true));
        // Camera off stops camera, not the share.
        assert!(video_source_off(true, true, false));
        assert!(!video_source_off(true, true, true));
        // Gate shut (hold/stepped-away/reconnecting)
        // stops both — the bypass this closes.
        assert!(video_source_off(false, false, false));
        assert!(video_source_off(false, false, true));
        assert!(video_source_off(true, false, true));
    }

    #[test]
    fn slice6_falsify_gate_shut_at_birth_and_share_not_latched() {
        // Production idle pipeline: gate shut, share refused
        // and not latched for a later gate opening.
        let pipeline = MediaPipeline::new_idle();
        assert!(!pipeline.media_gate_open());
        assert!(!pipeline.set_screen_sharing(true));
        assert!(!pipeline.is_screen_sharing());
        pipeline.set_media_gate(true);
        assert!(!pipeline.is_screen_sharing());
        assert!(pipeline.set_screen_sharing(true));
        // Stopping clears both latches.
        pipeline.stop();
        assert!(!pipeline.media_gate_open());
        assert!(!pipeline.is_screen_sharing());
    }

    #[test]
    fn slice6_falsify_gate_flip_serialised_with_send_lock() {
        // While a send critical section holds the lock, a
        // gate flip cannot complete (so it cannot return
        // before an in-flight packet, then be overtaken).
        let pipeline = std::sync::Arc::new(MediaPipeline::new_idle());
        pipeline.set_media_gate(true);
        let guard = pipeline.mute_lock.lock().unwrap();
        let flipper = {
            let pipeline = std::sync::Arc::clone(&pipeline);
            std::thread::spawn(move || pipeline.set_media_gate(false))
        };
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(pipeline.media_gate_open(), "flip completed mid-send");
        drop(guard);
        flipper.join().unwrap();
        assert!(!pipeline.media_gate_open());
    }

    #[test]
    fn applied_adaptation_is_visible_in_stats() {
        use crate::adaptive::{AdaptiveController, AdaptivePolicy, CallContext, StatsSample};
        let pipeline = MediaPipeline::new_for_test();
        assert_eq!(pipeline.stats().adaptive_rung, None);
        let mut controller = AdaptiveController::new(AdaptivePolicy::default());
        let sample = StatsSample {
            taken_at_ms: 0,
            available_outgoing_bps: Some(500_000),
            ..StatsSample::default()
        };
        let decision = controller.update(&sample, &CallContext::default());
        pipeline.apply_adaptation(decision, Some(80));
        let stats = pipeline.stats();
        assert_eq!(stats.adaptive_rung, Some(decision.rung_index));
        assert_eq!(stats.adaptive_audio_bps, decision.target_audio_bitrate_bps);
        assert_eq!(stats.adaptive_video_bps, decision.target_video_bitrate_bps);
        assert_eq!(
            pipeline.current_adaptation().unwrap().loss_permille,
            Some(80)
        );
        pipeline.stop();
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn camera_switch_cycles_only_with_multiple_cameras() {
        assert_eq!(next_camera_index(0, 0), 0);
        assert_eq!(next_camera_index(2, 1), 2);
        assert_eq!(next_camera_index(0, 2), 1);
        assert_eq!(next_camera_index(1, 2), 0);
        assert_eq!(next_camera_index(9, 2), 0);
    }
}
