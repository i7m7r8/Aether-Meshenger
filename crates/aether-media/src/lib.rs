//! Media and calling for aether.
//!
//! - Audio: Opus, 48 kHz, via the `opus` crate (`audio.rs`); device
//!   input/output via `cpal` (`AudioDevice`, `AudioInput`,
//!   `AudioOutput`) on desktop and via `AAudio` (`android_audio.rs`)
//!   on Android, behind the `MicSource` / `SpeakerSink` traits.
//! - Video: up to 4K (3840x2160) at up to 60 fps — the *configuration*
//!   supports it; whether a given device can capture/encode 4K
//!   depends on its camera and hardware encoder, and is not claimed
//!   otherwise. See `video.rs`.
//! - Calls: WebRTC via the `webrtc` crate (0.21, `PeerConnectionBuilder`
//!   API), with signalling carried over the P2P messaging layer —
//!   there is no call server. ICE uses public STUN by default
//!   (srflx NAT discovery; can be turned off in Settings) and
//!   TURN only when the user configures one. See `webrtc.rs`.
//! - Capture: real backends behind the `VideoCapture` /
//!   `ScreenCapture` traits — `NokhwaCamera` (nokhwa) for cameras
//!   and `XcapScreen` (xcap) for screens on desktop;
//!   `AndroidCamera` (native Camera2 NDK API) for cameras on
//!   Android and `ChannelScreenCapture` (`MediaProjection` frames
//!   from `aether-app`) for screens on Android. When no device
//!   exists they return `CaptureError::Unavailable` with the
//!   underlying error text. See `capture.rs`.
//! - Call media pipeline (`pipeline.rs`): `MediaPipeline` wires
//!   the microphone (Opus encode -> audio RTP track), the remote
//!   track sink (Opus decode -> speaker), the camera / screen
//!   capture (local preview) and the remote video payloads into
//!   one start/stop unit. Video over the VP8 track is real on
//!   desktop: captured frames are VP8-encoded (`vp8.rs`, pure
//!   Rust, no system library) and sent on the video track as
//!   RFC 7741 packets, and remote VP8 payloads are reassembled
//!   and decoded into frames for the UI. On Android the encoder
//!   is the `MediaCodec` hardware encoder (`android_vp8.rs`) and
//!   the decoder is the `MediaCodec` hardware decoder, wired into
//!   the same pipeline sender / remote-video branch; until a
//!   device proves otherwise in the capability probe, Android
//!   video falls back to capture/preview only. A lost
//!   keyframe is recovered by real RTCP PLI/NACK
//!   (slice7: assembler-generated, responder cache in the
//!   interceptor chain) with `CallSignaling::KeyframeRequest`
//!   over the authenticated signalling channel as fallback,
//!   throttled both ways in `pipeline.rs`, with the
//!   encoder's periodic keyframe (every 5 s on desktop,
//!   every 1 s on Android) as backstop.
//!
//! Call state machine: outgoing Idle -> Connecting ("Calling")
//! -> Ringing (only on the peer device's authenticated ringing
//! ack, never optimistically at dial time) -> Connecting ->
//! Connected -> Ended; incoming rings on receipt. Mute / camera /
//! screen-share toggles at any live point. A call that stays Ringing or Connecting past
//! `RING_TIMEOUT_MILLIS` (45 s) must be failed by the app.
//!
//! - Authenticated signalling (`auth_signaling.rs`): offer /
//!   ringing ack / answer / ICE / hangup / screen-share travel
//!   only inside
//!   `AuthenticatedSignaling` envelopes — ratchet-bound MAC,
//!   optional identity signature, replay window, offer/DTLS
//!   fingerprint binding. The plain `CallSignaling` JSON frame
//!   is unauthenticated and must not be routed from the network
//!   any more (security audit C1).
//! - Call audio quality (`audio_quality.rs`): adaptive
//!   jitter buffer (reorder/loss detection from RTP
//!   sequence numbers, target delay follows measured
//!   jitter), Opus FEC/PLC concealment, per-peer volume,
//!   residual echo suppression on the mic path.
//! - RTP pacing (`rtp_pacer.rs`): one encoded frame's
//!   packets are spread at a headroom rate instead of
//!   bursting onto the link; stale non-keyframe packets
//!   are shed and counted, never sent late.
//! - Voice processing (`voice_processing.rs`): VAD with
//!   hangover, tracked noise floor + soft gate between
//!   speech, slow AGC and a soft limiter on the mic path
//!   before Opus encode (envelope-domain, speech-first).
//! - Group calls (`group_call.rs` + `relay_tree.rs`): no
//!   participant cap and no SFU server — participants form
//!   a deterministic relay tree, forward streams along tree
//!   edges, and adapt quality to device/network as the
//!   roster grows, Jami-style.
//! - `SFrame` E2E media (`sframe.rs`): group-call codec
//!   payloads sealed per sender/epoch before the relay tag,
//!   opened only at the final receiver; forwarders copy
//!   ciphertext and cannot re-attribute a stream. Optional
//!   per-frame `Ed25519` authorship signatures stop a roster
//!   member forging another member's stream. Direct 1:1
//!   calls seal the same way under a secret derived from
//!   the hybrid session when both peers negotiate it, so
//!   media confidentiality does not rest on classical
//!   DTLS key exchange alone.
//! - Spatial audio rooms (`spatial.rs`): group-call
//!   participants seated on a stereo arc (equal-power
//!   pan + interaural delay), rendered in the mixer.
//!   Stereo placement, not HRTF; headphones territory.
//! - Mesh VPN (`vpn.rs`): TUN routing core, per-peer
//!   AEAD-sealed datagrams, anti-spoof + replay rejection.
//!   Platform TUN/`VpnService` glue lives in the app.

pub mod adaptive;
#[allow(unsafe_code)] // Android MediaCodec JNI/FFI; audited boundary
pub mod android_vp8;
pub mod audio;
pub mod audio_quality;
pub mod auth_signaling;
pub mod call;
pub mod capture;
pub mod document_strip;
pub mod document_strip_stream;
pub mod exit_forwarder;
pub mod gifs;
pub mod group_call;
pub mod group_mix;
pub mod mesh_budget;
pub mod metadata_strip;
pub mod metadata_strip_stream;
pub mod openrung;
pub mod openrung_transport;
pub use openrung::{DEFAULT_OPENRUNG_SNI, OPENRUNG_PRESET_SNIS};
pub mod pipeline;
pub mod player;
pub mod relay_tree;
pub mod rotation;
pub mod rtp_pacer;
pub mod sframe;
pub mod vp8_reorder; // slice7:

/// Secret buffers handed across this crate's API boundary are
/// wrapped so they are wiped on drop; re-exported so callers
/// need no direct `zeroize` dependency to name the type.
pub use zeroize::Zeroizing;
pub mod spatial;
pub mod stickers;
pub mod tunnel;
pub mod video;
pub mod video_note;
pub mod video_send;
pub mod voice_chapters;
pub mod voice_note;
pub mod voice_processing;
#[cfg(not(target_os = "android"))]
pub mod vp8;
pub mod vpn;
pub mod webrtc;

#[cfg(target_os = "android")]
#[allow(unsafe_code)] // AAudio/JNI FFI boundary
pub mod android_audio;
#[cfg(target_os = "android")]
pub use android_audio::{
    set_preferred_input_device_id, set_preferred_output_device_id, voice_audio_diagnostics,
}; // slice7:
#[cfg(target_os = "android")]
#[allow(unsafe_code)] // Camera2/JNI FFI boundary
pub mod android_camera;
#[cfg(target_os = "android")]
#[allow(unsafe_code)] // MediaExtractor/MediaCodec FFI boundary
pub mod android_player;

/// Re-exported so callers can hold a peer connection in shared state.
pub use ::webrtc::media_stream::track_local::static_rtp::TrackLocalStaticRTP;
pub use ::webrtc::peer_connection::PeerConnection;
pub use adaptive::{
    AUDIO_ONLY_RUNG, AdaptationDecision, AdaptationReason, AdaptiveController, AdaptivePolicy,
    BatteryInput, CallContent, CallContext, CounterSnapshot, MAX_AUDIO_BITRATE_BPS,
    MIN_AUDIO_BITRATE_BPS, NetworkChangeAction, NetworkChangeDetector, NetworkKind, QUALITY_LADDER,
    QualityCeiling, QualityRung, StatsSample, estimate_available_bps, loss_permille,
    quality_ceiling,
};
#[cfg(target_os = "android")]
pub use android_camera::AndroidCamera;
#[cfg(target_os = "android")]
pub use android_vp8::{
    DecodedFrame, EncodedFrame, VP8_CLOCK_RATE, VP8_PAYLOAD_TYPE, VP8_RTP_MTU, Vp8Decoder,
    Vp8Encoder, Vp8Error, Vp8FrameAssembler, max_supported_resolution,
    parse_vp8_keyframe_dimensions, vp8_encoder_supported,
};
pub use audio::{
    AUDIO_FRAME_MILLIS,
    AudioDevice,
    AudioInput,
    AudioOutput,
    MicSource,
    OPUS_SAMPLE_RATE,
    OpusAudio,
    OpusLossSettings,
    SpeakerSink,
    create_mic,
    create_mic_named, // slice13
    create_speaker,
    create_speaker_named, // slice13
    list_input_devices,
    list_output_devices,
    opus_loss_percent,
    opus_loss_settings, // slice7:
};
pub use audio_quality::{
    EchoSuppressor, FRAME_MILLIS, JitterBuffer, JitterStats, MAX_CONCEAL_FRAMES, MAX_PEER_GAIN,
    Playout, PushOutcome, apply_gain_ramp, clamp_gain,
};
pub use auth_signaling::{
    AuthenticatedSignaling, DIRECT_PQ_MEDIA_SDP_ATTRIBUTE, MAX_CLOCK_SKEW_MILLIS, MAX_ICE_BYTES,
    MAX_SDP_BYTES, MAX_SIGNALING_LIFETIME_MILLIS, SIGNALING_VERSION, SignalingKey,
    SignalingReceiver, SignalingSender, SignalingSigner, SignalingVerifier, VerifiedSignaling,
    offer_binding_hash, sdp_advertises_direct_pq_media, sdp_dtls_fingerprint,
    sdp_with_direct_pq_media,
};
pub use call::{
    CallCause, CallDirection, CallId, CallSession, CallState, EscalationPlan, GlareDecision,
    IncomingDecision, LegOutcome, MEDIA_CHANGE_CONSENT_TIMEOUT_MILLIS, MediaChangeConsent,
    MediaChangeDecision, MediaKind, RECONNECT_TIMEOUT_MILLIS, RING_TIMEOUT_MILLIS,
    RenegotiationDecision, RenegotiationKind, RenegotiationQueue, SubcallAggregate, TransportState,
    aggregate_subcalls, incoming_decision, plan_detach, plan_escalation, ring_timeout_expired,
}; // slice6
pub use capture::{
    CaptureError, ChannelScreenCapture, ScreenCapture, ScreenCaptureAdapter, VideoCapture,
    create_camera, create_camera_back, create_screen_capture, list_cameras, list_screens,
};
#[cfg(not(target_os = "android"))]
pub use capture::{NokhwaCamera, XcapScreen};
pub use document_strip_stream::{
    DocumentStreamError, EMBEDDED_MEDIA_MEMORY_CAP, PDF_DICT_STREAM_CAP, XML_PART_STREAM_CAP,
    is_document_magic, strip_document_metadata_streaming,
};
pub use gifs::{
    GIF_KIND, GifAnimation, GifCollection, GifEntry, GifFrame, SAVED_GIFS_FILE, SavedGif,
    bouncing_dot_gif, bundled_gifs, encode_gif89a, gif_dimensions, search_gifs,
};
pub use group_call::{
    AUDIO_STREAM_BITRATE_BPS, GroupCallEvent, GroupCallKind, GroupCallSession, GroupCallSignal,
    LegState, ModerationOrder, Participant, ParticipantPresence, SPEAKER_HOLD_MILLIS,
    SPEAKING_LEVEL_THRESHOLD, VIDEO_STREAM_BITRATE_BPS,
}; // slice6
pub use group_mix::{AudioMixer, MIXER_QUEUE_FRAMES, TileStore, rms_level};
pub use mesh_budget::{
    LEG_AUDIO_RESERVE_BPS, LegDemand, LegHealth, MESH_HEADROOM_PERMILLE, MeshBudget,
    MeshBudgetController, MeshBudgetMode, UNKNOWN_UPLINK_BPS, WEAK_LEG_LOSS_PERMILLE,
    WEAK_LEG_RTT_MS, allocate_mesh_budget,
};
pub use metadata_strip::{StripOutcome, strip_media_metadata};
pub use metadata_strip_stream::{
    STREAM_STRIP_BUFFER_BYTES, StreamStripOutcome, streaming_strip_format,
    strip_media_metadata_streaming,
};
pub use pipeline::{
    AppliedAdaptation, KEYFRAME_REQUEST_MIN_INTERVAL_MILLIS, MediaPipeline, MediaTap,
    PipelineConfig, PipelineStats, RelayMediaPacket, SFRAME_KIND_AUDIO, SFRAME_KIND_VIDEO,
    ScreenCaptureFactory, should_drop_frame,
};
pub use player::{CONTROLS_HIDE_AFTER_MILLIS, PlayerState, VideoPlayer};
pub use relay_tree::{
    DEFAULT_RELAY_FANOUT, MAX_RELAY_FANOUT, MIN_RELAY_FANOUT, RELAY_TAG_MAGIC, RelayCapacity,
    RelayEdgeDiff, RelayTree, tag_payload, untag_payload,
};
pub use rotation::{
    apply_orientation_rgba, apply_orientation_rgba_owned, exif_orientation, mp4_rotation_degrees,
    rotate_rgba_degrees,
};
pub use rtp_pacer::{
    DEFAULT_MAX_QUEUE_DELAY, PACING_HEADROOM_PERMILLE, PacedPacket, PacerStats, RtpPacer,
    inter_packet_delay, pacing_rate_bps,
};
pub use sframe::{
    MAX_FRAMES_PER_EPOCH, MAX_PREVIOUS_EPOCH_PACKETS, MAX_SFRAME_PLAINTEXT_BYTES,
    MAX_SFRAME_SEALED_BYTES, MAX_SFRAME_SOURCE_ID_BYTES, SFRAME_AUTHORSHIP_SIG_LEN,
    SFRAME_HEADER_LEN, SFRAME_MAGIC, SFRAME_OVERHEAD, SFRAME_REPLAY_WINDOW, SFRAME_SIGNED_OVERHEAD,
    SFRAME_TAG_LEN, SframeAuthorshipConfig, SframeContext, SframeError, derive_direct_call_secret,
    is_sealed,
};
pub use spatial::{
    MAX_ITD_SAMPLES, MAX_SEAT_ANGLE_DEG, Seat, SpatialVoice, equal_power_gains, seat_for,
};
pub use stickers::{
    BUNDLED_PACK_ID, BUNDLED_PACK_NAME, BUNDLED_STICKERS, STICKER_KIND, StickerEntry,
    StickerPackManifest, StickerPackStore, StickerSend, bundled_pack, bundled_pack_manifest,
    install_pack, install_pack_json, parse_pack_manifest,
};
pub use video::{
    TestPatternSource, VideoConfig, VideoFrame, VideoQuality, YuvPlane, i420_to_rgba_frame,
    yuv420_to_rgba,
};
pub use video_note::{
    VIDEO_NOTE_BITRATE_BPS, VIDEO_NOTE_FPS, VIDEO_NOTE_KIND, VIDEO_NOTE_MAGIC,
    VIDEO_NOTE_MAX_FRAMES, VIDEO_NOTE_MAX_SECONDS, VIDEO_NOTE_MIME, VIDEO_NOTE_SIZE, VideoNote,
    VideoNoteFrame, VideoNotePlayer, VideoNotePlayerState, VideoNoteRecorder, square_crop,
};
pub use video_send::{
    ResolvedTier, VideoCaps, VideoContent, VideoTier, active_video_source, platform_video_caps,
    resolve_video_tier, tier_for_quality, video_config_for_tier,
};
pub use voice_chapters::{
    CHAPTER_BUCKET_MILLIS, TranscriptionSegment, VoiceChapter, analyse_waveform,
    chapter_time_label, display_bars, transcription_segments,
};
pub use voice_note::{
    MAX_VOICE_NOTE_FRAMES, MAX_VOICE_NOTE_SECONDS, VOICE_FRAME_MILLIS, VOICE_NOTE_KIND,
    VOICE_NOTE_MAGIC, VOICE_NOTE_MIME, VoiceNote, VoiceNotePlayer, VoiceNoteRecorder,
    WAVEFORM_BUCKET_SAMPLES, WAVEFORM_BUCKETS_PER_SECOND, open_voice_speaker, waveform_peaks,
};
pub use voice_processing::{
    GATE_FLOOR_GAIN,
    LIMITER_CEILING,
    MAX_AGC_GAIN,
    MIN_AGC_GAIN,
    TARGET_RMS,
    VAD_HANGOVER_FRAMES,
    VoiceFrameInfo,
    VoiceProcessingToggles,
    VoiceProcessor,
    frame_rms,
    zero_crossing_rate, // slice7:
};
#[cfg(not(target_os = "android"))]
pub use vp8::{
    EncodedVp8Frame, VP8_CLOCK_RATE, VP8_PAYLOAD_TYPE, VP8_RTP_MTU, Vp8DecodeError, Vp8Decoder,
    Vp8Encoder, Vp8FrameAssembler, rgba_to_i420,
};
pub use vp8_reorder::{
    // slice7:
    AssembledFrame,
    ReorderOutput,
    ReorderStats,
    Vp8ReorderAssembler,
    Vp8ReorderConfig,
};
pub use vpn::{
    FLAG_EXIT, Ipv4Info, MAX_DATAGRAMS_PER_KEY, MeshVpn, VPN_HEADER_LEN, VPN_MAGIC, VPN_MTU,
    VPN_VERSION, VpnDrop, VpnOutbound, VpnPeerPolicy, VpnStats, build_ipv4_packet, is_mesh_ip,
    parse_ipv4, virtual_ip_for_peer,
};
pub use webrtc::{
    CallEventHandler,
    CallSignaling,
    DEFAULT_STUN_URLS,
    IceConfig,
    OPT_IN_STUN_URL,
    RemoteTrackPayload,
    RemoteTrackSink,
    SdpOffer,
    TurnConfig,
    add_audio_track,
    add_video_track,
    collect_counter_snapshot,
    create_answer,
    create_ice_restart_offer,
    create_offer,
    create_peer_connection,
    create_peer_connection_configured,
    create_peer_connection_configured_with_transport,
    create_peer_connection_with_sink, // slice6
    handle_answer,
    handle_ice_candidate,
    remote_ice_candidate_allowed,
    rollback_local_offer,
    run_adaptive_loop,
    set_remote_offer,
};

/// Errors returned by this crate.
#[derive(Debug, thiserror::Error)]
pub enum MediaError {
    /// The underlying media library reported an error.
    #[error("media error: {0}")]
    Media(String),
    /// WebRTC reported an error.
    #[error("webrtc error: {0}")]
    WebRtc(String),
    /// Capture is unavailable on this machine / in this build.
    #[error("capture unavailable: {0}")]
    CaptureUnavailable(String),
    /// No audio device is available, or it could not be opened.
    #[error("audio unavailable: {0}")]
    AudioUnavailable(String),
    /// An invalid call transition or argument.
    #[error("invalid call: {0}")]
    Invalid(String),
}

/// Result type for this crate.
pub type Result<T> = std::result::Result<T, MediaError>;
