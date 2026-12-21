# Jami media pipeline / codecs / conference — clean-room gap map

Source read: `~/workspace/jami-daemon` (GPL-3.0). Mechanism
analysis only; no code copied. Everything implemented here
is Aether's own pure Rust.

## What Jami's core does (mechanisms)

- **Media pipeline**: capture → (audio processing) → encoder
  (libav) → RTP session with **pacer** (`media/rtp_pacer.*`:
  bounded queue, per-packet spacing at a pacing bitrate,
  max queue delay) → DTLS-SRTP socket pair. Receive side:
  jitter handling in the RTP session, decoder, resampler,
  ring buffer with drift handling, mixer for conferences.
- **Congestion control**: transport-wide CC feedback
  (`transport_cc*`, delay-trend estimator, loss
  classification random/burst/congestion, probe clusters)
  plus legacy REMB (`congestion_control.*`) driving encoder
  bitrate.
- **Codecs**: system codec container — Opus, G.722, PCMU/A
  audio; VP8, H.264, H.265 video (hardware where present).
  Rate modes CRF-constrained / CQ / CBR.
- **Conference**: host-side **video mixer** (grid /
  one-big-with-small / one-big layouts, active-speaker
  driven), audio mixing via ring buffers, `ConfInfo`
  participant list (mute, hand raise, voice activity),
  media attributes (mute/source renegotiation), local
  recording (`media_recorder`, `localrecorder`).

## Aether state before this slice

Already present (verified in tree): Opus + VP8 (pure-Rust
desktop, MediaCodec Android), adaptive quality ladder from
RTCP/stats (`adaptive.rs`, incl. REMB-style estimate),
adaptive jitter buffer + Opus FEC/PLC (`audio_quality.rs`),
residual echo suppression, active-speaker hysteresis +
tile order (`group_call.rs`), relay-tree group calls with
SFrame (no host mixer / no SFU by design), PLI/FIR-equivalent
keyframe request over authenticated signalling, resampling
to 48 kHz stereo in the mic loop, spatial audio, mesh
budget allocation.

## Gaps found and implemented in this slice

1. **No RTP pacing** — VP8 fragments were written in a
   tight burst loop. Implemented `rtp_pacer.rs` (bounded
   leaky-bucket scheduler, stale non-keyframe shed +
   counted, keyframe exempt, idle earns no burst credit)
   and wired it into both `VideoTrackSender` variants in
   `pipeline.rs`: fragments spread at 1.5x target rate
   (never below drain-in-one-frame-interval), total spread
   capped at one frame interval.
2. **No mic voice processing** — raw mic (echo suppression
   only) went straight to Opus. Implemented
   `voice_processing.rs` (VAD + hangover, tracked noise
   floor, soft gate between speech at -18 dB floor, slow
   AGC to -20 dBFS RMS with +/-12 dB bounds, soft limiter)
   and wired it into `mic_loop` after echo suppression,
   before encode. Envelope-domain only; not spectral/neural
   denoising, thresholds err toward preserving speech.

## Gaps recorded, not fake-implemented

- **Transport-wide CC (TWCC) feedback**: the `webrtc` stack
  here exposes stats, not per-packet TWCC feedback;
  `rtcp_feedback` is empty in codec registration. Delay-based
  estimation would need stack support or our own RTP/RTCP
  path on the relay legs. Adaptive ladder remains
  loss/RTT/available-bitrate driven.
- **H.264/H.265/G.722/PCMU codecs**: no pure-Rust encoder
  in tree; advertising them would be a fake capability.
  VP8+Opus only, honestly.
- **DTMF telephone-event (RFC 4733)**: no track/SDP wiring
  or UI caller; adding the codec alone would be dead code.
- **Call recording**: no consent/UI/storage path; not added
  as a hidden capability.
- **Host video mixer**: deliberately not adopted — relay
  tree + per-device tile rendering keeps forwarding
  ciphertext-only (SFrame); a mixer would need plaintext.
- **Simulcast/SVC layer selection**: single VP8 stream per
  leg; mesh budget + adaptive ladder cover quality today.

## Verification

Unit tests in both new modules (pacer spacing/idle/stale/
rate-cap; voice AGC boost/attenuate, gate, silence,
hangover). Device proof owed: two-phone call — quiet/loud
talker level, fan noise between speech, keyframe burst
behaviour on mobile data.
