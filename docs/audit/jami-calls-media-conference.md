# Jami calls / media / conference — clean-room comparison

Date: 2026-12-21. Reference tree: `~/workspace/jami-daemon`
(GPL; read for mechanism inventory only — no code, text or
structure copied; everything below is Aether's own Rust).

## Mechanisms Jami has, Aether already had

- DHT rendezvous + ICE/STUN/TURN, DTLS-SRTP media, Opus +
  VP8, adaptive bitrate ladder with audio-first budgeting,
  jitter buffer with FEC/PLC concealment, echo suppression,
  active-speaker detection with hysteresis, tile ordering,
  screen-share arbitration, call glare resolution,
  authenticated ringing ack (never optimistic "Ringing"),
  relay-tree group calls with per-leg budget/frame shed,
  SFrame group media with per-frame authorship.

## Gaps found and implemented in this round

1. **Keyframe request (PLI/FIR equivalent).** A receiver
   that lost the reference frame waited out the encoder's
   periodic keyframe (5 s desktop / 1 s Android).
   Now: decoder need is throttled in
   `MediaPipeline::take_keyframe_request_due`, the app
   sends authenticated, offer-bound
   `CallSignaling::KeyframeRequest` on its call tick, and
   `MediaPipeline::request_local_keyframe` (rate-limited
   sender side) forces the next sent frame to be a
   keyframe. Group legs honour the same signal for the
   local stream. Carried over signalling rather than
   RTCP because this stack does not negotiate RTCP
   feedback end to end; authenticated, so a stranger
   cannot force keyframe spam.
2. **Media-state announcement (1:1).** Mute/camera toggles
   were local-only; the peer guessed from silence or a
   frozen frame. Now `CallSignaling::MediaState` is
   announced on toggle, stored per live call, shown on
   the call status line ("Peer muted" / "Peer camera
   off"), cleared at call end.
3. **Conference presence state.** Roster entries carried
   mute/camera fields nothing ever announced. Now signed
   roster signal `GroupCallSignal::MediaState` carries
   mute / camera / hand-raised / recording, applied
   self-announced only (nobody can mute or fake-record
   another participant), with `MediaStateChanged` event,
   roster badges, local presence setters and a broadcast
   helper wired to the mute/camera toggles. Recording is
   announced so the room always knows.
4. **RTCP reports + TWCC receiver interceptors.** No
   interceptors were registered at all. Peer connections
   now run Sender/Receiver Reports (loss/jitter/RTT,
   NTP mapping) and the TWCC receiver (arrival feedback
   to the peer), in production and mock-peer tests alike.

## Deliberately not enabled yet (honest limits)

- **NACK retransmission**: off until the VP8 assembler is
  sequence/marker-aware; an out-of-order retransmit would
  corrupt the frame it meant to repair. Keyframe request
  (above) is the recovery path meanwhile.
- **GCC congestion control / RTP pacer**: must be
  measured against the existing adaptive ladder and mesh
  budget first, or the two estimators double-divide the
  uplink.
- **Simulcast/SVC**: single encoding today; weak legs get
  deterministic frame shed. Multi-layer encode + per-leg
  layer selection is its own slice.
- **Forwarded-source keyframe request**: a group leg
  request recovers the neighbour's own stream; a relayed
  source still recovers via its periodic keyframe or its
  own leg's request. Upstream PLI propagation along the
  relay tree is future work.
- **Host moderation** (mute-request, kick, host transfer,
  pin): not implemented. Self-announced state only;
  silently muting another participant is refused by
  design — a host mute-*request* the target's client
  honours visibly would be the acceptable form.
- **Video subscriptions wiring**: `video_subscriptions`
  exists in the core but the app still decodes every
  forwarded source (bounded). Wiring it needs the
  keyframe-on-subscribe path above plus app refresh
  plumbing.
- **Disconnected/failed surfacing, lip-sync, real
  AEC/NS/AGC, call recording capture**: recording is
  announced in presence state, but no recorder is wired
  in this round; do not claim it.

Wire note: `KeyframeRequest` / `MediaState` are new
signalling variants — old builds drop unknown variants,
so both phones should run the same build for these to
act (calls themselves still connect across versions).
