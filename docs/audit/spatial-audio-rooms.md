# Spatial audio rooms (innovation, UI + call)

Chosen over live captions: on-device ASR needs a speech
model (size/licence/download) this build does not carry,
so captions today would be a fake. Spatial rooms are
real DSP in pure Rust with no model and no server.

## What it is

Group-call participants are seated on a stereo arc
(±60°, two talkers ±30°) by sorted peer id — every
participant hears the same layout for the same roster,
and a seat only moves when the roster changes. Each
voice is downmixed to mono and rendered at its seat
with an equal-power pan law plus an interaural time
difference (far ear delayed up to 34 samples ≈ 0.71 ms
at 48 kHz, the physical ITD ceiling). Pan ramps across
each 20 ms frame, so re-seating and toggling never
click. Centre seat is loudness-neutral vs spatial off.

## Wiring

- `aether-media/src/spatial.rs` — seats, pan law,
  `SpatialVoice` delay line; 4 unit tests, standalone
  rustc run 4/4 pass.
- `group_mix.rs` — `AudioMixer::set_spatial_audio`,
  seats from the whole known roster (not just current
  talkers, so voices don't jump when others pause);
  mixer test `spatial_room_seats_voices_apart`.
- `pipeline.rs` — `MediaPipeline::set_spatial_audio`.
- App: `ExtraSettings.spatial_audio` (serde-default
  off, encrypted store, Settings-save preserve),
  applied at pipeline start and live from the call
  volume panel toggle (accessible switch, EN+BN note).

## Honest limits

- Stereo placement, not HRTF binaural: no elevation,
  no head tracking.
- Phone loudspeaker mostly erases the effect;
  headphones are where it works (UI note says so).
- 1:1 calls gain nothing (single centre seat); the
  feature is for group calls and the note says so.
- Compile/test of the integrated tree not locally
  proven (parallel-agent build lock); manual CI is
  the verdict. Device proof owed: 3-phone group call
  on headphones, toggle mid-call.
