# Voice-note chapters (innovation)

## What shipped

- `crates/aether-media/src/voice_chapters.rs` — pure waveform
  analysis: adaptive speech threshold from the note's own
  noise floor (2nd percentile) and speech level (90th),
  breath bridging (<700 ms), click-burst rejection, chapter
  splits at real pauses (≥900 ms), stub-chapter merging
  (<4 s), quiet-point splits for pause-free monologues
  (>90 s), max-pooled display bars for notes of any length,
  and `transcription_segments` (≤30 s chunks, 200 ms overlap
  on forced boundaries, exact chapter edges).
- `crates/aether-app/src/voice_chapters_app.rs` — app wiring:
  own recordings store their measured 100 ms peaks in the
  encrypted store; the legacy plaintext
  `voice-notes/<id>.waveform.json` sidecar is imported once
  and deleted. Received notes carry no waveform on the wire,
  so this device derives peaks locally in a background thread
  by decoding the framed Opus packets (or WAV PCM) it already
  holds, then caches peaks + chapters encrypted
  (`app_state` key `voice_waveform_chapters_v1`). Unsupported
  formats settle as analysed-empty and are never retried.
- UI: waveform bars are now max-pooled to a fixed width (a
  long note no longer overflows the bubble), chapter chips
  (`1 · 0:00`, `2 · 0:42`, …) appear when there are at least
  two chapters, tap seeks playback to the chapter start
  (Opus packets before the seek point are still decoded to
  warm the predictive decoder, just not played), and a
  bilingual note states the chapters come from pauses on
  this device and are not a transcript. A playback generation
  counter stops a replaced thread from clearing its
  successor's state after a chapter seek.

## Transcription feasibility (honest)

No speech model is bundled and no transcript is claimed.
On-device ASR (e.g. a Whisper-class model) means tens to
hundreds of MiB of weights, a licence check per model, and
very uneven phone performance; Android's platform speech
recogniser is device-dependent and may leave the device, so
routing E2E voice notes through it would break the privacy
story. What ships instead is the part that is real today —
pause-boundary chapters — plus recogniser-ready segment
boundaries, so a future bundled model can transcribe chunk
by chunk without re-deriving structure. Chapter labels are
times only; topic words would be invented without a model.

## Verification / limits

- Core analyser: standalone `rustc --test` **8/8 pass**
  (pause chapters at speech starts, breath bridging + stub
  merge, silence/hiss → none, quiet recording, monologue
  quiet-point split, segment bound/overlap, display pooling,
  time labels). The first run caught a real threshold bug
  (20th-percentile noise floor called speech itself noise in
  mostly-speech notes); fixed to the 2nd percentile.
- App module test covers WAV peak derivation + unknown-format
  rejection; integrated compile/clippy/test not locally proven
  (parallel-agent build contention) — manual CI is the verdict,
  especially Slint generation (`VoiceChapterItem`,
  `on_play_voice_chapter`, `on_refresh_voice_chapters`,
  `MessageItem.voice_chapters*`) and the geometry test's
  updated `MessageItem` construction.
- Device proof owed: received long note gains chapters after
  opening the chat, chapter tap seeks, seek during playback
  replaces cleanly, BN note/chips render, old sidecar imports
  and disappears.
- Limits: chapters follow pauses, not topics — a speaker who
  never pauses gets quiet-point splits only. MP3/FLAC/M4A
  voice files get no chapters (in-app player cannot decode
  them either). Cache grows with analysed notes (peaks are
  10 bytes/second); no artificial cap per the unlimited
  directive.
