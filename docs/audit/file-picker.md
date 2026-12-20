# File picker: "could not open the file picker" after + tap

Screenshot (2026-12-21 02:18 +06): tapping + in a chat
ended with the red error
`file picker failed: could not open the file picker`
and no picker.

## Root-cause audit

The exact string has only two producers, and both were
dead ends:

1. Rust `pick_multiple_files_blocking` returned the
   generic error whenever `multi_pick_request` returned
   `false`. That `bool` collapsed three different
   failures — a pick already in flight, no activity/VM,
   and any JNI/class-load exception (logged to stderr
   only) — into one unrecoverable message.
2. Java `MultiPickActivity`'s 10 s create timeout
   published the same text when the activity launch was
   silently dropped.

Worse, the Java `ACTIVE` latch had no recovery: it was
cleared only when Rust took the terminal result. Any
path where the Rust poller stopped first — one
transient JNI failure in `pollState` was enough, it
abandoned the pick immediately — left `ACTIVE` set for
the life of the process, so every later + tap refused
to open with the same generic error. The class and the
manifest entry were verified present in the shipped
APK (dex + binary manifest), so this was a state
machine wedge, not missing glue.

The Java fallback chain (photo picker → SAF →
`ACTION_GET_CONTENT`) also only fell through on a
launch exception. A picker that exists but is broken
answers `RESULT_CANCELED` instantly without rendering,
which was reported as a user cancel.

## Fix

- **Java state machine** (`MultiPickActivity`): explicit
  phase (waiting-create / picker-open / copying /
  terminal) beside the result state. `request` now
  returns started vs already-open, and reclaims a dead
  pick — terminal result untaken for >3 s (Rust polls
  every 100 ms), or activity never created — instead of
  refusing forever. A picker on screen and a copy in
  flight are never reclaimed. The generation rides the
  launch intent, so a launch landing after the create
  timeout or a reclaim finishes itself instead of
  stacking a picker nobody polls.
- **Instant-cancel fallthrough**: a candidate answering
  `RESULT_CANCELED` within 600 ms never rendered, so
  the next candidate launches; a later cancel is the
  user's and is respected.
- **Rust** (`android.rs`): start result is a three-way
  enum (started / already-open / unavailable with
  detail). Polling tolerates ~5 s of transient JNI
  failures before giving up, and the terminal read is
  retried; done-with-no-paths is an honest error, never
  a fabricated cancel.
- **Fallback** (`lib.rs` `pick_files_to_send`): when
  the multi-select route fails to open or dies, the
  single-file system picker opens instead (gallery
  filter preserved), so the tap still picks a file;
  Add more appends as usual. Already-open never stacks
  the fallback over the live picker.
- **EN/BN**: the already-open and could-not-open errors
  localise through `localise_ui_text_bn`, with unit
  tests.

## Verification

- `javac -Xlint:all -Werror` against android-36:
  zero warnings.
- Rust fmt/check/prepush: see integrator round report
  (Android-cfg compile verdict is the CI APK job).
- Device proof owed: + → Gallery and + → File on both
  phones, multi-select, cancel, rapid re-tap after
  cancel, and a pick after backgrounding mid-pick.
