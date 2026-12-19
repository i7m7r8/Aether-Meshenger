# Pre-call connection check / call readiness

Innovation slice (core + UI), 2026-12-19. No solo push — integrator
includes the paths below.

## What was missing

Dialing went straight to camera open + WebRTC setup. Known-dead
calls burned seconds and failed late or confusingly:

- No ratchet session: sealed signalling could not be sealed, so the
  offer failed at send after full media setup.
- Always-relay on with no TURN configured: fail-closed ICE could
  never connect, discovered only by timeout.
- Blocked contact: dial proceeded.
- Second outgoing call while one was live: overwrote `state.call`
  (and reset its duration clock).
- No-address and Android-permission checks existed but as separate
  ad-hoc gates with no unified picture for the user.

## What shipped

- `crates/aether-app/src/call_readiness_app.rs` — pure assessor over
  local facts only: already-in-call, blocked, ratchet session,
  permissions, always-relay/TURN, route (known addr / DHT lookup /
  relay-only / no route), NAT discovery (STUN/TURN), metered/battery
  link budget, video encoder, presence. Verdict
  Ready / ReadyWithWarnings / Blocked, expected route, checklist,
  first blocker + first warning, audio-only suggestion for video on
  a constrained link or without an encoder. 8 unit tests.
- `lib.rs` — `call_readiness()` gathers real signals (contact record,
  session store, known peers, DHT toggle, privacy-gated presence,
  Android permissions, TURN/STUN settings, battery schedule, platform
  video caps); `start_call_with_kind` refuses a second live call
  before touching history/clock, then gates blocked verdicts before
  capture/WebRTC setup with specific errors (existing no-address and
  permission messages preserved verbatim). `wire_calls` sets the
  readiness pill at dial time; `refresh_call_coach` clears it once
  media connects.
- `contact_presence.rs` — `readiness_presence()` privacy-gated
  presence mapping (hidden = Unknown, never "offline").
- `ui/app.slint` — `call-readiness-code/text` pill in the coach-pill
  slot (green/amber/red dot, accessible label, EN/BN text from Rust).
- Also removed a duplicate `mod call_coach_app;` declaration in
  `lib.rs` (parallel-slice collision; would not compile).

## Honest limits

- Pre-flight over local facts, **not a probe**: no packet is sent to
  the peer before dialing (no "about to call" leak, no battery cost).
  `Ready` means nothing known blocks the call — far-side NAT is only
  known once ICE runs, which is why no-STUN/no-TURN warns.
- Presence Unknown/LastSeen warns, never blocks (privacy-hidden is
  indistinguishable from offline, by design).
- Group calls still use their own start path; readiness gate covers
  1:1 dial (group first-member resolution shares the peer-id path).
- Compile/test not locally proven (parallel-agent build-lock
  contention; manual CI is the verdict). Integrator: integrated
  fmt/clippy `-D warnings`/workspace test + Slint generation
  (`set_call_readiness_code/text`), especially the existing
  `call_to_unknown_peer_fails_fast_with_no_address` message assertions.
- Device proof owed: blocked/no-session/always-relay-no-TURN fail
  fast with the pill + error; warning pill while ringing; pill clears
  on connect.
