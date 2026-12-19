# Call connection failure diagnostics

Slice: 2026-12-19. No solo push — coordinator integrates.

## Gap

A failed 1:1 call showed only a generic line ("Call ended
unexpectedly — the connection dropped", or the specific
start error). Nothing said which stage failed — offer never
delivered vs nobody answered vs answered-but-ICE-never-
connected (the NAT case) look identical — and there was no
copyable evidence for a bug report, so every device-test
failure needed a fresh round of guessing.

## What was built

- `crates/aether-app/src/call_diagnostics_app.rs` — pure
  record + classification. Facts per episode: direction,
  media, offer/answer/connected/ended timings, failure
  stage, local + remote ICE candidate **type counts**
  (host/srflx/prflx/relay/unknown), held-early count,
  local seal/send failures, readiness verdict/blocker/
  warning/route, STUN/TURN/always-relay settings facts.
- Failure stages: `blocked-preflight`, `setup-failed`,
  `offer-undeliverable`, `answer-setup-failed`,
  `answer-undeliverable`, `no-answer`,
  `ice-never-connected`, `dropped-after-connect`.
  First failure wins; later teardown errors never
  overwrite the real stage.
- Likely cause + next step EN/BN from measured facts only.
  `ice-never-connected` splits three ways: no remote
  candidates at all / both sides host-only (NAT, suggests
  STUN/TURN/same Wi-Fi) / candidates exchanged but no pair
  carried media (strict NAT/firewall). `no-answer` says
  plainly that offline / not-picked-up / signalling-lost
  look the same from here.
- Wiring in `lib.rs`: episode begins at dial (with
  readiness verdict) or at ring (so early-ICE candidates
  held while ringing count into it; a re-offer refresh
  does not reset it; glare yield starts a fresh incoming
  record). Hooks: readiness blocker, setup failure,
  offer/answer delivery failure, answer applied/apply
  error, local candidates in the ICE forwarder (+ seal
  failures), remote candidates held/applied (group-leg
  `group:` keys excluded), ICE connected, ring/connect
  timeout classified by the answered flag.
- UI: panel under the call error on the call screen —
  "Why the call didn't connect" / "কেন কলটি যুক্ত হলো না",
  stage + cause + next step + candidate counts, and a
  **Copy diagnostics report** button (toast confirms).
  Shown only after a recorded failure; a normal hangup or
  decline never shows it. Accessible label + polite live
  region; 44px copy target.

## Privacy

The report contains **no peer id, no name, no IP, no
candidate string** — candidate types and counts only,
plus stages/timings/settings booleans and the
app-generated error line. A unit test asserts an IP from
a candidate string never reaches the report. The record
is in-memory only, replaced by the next call, never
persisted.

## Verification

- Module standalone `rustc --edition 2024 --test`: **6/6
  pass** (candidate-kind extraction, NAT classification,
  no-remote-candidates distinction, report contains no
  IP, first-failure-wins, BN summary). rustfmt
  edition-2024 clean.
- Slint: compiled with the real Slint 1.19.1 compiler,
  `SLINT_COMPILER_DENY_WARNINGS=1` — see slice report for
  the result.
- Integrated fmt/clippy `-D warnings`/workspace test +
  manual CI is the verdict for the `lib.rs` wiring
  (parallel-agent build-lock contention, as usual).

## Honest limits

- 1:1 only. Group-call leg failures still surface via
  the roster/capacity lines; per-leg diagnostics are a
  follow-up slice.
- A waiting caller's held candidates are not counted
  (the live call's record is preserved); counting starts
  when that call is answered/promoted and rings.
- `dropped-after-connect` is classified but currently
  only reachable if a future path records it — a
  connected call that drops today ends via peer hangup /
  local end, which deliberately show no panel.
- No selected-pair / nominated-candidate facts: the
  WebRTC handler does not expose them yet, so the report
  cannot say which pair won on a call that connected and
  later failed.
- Device proof owed: mobile-data call to an offline peer
  (no-answer panel), answered call across NATs with
  STUN off (ice-never-connected + NAT text), copy report
  paste check, BN 360px panel layout.

## Push include

`crates/aether-app/src/call_diagnostics_app.rs`,
`crates/aether-app/src/lib.rs`,
`crates/aether-app/ui/app.slint`,
`crates/aether-app/ui/strings.slint`,
`docs/audit/call-failure-diagnostics.md`.
