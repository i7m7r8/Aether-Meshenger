# Group call leg failure diagnostics

Slice: 2026-12-19. No solo push — coordinator integrates.

## Gap

The 1:1 diagnostics slice (`call-failure-diagnostics.md`)
left group legs as its named follow-up. A neighbour leg
could fail while the group call stayed up and the only
evidence was the roster word "failed" — or worse,
"connecting" forever, because nothing ever timed a stuck
leg out. Setup errors, undeliverable offers/answers,
answer-apply failures and ICE candidate loss were
`warn!`-only, and the accept path did not even mirror a
leg setup failure into the session leg state.

## What was built

- `call_diagnostics_app.rs` — pure per-leg book
  (`GroupLegDiagBook`), standalone-testable like the 1:1
  record. Per leg: role (offer/answer), first/pipeline
  leg, offer/answer/connected/failed timings, failure
  stage, local + remote ICE candidate **type counts**,
  held-early / apply-failed / dropped remote candidates,
  local seal/send failures, degraded-audio-only and
  media-unwired flags. Book level: media kind, roster
  size, invite-reached count (host), STUN/TURN/
  always-relay settings facts.
- Failure stages: `leg-setup-failed`,
  `leg-offer-undeliverable`, `leg-answer-setup-failed`,
  `leg-answer-undeliverable`, `leg-answer-apply-failed`,
  `leg-offer-never-arrived`, `leg-no-answer`,
  `leg-ice-never-connected`. First failure wins; a leg
  that already connected is never reclassified by a
  renegotiation error.
- Stuck-leg classification in `poll_group_legs` (the
  node-task tick): answered-but-unconnected legs fail at
  45 s from the answer (`leg-ice-never-connected`);
  offered-but-unanswered and awaited-offer legs at 60 s
  (`leg-no-answer` / `leg-offer-never-arrived` — longer
  than the ring timeout because the neighbour may still
  be ringing when our leg is created). Expiry mirrors
  into the session leg state (`Failed`) and returns a
  UI-refresh flag, so roster, tiles and panel agree.
  Peer-left / tree-repair / call-end retire records so
  they can never expire into false failures; a rebuilt
  leg (repair) starts a fresh episode.
- Wiring in `group_call_app.rs`: book begins at hosting
  / accept (settings facts read once, like 1:1);
  `create_leg` notes the episode and records setup /
  offer-creation / offer-delivery failures with role-
  correct stage; the ICE forwarder counts local
  candidate types + seal/send failures; leg signalling
  notes offer/answer timings, remote candidate types
  (held / applied / dropped), held-flush apply failures
  (`flush_early_ice_to` now returns applied/total),
  answer setup/delivery/apply failures — each returning
  a UI refresh so the panel appears when it happens.
- UI: panel in the call bottom bar under the 1:1 panel —
  "Why a group leg didn't connect" / "কেন গ্রুপ সংযোগটি
  যুক্ত হলো না", "N of M leg(s) failed", each failed leg
  named with its stage, first failure's likely cause +
  next step EN/BN (NAT split by candidate facts, as 1:1),
  and a **Copy diagnostics report** button. Shown only
  when a leg failed; kept after the call ends until the
  next group call replaces it. Accessible label + polite
  live region; 44px copy target.

## Privacy

The panel names failed legs by display name (the roster
on this device already does). The copyable report
anonymises legs as `leg-1`, `leg-2`, … in first-noted
order and contains **no peer id, no name, no call id, no
IP, no candidate string** — candidate types/counts,
stages, timings and settings booleans only. Stored error
text is scrubbed of the leg's peer id and any
IPv4-looking token before it can reach the report; unit
tests assert both. Records are in-memory only, replaced
by the next group call, never persisted.

## Verification

- Pure module standalone `rustc --edition 2024 --test`:
  **9/9 pass** (6 existing 1:1 + expire classification by
  milestone, anonymised/scrubbed report EN+BN, per-call
  reset + rebuilt-leg replacement). rustfmt
  edition-2024 clean on touched Rust files.
- Manager test added: expire mirrors into session
  `LegState::Failed`, panel code/text, report contains
  neither peer name, panel survives `end()`.
- Slint compile with deny-warnings: see slice report.
- Integrated fmt/clippy `-D warnings`/workspace test +
  manual CI is the verdict for the `lib.rs` /
  `group_call_app.rs` wiring (parallel-agent build-lock
  contention, as usual).

## Honest limits

- No `dropped-after-connect` leg stage: the WebRTC
  connected flag only latches on, so a leg that connects
  and later drops is not detectable from here and none
  is invented. Weak-leg health (loss/RTT) already shows
  via the budget line.
- Invite delivery is counted (`invite_reached`) but a
  member who never joins and is not our tree neighbour
  has no leg here — their absence surfaces on their
  parent leg, not as a record of their own.
- Re-offer on join (implemented): a leg offer sent to a
  neighbour who has not accepted yet is dropped on their
  side (no live session), so join/leave repair
  (`reconcile_legs`) now re-offers on an existing leg
  when we are the offering side, the leg is unanswered
  and unconnected, and the outstanding offer cannot land
  — the peer just joined past it, the leg already
  failed, or no offer ever went out. The old local offer
  is rolled back first; delivery clears the failure
  record and restarts the answer clock, failure
  classifies like a first offer. Re-offers are
  rate-spaced (5s, anti join-storm) with no count cap,
  counted as `reoffers=` in the report. A leg merely
  awaiting its answer is never re-offered into (glare).
  Device proof owed: host offers at invite time, member
  accepts seconds later, leg connects without waiting
  for the deadline; failed leg repairs on next join.
- Candidate counts are arrivals, not unique candidates:
  a re-sent candidate counts again.
- Device proof owed: three-phone call with one member
  offline (leg-no-answer panel), answered leg across
  NATs with STUN off (leg-ice-never-connected + NAT
  text), copy-report paste check (no names/IPs), BN
  360px panel layout, panel clearing on the next call.

## Push include

`crates/aether-app/src/call_diagnostics_app.rs`,
`crates/aether-app/src/group_call_app.rs`,
`crates/aether-app/src/lib.rs`,
`crates/aether-app/ui/app.slint`,
`crates/aether-app/ui/strings.slint`,
`docs/audit/group-leg-diagnostics.md`,
`docs/audit/call-failure-diagnostics.md`.
