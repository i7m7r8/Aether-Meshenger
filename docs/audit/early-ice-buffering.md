# Early ICE buffering (ringing caller)

## Gap found

The caller spawns its ICE forwarder immediately after sending the offer
(`send_call_offer` → `spawn_ice_forwarder`), so it trickles candidates
while the callee is still ringing. The callee holds the offer in
`pending_call_offer` (or `waiting_call_offer` behind a live call) with
**no peer connection and no call session**, and the ICE arm of
`handle_call_signaling` dropped every candidate that was not from the
live-call peer. Those candidates were lost for good: after accept, only
candidates gathered later ever arrived. On networks where the lost
candidate was the only reachable pair (srflx / relay), the call rang,
was answered, and never connected.

The mirror races existed too:

- Callee candidates overtaking the answer reached the ringing caller
  before its remote description existed; `add_ice_candidate` failed and
  the candidate was dropped.
- Renegotiation (ICE-restart) candidates overtaking the restart offer,
  and group-leg candidates overtaking the leg offer/answer, were
  dropped the same way (`leg_pc` absent or add failed).

## Fix

New `crates/aether-app/src/early_ice_app.rs`: a per-peer buffer
(group legs keyed `group:<call_id>:<peer_id>`) holding authenticated
candidates in arrival order, deduplicated, with anti-DoS bounds
(256 candidates / 256 KiB per peer, 64 peers) and a 120 s TTL
(ring timeout is 45 s). Bounds are far beyond a legitimate trickle;
they exist so a ringing peer cannot grow memory.

Wiring in `crates/aether-app/src/lib.rs`:

- ICE from the **ringing (pending) or waiting caller** is held, not
  dropped. ICE from a peer with no ringing/waiting/live call is still
  dropped — nothing is held or applied for strangers. Candidates only
  reach this point after the hybrid-signed, offer-bound envelope check.
- ICE while **our offer is unanswered** (we are the ringing caller, or
  an ICE restart is in flight: `!answered || local_offer_pending`) is
  held for the answer.
- A candidate the stack cannot take yet on a live call is held instead
  of dropped (covers restart-ufrag reorder).
- Flush points, in arrival order, one bad candidate never blocking the
  rest: `answer_call_offer` (before the answer is sent, so connectivity
  checks start with the full set), `apply_call_answer`, and the
  renegotiation-answer branch. A flush with no peer connection yet
  keeps candidates held rather than destroying them.
- Clear points so candidates never leak into a later call episode:
  peer hangup (waiting/pending/live), decline pending/waiting, ring
  expiry (pending/waiting), superseded pending offer, fresh
  pending/waiting/outgoing episode, answer-send failure, outgoing ring
  timeout, local end-call (except a waiting caller about to be
  promoted), and group-call end (whole `group:<call_id>:` prefix).
  Glare yield and accept-waiting deliberately preserve the buffer —
  the held candidates belong to the offer being answered.

Group legs (`group_call_app.rs`): leg ICE with no leg pc yet, or not
applicable yet, is held under the leg key and flushed after the leg
offer is answered and after the leg answer is applied; cleared on leg
hangup and group end.

## Tests

- `early_ice_app` unit tests (5): arrival-order flush, dedupe + peer
  isolation, TTL expiry, clear / clear-prefix, count/byte/peer bounds.
  Verified standalone with `rustc --edition 2024 --test` (5/5).
- App tests: `ringing_caller_ice_is_buffered_then_flushed_on_accept`
  (held while ringing, stranger held nothing, drained on accept) and
  `declined_ringing_caller_ice_is_cleared`.

## Honest limits

- Integrated compile/test not locally proven (parallel-agent build-lock
  contention on the shared target dir, as with other slices); the
  coordinator's integrated fmt/clippy `-D warnings`/workspace test +
  manual CI is the verdict. Push must include `early_ice_app.rs`,
  `lib.rs`, `group_call_app.rs`, and this doc.
- Two-phone proof owed: call, let it ring several seconds (candidates
  trickle), accept, confirm connect — especially on mobile data /
  CGNAT where srflx/relay candidates matter; and a waiting-call accept
  after ringing behind a live call.
- Candidates are still only as good as their ufrag: a re-offer with a
  fresh ufrag makes held candidates fail individually at flush
  (logged, rest still apply).
