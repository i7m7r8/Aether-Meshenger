# Call forking to linked devices (first answer wins)

Date: 2026-12-19. No solo push; coordinator integrates.

## Behaviour

Dialling a 1:1 identity rings every known device of that
identity at once (phone + tablet + desktop, unlimited,
from the signed device list we hold), instead of only the
dialled endpoint. The first device to answer wins; the
caller cancels every other ringing device with a Hangup.

- Each device gets the same SDP offer sealed under its
  own session (hybrid-signed envelope + ratchet frame, as
  before). A device forks in only with a secure session
  and a known address, and never when blocked; an
  unreachable tablet cannot block the phone's ring. The
  dial fails only when the offer reaches no device.
- No wire change: a forked device sees an ordinary 1:1
  offer, so an older build rings and is cancelled exactly
  like a new one. Capability `call_forking` advertised.
- First answer claims the fork atomically
  (`call_fork_app::CallFork::on_answer`); losers get a
  Hangup and their held early ICE is cleared. A late
  answer (cancel and answer crossed on the wire) is told
  to hang up and never reaches the peer connection.
- Caller ICE candidates go to every still-ringing device
  (each holds them as early ICE), and to the winner only
  after an answer; ICE-restart offers follow the same
  routing. A losing device's candidates are dropped,
  never injected into the winner's connection.
- One device declining retires only that leg — the
  others keep ringing (a busy auto-decline on the tablet
  must not kill the phone's ring). The call ends as
  declined/no-answer only when every leg declines.
  After a winner, only the winner's hangup ends the
  call; a loser's racing hangup is ignored and cannot
  finish history.
- Local hangup, ring timeout and accept-waiting tell the
  winner, or every still-ringing device. Screen-share
  signals go to the winner endpoint. History/UI stay
  keyed by the dialled identity.
- Glare: a forked device dialling us simultaneously uses
  the existing deterministic tie-break against the
  identity; yielding answers that device and cancels the
  fork on the other devices, keeping ignores their offer
  (ours already rings all their devices).

## Honest limits

- Group-call invites fork too, with identity-level join
  dedupe — see `group-call-invite-forking.md` (this limit
  is superseded).
- A device linked while we were offline, or one with no
  session/address yet, is not rung until we hold its
  signed list and a route (same limit as fan-out).
- Decline on one device does not silence the others by
  design (above); the user declines on the ringing
  device they are holding, or lets the ring expire.
- Own-device outgoing-call sync (tablet shows "calling
  from phone") is not part of this slice.
- The cancelled device records the ring as missed;
  "answered on another device" history sync is owed
  with own-device call-history sync.

## Verification

Pure state machine standalone: `rustc --edition 2024
--test call_fork_app.rs` — 5/5 pass (first-answer cancel
set, late answer + loser hangup ignored, decline keeps
others ringing, all-declined, single-device, failed leg,
dedupe). `lib.rs` parse-verified only; integrated
compile/test not locally proven (31 parallel cargo
processes, build-lock contention) — integrator fmt at
push, clippy `-D warnings`, workspace test, manual CI.

Device proof owed (3 devices): phone+tablet ring
together, answer on tablet → phone stops, media on
tablet; decline on tablet → phone keeps ringing, answer
there; both answer near-simultaneously → one call, other
device hangs up cleanly; caller hangs up while ringing →
all devices stop; winner hangs up mid-call → call ends;
BN/EN call screen unchanged.

Push include: `crates/aether-app/src/call_fork_app.rs`,
`crates/aether-app/src/lib.rs`,
`crates/aether-messaging/src/capabilities.rs`, this doc,
`docs/audit/linked-device-fanout.md`.
