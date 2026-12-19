# Call signalling hybrid signature wiring

Date: 2026-12-19. Slice: `SignalingVerifier` hybrid wire.

## Before

`aether-media::auth_signaling` (ratchet-bound MAC, replay
window, offer/DTLS binding, optional detached signature)
existed but was not wired in the app. 1:1 signalling travelled
as bare `CallSignaling` JSON inside the ratchet-sealed frame,
and `spawn_ice_forwarder` sent ICE candidates as bare JSON
*outside* the sealed frame — which the receiver rejects as
plaintext, so trickled candidates never arrived.

## Now

- New `crates/aether-app/src/call_signaling_app.rs`:
  `HybridSignalingSigner` / `HybridSignalingVerifier` plug the
  identity hybrid signature (Ed25519 `verify_strict` +
  ML-DSA-65, both halves required, exact 3373-byte length)
  into the media crate's traits.
- Every 1:1 offer / answer / ICE / hangup / screen-share is
  `seal_signed` and verified with
  `verify_signed(.., require_signature = true)` inside the
  existing ratchet-sealed frame. Unsigned, wrong-key,
  tampered, replayed, expired, reflected or offer-unbound
  frames are dropped before `handle_call_signaling`.
- MAC key derives from the session handshake hash (equal on
  both sides, KEM-secret-bound); verifier key is the peer
  signing key the session was established against (new
  `MessagingSession::peer_signing_public`), never a frame key.
- Per-peer `CallSignalingBook`: an offer (outgoing or
  incoming, incl. ICE-restart renegotiation) starts a fresh
  call id; retired call ids (last 8) can never ring again;
  a duplicate offer on the current call id is rejected by
  the existing receiver without resetting replay state.
  State is retained after hangup until the next offer.
- ICE forwarder now seals like every other signalling path.
- Plaintext `AuthenticatedSignaling` on the wire is rejected
  alongside plaintext `CallSignaling`.
- Group-call legs (follow-up slice): `GroupCallFrame::Leg`
  now carries the same hybrid-signed
  `AuthenticatedSignaling` envelope instead of a bare
  `CallSignaling`. `GroupLegSignalingBook` keeps per-(peer,
  group call id) sender/receiver state disjoint from the
  1:1 book, so a leg offer can neither retire nor replay
  as a 1:1 call; the envelope call id is the group call
  id, so a leg frame cannot be spliced into another group
  call, and answer/ICE/hangup/screen-share bind to that
  leg's offer/DTLS fingerprint. Offer, answer and trickled
  ICE all seal through it; a candidate gathered before the
  leg offer is known cannot seal and is dropped, never
  sent bare. Incoming leg signals are additionally
  accepted only from a roster participant who has not
  left. A bare leg frame from a pre-signature build does
  not parse as the `Leg` variant and is dropped.

Wire break (pre-release, intended): old builds' bare
signalling JSON is rejected; both peers need the new build.

## Honest limits

- Group invite / roster signals (`Invite`, join / leave /
  decline / share) are still ratchet-sealed only, without a
  detached hybrid signature; leg WebRTC signalling is
  signed as above.
- Every ICE candidate now carries a 3373-byte hybrid
  signature (hex in JSON) and an ML-DSA sign/verify; that is
  the cost of uniform required signatures.
- Compile/test not locally proven (parallel-agent build
  lock, 240 s, no compiler output); integrated
  fmt/clippy `-D warnings`/workspace test + Android check in
  CI is the verdict. Two-phone call proof still owed.
