# 1:1 call security audit

Date: 2026-12-19. Scope: 1:1 call signalling routing
(`handle_call_signaling`, `open_signaling_envelope`), the
hybrid-signed envelope (`auth_signaling`,
`call_signaling_app`), SDP/ICE handling (`webrtc.rs`), and
who may ring. No solo push — coordinator integrates.

## Already sound (verified in code)

- Every offer/answer/ICE/hangup/screen-share travels
  ratchet-sealed and hybrid-signed (Ed25519 `verify_strict`
  + ML-DSA-65, both required), MAC keyed from the session
  handshake hash, direction-separated, replay window,
  120 s expiry, offer/DTLS-fingerprint binding, retired
  call ids cannot ring again. Plaintext signalling is
  rejected. MAC is checked before the ML-DSA verify.
- Blocked peers are dropped before any frame handling.
- Always-relay fails closed (relay transport policy, no
  STUN, host/srflx candidates never signalled).
- Incoming offers are not auto-answered; ring/wait
  episodes are flood-budgeted per peer and globally;
  answering checks mic/camera permission for the media
  kind the offer carries.

## Fixed in this slice

1. **Pending/declined requesters could ring.** Presence
   and stories gate on accepted-contact state, calls did
   not: anyone with a session (a contact request itself
   creates one) could take over the screen, ring, and
   learn the device is online from a busy-decline. Now
   `peer_may_call` (accepted in the contact book, or a
   legacy non-blocked contact row with no book entry —
   the same rule as presence/stories) gates offers in
   `handle_call_signaling`, and `open_signaling_envelope`
   drops a non-accepted offer before ML-DSA verification
   and before it creates per-peer signalling state.
   Renegotiation from the live call peer is exempt so a
   contact-state change mid-call cannot strand media.
   Refusal is silent: no ring, no history, no decline
   frame confirming the device is online.
2. **Cross-peer answer/ICE/screen-share injection.**
   Answer, ICE and screen-share acted on the single
   stored peer connection without checking the sender
   was that call's peer. Another accepted contact with a
   prior call of their own (envelope bound to *that*
   offer) could inject ICE candidates — probes to
   addresses of their choosing — or an answer into a
   live call with someone else. All three are now
   honoured only from the live call peer
   (`is_live_call_peer`); hangup already checked.
3. **ICE candidates could aim probes at loopback /
   metadata / hostnames.** A candidate instructs this
   device to probe an address of the sender's choosing.
   `remote_ice_candidate_allowed` (media crate) now
   refuses loopback (incl. IPv4-mapped), unspecified,
   multicast, broadcast, IPv4 link-local (incl.
   169.254.169.254), documentation/reserved space,
   port 0, unknown candidate types, and hostname/mDNS
   addresses (Aether candidates are IP literals; a
   peer-chosen name would steer probes through DNS).
   Private LAN and IPv6 ULA/link-local stay allowed for
   same-Wi-Fi calls. Enforced at envelope validation
   (trickled and SDP-inline candidates) and again in
   `handle_ice_candidate`, which drops rather than
   errors so the call continues on other candidates.
   Honest cost: two instances on the *same device* lose
   the loopback candidate pair; two phones are unaffected.
4. **SDP downgrade variants.** `validate_sdp` only
   required one valid fingerprint somewhere. Now every
   `a=fingerprint` line must be the same SHA-256
   fingerprint, SDES `a=crypto` is refused, and every
   m-line must be DTLS-SRTP (or DTLS/SCTP) — a plain-RTP
   m-line can no longer hide behind a valid fingerprint.
5. **Signalling book grew without bound.** One entry per
   peer who ever called, never evicted (group legs were
   already bounded). `CallSignalingBook` now evicts the
   oldest *terminated* entry beyond 1024 peers; live
   replay state is never evicted to make room.

## Tests added

- `remote_ice_candidate_address_policy` (media): allowed
  LAN/srflx/relay/ULA/link-local-v6 vs refused loopback,
  mapped loopback, metadata, multicast, broadcast,
  documentation, reserved, hostname, port 0, junk.
  Also verified standalone with `rustc` (pass).
- `sdp_downgrade_and_probe_variants_rejected` (media):
  plain-RTP m-line, differing/weaker second fingerprint,
  SDES crypto, loopback/metadata inline candidates,
  loopback trickled candidate; bundled same-fingerprint
  audio+video with LAN candidate still seals.
- `book_evicts_oldest_terminated_peer_only` (app):
  1024 peers, oldest terminated evicted, live entry kept.

## Honest limits / follow-ups

- Integrated compile/test not locally proven: `cargo
  test -p aether-media` timed out on the shared-target
  build lock under parallel agents (no compiler output).
  Touched media/app-signalling files are rustfmt
  edition-2024 clean. Integrator: integrated fmt/clippy
  `-D warnings`/workspace test + manual CI is the verdict.
- Early ICE from a ringing caller is still dropped (no
  peer connection yet, and now also not the live call
  peer until accept). Pre-existing; buffering pending
  candidates for the ringing peer would improve connect
  rate but must stay peer-bound and bounded.
- Glare (both sides dial each other at once) is fixed
  by a deterministic tie-break: the lexicographically
  smaller peer id's offer wins (same rule as group
  legs). The winning side ignores the simultaneous
  offer in `open_signaling_envelope`, before it can
  replace the outgoing signalling-book state and retire
  the winning call id (which used to make the answer
  arrive as a rejected replay). The losing side answers
  the winning offer immediately — both users already
  chose to call each other — capped at the media kind
  it dialled, so yielding to a video offer after
  dialling audio never opens the camera, and never
  sends a Hangup for its abandoned offer (that would
  seal under the winning call id). Renegotiation glare
  (both ICE-restart at once) uses the same tie-break:
  the loser rolls its restart offer back
  (`rollback_local_offer`) and answers on the live
  connection. `CallSession::answered` /
  `local_offer_pending` distinguish the two cases.
  Two-phone proof owed: simultaneous dial connects
  once, audio/video cap respected, simultaneous ICE
  restart completes.
- Group-call invites were out of scope here; the same
  gate has since landed on that path — see
  `group-invite-contact-gate.md` (roster membership was
  checked and deliberately not accepted as a substitute:
  a group-key frame auto-creates local membership).
- Two-phone proof owed: accepted contact rings/connects
  as before; pending requester does not ring; LAN call
  still connects with the candidate policy; always-relay
  call still connects via TURN.

Push include: `crates/aether-media/src/webrtc.rs`,
`crates/aether-media/src/auth_signaling.rs`,
`crates/aether-media/src/call.rs`,
`crates/aether-media/src/lib.rs`,
`crates/aether-app/src/call_signaling_app.rs`,
`crates/aether-app/src/lib.rs`, this doc.
