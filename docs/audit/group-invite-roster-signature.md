# Group invite / roster hybrid signature

## Gap found

Per-leg WebRTC signalling was hybrid-signed (MAC + Ed25519
`verify_strict` + ML-DSA-65 + replay window + offer binding), but
the roster-level frames around it were only ratchet-sealed:

- `GroupCallFrame::Invite` — host, group, call kind and the full
  member roster;
- `GroupCallFrame::Signal` — join / leave / decline /
  screen-share.

Ratchet sealing authenticates the pairwise session, but it is not
a detached, identity-bound statement of *this roster for this
call to this recipient*. A recipient could re-seal a captured
invite plaintext to a third peer with the host claim intact, and
nothing bound the roster against rewriting by anyone who obtained
the plaintext. A forged or replayed `Leave`/`Decline` could tear
down a leg or cancel a ringing invite; a forged `Join` could
admit a participant the roster never agreed to.

## Fix

`crates/aether-app/src/group_roster_signature_app.rs`:

- `SignedGroupInvite` / `SignedGroupSignal` are signed **per
  recipient** with the sender identity hybrid key over a
  canonical length-prefixed encoding of every field: domain,
  call id, group id, kind, host/sender id, recipient id, the
  exact ordered roster (invite) or signal discriminant + payload
  (roster signal), issued/expiry millis and a fresh nonce.
- Invite validity 60 s (covers the 45 s ring), roster-signal
  validity 120 s, future-skew allowance 30 s. Implausibly
  long-lived windows are rejected even if signed.
- Roster validation before signing and after verifying: size
  within the mesh cap (video 4 / audio 8), no duplicates, host
  and recipient both present, ids sane. Signing an invalid
  roster refuses; nothing is sent.
- `send_frame` in `group_call_app.rs` signs a fresh
  recipient-bound copy for every invitee/member and refuses to
  sign an invite whose host is not the local peer. The
  `end_group_call` Leave fan-out, which previously sealed
  directly and bypassed `send_frame`, now goes through it.
  There is no unsigned fallback: identity unavailable means the
  frame is not sent.
- `handle_group_call_frame` verifies before anything rings or
  applies, against the peer signing key the session was
  established with (`peer_signing_public`), never a key carried
  in the frame. Signed host/sender must equal the authenticated
  frame sender and signed recipient must equal us.
- Accepted `(sender, nonce)` pairs are remembered in
  `GroupCallManager` until expiry, so a signed frame replayed
  inside its validity window is dropped. The cache prunes on
  every accept, staying bounded by the window.
- Pre-signature invite/signal JSON no longer parses as a
  `GroupCallFrame` variant and is dropped, never rung/applied
  (same wire-break stance as the sealed-sender and padding
  breaks: both peers need the new build).

## Tests added

- `signed_invite_verifies_for_its_recipient_only` — forwarded
  copy, wrong claimed host and stranger key all rejected.
- `invite_roster_tampering_breaks_the_signature` — member
  added/removed/swapped, kind, group and call id rewritten.
- `unsigned_expired_and_over_cap_invites_are_rejected` — empty
  signature, expiry boundary, over-cap and duplicate rosters
  refuse to sign.
- `signed_roster_signal_binds_sender_recipient_and_payload` —
  Leave→Join rewrite, wrong recipient/sender, screen-share
  payload flip, expiry, unsigned.
- `signed_frame_nonce_replay_is_rejected_until_expiry` —
  manager nonce cache semantics.
- Legacy unsigned invite/signal JSON parse rejection in
  `frame_round_trips_and_is_disjoint_from_1to1`.

## Honest limits

- This authenticates the host's roster claim; it cannot make a
  malicious host honest — a host can still invite a roster that
  differs per recipient (equivocation). Detecting that needs
  roster gossip / transparency between members, a separate
  slice.
- Compile/test proof is the integrator's integrated
  fmt/clippy `-D warnings`/workspace test + manual CI run, per
  the owner's build rule; parallel-agent build-lock contention
  has repeatedly prevented local proof in this tree.
- Multi-phone group-call device proof is still owed; nothing
  here claims otherwise.
