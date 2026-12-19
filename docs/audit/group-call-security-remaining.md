# Group-call security — remaining audit (2026-12-19)

Scope: signed invite/roster signals, roster gossip, leg
signalling, SFrame media + authorship, relay-tree forwarding.
No solo push; integrator runs integrated fmt/clippy/test + CI.

## Holes found and fixed in this slice

1. **Authorship pin before signature verification.**
   `verify_frame_from` had two `AuthorshipKey` match arms; the
   first pinned the key immediately, making the hybrid-signature
   arm unreachable. Any sealed-sender peer could first-win a
   weak/conflicting authorship key for themselves and poison the
   authorship config. The pre-verification arm is removed; keys
   pin only after hybrid signature + recipient binding + expiry +
   nonce replay checks. The handler also lacked an
   `AuthorshipKey` arm (non-exhaustive match).
2. **Weak authorship keys pinned.** `pin_authorship_key` accepted
   any 32 bytes; one weak key would fail the whole pipeline
   config at arm time and silently leave the call
   membership-only. Weak/invalid Ed25519 keys are now refused at
   pin time.
3. **Membership-only window held open by non-joiners.**
   `require` waited for every non-left roster peer, including
   invitees who never join. It now turns on once every
   connecting/connected participant is pinned; a late joiner's
   media is refused until their announcement pins. Verifiers in
   the config are filtered to current non-left roster peers, and
   `SframeAuthorshipConfig::apply` replaces (never accumulates)
   signer/verifiers, pruning replay state for unpinned sources
   when `require` is on.
4. **Waiting-invite media key overwrote the live call's secret.**
   One `media_key` slot served live + pending + waiting calls, so
   a waiting invite's host could replace the live SFrame secret.
   Secrets are now keyed by call id; only the live session's key
   arms the pipeline or is distributed, and each call's secret is
   dropped with its invite/session.
5. **Stranger/decliner Join admitted + rekeyed.**
   `GroupCallSession::apply_signal(Join)` called `admit`, so any
   authenticated peer who learned the call id — or a decliner —
   could join, trigger host epoch rotation, and be sent the new
   secret. Join is now only a roster transition
   (Invited/Failed → Connecting, duplicate = no-op); unknown,
   local, ended and Left senders are refused. Rejoin after
   leave/decline needs a fresh invite (host re-admit).
6. **Unauthenticated packets forwarded before verification.**
   Both media loops forwarded relay packets, then opened them:
   garbage/forged/replayed packets were amplified around the
   tree for every receiver to drop. Loops now open (SFrame +
   authorship + replay) first and forward only on success.
7. **Invented source ids allocated state.**
   The pipeline accepted any source tag, creating decoder /
   assembler / tile / replay / sequence state per invented id.
   The app now supplies the signed-roster peer set
   (`set_relay_roster`); non-roster sources are refused in
   `open_remote_codec` and `forward_relay_packet`, and sequence
   counters prune with the roster.

## Verified already in place

- Invite/roster-signal/authorship frames: recipient-bound hybrid
  signatures, expiry, nonce replay cache; unsigned legacy frames
  do not parse.
- Roster gossip equivocation detection, proof export/import,
  replay + flood bounds (`roster-gossip.md`).
- Leg signalling: hybrid-signed envelopes, neighbour-only legs,
  roster participant check.
- MediaKey: host-only, epoch-monotonic, same-epoch secret must
  match, rotation on join/leave/decline to non-left roster.
- SFrame: per-sender keys, AAD binds call/source/kind, replay
  window marked only after AEAD, authorship signature verified
  before replay marking.

## Honest remaining limits

- Pre-key window: until the host secret arrives, media is
  tagged-only inside per-leg DTLS-SRTP. A host who never sends a
  secret keeps the call there; there is no UI claim otherwise.
- Authorship is classical Ed25519 only (see
  `sframe-authorship.md`); a quantum-capable roster member could
  forge authorship. Confidentiality/membership are unchanged.
- Verify-before-forward costs an AEAD + authorship verify at
  every relay hop, not only final receivers. Correctness first;
  measure on device in large calls.
- Host is trusted for roster + media secret distribution (split
  rosters are detected by gossip, not prevented; a host can
  always read its own call).
- Sizes/timing remain visible to relays; cover traffic is the
  padding layer.
- Multi-phone device proof still owed: authorship pinning,
  rotation, stranger-join refusal, relay forwarding.

## Tests

- `signals_enforce_membership`: stranger join refused, roster
  join transitions, duplicate join no-op, post-leave join
  refused.
- `authorship_keys_pin_first_wins_and_require_for_joined_peers`:
  weak key refused, require on before non-joiners pin.
- `waiting_invite_media_key_never_overwrites_live_call_key`.
- Integrated compile/test is the integrator's verdict
  (parallel-agent build-lock contention locally).
