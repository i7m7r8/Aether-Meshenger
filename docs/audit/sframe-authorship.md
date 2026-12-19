# SFrame authorship signatures — option audit + implementation

Gap (from `sframe-media.md`): every roster member holds the
call secret and can derive another member's per-sender key,
so a malicious *participant* can seal media claiming to be
someone else and every receiver's AEAD check passes.
Membership authentication is not authorship.

## Options audited

| Option | Per-packet cost | Prevents or detects | Verdict |
|---|---|---|---|
| Per-frame hybrid signature (Ed25519 + ML-DSA-65, the identity scheme) | 64 + 3309 = 3373 B signature | Prevents | Impossible: larger than a media packet / RTP MTU; audio payload is ~100 B per 20 ms at 40 kbps |
| Per-frame Ed25519 signature, pinned author key | 64 B | Prevents | **Implemented** (below) |
| Hash-chain checkpoint, hybrid-signed every N frames via signalling | ~0 in-band | Detects only, after up to N frames were already played | Rejected as the authorship mechanism: forged speech is heard before detection; useful later as a PQ-strength audit trail on top |
| TESLA-style delayed key disclosure (MAC now, key revealed later) | ~16 B MAC + amortised reveal | Prevents, but receivers must buffer until disclosure | Rejected: adds disclosure-interval latency to every call and loss/reorder handling for the reveal stream |
| Per-sender symmetric key distributed to the roster | 16 B MAC | Neither vs members | Useless here: every member who can verify/decrypt holds the key and can forge — exactly today's gap |
| Pairwise MACs (one per receiver, ratchet-derived) | 16 B × receivers | Prevents | Rejected: grows with roster, breaks relay-tree forwarding (forwarder would need every downstream MAC), unlimited groups make it unbounded |
| BLS aggregate signature | 48 B | Prevents | Rejected: pairing verify is far heavier than Ed25519, new dependency/audit surface, still classical-only |

## What landed

- Core `crates/aether-media/src/sframe.rs`: optional
  authorship layer on `SframeContext`.
  - `set_authorship_signer(secret)`: every sealed payload
    carries a trailing 64-byte Ed25519 signature over
    domain tag ‖ call id ‖ claimed source ‖ media kind ‖
    sealed bytes (header + ciphertext + AEAD tag), so a
    signature cannot be spliced across packet/author/
    kind/call. Overhead 94 B/packet signed vs 30 B unsigned.
  - `pin_authorship_key(source, key)`: that author's
    payloads must carry a valid signature
    (`verify_strict`, weak/small-order keys refused at pin
    time). Unsigned or wrongly signed payloads claiming
    the pinned author fail with `AuthorshipFailed` even
    though a member sealed them — verified before AEAD
    and before the replay counter is marked, so a forgery
    cannot burn the genuine counter.
  - `set_authorship_required(true)`: unpinned authors are
    refused with `UnknownAuthor`, never downgraded to
    membership-only. Without it, unpinned authors keep
    today's membership authentication (incremental
    rollout), but a *signed* payload opened without the
    pin still fails AEAD — no silent downgrade.
  - `SframeAuthorshipConfig` (signer secret zeroized on
    drop, pinned keys, require flag) with
    validate-then-apply: one bad pinned key installs
    nothing.
- Pipeline `crates/aether-media/src/pipeline.rs`:
  `arm_sframe_authorship(config)` works before or after
  `arm_sframe` (stored and applied when the context is
  created; epoch rotation keeps it; an invalid config
  refuses arming rather than leaving a membership-only
  context the app believes is checked).
  `PipelineStats::sframe_authorship_verified_packets`
  counts signature-verified payloads. Forwarders still
  copy sealed+signed bytes untouched and never verify —
  only final receivers verify, and only streams they open.
- `ed25519-dalek` (workspace pin) added to `aether-media`.

## Honest limits / remaining wiring

- **App distribution wired.** Each participant generates a
  per-call ephemeral Ed25519 authorship keypair at hosting /
  accept (compromise ≠ identity compromise, secret wiped on
  call end, never persisted) and distributes the public
  half in a `GroupCallFrame::AuthorshipKey` announcement:
  hybrid-signed per recipient over domain ‖ call id ‖
  sender ‖ recipient ‖ key ‖ window ‖ nonce (120 s TTL,
  nonce replay cache shared with invite/signal frames),
  verified against the sender's session identity key, never
  a frame-carried key. Host sends it with invite + media
  key, joiners with the Join fan-out to the whole roster
  (members still ringing pin it against the invite), and it
  is re-announced with every media-key rotation so a missed
  or expired copy recovers. Pins are first-key-wins per
  (call, peer) and roster-only; a conflicting re-pin is
  refused. `arm_relay_tree` arms signer + pinned verifiers
  on the pipeline (distribution precedes leg creation, so
  signing starts after distribution); `require` turns on
  once every non-left roster participant is pinned. Before
  that, pinned authors are signature-checked and unpinned
  ones keep membership authentication. Capability
  `sframe_authorship` advertised. Remaining honest windows:
  a signed packet arriving before its author's announcement
  is dropped (transient, media recovers); a pre-authorship
  peer never announces, so `require` stays off and that
  peer cannot open signed media — same mixed-version class
  as `sframe_media` itself. Multi-phone device proof owed.
- **Status UI wired.** The group-call header carries an
  authorship line (`group-call-authorship`, Rust
  `authorship_status_text` EN+BN, accessible label):
  signing armed, pinned-of-joined count (joined =
  connecting/connected only, mirroring
  `authorship_config` accounting so the UI never claims
  more than the pipeline enforces), the pipeline's
  signature-verified packet counter once non-zero, and —
  while any joined participant is unpinned — an explicit
  "partial … the rest membership-checked only" window
  instead of a verified claim. Unsigned / not-armed is
  named as such; outside a live session (ringing invite
  included) the line is empty.
- Classical strength only: a quantum attacker who is a
  roster member could forge Ed25519 authorship. The
  hybrid-signed hash-chain checkpoint above is the
  PQ-strength complement if that threat is ever in scope;
  confidentiality/membership properties are unchanged.
- Bandwidth: +64 B/packet. Video fragments (~1200 B)
  ≈ +5%; Opus audio (~100 B/20 ms at 40 kbps) ≈ +64% of
  payload, ≈ +26 kbps per stream per tree edge. That is
  the real cost of prevention and the app wiring should
  surface it in the mesh budget, not hide it.
- Verify cost is per opened packet at final receivers
  only; not measured on device yet. Large calls decode
  only subscribed tiles/active speakers, which bounds it,
  but a many-speaker audio call is the case to measure.
- Signing with the long-term identity Ed25519 secret
  instead of a per-call key is possible through the same
  API but not recommended: it puts the identity secret in
  the media pipeline for the call's duration.

## Verification

Core tests in `sframe.rs`: signed round-trip + replay,
member forgery unsigned and signed-with-wrong-key both
rejected without burning the genuine counter, tampered
signature and kind-splice rejected, required-mode
unpinned author refused, signed-without-pin does not
downgrade, config validate-then-apply. Integrated
fmt/clippy/workspace test + manual CI is the verdict
(parallel-agent build-lock contention locally).
