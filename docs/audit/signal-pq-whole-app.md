# Signal + post-quantum encryption, whole app (2026-12-21)

Scope: PQXDH, Triple Ratchet, sealed sender, safety number, and
session coverage for messages, calls, groups, channels, stories,
files. DHT/UI files untouched; parallel PQ/at-rest slices own
their areas.

## Verified coverage

- **Identity**: hybrid ML-KEM-768 + X25519 KEM and ML-DSA-65 +
  Ed25519 signatures, both halves required (AND-combiner).
  Fingerprint binds both public keys; safety number is symmetric,
  domain-separated, 60 digits, and a changed number alerts and
  resets verified state.
- **PQXDH**: signed prekey (weekly rotation, grace retention) +
  one-time prekeys, bundle hybrid-signed and verified offline,
  allocation per requester, one-time secret consumed only after
  the initiator authenticates, unsigned `AEPI01` trailer refused,
  `AEPI02` trailer hybrid-signed so it cannot be swapped onto a
  captured initiation. Sessions without a one-time prekey are
  flagged (`peer_used_one_time_prekey`), never silent. Legacy
  no-bundle handshake still encapsulates ML-KEM-768 to the
  long-term key (PQ, but weaker forward secrecy) — flagged, and
  a fresh PQ handshake is forced periodically / on restart.
- **Triple Ratchet**: DH ratchet + symmetric ratchet + sparse
  ML-KEM-768 step on rotation, encrypted direction-separated
  headers, skipped-key bound, replay/reflection rejection,
  trial-copy verify-before-mutate, contributory-DH checks,
  zeroized keys. Classical-only rotations (peer never announced
  an ML-KEM key) are visible via `pq_ratchet_steps`, not silent.
- **Sealed sender**: `AESE02` envelope — sender and conversation
  id only inside the ciphertext; receiver checks the inner sender
  against the authenticated session peer. Group frames carry only
  epoch + ciphertext; sender inside, checked against transport
  peer + membership + channel-admin gates.
- **Messages/reactions/edit/delete/polls/pins/typing/whiteboard**:
  pairwise ratchet envelope per recipient device, groups included.
- **Stories/files/media (live)**: per-contact/per-device ratchet
  frames, sealed header (name/hash/caption inside), no plaintext
  fallback — no session, no send.
- **Calls**: signalling ratchet-sealed + hybrid-signed, SDP DTLS
  fingerprint bound to the signed offer, non-DTLS-SRTP SDP
  rejected; group-call media SFrame-sealed with authorship layer,
  secret distributed ratchet-sealed.
- **Groups/channels**: shared epoch key distributed per member
  over the 1:1 ratchet, rotation on membership change,
  epoch-downgrade refusal. Honest limit (UI copy matches): no
  sender keys/MLS, so no intra-epoch forward secrecy and no
  transferable sender proof; live spoofing is blocked by the
  transport-peer check.
- **Offline DHT mailbox** (stories/files/group media/envelopes):
  AEAD-sealed from DHT observers, but keyed from the pairwise
  handshake hash, not the ratchet — no per-message forward
  secrecy for deposits. Structural cure (stable pairwise
  identity-derived secret / signed prekey record) is tracked
  separately; not claimed as ratchet-grade.

## Fixed in this slice

- Group/channel ciphertext AAD now binds domain + group id +
  epoch (`aether group message v2`, `session.rs`
  `group_message_aad`); previously AAD was the group UUID only
  and the epoch was an unauthenticated plaintext label.
  **Wire break: old builds cannot read v2 group ciphertext —
  both phones must update.** Unit test
  `group_message_aad_binds_epoch_and_group`.

## Remaining honest gaps (not fake-fixed)

1. Groups/channels: sender keys or MLS for intra-epoch FS/PCS
   and signed post attribution (channel history trusts the
   serving admin's attribution today).
2. Periodic/message-count group-key rotation (today: membership
   change only).
3. DHT mailbox ratchet-grade sealing (see above).
4. Simultaneous DH rotation divergence and cross-rotation
   out-of-order limits documented in `ratchet.rs`.
5. Public-open channels: link holders get key + history;
   encrypted against non-link-holders only, never private E2EE.
6. At-rest media files are plaintext on disk (sandbox-reliant);
   store records are encrypted. Owned by at-rest slice.

## Deep-audit addendum (same round)

P0 vs Signal production equivalence: PQXDH is online-only
(interactive handshake, no offline first message); ratchet state
in-memory only with no archived sessions (restart orphans
in-flight mail); crossing DH rotations diverge; PQ material loss
past the 8-header repeat window diverges roots; downgrade to
legacy/signed-only is not surfaced in UI (`peer_used_one_time_prekey`
/ `pq_ratchet_steps` have no UI caller). 1:1 call media is
classical DTLS-SRTP — direct-call SFrame exists but is unwired
and its send path would skip sealing; group SFrame has a pre-key
DTLS-only window and unsigned `MediaKey`. Wake pings are
unauthenticated hints (GMS payload classical P-256). These are
recorded as the priority queue, not claimed fixed.
