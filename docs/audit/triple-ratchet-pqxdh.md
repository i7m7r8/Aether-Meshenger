# Signal Triple Ratchet / PQXDH / ML-KEM audit (2026-12-20)

Owner directive: Signal encryption, most advanced FOSS post-quantum
encryption. Audit of what existed, the gap, and what was implemented.

## Already present (verified in code)

- **PQXDH-style session establishment** (`aether-messaging`
  `prekeys.rs` + `session.rs`): signed hybrid-KEM prekey (14 d
  validity, 7 d rotation, 30 d verifier cap) + one-time hybrid-KEM
  prekeys; initiator encapsulates to both, secrets mixed into the
  ratchet root; signed-only initiation is flagged
  (`peer_used_one_time_prekey`), never silent, and can be refused
  (`require_one_time`). Trailer is hybrid-signed (`AEPI02`);
  unsigned `AEPI01` refused; one-time secret consumed only after
  initiator authentication.
- **Hybrid KEM** (`aether-crypto` `kem.rs`): ML-KEM-768 (FIPS 203,
  RustCrypto `ml-kem` 0.3) + X25519, BLAKE3 derive-key combiner
  bound to public key + ciphertext, contributory-DH checks,
  seed-form secrets (64 B), modulus-checked public keys.
- **Hybrid signatures**: ML-DSA-65 (FIPS 204) + Ed25519, both must
  verify.
- **Double Ratchet**: X25519 DH ratchet + symmetric ratchet,
  direction-separated encrypted headers, bounded skipped-key store
  (65 536), verify-before-mutate trial decrypt, reflection
  rejection, auto-rekey every 100 messages.
- **Noise IK handshake** with fresh ML-KEM encapsulation per
  session, hybrid signatures binding handshake to identity.

## The gap

Post-compromise healing inside a session was **classical-only**:
the DH ratchet rotated X25519 keys, but no fresh post-quantum
secret ever entered the root after establishment. Signal closed
exactly this with the Triple Ratchet (Double Ratchet + Sparse
Post-Quantum Ratchet, ML-KEM Braid). A harvest-now/decrypt-later
quantum adversary plus a later classical state compromise could
heal-break every future chain.

Secondary flaw found: rotating twice before sending stepped the
sender root twice while the peer steps once — permanent session
divergence from a double manual rekey.

## Implemented: sparse PQ ratchet (third ratchet)

In `crates/aether-crypto/src/ratchet.rs`, wire format v3:

- Each side holds a rotating ML-KEM-768 keypair (seed-form secret,
  wiped on drop/eviction; last 8 decapsulation keys retained).
- The encapsulation key is announced inside the encrypted header
  of the first `PQ_MATERIAL_REPEATS` (8) messages of each chain,
  with a monotonic PQ epoch; stale announcements never replace a
  newer key, and announced keys are modulus-validated on receipt.
- Every DH rotation (auto every 100 messages, or manual rekey)
  also encapsulates to the peer's announced key and mixes the
  ML-KEM secret — bound to ciphertext + key id — into the root
  key before deriving the new sending chain. The ciphertext rides
  in the same 8 repeated headers, so loss/reordering of the chain
  head does not lose the PQ step; the receiver decapsulates and
  mixes before deriving its receiving chain.
- A ciphertext naming an unknown/retired key rejects the message
  (trial-copy decrypt leaves live state untouched); a forged
  ciphertext fails the body AEAD the same way.
- Rotation before the peer announces a key is classical-only and
  honestly visible via `Ratchet::pq_ratchet_steps()` /
  `pq_peer_key_known()` — no silent downgrade claim.
- Double-rotate-before-send is now a no-op instead of divergence.
- Headers are variable-length (u32be length prefix, bounded
  parse). **Wire break: both peers must run v3** (same precedent
  as AEPI02). Messaging/app code needed no changes — the ratchet
  API is unchanged apart from two new accessors.

Cost: ~2.3 KiB extra on up to 8 messages per rotation (every 100
messages), zero otherwise. ML-KEM-768 matches Signal's PQXDH/SPQR
parameter set; ML-KEM-1024 was considered and rejected for
consistency with the rest of the stack at level 3.

## Honest limits

- Not Signal wire-compatible, not audited. Epoch-per-rotation
  instead of Signal's chunked Braid: rotation messages are
  visibly larger (rotation timing leaks, content does not), and
  PQ healing granularity is per-rotation, not per-message.
- Causal order across rotations is still required beyond the
  8-message repeat window (pre-existing Double Ratchet limit).
- Group sender-key and call SFrame epochs are not PQ-ratcheted;
  they inherit PQ only from session establishment / key
  distribution over the Triple-Ratcheted 1:1 sessions.
- SOS DHT mailbox seal remains X25519-static (BEP44 size limit),
  documented in `kem.rs::static_dh`; inner alert is hybrid-signed.
- Device proof owed: two phones on v3, message + rekey + call,
  and `pq_ratchet_steps` advancing; old-build peer must fail
  closed (header parse error), not silently fall back.
