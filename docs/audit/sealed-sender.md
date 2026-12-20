# Sealed sender / metadata protection audit

Date: 2026-12-19. Scope: what a relay, store-and-forward carrier, or
network observer can learn about sender, recipient, conversation.

## Already sealed (verified)

- 1:1 envelopes: JSON inside Double Ratchet (`encrypt_envelope_for_peer`);
  sender/conversation only in ciphertext.
- Store-and-forward custody: sender identity + signature inside KEM-sealed
  body, rotating delivery tag, padded size buckets, hour-quantised expiry.
  Honest limit (documented in module): tag is derived from recipient public
  identity + 24h epoch, so a carrier who knows a candidate recipient can
  confirmation-test; timing/size-bucket/hop metadata remains.
- Peer relay: datagrams AEAD-sealed, random session id. Honest limit:
  relay learns both endpoint ids (must, to route), sizes, timing.
- Presence/contact/typing/seen/stories/channels: ratchet custom frames.
- DHT rendezvous/prekey: rotating infohash, advertisement carries no
  fingerprint/key material. Announcing still exposes IP:port to storing
  nodes (documented).

## Leaks found and fixed in this slice

1. `envelope.rs` v1 plaintext header: conversation id + sender fingerprint
   in clear on every `encrypt_envelope` output (API-level trap; prod path
   used ratchet JSON). Now v2 `AESE02` + AEAD only; legacy header rejected.
2. Group message frame: `group_id` + `sender` plaintext JSON. Now v2 frame
   carries only epoch + ciphertext; sender+text inside group-key encryption,
   group identified by AEAD trial (`decrypt_group_message_any`), sealed
   sender checked against transport peer (no member spoofing).
3. Group key frame: group id, sender, title, full member list, admins,
   owner plaintext. Now metadata group-key-sealed; key ratchet-sealed with
   group-id-free AAD; sender validated before install.
4. Media header/chunks: file name, conversation id, blake3 hash, size and
   the media bytes themselves plaintext JSON over QUIC only. Now every
   header/chunk ratchet-sealed (`AESS01`); no session = no send, never
   plaintext fallback; plaintext media frames rejected on receipt.
5. Call signalling: SDP/ICE (IP addresses) plaintext, unauthenticated.
   Now ratchet-sealed; plaintext signalling rejected.
6. Group call frames: roster, host, group id, SDP plaintext. Now
   ratchet-sealed per peer; plaintext rejected.

## Remaining honest limits

- Direct P2P: transport peer endpoint id + IP are inherently visible to
  the peer and to network observers (QUIC). Sealed sender hides sender
  from relays/carriers/observers of frame contents, not from the
  recipient or from traffic analysis (timing/size correlation).
- Relay still learns the endpoint-id pair it forwards for.
- Identity exchange frame is plaintext public keys + endpoint id by
  design (pre-session bootstrap; public data, but linkable).
- mDNS LAN advertisement carries identity fingerprint (LAN-only,
  user-visible discovery; documented in app).
- Push wake: endpoint segment in DHT record (documented in relay module).
- No padding on ratchet/media frames: exact sizes visible to observer.
  Store-forward custody pads; direct/relay paths do not yet.

## Update 2026-12-20: sealed-sender metadata + PQ audit

Verified sealed (sender/conversation/metadata inside AEAD, relay and
network observer see ciphertext + size bucket + timing only):

- 1:1 envelopes, receipts, typing, reactions, edits, presence,
  capabilities, call SDP/ICE, group-call frames: Double Ratchet
  (encrypted direction-separated headers, bucket padding
  256B..16KiB granularity, AEAD AAD-bound to encrypted header).
- Group messages/key distribution: sender, group id, title, member
  list inside group-key / ratchet encryption; outer frame carries
  only epoch + ciphertext (epoch and frame-kind string are the
  only plaintext metadata; they identify no group or sender).
- Media header/chunks, stories, DHT mailbox (1:1/story/media/
  group/channel/SOS/leave/key-rotation): sealed under keys derived
  from the PQ handshake hash; manifest padded fixed-size so ack
  tombstone is length-indistinguishable. Storing DHT nodes see
  ciphertext sizes, publish/lookup timing/IPs, BEP44 seq.
- PQ at establishment: hybrid ML-KEM-768 + X25519 KEM, PQXDH
  signed/one-time prekeys (AEPI02 hybrid-signed trailer, unsigned
  AEPI01 refused), hybrid ML-DSA-65 + Ed25519 signatures
  (verify_strict), Noise-IK-pattern handshake bound to identity.

Gap found and fixed in this slice:

- **PQ post-compromise security never refreshed in production.**
  The ratchet DH rotation is X25519-only (classical PCS), and
  `rekey_via_handshake` (fresh ML-KEM) had no production caller —
  a long-lived process kept classical-only PCS forever. Now
  `MessagingSession::pq_rekey_due` (1000 sent frames or 7 days
  since the PQ handshake, 1h attempt cooldown, deterministic
  initiator = lexicographically-first peer id so rekeys cannot
  glare) is checked in `establish_peer_session`; the old ratchet
  stays installed until the peer answers, so sending never
  blocks. This is the SPQR periodic-PQ-ratchet step at handshake
  granularity, not per-message KEM ratcheting (Signal SPQR
  proper remains future work; per-message ML-KEM ciphertexts
  would add ~1.1KiB/message).

Remaining honest limits:

- Transport metadata is classical: iroh QUIC/TLS (X25519) and
  Ed25519 endpoint ids expose endpoint-id pair + IPs to relays
  and observers; no PQ TLS in iroh yet. Frame contents stay
  PQ-sealed even if transport is broken later.
- Identity-exchange frame (public keys + endpoint id) travels
  plaintext inside QUIC: recipient-linkable by design
  (pre-session bootstrap), invisible to relays/observers.
- mDNS LAN advertisement carries endpoint id + identity
  fingerprint in clear TXT (LAN-only, enables pre-add safety
  number; a LAN observer can track presence).
- Group-call authorship uses per-call ephemeral Ed25519 inside
  ratchet-sealed frames (classical, ephemeral; SFrame keys are
  hybrid-signed at distribution).
- Timing/size-bucket correlation and DHT publish/lookup timing
  remain, as documented above. Cover traffic is opt-in.
