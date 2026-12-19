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
