# Emergency SOS mesh broadcast + trusted circle

Innovation slice, 2026-12-19. No solo push; integrator owns
fmt/clippy `-D warnings`/workspace test + manual CI.

## What it is

Signal/Telegram/Jami have no built-in emergency broadcast.
Aether now does, serverless:

- **Trusted circle** (Contacts page): contacts the user
  explicitly chose, no size cap. Managed from the selected
  contact ("Add to trusted circle"), listed in the SOS
  panel, persisted in the encrypted store (`sos_circle`).
- **Send SOS**: kind chips (medical/fire/accident/disaster/
  safety/other) + optional note + one big button. The alert
  is hybrid-signed (Ed25519 `verify_strict` + ML-DSA-65)
  over kind/note/location/expiry; a real GPS fix is attached
  when the platform gives one within 5 s, otherwise the
  status line says no location was attached — never a
  fabricated position, never a 20 s fix delay.
- **Mesh relay**: circle members with relay on (default,
  explicit toggle + note) forward the signed alert to their
  circle with one hop spent (default budget 3 hops).
  Overlapping circles mesh the alert outward with no server.
  A relay cannot rewrite kind/note/location/expiry — the
  signature covers them; only `hops_remaining` is unsigned.
- **Receive**: signature verified; bound to the known
  contact key when the origin is known, labelled unverified
  when not (carried key = continuity, not identity).
  Blocked senders/origins dropped. Dedupe by alert id across
  mesh paths; per-origin flood bound (6 new/hour/book) so a
  prank/compromised peer cannot siren a mesh. Global banner
  on every page (below screen lock) + system notification
  bypassing per-chat mute/notification profiles, never a
  block.
- **Ack**: "I'm responding" sends a signed ack to the origin
  when a direct path exists; origin banner counts
  acknowledgers. No direct path = honest status, chat is
  the fallback.
- **Cancel**: origin-signed "I'm safe", fanned out and
  relayed like the alert; cancel-before-alert tombstones
  stop a slow-path alert resurrecting. Only the origin key
  can cancel.
- Capability id `sos_mesh` advertised for negotiation.

## Honest limits

- Delivery needs a reachable circle member (directly or via
  relaying circles). No network path = nothing leaves the
  phone; the status line reports the exact queued count
  (empty circle / nobody reachable say so).
- Relayed alerts reveal to each relay's circle that the
  alert passed through that relay, and the origin name/note/
  location are readable by everyone it reaches — that is
  what an SOS is for, and the UI note says relaying is
  visible. Do not put secrets in the note.
- A stranger-origin alert is only continuity-verified; the
  banner labels it unverified. A known-contact origin is
  key-bound.
- Ack has no mesh return route yet: direct path only.
- Not a replacement for calling emergency services; UI
  note says so.
- Two/three-phone device proof owed: circle send, relay
  hop to a non-circle phone, ack count, cancel clearing a
  relayed banner, GPS attach, BN labels.

## Ack return route + DHT mailbox (2026-12-19, later slice)

- **Ack mesh return route**: `SosAck` now names its target
  origin (signed) and carries an unsigned hop budget
  (default 16). Each book record remembers the peer the
  alert first arrived from (`received_from`); relays forward
  a new ack back along that parent link (`SosBook::ack_route`),
  dedupe by acknowledger stops loops, and the acknowledger
  tries direct → parent link → mailbox. Retargeting an ack
  breaks its hybrid signature.
- **DHT mailbox SOS** (`aether_messaging::sos_mailbox`):
  alert/cancel copies for circle members not reached live,
  and acks with no live route, are sealed (X25519 static DH
  + ChaCha20-Poly1305 — hybrid KEM ciphertext does not fit a
  1000-byte BEP 44 record; not PQ, no forward secrecy,
  stated in code/UI status), chunked into BEP 44 records
  under publisher-endpoint-key slots salted by
  publisher+recipient, manifest last as commit point.
  Cancel overwrites the alert slot. Recipients poll circle
  slots every 60 s while online (DHT discovery on), so an
  SOS surfaces when the recipient comes online even if the
  sender is offline by then. SOS-only exception to the
  online-only rule per owner directive 2026-12-19 (instant
  send, receiver sees it on coming online, sender may be
  offline; public DHT/FOSS BitTorrent nodes are the store).
  Capability id `sos_mailbox`.
- Honest limits: BEP 44 deposits live on volunteer nodes
  and expire with churn (hours); stored counts are logged,
  never "delivered". Poll only covers trusted-circle
  publishers whose identity is known (seal needs their KEM
  public key). Compile/test not locally proven (parallel
  build-lock contention); manual CI is the verdict.
  Two-phone proof owed: offline recipient + sender goes
  offline → recipient online sees SOS; ack via relay parent
  link; ack via mailbox.
