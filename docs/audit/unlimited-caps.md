# Unlimited caps audit — sizes, quotas, retention (2026-12-19)

Owner directive: Jami-like, nothing capped, all unlimited.
Companions: `unlimited-core.md` (people/count caps),
`unlimited-ui.md` (copy), group-call relay tree (participants).
This slice: media/message sizes, contacts, relay +
store-forward quotas, retention bounds, and the streaming
work that makes removing the file cap honest.

## Removed / raised

- **File size (was 100 MiB app cap)**: removed. Incoming
  chunks spill to a partial file in `<data>/incoming/` at
  their chunk offset (`file_transfer_app::DiskReassembler`);
  finalisation stream-hashes (`blake3_hex_reader`) and
  stream-copies into `downloads/`. No RAM buffering, so no
  size cap is needed for safety; concurrent transfer count
  is likewise uncapped (adaptive queue, soft RAM-derived
  budget only tightens stale-transfer pruning).
- **Text size (was 64 KiB)**: removed in app + session
  (parallel slice); the 16 MiB transport frame safety
  bound is the ceiling. Scheduled-message body bound
  removed with it.
- **Voice / video notes (were 10 min / 60 s)**: no duration
  cap; recording runs until the user stops (legacy
  constants are one-year sentinels, not enforced).
- **Story media**: photo 4 MiB → 11 MiB, video 8 MiB →
  11 MiB (what base64 fits inside the 16 MiB frame safety
  bound; larger media travels as a chunked file message).
  Story text 700 → 10,000 chars; total live story media
  storage bound 64 MiB → 512 MiB (24 h lifetime).
- **Contacts**: no count cap existed. Name truncation
  64 → 256 chars, greeting 280 → 4,096 (anti-flood display
  safety, truncation never rejects the contact).
- **Polls**: question 300 → 10,000 chars, option 100 →
  1,000 (options count cap removed in core slice).
- **Notification profile name** 40 → 256 chars; **channel
  title** 128 → 1,024, **description** 1,024 → 16,384.
- **Ephemeral room TTL** ceiling 7 d → 365 d (picker
  presets stay short; issuer's choice is not capped).
- **Store-and-forward custody**: sealed payload
  256 KiB → 1 MiB (any text message can travel by custody;
  padding buckets extended), TTL ceiling 7 d → 30 d, hop
  ceiling 8 → 32. Default volunteer policy raised:
  512 → 4,096 envelopes, 32 MiB → 128 MiB, per-peer
  64 → 256 envelopes / 4 MiB → 16 MiB, tombstones
  4,096 → 65,536.
- **Peer relay policy ceilings** (were hard product caps
  on what a volunteer may offer): rate 4 MiB/s → wire
  maximum 65,535 KiB/s, sessions 64 → 1,024, session
  bytes 2 GiB → wire maximum 65,535 MiB, session duration
  2 h → 7 d, presence table 4,096 → 65,536. Defaults are
  unchanged and conservative (8 sessions, 256 KiB/s,
  128 MiB / 30 min per session): relaying stays opt-in,
  revocable, and bounded by the volunteer's own policy.
- **Retention bounds raised to lifetime scale** (flood
  safety, not feature caps): call history 500 → 100,000
  records, view-once book 2,000 → 100,000 entries.

## Kept, and why (safety / protocol, not feature caps)

- **Transport**: 16 MiB frame, fragment reassembly
  (512 fragments, per-peer/global buffered bytes, TTL),
  inbound connection/stream counts, observed-peer table.
  Bounds RAM against flooding strangers; legitimate
  content chunks/fragments below them.
- **In-flight transfers**: peer binding, first-header
  wins, shape validation, 1 h idle prune (5 min under
  memory pressure), disk spooling. Count and size are
  uncapped; abandoned transfers are reclaimed by idle
  pruning, active ones are never refused.
- **Transfer protocol** (`aether-messaging::transfer`):
  4 GiB `MAX_FILE_BYTES` remains the streaming-download
  metadata bound in that layer (chunk bitmap / resume
  shape); the app chunk path above it is not capped by
  it. Raising it is a resume-bitmap format decision, not
  a product cap.
- **Volunteer quotas** (relay policy, custody policy):
  the carrier's own consent/battery/storage bounds,
  configurable, conservative defaults. Removing them
  would let strangers spend a volunteer's data/storage.
- **Flood/rate guards**: message/incoming flood alerts,
  missed-call window, cover-traffic daily budgets
  (user-chosen level), prekey bundle size (100 one-time
  prekeys per bundle — key-material flood bound),
  mesh-sync per-frame batch sizes (next frame carries
  more), delivery-planner / capability / route-hop
  tracked-peer tables (eviction caches).
- **Protocol/format bounds**: DHT user-data 245 B,
  rendezvous record 1,000 B, relay datagram 64 KiB
  (fragment above it), SDP/ICE/peer-id sizes, username
  format, PIN format, update APK/manifest size bounds
  (integrity), clock-skew windows, VPN rekey datagram
  count, audio/video quality ladders (device/user
  settings, adapt down under mesh fan-out).
- **Rendering bounds**: member/chat paging, gallery
  tiles, tile decode selection — display adaptation;
  underlying data is not truncated, and group-call
  quality adapts via mesh budget / relay tree instead
  of refusing participants.

## Honest mesh physics

"No fixed limit" is not infinite capacity. Group/channel
fan-out is one P2P send per member per message/rekey;
group calls forward per tree edge and encode quality
steps down as fan-out grows; a huge file takes
proportionally long and needs the storage on both ends.
The app adapts (batching, paging, quality ladder, disk
streaming) instead of refusing people or content at an
artificial number.
