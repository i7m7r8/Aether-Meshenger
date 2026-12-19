# Unlimited audit — remaining caps, grep-verified (2026-12-19)

Owner directive: Jami-like, nothing capped for legitimate use;
only physical bandwidth/memory/CPU adaptation and anti-DoS
safety that does not limit legitimate use may remain, honestly
labelled. Companions: `unlimited-core.md` (people/count),
`unlimited-caps.md` (sizes/quotas), `unlimited-media-history.md`,
`unlimited-ui.md` (copy). This pass re-grepped the whole tree
after those slices and the parallel innovation slices landed.

## Grep method

- `MAX_*` / `*_CAP` / `*_LIMIT` constant definitions, all crates.
- User-visible refusal text: too many / too large / too long /
  exceeds / limit reached / maximum N / up to N.
- `.len() > N`, `.len() > CONSTANT`, `chars().count() > …`.
- `.take(N)`, `.truncate(N)`, `.min(N)`, `clamp(…)` truncations.
- `PAGE|BATCH|WINDOW|BUDGET|QUOTA|RETENTION|HISTORY|CACHE|POOL`
  constants; `TooMany|CapReached|Quota|Oversized` error variants.
- UI strings (`strings.slint`, `app.slint`) for cap claims.

## Fixed in this pass

- **Story file name 128**: sender truncated the name to 128
  chars (`stories_app::post_media_story`) and the receiver
  rejected chunked descriptors with `file_name.len() > 128`
  (`chunked_descriptor_ok`) — a legitimate long-named photo/
  video story was renamed or dropped. Both removed; the name
  rides the encrypted descriptor whole. Only the derived
  on-disk name is sanitised (`safe_story_ext`: short
  alphanumeric extension or fallback), so a peer-chosen huge
  extension cannot make the spool rename fail. Test: 1,000+
  char name validates; 500-char extension falls back.
- **Smart-search default 50 results**:
  `SmartSearchOptions::default().limit` was 50, silently
  hiding matches past the fiftieth for any caller using the
  default. Default is now `usize::MAX` (every match); an
  explicit `limit` remains the caller's paging choice, zero
  still returns none. Test: 500 matches all returned by
  default.

## Remaining genuine caps (not fixed here — colliding slices)

These were being edited by parallel agents during this audit
(minute-level mtimes), so they are flagged for the integrator
instead of edited underneath them:

- ~~**DHT mailbox payload ~112 KiB**~~ FIXED 2026-12-19
  (chained-manifest slice): `MAX_MAILBOX_CHUNKS` /
  `MAX_MAILBOX_PAYLOAD_BYTES` deleted, chunk/segment indexes
  `u32`, chained segment manifests past one 128-chunk
  segment, streaming deposit (`publish_payload_streaming`,
  ≤2 segments resident) and streaming fetch
  (`fetch_payload_to_writer`, segment-verified spool writes).
  Long text of any size deposits for an offline recipient;
  cost is proportionally many BEP44 puts and DHT retention
  is still not guaranteed (see `dht-mailbox.md`). Media
  bytes on the message path still travel as pointers.
- **DHT mailbox concurrency/TTL**: `MANIFEST_SLOTS = 8` in
  flight per contact direction (more queue locally; no
  lifetime cap) and `MAX_MAILBOX_TTL_MILLIS = 30 d`
  recipient-enforced expiry. Same for story DHT mailbox
  `STORY_DHT_SLOTS = 8`. Queueing/TTL are defensible
  adaptation, but they must stay labelled as such in UI copy,
  never as instant delivery for the ninth queued deposit.
- **In-memory whole-file paths** (known, previously flagged):
  backup v3 media base64, update APK download/verify
  (`MAX_APK_BYTES = 512 MiB`, whole APK in RAM), equivocation
  proof file import (`MAX_PROOF_FILE_BYTES = 16 MiB`, whole
  file parsed in RAM — a huge-group roster proof could exceed
  it), photo RGBA decode. Each cap is RAM-safety today;
  removing it honestly needs the streaming version first.

## Kept bounds, verified as safety / format / adaptation

- **Anti-DoS admission**: inbound connections/streams
  (1024/8192, per-peer 64), observed peers 8192, fragment
  reassembly (512 partials, 512 MiB buffered, evict
  least-progressed), frame 64 MiB (legitimate content chunks
  below it), flood alert budgets, incoming-call episode
  limits, SOS new-per-origin/hour, cover-traffic user-chosen
  daily budget. Strangers cannot spend the device; legitimate
  sends chunk/queue instead of being refused by a product
  number.
- **Volunteer consent quotas**: relay policy ceilings at wire
  maxima (rate/session bytes), sessions 4096 state-table
  bound, conservative opt-in defaults. Removing them would
  let strangers spend a volunteer's data/storage.
- **Wire/format maxima**: BEP44 record 1000 B, DHT user-data
  245 B, username 245 (u8 length), PIN formats, SDP 1 MiB /
  ICE 64 KiB / peer-id 1 KiB signalling sanity, clock-skew
  windows, signed-prekey validity 30 d (key-lifetime policy),
  ratchet skipped keys 65,536, replay windows, VPN MTU,
  chunk/segment sizes (file/story/whiteboard/snapshot chunks
  are transport segmentation; counts are unlimited).
- **Eviction caches, not feature caps**: pooled connections
  512 (evicted peer redials), group-leg replay cache 4096,
  roster-gossip tiered tracked calls 64 pinned/256 relevant/256 foreign (per-host + byte quotas, live entries never evicted for admission) / proofs 16 + 8192 equivocation tombstones, retired call
  ids 8, thumbnail caches 48/240, capability/prekey tables
  1,000,000, location-trail 1,000,000 points with decimation
  (share itself never stops), endpoint address sets 64/128
  ranked truncation (BEP44 packet + dead-endpoint timeouts),
  rendezvous peers 1024 anti-poisoning filter.
- **Paging/rendering adaptation**: message page 60, member
  page 50, gallery page 240 tiles, key-distribution batch
  10, typing display 2 names + count, group-call roster
  display 3 names + count, unread badge "99+", short-id
  display truncation, emoji-set id slug 16 chars (name itself
  unlimited), queued-media spool file name 80 chars (original
  name preserved in the media record). Underlying data is
  never truncated; scrolling/paging reaches all of it.
- **Legacy sentinels, not enforced**: voice/video note
  one-year second/frame constants, story inline 11 MiB /
  total 512 MiB constants (chunked path unlimited),
  `TooManyRooms` / `DeviceCapReached` / edit-window variants
  never returned, `usize::MAX` name/text/profile/folder/
  poll/contact/SOS-note limits.
- **User-chosen ceilings**: max video quality, volume boost
  200%, relay/custody volunteer policy, ephemeral-room TTL
  picker presets, disappearing-timer presets. The user's own
  setting, not a product cap.

## Verified clean

No member/subscriber/participant/contact/folder/device/
profile/room/poll-option/emoji/story-count/scheduled-count
cap remains in core or UI copy; group/channel/group-call UI
states dynamic capacity EN+BN. Text, file, voice, video-note
and story-media size/duration have no fixed limit on the
live path (streaming/chunking); the DHT-mailbox deposit path
above is the exception.

## Verification limits

rustfmt edition-2024 clean on touched files
(`smart_search.rs`, `stories_app.rs`). Compile/test not
locally proven: `cargo test -p aether-store --lib
smart_search` sat 180 s on package-cache/build-directory
locks from parallel agents, zero compiler output. Integrator:
integrated fmt/clippy `-D warnings`/workspace test + manual
CI before push; include `smart_search.rs`, `stories_app.rs`
and this doc. No solo push. Device proof owed: >50-result
search, long-named story two-phone, and >112 KiB text to an offline recipient via chained
DHT mailbox deposit (sender offline, recipient returns).
