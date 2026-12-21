# Jami account / trust / device linking — clean-room analysis vs Aether

Source studied: `~/workspace/jami-daemon` (GPLv3). Mechanisms only;
no code copied. Aether implementation is original pure Rust.

## Jami mechanisms (account_manager, contact_list, jami_contact, sync_module)

- Account identity certificate; per-device certificate signed by the
  account; device announce value + revocation list (CRL) published on
  the DHT so any peer learns the current device set / revocations
  with no live session.
- Contact list with trust requests: pending request carries payload +
  expiry; removing/banning a contact records a discard-until time so
  replayed pending requests are dropped; contact copies merge across
  devices (`Contact::merge`, added/removed timestamps).
- `DeviceSync`: contacts, banned set, known-device sync timestamps
  exchanged between own devices; sync module pushes conversation /
  contact state to siblings on connect.
- Archive account manager: password-encrypted account archive
  export/import; auth channel (PIN/token) to add a device.
- Name directory registration/lookup (server-assisted, optional).

## Aether already had (verified in tree)

- Hybrid-signed device list (Ed25519+ML-DSA-65), monotonic seq,
  link code + explicit primary approval, revocation by newer list,
  replay guard keyed by primary, fan-out + reaction aliases,
  extensive own-device sync frames (sent/edit/delete/read/drafts/
  privacy/organization/call history/search/story), contact sync.
- Contact request → accept gate, blocked handling, safety-number
  TOFU + change alerts, registration lock, encrypted backup/export,
  username DHT claim/resolve, first-contact signed identity record +
  sealed deposit on BEP44 chunked slots.

## Gap implemented this round

**DHT-published signed device membership / revocation**
(`crates/aether-messaging/src/device_membership_dht.rs`, slot kind
`Devices` in `first_contact_dht`): before, the signed list travelled
only inside ratchet sessions, so a peer offline during a link/revoke
kept fanning out to a revoked device (and never to a new one) until a
session with the primary synced it. Now the primary publishes a
hybrid-signed membership record (device ids + primary flag + seq +
timestamps only — names/platforms/last-active stripped, unlike Jami's
public device cert) under its fingerprint slots, refreshed 30-min /
on seq change; accepted peers fetch + verify against the exchanged
identity and tombstone absent devices at that seq
(`linked_devices_app::apply_dht_membership`), filtering fan-out and
reaction aliases. Older/equal seq never revokes or resurrects; a newer
session-carried list re-adding a device wins over the tombstone.

Privacy/limits: fingerprint knowers learn device-id set + link/revoke
timing (same property as Jami announce); squatter garbage fails the
inner signature; DHT retention best-effort; nothing with DHT off;
secondary devices never republish (only primary signs).

## Remaining gaps (not fake-claimed)

- Contact merge CRDT across own devices is frame sync, not Jami-style
  timestamped `Contact::merge` with discard-until on remove/ban —
  a removed contact re-synced from a stale sibling can reappear;
  needs removed-at tombstones in contact sync.
- No auth-channel PIN device-add over DHT (link still needs primary
  reachable + code approval; first-contact deposit could carry it).
- Device-sync completeness watermark per sibling (KnownDeviceSync
  equivalent) is partial via pending-sync parking, not a full
  on-connect state-vector exchange.

## Round 2 slice 5 — trust gate app wiring (2026-12-21)

`crates/aether-app/src/trust_gate_app.rs` persists the
`TrustBook` (`trust_book_v1` app_state) and derives one
level per identity from contact-book state + contact-row
blocked/verified + safety-change alert + trust record, so
legacy installs gate correctly with no migration.

- Identity change blocks: an Accepted safety-change alert
  or a `Changed` trust record shuts `peer_may_call` /
  `peer_is_accepted_contact` (inbound message/call/story/
  capabilities), presence eligibility, and outgoing direct
  text (honest error, nothing queued under the old
  assumption) until re-verification. A Rejected presentation
  does not gate (pinned keys unchanged; gating would let an
  impersonator lock a legitimate chat). Verify-confirm now
  also marks the trust book verified.
- Ban/decline discard: decline arms sender-time cutoff +
  1h local cooldown, block arms the ban; incoming contact
  requests pass `admit_trust_request` before the contact
  book/notification (AlreadyAccepted still flows so a lost
  accept is re-sent). Accept/pending/block/unblock/identity
  observation all record into the book; identity observation
  syncs legacy acceptance first so change gates instead of
  re-pinning.
- Accept-is-enough preserved: Tofu permits message/call/
  presence exactly like Verified.

Owed: acknowledge-change UI action (re-verify path exists),
own-device trust-record sync (`merge_record` core ready),
device-list application into the book from linked-device
handler, group-member identity-change gating (1:1 only).

## Round 2 slice 6 (2026-12-21): watermark fanout + per-device announcement

- **Sync watermark fanout wired** (`linked_devices_app`): the
  `SyncWatermarkBook` core is now persisted
  (`linked_sync_watermarks`), every domain self-sync frame
  (contacts / call history / drafts / search / privacy / chat
  organisation / read state / notification profiles / device
  list) bumps its domain and marks a sibling current only when
  the send actually queued to it; state learned from a sibling
  bumps with the sender marked current (forward to a third
  device, never echo back). A 60 s node-tick catch-up resends
  exactly the domains some sibling is behind on — snapshot
  rebuild per domain, behind siblings only, current siblings
  are not woken. Approve/unlink retain/forget watermarks.
  Message-content frames stay unversioned (no snapshot exists;
  the pairwise mailbox is their offline carrier, honestly).
- **Per-device announcement**: `DeviceRecord.fingerprint`
  (serde-default, signing domain v3 binds it; v2/v1 lists
  still verify) carries each device's own identity
  fingerprint, primary-signed. Membership record v2
  (`AEDM02`, v1 parse compat) publishes it. Peers fetching a
  membership then fetch each member device's own signed DHT
  identity record by fingerprint and accept it only if it
  names exactly the member endpoint id — learning the device
  is alive + its prekey bundle with no primary session, and
  seeding identity/address maps for direct fan-out. Empty
  fingerprint (pre-announcement link) = no fetch, never
  guessed. Wire: device-list signing v3 + membership v2;
  old builds verify v2/v1 lists and ignore v2 membership
  (session list path unchanged).
