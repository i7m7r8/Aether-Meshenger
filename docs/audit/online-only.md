# Online-only P2P (offline features removed)

Date: 2026-12-19. Owner directive: "offline ফিচার বাদ দাও।
এটা online p2p meshenger".

Removed/disabled:
- Store-and-forward custody deposit/carrier receipt
  (`store_forward.rs`, `mesh_sync.rs` tombstoned, out of build).
- DHT offline mailbox + storage keeper (`dht_mailbox.rs`,
  `dht_storage_check.rs` tombstoned, out of build) — no
  publish-now/fetch-when-online.
- Legacy `aether-store-forward-v1` frames are not parsed;
  legacy app-state custody keys are purged on load;
  `custody_carry` is forced false, toggle row removed.
- Delivery planner routes: LAN / direct / live relay only;
  persisted custody health is priced out and never planned.
- `OfflineQueue` -> `OnlineRetryQueue`: in-memory, 120 s
  expiry; queued records older than the window are marked
  failed on flush (including leftovers from a previous run).
- Pending reactions / group copies / scheduled sends retry
  only inside the same 2-minute online window, then expire /
  fail honestly. No wake-to-fetch offline mail.
- UI EN+BN says online-only everywhere it matters: relay map,
  peer-help note, schedule note, retry chip, message journey.

Kept: presence, direct/LAN delivery, consenting live peer
relay while both peers are online, receipts/typing/seen.

Superseded historical audit docs (custody/mailbox designs)
remain as history only; this file is the current truth.

Honest limit: a message to an offline peer fails after the
short retry. That is the design, not a bug. Two-phone proof
owed: offline message fails and does not arrive later.
