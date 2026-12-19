> **SUPERSEDED (2026-12-19, latest owner directive):** the
> public-DHT mailbox + storage-check re-seed helper are
> PRESERVED (instant send, receiver sees on coming online
> even if sender offline, no server). Only peer-custody
> offline delivery stays removed. Do not re-tombstone DHT
> mailbox files from this doc — see
> `docs/audit/dht-mailbox-guard.md` and run
> `tools/check-dht-mailbox-guard.sh` before pushing.

# Online-only P2P (offline features removed)

Date: 2026-12-19. Owner directive: "offline ফিচার বাদ দাও।
এটা online p2p meshenger".

Removed/disabled:
- Store-and-forward custody deposit/carrier receipt
  (`store_forward.rs`, `mesh_sync.rs` tombstoned, out of build).
- DHT offline mailbox + storage keeper/health
  (`dht_mailbox.rs`, `dht_storage_check.rs`,
  `dht_seed_keeper.rs`, app `dht_mailbox_app.rs`,
  `dht_storage_health_app.rs` tombstoned, out of build) and
  story DHT mailbox (`story_dht_mailbox.rs`, app
  `story_dht_app.rs`, `ingest_dht_frame` deleted; stories
  fan out live to online audience only) — no
  publish-now/fetch-when-online, no re-seeding records for
  later fetch, no storage-health surface.
- SOS DHT mailbox (`sos_mailbox.rs` tombstoned, out of
  build; deposit/poll unwired from `sos_app`, `sos_mailbox`
  capability removed): SOS alert/cancel/ack travel the live
  mesh only, like everything else. No SOS exception.
- Prekey offline paths: BEP 44 signed-prekey advertisement
  publish/lookup removed (`prekey_dht` is rendezvous
  announce/lookup for online peers only), `RendezvousPurpose::
  Mailbox` removed, bundle commitment + signed-only public
  posting removed. Bundles move only over the live direct
  connection; DHT rendezvous for online peers stays.
- Legacy `aether-store-forward-v1` frames are not parsed;
  legacy app-state custody keys are purged on load;
  `custody_carry` setting field + toggle row removed
  (old settings JSON keys are ignored on load).
- Delivery planner routes: LAN / direct / live relay only;
  legacy custody rows in persisted planner/hop books parse
  as `Unknown`, are priced out, and are never planned or
  recorded again. The relay map is `relay_map_app`
  (renamed from `mailbox_map_app`).
- Pending group-key queue (`pending_group_keys`) deleted:
  group keys are (re)distributed live when a handshake with
  the member completes; no key is queued for an absent member.
- `OfflineQueue` -> `OnlineRetryQueue`: in-memory, 120 s
  expiry; queued records older than the window are marked
  failed on flush (including leftovers from a previous run).
- Pending reactions / group copies / scheduled sends retry
  only inside the same 2-minute online window, then expire /
  fail honestly. No wake-to-fetch offline mail.
- UI EN+BN says online-only everywhere it matters: relay map,
  peer-help note, schedule note, retry chip, message journey.

Kept: presence, direct/LAN delivery, consenting live peer
relay while both peers are online, receipts/typing/seen,
DHT rendezvous announce/lookup for online peers, direct
prekey-bundle fetch + encapsulation at handshake, contact
flow, calls. Push wake pings remain only as a live-fetch
nudge inside the online window (no mail is stored for a
peer who returns later).

Superseded historical audit docs (custody/mailbox designs)
remain as history only; this file is the current truth.

Honest limit: a message to an offline peer fails after the
short retry. That is the design, not a bug. Two-phone proof
owed: offline message fails and does not arrive later.
