# Scheduled text DHT mailbox deposit

Date: 2026-12-19. Owner directive (latest, reconciled): no
server and no peer offline custody, but the public DHT
mailbox + expiry re-seed helper are preserved — anything
sends instantly, the receiver sees it on coming online
even if the sender is offline then.

## Gap found

A due scheduled direct text whose peer was offline never
reached the mailbox: `send_scheduled_record` bailed with
"peer is not reachable right now" before any message
record existed, burned the 4 × 30 s online retry window,
then marked the scheduled row failed. Scheduled media
already queued and deposited through the media path, and
an immediate offline text already queued and deposited —
scheduled text was the inconsistent one. A stale address
was worse: every scheduled retry persisted another queued
copy under a new message id.

The queued flush also contradicted the mailbox contract:
a dial failure or timeout tried only the live relay and
never published, so a queued row with a stale address
stranded until the online window marked it failed, even
though `dht_mailbox_app` documents publish on "no
address, dial failure, timeout".

## What changed (`crates/aether-app/src/lib.rs`)

- Due scheduled direct text, peer offline (no address):
  queued as an ordinary queued message record (reply
  reference and send-time disappearing expiry carried),
  deposited immediately via
  `dht_mailbox_app::publish_queued` (sealed envelope,
  chained BEP 44 chunks, keeper re-seeds until tombstone
  ack or expiry), fanned to peer linked devices + own
  devices, and the scheduled row retires into that queued
  record. The chat shows it queued; a later live flush
  may still win, the recipient dedupes by message id,
  and ack/expiry resolves it delivered/failed honestly.
- Stale address (live attempt fails): the record that
  attempt persisted Queued is adopted — never an older
  identical message (`latest_own_queued_since` requires
  queued status inside the attempt window) — and
  deposited the same way, instead of scheduled retries
  persisting duplicate copies. A failure before
  persisting (encryption/session) keeps the scheduled
  retry/fail path.
- No ratchet session yet: handshake/identity exchange
  starts and the message queues, exactly like an
  immediate send; the deposit seals on a later flush once
  the session secret exists.
- Blocked since scheduling: fails honestly; nothing is
  queued or deposited past the block.
- Queued flush dial failure/timeout now also publishes
  to the DHT mailbox after the live relay fallback, for
  every queued kind, matching the documented contract.
- Schedule panel note EN+BN no longer claims "no offline
  delivery": direct-chat offline deposit, best-effort
  expiry, and app-off-at-due-time (goes out on next app
  run — there is still no server to send from) are stated
  plainly.

No wire change and no new capability: the deposit is the
existing `Envelope` mailbox kind every current build
already fetches and ingests through the live gates.

## Honest limits

- DHT retention is best-effort: copies expire unclaimed,
  and the keeper only re-seeds while this app is online
  periodically. Deposit needs DHT discovery on, a
  session secret, and a free manifest slot; otherwise the
  queued row retries live and re-attempts the deposit on
  every flush, and fails honestly after the online
  window if no deposit ever lands — same as an immediate
  offline text.
- Group/channel scheduled text still fans out live with
  per-member pending copies inside the online window;
  there is no group-text mailbox kind yet (group media
  has one). That is a group-text mailbox slice, not a
  scheduled-send one.
- The sender device must run at/after the due time to
  make the deposit; nothing sends from a powered-off
  phone.

## Verification

- New unit tests: offline queue record carries
  reply/expiry and rebuilds for flush/mailbox;
  failed-attempt adoption refuses an older identical sent
  message and adopts its own queued record.
- Two-phone proof owed: schedule a direct text, peer
  offline at the due time → sender shows queued, sender
  goes offline, peer comes online and receives it once;
  stale-address variant; reply + disappearing timer
  survive; blocked-since-scheduling fails with nothing
  deposited; BN schedule note at 360 px.
