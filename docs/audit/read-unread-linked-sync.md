# Read / unread linked-device sync

Audit of the old `SyncRead` frame found three gaps:

1. It named the conversation by its **local UUID**.
   Direct-chat UUIDs are minted per device, so reading a
   1:1 chat on the phone usually cleared nothing on the
   tablet (group/channel ids are shared, so those worked).
2. The receiver **ignored `read_up_to_millis`** and
   cleared the whole badge, including messages that
   arrived after the sibling read.
3. There was **no mark-as-unread** at all, and a newly
   linked device inherited no badge state.

## What shipped

- Core `aether_messaging::read_state`: per-conversation
  entries keyed canonically (`direct:<peer-identity>`,
  `group:<id>`, `channel:<id>`, `saved:self` — the same
  keys as chat organisation), each with a read watermark
  (newest read message id + send time), a manual-unread
  flag, and an updated stamp. Merge is per-entry
  last-writer-wins with a deterministic same-millisecond
  tie-break; exact-shape validation refuses a malformed
  book whole.
- Wire `SyncReadState` (ratchet-sealed, own signed-list
  devices only on receipt, capability `read_state_sync`).
  The legacy `SyncRead` frame is still accepted from
  older builds, but now honours its read-up-to time.
- App `read_state_app`: book persisted in the encrypted
  store. A real read (open / mark-as-read / notification
  action) records the exact watermark of the newest
  incoming message present and fans the book out;
  receivers recompute the badge from their own rows
  after the watermark, cancel the notification when it
  reaches zero, never echo, and never re-send read
  receipts. Entries for conversations not yet on the
  device stay in the book.
- Mark-as-read / mark-as-unread rows in the chat sheet
  (EN+BN). Mark-as-unread floors the badge at one on
  every own device, posts no notification, and is never
  signalled to the peer.
- Link approval sends a baseline snapshot reconstructed
  from local badges (stamp 0), so a new device inherits
  read and unread state and pre-sync state unions
  instead of clobbering. Entries stamped more than 24h
  into the future are refused per entry.

## Honest limits

- Best-effort live fan-out plus link-approval snapshot;
  no server archive and no DHT mailbox deposit for this
  frame. A device offline for every change catches up
  on the next change or link.
- The badge is recomputed from local rows, so a message
  deleted on one device but present on another can make
  counts differ until the delete syncs.
- A delayed message sent before the watermark but
  delivered after the read counts as read on siblings
  (its send time/id precede the watermark); the reading
  device itself still badges it on arrival.
- Device proof owed: phone reads 1:1 → tablet badge and
  notification clear; message arriving after the read
  stays unread; mark-as-unread on phone → tablet badge
  1 with no notification; fresh link inherits badges;
  peer-sent frame dropped; BN sheet row at 360px.
