# Folder / mute / archive linked-device sync

Gap: folders (table, multi-folder membership, rules, pin,
reorder), per-chat mute durations and archiving were
per-device. Organise on the phone and the linked tablet
kept its own folders, rang for chats muted on the phone,
and showed chats archived on the phone.

## What syncs

- New core book `aether_messaging::chat_organization`:
  folder entries (name, pin, sort order, rules, explicit
  include/exclude), mute entries (state incl. timed
  deadline), archive entries — each with an
  `updated_millis` stamp and explicit tombstones (deleted
  folder, `Unmuted`, `archived: false`), so a stale
  snapshot cannot resurrect any of them.
- Conversations are keyed canonically, not by local id:
  `direct:<peer canonical identity>`, `group:<id>`,
  `channel:<id>`, `saved:self`. Entries for conversations
  a device does not have yet stay in the book and apply
  when the row appears (checked on chat-list refresh).
- Wire: `SyncChatOrganization { book_json, updated_millis }`
  ratchet-sealed to own devices only; a peer sending it is
  dropped (it could reorganise/silence/archive our chats).
  Capability `chat_organization_sync` advertised.
- Local changes capture + fan out: folder
  move/add/rename/delete/pin/reorder/rules, mute/unmute
  (Signal presets), archive/unarchive, and the automatic
  unarchive when a message arrives in an archived chat.
  Link approval sends the snapshot, so a new device starts
  organised the same way.
- Receivers validate the exact shape (folder names, rule
  kinds, key format, no duplicates), refuse books stamped
  >24h in the future (wrong-clock LWW poison),
  baseline-capture local state first so local-only entries
  union, merge per entry last-writer-wins, apply to the
  folder table (+ legacy labels), mute book (+ stored
  `muted` bools) and archive flags, and never echo.
- Pre-sync state is baseline (stamp 0, captured at
  startup): different folders/mutes on two devices union;
  same-entry conflicts resolve deterministically (content
  tie-break), and any real change beats baseline.

## Deliberately device-local

Notification profiles (schedule + allowed-chat
exceptions), like notifications themselves; the
keep-chats-archived toggle. Note the interaction: if one
device auto-unarchives on message arrival, that unarchive
syncs, so a sibling with keep-archived on still sees the
chat resurface — archive state is identity-level.

## Honest limits

- Best-effort live fan-out: a device offline for every
  change catches up on the next change or link-approval
  snapshot. No server archive, no DHT mailbox deposit for
  this frame.
- Concurrent edits to the same entry resolve
  last-writer-wins (clock skew within the 24h guard can
  pick the wrong winner); different entries union.
- Rename is delete-old + create-new in the book, so a
  concurrent membership edit to the old name on a sibling
  can keep the old folder alive alongside the new one
  rather than following the rename.
- Device proof owed: phone folders/mute/archive appear on
  tablet (incl. direct chat under a different local id),
  unmute/unarchive/delete propagate and do not resurrect,
  new link starts organised, peer-sent frame dropped,
  BN folder tabs after sync.
