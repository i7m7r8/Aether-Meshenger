# Composer draft linked-device sync

Half-typed text follows the user between own devices:
type on the phone, open the tablet, the draft is in the
composer; send (or erase) on either device and it clears
everywhere. Before this, drafts were per-device rows in
the encrypted store — the sibling showed an empty
composer, and text already sent from the phone still sat
unsent on the tablet.

## Behaviour

- Every debounced draft save (500 ms while typing), the
  flush when leaving a chat, and every clear (send,
  schedule) fans out to own linked devices as a
  ratchet-sealed `SyncDraft` frame. No echo: applying a
  synced draft never sends one back.
- Merge is last-writer-wins per conversation by
  `updated_millis`. A clear leaves an empty tombstone row
  carrying its timestamp, so an older copy arriving late
  cannot resurrect sent or erased text. Same-millisecond
  concurrent edits resolve deterministically (clear beats
  text, then the greater body) so devices converge.
- Local edits stamp strictly newer than the row they
  replace, so actively typing on this device wins over a
  sibling's earlier state even under clock skew.
- If the synced chat is open here and the composer is not
  holding a message edit, the composer updates live —
  including clearing after a send on the sibling.
- Link approval resends every draft row including clear
  tombstones (no count cap), so a newly linked device
  starts with the same half-typed and cleared state.
- Conversation mapping: group/channel ids are shared and
  key the draft directly — a draft for a group this
  device has not joined yet is stored and waiting when
  the conversation lands. Saved Messages maps to this
  device's saved row. A direct chat maps by the peer's
  canonical identity, because each device may hold that
  conversation under a different local id; with no local
  row yet, one is created under the sender's id so
  opening the chat finds the draft.

## Security

- Draft text is unsent plaintext, as sensitive as message
  text: it rides the per-device ratchet like every sync
  frame, is only trusted from an own device in the signed
  list (a peer frame is dropped — nobody can plant text
  in, or erase text from, our composer), and the frame's
  `Debug` shows byte length only with the body zeroized
  on drop. Capability `draft_sync` advertised.
- At rest drafts and tombstones stay in the encrypted
  store; nothing is written to a plaintext side file.

## Honest limits

- Sync is best-effort live fan-out like the other
  self-sync frames: a device offline for every edit
  catches up at the next edit or link approval; there is
  no server archive and no DHT mailbox deposit for
  drafts yet.
- Last-writer-wins means truly simultaneous typing in
  the same chat on two devices keeps the newer text
  whole — drafts do not merge character-wise.
- Story drafts sync separately (see
  `story-draft-autosave-sync.md`); the group-creation
  member selection is not a composer draft and does not
  sync.
- Device proof owed: type on phone → tablet composer
  shows it; send on tablet → phone composer clears;
  erase on one → cleared on the other; direct chat held
  under different local ids; saved-messages draft; group
  draft before join; peer-sent `SyncDraft` dropped;
  BN composer at 360px.
