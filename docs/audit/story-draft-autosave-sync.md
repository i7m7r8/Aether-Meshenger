# Story draft autosave + linked-device sync

The half-written story follows the user between own
devices: type a story (or media caption) on the phone,
open the composer on the tablet, the text and background
colour are already there; post or discard it on either
device and it clears everywhere. Before this, the story
composer text lived only in the Slint property — closing
the composer or the app lost it, and a sibling device
showed an empty composer (the honest limit recorded in
`draft-linked-sync.md`).

Media drafts stage instead of posting instantly:
picking a photo/video copies it into app data, shows a
preview over the caption editor, and waits for Post.
The descriptor + a small metadata-free preview sync to
own devices (`story_media_draft_preview` capability), so
a sibling shows the same caption-over-media draft and
says honestly that the original is on the other device;
only the device holding the bytes can post it.

## Behaviour

- Autosave while typing and on colour pick, debounced
  500 ms like the chat composer, plus a flush when the
  composer closes so the last keystrokes inside the
  debounce window still land. Unchanged saves are no-ops.
- The draft persists in the encrypted store (`app_state`
  key `story_draft`, alongside the story book) — unsent
  text never sits in a plaintext side file. Opening the
  composer (add-story tile or my-story tile with no live
  story) restores text + colour; a "Draft saved · syncs
  to your devices" indicator and a Discard draft button
  show while a non-empty draft is saved (EN+BN).
- Every autosave, clear (text post, media post, discard)
  fans out to own linked devices as a ratchet-sealed
  `SyncStoryDraft` frame. No echo: applying a synced
  draft never sends one back. If the composer is open
  here, the synced text/colour replaces it live —
  including clearing after a post on the sibling.
- Merge is last-writer-wins by `updated_millis`
  (`StoryDraft::synced_wins` in `aether-messaging`
  drafts). A clear leaves an empty tombstone row carrying
  its timestamp, so an older copy arriving late cannot
  resurrect a story already posted. Same-millisecond
  concurrent edits resolve deterministically (clear beats
  text, then the greater body, then the greater colour).
  Local edits stamp strictly newer than the row they
  replace, so actively typing here wins under clock skew.
  A zero timestamp never wins.
- Link approval resends the stored draft including its
  clear tombstone, so a newly linked device starts with
  the same half-written and cleared state.
- Media flow: picking a photo/video stages it in the
  draft (streaming copy into `story-draft-media.<ext>`,
  size unlimited; undecodable photo refused before
  staging) and the composer stays open with a 320px
  preview, kind/size/dimensions label, caption overlay
  and caption editor. Nothing posts until Post, which
  sends the staged file with the caption through the
  existing media-story path (metadata strip, chunked
  fan-out, DHT deposit) and then clears the draft and
  deletes the staged file everywhere. Picker cancel
  changes nothing; a failed post keeps the staged draft.
- Replace picks a new medium over the old (old file
  deleted); Remove unstages the medium and keeps the
  caption as a text draft; Discard clears caption +
  media and deletes the staged file. Editing or deleting
  the caption never unstages the medium; a media-only
  draft (empty caption) is a real draft, not a clear.
- The preview is a 256px JPEG re-encoded from decoded
  pixels (photo, or video first frame on Android;
  desktop video has no container decoder and shows an
  honest "No preview available" placeholder). Re-encoding
  means no EXIF/GPS/container metadata can ride the sync
  frame. The synced file name goes through the same
  outgoing privacy rename as a posted story.
- A sibling receiving the draft sees preview + caption
  and an "original is on your other device" note; Post
  there refuses with that explanation instead of posting
  nothing. It can still edit the caption (the descriptor
  rides back unchanged, the picking device keeps its
  file), remove the medium, or discard — each syncs, and
  a winning draft that no longer names the locally staged
  medium deletes the local staged file so it can never
  post under a newer caption. Postable-ness is proven by
  the staged file existing at the descriptor's exact
  size, never by the preview alone.
- Merge ties stay deterministic with media: clear beats
  draft, then greater body, colour, staged-over-none,
  greater descriptor; identical re-delivery no-ops even
  if preview bytes differ. A malformed descriptor
  (kind/MIME mismatch, path name, zero size, preview
  past the 512 KiB b64 anti-DoS bound) is dropped on
  receipt while the caption still applies.

## Security

- Draft text is unsent plaintext, as sensitive as message
  text: it rides the per-device ratchet like every sync
  frame, is only trusted from an own device in the signed
  list (a peer frame is dropped — nobody can plant text
  in, or erase text from, our story composer), and the
  frame/`StoryDraft` `Debug` shows byte length only with
  the body zeroized on drop. Capability
  `story_draft_sync` advertised (baseline updated).
- At rest the draft and its tombstone stay in the
  encrypted store.

## Honest limits

- Sync is best-effort live fan-out like the other
  self-sync frames: a device offline for every edit
  catches up at the next edit or link approval; there is
  no server archive and no DHT mailbox deposit for story
  drafts yet.
- Last-writer-wins means truly simultaneous typing in the
  story composer on two devices keeps the newer text
  whole — drafts do not merge character-wise. A synced
  copy landing while the composer is open here replaces
  the visible text (same rule as the chat composer).
- The staged media bytes do not sync — only descriptor
  + preview. Posting a media draft therefore happens on
  the device that picked it (or after removing and
  re-picking elsewhere); there is no server/DHT copy of
  an unposted draft medium. The staged file sits in app
  data like posted story-media spool files (not in the
  encrypted store); the descriptor/caption/preview at
  rest are in the encrypted store.
- One staged medium per draft (one story at a time,
  like Signal); no crop/filter editing yet. Video trim
  is implemented: the descriptor carries duration +
  trim start/end (synced, shape-validated), the composer
  shows a drag timeline with 1-second step buttons and
  reset (EN+BN, TalkBack labels), and Post re-encodes
  only the chosen range through the Android MediaCodec
  transcoder (sync-seek, decode-time frame drop, PCM cut
  at sample granularity, timestamps restart at zero;
  quality plan applies on top, Original still re-encodes
  for the cut). Trim failure — desktop, HDR, unsupported
  audio, codec error, cancel — refuses the post honestly
  instead of posting the whole video. Unknown duration
  (desktop pick) hides the trim editor.
- Device proof owed: type on phone → tablet composer
  shows text + colour; post on tablet → phone composer
  clears; discard on one → cleared on the other; close
  composer mid-typing → reopen restores; restart app →
  draft restored; pick photo → preview + caption, edit
  caption, close/reopen + restart → staged draft
  restored, Post sends with caption; pick video →
  first-frame preview (Android), caption, post; replace
  and remove medium; media-only draft survives; sibling
  shows preview + other-device note and Post refuses
  honestly, sibling caption edit keeps picking device's
  file, sibling discard deletes it; peer-sent
  `SyncStoryDraft` dropped; BN composer + preview +
  saved indicator at 360px; trim a long video by drag
  and by step buttons, restart keeps the range, sibling
  sees the same range, Post sends only the cut with
  audio in sync, reset posts whole, BN trim row 360px.
