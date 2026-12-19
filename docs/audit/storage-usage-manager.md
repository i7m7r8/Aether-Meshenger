# Storage usage manager (Settings → Data & storage)

There was no storage screen at all: a user whose phone filled
up had no way to see what Aether holds, which chat holds it,
or to reclaim anything short of deleting chats wholesale.

## What shipped

`crates/aether-app/src/storage_usage_app.rs`, wired from
`wire_settings`, refreshed on every Settings open and on
demand ("Measure again"). Scans run on a background thread;
the UI thread only paints.

- **Measured total + device free space.** Recursive walk of
  the data directory, symlinks never followed (a symlink's
  own size counts, its target is not Aether's storage).
  Unreadable entries are counted and the UI says the total
  may be higher — never a silent floor presented as exact.
  Free space via the existing `statvfs` helper; unknown is
  stated as unknown.
- **Category bars**, largest first: messages database,
  received media, sent media copies, stories, voice/video
  notes, cache & temporary, export copies, identity & keys,
  other app data. Bucket = top-level data-dir entry, so the
  categories always sum to the total.
- **Largest chats**: per-conversation message-body bytes +
  recorded media size, sorted descending, unlimited rows.
  Media forwarded into two chats is attributed to both; the
  note in the UI says so, and the category total remains the
  on-disk truth.
- **Cleanup**, each two-tap confirm, each reporting measured
  freed bytes/files, kept and error counts:
  - cache & temporary: `story-cache/`, `media-shared/`, and
    `incoming/*.partial` older than 24 h only (an active
    transfer's spool is never swept);
  - export copies: proof / whiteboard / trail exports;
  - unused media files: under `downloads/`, `media-sent/`,
    `outgoing-media/`, referenced by no media record, at
    least an hour old (finalize writes file-before-record;
    queued deposits record-first — the hour covers both),
    partials excluded. The DHT keeper re-seeds from the
    media record's path, so a referenced file is by
    construction never an orphan;
  - one chat's media: messages stay, files go. A file is
    deleted only inside the data directory and only when
    nothing else references it (another chat, a sticker
    pack, a scheduled send, a second record pointing at the
    same deduplicated file). A sent original outside the
    data directory — the user's gallery file — is never
    touched, and its record is left exactly as it was.
- Identity, keys and the database are measured but never
  offered for deletion here.
- `format_file_size` now reaches GiB/TiB (it stopped at MiB,
  which made storage totals unreadable).

EN + BN throughout (`storage-*` strings; Rust-generated
lines localised in the module). Category bars carry
progress-indicator accessible role/label/value; cleanup
buttons are labelled, 48px targets.

## Verification

Unit tests in the module: category bucketing/sorting,
cache clear keeping a fresh incoming partial while sweeping
a day-old one, orphan selection skipping referenced / fresh
/ partial files, EN+BN labels for every category.
Integrated compile/test and Slint generation are the
integrator's verdict (parallel-agent build-lock contention
is the standing local limit); device proof owed: real
totals against Android's app-storage figure, each cleanup
on a phone with media, BN at 360px, TalkBack over the bars
and armed confirm state.

## Honest limits

- Per-chat media attribution uses the recorded
  `size_bytes`; a file deleted outside the app still counts
  until its record is cleared by the chat-media cleanup
  (which does clear stale pointers it finds).
- Story media inside the encrypted story book is in the
  Stories category total but is not attributed to a chat
  (stories are not chats) and has no per-item delete here;
  expiry already reclaims it.
- The database file does not shrink when rows are deleted
  (redb freelist reuse); the manager reports the file size
  honestly rather than promising reclaimed database space.

## Auto-delete old media (Signal style)

Settings → Data & storage now carries **Auto-delete old
media**: Never (default) / 30 / 90 / 180 days / 1 year,
persisted in encrypted `ExtraSettings.auto_delete_media_days`
(serde-default 0, so old settings parse as never; unknown
values sanitise to never, so a corrupt setting cannot delete
anything). Turning it on or shortening it sweeps immediately
in the background and reports measured freed bytes; after
that the node tick sweeps at most once a day on a worker
thread (last-run stamp in encrypted app-state, written before
the sweep so a crash cannot loop it).

A file is swept only when BOTH its newest referencing message
and the file itself are older than the chosen age — a just
re-downloaded old photo is not instantly re-deleted. Messages
stay; the media record's `local_path` is cleared, exactly
like the manual per-chat cleanup. Never swept: pinned-message,
sticker-pack and scheduled-send media, media no message
references (orphan cleanup owns those), files outside the
data directory (the user's own originals), and a file another
record shares. Honest limit: story media is not covered (its
own expiry reclaims it); device proof owed — enable 30 days
on a phone with old media, confirm files go, messages and
pinned/sticker media stay, BN chips at 360px.
