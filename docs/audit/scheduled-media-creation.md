# Scheduled media creation + caption + reply

The media-send-quality audit found the send path ready
(streamed source, per-row claim, send-time quality) but
no way to create a scheduled media row from the app, and
a row's caption/reply reference never reached the sent
message. This slice closes both.

## Creation (schedule panel)

- "Schedule media" button in the schedule panel (EN+BN,
  accessible label). The composer text is the caption —
  it may be empty — and an armed reply quote becomes the
  row's reply reference. The existing delay field and
  presets pick the time (same strict 1 minute–1 year
  panel parse as text; the core horizon stays unlimited).
- The picked file is stream-copied (never read whole
  into RAM, no size cap) into `data_dir/scheduled-media/`
  while the picker temp copy is still alive, hashed by
  streaming, stored as a media record, then the
  scheduled row is created with kind, caption, media id
  and reply reference. Any failure removes the staged
  copy and its media record.
- Channel admin-only and restricted-group posting rules
  are checked at creation (fail while the user is
  looking) and again by the send path at the due time.
- View-once armed for the picked kind is refused
  honestly ("view-once media cannot be scheduled", EN+BN)
  and the toggle stays armed for an immediate send; a
  view-once row sitting on disk until its due time would
  break the consume-on-send semantics.
- Scheduling media while editing an existing row is
  refused; the edit must be saved or abandoned first.
- Cancelling a scheduled media row deletes its staged
  copy and media record (the staged id is minted for the
  row alone; only files under `scheduled-media/` are
  touched). After a successful send the staged file
  stays — the sent media record may point at it.
- Editing a scheduled media row edits its caption
  (including clearing it to empty) and its time; the
  media and reply reference are kept. The scheduled
  list shows `kind: caption` for media rows.

## Caption + reply on the wire

Media caption/reply are now first-class everywhere a
media message can travel, not only scheduled sends:

- Sealed live `FileHeader` carries `caption` (serde
  default, skipped when absent; older builds ignore it)
  and the existing `reply_to`. `FileHeader`'s `Debug`
  redacts the caption to its byte length.
- Sender row body is the caption when present, else the
  existing `<file> (<N> chunks)` line; receiver row body
  is the caption, else the file name. Placeholder and
  finalize paths both apply caption + reply.
- Queued-media resend, linked-device copies, live relay
  payloads and the 1:1 DHT media mailbox header rebuild
  caption + reply from the stored row.
- Group/channel live sends and the group DHT manifest
  carry caption + reply. The manifest is one BEP 44
  record (1000-byte sealed limit): a caption that does
  not fit is omitted from the deposit — logged, never
  truncated, never failing the deposit — and the live
  header / keeper live-retry still carry it.
- Immediate picked media now attaches an armed reply
  quote (it used to be silently dropped) and clears it
  only once the send lands.

Capability ids `media_caption` and `scheduled_media`
advertise both to peers.

## Honest limits

- A caption exactly equal to the file name, or exactly
  matching the `<file> (<N> chunks)` auto line, is
  treated as no caption on resend/deposit rebuilds (the
  displayed text is the same in the file-name case).
- Immediate picked media does not take the composer
  text as a caption; caption entry is the scheduled
  flow. Voice/video notes carry no caption.
- The staged copy duplicates the picked file on disk
  until send/cancel; there is no dedupe against an
  identical earlier schedule.
- Device proof owed: schedule photo/video/file with
  caption + reply in 1:1 and group/channel, empty
  caption, edit/clear caption, cancel cleanup, offline
  DHT deposit/fetch with caption, long group caption,
  view-once refusal, BN panel at 360px, TalkBack.
