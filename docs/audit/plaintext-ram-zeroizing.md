# Plaintext message RAM zeroizing audit

Follow-up to `secret-zeroize.md`'s honest limit: message bodies,
drafts and UI strings were ordinary `String`/`Vec`, encrypted at
rest and on the wire but lingering in freed heap and printable
through derived `Debug`.

## Fixed (no API/wire/store format change)

- Store records (`aether-store/src/records.rs`):
  `MessageRecord.body`, `DraftRecord.body`,
  `ScheduledMessageRecord.body`,
  `PendingGroupDeliveryRecord.text`, `PollRecord.question/options`
  — manual `Debug` (byte length only) + `Drop` zeroizes the
  plaintext buffer. Partial-move sites (`drafts::load_draft_text`,
  message multi-select copy) clone instead of moving out of a
  `Drop` type. Reassignment sites zeroize the old body first:
  local edit, scheduled edit, view-once tombstone, forward rename.
- Wire types (`aether-messaging`): `MessageKind` text/caption/
  file-name, `EditFrame.new_body`, `CustomFrame.payload_json`
  (carries linked-device/story/etc JSON), `LinkedDeviceFrame`
  `SyncSent.body` / `SyncEdit.new_body` — same Debug-redact +
  Drop-wipe. `Envelope`/`Message` derived `Debug` now inherit the
  redaction.
- Serialised plaintext buffers: envelope encrypt/decrypt JSON and
  ratchet envelope plaintext are `Zeroizing<Vec<u8>>`;
  `decrypt_for_peer` / `decrypt_bytes_for_peer` /
  `decrypt_group_message` / `decrypt_group_message_any` return
  `Zeroizing<Vec<u8>>` so callers cannot hold a plain decrypted
  buffer by accident.
- Verified already safe: notification body is generic by privacy
  rule (never message content); no log line prints a body
  (grep `{:?}`/format over body/text in app+messaging).

## Honest remaining limits

- Slint UI models (`SharedString`, message list items, composer
  input, chat-list previews, search results) still hold plaintext
  while displayed — inherent to rendering; wiping needs a Slint
  model redesign and the text is on screen anyway. Composer
  draft copies in translate/emoji helpers are transient clones.
- Clipboard copy (multi-select, copy message) hands plaintext to
  the OS clipboard by user action; auto-clear is a separate slice.
- Serde deserialisers and `String::clone` call sites make
  intermediate copies outside our wipe control; each owned record
  wipes on drop, clone count is not minimised by type.
- Java/JNI notification and TalkBack snapshot strings are JVM
  copies, not wipeable from Rust.
- Compile/test not locally proven (parallel-agent build-lock
  contention); touched files rustfmt edition-2024 clean.
  Integrator: integrated fmt/clippy `-D warnings`/workspace test
  + manual CI. New test: plaintext record Debug redaction.
  Push include: store `records.rs`; messaging `types.rs`,
  `envelope.rs`, `linked_devices.rs`, `session.rs`, `edit.rs`,
  `schedule.rs`, `drafts.rs`; app `view_once_app.rs`,
  `message_select_app.rs`, `lib.rs` (forward rename wipe);
  this doc + `secret-zeroize.md` limit update.
