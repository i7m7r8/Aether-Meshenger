# QR screenshot warning / share-sheet honesty

Innovation slice, 2026-12-19. No solo push; integrator owns the
integrated fmt/clippy/test + manual CI verdict.

## Gaps found

- The invite QR (Contacts "My QR" and Settings) showed no
  screenshot/copy warning at all, even though a copied QR is a
  working bearer invite: the permanent invite is reusable, and
  a one-time room QR works until expiry or revocation. The
  screenshot-block setting existed but the QR screens never
  said whether it was on.
- Copy invite put the invite on the system clipboard with no
  `EXTRA_IS_SENSITIVE` marking, so Android 13+ showed it in
  the clipboard preview, and no note said clipboard history /
  keyboard / paste target may keep a copy.
- The safety-number QR had no "screenshot is not proof" note;
  an old image can be re-shown.
- Open / Share / Save handed a plaintext copy to another app
  or shared storage immediately on tap, with no warning that
  Aether cannot revoke it and metadata may travel. The share
  status even said "Shared <name>" when only the sheet had
  opened — nothing had been sent.

## What changed

- `ui/strings.slint`: EN+BN `qr-copy-warning-off/on/desktop`,
  `clipboard-honesty-note`, `safety-qr-warning`,
  `external-handoff-{title,share,open,save,continue}`.
- `ui/app.slint`: dynamic warning under the invite QR on both
  Contacts and Settings (wording follows `is-android` +
  `screenshot-block`, so it never claims blocking that is
  off, and always admits another camera can copy); clipboard
  note beside it; safety-QR screenshot-is-not-proof note.
- External-handoff gate: every Open/Share/Save button (chat
  bubble desktop + Android, gallery Files rows) now stages
  `external-handoff-kind`/`-message-id` and opens a
  BottomSheet explaining the plaintext copy, save/forward/
  upload, no revocation, metadata. Only the explicit
  "I understand, continue" button runs the existing callback;
  Cancel, scrim tap, or drag-close discards the staged action.
  View-once media stays blocked in Rust
  (`message_file_for_sharing`) regardless of the sheet.
- `src/android.rs`: clipboard copies are marked
  `ClipDescription.EXTRA_IS_SENSITIVE` on API 33+
  (`CLIP_EXTRA_IS_SENSITIVE`, `clip_is_marked_sensitive`,
  unit-tested constants; JNI signatures verified against the
  android-36 jar with `javap`). Marking failure fails the copy
  instead of silently leaving an unmarked invite. SDK is read
  before attaching, same shape as the haptic helper.
- `src/lib.rs`: share status now reads "Share sheet opened
  for <name> — nothing is sent until you pick an app." with
  the BN prefix/suffix pattern.

## Honest limits

- A warning cannot stop a screenshot or another camera; with
  screenshot blocking off, copying is trivial. The permanent
  invite remains reusable until identity rotation (not
  implemented here) — one-time rooms are the revocable path.
- Sensitive-clip marking only hides the Android 13+ preview.
  Clipboard history, keyboards, and paste targets may still
  retain the text; the UI note says to clear the clipboard.
- The handoff sheet is informed consent, not protection: once
  the user continues, the receiving app/storage has plaintext
  forever. Open/share/export now apply the metadata-strip +
  rename settings first (see `system-viewer-privacy.md`), but
  the content itself is never protected once handed out.
- Compile/test not locally proven (parallel-agent build-lock
  contention; manual CI is the verdict per owner rule).
  Integrator: integrated fmt/clippy `-D warnings`/workspace
  test + Slint compile (new properties/strings, BottomSheet
  staging) + Android cross-check (clipboard JNI). Device
  proof owed: QR warnings in both toggle states, clipboard
  preview hidden on Android 13+, handoff sheet cancel sends
  nothing, continue opens the real share sheet.
