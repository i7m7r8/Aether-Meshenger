# System-viewer open privacy

Innovation slice, 2026-12-19. No solo push; integrator owns the
integrated fmt/clippy/test + manual CI verdict.

## Gap found

Open already had a generic external-handoff consent sheet, but
the copy did not name the actual recipient (the Android/desktop
system viewer/default app), the viewer's cache/index/backup
behaviour, screenshots/recents outside Aether's screenshot
block, or that a temporary Android read grant does not stop
copying.

Worse, `open_message_file` handed the viewer the stored
original directly, while share/export first made a
metadata-stripped, privacy-renamed copy. A received
`passport-scan.pdf` therefore reached the viewer under that
name with its document metadata, even with both privacy
settings on (their defaults).

## What changed

- `crates/aether-app/src/lib.rs`: `open_message_file` now routes
  through `stripped_share_copy` exactly like share/export, on
  Android and desktop. Malformed recognised media/documents
  fail closed instead of opening the original when stripping is
  on. The status line now shows only the handed-off file name,
  never the app-private path.
- `ui/strings.slint`: EN+BN `external-handoff-open-title`,
  `open-system-viewer`, and a specific `external-handoff-open`
  copy: plaintext to the system viewer/default app; strip +
  rename settings applied first; viewer may cache, index,
  back up/sync, save, forward, or upload; screenshots/recents
  there are outside Aether's screenshot block; a temporary read
  grant does not stop copying; Aether cannot revoke/delete
  copies; with either privacy setting off, the original
  name/metadata may go too. Strip/rename settings notes now
  list system-viewer open among the covered paths.
- `ui/app.slint`: the consent sheet uses the system-viewer
  title for Open, grows for the longer copy (font-scale aware,
  capped at 88% of window height), and the Open buttons /
  gallery file rows carry the specific accessible label.

## Honest limits

- This is informed consent plus leak reduction, not
  protection: the viewer always receives the plaintext content
  itself, and can keep it forever. Content-embedded identifiers
  (a name drawn into an image, filled form values, comment
  text) are not removed by metadata stripping.
- With strip or rename turned off, the original metadata/name
  reaches the viewer exactly as stored; the copy says so.
- View-once media stays blocked in Rust
  (`message_file_for_sharing`) before any of this.
- Compile/test not locally proven in this slice (parallel-agent
  build-lock contention, as with the other slices). Integrator:
  integrated fmt/clippy `-D warnings`/workspace test + Slint
  compile (new strings, sheet-height expression, accessible
  labels). Device proof owed: BN + EN sheet at 360px and 130%
  font scale, cancel opens nothing, continue opens a received
  named PDF/photo in the viewer under a generic name with
  metadata stripped, toggles off restore the original, and the
  status line shows no private path.
