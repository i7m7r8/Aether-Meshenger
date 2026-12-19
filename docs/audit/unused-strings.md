# Unused EN/BN strings audit (2026-12-19)

The string-baseline guard proved every declared key in
`strings.slint` exists and is translated, but not that any
label is wired to a visible control: 30 of 820 keys were
defined-but-unused in `ui/*.slint`. This slice audited all
30: **11 wired into the UI, 19 justified** in
`tools/string-unused-justified.txt`, and the guard now
blocks a new unjustified unused key or a stale justified
row (`tools/update_string_baseline.py`, 23/23 tests).

## Wired (11)

- `constellation-open` — NodePill accessible label now
  announces the action ("… . Open connection
  constellation"), not just the node status.
- `deleted-msg` — deleted bubble renders `S.deleted-msg`;
  previously the Rust EN placeholder showed even in BN
  mode. `localise_ui` also gained the exact entry so chat
  previews localise.
- `react` — quick-reaction emoji buttons announce
  "React ❤️" instead of the bare emoji.
- `backup-passphrase-note` — short amber warning above
  the long backup note in Settings → Backup.
- `e2e` + `no-server` — identity line at the top of
  Settings → About ("End-to-end encrypted · No server ·
  peer-to-peer").
- `local-network-rationale` — explains the Android 17
  local-network permission in Contacts → Nearby on LAN,
  above the live LAN status.
- `channel-transfer-owner` — accessible label of the
  group/channel Transfer button (visible label stays the
  short `S.transfer`).
- `call-back` — call-history row button announces
  "Call back <name> (Audio/Video call)".
- `group-call` — chat-header call buttons announce
  "Group call · Audio/Video call" in group chats.
- `channel-admins` — channel people heading is now
  "Subscribers · Admins" (the list holds both).

## Real bug found: downloading said "Checking…"

`downloading-update` was unused because
`UpdateState::Checking` covered both check and download,
so the Settings card said "Checking for updates…" while
the APK downloaded. New `UpdateState::Downloading`
variant: download renders "Downloading update…"
(EN/BN `tr` pair matching the S copy), state code
`downloading`, progress bar shows, check button hides,
auto-check stays suppressed. Also aligned the stale
`channel-approved-key-sent` S copy with the actual Rust
status text ("being sent (it waits for their handshake
if they are offline)").

## Justified unused (19)

Recorded with reasons in
`tools/string-unused-justified.txt`:

- **Rust-generated status text (15):** channel
  approve/reject/link/settings statuses, update
  checking/downloading/ready, local-network-denied,
  node-ready/searching, search-you, trail-map-note.
  The EN/BN pair lives in `tr()` /
  `set_channel_status()` / `localise_ui` in Rust and
  reaches the UI as a string property; the S copy is
  the translation record. (Long-term, generating the
  Rust pairs from strings.slint would remove the
  duplication; not attempted here.)
- **Duplicate alias (2):** `call-history` (wired
  heading is `S.calls`), `profile` (identical EN/BN
  to wired `S.profile-menu`). Wiring either orphans
  the other.
- **Heading-less by design (1):** `stories` — Signal
  stories row has no heading; tiles carry
  `S.my-story` / `S.add-story` / author names.
- **Reserved (1):** `channel-leave` — superseded: leave
  group/channel UI with owner guard landed
  (`leave-group-channel.md`), the label is wired, and the
  justified row was removed as the guard demanded.

## Verification

- `tools/test_update_string_baseline.py`: 23/23 pass
  (new: unused-unjustified blocked, justified ok,
  stale justification blocked).
- Live tree: `update_string_baseline.py --check`
  clean; unused set is exactly the 19 justified rows.
- Integrated compile/Slint generation not proven
  locally (parallel build-lock contention); integrator
  fmt/clippy `-D warnings`/workspace test + manual CI
  is the verdict, especially `UpdateState::Downloading`
  exhaustive matches and the new S references.
- Device proof owed: BN deleted bubble, TalkBack
  call-back/react/constellation labels, About identity
  line, LAN rationale, update download status, 360px.
