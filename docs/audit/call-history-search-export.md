# Call history search + CSV export

## Gap

The Calls tab had only All / Missed. With unlimited
history retention, finding one call meant scrolling;
and there was no way to get history out of the app at
all (backup is whole-account, not a readable log).

## Search

- Free-text field on the Calls tab, combined with the
  All / Missed filter (both apply). Result count
  `visible / total` is shown and announced politely;
  empty results say "No calls match" (EN+BN), distinct
  from "No calls yet" / "No missed calls". Clear (×)
  resets the query. Clear-history stays available
  whenever any history exists, even when the current
  search shows none.
- Matching is core logic
  (`record_matches_call_search` in
  `aether-messaging::call_history`): every
  whitespace-separated token must match (AND),
  substring after normalisation — Unicode lowercase,
  Bengali digits folded to ASCII (`২০২৬` finds 2026),
  punctuation collapsed, Bengali combining marks kept.
- Searched text: resolved display name (current
  contact/group name) **and** the snapshot name on the
  record (renamed contacts findable by either), peer
  id, group id, call id, direction/media/outcome words
  in English **and** Bengali (`missed video`,
  `মিসড ভিডিও`, `outgoing`, `গ্রুপ`), group marker, and
  the UTC start timestamp (`2026-12-19`, `08:32`).
  Note the date token is UTC, while the row label is
  local time — near midnight they can differ by a day.

## Export

- Export CSV / Share CSV buttons export **exactly the
  visible selection** (filter + search), captured at
  tap time with resolved names; the status line says
  how many of the shown/all calls were written.
  Empty selection writes no file and says so.
- Core writer `write_call_history_csv` streams
  RFC 4180 CSV, UTF-8 with BOM (Bengali names render
  in spreadsheet apps), CRLF rows, newest first as in
  the book. Columns: `started_utc`, `ended_utc`,
  `connected_utc`, `duration_seconds`, `direction`,
  `media`, `outcome`, `display_name`, `peer_id`,
  `group_id`, `call_id`, `seen`. Times are UTC ISO
  8601 with millis; duration is the real connected
  duration (0 when never connected).
- Spreadsheet formula injection is neutralised: a
  field whose first non-space character is one of
  `= + - @ | %` is apostrophe-prefixed, so a contact
  named `=cmd|...` opens as text. Quotes/commas/
  newlines are RFC 4180 escaped.
- Privacy shape mirrors GPX export: generic file name
  (`aether-call-history.csv` — no peer/date), scratch
  under `call-history-exports/<uuid>/` pruned at the
  next export, Android Save copies to shared storage
  then deletes the scratch, Share uses the system
  sheet, desktop keeps the file and reports its path.
  The UI note and the success status both say the
  file contains names/IDs/times and is **not
  encrypted**. Nothing is sent to any peer.

## Verification

- Core tests: search (empty/resolved+snapshot name,
  EN+BN terms, AND tokens, Bengali-digit date, UTC
  date/time, peer id, group marker) and CSV (UTC
  stamps incl. leap day, BOM, header, duration,
  formula neutralisation + quoting, header-only empty
  export).
- String baseline updated for the six new EN+BN keys;
  feature-guard manifest floor raised for
  `call_history.rs`. At slice time the guard failed
  only on a parallel slice's unbaselined
  `whiteboard_rotation` capability — not this slice.
- Integrated compile/test not locally proven
  (parallel-agent build lock); integrator fmt/clippy
  `-D warnings`/workspace test + Slint generation
  (`get/set_call_search_query`,
  `set_call_history_total/visible`,
  `set_call_export_status`,
  `on_call_search_changed`, `on_export_call_history`)
  + manual CI is the verdict.

## Honest limits / device proof owed

- Search is substring AND over the fields above; no
  date-range picker, no typo tolerance, no
  duration/outcome chips beyond typing the word.
- Export is CSV only (no JSON), plaintext by design;
  deleted/cleared rows and tombstones are not
  exported (only live history rows).
- Two-phone/device: search by BN name, `মিসড ভিডিও`,
  Bengali-digit year; All/Missed + search combined;
  clear ×; export filtered subset opens in a
  spreadsheet with Bengali intact; share sheet sends
  the CSV; empty-search export writes nothing; BN
  360px search/export row; TalkBack count + buttons.
