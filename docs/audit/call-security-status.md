# Call security status UI audit

## Finding

The call screen (incoming screen and active-call header in
`crates/aether-app/ui/app.slint`) showed a lock icon +
"End-to-end encrypted" **unconditionally**:

- while an offer was ringing / connecting, when no media
  path exists yet (only sealed, hybrid-signed signalling);
- on a connected 1:1 call to a peer whose safety number
  was never compared, implying a verified identity;
- in a group call during the pre-SFrame window, where
  media is per-leg DTLS-SRTP inside the relay tree and a
  relay neighbour can still read/forge tagged media;
- on the idle/ended/failed stage, where there is no call
  to secure at all.

A security label that never changes overclaims in exactly
the windows that matter and trains users to ignore it.

## Fix

New `crates/aether-app/src/call_security_app.rs` is the
single source for the line: Rust builds `(code, text)` in
one language (EN or BN); the code (`""` hide, `pending`,
`verified`, `unverified`, `group-e2e`, `group-partial`)
drives the Slint icon (lock / shield / alert), never the
localised text. `sync_call_ui` sets it on every branch —
incoming 1:1, incoming group invite, no-call, and active
call — so it cannot go stale or survive its call.

Claims, kept to what the code enforces:

- Pending: "Encrypted signalling · … · media not
  connected yet" (plus verified / not-verified identity
  for 1:1). No media-encryption claim before media.
- Connected 1:1 verified: "End-to-end encrypted · safety
  number verified". Unverified: same encryption claim
  plus "identity not verified — compare the safety
  number" (DTLS fingerprint is bound into the signed
  signalling; identity still rests on the comparison).
- Group connected: "End-to-end encrypted group media
  (SFrame)" only while a media key is held for the live
  session (`group_call_security_facts`); otherwise
  "Group media encrypted per leg only — end-to-end key
  not armed yet". Per-author authorship detail remains on
  its own line (`authorship_status_text`).
- Idle / ended / failed: line hidden.

The empty-chat "End-to-end encrypted" pill is unchanged:
it describes messaging, which is ratchet-sealed.

## Verification / honest limits

- Unit tests in the module: no-call hides, pending never
  claims media encryption (EN+BN), verified vs unverified
  wording, group E2E only with SFrame key.
- Integrated compile/test + Slint generation
  (`set_call_security_code/text`) is the integrator's
  fmt/clippy `-D warnings`/workspace test + manual CI;
  parallel-agent build-lock contention prevented a local
  integrated proof in this slice.
- Two-phone proof owed: incoming screen shows pending +
  identity state, connected 1:1 flips verified/unverified
  with the safety-number flag, group call flips
  per-leg → SFrame when the key lands, ended call clears
  the line, BN rendering at 360px wraps without pushing
  controls off stage.
