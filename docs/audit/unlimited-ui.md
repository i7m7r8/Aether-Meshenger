# Unlimited UI (Jami-style dynamic capacity)

Owner directive 2026-12-19: nothing capped like Jami P2P — everything
unlimited. UI slice: no fixed cap is shown or enforced in the app layer;
capacity is presented as dynamic (device + network), Signal-style EN+BN.

## Removed from UI text (strings.slint, EN+BN)

- Group call "up to 4 video / 8 audio" → no fixed people limit, quality
  adapts to device and network as more people join.
- Channel "up to 200 subscribers" → no fixed subscriber limit, channel
  grows with the mesh, reach depends on members' devices/networks.
- Chat capabilities "text limit 64 KiB, files up to 100 MiB" → long texts
  and large files sent in chunks; bigger takes more time and data.
- Story "photo max 4 MiB, video 8 MiB" → any size; larger media takes
  more time and data.
- Reaction sets "up to 12 per set" → as many emoji as you like.
- Relay volunteer "rate- and volume-capped" → speed/volume adapt to
  battery and network. Custody "quotas are capped" → amount held adapts
  to free space and battery.
- Max video quality note: "capped by device" → "adapting to what the
  device can do" (the setting itself is a user-chosen ceiling).

## App-layer gates removed (group_call_app.rs)

- `plan_invite` no longer rejects large rosters (video/audio alike).
- `note_invite` / `note_waiting_invite` no longer reject big rosters.
- Call screen `limit_notice` ("up to N people") replaced by
  `capacity_notice(bn)`: live headcount + "no fixed limit — quality
  adapts to device and network" (BN likewise), shown above the existing
  dynamic uplink/mesh-budget status line. Slint property renamed
  `group-call-limit` → `group-call-capacity`.
- Channel summary line no longer shows "(max 200)" / "(সর্বোচ্চ ২০০)".

## Honest limits

- This is the UI/app layer. Core enforcement that still exists elsewhere
  (media session admission, roster-signature roster bound, channel
  subscriber bound, file/text/story size validation in lib.rs) must be
  removed by the core slices in the same integration, or the UI promise
  will not hold end to end.
- "No fixed limit" is not a claim of infinite physical capacity: mesh
  fan-out cost grows with roster size, so quality/bitrate adapt down
  (mesh budget) and very large calls are bounded by device/network in
  practice — which is exactly what the dynamic-capacity copy says.
- Volume boost "up to 200%" remains: it is a slider range, not a
  product cap. PIN length bounds remain (security format, Signal-style).
- Compile/test not locally proven (parallel-agent build contention);
  rustfmt edition-2024 clean on touched Rust files, Slint brace balance
  0. Integrator: integrated fmt/clippy `-D warnings`/workspace test +
  Slint generation (`set_group_call_capacity`) before push. No solo push.
