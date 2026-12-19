# Unlimited core (Jami-style dynamic capacity)

Owner directive 2026-12-19: nothing capped like Jami P2P — everything
unlimited. Core slice: artificial feature caps removed from
`aether-messaging` / `aether-store` (+ roster-gossip/signalling bounds
made dynamic in `aether-app`). Capacity adapts to device, network and
storage instead of rejecting people. Companion: `unlimited-ui.md`
(UI copy + app-layer gates) and `group-call-relay-tree.md` (mesh
growth absorbed in tree depth / quality, not a people limit).

## Removed artificial caps

- Groups: 200-member cap (`PRACTICAL_MEMBER_CAP`,
  `validate_member_count` now never rejects; key distribution already
  batches, fan-out cost is linear and dynamic).
- Channels: 200-subscriber cap (join, invite and approve paths).
- Folders: 32-folder cap.
- Linked devices: 5-device cap (begin-link, approve, signed-list
  sanity; each device costs one more fan-out copy).
  `LinkRefusal::DeviceCapReached` kept as a legacy variant, never
  returned. Settings copy: "N devices linked, no fixed limit" EN+BN.
- Stories: 30-per-author eviction (24h expiry and the total
  live-media byte budget remain the resource bounds).
- Scheduled messages: 100-per-conversation cap and 366-day horizon.
- Notification profiles: 20-profile cap.
- Ephemeral rooms: 64 live-room cap (`TooManyRooms` legacy, never
  returned; expiry pruning remains).
- Polls: 10-option cap.
- Emoji sets: 12-emoji-per-set cap.
- Disappearing messages: 1-week maximum timer (presets remain picker
  choices, not a ceiling).
- Message edits: 24-hour edit window (sender may edit at any age;
  `WindowExpired` legacy, never returned).
- Group-call roster signature: participant bound removed (parallel
  slice); roster-gossip copies now scale with roster size instead of
  a fixed 16; leg-signalling retention is an internal replay cache
  (4096, oldest-first eviction), not a participant limit.

Tests updated to assert the new behaviour (100k-member validation,
64-option poll, 150 scheduled, 64 stories/author, 64-emoji set,
10-year schedule horizon, 10-week disappearing timer, years-later
edit, 62-person signed roster).

## Remaining bounds are physical / security, not feature caps

- Frame/fragment/reassembly and file-transfer in-flight bounds:
  memory and bandwidth protection against flooding peers; legitimate
  sends chunk and queue instead of being refused by a product limit.
- Text 64 KiB, app file 100 MiB, story photo/video sizes, voice-note
  10 min / video-note 60 s: in-memory recording/reassembly bounds.
  Removing them honestly needs streaming-to-disk record/reassembly;
  until then they are stated as device bounds, never marketed as
  unlimited. (UI copy already says larger takes more time/data — the
  integrator must not ship that copy ahead of the streaming work.)
- Flood/rate guards (ring, notification alerts, missed-call history),
  custody/relay volunteer quotas (consent + battery/storage), cover
  traffic daily budgets (user-chosen level), prekey bundle size, PIN
  and identifier length formats, name-length bounds: security or
  format rules, unchanged.
- Rendering bounds (gallery newest-240 tiles with honest status line,
  constellation 8 plotted stars with overflow count, member/chat
  paging): display adaptation; the underlying data is not truncated.
- Internal caches (call history, route hops, seen-event dedupe,
  capability/planner books): bounded eviction, not user-facing caps.

## Honest limit

"No fixed limit" is not infinite physical capacity: group/channel
fan-out is one P2P send per member and mesh calls upload per leg, so
very large groups/calls get slower and quality adapts down (mesh
budget, relay tree). That is the dynamic-capacity behaviour the UI
copy describes. Compile/test not locally proven (parallel-agent
build contention); rustfmt edition-2024 clean on touched files.
Integrator: integrated fmt/clippy `-D warnings`/workspace test
before push. No solo push.
