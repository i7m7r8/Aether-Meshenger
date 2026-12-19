# Active-speaker spotlight + audio level rings

Innovation slice, 2026-12-19. No solo push; integrator folds
into the next main push.

## Before

Group tiles were equal-size with a static 3px white border on
the active speaker. Live audio levels existed in the core
(`Participant.audio_level`, EMA-smoothed, hysteresis speaker)
but never reached the UI, and the fixed tile width overflowed
the stage in large audio calls.

## Now

- `GroupTileView` (group_call_app.rs): peer, name, speaking,
  level, ring, spotlight, muted — from real core state.
- `ring_intensity(level, muted)`: sqrt curve (speech RMS is
  low; linear would barely move), muted/non-finite = dark.
- `spotlight_peer(active, tiles)`: speaker spotlights only
  with 2+ remote tiles; silence = even grid, never a guess.
- Slint: spotlight tile 1.9x stretch + full height (104px vs
  84px), others share remaining width so 8-person audio
  calls stay on-stage; border thickens 1px→5px with ring,
  inner echo ring fades in, level bar under the name,
  mic-off badge when muted. Reduced-motion zeroes the
  animations via Theme tokens.
- Spotlight tile decodes at 480px wide instead of 320px so
  the enlarged stage is not a blurry upscale.
- `refresh_group_rings`: image-free row patch at ~8 Hz while
  a group call is live, so audio-only calls pulse smoothly
  between 500 ms video refreshes without PNG re-encodes.

## Honest limits

- Pure helpers standalone-tested 2/2; integrated compile/
  clippy/Slint generation not locally proven (parallel-agent
  build-lock contention) — manual CI is the verdict,
  especially `white.transparentize(...)`, `horizontal-stretch`
  on tiles, and generated `GroupTileItem` fields
  (level/ring/spotlight/muted).
- Local self tile has no ring yet (local preview is the
  separate PiP); remote tiles only.
- Multi-phone group-call device proof still owed.
