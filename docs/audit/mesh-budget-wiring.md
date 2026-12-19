# Mesh budget cap + leg-health feed wiring

Date: 2026-12-19. Slice: wire the existing mesh fan-out
budget (`aether-media/src/mesh_budget.rs`) into the live
adaptive loop and feed it real per-leg health. Before this
slice the budget was display-only: `per_copy_budget_cap_bps`
had no caller, the adaptive loop's `user_max_bitrate_bps`
was always `None`, leg demands carried no loss/RTT, and
`MeshBudgetController` (smoothing + hysteresis) was unused.

## What is wired now

- **Cap into the adaptive loop.** `run_adaptive_loop` takes
  a `budget_cap` provider, called each 2 s tick with the
  transport-*reported* `availableOutgoingBitrate` of the
  primary leg. A returned cap tightens
  `CallContext.user_max_bitrate_bps` (min against any user
  ceiling). The app provider ticks the group manager's
  `MeshBudgetController`: reported uplink divided by copy
  count, audio reserved per leg first, downgrade immediate,
  upgrade after stability + dwell, one rung at a time.
  No group call live → `None` → the 1:1 budget stands.
- **Reported uplink only, never the throughput estimate.**
  The estimate measures one copy's send rate; dividing it
  by the copy count again would collapse the rung. When
  the transport reports nothing, the controller keeps its
  smoothed estimate, or the conservative
  `UNKNOWN_UPLINK_BPS` assumption before any measurement —
  flagged `uplink_measured: false`, never invented.
- **Leg-health feed.** `poll_group_legs` claims one stats
  sweep per 2 s (manager-throttled) across every leg
  `PeerConnection`: `collect_counter_snapshot` per leg,
  loss permille from the counter delta since that leg's
  previous snapshot (backwards counters = unknown loss,
  never wrapped), RTT as reported. Health stamps onto the
  leg demands (`LegHealth` / `apply_health`); the budget
  re-ticks so weak legs refresh between cap ticks.
- **Weak-leg frame shed, applied.** `weak_legs` from the
  budget decision go to `MediaPipeline::set_leg_frame_drops`:
  the primary leg sheds on its own track, extra legs on
  their fan-out copies (tracks now carry peer ids). Shed
  pattern is deterministic Bresenham
  (`should_drop_frame`, exact permille over 1000 frames,
  evenly spread); keyframes are never shed; a shed frame
  loses every fragment (decision latched per RTP
  timestamp), never half a frame. Shed count is observable
  (`weak_leg_frames_dropped`).
- **Status line is the live decision.** The call screen's
  uplink line reads the controller's last budget (smoothed,
  hysteresis-held) instead of a fresh unmeasured allocation.
- **Lifecycle.** Budget/health state resets on host, accept
  and end; a leaving peer's health/counters are pruned.

## Honest limits

- The reported available bitrate comes from the primary
  leg's candidate pair and is treated as the shared-uplink
  estimate. Every leg shares the same uplink bottleneck,
  so this is the right order of magnitude, but it is one
  leg's congestion estimate, not a sum over legs; the
  controller's smoothing/headroom absorb the error. When
  no leg reports an estimate, quality stays at the
  conservative assumption rather than probing on invented
  numbers.
- Audio is never shed: weak-leg dropping is video delta
  frames only, audio reserve is first in the budget.
- Compile/test locally unproven at slice time (parallel
  agent build-lock contention, the usual pattern); the
  integrator's integrated fmt/clippy `-D warnings` /
  workspace test + manual CI is the verdict. Multi-phone
  group-call device proof (join → rung steps down, weak
  leg sheds, leave → rung climbs after dwell) is still owed.
