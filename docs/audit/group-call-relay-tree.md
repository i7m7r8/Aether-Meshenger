# Group call relay tree (no participant cap)

Directive (2026-12-19): like Jami, nothing capped — everything
unlimited. Group calls previously hard-capped at 4 video / 8
audio because full mesh costs every phone n-1 uploads.

## What changed

- New `crates/aether-media/src/relay_tree.rs`: deterministic
  SFU-like peer relay tree. Roster arranged breadth-first under
  the host, highest relay fan-out first, unwilling nodes
  (metered / low battery / opt-out) placed as leaves. Fan-out
  follows measured uplink clamped to [2, 8] children — degree
  is bounded, participants are not; depth grows
  logarithmically and the encode rung adapts to fit.
- `RelayTree::forwarding_targets` floods a stream along tree
  edges: every participant receives it, each edge carries it
  once (n-1 traversals, not n(n-1)/2 mesh copies).
- `RelayTree::repair_diff` gives added/removed legs on
  join/leave so untouched edges keep flowing.
- Caps removed everywhere they gated people:
  `MAX_GROUP_VIDEO/AUDIO_PARTICIPANTS` and
  `GroupCallKind::participant_cap` deleted;
  `GroupCallSession::admit`/`can_admit` never refuse for size;
  signed roster validation accepts any roster >= 2;
  invite planning already uncapped by a parallel slice.
- Uplink estimate and mesh-budget leg demands now count tree
  neighbours only, so per-phone cost is independent of roster
  size.

## Verification

- Standalone `rustc --test relay_tree.rs`: 6/6 pass —
  1,000 participants bounded degree + log depth, flood reaches
  200/200 exactly once, unwilling nodes are leaves and nobody
  is rejected even if everyone opts out, fan-out follows
  uplink, deterministic tree + repair diff, upload estimate
  identical at 10 and 5,000 participants.
- Integrated cargo/clippy not locally proven (parallel-agent
  build-lock contention); manual CI is the verdict.

## Honest limits

- Topology, forwarding decisions, repair and budget are
  implemented and tested in core. The app's per-leg media
  wiring still creates legs per roster member and forwards
  capture to each; switching leg creation to tree neighbours
  plus RTP packet-copy forwarding between neighbour legs is
  the remaining app wiring. Until it lands, very large calls
  adapt quality down via the mesh budget instead of being
  rejected — nobody is turned away, but the full tree upload
  saving is not yet realised on device.
- Relay nodes see forwarded RTP (DTLS-SRTP per leg, as with
  any SFU): content is encrypted per hop, not end-to-end
  across the tree. A future SFrame-style layer would close
  that; it is not claimed here.
- Depth adds latency per hop; active-speaker tiles should be
  subscribed preferentially (existing video_subscriptions).
- Multi-phone large-call device proof is owed.
