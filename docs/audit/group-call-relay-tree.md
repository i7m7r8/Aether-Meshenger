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

- Standalone `rustc --test relay_tree.rs`: 7/7 pass —
  1,000 participants bounded degree + log depth, flood reaches
  200/200 exactly once, unwilling nodes are leaves and nobody
  is rejected even if everyone opts out, fan-out follows
  uplink, deterministic tree + repair diff, upload estimate
  identical at 10 and 5,000 participants.
- Integrated cargo/clippy not locally proven (parallel-agent
  build-lock contention); manual CI is the verdict.

## App wiring (leg creation + RTP forwarding)

- Legs are created only for tree neighbours
  (parent + children): `GroupCallManager` leg slots sync
  to `tree_neighbors()` on host / accept / join / leave,
  start and accept create neighbour legs only (first
  neighbour = pipeline leg, which for a deep node is its
  parent, not the host), and `reconcile_legs` creates
  legs repair adds and closes legs repair removes (never
  the primary pipeline leg). Leg signalling from a
  non-neighbour with no existing leg is dropped — the
  tree is deterministic from the signed roster with
  default capacities, so both sides agree on neighbours.
  Leave still fans out to the whole roster.
- RTP forwarding is packet copy in the pipeline: local
  capture is source-tagged (`AER1 || len || source ||
  payload`, `relay_tree::tag_payload`), each leg demuxes
  per source (own jitter buffer / Opus decoder / VP8
  assembler / tile per participant), and every received
  packet is forwarded to every other neighbour with its
  tag intact, sequence rewritten per (target, source,
  kind), timestamp + marker preserved. Untagged packets
  (pre-relay / 1:1) are the leg peer's own stream.
  `relay_forwarded_packets` counts forwarded copies.

## Honest limits

- Source-tag forgery / relay plaintext: closed by the
  SFrame layer (`docs/audit/sframe-media.md`) once the
  host secret is armed — payloads are sealed per sender
  with source/kind/call bound into the AEAD AAD, and
  armed receivers refuse unsealed payloads. Before the
  secret arrives (and with pre-SFrame peers) media is
  tagged-only inside per-leg DTLS-SRTP.
- Forwarded video does not yet get weak-leg frame shed
  (only local capture fan-out does), and capacities are
  the defaults on every phone (measured-uplink fan-out
  would make neighbour sets disagree without a capacity
  gossip round).
- Relay nodes copy SFrame ciphertext across the tree
  (see `docs/audit/sframe-media.md` for the exact
  guarantees and the member-forgery limit).
- Depth adds latency per hop; active-speaker tiles should be
  subscribed preferentially (existing video_subscriptions).
- Multi-phone large-call device proof is owed.
