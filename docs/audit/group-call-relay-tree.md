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

## Repair churn audit (2026-12-19, later)

The BFS-fill tree above was deterministic but not
*stable*: placement order was a global sort, so one
early relay leaving (or one early-sorting peer joining)
shifted every later placement — measured 665 of 998
participants reparented in a 1,000-person call, i.e.
hundreds of live legs torn down and renegotiated at
once, exactly when the call was already disturbed.

Fix: `RelayTree::build` is now a consistent-hash slot
claim, still computed identically from the roster alone
on every phone (a late joiner needs no history):

- Each willing node publishes `fanout` child slots on a
  hash ring; claiming a slot is the only way to gain a
  child, so the degree bound is unchanged.
- Claims run in hash-rank order (root first, unwilling
  last as leaves) and may only take a lower-ranked
  owner's slot, so parent chains descend in rank and
  cannot cycle.
- A claim probes from its own hash and takes the
  lowest-ranked owner among the first 3 free slots,
  keeping depth logarithmic (max 12, mean ~6.7 at
  1,000) without a global order to shift.

Measured churn after the fix: one leave/join at 1,000
participants reparents <=21 edges (typically <10),
versus ~665 before; at 100 participants <=9. Guarded
by `join_leave_churn_is_fanout_sized_not_roster_sized`.

App-side repair bugs found in the same audit:

- `sync_legs_to_tree` removed a reparented leg's slot
  (dropping its `Arc<dyn PeerConnection>` without
  closing) inside `apply_signal`; `reconcile_legs` then
  looked the peer up in the already-synced slot map,
  found nothing, and leaked the connection — it kept
  forwarding on an edge the tree no longer had.
  Retired connections now queue in the manager
  (`take_retired_leg_pcs`).
- Reconcile closed removed legs *before* creating
  replacements, leaving the subtree behind a
  reparented leg pathless for the whole ICE
  negotiation. It is now make-before-break: create /
  re-offer neighbour legs first, then close retired
  ones (primary pipeline leg still never closed; its
  slot is restored if repair moved it away, and a peer
  that moved away and back keeps its live connection).

Honest limits: depth is slightly worse than BFS fill
(mean ~6.7 vs ~5.7 hops at 1,000, fan-out 3) — the
price of stability. Multi-phone churn proof (relay
leaves mid-call, subtree keeps media) is still owed.

## Hash-grind audit (2026-12-19, later still)

Rank, slot positions and claim probes were pure
functions of the peer id, and peer ids (endpoint /
identity keys) are cheap to generate offline. Measured
against a 1,000-person roster: ~221 expected key
generations to land a top-3 rank, ~408 for top-1 —
seconds of work, once, for a shallow relay seat (and a
large subtree behind it: drop/delay/reorder and traffic
metadata for that subtree, though SFrame still blocks
plaintext and forgery) in *every* call that identity
ever joins. Slot/pick positions were equally grindable
(target a specific victim's parent slot), and the
advantage was persistent and predictable in advance.

Fix: the tree is seeded per call. `hash64` now mixes a
seed into rank/slot/pick, `RelayTree::build_seeded`
takes it, and `GroupCallSession::relay_tree` passes the
call id (host-chosen UUIDv7, ~74 random bits, shared by
every participant via the signed invite, unknown before
it). All phones still compute the identical tree, churn
stability is unchanged, but a ground identity's rank is
re-rolled every call — grinding must be redone per call
against a seed the attacker only learns from the
invite. Capability `relay_tree_seeded` advertised.
Guarded by
`ground_identity_advantage_does_not_survive_seeding`
(200k-candidate grind finds a top-0.1% unseeded rank;
across 64 seeds the same id is top-decile only at the
chance rate; seeded determinism/degree/depth/churn;
parentage re-rolls between calls). Standalone
`rustc --test relay_tree.rs`: 10/10 pass.

That remaining hole is now closed by joining-device
pinning (see `group-call-invite-forking.md`): the host
pins the rung device set at call creation, before the
seed is disclosed, and each participant pins the
snapshot its signed lists named at invite receipt,
never widened on refresh. A device linked after the
invite — the endpoint that could have been ground
against the disclosed seed — is refused the slot for
this call. Remaining honest limits: Sybil
identities each get fan-out slots (roster admission is
the bound, as before), a willing relay can always drop
its own subtree's traffic (leg-health repair is the
mitigation), and self-reported uplink fan-out is not
yet gossiped/verified (capacities are defaults on every
phone today, so there is nothing to lie about yet).
Mixed-version calls: pre-seeding builds compute a
different neighbour set, as they already did across the
BFS-to-slot-claim change.
