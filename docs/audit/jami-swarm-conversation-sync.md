# Jami swarm / conversation git-sync analysis → Aether gaps

Clean-room: Jami daemon (GPLv3) was read for *mechanisms only*.
No code, wire format or data layout was copied; everything below
is original pure Rust. Jami reference points are named so the
analysis is auditable.

## How Jami does it (mechanisms)

- **Conversation = replicated git repository**
  (`src/jamidht/conversationrepository.*`, `conversation.*`,
  `conversation_module.*`): every message/membership/metadata
  change is a signed commit with causal parents; members fetch
  from each other over a channeled transport
  (`gittransport.*`, `gitserver.*`), merge forks, and linearize
  history deterministically (`linearized_parent`). Member roles
  (admin/member/invited/banned/left) live in the repo and are
  validated per-commit (pre/post-condition callbacks), so a
  banned member's later commits are refused by everyone.
- **Swarm routing table** (`src/jamidht/swarm/routing_table.*`,
  `swarm_manager.*`): per-conversation partial mesh. Known
  devices sit in k-buckets by XOR distance; each bucket keeps a
  small connected target (bucket max 2) so links spread across
  the id space. `maintainBuckets` refills under-target buckets.
- **Gossip FIND/FOUND** (`swarm/swarm_protocol.h`, v3): connected
  neighbours exchange closest-known queries; answers merge into
  the routing view, healing partitions without a directory.
- **Mobile nodes are notify-only**: phones do not hold swarm
  connections; they are gossiped about with a signed, expiring
  *mobile lease* (issuer, device, issued/expires, signature;
  certificates resolved separately and bounded), woken by push,
  and dial out themselves.
- **Device sync** (`sync_module.*`, `sync_channel_handler.*`):
  an account's devices sync conversations/contacts over the
  same channeled transport; a new device clones repositories
  from an existing one.

## Aether state before this slice

- Group = shared-key fan-out per member (`group.rs`), wall-clock
  order, no causal history: an offline member could not learn
  what they missed, and no member could serve group history to
  a late joiner (channel history was admin-snapshot only).
- `swarm_topology.rs` had pure neighbour/next-hop/repair
  decisions but **no caller and no state**: no bucket view, no
  gossip, no mobile handling, no dial backoff.
- A parallel slice landed `conversation_dag.rs` (content-
  addressed, hybrid-signed commits, role-at-commit validation,
  heads/offer/missing-for/merge-page anti-entropy) — the git-
  repo mechanism in original pure Rust, without git objects.

## Implemented in this slice

- `crates/aether-p2p/src/swarm_maintainer.rs` — stateful swarm
  maintainer: k-bucket index by first differing bit, per-bucket
  connected target (2), mobile = notify-only (never dialed,
  never counts toward bucket target, listed for push wake),
  gossip FIND/FOUND with bounded answers and merge, per-member
  exponential dial backoff, stale known-member ageing, and an
  explicit dial-before-drop `MaintainPlan` per tick. No sockets
  or timers inside; the app executes the plan. 5 unit tests.
- Wired into `aether-p2p` public API (`SwarmMaintainer`,
  `SwarmGossip`, `MaintainPlan`, `bucket_index`, bounds).

## Still owed (honest gaps, not claimed)

1. **App wiring**: neither `conversation_dag` nor
   `swarm_maintainer` is called from `aether-app` yet — group
   send/receive must append DAG commits, heads must be
   exchanged on connect, and the maintainer plan must drive
   real dials. Until then device behaviour is unchanged.
2. **Mobile lease signing**: mobile flag is currently learned
   from gossip unsigned; Jami's signed expiring lease (issuer
   = account identity, device id, expiry) should be adopted in
   original form before trusting third-party mobile claims —
   a forged mobile flag today only suppresses dialing that
   member (availability), it cannot impersonate.
3. **Persistence**: DAG + maintainer state must survive restart
   (store crate) or catch-up restarts from heads each launch.
4. **Clone-on-join**: late joiner fetching full DAG closure
   from any member (paged `missing_for` exists; invite flow
   must trigger it).

## Round 2 implemented
- `swarm_transport.rs`: signed expiring mobile lease (hybrid, issuer-resolved, forged/expired rejected, expiry restores dial eligibility), SwarmNode binding maintainer+DAG, Hello/Offer/Request/Page/Gossip/Lease frames, bidirectional partition heal, paged anti-entropy, gossip merge -> maintain plan actions. App socket execution + persistence still integrator wiring.
