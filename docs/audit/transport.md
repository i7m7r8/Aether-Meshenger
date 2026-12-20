# Transport / DHT audit — Aether pure-Rust rewrite

Scope: `crates/yzchat-p2p` (4040 lines: dht 1317, discovery 1155, node 739,
protocol 293, search 298, identity 124, lib 79) in `~/workspace/aether-rust`,
plus the dial path in `yzchat-app/src/lib.rs` where it decides transport fate.
Shared tree NOT edited. Deliverables in this folder:

- `patches/endpoints.rs.new-module` — new `src/endpoints.rs` (ranking/filter/caps), rustfmt-clean, 3 unit tests included. Compile-check attempted in a copied tree; aborted on `/tmp` ENOSPC (512M tmpfs), so **not yet cargo-verified** — applier must run `cargo test -p <p2p> endpoints::`.
- `patches/01-transport-fixes.diff` — ready-to-apply hunks for lib/dht/node/protocol/discovery.
- Note: during this audit a parallel agent renamed crates `yzchat-*` → `aether-*` in the shared tree. Line numbers below are from audit time; file basenames unchanged.

Verdict up front: the Rust base is structurally far better than Kotlin v1.2.0
(QUIC streams instead of hand-rolled UDP fragmentation; signed pkarr/BEP44
records instead of unauthenticated BEP5 announce; mDNS + DHT + invite all
real). But **five of the six Kotlin failure classes are present in new
clothing**, and the WAN path as-is will reproduce "contact request never
arrives" on mobile data. Details per class below, severity-ordered.

---

## 1. Port churn (7 ephemeral ports) — PRESENT, worst offender. P0

- `node.rs:92-131` `Node::bind`: builder never calls `bind_addr`, so iroh
  binds `0.0.0.0:0` + `[::]:0` — **new ephemeral port every restart**, and
  potentially different v4/v6 ports.
- Every stored copy of our address then rots: DHT record (TTL 3600 s,
  `dht.rs:180`, republish only hourly `dht.rs:185`), invites
  (`discovery.rs:392-416` embeds all current sockets), persisted
  known-peers in the app.
- App makes it permanent: `establish_peer_session` (`yzchat-app/lib.rs:2413-2436`)
  dials the known direct address if one exists and only consults DHT for
  id-only peers. A stale port is therefore dialed forever; there is **no
  dial-failure → DHT-refresh fallback** anywhere in p2p or app.
  `remember_peer_addr` (`lib.rs:1801-1823`) replaces rather than merges,
  and `merge_mdns_peer` (`discovery.rs:225-247`) unions forever with no
  cap/expiry — the two opposite churn amplifiers in one codebase.
- `discovery.rs:135-141` `advertise_port` = first IPv4 socket's port;
  address order is not stable across interfaces (VPN/CGNAT iface first ⇒
  mDNS advertises `LAN_IP:<wrong-port>`). App re-registers on addr change
  (`lib.rs:7225-7274`), which helps, but the value itself is order luck.

Fix (in patches): canonical bind `0.0.0.0:42420` + `[::]:42420`
(Kotlin canonical port, `Entities.kt:141` parity) with logged ephemeral
fallback; `canonical_advertise_port` = mode port preferring 42420;
merge = fresh-first ranked cap 12; app-side (needs app slice): on dial
failure, one DHT `NetworkOnly` refresh + merge, then retry — never
replace known addrs with a single source's view.

## 2. NAT / STUN / hole-punch — ABSENT on the default path. P0 for WAN

- Default `WithDht` = `presets::Minimal` + `RelayMode::Disabled`
  (`node.rs:95-106`). iroh learns its external (srflx) address only via
  relay QAD probes; with relay disabled there is **no STUN, no QAD, no
  portmapper config** anywhere in the crate (grep: zero hits).
- `dht.rs:914-916` `endpoint_data_for` publishes `endpoint.addr()` IP
  sockets verbatim = interface addresses: `192.168.x`, CGNAT `100.64/10`,
  ULA, possibly loopback/link-local. On Bangladeshi mobile data both
  peers are behind CGNAT; each publishes an undialable private address,
  DHT lookup "succeeds", dial times out. This is exactly the Kotlin
  mobile-data failure, and DHT diagnostics will misleadingly show Ready.
- No simultaneous-open / hole-punch coordination: `Node::send_to`
  (`node.rs:429-442`) is a one-shot fresh QUIC connection per frame;
  `connect` (`node.rs:417-422`) has **no timeout** (app wraps handshake
  at 8 s, `lib.rs:8490`, but `NodeRequest::Send` at `lib.rs:8458` is
  unbounded and the node_task is serial — one dead endpoint stalls all
  sends, reactions, typing, lookups behind it).

Fix design (no central server, no feature removal):
1. Timeouts now (patch: connect 10 s, drain 2 s) + parallelise node_task
   sends (app slice: spawn per Send, keep ordering per-conversation).
2. Learn srflx without a relay: STUN binding request from the *same UDP
   socket* is impossible through iroh's socket ownership, so use
   (a) DHT-observed address: mainline nodes see our source ip:port —
   `mainline` crate does not surface it today; or (b) opt-in public STUN
   (user-visible setting, off in Local mode) + `endpoint.add_external_addr()`
   (iroh 1.5 API exists) so the srflx addr is published in the DHT record;
   or (c) peer-observed address exchange: any connected peer tells us the
   source addr it saw (`Connection::paths()`), we publish that. (c) is
   serverless and should be primary; (b) is the cold-start bootstrap.
3. Hole-punch: both sides dial each other's srflx simultaneously —
   needs a rendezvous signal, which the DHT record + push wake already
   provide (wake → both dial within a window). QUIC connection IDs make
   simultaneous open survivable. Until then, honest UI state:
   "peer found, direct path blocked by NAT — relay or same-WiFi needed",
   never silent queue-forever.
4. Connection reuse: one `Connection` per peer, many streams (requires
   protocol.rs multi-stream accept, patched), keep-alive < NAT UDP
   timeout (~30 s). Presence = live connection, killing presence polling.

## 3. Frag-cap = 2696 drop killer — absent on wire, PRESENT in DHT record. P0

Good news first: no app fragmentation. QUIC stream + u32 length prefix,
`MAX_FRAME_BYTES` 16 MiB (`lib.rs:79`, `protocol.rs:189-230`). Handshake
msg1 ≈ 1120 (ML-KEM-768 ct 1088 + X25519 32) + 92 (Noise) + 3373
(Ed25519 64 + ML-DSA-65 3309) + 7 magic ≈ **4592 B** and PublicIdentity
≈ 3.2 KB — both > 2696, both fine here. Media chunk 64 KiB
(`yzchat-messaging/transfer.rs:30`), cap 4 GiB/65536 chunks — sane.
Regression tests at 2696/2697/4592/64 KiB/16 MiB are specified in the patch.

The same class lives in the pkarr record: BEP44 mutable value ⇒ DNS
packet ≤ **1000 B** (iroh-dns `MAX_DNS_PACKET_SIZE`). Publish path
`dht.rs:819` applies `AddrFilter::unfiltered()`, `endpoint_data_for`
copies *all* sockets, push user-data adds ≤245 B (`node.rs:366-379`).
Multi-interface phone (WiFi v4+v6, mobile v4+v6, VPN) + push endpoint ⇒
packet build fails at `dht.rs:825-831` ⇒ `warn!` + return: **nothing
published, diagnostics unchanged, status stays NotStarted/Ready**.
Silent, total, exactly the 2696 pattern. Same for invite/QR text
(unbounded addr list, `discovery.rs:398`) and mDNS TXT (bounded today).

Fix (patched): `publishable_addrs` ranked cap 8, no loopback/link-local;
shrink-to-fit loop dropping lowest-ranked addr then user-data;
build failure recorded via `record_publish(Err(..))` so Settings shows it.

Also `protocol.rs:202` `vec![0u8; len]` pre-allocates the claimed
16 MiB per frame with no read timeout (slow-loris × mpsc 128,
`node.rs:93`); zero-length frames are delivered to the app. Patched:
incremental read, 30 s frame timeout, drop empty frames.

## 4. Foreign DHT IPs / endpoint ranking — PRESENT. P1

Signed pkarr records mean a third party cannot poison our key (real
improvement over Kotlin BEP5 announce — the `188.89.110.121` /
`178.149.103.203` class cannot be forged here; `dht.rs:767-774` also
rejects wrong-id records). But the peer's *own* record carries its
private/loopback/link-local addrs (`dht.rs:819` unfiltered), and
`outcome_to_lookup` (`dht.rs:798-806`) hands them to the dialer
unranked, unfiltered, uncapped. On our LAN, `192.168.0.111` from a
foreign record is a stranger's device: QUIC/TLS endpoint-id check
prevents impersonation, not the serial dead-endpoint timeout burn.
There is **no ranking function anywhere** in the crate: DHT, mDNS
(`discovery.rs:672-701`, IPv4-only, port-0 kept), invite, cache all
return insertion order.

Fix (patched, `endpoints.rs`): source-aware rank/filter/cap —
DHT: drop loopback/link-local, keep private only on shared /24,
global v4 > global v6 > CGNAT > private > ULA, canonical port wins
ties, cap 12 dial / 8 publish. mDNS: keep v6, drop port 0, handle
`ServiceRemoved` (today only `ServiceResolved` forwarded,
`discovery.rs:534` — departed peers stay dialable forever).
`register_with_fingerprint` must refuse port 0 (today `discovery.rs:485-515`
advertises `LAN_IP:0` happily; peers cache it).

## 5. verify-failed = 82 — PRESENT as terminal-Invalid. P1

- `resolve_info` (`dht.rs:736-780`): signature/parse/id-mismatch ⇒
  `ResolveOutcome::Invalid`; `resolve_with_timeout` (`dht.rs:651-671`)
  returns Invalid immediately, no retry. One stale/corrupt DHT answer
  ⇒ `Unavailable` ⇒ app negative-caches the peer
  (`lib.rs:1844-1877`, `DHT_LOOKUP_NEGATIVE_TTL`). 
- `CacheFirst` (`dht.rs:746`): within-TTL (≤1 h) cached record is
  served without touching the network — after the peer restarts on a
  new ephemeral port, we dial the dead port for up to an hour and
  never re-resolve. Combined with §1 this is the accept-never-arrives
  loop.
- `AddressLookup::resolve` (`dht.rs:884-905`, used by `connect_by_id`)
  is single-shot, no retry/timeout policy at all.
- Publish-side verify failures are invisible (§3).

Fix (patched): Invalid ⇒ one `NetworkOnly` retry before verdict;
republish 900 s; dial-failure ⇒ fresh resolve (app slice, §1).
Keep the strictness: never accept an unverified record — retry
*freshness*, not trust.

## 6. DHT announce/lookup (public Mainline, BEP5/BEP44) — mostly sound. P2

Sound: 9 public bootstrap routers across independent operators
(`DHT_BOOTSTRAP_NODES` in `dht.rs`: mainline's four plus the
anacrolix/WebTorrent/Vuze FOSS defaults), joined through a
rotating health-ordered 6-router window with KRPC-ping health
probes demoting dead/blocked routers, pkarr-over-mainline BEP44 signed mutable items, honest
Found/NotFound/Unavailable, diagnostics counters, testnet round-trip
tests, DHT-off = truly off. Gaps:
- Lookup timeout 20 s default (`dht.rs:173`) vs app 10 s
  (`lib.rs:135`) vs node_task serial queue — cold bootstrap + queued
  sends can exceed both; lookup should not queue behind sends.
- Publish task abort/replace on every `publish()` (`dht.rs:856-881`):
  address-change bursts can starve the actual PUT (50 ms debounce
  helps; a burst longer than the PUT duration never publishes).
  Add: don't abort a task that has passed debounce and is mid-PUT;
  coalesce into a pending-data slot instead.
- No bootstrap persistence: routing table rebuilt from 4 hostnames
  every launch; DNS failure = DHT dead. Persist last-known DHT peers
  (mainline supports bootstrap from saved nodes) — also reduces
  dependence on the 4 well-known hosts.
- `search.rs` is a clean thin layer; inherits all above via
  `lookup_info_with_timeout`. No change needed beyond ranking.

## 7. Accept-enough contact — transport side

Transport must not gate contact acceptance on a live dial: identity
frame + handshake Initiate are queueable payloads; the failure mode
today is they are sent once to a possibly-stale addr and the queue
waits on a dial that never refreshes (§1/§5). Required transport
contract for the app/messaging slices: `send_to` result distinguishes
Delivered / Queued-NoRoute / Failed-Permanent, NoRoute triggers
DHT-fresh + mDNS + canonical-LAN re-dial ladder, and an incoming
Initiate from any addr **updates the peer's known addrs from the
connection's observed path** (accept = route learned). That last one
is free today and missing: `IncomingFrame` (`protocol.rs:120-125`)
carries only peer id + payload, not the observed remote socket —
add `remote_addr: Option<SocketAddr>` from `connection.paths()`.

## Priority order for applier

1. endpoints.rs + lib.rs hunk; dht shrink-to-fit + diagnostics; node timeouts. (P0, small)
2. Canonical port bind + advertise_port; merge cap; mDNS port-0 refusal + ServiceRemoved. (P0/P1)
3. protocol multi-stream accept + incremental frame read. (P1, enables conn reuse)
4. Invalid→NetworkOnly retry; republish 900 s; outcome ranking. (P1)
5. Design-level (needs owner/app slice): srflx via peer-observed addr + opt-in STUN, hole-punch window on wake, per-peer connection reuse + keep-alive, dial-failure refresh ladder, IncomingFrame remote_addr. (P0 for mobile-data WAN, larger)

Honest limits: no live DHT/NAT test possible from this VM (UDP egress
sandbox-blocked, as dht.rs module docs note); NAT claims are from code
+ iroh 1.5 API inspection, not device proof. Two-phone test remains
the verdict: same-WiFi, WiFi↔mobile, mobile↔mobile, restart-one-side
(port stability), airplane-mode toggle (addr change republish).
