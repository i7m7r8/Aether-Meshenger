# DHT announce/lookup latency slice

Public mainline DHT only; no own DHT, no server. Goal: no
message/call delay waiting on rendezvous resolution.

## Delays found and fixed (`crates/aether-p2p/src/rendezvous.rs`)

1. **Multi-epoch lookup waited for the slowest epoch.**
   `lookup_peers_many` used `join_all` over previous/current/
   next epoch infohashes. An empty neighbouring epoch routinely
   burned the caller's whole 4 s timeout, so dialling waited
   seconds after the current epoch had already returned
   candidates. Now: first positive epoch arms a 400 ms grace
   for the others, then returns; cut-off epochs are detached
   so their answers still land in the lookup cache.
   `completed` stays false on a grace cut.
2. **Partial positive answers cached for the full 15 s TTL.**
   Early-exit lookups (`completed == false`) may hold only a
   poisoned first candidate; re-serving that set for 15 s hid
   the genuine announcer. Partial positives now cache 4 s
   (revalidate at half-life); completed positives keep 15 s.
3. **Negative cache hid just-online peers for 5 s.**
   Completed-empty TTL 5 s → 2 s, background revalidation at
   1 s, so a peer coming online is found on the next retry
   without retry loops hammering the DHT.
4. **Announce/publish PUT could stall 60 s.** `MAX_PUT_TIMEOUT`
   60 s → 12 s (per-request timeout is 900 ms; a healthy
   iterative put lands in ~1-2 s). One dead neighbourhood no
   longer stalls the sequential port/purpose announce chain
   for a minute before the app's 5 s retry can start.

## Not changed, stated honestly

- Either-family announce success can still mask an IPv4
  failure behind a weak IPv6 ack (return type is `Result<()>`;
  changing it is a cross-crate decision for the integrator).
- `invalidate_lookup` still has no dial-failure caller in the
  app; the shorter partial TTL bounds the damage meanwhile.
- Candidate ranking (`endpoints::rank_addrs`) untouched:
  input order is not freshness for every caller
  (`EndpointAddr` is a sorted set), so canonical-port
  tiebreak stays ahead of input order.
- Mainline DHT has no listen/push; presence/mailbox remain
  bounded polling + wake ping. Hard CGNAT both sides still
  needs port prediction or a consenting volunteer relay.

## Verification

- `cargo test -p aether-p2p --lib rendezvous -D warnings`:
  15/15 pass (cache decision test extended for partial TTL).
- `cargo fmt --all` clean; prepush guard run by integrator
  with the whole round (parallel slices in tree).
- Device proof owed: two phones, contact request/message/
  call latency after idle and network switch.

## 2026-12-21 verified peer, no session (screenshot)

Peer verified + DHT Connected both sides, message queued
"Waiting for secure session — contact request retrying" for
hours. Gaps found in candidate/dial path:

- Rendezvous refresh only spawned session establishment
  when the peer was *announcing* and we were the
  deterministic initiator. A pending-contact requester
  whose id sorts after the receiver's never initiated from
  refresh, and the receiver (who never added the
  requester) never initiates back. Empty-candidate rounds
  also skipped establishment entirely, so the known invite
  address + relay fallback were never tried from refresh.
  Fix: pending contacts establish on every refresh round
  regardless of announcing/tiebreak (glare handled on
  receipt, handshake-inflight bounds stacking).
- Merged candidate set unioned up to 128 stale known
  globals around ≤8 fresh candidates; dial budget burned
  probing dead churn. Fix: merged cap 16, exact dial set
  cap 32 (spray still derives from full ranked samples).
- Address ranking put canonical port ahead of freshness:
  stale `egress:42420` guesses buried fresh reflexive
  samples. Fix: freshness outranks canonical.
- Bootstrap relay with no known volunteer waited out the
  30 s relay tick for swarm discovery. Fix: kick discovery
  on the next node-loop tick (bounded by lookup clock).

Honest limit: with only the two phones online there is no
third volunteer (target/self excluded), so relay cannot
carry first contact; direct simultaneous dial + spray is
the route. Device proof owed on next APK.
