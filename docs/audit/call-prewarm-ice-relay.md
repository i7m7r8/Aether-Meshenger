# Call instant prewarm / ICE / relay audit

Date: 2026-12-20. Scope: outgoing 1:1 call tap latency —
session, route, volunteer relay bind, ICE pre-gather.

## Already present (verified in code)

- Chat-open warm (`warm_call_for_peer`): session establish,
  pooled QUIC dial, `dial_relay_for_call` volunteer bind,
  audio+video peer connections with offers pre-created and
  trickle candidates buffering in a 32-slot channel
  (overflow spawns a waiter, never drops, never stalls
  gathering — `aether-media` `on_ice_candidate`).
- Tap path (`start_call_with_kind`) takes the warm entry
  (`take_warm_call`, peer+kind+TTL checked) and skips PC
  creation/track setup/offer creation; relay tap arms in
  parallel with the offer dial, silent for 3 s unless
  always-relay, never relays before answer.
- Warm pool tick keeps sessions + pooled connections warm
  for all accepted contacts; early-ICE buffering covers
  candidates arriving before the answer PC exists.

## Gaps found and fixed in this slice

1. **Stale warm slot**: TTL was 90 s with no refresh, while
   CGNAT UDP mappings idle-expire in ~30 s. A chat open for
   minutes held dead srflx candidates and the tap silently
   fell back to cold gather. Fix: warm thread re-gathers
   every 40 s (bounded, 20 rounds ≈ 13 min), re-dialing the
   pooled connection and re-binding relay each round.
2. **Slot overwrite race**: opening chat A then B quickly
   could install A's offers last. Fix: generation counter;
   stale threads neither install nor refresh; `clear_warm_call`
   bumps it so in-flight threads cannot resurrect entries.
3. **Serial warm**: session establishment (DHT lookup +
   handshake, seconds) blocked ICE gathering; audio gather
   blocked video gather. Fix: session/route/relay on a side
   thread; both kinds gather concurrently via `JoinSet`.
4. **Partial warm discarded**: one kind failing re-gathered
   both. Fix: only missing kinds gather; install merges and
   keeps a still-fresh kind.
5. **Calls-tab call-back cold**: warm only triggered on chat
   open. Fix: opening the Calls tab pre-warms the most recent
   direct peer (accepted/not-blocked gating unchanged).
6. **Network change left chat cold**: watchdog cleared the
   slot with no re-warm. Fix: re-warm last intent peer on
   the new network.

## Honest limits

- "Zero ms" is not physical: tap-to-ring still pays offer
  frame RTT + callee wake. Prewarm removes local setup
  (session, dial, relay bind, ICE gather) from the tap.
- Incoming answer is not prewarmed: PC/answer are built at
  accept (early ICE is buffered, pipeline starts then).
  Pre-building at ring time is a follow-up; it must not
  open mic/camera before accept.
- Group calls have no warm slot (per-member legs gather at
  start); warm pool still keeps their sessions/connections.
- Refresh loop is bounded (~13 min per intent) for battery;
  a chat left open longer re-warms on re-open / network
  change / Calls-tab open.
- Device proof owed: chat open >2 min → call tap rings
  without gather delay; Calls tab → call-back instant;
  WiFi→mobile switch with chat open → call still instant;
  hard-CGNAT pair media via prebound volunteer relay.
