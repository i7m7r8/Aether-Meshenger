# Connection watchdog — instant reconnect on network change

Gap found: nothing reacted to a network change. The STUN
reflexive address was probed once at bind and published in
the DHT record for the whole session; pooled QUIC
connections stayed bound to the dead path until a
stream-open timeout; presence heartbeat, queue flush and
DHT announce ran on 45 s / 15 s / 15–30 min cadences. A
WiFi→mobile handover therefore meant missed/delayed
messages and calls for minutes.

Fix:

- Watchdog in the node poll (`connection_watchdog_changed`,
  sampled at most 1/s): fingerprint = platform network
  kind + metered + sorted local IPv4 set. Change fires
  once per 3 s cooldown (flap-safe; a suppressed change
  keeps the old fingerprint so a further change still
  fires after the cooldown).
- On change, instantly: pooled QUIC connections dropped
  (`Node::on_network_change`, next send redials on the new
  path), STUN re-probed in the background and published
  external addresses swapped (stale samples removed;
  unanswered probe withdraws them rather than advertising
  a dead address), rendezvous announce clocks forgotten
  (`force_reannounce`, next tick re-announces from the new
  network), battery schedule re-evaluated, presence
  heartbeat sent at once, offline queue flushed at once,
  DHT mailbox wake-poll + burst.

Limits: detection is poll-based (~1 s sample + 2 s
interface cache), not an Android `NetworkCallback` —
no Java glue was added. In-flight call media still relies
on ICE restart / peer-relay; the watchdog fixes
signalling, messaging and reachability. Device proof owed:
WiFi→mobile-data switch mid-conversation, message + call
connect without waiting, DHT record shows new reflexive.
