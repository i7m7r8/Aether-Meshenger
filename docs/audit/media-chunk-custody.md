# Media chunks over peer relay (no offline custody)

Conflict found while implementing: a parallel slice deliberately
removed offline store-and-forward custody — Aether is online P2P
only, legacy custody state is purged on load and legacy
store-forward frames are dropped (`relay_forward_app.rs` module
docs). Re-adding carrier custody would revert that design, so
this slice instead closes the same media gap on the live path:

Gap: `dial_relay_for_message` relayed only the message envelope.
A queued media message whose direct path failed but whose peer
was reachable through a consenting relay delivered the row
without header/chunk frames — unreconstructable media.

Now (`relay_payloads` in `relay_forward_app.rs`):

- One live relay session carries, in direct-send order, the
  sealed media header + every chunk frame, then the envelope —
  both on the already-bound fast path (one datagram per frame,
  sequence incremented per frame) and as `queued_payloads`
  flushed on `Bound`.
- File size is unlimited: more chunk datagrams in the session,
  never a size refusal. Each sealed chunk frame fits one relay
  datagram (1 MiB limit); a frame that somehow exceeded it
  refuses the relay attempt instead of truncating.
- Missing or hash-mismatched local media relays nothing rather
  than faking an envelope-only delivery. View-once and
  disappearing expiry ride the header exactly as direct send.

Honest limits: relay helps only while both endpoints are online
(no offline mailbox, by design); relay session byte/rate policy
in `aether-p2p` still bounds a volunteer session; compile/test
not locally proven under parallel-agent lock contention —
integrated fmt/clippy/test + two-phone relay media proof owed.
