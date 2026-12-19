# p2p relay + node deep audit (2026-12-19)

Scope: `crates/aether-p2p/src/{relay,relay_router,node,endpoints,protocol,transport}.rs`,
with the app wiring in `crates/aether-app/src/relay_forward_app.rs` read for context.
Build-fix only; no feature removed, no cap lowered for legitimate use.

## Blockers fixed

1. **Dial relay-URL injection (node).** `Node::connect_from` copied every
   relay URL from the peer's `EndpointAddr` into the dial set. iroh's relay
   transport connects to relays outside the configured map, so an invite /
   DHT record could route connection metadata through an attacker's relay
   even when the user chose a user-run relay or n0's. Now
   `relay_url_allowed` filters by mode: Local/DHT none, Custom only the
   configured relay (canonical comparison), n0 only the default map.
2. **Relay URL credential leak (node).** `relay_map_for` echoed the supplied
   URL in errors and accepted userinfo/query/fragment. Errors no longer echo
   the URL; userinfo/query/fragment are refused.
3. **Capability misbinding (node).** `publish_dht_user_data` published any
   capability segment; the segment encodes no endpoint id, so readers bind
   it to us. A capability naming another relay, or already expired, is now
   refused (previous record kept).
4. **Duplicate parallel dials (node).** Parallel sends to one peer each
   dialed and overwrote each other's pooled connection. Per-peer
   single-flight dial locks (weak table, pruned) make concurrent senders
   share one dial (queued waiters also share its failure, so a dead peer
   does not serialise N connect timeouts); different peers still dial
   in parallel.
5. **Closed-session id reuse (relay).** A bound session id could be rebound
   immediately after close; fresh replay windows would accept captured
   datagrams from the closed session, and a late `Closed` could tear down
   the new session at the app layer. Active sessions are tombstoned for
   24 h on every removal path; pending decline/expiry retry stays allowed.
6. **Invite flooding per target (relay).** Pending invites were capped per
   initiator only, so many initiators could fill a target's session budget
   with unanswered invites. The same bound now applies per target.
7. **Forged `Bound` adoption (relay client).** `RelayClient::on_control`
   recorded caps from any `Bound`, even for a session never bound/accepted.
   `bind_frame` (now `&mut self`) and `accept_frame_for`/`note_invite`
   record pending sessions; unknown-session `Bound` is ignored.
   **App follow-up:** `relay_forward_app.rs` still uses the static
   `RelayClient::accept_frame` and does not verify
   `session.relay == sender` for `Bound`/`Reject`/`Closed`, nor the
   datagram direction bit against the session role. The p2p half is fixed;
   the app half needs the same checks before relay is trusted end-to-end.
8. **Invalid capability advertisement/ranking (relay).** Public fields let
   callers construct capabilities `RelayCapability::new` would refuse;
   `combine_user_data` published them and `rank_relay_candidates` ranked
   them. Both now validate.
9. **Planner duplicate attempts (relay).** `FallbackPlanner` tried a
   duplicated relay candidate repeatedly (10 s + invite cooldown each).
   Candidates are deduped.
10. **Sealed datagram cap bypass (relay).** `RelayPeerSession::open`
    checked ciphertext length against the whole-datagram cap, letting a
    directly constructed datagram exceed it by the header; sub-overhead
    ciphertexts also passed to AEAD. Both now refused up front.
11. **IPv4-embedding filter bypass (endpoints).** Only `::ffff:a.b.c.d`
    was classified as the embedded IPv4. NAT64 `64:ff9b::/96` and
    IPv4-translated `::ffff:0:0/96` now classify as embedded;
    local-use NAT64 `64:ff9b:1::/48` is unusable.

## Verified sound (no change)

- Relay service consent/audience/blocklist/metered/expiry gates on
  register/bind/accept/keepalive/datagram; target must accept; control
  frames that are relay→peer statements are ignored from peers.
- Token buckets: fractional refill, atomic session+global consume,
  rate-limited datagram does not burn its sequence number.
- Sealed datagrams: directional keys, header as AAD, replay window marks
  only authenticated datagrams, reflection rejected.
- Node bind: canonical port with ephemeral fallback, STUN reflexive only
  published on canonical bind, DHT failure reported honestly, dial gate.
- Protocol admission: global/per-peer connection caps, per-connection and
  global stream caps, slow-loris read/write timeouts, observed-address map
  bounded with oldest eviction.

## Remaining known limits (not fixed here)

- Relay feature scope (messaging vs calls) is discovery/advisory only:
  `Bind` carries no feature and datagram kind is sealed, so the relay
  cannot enforce it. Target accept is the real consent gate.
- Presence registration is open to any non-blocked peer (needed so a
  contact can invite a non-contact target); a Sybil flood can fill the
  presence table. Audience-scoped presence priority is future work.
- Presence oracle: an admitted initiator can learn whether a target is
  registered (`TargetOffline` vs invite). Already documented in code;
  contacts-only audience is the mitigation.
- App-layer relay session handling (item 7 follow-up), plus app capability
  `load_percent` always advertised as 0 instead of `RelayRouter::load_percent`.
- Inbound memory worst case is bounded but large (1024 connections ×
  16 MiB receive window); tightening trades against the unlimited
  directive and needs an owner decision.
- Observed peer addresses never expire; a stale IP is dialed (QUIC auth
  prevents impersonation, cost is a timeout + metadata to the new holder).
