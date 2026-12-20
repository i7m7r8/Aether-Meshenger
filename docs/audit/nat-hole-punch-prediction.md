# NAT traversal: simultaneous open + port prediction (2026-12-20)

## Gap found
- STUN probed 3 servers but kept only the first reflexive sample and
  discarded the rest, so the NAT's external-port allocation step was
  never learned and only one reflexive address was published.
- Dialing used exact + canonical-port candidates only: behind
  symmetric NAT/CGNAT the published reflexive port's filtering admits
  only the STUN server, so a one-sided dial could never punch.
- No port prediction / spray existed anywhere in the tree.

## Fix (aether-p2p)
- `stun.rs`: 6 public STUN servers (Google x2, Cloudflare, Twilio,
  Sipgate, Ekiga); collects up to 4 reflexive samples within a 600 ms
  grace; `infer_allocation` classifies Preserved / Sequential(step) /
  Random / Unknown; `Reflexive` carries all samples + allocation.
- `node.rs`: publishes every sample as an external address (DHT
  record), so the dialer can infer the allocator step itself;
  `port_allocation()` accessor for diagnostics.
- `endpoints.rs`: `with_predicted_port_variants` — step inference from
  same-IP sample ports (single sample assumes step 1), window
  +24/-8 steps, cone/canonical and private/LAN never sprayed, capped
  at MAX_DIAL_ADDRS.
- `node.rs` connect: two-phase dial. Phase 1 (40% of budget) exact +
  canonical candidates; phase 2 predicted-port spray. The peer's
  mapping toward us — created when it dials us for presence, a
  message, or a call offer (the simultaneous-open half) — sits a
  small allocator step past its published samples, so a sprayed QUIC
  Initial lands on the exact mapping it opened toward us. Exact-first
  keeps cone peers and shared-CGNAT neighbours free of spray traffic
  when the direct path works.

## Honest limits
- Random-allocation symmetric NAT on both sides still cannot be
  predicted reliably; peer-relay / DHT mailbox remain the fallback.
- Spray only helps when the peer also dials us around the same time
  (presence heartbeat / message / call signalling provide this while
  both apps run). A fully offline peer is reached via DHT mailbox.
- Device proof owed: two phones on different mobile-data networks
  (CGNAT both sides), message + call connect without LAN.

## Verification
- `cargo test -p aether-p2p --lib -- stun endpoints predicted
  allocation`: 12/12 pass, including new allocation-inference and
  predicted-spray tests.
- Clippy all-targets currently blocked by a parallel agent's
  in-progress `dht.rs` compile errors (not this slice); CI verdict.
