# Nostr WSS relay replacement of the public torrent DHT — 2026-12-26

## Directive

Owner directive, 2026-12-26: the public torrent / BitTorrent
Mainline DHT is **fully replaced** by Nostr WSS relays for
rendezvous/discovery, username lookup, first-contact deposits and
the offline mailbox. This is a replacement, not an addition: no
DHT fallback remains in the transport core. Live message/call
traffic still goes peer to peer over iroh QUIC; there is still no
Aether-operated server, account system or phone-number identity.

Transport core landed in commit `b6ecc8e` ("Replace public torrent
DHT with Nostr WSS relays (transport core)"): new relay pool in
`crates/aether-p2p/src/nostr.rs`, with `rendezvous.rs` and the
`dht.rs` endpoint-discovery facade rewritten over it, and the
BEP5/BEP44/pkarr/mainline and BEP32 (dht6) code removed. Caller,
settings/UI and remaining slices follow separately; this document
records the design and its honest limits, not device proof.
Nothing here is "proven" until the owner's two-phone test passes
on a delivered build.

## Design

### Relays

Eight default public relays, run by independent operators:

- `wss://relay.damus.io`
- `wss://nos.lol`
- `wss://relay.primal.net`
- `wss://relay.snort.social`
- `wss://relay.nostr.net`
- `wss://nostr.mom`
- `wss://offchain.pub`
- `wss://nostr.oxtr.dev`

Custom relays configured in Settings **replace the default list
as a whole** (they are not merged with it); an empty custom list
means the defaults. Whoever runs the configured relays is who
holds the sealed records — choosing custom relays is choosing
that operator.

### Events

Records are NIP-01 signed events of **regular (stored)** kinds:

| Kind | Use |
|---|---|
| 1078 | Mutable record (identity / deposit / mailbox chunk) |
| 1079 | Rendezvous announce (candidate addresses) |
| 1080 | Immutable record |
| 1081 | Signed endpoint record |

Regular kinds are a deliberate choice, not an oversight.
Replaceable/addressable kinds were rejected: relay replacement
for those kinds keys on `created_at` seconds, so a squatter who
can derive a public slot could publish a newer event for it and
evict the genuine record. Regular events keep every version;
the client selects the highest inner sequence number, which
preserves the exact semantics the old BEP44 slot had.

- **Author keys:** per-slot derived secp256k1 keys (BLAKE3
  `derive_key` from the slot seed + topic). Never the seed
  itself, never the identity key — no cross-protocol key reuse,
  no identity-key leak to relays.
- **Topic tags:** hashed only. Lookup cannot derive the author,
  so queries filter by hashed topic; authority is the inner
  signed/sealed envelope, verified on read. A relay cannot forge
  a record.
- **Payloads:** sealed / inner-signed and opaque to relays.
  Relays never see plaintext.
- **Expiry:** a NIP-40 `expiration` tag is set on events, but
  expiry is **advisory**. A relay may delete at expiry, keep
  events longer, or drop them earlier; retention is operator
  policy, not a protocol guarantee in either direction.
- **Record cap:** record values are capped at **8192 bytes**
  (raised from the DHT-era 1000). Larger payloads are chunked
  across records, so large media still means many records.

### Quorums

- **Publish:** an event is sent to every configured relay; the
  `OK` count is the receipt. A publish is **healthy only with
  OKs from at least 5 relays**; fewer is degraded, and zero is
  failure — the UI must not present degraded as delivered.
- **Lookup / absence:** "not found" is claimed only after
  `EOSE` answers from a quorum of relays (two-thirds of the
  configured list, minimum 3, capped at the list size — 6 of
  the 8 defaults). Fewer answers means **unknown**, never
  absent. This preserves the distinction the DHT path made
  between "no record exists" and "the network did not answer".

## Honest limits

- **This is federated third-party storage, not zero
  infrastructure.** There is no Aether server, but the records
  are stored, by someone, on relay servers. Any "no server /
  nothing is stored anywhere" wording is false and was removed
  from README.md, README.bn.md, ARCHITECTURE.md and
  docs/DECENTRALIZED_NETWORK_ROADMAP.md in this change.
- **Metadata:** a relay sees the connecting IP, timing, event
  kind, hashed topic tag and event size for publishes and
  queries. Hashed topics and per-slot author keys limit
  linkability; they do not make this anonymous, and a relay (or
  an observer of several relays) can correlate timing/size.
- **Retention and availability are operator policy.** Relays
  can drop, delay, refuse or keep events past the advisory
  NIP-40 expiry; free public relays can change policy, require
  payment/auth, rate-limit, or disappear. The 8-relay default
  list and the ≥5-OK / EOSE-quorum rules degrade honestly, but
  they are not a delivery guarantee.
- **Censorship surface changed, not vanished.** Relay domains
  can be blocked by a network censor in a way DHT bootstrap
  could not, and vice versa; custom relays are the user's
  escape hatch. No bypass guarantee is claimed.
- **Force-stop wake is unchanged.** A deposit sitting on relays
  does not wake a force-stopped app; wake still depends on the
  existing push/distributor path and its limits. The relay
  switch neither fixes nor worsens that.
- **Historical documents stay historical.** Release notes under
  `docs/releases/` and the older audit files in `docs/audit/`
  describe the DHT-era design as it was; they were not
  rewritten. Where they say "DHT", read them as history, not as
  the current transport.

## What still needs proof

- Two-phone contact request → accept → message → call on a
  delivered build, over real networks (including the owner's
  CGNAT connection), with relay publish/query receipts visible.
- Behaviour when some/all default relays are unreachable,
  refuse events, or return no EOSE (unknown vs absent in UI).
- Custom-relay replacement end to end in Settings, and that no
  default relay is contacted once a custom list is set.
- Deposit fetch after sender-offline, and re-publish before
  advisory expiry, against real relay retention.
