# Public DHT relay-volunteer swarm discovery (2026-12-20)

Owner report: connection page showed 0 relay volunteers known
although public DHT / FOSS BitTorrent nodes were directed.
Root cause: volunteer discovery only read signed pkarr
capability records of already-accepted contacts (one per
30 s tick) plus live encounters. With no accepted volunteer
contact, the known count was structurally 0 — there was no
public discovery at all.

## What now runs

- `crates/aether-p2p/src/relay_discovery.rs`: volunteers
  `announce_peer` (BEP 5) under a rotating hourly swarm
  infohash on the public mainline DHT (same bootstrap routers
  as rendezvous/pkarr). The announced port is the discovery
  socket's STUN reflexive port (probed from that socket,
  re-probed every 45 s to keep the NAT mapping alive).
- Lookup: `get_peers` on previous/current/next epoch
  infohashes, then a UDP probe to each candidate (cap 64).
  A volunteer replies with a statement signed by its endpoint
  key (endpoint id, capability, dial addresses, expiry, probe
  nonce echo). Only `verify_strict`-valid, unexpired replies
  become relay candidates; poisoned DHT answers waste a probe
  and nothing else. Replies are rate-limited per source IP
  (amplification guard).
- App wiring (`relay_forward_app::tick`, background tasks so
  the node loop never waits on DHT): volunteering starts the
  responder, sets the advert, announces every 5 min;
  use-help looks the swarm up every 2 min, records verified
  volunteers in the helper book (map shows them) and notes
  them as candidates. Presence registration widened to the
  top 16 ranked candidates so both endpoints of a pair
  register with common volunteers.
- Audience: volunteering is now public (`RelayAudience::Anyone`,
  blocked contacts excluded, policy caps enforced relay-side).
  The target must still accept every invite, and only an
  accepted-contact initiator's invite is accepted by the
  target app.

## Honest limits

- A volunteer behind random-allocation symmetric NAT may be
  unreachable for discovery probes; contacts can still find it
  via its signed pkarr capability.
- Announcing reveals the volunteer's IP + volunteering to the
  DHT and to probers. That is inherent to a public swarm and
  happens only with volunteer consent on (default on, battery
  /metered pause still applies).
- Discovery finds volunteers; a relay session still needs both
  endpoints online and registered with a common volunteer.

## Verification

- `cargo test -p aether-p2p relay_discovery`: 3/3 pass
  (infohash rotation, signed reply + forgery/nonce/expiry
  rejection, responder advert gating + rate limit).
  Socket-level loopback UDP is blocked in the build sandbox
  (sendto EPERM), so probe transport itself is device/CI
  proof owed: two phones, volunteer on one, other shows
  ≥1 verified volunteer within ~2 min and a CGNAT message
  binds through it.

## Tiered volunteering (2026-12-21, DIAL_FAILED first contact)

Root cause of "no relay carry when dial fails": volunteering
was gated by the single `may_help_peers` battery flag, which
is false on every metered link. Mobile data is metered, so
no phone on a carrier network ever volunteered, announced on
the swarm, or published a relay capability — the swarm was
empty exactly where CGNAT makes relay necessary.

Fix: two tiers (`VolunteerTier` in `relay_forward_app`,
`may_help_signalling` in `battery_node`).

- Full: unmetered + energy to spare; messaging + call media,
  generous default policy (unchanged).
- Signalling: metered and/or Saver; messaging features only,
  hard-capped policy enforced relay-side (16 sessions,
  64 KiB/s per session, 256 KiB/s aggregate, 16 MiB / 1 h
  per session, `allow_on_metered`). Carries identity,
  handshake, bundle, contact request/accept and small
  sealed messaging — a few KiB per first contact.
- Off: consent off, explicit battery-saver, critical
  battery, or offline. The user switch is never flipped.

Also: housekeeping tick 30 s → 10 s (publish/announce keep
300 s clocks), presence registration top-16 → top-32 and
immediately on swarm discovery (not next tick), bind
timeout 25 s → 12 s, relay cooldown 10 min → 2 min,
encounter-learned candidates advertise the signalling
floor instead of unverified full rates, and the settings
status line names our own tier.

Honest limit unchanged: relay needs a third online
volunteer both sides can reach and have registered
presence with. Two phones alone cannot relay for each
other (the target is excluded as its own relay); with no
other Aether user online, first contact still depends on
direct dial / DHT mailbox paths. Device proof owed: three
phones (or two + one volunteer) on mobile data, dial
failing, contact request binds through the volunteer.
