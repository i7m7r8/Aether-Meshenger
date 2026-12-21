# First-contact DHT deposit (CGNAT bootstrap)

Date: 2026-12-21. Trigger: two phones, DHT Connected, contact
request/message never sent — chip `DIAL_FAILED — dial to peer
failed`. Root: invite carries endpoint id + fingerprint only
(no keys); identity exchange + handshake needed a live dial or
a third volunteer relay; contact request is ratchet-encrypted
so it cannot precede the session; pairwise DHT mailbox secret
is the session handshake hash, so it cannot carry first
contact either.

## Design

Core: `crates/aether-messaging/src/first_contact_dht.rs`.
App wiring: `crates/aether-app/src/first_contact_app.rs`
(node-tick `tick`, throttled/coalesced, DHT-off = no-op).

1. **Signed identity record** — owner publishes a signed-only
   prekey bundle (identity keys + signed prekey, zero one-time
   prekeys: a public record cannot allocate OTPs per requester)
   + endpoint id, hybrid-signed, chunked over BEP 44 mutable
   items (manifest + ≤1000-byte chunks, hash-verified) under
   slot keys derived from fingerprint + kind + daily epoch +
   chunk index. Refreshed every 30 min while online. Fetcher
   verifies bundle signature, fingerprint == invite pin,
   freshness, no OTPs, owner signature over endpoint/expiry.
2. **Sealed Initiate deposit** — requester encapsulates to the
   record bundle (session trailer), initiates PQXDH, seals
   {sender identity, endpoint, Initiate frame, contact-request
   JSON} under a *separate* fresh signed-prekey encapsulation,
   hybrid-signed inside the seal, recipient-bound. Published
   into recipient inbox slot
   `hash(sender_fp || recipient_fp) % 8`, current daily epoch,
   republished every 5 min while pending (keeper + epoch
   rollover), wake ping after publish.
3. **Inbox poll/ingest** — recipient polls 8 slots ×
   current+previous epoch (15 s foreground / 120 s background),
   dedupes by deposit id (persisted, capped), unseals via
   prekey store, verifies signature + fingerprint pin + blocked
   + contact-frame sender/action, installs responder session
   via normal `accept_session`, surfaces request via normal
   contact gate (notification/banner/accept), deposits Respond
   back into requester inbox sealed to requester identity KEM
   (plus direct/relay attempt).
4. **Respond ingest** — requester completes handshake, clears
   deposit state, re-sends contact request + flushes queued
   mail; pairwise mailbox now works (same handshake hash).
   Stale Respond clears deposit state → fresh deposit next
   round. While a deposit is active this boot, direct
   re-initiation is suppressed (`deposit_active` check in
   `establish_peer_session_inner`) so it cannot overwrite the
   pending handshake; forced re-handshake still goes through.
   Persisted deposits from a previous boot are recreated fresh
   (pending handshake is in-memory only).

## Wire break

New wire only, no existing format changed: identity record
`AEFI01`, deposit `AEFD01`/`AEFP01`, chunk manifest `AEFC01`,
capability `first_contact_dht_deposit`. Old builds ignore the
new DHT records (they never poll those slots) and keep the
direct/relay path; both phones need this build for the deposit
path. Session wire unchanged (existing AEPI02 trailer);
deposit-built sessions are signed-only and flagged
`peer_used_one_time_prekey == Some(false)`, never silent.
Supersedes the 2026-12-19 online-only rule for this record
only; full OTP bundles still travel direct-only. Rendezvous
status text EN/BN updated to claim exactly this.

## Honest limits

- Slot keys are publicly derivable from the fingerprint (the
  requester knows nothing else): anyone can squat garbage with
  a newer seq. Garbage fails inner signature/hash and is
  `Invalid`; daily epoch rotation + previous-epoch fetch bound
  a squat. Determined re-squatting = availability denial of
  this path only, never impersonation. Direct/relay remain
  parallel paths.
- DHT retention best-effort (hours). Owner republishes record
  while online; requester republishes deposit while pending.
  Sender offline for good + recipient returns after
  current+previous epoch window → deposit gone, sender must
  return. No server guarantee exists to claim otherwise.
- Identity record reveals identity keys + endpoint id to
  anyone learning the fingerprint; deposit timing/sizes visible
  to storing nodes; sender identity is inside the seal.
- Spam: garbage deposits cost one decap + AEAD open each,
  bounded by 8 slots × 2 epochs, 8 ingests/round, dedupe.
  Unsealed deposits still face blocked + pending-incoming gate.
- v1 invites (no fingerprint) cannot use this path (nothing to
  address/verify against) — direct/relay only.
- Glare-won Initiate replies are sent direct/relay only (no
  deposit copy yet); crossed-request accept still heals via
  contact retransmit + pairwise mailbox once a session lands.

## Verification

- `first_contact_dht` unit tests: chunk codec tamper, identity
  record bind/tamper/expiry/OTP-refusal, Initiate seal/unseal,
  Respond seal/unseal, kind mismatch, slot spread/binding, and
  end-to-end deposit handshake (record → deposit → accept →
  Respond deposit → complete → same handshake hash → message
  both ways, signed-only flagged).
- Device proof owed: both phones same build, mobile data both
  sides, add by invite → request notification/banner on other
  phone with no dial → Accept → message ticks both ways.
  CI green is not the verdict.
