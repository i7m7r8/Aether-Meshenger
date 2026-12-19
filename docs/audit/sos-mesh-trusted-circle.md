# Emergency SOS mesh broadcast + trusted circle

Innovation slice, 2026-12-19. No solo push; integrator owns
fmt/clippy `-D warnings`/workspace test + manual CI.

## What it is

Signal/Telegram/Jami have no built-in emergency broadcast.
Aether now does, serverless:

- **Trusted circle** (Contacts page): contacts the user
  explicitly chose, no size cap. Managed from the selected
  contact ("Add to trusted circle"), listed in the SOS
  panel, persisted in the encrypted store (`sos_circle`).
- **Send SOS**: kind chips (medical/fire/accident/disaster/
  safety/other) + optional note + one big button. The alert
  is hybrid-signed (Ed25519 `verify_strict` + ML-DSA-65)
  over kind/note/location/expiry; a real GPS fix is attached
  when the platform gives one within 5 s, otherwise the
  status line says no location was attached — never a
  fabricated position, never a 20 s fix delay.
- **Mesh relay**: circle members with relay on (default,
  explicit toggle + note) forward the signed alert to their
  circle with one hop spent (default budget 3 hops).
  Overlapping circles mesh the alert outward with no server.
  A relay cannot rewrite kind/note/location/expiry — the
  signature covers them; only `hops_remaining` is unsigned.
- **Receive**: signature verified; bound to the known
  contact key when the origin is known, labelled unverified
  when not (carried key = continuity, not identity).
  Blocked senders/origins dropped. Dedupe by alert id across
  mesh paths; per-origin flood bound (6 new/hour/book) so a
  prank/compromised peer cannot siren a mesh. Global banner
  on every page (below screen lock) + system notification
  bypassing per-chat mute/notification profiles, never a
  block.
- **Ack**: "I'm responding" sends a signed ack to the origin
  when a direct path exists; origin banner counts
  acknowledgers. No direct path = honest status, chat is
  the fallback.
- **Cancel**: origin-signed "I'm safe", fanned out and
  relayed like the alert; cancel-before-alert tombstones
  stop a slow-path alert resurrecting. Only the origin key
  can cancel.
- Capability id `sos_mesh` advertised for negotiation.

## Honest limits

- Delivery needs a reachable circle member (directly or via
  relaying circles). No network path = nothing leaves the
  phone; the status line reports the exact queued count
  (empty circle / nobody reachable say so).
- Relayed alerts reveal to each relay's circle that the
  alert passed through that relay, and the origin name/note/
  location are readable by everyone it reaches — that is
  what an SOS is for, and the UI note says relaying is
  visible. Do not put secrets in the note.
- A stranger-origin alert is only continuity-verified; the
  banner labels it unverified. A known-contact origin is
  key-bound.
- Ack has no mesh return route yet: direct path only.
- Not a replacement for calling emergency services; UI
  note says so.
- Two/three-phone device proof owed: circle send, relay
  hop to a non-circle phone, ack count, cancel clearing a
  relayed banner, GPS attach, BN labels.

## Ack return route + DHT mailbox (2026-12-19, later slice)

- **Ack mesh return route**: `SosAck` now names its target
  origin (signed) and carries an unsigned hop budget
  (default 16). Each book record remembers the peer the
  alert first arrived from (`received_from`); relays forward
  a new ack back along that parent link (`SosBook::ack_route`),
  dedupe by acknowledger stops loops, and the acknowledger
  tries direct → parent link → mailbox. Retargeting an ack
  breaks its hybrid signature.
- **DHT mailbox SOS + seeding helper** (`aether_messaging::sos_mailbox`,
  `dht_mailbox_app::deposit_sos`): alert/cancel copies for
  circle members not reached live (relays seed onward the
  same way), and acks with no live route, are deposited as
  `MailboxPayloadKind::SosFrame` payloads in the recipient's
  pairwise DHT mailbox — AEAD chunks + sealed manifest,
  BEP 44 records on public mainline nodes, manifest last,
  tombstone ack on fetch. The recipient's normal mailbox
  poll (60 s, current + previous epoch, DHT discovery on)
  fetches it into the exact live SOS handler, so an SOS
  surfaces when the recipient comes online even if the
  sender is offline by then. The storage-check helper
  (`dht_storage_check::ensure_seeded`, keeper tick in
  `dht_mailbox_app`) verifies the deposit and instantly
  re-seeds on loss/thin replication/churn age/near expiry,
  until tombstone ack or the alert's own expiry; seed +
  health persist encrypted and paint the constellation
  DHT storage health line. Owner directive 2026-12-19
  (latest): instant send, receiver sees it on coming
  online, sender may be offline, public DHT/FOSS
  BitTorrent nodes are the store, expiry auto-seed.
  Capability id `sos_mailbox` (already advertised).
- Honest limits: BEP 44 deposits live on volunteer nodes
  and expire with churn (hours); the keeper re-seeds only
  while the sender/relay app is online periodically, so a
  long-offline sender can still lose copies. Deposit needs
  DHT on + an established session with the member; status
  counts are live-reached + deposit-queued eligibility,
  never "delivered". Compile/test not locally proven
  (parallel build-lock contention); manual CI is the
  verdict.
  Two-phone proof owed: offline recipient + sender goes
  offline → recipient online sees SOS; ack via relay parent
  link; ack via mailbox.

## SOS location accuracy audit (2026-12-19, later slice)

Verified good: only a real platform fix is attached (mock
locations refused in `GpsFixHelper`, last-known fix ≤30 s on
the monotonic clock, best-fix convergence with GPS preferred
unless network is >2× more accurate, early exit at ≤20 m);
accuracy is ceiled, never understated; coordinates are
integer e7 (~1 cm quantisation, negligible) and inside the
hybrid signature, so a relay cannot move the point; the
notification shade never carries coordinates.

Fixed in this slice:

- **Receiver-side accuracy bound.** `SosLocation::validate`
  checked coordinates only: a crafted signed alert claiming
  ±0 m (perfect position) or ±4 billion m passed and the
  banner printed it. Now 1..=100,000 m (the live-location
  ceiling) is enforced on receipt and in `from_fix`, with
  tests both ways.
- **Banner staleness/quality honesty.** Coordinates are as
  of send time and a relay/mailbox delivery can surface
  hours later, but the banner showed them as current. It
  now states alert age ("sent 3 min ago", EN/BN), flags
  ≥500 m as "approximate area, not an exact point", and
  says plainly when no location was attached.
- **Sender status honesty.** Every fix failure read "no GPS
  fix in time" — including permission denied, location off,
  and desktop (no GPS). The real `LocationFixError` reason
  is now shown EN/BN, and a successful attach reports its
  ± radius so the sender knows the quality they sent.

Remaining honest limits (not fixed here):

- Fix source (GPS vs network), fix timestamp and altitude
  are dropped: `SosLocation` carries none of them, and the
  Java helper does not return fix age, so stated accuracy
  does not include movement since a ≤30 s-old last-known
  fix (walking ≈40 m, vehicle much more). Adding them is a
  signed-wire change needing a version/capability gate.
- One-shot location: no fix within 5 s = alert without
  location and no follow-up when a fix lands later; a
  moving sender's point never updates during the 2 h TTL.
  A signed location-update frame is the proper fix.
- Android accuracy is a ~68% confidence radius; "±X m"
  reads as a hard bound. Banner copy does not explain this.
- No copy/open-in-maps action on the banner coordinates —
  a responder transcribes them by hand.
- Compile/test not locally proven (parallel build-lock
  contention); manual CI is the verdict. Device proof owed:
  coarse network fix banner, permission-denied status,
  mailbox-delivered old alert age label.

## SOS signed location update frame (2026-12-19, later slice)

Supersedes the two "remaining honest limits" above about
one-shot location and the dropped fix timestamp.

- **Core** (`aether_messaging::sos::SosLocationUpdate`,
  frame kind `sos_location_update`, capability
  `sos_location_update`): origin hybrid-signed like the
  alert (everything signed except `hops_remaining`), with
  a monotonic per-alert `sequence` (alert's own point =
  0), the fresh `SosLocation`, the fix's measurement time
  `fix_millis`, issue time, and the alert's own expiry
  signed in — an update can never extend the alert.
  `verify_for` binds alert id + origin + origin key +
  expiry + issued-inside-lifetime + fix not predating the
  emergency (120 s last-known slack); `validate` enforces
  sequence ≥ 1, the 1..=100,000 m accuracy bound, fix not
  after issue, no future dating, alert not expired.
- **Book** (`SosBook::record_location_update` →
  `SosUpdateDecision`): highest sequence wins, replay /
  out-of-order older updates are `Stale` and never roll
  the point back; wrong-key updates are `WrongOrigin`;
  cancelled alerts (record or tombstone) reject updates;
  a 5 s minimum interval between applied updates bounds
  a buggy/compromised origin flooding the mesh (app sends
  ≤1/min). An update that outruns its alert is held
  pending (first signing key wins for that alert id,
  1,024-entry anti-DoS cap with soonest-expiry eviction)
  and applied on the alert's arrival only if
  `verify_for` passes — a stranger pre-positioning a
  point for a real alert id is discarded then, never
  shown. `SosRecord::current_location()` returns the
  newest point + its fix time; new fields are
  `serde(default)`, old books decode.
- **Fix timestamp plumbing**: `GpsFixHelper` now returns
  `Location.getTime()` as a sixth double;
  `android.rs` decodes 4/5/6-element arrays (older helper
  = unknown, never invented); `LocationFix::fix_millis`
  (manual fixes never carry one, snapped shares keep it).
- **App** (`sos_app::tick`, called from the node-task
  poll): while my SOS is live, a worker takes a fresh
  fix about once a minute (first retry ~15 s after
  sending when the alert left without a fix, 15 s GPS
  wait) and fans the signed update to the circle. No fix
  = no update, previous point stands. Cancel/expiry
  stops it (liveness re-checked after the GPS wait,
  before signing). Receivers verify, apply, repaint the
  banner (point + "location updated" + fix age EN/BN)
  and relay like the alert; the notification does not
  re-sound every minute. My own banner states the
  current point's fix age or "no location attached yet".
  Inbound gate exempts `sos_location_update` like the
  other SOS kinds (blocked senders still dropped).
- **Tests written** (core): point moves + replay/older
  sequence never rolls back, tamper breaks signature,
  impostor key rejected in `verify_for` and book, rate
  bound + recovery, cancel kills updates, update-before-
  alert applies on arrival, forged pending discarded,
  cancel-tombstone-first rejects, validation (sequence
  0 / ±0 m / expired / extended expiry / pre-alert fix)
  and frame round-trip.

Honest limits: updates only flow while the sender's app
runs and at least one circle member is reachable live
(same delivery honesty as the alert; no mailbox deposit
in this slice). A stationary sender still spends one
GPS fix a minute while the SOS is live — deliberate,
the point's freshness is the feature; it stops on
cancel/expiry. Fix source (GPS vs network) and altitude
are still not on the SOS wire. The alert's own attached
point still ages from issue time (its fix can be ≤30 s
older); only updates carry exact fix time. Older builds
ignore the unknown frame kind. Compile/test not locally
proven (parallel build-lock contention); manual CI is
the verdict. Two-phone proof owed: send SOS indoors (no
fix) → walk outside → receiver banner gains the point
~15–60 s later with fix age; moving sender's point
tracks each minute; cancel stops updates; relay-only
third phone receives updates; BN banner at 360 px.
