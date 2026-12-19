# Group-call invite accepted-contact gate

Date: 2026-12-19. Scope: incoming group-call invites
(`verify_frame_from`, `handle_group_call_frame` in
`group_call_app.rs`). This closes the follow-up left in
`one-to-one-call-security.md` ("no accepted-contact gate
was found on that path either"). No solo push —
coordinator integrates.

## Gap

1:1 offers gate on accepted-contact state
(`peer_may_call`); group invites did not. Anyone with a
session — and a contact request itself creates one, so
every pending / declined requester qualifies — could send
a hybrid-signed group invite naming themselves host and
this device on the roster, and it would:

- ring / take over the incoming-call screen, or banner
  as a waiting call over a live one;
- enter call history (ringing, waiting, and busy-missed
  paths all record);
- confirm the device is online via the busy-decline /
  flood-decline frames;
- make this device gossip-forward the invite copy to
  every roster member the host chose (presence leak to
  arbitrary peers, plus amplification), because gossip
  forwarding ran before the busy/flood decisions.

Blocked peers were already dropped upstream in
`handle_incoming_frame`; pending / declined / unknown
requesters were not.

## Fix

`group_invite_may_ring` applies the same rule as 1:1:
the host must be an accepted contact
(`crate::peer_may_call` — accepted in the contact book,
or a legacy non-blocked contact row with no book entry;
fails closed on a poisoned lock). Enforced twice:

1. In `verify_frame_from`, before hybrid signature
   verification and before the nonce is recorded — a
   stranger cannot burn Ed25519 + ML-DSA verifies, grow
   replay state, or consume the nonce, so if the user
   then accepts the contact request, a re-sent invite
   inside its 60 s validity window can still ring.
2. Again at the top of the invite arm in
   `handle_group_call_frame`, before roster-gossip
   forwarding, busy-decline, history, or ring.

Refusal is silent: no ring, no waiting banner, no
history entry, no decline frame, no gossip forward —
nothing that confirms the device is online.

The claimed host must equal the authenticated frame
sender before the gate reads anything else from the
invite, so a stranger cannot borrow another call's
exemption by naming its host.

## Deliberate decisions

- **Local group membership is not a substitute.** A
  group-key frame auto-creates the local group
  conversation/record (`handle_group_key_frame`), so a
  stranger can manufacture "membership" of a group
  containing both parties without any consent step.
  Until group joining itself has an explicit accept
  state, membership proves nothing. Consequence, stated
  plainly: a fellow group member who is not personally
  an accepted contact cannot host a group call that
  rings this device; an accepted member hosting the
  same group can. That matches the contact
  request → accept model the owner directed.
- **Engaged-call exemption.** A refresh / re-invite for
  the exact `(host, call)` already ringing, waiting, or
  live here (`invite_already_engaged`) bypasses the
  gate, mirroring the 1:1 renegotiation exemption: a
  contact-state change mid-ring or mid-call must not
  strand a call the user already sees or joined. A new
  call from the same host, the same call id from a
  different host, and a re-invite after decline/expiry
  (no longer engaged) all face the full gate.
- **Other group frames unchanged.** Roster signals,
  leg signalling, media keys, and authorship keys are
  already bound to a live/pending call's roster/host,
  which now can only exist via a gated invite (or our
  own hosting). Roster gossip remains evidence-only:
  acting on it requires genuine host-signed equivocation
  proof, whoever forwards it.
- **Outgoing invites unchanged.** Hosting still invites
  the whole roster; a member who has not accepted us
  silently drops it on their side, exactly like a 1:1
  call to a pending contact. The host sees no answer —
  no fake "delivered/ringing" claim is made.

## Tests

- `invite_engaged_only_for_exact_host_and_call`
  (app): not engaged before any invite; engaged while
  ringing, live after accept, and in the waiting slot;
  never engaged for a different call or a different
  host claiming the same call id.

## Honest limits

- Integrated compile/test not locally proven:
  `cargo test -p aether-app --lib
  invite_engaged_only_for_exact_host_and_call` blocked
  240 s on the shared-target build-directory lock under
  parallel agents, no compiler output. Touched
  `group_call_app.rs` is rustfmt edition-2024 clean;
  the `lib.rs` change is visibility + doc only
  (`peer_may_call` → `pub(crate)`). Integrator:
  integrated fmt/clippy `-D warnings`/workspace test +
  manual CI is the verdict.
- Three-phone proof owed: accepted host rings/waits as
  before; pending requester hosting a group invite
  does not ring, banner, enter history, or receive a
  decline; after accepting their contact request, a
  fresh invite rings; a non-contact fellow group member
  hosting does not ring, an accepted member hosting
  the same group does.

Push include: `crates/aether-app/src/group_call_app.rs`,
`crates/aether-app/src/lib.rs`, this doc, and
`docs/audit/one-to-one-call-security.md` (follow-up
pointer).
