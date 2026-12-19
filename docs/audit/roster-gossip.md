# Roster gossip / equivocation detection

Gap: recipient-bound signed group invites stop roster *rewriting*, not host
splitting*: a malicious host could sign `[host, alice, bob]` for alice and
`[host, bob, mallory]` for bob under one call id; each copy verified alone.

Fix (2026-12-19):

- `SignedGroupInvite::roster_commitment()` — BLAKE3 over call/group/kind/host/
  exact ordered members, excluding recipient/nonce/window, so every honest
  copy of one invite shares one commitment.
- `SignedGroupInvite::verify_evidence()` — host-signature proof for any
  recipient, valid after the ring window (bounded TTL still enforced).
- New `GroupCallFrame::RosterGossip`: on invite, each member forwards its own
  signed copy (sealed per recipient, host signature untouched) to the other
  roster members. Forwarder must be the copy's recipient; copy verifies
  against the host key, never the forwarder's claim.
- `RosterGossipBook` (`roster_gossip_app.rs`): different commitment +
  overlapping validity windows = `EquivocationProof` (two host-signed copies,
  re-verifiable by anyone with the host key). Disjoint windows = re-invite,
  not equivocation. Forged copies are rejected and prove nothing (no framing).
- Action on proof: invite dropped + Decline to host, ringing/waiting invite
  cleared, live call ended.
- Warning UI polish: the warning used to be appended to the small limit line
  inside the call header (both languages concatenated, emoji, one commitment
  fingerprint, never cleared, suppressed by a pending invite) — dropping the
  invite / ending the call hid it exactly when it mattered. Now a structured
  latch (`EquivocationWarning`: host, commitment pair, members shown in
  exactly one roster) renders as a global top banner on any page (alert icon,
  danger card, EN *or* BN, host display name, differing names capped at
  3/side, both proof fingerprints, explicit Got-it dismiss). Dismiss clears
  only the banner; the proof stays in the gossip book so that call remains
  refused. Screen-lock overlay still covers the banner.

Limits: detection needs one honest member holding the other roster who can
reach us before joining; a fully isolated victim cannot be caught by gossip.
Invite roster only — later signed `Join` admissions are the joiner's statement.
In-memory book (proofs bounded, copies pruned 1 h past expiry).

Verification: rustfmt edition-2024 clean; 5 new unit tests (commitment/
evidence, honest fan-out, split-roster proof, re-invite, forged copy).
Compile/test not locally proven — cargo sat on package-cache/build-directory
locks from parallel agents for 240 s with no compiler output. Integrator:
integrated fmt/clippy `-D warnings`/workspace test + manual CI is the verdict.
Three-phone split-roster device proof still owed.
