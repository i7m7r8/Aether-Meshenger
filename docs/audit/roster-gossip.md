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

Proof export/share (2026-12-19): the banner now carries the proof itself
(`EquivocationWarning.proof` + the session-established host signing key),
not just fingerprints. Copy proof puts a human summary (EN/BN, differing
members, peer-id disclosure warning) plus a versioned JSON bundle
(`aether-equivocation-proof` v1: both signed copies + host signing public
key hex) on the clipboard; Share proof (Android) writes the JSON bundle to
`data_dir/proof-exports/aether-equivocation-proof-<call>.json` and opens
the system share sheet. `EquivocationProof::import_json` parses pure JSON
or the whole share text back and re-verifies both signatures, differing
commitments and overlapping windows — a tampered/edited bundle, wrong
format/version, or proof exported against the wrong key is rejected, never
presented as proof. Export refuses a proof that does not verify against
the host key. Honest scope: sharing reveals every participant peer id in
both rosters (banner note says so, EN/BN); the bundled host key is only as
trustworthy as the channel it arrived by — compare with the
session-established key when known.

Proof import UI (2026-12-19): Settings -> Invite & safety now has a
paste-and-verify card (`equivocation_import_app.rs`). Import is local
only, changes no state, sends nothing, and never blocks a host by
itself. The verdict is three-way, because a bundle is only internally
valid under its *bundled* key and anyone can mint a key, sign two
conflicting rosters naming a victim, and bundle their own key:
bundled key matches the host key this device already knows (own
identity / exchanged peer identity / session-established key) =
verified proof against that host; bundled key differs from the known
host key = not proof about that host; host key unknown here =
internally valid but host unconfirmed, confirm the safety number
out-of-band before accusing anyone. Result text EN or BN with roster
fingerprints and differing members; machine-readable trust code
drives the colour, never localised text. 4 new unit tests, including
the attacker-key forged-bundle case.

Proof file-picker import (2026-12-19): the same card now also has
"Open proof file…" — the native picker (desktop dialog / Android
document picker, no extension filter so a proof saved under any name
stays pickable) runs on a worker thread like backup import, the
picked file is read bounded (16 MiB anti-DoS read bound, enforced
while reading; a bundle is two rosters of 64-char ids, so that is
already a six-figure roster) and strict-UTF-8 decoded (BOM stripped;
binary/empty/oversized refused whole with a localised reason, never
truncated or lossy-decoded), then verified through the exact same
`verify_equivocation_proof_text` path as a paste. Cancelling the
picker changes nothing; the file contents are never copied into the
paste field (the field is cleared so no stale paste sits beside a
file verdict), nothing is sent, and importing still changes no
state. 3 new unit tests: bundle/share-text decode, binary/empty/
oversized refusal, file round-trip + localised missing-file error.

Replay audit (2026-12-19): gossip frames had no replay cache — the comment
claimed the book "dedupes by nonce", but a conflicting copy is never stored
in the book, so re-sending it re-fired the equivocation verdict (warning,
decline, call-end) every time, and every replay forced a hybrid
Ed25519 + ML-DSA verification. `verify_evidence` also accepts copies after
expiry by design, with no freshness bound at the gossip layer: an ancient
conflicting pair could be replayed against a later call, and a
future-dated copy could squat in the book. Fix: exact-copy replay dedupe
(BLAKE3 over signed bytes + signature — keying on nonce alone would let a
host hide equivocation by reusing one nonce across two rosters), checked
in `verify_frame_from` before signature verification and again in
`RosterGossipBook::observe` (`GossipVerdict::Duplicate`, handler no-op);
fingerprints retained until expiry + 1 h, bounded at 8192 with
soonest-expiry eviction (eviction only costs a re-verify, never refuses a
legitimate copy). Freshness at observe: issued beyond 30 s clock skew or
expired over 1 h ago is rejected as gossip input (proof import of old
bundles is unaffected). 3 new unit tests: replayed consistent/conflicting
copy is Duplicate with proof retained, reused-nonce split roster still
equivocates, stale/future copies rejected. Remaining known bounds:
`MAX_TRACKED_CALLS` (32) / `MAX_PROOFS` (16) eviction could in theory be
flooded by a colluding host + member signing many calls to push a target
call's copies out before the conflicting copy arrives; comparison happens
before the per-call copy bound, so copy flooding within one call cannot
hide equivocation.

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
