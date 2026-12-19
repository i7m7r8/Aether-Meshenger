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
equivocates, stale/future copies rejected. Tracked-call eviction flood fix (2026-12-19): the flat
`MAX_TRACKED_CALLS` (32) soonest-expiry pool was floodable — a colluding
host + member signing 32 junk calls after the target invite pushed the
target's copies out (issued first, it expired soonest) before the
conflicting copy arrived, and `MAX_PROOFS` (16) eviction re-admitted an
equivocated call. Now admission is tiered by local relevance (pinned =
copy signed for us / ringing / waiting / live, relevant = roster names
us, foreign = gossip about somebody else's call) with separate per-tier
call quotas (64/256/256), per-host quotas (8/32/32) and estimated byte
budgets (8/8/4 MiB; a copy carries a ~6.7 KiB hex signature plus an
unlimited roster). No live-window entry is ever evicted to admit a
newcomer — admission refuses the newcomer (compared, not tracked), and
only expired-window same-tier entries yield. Foreign pre-flood cannot
consume the pinned reserve; same-host pinned flood hits the per-host
quota and is refused, preserving the live target. Copies compact to
window-covering representatives per commitment (a 1,000-member fan-out
is a handful of copies, not one signature per member), comparison still
happens before any storage bound. Equivocation refusal moved to compact
tombstones (8192, 256/host, evidence-horizon expiry) separate from the
16 retained proof bundles: proof flooding evicts old export bundles,
never the refusal, and a later invite for a tombstoned call returns
`AlreadyEquivocated` and is dropped. Tracked copies of a tombstoned
call are freed, returning tier quota. Replay fingerprints raised to
32768 with lowest-tier-first eviction. Honest remaining bound: a
pre-flood that fills the pinned tier with live-window invites signed
for us (64 calls / 8 per host inside the 60 s ring window) can leave a
later target untracked until those windows expire; the invite itself
still rings/declines through the normal flood guard, only gossip
cross-check storage is refused.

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
