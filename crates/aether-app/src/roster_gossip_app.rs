//! Roster gossip + equivocation detection for group calls.
//!
//! Recipient-bound signed invites (see
//! `group_roster_signature_app`) stop anyone *rewriting* a
//! roster, but on their own they do not stop the host
//! *splitting* one: a malicious or compromised host can sign
//! roster `[host, alice, bob]` for alice and
//! `[host, bob, mallory]` for bob under the same call id.
//! Each copy verifies perfectly in isolation; alice meshes
//! with someone bob never agreed to, and neither side can
//! tell. That is equivocation, and only cross-checking the
//! copies detects it.
//!
//! The gossip: on receiving an invite, each member forwards
//! its own signed copy to the other roster members (sealed
//! per recipient like every group frame; the host signature
//! inside is untouched, so the copy is self-authenticating
//! evidence, not a claim by the forwarder). Every member
//! keeps a [`RosterGossipBook`] of verified copies per
//! `(call_id, host_id)` and compares
//! [`SignedGroupInvite::roster_commitment`]s:
//!
//! - same commitment — consistent, whoever the copy was for;
//! - different commitment with *overlapping* validity
//!   windows — the host signed two different rosters for one
//!   call at the same time. The two copies together are a
//!   transferable [`EquivocationProof`]: anyone with the
//!   host's signing key can re-verify it, no trust in the
//!   reporter needed. The app drops the invite / ends the
//!   call and warns, instead of meshing into a split roster.
//! - different commitment, disjoint windows — a later
//!   re-invite after the first ring died; not proof of
//!   anything, accepted as the new roster.
//!
//! Honest limits: detection needs at least one honest member
//! who received the other roster and can reach us before we
//! join — a host who isolates a victim from every other
//! member (no gossip path) cannot be caught by gossip, only
//! by the victim noticing unexpected legs. Gossip also only
//! covers the invite roster; a member admitted later by a
//! signed `Join` is that member's own signed statement, not
//! a host roster claim.

use std::collections::{HashMap, HashSet};

use aether_crypto::sig::HybridVerifyingKey;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::app_lock::{from_hex, to_hex};
use crate::group_roster_signature_app::SignedGroupInvite;

/// Representative copies kept per `(call, host)`. One copy
/// per recipient is *not* needed as evidence: copies with
/// the same commitment whose window is already covered by a
/// retained copy add nothing to a future comparison, so
/// only window-covering representatives are stored (see
/// `store_representative`). This bound only stops disjoint
/// re-invite cohorts for one call accumulating without
/// limit; comparison happens before it, so copy flooding
/// within one call cannot hide equivocation.
const MAX_REPRESENTATIVES_PER_CALL: usize = 64;

/// How much a tracked call matters to *this* device. The
/// old book had one flat pool of 32 calls evicted by
/// soonest expiry: a colluding host + member could sign 32
/// junk calls after the target invite and push the target's
/// copies out before the conflicting copy arrived (the
/// target, issued first, expired soonest and went first).
/// Tiers with separate quotas fix that structurally:
/// foreign gossip can never consume the pinned reserve,
/// and no live-window entry is ever evicted to admit a new
/// call — admission refuses the newcomer instead.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum TrackTier {
    /// Local peer is not on the roster at all: gossip about
    /// somebody else's call. Still compared (a split roster
    /// that hides us arrives exactly like this, before our
    /// own invite), but first to be refused under flood.
    #[default]
    Foreign,
    /// Local peer is on the roster, copy signed for another
    /// member.
    Relevant,
    /// Copy signed for the local peer (our own invite), or
    /// a call the manager pinned because it is ringing /
    /// waiting / live here.
    Pinned,
}

impl TrackTier {
    /// Calls of this tier tracked at once.
    const fn max_calls(self) -> usize {
        match self {
            Self::Foreign | Self::Relevant => 256,
            Self::Pinned => 64,
        }
    }

    /// Calls of this tier tracked per host at once, so one
    /// colluding host cannot fill a whole tier (and identity
    /// rotation still meets the tier total above).
    const fn max_calls_per_host(self) -> usize {
        match self {
            Self::Foreign | Self::Relevant => 32,
            Self::Pinned => 8,
        }
    }

    /// Estimated retained bytes for this tier. A copy
    /// carries a ~6.7 KiB hex hybrid signature plus the
    /// roster, so a count bound alone is not a memory
    /// bound when rosters are unlimited.
    const fn max_bytes(self) -> usize {
        match self {
            Self::Foreign => 4 * 1024 * 1024,
            Self::Relevant | Self::Pinned => 8 * 1024 * 1024,
        }
    }
}

/// Full proofs retained for the warning / export. Proof
/// eviction no longer re-admits a call: the compact
/// equivocation tombstone (below) is what `is_equivocated`
/// checks, so flooding proofs only loses old export
/// bundles, never the refusal.
const MAX_PROOFS: usize = 16;
/// Estimated retained proof bytes (two copies each).
const MAX_PROOF_BYTES: usize = 8 * 1024 * 1024;
/// Equivocation tombstones retained: `(call, host)` plus a
/// retain horizon, ~100 bytes each. Each one costs an
/// attacker two validly signed conflicting copies, and
/// they expire with the evidence horizon.
const MAX_EQUIVOCATION_TOMBSTONES: usize = 8192;
/// Tombstones retained per host, so one host flooding its
/// own equivocations cannot push out another host's.
const MAX_TOMBSTONES_PER_HOST: usize = 256;
/// Replay fingerprints retained at once (anti-DoS memory
/// bound, not a participant limit: entries expire an hour
/// past their copy's window, and eviction only means a
/// replay is re-verified and re-compared, never that a
/// legitimate copy is refused). Eviction takes the lowest
/// tier / soonest horizon first, so foreign replay floods
/// cannot strip the replay cache of a pinned call.
const MAX_SEEN_COPIES: usize = 32768;

/// Estimated retained bytes of one invite copy.
fn invite_bytes(invite: &SignedGroupInvite) -> usize {
    256_usize
        .saturating_add(invite.host_id.len())
        .saturating_add(invite.recipient_id.len())
        .saturating_add(invite.signature_hex.len())
        .saturating_add(
            invite
                .members
                .iter()
                .map(|member| member.len().saturating_add(32))
                .sum::<usize>(),
        )
}

/// Two host-signed copies of one call's invite carrying
/// different rosters over overlapping windows: transferable
/// proof the host equivocated.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EquivocationProof {
    /// Call both copies claim.
    pub call_id: Uuid,
    /// Host who signed both.
    pub host_id: String,
    /// First verified copy.
    pub first: SignedGroupInvite,
    /// Conflicting verified copy.
    pub second: SignedGroupInvite,
}

impl EquivocationProof {
    /// Re-verify the whole proof against the host signing
    /// key: both signatures, same call / host / group / kind,
    /// different commitments, overlapping windows. Anyone can
    /// check this — the reporter is not trusted.
    #[must_use]
    pub fn verify(&self, public: &HybridVerifyingKey) -> bool {
        self.first.verify_evidence(public).is_ok()
            && self.second.verify_evidence(public).is_ok()
            && self.first.call_id == self.call_id
            && self.second.call_id == self.call_id
            && self.first.host_id == self.host_id
            && self.second.host_id == self.host_id
            && self.first.group_id == self.second.group_id
            && self.first.call_kind == self.second.call_kind
            && self.first.roster_commitment() != self.second.roster_commitment()
            && windows_overlap(&self.first, &self.second)
    }

    /// Members present in exactly one of the two rosters,
    /// `(only_first, only_second)`, sorted. This is the
    /// human-readable core of the proof: who was shown to
    /// one side and hidden from the other. Empty on both
    /// sides means the rosters differ only in order/kind
    /// fields covered by the commitment.
    #[must_use]
    pub fn differing_members(&self) -> (Vec<String>, Vec<String>) {
        // Set membership, not `Vec::contains` per member:
        // the banner/proof path runs on whatever roster the
        // host signed, and a quadratic diff on a huge roster
        // would hang the warning that exists to protect the
        // user. Output is unchanged (sorted, deduplicated).
        let first_set: HashSet<&str> = self.first.members.iter().map(String::as_str).collect();
        let second_set: HashSet<&str> = self.second.members.iter().map(String::as_str).collect();
        let mut only_first: Vec<String> = self
            .first
            .members
            .iter()
            .filter(|m| !second_set.contains(m.as_str()))
            .cloned()
            .collect();
        let mut only_second: Vec<String> = self
            .second
            .members
            .iter()
            .filter(|m| !first_set.contains(m.as_str()))
            .cloned()
            .collect();
        only_first.sort();
        only_first.dedup();
        only_second.sort();
        only_second.dedup();
        (only_first, only_second)
    }

    /// Short proof fingerprint pair for the warning banner:
    /// first 8 hex chars of each roster commitment. Two
    /// different fingerprints are the whole point — showing
    /// only one (the old text) proved nothing to the user.
    #[must_use]
    pub fn commitment_pair(&self) -> (String, String) {
        (
            self.first.roster_commitment()[..8].to_string(),
            self.second.roster_commitment()[..8].to_string(),
        )
    }

    /// Short warning for logs. The user-facing banner is
    /// built localised in `group_call_app` from
    /// [`Self::differing_members`] + [`Self::commitment_pair`];
    /// this stays one line, no emoji (icons are drawn, not
    /// typed, in this UI).
    #[must_use]
    pub fn warning_text(&self) -> String {
        let (a, b) = self.commitment_pair();
        format!("host sent different rosters for this call ({a} vs {b})")
    }

    /// Export this proof as a self-contained JSON bundle:
    /// both signed copies plus the host signing public key,
    /// so anyone can re-verify it offline with
    /// [`EquivocationProof::import_json`] — no trust in the
    /// exporter, and no server involved. The bundle reveals
    /// every participant peer id in both rosters; the share
    /// text says so before the user sends it anywhere.
    ///
    /// # Errors
    ///
    /// Returns the reason when the proof does not verify
    /// against `host_public` (never export a proof we cannot
    /// stand behind) or serialisation fails.
    pub fn export_json(
        &self,
        host_public: &HybridVerifyingKey,
        exported_millis: u64,
    ) -> Result<String, String> {
        if !self.verify(host_public) {
            return Err(
                "equivocation proof does not verify against the host key; not exported".to_string(),
            );
        }
        let bundle = EquivocationProofExport {
            format: EQUIVOCATION_PROOF_FORMAT.to_string(),
            version: EQUIVOCATION_PROOF_VERSION,
            exported_millis,
            host_signing_public_hex: to_hex(&host_public.to_bytes()),
            proof: self.clone(),
        };
        serde_json::to_string_pretty(&bundle)
            .map_err(|e| format!("could not serialise equivocation proof: {e}"))
    }

    /// Human-readable share text: what happened, the two
    /// roster fingerprints, who was shown to only one side,
    /// the peer-id disclosure warning, then the verifiable
    /// JSON bundle. [`EquivocationProof::import_json`]
    /// accepts this whole text back, so a copied proof stays
    /// machine-verifiable, not just a claim.
    ///
    /// # Errors
    ///
    /// Same as [`EquivocationProof::export_json`].
    pub fn share_text(
        &self,
        bn: bool,
        host_public: &HybridVerifyingKey,
        exported_millis: u64,
    ) -> Result<String, String> {
        let json = self.export_json(host_public, exported_millis)?;
        let (a, b) = self.commitment_pair();
        let (only_first, only_second) = self.differing_members();
        let list = |ids: &[String]| {
            if ids.is_empty() {
                "—".to_string()
            } else {
                ids.join(", ")
            }
        };
        let header = if bn {
            format!(
                "Aether equivocation proof — হোস্ট {} কল {}-এর জন্য দুটি ভিন্ন অংশগ্রহণকারী-তালিকায় সই করেছে।\n\
                 তালিকার fingerprint: {a} বনাম {b}\n\
                 শুধু প্রথম তালিকায়: {}\n\
                 শুধু দ্বিতীয় তালিকায়: {}\n\
                 নিচের JSON-এ দুটি সই-করা তালিকা আর হোস্টের signing public key আছে — যে কেউ নিজে যাচাই করতে পারবে। সতর্কতা: এটি শেয়ার করলে দুই তালিকার সব অংশগ্রহণকারীর peer id প্রকাশ পাবে।",
                self.host_id,
                self.call_id,
                list(&only_first),
                list(&only_second),
            )
        } else {
            format!(
                "Aether equivocation proof — host {} signed two different participant lists for call {}.\n\
                 Roster fingerprints: {a} vs {b}\n\
                 Only in the first list: {}\n\
                 Only in the second list: {}\n\
                 The JSON below carries both signed lists and the host signing public key — anyone can verify it themselves. Warning: sharing this reveals every participant peer id in both lists.",
                self.host_id,
                self.call_id,
                list(&only_first),
                list(&only_second),
            )
        };
        Ok(format!("{header}\n\n{json}"))
    }

    /// Parse and verify an exported proof bundle (pure JSON,
    /// or the whole [`EquivocationProof::share_text`] with
    /// its human header). Returns the proof and the host
    /// signing key it verified against.
    ///
    /// Verification is the point: a bundle whose copies do
    /// not both verify against the bundled host key, whose
    /// rosters agree, or whose windows do not overlap is
    /// rejected — an edited export proves nothing and must
    /// never be presented as proof. Note the bundled key is
    /// only as trustworthy as the channel it came from;
    /// callers who know the host should compare it with the
    /// session-established key.
    ///
    /// # Errors
    ///
    /// Returns the reason on any malformed, unknown-format,
    /// unsupported-version, or non-verifying bundle.
    pub fn import_json(text: &str) -> Result<(Self, HybridVerifyingKey), String> {
        // Share text wraps the JSON in a human header; pure
        // JSON is the same object alone. Take the outermost
        // object either way.
        let start = text
            .find('{')
            .ok_or_else(|| "no equivocation proof JSON found".to_string())?;
        let end = text
            .rfind('}')
            .ok_or_else(|| "no equivocation proof JSON found".to_string())?;
        let bundle: EquivocationProofExport = serde_json::from_str(&text[start..=end])
            .map_err(|e| format!("equivocation proof bundle is malformed: {e}"))?;
        if bundle.format != EQUIVOCATION_PROOF_FORMAT {
            return Err("not an Aether equivocation proof bundle".to_string());
        }
        if bundle.version != EQUIVOCATION_PROOF_VERSION {
            return Err(format!(
                "unsupported equivocation proof version {}",
                bundle.version
            ));
        }
        // An export cannot predate the evidence it carries:
        // a bundle stamped before either signed copy was
        // issued was assembled, not exported.
        if bundle.exported_millis
            < bundle
                .proof
                .first
                .issued_millis
                .max(bundle.proof.second.issued_millis)
        {
            return Err(
                "equivocation proof bundle export time predates its signed copies".to_string(),
            );
        }
        let key_bytes = from_hex(&bundle.host_signing_public_hex)
            .ok_or_else(|| "host signing key in proof bundle is not hex".to_string())?;
        let host_public = HybridVerifyingKey::from_bytes(&key_bytes)
            .map_err(|e| format!("host signing key in proof bundle is invalid: {e}"))?;
        if !bundle.proof.verify(&host_public) {
            return Err("equivocation proof bundle does not verify; it proves nothing".to_string());
        }
        Ok((bundle.proof, host_public))
    }
}

/// Format tag inside every exported proof bundle.
pub const EQUIVOCATION_PROOF_FORMAT: &str = "aether-equivocation-proof";
/// Export bundle version this build writes and reads.
pub const EQUIVOCATION_PROOF_VERSION: u32 = 1;

/// Serialised export bundle. The proof copies are the
/// evidence; the host key travels with them so verification
/// needs nothing else.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct EquivocationProofExport {
    format: String,
    version: u32,
    exported_millis: u64,
    host_signing_public_hex: String,
    proof: EquivocationProof,
}

/// Whether two invite windows overlap in time. Disjoint
/// windows are a re-invite after the first ring died, not
/// equivocation.
#[must_use]
pub fn windows_overlap(a: &SignedGroupInvite, b: &SignedGroupInvite) -> bool {
    a.issued_millis < b.expires_millis && b.issued_millis < a.expires_millis
}

/// How long past its expiry a copy is still acted on.
/// Gossip can arrive over a slow relay after the ring died,
/// but an ancient replay must not resurrect a verdict (or
/// end a later call that reuses the id): past this horizon
/// the copy is stale evidence for the proof-import path,
/// not a live gossip input.
const RETAIN_PAST_EXPIRY_MILLIS: u64 = 60 * 60 * 1000;
/// Clock-skew allowance for a copy issued slightly in the
/// future, mirroring the invite window check. A copy issued
/// far in the future is planted evidence, not gossip.
const MAX_FUTURE_SKEW_MILLIS: u64 = 30_000;

/// Exact-copy fingerprint: everything the host signed plus
/// the signature itself. Keying replay dedupe on the nonce
/// alone would let a host hide equivocation by reusing one
/// nonce across two different rosters; keying on the exact
/// copy suppresses only byte-identical replays.
fn copy_fingerprint(invite: &SignedGroupInvite) -> String {
    let mut bytes = invite.signing_bytes();
    bytes.extend_from_slice(invite.signature_hex.as_bytes());
    aether_crypto::blake3_hex(&bytes)
}

/// What one observed copy means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GossipVerdict {
    /// Consistent with every copy seen for this call (or the
    /// first copy seen).
    Consistent,
    /// The host signed a conflicting roster for this call.
    Equivocation(Box<EquivocationProof>),
    /// This `(call, host)` already equivocated and the
    /// full proof bundle has since been evicted under
    /// proof flooding; the tombstone refusal stands, so
    /// the invite/gossip is still dropped, just without a
    /// fresh warning latch.
    AlreadyEquivocated,
    /// Byte-identical replay of a copy already observed:
    /// no new evidence, no repeated action (a replayed
    /// conflicting copy must not re-fire the warning /
    /// decline / call-end path every time it is re-sent).
    Duplicate,
    /// Not usable evidence (bad signature / roster / stale
    /// or future-dated window); dropped, never counted
    /// against the host.
    Rejected(String),
}

/// Verified invite copies per `(call_id, host_id)`, plus the
/// equivocation proofs found. In-memory only: proofs matter
/// for the live ring / call, and a fresh process re-gossips
/// on the next invite.
/// One tracked call: representative copies plus the tier
/// that decides its admission reserve.
#[derive(Default)]
struct TrackedCall {
    copies: Vec<SignedGroupInvite>,
    tier: TrackTier,
    /// Admission order, for choosing among expired-window
    /// eviction candidates.
    seq: u64,
}

impl TrackedCall {
    fn bytes(&self) -> usize {
        self.copies.iter().map(invite_bytes).sum()
    }

    /// Whether any representative's ring window is still
    /// open. Live-window entries are never evicted for
    /// admission; expired-window ones (kept only for the
    /// slow-relay evidence horizon) may yield to a new
    /// live call of the same or a higher tier.
    fn window_live(&self, now_millis: u64) -> bool {
        self.copies.iter().any(|c| c.expires_millis > now_millis)
    }
}

pub struct RosterGossipBook {
    copies: HashMap<(Uuid, String), TrackedCall>,
    proofs: Vec<EquivocationProof>,
    /// `(call, host)` pairs proven to have equivocated,
    /// with the millis until which the refusal holds
    /// (evidence expiry + retain horizon). Separate from
    /// `proofs`: flooding new proofs evicts old export
    /// bundles, never this refusal.
    equivocated: HashMap<(Uuid, String), u64>,
    /// Exact-copy fingerprints already observed, with the
    /// millis until which a replay stays a duplicate
    /// (expiry + retain horizon) and the tier the copy
    /// arrived at. Separate from `copies`: a conflicting
    /// copy is never stored there, and a consistent copy
    /// may exceed the per-call representative bound — both
    /// must still dedupe on replay.
    seen_copies: HashMap<String, (u64, TrackTier)>,
    /// Admission sequence counter.
    next_seq: u64,
}

impl Default for RosterGossipBook {
    fn default() -> Self {
        Self::new()
    }
}

impl RosterGossipBook {
    /// Empty book. Production construction reaches this
    /// through [`Default`] (`GroupCallManager::new` ->
    /// derived `Default` -> this book).
    #[must_use]
    pub fn new() -> Self {
        Self {
            copies: HashMap::new(),
            proofs: Vec::new(),
            equivocated: HashMap::new(),
            seen_copies: HashMap::new(),
            next_seq: 0,
        }
    }

    /// Whether this exact copy was already observed and is
    /// still inside its replay horizon. Callers check this
    /// *before* the hybrid signature verification so a
    /// member flooding replays of one copy cannot force an
    /// Ed25519 + ML-DSA verify per frame. Safe against
    /// cache poisoning: the fingerprint covers the signed
    /// bytes and signature, so only someone holding the
    /// exact copy can match it, and that copy's first
    /// arrival was the legitimate observation.
    #[must_use]
    pub fn is_seen_copy(&self, invite: &SignedGroupInvite, now_millis: u64) -> bool {
        self.seen_copies
            .get(&copy_fingerprint(invite))
            .is_some_and(|(retain_until, _)| *retain_until > now_millis)
    }

    /// Observe one copy without a local peer id (no
    /// admission tiering). Test-only: production always
    /// knows the local identity and must use
    /// [`Self::observe_for_local`] so foreign gossip can
    /// never evict our own pinned invite. The copy is
    /// verified as evidence against the host key first —
    /// an unverifiable copy is rejected and proves nothing
    /// about anyone.
    #[cfg(test)]
    pub fn observe(
        &mut self,
        invite: SignedGroupInvite,
        host_public: &HybridVerifyingKey,
        now_millis: u64,
    ) -> GossipVerdict {
        self.observe_for_local(invite, host_public, now_millis, None)
    }

    /// Observe one copy, knowing the local peer id so the
    /// call lands in the right admission tier: our own
    /// invite is pinned, a roster naming us is relevant,
    /// anything else is foreign gossip that must never be
    /// able to evict either of the first two.
    pub fn observe_for_local(
        &mut self,
        invite: SignedGroupInvite,
        host_public: &HybridVerifyingKey,
        now_millis: u64,
        local_peer_id: Option<&str>,
    ) -> GossipVerdict {
        if let Err(reason) = invite.verify_evidence(host_public) {
            return GossipVerdict::Rejected(reason);
        }
        // Freshness: evidence verification accepts a copy
        // after its ring window (slow relay), but not
        // forever, and never from the future. Without this
        // an ancient conflicting pair could be replayed to
        // kill a later call, and a future-dated copy could
        // squat in the book until its window opens.
        if invite.issued_millis > now_millis.saturating_add(MAX_FUTURE_SKEW_MILLIS) {
            return GossipVerdict::Rejected(
                "roster gossip copy issued too far in the future".to_string(),
            );
        }
        if invite
            .expires_millis
            .saturating_add(RETAIN_PAST_EXPIRY_MILLIS)
            <= now_millis
        {
            return GossipVerdict::Rejected("roster gossip copy is stale".to_string());
        }
        self.prune(now_millis);
        if self.is_seen_copy(&invite, now_millis) {
            return GossipVerdict::Duplicate;
        }
        let tier = match local_peer_id {
            Some(local) if invite.recipient_id == local => TrackTier::Pinned,
            Some(local) if invite.members.iter().any(|m| m == local) => TrackTier::Relevant,
            Some(_) => TrackTier::Foreign,
            // No local id known (tests / legacy callers):
            // treat as relevant rather than foreign.
            None => TrackTier::Relevant,
        };
        let fingerprint = copy_fingerprint(&invite);
        self.seen_copies.insert(
            fingerprint.clone(),
            (
                invite
                    .expires_millis
                    .saturating_add(RETAIN_PAST_EXPIRY_MILLIS),
                tier,
            ),
        );
        while self.seen_copies.len() > MAX_SEEN_COPIES {
            // Evict the lowest-tier fingerprint whose replay
            // horizon closes soonest (never the copy just
            // observed): a foreign replay flood strips its
            // own cache entries, not a pinned call's.
            let victim = self
                .seen_copies
                .iter()
                .filter(|(seen, _)| *seen != &fingerprint)
                .min_by_key(|(_, (retain_until, seen_tier))| (*seen_tier, *retain_until))
                .map(|(seen, _)| seen.clone());
            match victim {
                Some(seen) => {
                    self.seen_copies.remove(&seen);
                }
                None => break,
            }
        }
        let key = (invite.call_id, invite.host_id.clone());
        if self.equivocated.contains_key(&key) {
            return match self.proof_for(key.0, &key.1) {
                Some(proof) => GossipVerdict::Equivocation(Box::new(proof.clone())),
                None => GossipVerdict::AlreadyEquivocated,
            };
        }
        let commitment = invite.roster_commitment();
        if let Some(existing) = self.copies.get(&key) {
            for prior in &existing.copies {
                if prior.roster_commitment() != commitment
                    && prior.group_id == invite.group_id
                    && prior.call_kind == invite.call_kind
                    && windows_overlap(prior, &invite)
                {
                    let proof = EquivocationProof {
                        call_id: invite.call_id,
                        host_id: invite.host_id.clone(),
                        first: prior.clone(),
                        second: invite.clone(),
                    };
                    // The proof must stand on its own before
                    // we act on it.
                    if proof.verify(host_public) {
                        self.record_proof(proof.clone());
                        return GossipVerdict::Equivocation(Box::new(proof));
                    }
                }
            }
        }
        // Comparison above is unconditional; only *storage*
        // is admission-controlled. A newcomer that does not
        // fit its tier quota is simply not tracked — it
        // never evicts a live-window call, so flooding
        // signed junk calls after the target cannot push
        // the target out before the conflicting copy lands.
        let existing = self.copies.contains_key(&key);
        if existing || self.admit(&key, tier, invite_bytes(&invite), now_millis) {
            // An existing call adding representatives must
            // also respect its tier byte budget (disjoint
            // re-invite cohorts of a huge roster are the
            // memory-flood shape here): expired-window
            // entries of the same tier yield first,
            // and if it still does not fit the copy is
            // compared-but-not-stored, never an eviction of
            // a live call.
            let entry_tier = self.copies.get(&key).map_or(tier, |e| e.tier.max(tier));
            if !existing
                || self.make_room_bytes(&key, entry_tier, invite_bytes(&invite), now_millis)
            {
                self.next_seq = self.next_seq.saturating_add(1);
                let seq = self.next_seq;
                let entry = self.copies.entry(key).or_insert_with(|| TrackedCall {
                    copies: Vec::new(),
                    tier,
                    seq,
                });
                if tier > entry.tier {
                    entry.tier = tier;
                }
                store_representative(&mut entry.copies, invite);
            }
        }
        GossipVerdict::Consistent
    }

    /// Pin a tracked call (ringing / waiting / live here)
    /// so later admission pressure treats it as ours. No-op
    /// when the call is not tracked.
    pub fn pin_call(&mut self, call_id: Uuid, host_id: &str) {
        if let Some(entry) = self.copies.get_mut(&(call_id, host_id.to_string())) {
            entry.tier = TrackTier::Pinned;
        }
    }

    /// Record a verified proof: tombstone first (the
    /// refusal that must survive flooding), then the full
    /// proof under its own count/byte bounds.
    fn record_proof(&mut self, proof: EquivocationProof) {
        let retain_until = proof
            .first
            .expires_millis
            .max(proof.second.expires_millis)
            .saturating_add(RETAIN_PAST_EXPIRY_MILLIS);
        let key = (proof.call_id, proof.host_id.clone());
        let host_tombstones = self
            .equivocated
            .keys()
            .filter(|(_, host)| host == &proof.host_id)
            .count();
        if self.equivocated.contains_key(&key)
            || (self.equivocated.len() < MAX_EQUIVOCATION_TOMBSTONES
                && host_tombstones < MAX_TOMBSTONES_PER_HOST)
        {
            let slot = self.equivocated.entry(key.clone()).or_insert(retain_until);
            *slot = (*slot).max(retain_until);
            // Tombstone carries the refusal now; freeing the
            // tracked copies returns their tier quota, so a
            // host equivocating repeatedly cannot squat the
            // pinned reserve with dead calls. (When the
            // tombstone itself is refused under flood, the
            // copies stay and re-detection carries it.)
            self.copies.remove(&key);
        }
        if !self.proofs.contains(&proof) {
            self.proofs.push(proof);
            while self.proofs.len() > MAX_PROOFS
                || self
                    .proofs
                    .iter()
                    .map(|p| invite_bytes(&p.first).saturating_add(invite_bytes(&p.second)))
                    .sum::<usize>()
                    > MAX_PROOF_BYTES
            {
                if self.proofs.len() <= 1 {
                    break;
                }
                self.proofs.remove(0);
            }
        }
    }

    /// Make room for `new_bytes` more in `tier` by evicting
    /// expired-window entries of the same tier
    /// (never `exclude`, never a live window). `true` when
    /// the tier byte budget now fits the addition — or when
    /// the addition is a covered representative that will
    /// not actually be stored, which the caller cannot know
    /// cheaply, so a covered copy may be skipped under
    /// pressure it would not have added to; comparison
    /// already happened either way.
    fn make_room_bytes(
        &mut self,
        exclude: &(Uuid, String),
        tier: TrackTier,
        new_bytes: usize,
        now_millis: u64,
    ) -> bool {
        loop {
            let tier_bytes: usize = self
                .copies
                .values()
                .filter(|e| e.tier == tier)
                .map(TrackedCall::bytes)
                .sum();
            if tier_bytes.saturating_add(new_bytes) <= tier.max_bytes() {
                return true;
            }
            let victim = self
                .copies
                .iter()
                .filter(|(victim_key, entry)| {
                    *victim_key != exclude && entry.tier == tier && !entry.window_live(now_millis)
                })
                .min_by_key(|(_, entry)| (entry.tier, entry.seq))
                .map(|(victim_key, _)| victim_key.clone());
            match victim {
                Some(victim_key) => {
                    self.copies.remove(&victim_key);
                }
                None => return false,
            }
        }
    }

    /// Whether a *new* call may be tracked at `tier`.
    /// Fits outright, or fits after evicting expired-window
    /// entries of the same tier (their ring is
    /// over; they were kept only for slow-relay evidence).
    /// A live-window entry is never evicted here — that is
    /// the flood fix.
    fn admit(
        &mut self,
        key: &(Uuid, String),
        tier: TrackTier,
        new_bytes: usize,
        now_millis: u64,
    ) -> bool {
        loop {
            let tier_calls = self.copies.values().filter(|e| e.tier == tier).count();
            let host_calls = self
                .copies
                .iter()
                .filter(|((_, host), e)| host == &key.1 && e.tier == tier)
                .count();
            let tier_bytes: usize = self
                .copies
                .values()
                .filter(|e| e.tier == tier)
                .map(TrackedCall::bytes)
                .sum();
            let fits = tier_calls < tier.max_calls()
                && host_calls < tier.max_calls_per_host()
                && tier_bytes.saturating_add(new_bytes) <= tier.max_bytes();
            if fits {
                return true;
            }
            // A single copy larger than the whole tier byte
            // budget can never fit; do not evict for it.
            if new_bytes > tier.max_bytes() {
                return false;
            }
            // Choose an expired-window victim: lowest tier
            // first; when the per-host quota is the blocker,
            // only a same-host victim relieves it.
            let host_blocked = host_calls >= tier.max_calls_per_host();
            let victim = self
                .copies
                .iter()
                .filter(|(victim_key, entry)| {
                    *victim_key != key
                        && entry.tier == tier
                        && !entry.window_live(now_millis)
                        && (!host_blocked || victim_key.1 == key.1)
                })
                .min_by_key(|(_, entry)| (entry.tier, entry.seq))
                .map(|(victim_key, _)| victim_key.clone());
            match victim {
                Some(victim_key) => {
                    self.copies.remove(&victim_key);
                }
                None => return false,
            }
        }
    }

    /// Whether this `(call, host)` already equivocated.
    #[must_use]
    pub fn is_equivocated(&self, call_id: Uuid, host_id: &str) -> bool {
        self.equivocated
            .contains_key(&(call_id, host_id.to_string()))
            || self
                .proofs
                .iter()
                .any(|p| p.call_id == call_id && p.host_id == host_id)
    }

    /// Latest proof for this `(call, host)`, if any.
    #[must_use]
    pub fn proof_for(&self, call_id: Uuid, host_id: &str) -> Option<&EquivocationProof> {
        self.proofs
            .iter()
            .rev()
            .find(|p| p.call_id == call_id && p.host_id == host_id)
    }

    /// Drop copies past the evidence horizon. There is no
    /// count-based eviction here any more: admission quotas
    /// (per tier / per host / bytes) bound the book, and a
    /// live call is never dropped to make room for a
    /// newcomer. Tombstones and replay fingerprints expire
    /// on the same horizon.
    fn prune(&mut self, now_millis: u64) {
        self.seen_copies
            .retain(|_, (retain_until, _)| *retain_until > now_millis);
        self.equivocated
            .retain(|_, retain_until| *retain_until > now_millis);
        self.copies.retain(|_, entry| {
            entry.copies.retain(|c| {
                c.expires_millis.saturating_add(RETAIN_PAST_EXPIRY_MILLIS) > now_millis
            });
            !entry.copies.is_empty()
        });
    }
}

/// Store `invite` as a representative of its call unless a
/// retained copy with the same commitment/group/kind
/// already covers its whole window (that copy overlaps
/// exactly the future windows this one would, for proof
/// purposes). Retained copies the new one covers are
/// dropped. This keeps a 1,000-member fan-out at a handful
/// of representatives instead of one 6.7 KiB signature per
/// member, without losing any detectable conflict.
fn store_representative(copies: &mut Vec<SignedGroupInvite>, invite: SignedGroupInvite) {
    let commitment = invite.roster_commitment();
    let same_claim = |c: &SignedGroupInvite| {
        c.roster_commitment() == commitment
            && c.group_id == invite.group_id
            && c.call_kind == invite.call_kind
    };
    if copies.iter().any(|c| {
        same_claim(c)
            && c.issued_millis <= invite.issued_millis
            && c.expires_millis >= invite.expires_millis
    }) {
        return;
    }
    copies.retain(|c| {
        !(same_claim(c)
            && invite.issued_millis <= c.issued_millis
            && invite.expires_millis >= c.expires_millis)
    });
    if copies.len() < MAX_REPRESENTATIVES_PER_CALL {
        copies.push(invite);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_crypto::Identity;
    use aether_media::GroupCallKind;

    const NOW: u64 = 1_700_000_000_000;

    fn copy(
        host: &Identity,
        call_id: Uuid,
        members: &[&str],
        recipient: &str,
        issued: u64,
    ) -> SignedGroupInvite {
        let mut invite = SignedGroupInvite::unsigned(
            call_id,
            None,
            GroupCallKind::Audio,
            "host".into(),
            members.iter().map(|m| (*m).to_string()).collect(),
        );
        invite.sign_for(host, recipient, issued).unwrap();
        invite
    }

    #[test]
    fn honest_fanout_is_consistent() {
        let host = Identity::generate();
        let public = host.signing_public();
        let call = Uuid::now_v7();
        let mut book = RosterGossipBook::new();
        for recipient in ["alice", "bob", "carol"] {
            let invite = copy(
                &host,
                call,
                &["host", "alice", "bob", "carol"],
                recipient,
                NOW,
            );
            assert_eq!(
                book.observe(invite, &public, NOW),
                GossipVerdict::Consistent
            );
        }
        assert!(!book.is_equivocated(call, "host"));
    }

    #[test]
    fn split_roster_is_provable_equivocation() {
        let host = Identity::generate();
        let public = host.signing_public();
        let call = Uuid::now_v7();
        let mut book = RosterGossipBook::new();
        let alice = copy(&host, call, &["host", "alice", "bob"], "alice", NOW);
        assert_eq!(book.observe(alice, &public, NOW), GossipVerdict::Consistent);
        // Bob was told mallory is in the call instead of alice.
        let bob = copy(&host, call, &["host", "bob", "mallory"], "bob", NOW + 1_000);
        let GossipVerdict::Equivocation(proof) = book.observe(bob, &public, NOW + 1_000) else {
            panic!("split roster must be equivocation");
        };
        // Transferable: a third party re-verifies from the
        // two copies + host key alone.
        assert!(proof.verify(&public));
        let stranger = Identity::generate();
        assert!(!proof.verify(&stranger.signing_public()));
        assert!(book.is_equivocated(call, "host"));
        assert!(book.proof_for(call, "host").is_some());
        assert!(proof.warning_text().contains("different rosters"));
        let (only_first, only_second) = proof.differing_members();
        assert_eq!(only_first, vec!["alice".to_string()]);
        assert_eq!(only_second, vec!["mallory".to_string()]);
        let (a, b) = proof.commitment_pair();
        assert_ne!(a, b);
        assert_eq!(a.len(), 8);
    }

    #[test]
    fn exported_proof_round_trips_and_tampering_is_rejected() {
        let host = Identity::generate();
        let public = host.signing_public();
        let call = Uuid::now_v7();
        let mut book = RosterGossipBook::new();
        let alice = copy(&host, call, &["host", "alice", "bob"], "alice", NOW);
        assert_eq!(book.observe(alice, &public, NOW), GossipVerdict::Consistent);
        let bob = copy(&host, call, &["host", "bob", "mallory"], "bob", NOW + 1_000);
        let GossipVerdict::Equivocation(proof) = book.observe(bob, &public, NOW + 1_000) else {
            panic!("split roster must be equivocation");
        };

        // Pure JSON bundle: a third party imports and
        // re-verifies from the bundle alone.
        let json = proof.export_json(&public, NOW + 2_000).unwrap();
        let (imported, imported_key) = EquivocationProof::import_json(&json).unwrap();
        assert_eq!(imported, *proof);
        assert_eq!(imported_key, public);

        // The human share text (EN and BN) imports back too,
        // and warns about the peer-id disclosure.
        for bn in [false, true] {
            let text = proof.share_text(bn, &public, NOW + 2_000).unwrap();
            assert!(text.contains("mallory"));
            let (from_text, _) = EquivocationProof::import_json(&text).unwrap();
            assert_eq!(from_text, *proof);
        }

        // Exporting against the wrong key refuses outright.
        let stranger = Identity::generate();
        assert!(proof.export_json(&stranger.signing_public(), NOW).is_err());

        // Editing a roster inside the bundle breaks the host
        // signature: import rejects, never presents as proof.
        let tampered = json.replace("mallory", "carol");
        assert!(EquivocationProof::import_json(&tampered).is_err());
        // Unknown format / version are rejected, not guessed.
        let wrong_format = json.replace(EQUIVOCATION_PROOF_FORMAT, "something-else");
        assert!(EquivocationProof::import_json(&wrong_format).is_err());
        assert!(EquivocationProof::import_json("no proof here").is_err());
    }

    #[test]
    fn reinvite_after_expiry_is_not_equivocation() {
        let host = Identity::generate();
        let public = host.signing_public();
        let call = Uuid::now_v7();
        let mut book = RosterGossipBook::new();
        let first = copy(&host, call, &["host", "alice", "bob"], "alice", NOW);
        assert_eq!(book.observe(first, &public, NOW), GossipVerdict::Consistent);
        // Same call id reused after the first window closed,
        // roster legitimately changed: disjoint windows.
        let later = NOW + crate::group_roster_signature_app::GROUP_INVITE_SIGNATURE_TTL_MILLIS;
        let second = copy(&host, call, &["host", "alice", "carol"], "alice", later);
        assert_eq!(
            book.observe(second, &public, later),
            GossipVerdict::Consistent
        );
        assert!(!book.is_equivocated(call, "host"));
    }

    #[test]
    fn replayed_copy_is_duplicate_not_a_second_verdict() {
        let host = Identity::generate();
        let public = host.signing_public();
        let call = Uuid::now_v7();
        let mut book = RosterGossipBook::new();
        let alice = copy(&host, call, &["host", "alice", "bob"], "alice", NOW);
        assert_eq!(
            book.observe(alice.clone(), &public, NOW),
            GossipVerdict::Consistent
        );
        // Byte-identical re-gossip: no new evidence.
        assert!(book.is_seen_copy(&alice, NOW));
        assert_eq!(book.observe(alice, &public, NOW), GossipVerdict::Duplicate);
        // A conflicting copy fires once; replaying it must
        // not re-fire the equivocation action every time.
        let bob = copy(&host, call, &["host", "bob", "mallory"], "bob", NOW + 1_000);
        assert!(matches!(
            book.observe(bob.clone(), &public, NOW + 1_000),
            GossipVerdict::Equivocation(_)
        ));
        assert_eq!(
            book.observe(bob, &public, NOW + 2_000),
            GossipVerdict::Duplicate
        );
        // The proof itself is retained for the warning.
        assert!(book.is_equivocated(call, "host"));
    }

    #[test]
    fn reused_nonce_different_roster_still_equivocates() {
        let host = Identity::generate();
        let public = host.signing_public();
        let call = Uuid::now_v7();
        let mut book = RosterGossipBook::new();
        let alice = copy(&host, call, &["host", "alice", "bob"], "alice", NOW);
        assert_eq!(
            book.observe(alice.clone(), &public, NOW),
            GossipVerdict::Consistent
        );
        // Host reuses alice's nonce on a split roster for
        // bob: dedupe keys on the exact copy, not the nonce,
        // so this is compared, not suppressed as a replay.
        let mut bob = copy(&host, call, &["host", "bob", "mallory"], "bob", NOW);
        bob.nonce = alice.nonce;
        bob.signature_hex = crate::app_lock::to_hex(&host.sign(&bob.signing_bytes()).to_bytes());
        assert!(!book.is_seen_copy(&bob, NOW));
        assert!(matches!(
            book.observe(bob, &public, NOW),
            GossipVerdict::Equivocation(_)
        ));
    }

    #[test]
    fn stale_and_future_copies_are_rejected() {
        let host = Identity::generate();
        let public = host.signing_public();
        let call = Uuid::now_v7();
        let mut book = RosterGossipBook::new();
        // Ancient replay: window closed over an hour ago.
        let stale = copy(&host, call, &["host", "alice", "bob"], "alice", NOW);
        let much_later = NOW
            + crate::group_roster_signature_app::GROUP_INVITE_SIGNATURE_TTL_MILLIS
            + RETAIN_PAST_EXPIRY_MILLIS;
        assert!(matches!(
            book.observe(stale, &public, much_later),
            GossipVerdict::Rejected(_)
        ));
        // Future-dated plant: issued beyond clock skew.
        let future = copy(
            &host,
            call,
            &["host", "alice", "bob"],
            "alice",
            NOW + MAX_FUTURE_SKEW_MILLIS + 1,
        );
        assert!(matches!(
            book.observe(future, &public, NOW),
            GossipVerdict::Rejected(_)
        ));
        assert!(!book.is_equivocated(call, "host"));
    }

    #[test]
    fn forged_copy_proves_nothing() {
        let host = Identity::generate();
        let public = host.signing_public();
        let call = Uuid::now_v7();
        let mut book = RosterGossipBook::new();
        let alice = copy(&host, call, &["host", "alice", "bob"], "alice", NOW);
        assert_eq!(book.observe(alice, &public, NOW), GossipVerdict::Consistent);
        // Mallory forges a "conflicting" copy: signature does
        // not verify, so it is rejected — never counted as
        // host equivocation (no framing the host).
        let mallory = Identity::generate();
        let forged = copy(&mallory, call, &["host", "bob", "mallory"], "bob", NOW);
        assert!(matches!(
            book.observe(forged, &public, NOW),
            GossipVerdict::Rejected(_)
        ));
        assert!(!book.is_equivocated(call, "host"));
    }
    #[test]
    fn foreign_flood_cannot_evict_pinned_target() {
        // The old flat 32-call soonest-expiry pool: 32 junk
        // calls signed after the target pushed it out.
        let host = Identity::generate();
        let public = host.signing_public();
        let target = Uuid::now_v7();
        let mut book = RosterGossipBook::new();
        let ours = copy(&host, target, &["host", "alice", "bob"], "alice", NOW);
        assert_eq!(
            book.observe_for_local(ours, &public, NOW, Some("alice")),
            GossipVerdict::Consistent
        );
        // Colluding member floods foreign gossip (alice not
        // on those rosters) well past the old bound.
        for _ in 0..64 {
            let junk = copy(
                &host,
                Uuid::now_v7(),
                &["host", "bob", "mallory"],
                "bob",
                NOW + 1_000,
            );
            assert_eq!(
                book.observe_for_local(junk, &public, NOW + 1_000, Some("alice")),
                GossipVerdict::Consistent
            );
        }
        // The conflicting copy for the target still lands.
        let split = copy(
            &host,
            target,
            &["host", "bob", "mallory"],
            "bob",
            NOW + 2_000,
        );
        assert!(matches!(
            book.observe_for_local(split, &public, NOW + 2_000, Some("alice")),
            GossipVerdict::Equivocation(_)
        ));
        assert!(book.is_equivocated(target, "host"));
    }

    #[test]
    fn foreign_pre_flood_does_not_block_pinned_target() {
        let host = Identity::generate();
        let public = host.signing_public();
        let mut book = RosterGossipBook::new();
        for _ in 0..64 {
            let junk = copy(
                &host,
                Uuid::now_v7(),
                &["host", "bob", "mallory"],
                "bob",
                NOW,
            );
            assert_eq!(
                book.observe_for_local(junk, &public, NOW, Some("alice")),
                GossipVerdict::Consistent
            );
        }
        // Pinned reserve is separate: our invite is tracked
        // even with the foreign tier full of this host.
        let target = Uuid::now_v7();
        let ours = copy(&host, target, &["host", "alice", "bob"], "alice", NOW);
        assert_eq!(
            book.observe_for_local(ours, &public, NOW, Some("alice")),
            GossipVerdict::Consistent
        );
        let split = copy(
            &host,
            target,
            &["host", "bob", "mallory"],
            "bob",
            NOW + 1_000,
        );
        assert!(matches!(
            book.observe_for_local(split, &public, NOW + 1_000, Some("alice")),
            GossipVerdict::Equivocation(_)
        ));
    }

    #[test]
    fn same_host_pinned_flood_cannot_evict_live_target() {
        // Even invites signed for us: admission refuses the
        // newcomers past the per-host pinned quota instead
        // of evicting the live target.
        let host = Identity::generate();
        let public = host.signing_public();
        let target = Uuid::now_v7();
        let mut book = RosterGossipBook::new();
        let ours = copy(&host, target, &["host", "alice", "bob"], "alice", NOW);
        assert_eq!(
            book.observe_for_local(ours, &public, NOW, Some("alice")),
            GossipVerdict::Consistent
        );
        for _ in 0..24 {
            let junk = copy(
                &host,
                Uuid::now_v7(),
                &["host", "alice", "bob"],
                "alice",
                NOW + 1_000,
            );
            assert_eq!(
                book.observe_for_local(junk, &public, NOW + 1_000, Some("alice")),
                GossipVerdict::Consistent
            );
        }
        let split = copy(
            &host,
            target,
            &["host", "bob", "mallory"],
            "bob",
            NOW + 2_000,
        );
        assert!(matches!(
            book.observe_for_local(split, &public, NOW + 2_000, Some("alice")),
            GossipVerdict::Equivocation(_)
        ));
    }

    #[test]
    fn proof_flood_evicts_bundles_not_the_refusal() {
        let host = Identity::generate();
        let public = host.signing_public();
        let mut book = RosterGossipBook::new();
        let mut first_call = Uuid::nil();
        for i in 0..(MAX_PROOFS + 2) {
            let call = Uuid::now_v7();
            if i == 0 {
                first_call = call;
            }
            let alice = copy(&host, call, &["host", "alice", "bob"], "alice", NOW);
            assert_eq!(
                book.observe_for_local(alice, &public, NOW, Some("alice")),
                GossipVerdict::Consistent
            );
            let bob = copy(&host, call, &["host", "bob", "mallory"], "bob", NOW + 1_000);
            assert!(matches!(
                book.observe_for_local(bob, &public, NOW + 1_000, Some("alice")),
                GossipVerdict::Equivocation(_)
            ));
        }
        // Oldest proof bundle is gone, refusal is not.
        assert!(book.proof_for(first_call, "host").is_none());
        assert!(book.is_equivocated(first_call, "host"));
    }

    #[test]
    fn fanout_copies_compact_to_representatives() {
        let host = Identity::generate();
        let public = host.signing_public();
        let call = Uuid::now_v7();
        let mut book = RosterGossipBook::new();
        // Same roster/window, many recipients: one
        // representative is enough evidence.
        for recipient in ["alice", "bob", "carol", "dave"] {
            let invite = copy(
                &host,
                call,
                &["host", "alice", "bob", "carol", "dave"],
                recipient,
                NOW,
            );
            assert_eq!(
                book.observe_for_local(invite, &public, NOW, Some("alice")),
                GossipVerdict::Consistent
            );
        }
        assert_eq!(book.copies[&(call, "host".to_string())].copies.len(), 1);
    }
}
