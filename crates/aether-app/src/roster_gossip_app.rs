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

use std::collections::HashMap;

use aether_crypto::sig::HybridVerifyingKey;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::app_lock::{from_hex, to_hex};
use crate::group_roster_signature_app::SignedGroupInvite;

/// Copies kept per `(call, host)` scale with the roster (one
/// per member, no fixed participant limit); the dynamic bound
/// stops a spammer filling memory with validly-signed junk
/// for calls that never ring.
fn max_copies_for(roster_len: usize) -> usize {
    roster_len.max(16)
}
/// Calls tracked at once; oldest observations are pruned by
/// expiry first, then this bound drops whole calls.
const MAX_TRACKED_CALLS: usize = 32;
/// Proofs retained for the warning / audit trail.
const MAX_PROOFS: usize = 16;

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
        let mut only_first: Vec<String> = self
            .first
            .members
            .iter()
            .filter(|m| !self.second.members.contains(m))
            .cloned()
            .collect();
        let mut only_second: Vec<String> = self
            .second
            .members
            .iter()
            .filter(|m| !self.first.members.contains(m))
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

/// What one observed copy means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GossipVerdict {
    /// Consistent with every copy seen for this call (or the
    /// first copy seen).
    Consistent,
    /// The host signed a conflicting roster for this call.
    Equivocation(Box<EquivocationProof>),
    /// Not usable evidence (bad signature / roster); dropped,
    /// never counted against the host.
    Rejected(String),
}

/// Verified invite copies per `(call_id, host_id)`, plus the
/// equivocation proofs found. In-memory only: proofs matter
/// for the live ring / call, and a fresh process re-gossips
/// on the next invite.
#[derive(Default)]
pub struct RosterGossipBook {
    copies: HashMap<(Uuid, String), Vec<SignedGroupInvite>>,
    proofs: Vec<EquivocationProof>,
}

impl RosterGossipBook {
    /// Empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Observe one copy (our own invite, or a member's
    /// gossiped copy). The copy is verified as evidence
    /// against the host key first — an unverifiable copy is
    /// rejected and proves nothing about anyone.
    pub fn observe(
        &mut self,
        invite: SignedGroupInvite,
        host_public: &HybridVerifyingKey,
        now_millis: u64,
    ) -> GossipVerdict {
        if let Err(reason) = invite.verify_evidence(host_public) {
            return GossipVerdict::Rejected(reason);
        }
        self.prune(now_millis);
        let key = (invite.call_id, invite.host_id.clone());
        let commitment = invite.roster_commitment();
        if let Some(existing) = self.copies.get(&key) {
            for prior in existing {
                if prior.roster_commitment() != commitment
                    && prior.group_id == invite.group_id
                    && prior.call_kind == invite.call_kind
                    && windows_overlap(prior, &invite)
                {
                    let proof = EquivocationProof {
                        call_id: invite.call_id,
                        host_id: invite.host_id.clone(),
                        first: prior.clone(),
                        second: invite,
                    };
                    // The proof must stand on its own before
                    // we act on it.
                    if proof.verify(host_public) {
                        if !self.proofs.contains(&proof) {
                            self.proofs.push(proof.clone());
                            if self.proofs.len() > MAX_PROOFS {
                                self.proofs.remove(0);
                            }
                        }
                        return GossipVerdict::Equivocation(Box::new(proof));
                    }
                }
            }
        }
        let copy_bound = max_copies_for(invite.members.len());
        let entry = self.copies.entry(key).or_default();
        // One copy per recipient is enough evidence; a
        // re-gossip of the same copy adds nothing.
        if !entry.iter().any(|c| c.nonce == invite.nonce) && entry.len() < copy_bound {
            entry.push(invite);
        }
        GossipVerdict::Consistent
    }

    /// Whether this `(call, host)` already equivocated.
    #[must_use]
    pub fn is_equivocated(&self, call_id: Uuid, host_id: &str) -> bool {
        self.proofs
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

    /// Drop copies whose window closed long enough ago that
    /// no overlapping copy can still arrive, and bound the
    /// number of tracked calls. Proofs are kept (bounded by
    /// [`MAX_PROOFS`]) so a late invite for an equivocated
    /// call is still refused.
    fn prune(&mut self, now_millis: u64) {
        // Keep an hour past expiry: gossip can arrive over a
        // slow relay, and the proof value outlives the ring.
        const RETAIN_PAST_EXPIRY_MILLIS: u64 = 60 * 60 * 1000;
        self.copies.retain(|_, copies| {
            copies.retain(|c| {
                c.expires_millis.saturating_add(RETAIN_PAST_EXPIRY_MILLIS) > now_millis
            });
            !copies.is_empty()
        });
        while self.copies.len() > MAX_TRACKED_CALLS {
            // Drop the call whose copies expire soonest.
            let oldest = self
                .copies
                .iter()
                .min_by_key(|(_, copies)| {
                    copies.iter().map(|c| c.expires_millis).min().unwrap_or(0)
                })
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => {
                    self.copies.remove(&key);
                }
                None => break,
            }
        }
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
}
