//! Equivocation proof import / verify UI logic.
//!
//! Export already existed (banner Copy/Share proof); this is
//! the receiving side. The user pastes a proof bundle (pure
//! JSON or the whole human share text) in Settings and the
//! app re-verifies it locally — no server, nothing is sent
//! anywhere, and importing a proof changes no state: it is
//! a verdict, not an action. In particular an imported
//! proof never blocks a host or ends a call by itself; only
//! gossip observed on this device does that.
//!
//! Trust model, stated plainly in the result text:
//! [`EquivocationProof::import_json`] proves the two signed
//! rosters conflict *under the host key bundled with the
//! proof*. Anyone can mint a fresh identity, sign two
//! conflicting rosters claiming to be some victim's peer id,
//! and bundle their own key — that bundle is internally
//! valid yet proves nothing about the victim. So the verdict
//! is three-way:
//!
//! - bundled key matches the host key this device already
//!   knows (own identity, exchanged peer identity, or the
//!   session-established key): **verified** — the named host
//!   really signed both lists;
//! - bundled key differs from the known host key: **not
//!   proof about that host** — rejected as evidence against
//!   them, however internally consistent it is;
//! - host key not known on this device: **internally valid,
//!   host unconfirmed** — the conflict is real for *some*
//!   key; who that key belongs to must be confirmed
//!   out-of-band (safety number) before accusing anyone.

use aether_crypto::sig::HybridVerifyingKey;

use crate::roster_gossip_app::EquivocationProof;

/// How far an imported proof can be trusted as evidence
/// against the host it names. Machine-readable `code` for
/// the UI colour; never derive logic from the localised
/// text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportTrust {
    /// Bundled key == host key already known on this device.
    VerifiedKnownHost,
    /// Bundle is internally valid, but this device does not
    /// know the named host's key, so the bundled key could
    /// belong to anyone.
    ValidHostUnconfirmed,
    /// Bundled key != known host key: proves nothing about
    /// the named host.
    KeyMismatch,
}

impl ImportTrust {
    /// Stable code the Slint side colours by.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::VerifiedKnownHost => "verified",
            Self::ValidHostUnconfirmed => "unconfirmed",
            Self::KeyMismatch => "mismatch",
        }
    }
}

/// One import verdict: trust level plus the localised,
/// human-readable result for the settings card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportReport {
    /// Trust level (see module docs).
    pub trust: ImportTrust,
    /// Localised result text (EN or BN, never both).
    pub text: String,
}

/// Shorten a peer id for display: full ids are 64 hex chars
/// and would drown the verdict; the differing-member lists
/// are evidence detail, not the headline.
fn short_id(id: &str) -> String {
    let short: String = id.chars().take(12).collect();
    if short.len() < id.len() {
        format!("{short}…")
    } else {
        short
    }
}

/// Differing-member list for the verdict: names are peer ids
/// here (the proof carries ids, not display names), so show
/// shortened ids, capped for readability with the remainder
/// counted — never silently dropped.
fn member_list(ids: &[String], bn: bool) -> String {
    const SHOWN: usize = 4;
    if ids.is_empty() {
        return "—".to_string();
    }
    let shown: Vec<String> = ids.iter().take(SHOWN).map(|id| short_id(id)).collect();
    if ids.len() > SHOWN {
        let rest = ids.len() - SHOWN;
        if bn {
            format!("{} + আরও {rest} জন", shown.join(", "))
        } else {
            format!("{} + {rest} more", shown.join(", "))
        }
    } else {
        shown.join(", ")
    }
}

/// Assess an already-parsed, internally-verified proof
/// against the host key this device knows (if any).
/// `host_label` is the display name for the host when known,
/// else a shortened id — the caller resolves it; the proof
/// itself carries only ids.
#[must_use]
pub fn assess(
    proof: &EquivocationProof,
    bundled_key: &HybridVerifyingKey,
    known_host_key: Option<&HybridVerifyingKey>,
    host_label: &str,
    bn: bool,
) -> ImportReport {
    let trust = match known_host_key {
        Some(known) if known == bundled_key => ImportTrust::VerifiedKnownHost,
        Some(_) => ImportTrust::KeyMismatch,
        None => ImportTrust::ValidHostUnconfirmed,
    };
    let (a, b) = proof.commitment_pair();
    let (only_first, only_second) = proof.differing_members();
    let first_list = member_list(&only_first, bn);
    let second_list = member_list(&only_second, bn);
    let call = short_id(&proof.call_id.to_string());
    let text = match (trust, bn) {
        (ImportTrust::VerifiedKnownHost, false) => format!(
            "Verified: {host_label} signed two different participant lists for call {call}. \
             The bundled key matches the host key this device already knows, so this is real \
             proof against that host.\nRoster fingerprints: {a} vs {b}\n\
             Only in the first list: {first_list}\nOnly in the second list: {second_list}"
        ),
        (ImportTrust::VerifiedKnownHost, true) => format!(
            "যাচাই হয়েছে: {host_label} কল {call}-এর জন্য দুটি ভিন্ন অংশগ্রহণকারী-তালিকায় সই করেছে। \
             প্রমাণের key এই ডিভাইসে আগে থেকে জানা হোস্ট key-র সঙ্গে মিলেছে, তাই এটি ওই হোস্টের \
             বিরুদ্ধে আসল প্রমাণ।\nতালিকার fingerprint: {a} বনাম {b}\n\
             শুধু প্রথম তালিকায়: {first_list}\nশুধু দ্বিতীয় তালিকায়: {second_list}"
        ),
        (ImportTrust::ValidHostUnconfirmed, false) => format!(
            "Internally valid, host unconfirmed: the two lists for call {call} really do \
             conflict under the key bundled with the proof, but this device does not know \
             {host_label}'s key, so that bundled key could belong to anyone. Confirm the \
             host's safety number out-of-band before treating this as proof against them.\n\
             Roster fingerprints: {a} vs {b}\n\
             Only in the first list: {first_list}\nOnly in the second list: {second_list}"
        ),
        (ImportTrust::ValidHostUnconfirmed, true) => format!(
            "ভেতরে বৈধ, হোস্ট নিশ্চিত নয়: কল {call}-এর দুটি তালিকা প্রমাণের সঙ্গে থাকা key-র \
             অধীনে সত্যিই পরস্পরবিরোধী, কিন্তু এই ডিভাইস {host_label}-এর key জানে না, তাই ওই key \
             যে কারো হতে পারে। তাদের বিরুদ্ধে প্রমাণ হিসেবে ধরার আগে অন্য মাধ্যমে হোস্টের safety \
             number মিলিয়ে নিন।\nতালিকার fingerprint: {a} বনাম {b}\n\
             শুধু প্রথম তালিকায়: {first_list}\nশুধু দ্বিতীয় তালিকায়: {second_list}"
        ),
        (ImportTrust::KeyMismatch, false) => format!(
            "Not proof about {host_label}: the key bundled with this proof does not match \
             the host key this device already knows. Anyone can sign two conflicting lists \
             with their own key and write someone else's name on them, so this bundle proves \
             nothing about {host_label}."
        ),
        (ImportTrust::KeyMismatch, true) => format!(
            "{host_label} সম্পর্কে প্রমাণ নয়: এই প্রমাণের সঙ্গে থাকা key এই ডিভাইসে আগে থেকে \
             জানা হোস্ট key-র সঙ্গে মেলে না। যে কেউ নিজের key দিয়ে দুটি পরস্পরবিরোধী তালিকায় সই \
             করে অন্যের নাম বসিয়ে দিতে পারে, তাই এই bundle {host_label} সম্পর্কে কিছুই প্রমাণ করে না।"
        ),
    };
    ImportReport { trust, text }
}

/// Localised rejection text for a bundle that does not even
/// parse/verify internally. The core reason stays attached
/// (it is the exact failure, e.g. tampered roster); the
/// headline is localised.
#[must_use]
pub fn rejection_text(reason: &str, bn: bool) -> String {
    if bn {
        format!("এই প্রমাণ বৈধ নয় — এটি কিছুই প্রমাণ করে না। কারণ: {reason}")
    } else {
        format!("This proof is not valid — it proves nothing. Reason: {reason}")
    }
}

/// Localised text for an empty paste field.
#[must_use]
pub fn empty_text(bn: bool) -> String {
    if bn {
        "আগে প্রমাণের লেখা বা JSON paste করুন, তারপর যাচাই করুন।".to_string()
    } else {
        "Paste the proof text or JSON first, then verify.".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group_roster_signature_app::SignedGroupInvite;
    use crate::roster_gossip_app::RosterGossipBook;
    use aether_crypto::Identity;
    use aether_media::GroupCallKind;
    use uuid::Uuid;

    const NOW: u64 = 1_700_000_000_000;

    fn proof_from(host: &Identity) -> EquivocationProof {
        let call = Uuid::now_v7();
        let mut book = RosterGossipBook::new();
        for (members, recipient) in [
            (vec!["host", "alice", "bob"], "alice"),
            (vec!["host", "bob", "mallory"], "bob"),
        ] {
            let mut invite = SignedGroupInvite::unsigned(
                call,
                None,
                GroupCallKind::Audio,
                "host".into(),
                members.into_iter().map(str::to_string).collect(),
            );
            invite.sign_for(host, recipient, NOW).unwrap();
            if let crate::roster_gossip_app::GossipVerdict::Equivocation(proof) =
                book.observe(invite, &host.signing_public(), NOW)
            {
                return *proof;
            }
        }
        panic!("split roster must produce a proof");
    }

    #[test]
    fn known_key_match_is_verified_in_both_languages() {
        let host = Identity::generate();
        let proof = proof_from(&host);
        for bn in [false, true] {
            let report = assess(
                &proof,
                &host.signing_public(),
                Some(&host.signing_public()),
                "Host",
                bn,
            );
            assert_eq!(report.trust, ImportTrust::VerifiedKnownHost);
            assert_eq!(report.trust.code(), "verified");
            assert!(report.text.contains("alice"));
            assert!(report.text.contains("mallory"));
        }
    }

    #[test]
    fn forged_bundle_with_attacker_key_is_not_proof_about_victim() {
        // Attacker mints their own identity, signs two
        // conflicting rosters naming the victim as host, and
        // bundles their own key. The bundle is internally
        // valid — import_json accepts it — but against the
        // victim's known key it must read as mismatch, never
        // as verified proof.
        let victim = Identity::generate();
        let attacker = Identity::generate();
        let proof = proof_from(&attacker);
        let json = proof.export_json(&attacker.signing_public(), NOW).unwrap();
        let (imported, bundled) = EquivocationProof::import_json(&json).unwrap();
        let report = assess(
            &imported,
            &bundled,
            Some(&victim.signing_public()),
            "Victim",
            false,
        );
        assert_eq!(report.trust, ImportTrust::KeyMismatch);
        assert_eq!(report.trust.code(), "mismatch");
        assert!(report.text.contains("Not proof about Victim"));
    }

    #[test]
    fn unknown_host_is_valid_but_unconfirmed() {
        let host = Identity::generate();
        let proof = proof_from(&host);
        let report = assess(&proof, &host.signing_public(), None, "host…", true);
        assert_eq!(report.trust, ImportTrust::ValidHostUnconfirmed);
        assert_eq!(report.trust.code(), "unconfirmed");
        assert!(report.text.contains("হোস্ট নিশ্চিত নয়"));
    }

    #[test]
    fn rejection_and_empty_text_are_localised() {
        assert!(rejection_text("tampered", false).contains("not valid"));
        assert!(rejection_text("tampered", true).contains("বৈধ নয়"));
        assert!(empty_text(false).contains("Paste"));
        assert!(empty_text(true).contains("paste"));
    }
}
