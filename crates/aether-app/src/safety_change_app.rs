//! Safety-number change alert (identity-key change).
//!
//! Gap this closes: an accepted contact's identity key could
//! change silently. Re-adding an invite overwrote the pinned
//! fingerprint, the stored safety number and the verified flag
//! with no warning; an identity exchange for a peer with no
//! pinned fingerprint overwrote the stored public identity
//! while the contact kept the *old* safety number and its
//! verified flag. Either way the user kept trusting a number
//! that no longer described the keys in use — exactly the
//! reinstall / impersonation case Signal warns about.
//!
//! Model: when a *different* safety number becomes a contact's
//! current number (accepted change), or a different identity
//! key is presented and rejected against the pinned
//! fingerprint (rejected presentation), an alert is persisted
//! in the encrypted store (`app_state`, like the contact book)
//! until the user re-verifies the new number out of band
//! (accepted) or the pinned identity shows up again / a new
//! invite is added (rejected). The chat header banner and the
//! verify screen read the same record, so the warning survives
//! restarts and cannot be missed by switching chats. A system
//! message is also dropped into the direct conversation at
//! detection time, so the change is visible in history even
//! after the banner is cleared by re-verification.
//!
//! First sight of a safety number is *not* a change: a contact
//! that never had a number (v1 invite) gaining one is the
//! normal fingerprint exchange, and alerting on it would train
//! users to ignore the real warning.

use std::collections::HashMap;

use aether_store::Store;
use serde::{Deserialize, Serialize};

/// Encrypted `app_state` key for the alert book.
pub const APP_STATE_KEY: &str = "safety_change_alerts";

/// How the different identity key arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyChangeKind {
    /// The new number is now the contact's current number
    /// (new invite added, or identity exchange accepted).
    /// Verified is reset; re-verifying the new number clears
    /// the alert.
    Accepted,
    /// A different identity key was presented but rejected
    /// against the pinned fingerprint; the stored keys and
    /// number are unchanged. Clears when the pinned identity
    /// is seen again or a new invite supersedes it.
    Rejected,
}

/// One unacknowledged safety-number change for a peer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyChangeAlert {
    /// Peer (endpoint id) whose identity key changed.
    pub peer_id: String,
    /// Safety number before the change.
    pub old_safety_number: String,
    /// Safety number after the change (presented number, for
    /// a rejected presentation).
    pub new_safety_number: String,
    /// Whether the old number had been verified out of band.
    /// A change away from a *verified* number is the loudest
    /// case and the wording says so.
    pub was_verified: bool,
    /// Accepted vs rejected presentation.
    pub kind: SafetyChangeKind,
    /// The change arrived with a signed key-rotation
    /// statement from the previous identity key (reinstall /
    /// new phone handover). Continuity is proven, but a
    /// compromised old key could sign too, so the warning
    /// still stands until re-verification — the wording says
    /// both halves.
    #[serde(default)]
    pub signed_rotation: bool,
    /// Unix millis when first detected.
    pub detected_millis: u64,
}

/// What comparing a stored safety number with a newly seen
/// one means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SafetyNumberTransition {
    /// No number was stored before: normal first exchange.
    FirstSeen,
    /// Same number: nothing changed.
    Unchanged,
    /// A different number replaces a stored one: alert.
    Changed,
}

/// Classify `new` against the previously stored number.
/// Comparison is digit-exact after trimming; stored numbers
/// are canonical digit strings from `safety_number`.
#[must_use]
pub fn classify(old: Option<&str>, new: &str) -> SafetyNumberTransition {
    match old.map(str::trim).filter(|old| !old.is_empty()) {
        None => SafetyNumberTransition::FirstSeen,
        Some(old) if old == new.trim() => SafetyNumberTransition::Unchanged,
        Some(_) => SafetyNumberTransition::Changed,
    }
}

/// Insert `alert` into the book. Returns `true` when this is
/// a new alert the user has not seen (caller drops the system
/// message / repaints). Re-detecting the same change (same
/// peer, same new number, same kind) keeps the earliest
/// record and returns `false`, so repeated identity exchanges
/// do not spam history. A different new number, or an
/// accepted change superseding a rejected presentation,
/// replaces the record and returns `true`.
pub fn record_in_book(
    book: &mut HashMap<String, SafetyChangeAlert>,
    alert: SafetyChangeAlert,
) -> bool {
    if let Some(existing) = book.get(&alert.peer_id)
        && existing.new_safety_number == alert.new_safety_number
        && existing.kind == alert.kind
    {
        return false;
    }
    book.insert(alert.peer_id.clone(), alert);
    true
}

/// Load the alert book from the encrypted store. A missing or
/// unreadable record is an empty book — never a fabricated
/// alert, and detection re-records on the next change.
#[must_use]
pub fn load_book(store: &Store) -> HashMap<String, SafetyChangeAlert> {
    store
        .get_app_state::<HashMap<String, SafetyChangeAlert>>(APP_STATE_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Persist `alert`; `true` when newly recorded (see
/// [`record_in_book`]).
pub fn record_alert(store: &Store, alert: SafetyChangeAlert) -> bool {
    let mut book = load_book(store);
    if !record_in_book(&mut book, alert) {
        return false;
    }
    match store.put_app_state(APP_STATE_KEY, &book) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!("could not persist safety-change alert: {e}");
            false
        }
    }
}

/// The unacknowledged alert for a peer, if any.
#[must_use]
pub fn alert_for(store: &Store, peer_id: &str) -> Option<SafetyChangeAlert> {
    load_book(store).remove(peer_id)
}

/// Clear a peer's alert (re-verified, pinned identity seen
/// again, or superseded). Returns whether one was present.
pub fn clear_alert(store: &Store, peer_id: &str) -> bool {
    let mut book = load_book(store);
    if book.remove(peer_id).is_none() {
        return false;
    }
    if let Err(e) = store.put_app_state(APP_STATE_KEY, &book) {
        tracing::warn!("could not persist safety-change alert clear: {e}");
        return false;
    }
    true
}

/// Clear an accepted-change alert only when the number the
/// user just verified is the alert's new number: verifying a
/// stale number must never silence a change warning.
pub fn clear_alert_if_verified(store: &Store, peer_id: &str, verified_number: &str) -> bool {
    match alert_for(store, peer_id) {
        Some(alert)
            if alert.kind == SafetyChangeKind::Accepted
                && alert.new_safety_number.trim() == verified_number.trim() =>
        {
            clear_alert(store, peer_id)
        }
        _ => false,
    }
}

/// Chat-header banner text for an alert, in the UI language.
/// Names the contact, says whether the old number was
/// verified, gives the benign explanation (reinstall / new
/// phone) without endorsing it, and tells the user the one
/// action that clears it. Never claims the change is safe.
#[must_use]
pub fn banner_text(alert: &SafetyChangeAlert, display_name: &str, bn: bool) -> String {
    if alert.signed_rotation && alert.kind == SafetyChangeKind::Accepted {
        return if bn {
            format!(
                "⚠ {display_name}-এর সেফটি নম্বর বদলে গেছে, তবে আগের identity key দিয়ে \
                 সই করা rotation statement এসেছে — reinstall বা নতুন ফোনের handover \
                 হিসেবে এটি যাচাই করা। তবু পুরনো key অন্যের হাতে গেলে তিনিও সই করতে \
                 পারতেন, তাই এই চ্যাটকে বিশ্বাস করার আগে নতুন নম্বরটি আলাদাভাবে \
                 মেলান। যাচাই করতে ট্যাপ করুন।"
            )
        } else {
            format!(
                "⚠ Safety number changed for {display_name}, with a rotation statement \
                 signed by their previous identity key — the reinstall / new-phone \
                 handover checks out. A compromised old key could sign one too, so \
                 compare the new number out of band before trusting this chat. Tap to \
                 verify."
            )
        };
    }
    match (alert.kind, alert.was_verified, bn) {
        (SafetyChangeKind::Accepted, true, false) => format!(
            "⚠ Safety number changed for {display_name}. The old number was verified by you. \
             This happens after a reinstall or new phone, but it can also mean someone else \
             is using this identity. Compare the new number out of band before trusting \
             this chat. Tap to verify."
        ),
        (SafetyChangeKind::Accepted, false, false) => format!(
            "⚠ Safety number changed for {display_name}. This happens after a reinstall or \
             new phone, but it can also mean someone else is using this identity. Compare \
             the new number out of band before trusting this chat. Tap to verify."
        ),
        (SafetyChangeKind::Rejected, _, false) => format!(
            "⚠ {display_name} presented a different identity key and it was rejected — \
             the keys you pinned are unchanged. If they reinstalled, ask them for a new \
             invite and compare the new safety number out of band."
        ),
        (SafetyChangeKind::Accepted, true, true) => format!(
            "⚠ {display_name}-এর সেফটি নম্বর বদলে গেছে। পুরনো নম্বরটি আপনি যাচাই করেছিলেন। \
             reinstall বা নতুন ফোনের পর এমন হয়, কিন্তু অন্য কেউ এই পরিচয় ব্যবহার করলেও \
             এমন হতে পারে। এই চ্যাটকে বিশ্বাস করার আগে নতুন নম্বরটি আলাদাভাবে মেলান। \
             যাচাই করতে ট্যাপ করুন।"
        ),
        (SafetyChangeKind::Accepted, false, true) => format!(
            "⚠ {display_name}-এর সেফটি নম্বর বদলে গেছে। reinstall বা নতুন ফোনের পর এমন \
             হয়, কিন্তু অন্য কেউ এই পরিচয় ব্যবহার করলেও এমন হতে পারে। এই চ্যাটকে বিশ্বাস \
             করার আগে নতুন নম্বরটি আলাদাভাবে মেলান। যাচাই করতে ট্যাপ করুন।"
        ),
        (SafetyChangeKind::Rejected, _, true) => format!(
            "⚠ {display_name} অন্য identity key পাঠিয়েছেন এবং তা প্রত্যাখ্যাত হয়েছে — \
             আপনার pin করা key অপরিবর্তিত আছে। তিনি reinstall করে থাকলে নতুন invite \
             চান এবং নতুন সেফটি নম্বরটি আলাদাভাবে মেলান।"
        ),
    }
}

/// History system-message body dropped into the direct
/// conversation at detection time (current UI language; the
/// banner stays live-localised). Carries old and new numbers
/// so the change remains auditable after re-verification.
#[must_use]
pub fn system_message_text(alert: &SafetyChangeAlert, display_name: &str, bn: bool) -> String {
    let banner = banner_text(alert, display_name, bn);
    if bn {
        format!(
            "{banner}\nপুরনো সেফটি নম্বর: {}\nনতুন সেফটি নম্বর: {}\nশনাক্তের সময় (unix millis): {}",
            alert.old_safety_number, alert.new_safety_number, alert.detected_millis
        )
    } else {
        format!(
            "{banner}\nOld safety number: {}\nNew safety number: {}\nDetected at (unix millis): {}",
            alert.old_safety_number, alert.new_safety_number, alert.detected_millis
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(kind: SafetyChangeKind, new: &str) -> SafetyChangeAlert {
        SafetyChangeAlert {
            peer_id: "peer-1".to_string(),
            old_safety_number: "11111".to_string(),
            new_safety_number: new.to_string(),
            was_verified: true,
            kind,
            signed_rotation: false,
            detected_millis: 42,
        }
    }

    #[test]
    fn first_seen_and_unchanged_never_alert() {
        assert_eq!(classify(None, "22222"), SafetyNumberTransition::FirstSeen);
        assert_eq!(
            classify(Some(""), "22222"),
            SafetyNumberTransition::FirstSeen
        );
        assert_eq!(
            classify(Some("22222"), "22222"),
            SafetyNumberTransition::Unchanged
        );
        assert_eq!(
            classify(Some("11111"), "22222"),
            SafetyNumberTransition::Changed
        );
    }

    #[test]
    fn same_change_records_once_accepted_supersedes_rejected() {
        let mut book = HashMap::new();
        assert!(record_in_book(
            &mut book,
            alert(SafetyChangeKind::Rejected, "22222")
        ));
        // Repeated presentation of the same rejected key: no
        // second system message.
        assert!(!record_in_book(
            &mut book,
            alert(SafetyChangeKind::Rejected, "22222")
        ));
        // User adds the new invite: accepted change replaces
        // the rejected record and alerts again.
        assert!(record_in_book(
            &mut book,
            alert(SafetyChangeKind::Accepted, "22222")
        ));
        assert_eq!(
            book["peer-1"].kind,
            SafetyChangeKind::Accepted,
            "accepted change must supersede the rejected record"
        );
        // A further different number is a fresh change.
        assert!(record_in_book(
            &mut book,
            alert(SafetyChangeKind::Accepted, "33333")
        ));
    }

    #[test]
    fn banner_names_verified_history_and_never_endorses_change() {
        let verified = banner_text(&alert(SafetyChangeKind::Accepted, "22222"), "Rahim", false);
        assert!(verified.contains("Rahim"));
        assert!(verified.contains("old number was verified"));
        assert!(verified.contains("out of band"));
        let rejected = banner_text(&alert(SafetyChangeKind::Rejected, "22222"), "Rahim", false);
        assert!(rejected.contains("rejected"));
        assert!(rejected.contains("unchanged"));
        let bn = banner_text(&alert(SafetyChangeKind::Accepted, "22222"), "রহিম", true);
        assert!(bn.contains("সেফটি নম্বর বদলে গেছে"));
        let mut signed = alert(SafetyChangeKind::Accepted, "22222");
        signed.signed_rotation = true;
        let signed_banner = banner_text(&signed, "Rahim", false);
        assert!(signed_banner.contains("signed by their previous identity key"));
        assert!(signed_banner.contains("out of band"));
        let signed_bn = banner_text(&signed, "রহিম", true);
        assert!(signed_bn.contains("rotation statement"));
        let system =
            system_message_text(&alert(SafetyChangeKind::Accepted, "22222"), "Rahim", false);
        assert!(system.contains("Old safety number: 11111"));
        assert!(system.contains("New safety number: 22222"));
    }
}
