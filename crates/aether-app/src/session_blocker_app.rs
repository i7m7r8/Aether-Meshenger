//! Session/contact blocker reason codes (diagnostics honesty).
//!
//! A queued message to a peer with no ratchet session used to
//! say only "Waiting for secure session — contact request
//! retrying" for hours, whether the real blocker was no DHT
//! candidate, a failed dial, a handshake that never answered,
//! or a prekey bundle that never arrived. A screenshot of that
//! chip proved nothing about which step was stuck.
//!
//! Every establishment step now records its exact failure
//! here as a stable reason code, and the retry chip renders
//! the latest code with its age, EN/BN:
//! `Waiting for secure session · NO_CANDIDATE — no DHT
//! address found for peer (2 min ago)`.
//!
//! Honesty rules:
//! - A code is recorded only at the site that observed the
//!   failure (lookup returned nothing, dial timed out,
//!   in-flight marker expired, bundle request could not be
//!   sent / never answered). Nothing is inferred from the
//!   mere absence of a session: with no recorded failure the
//!   chip says `NO_ATTEMPT_YET` instead of guessing.
//! - The age is real (record time), so a stale code from an
//!   hour ago cannot masquerade as the current blocker.
//! - A live session clears the peer's code; the chip only
//!   reads this registry while no session exists, or while
//!   the contact request is still pending acceptance.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use crate::now_millis;

/// Why the last session/contact establishment attempt for a
/// peer did not produce a session. Codes are stable strings
/// for screenshots/support; never rename a shipped code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionBlocker {
    /// No dialable address: DHT lookup found no candidate
    /// and no invite/known address exists.
    NoCandidate,
    /// A candidate existed but the handshake dial (direct
    /// and relay fallback) timed out or errored.
    DialFailed,
    /// The Initiate went out but no Respond arrived before
    /// the in-flight marker expired.
    HandshakeTimeout,
    /// The Initiate was sent (direct or relay) and the
    /// Respond is still within its window.
    HandshakeWaiting,
    /// The prekey bundle request could not be sent, or was
    /// sent and no verified bundle came back in the grace
    /// window.
    BundleFailed,
    /// The peer's current public identity has not arrived
    /// (or no longer matches the pinned fingerprint), so
    /// initiating would address stale keys.
    IdentityWaiting,
    /// The P2P node task is not running, so nothing can be
    /// sent at all.
    NodeDown,
    /// A session exists but the contact request is still
    /// pending the peer's acceptance.
    ContactPending,
}

impl SessionBlocker {
    /// Stable machine-readable code shown verbatim in the UI.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::NoCandidate => "NO_CANDIDATE",
            Self::DialFailed => "DIAL_FAILED",
            Self::HandshakeTimeout => "HANDSHAKE_TIMEOUT",
            Self::HandshakeWaiting => "HANDSHAKE_WAITING",
            Self::BundleFailed => "BUNDLE_FAILED",
            Self::IdentityWaiting => "IDENTITY_WAITING",
            Self::NodeDown => "NODE_DOWN",
            Self::ContactPending => "CONTACT_PENDING",
        }
    }

    /// Short human explanation, EN/BN.
    pub(crate) fn explain(self, bn: bool) -> &'static str {
        match (self, bn) {
            (Self::NoCandidate, false) => "no DHT address found for peer",
            (Self::NoCandidate, true) => "peer-এর DHT address পাওয়া যায়নি",
            (Self::DialFailed, false) => "dial to peer failed",
            (Self::DialFailed, true) => "peer-কে dial করা যায়নি",
            (Self::HandshakeTimeout, false) => "peer did not answer the handshake",
            (Self::HandshakeTimeout, true) => "peer handshake-এর উত্তর দেয়নি",
            (Self::HandshakeWaiting, false) => "handshake sent, awaiting peer reply",
            (Self::HandshakeWaiting, true) => "handshake পাঠানো হয়েছে, peer-এর উত্তরের অপেক্ষায়",
            (Self::BundleFailed, false) => "prekey bundle did not arrive",
            (Self::BundleFailed, true) => "prekey bundle আসেনি",
            (Self::IdentityWaiting, false) => "waiting for peer identity",
            (Self::IdentityWaiting, true) => "peer identity-র অপেক্ষায়",
            (Self::NodeDown, false) => "P2P node is not running",
            (Self::NodeDown, true) => "P2P node চলছে না",
            (Self::ContactPending, false) => "contact request awaiting acceptance",
            (Self::ContactPending, true) => "যোগাযোগের অনুরোধ গ্রহণের অপেক্ষায়",
        }
    }
}

fn registry() -> &'static Mutex<HashMap<String, (SessionBlocker, u64)>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, (SessionBlocker, u64)>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Record the exact failure observed for `peer_id` just now.
/// Later failures replace earlier ones: the chip must name
/// the most recent blocker, not the first.
pub(crate) fn record(peer_id: &str, blocker: SessionBlocker) {
    if let Ok(mut guard) = registry().lock() {
        guard.insert(peer_id.to_string(), (blocker, now_millis()));
    }
}

/// A session (or acceptance) landed: the blocker is over.
pub(crate) fn clear(peer_id: &str) {
    if let Ok(mut guard) = registry().lock() {
        guard.remove(peer_id);
    }
}

/// Latest recorded blocker for a peer, if any attempt has
/// actually failed this process run.
pub(crate) fn current(peer_id: &str) -> Option<(SessionBlocker, u64)> {
    registry().lock().ok()?.get(peer_id).copied()
}

/// Compact age for a recorded blocker, rounded down so it
/// never overstates freshness.
fn age_label(age_ms: u64, bn: bool) -> String {
    let seconds = age_ms / 1_000;
    if seconds < 60 {
        if bn {
            format!("{seconds} সেকেন্ড আগে")
        } else {
            format!("{seconds}s ago")
        }
    } else if seconds < 3_600 {
        let minutes = seconds / 60;
        if bn {
            format!("{minutes} মিনিট আগে")
        } else {
            format!("{minutes} min ago")
        }
    } else {
        let hours = seconds / 3_600;
        if bn {
            format!("{hours} ঘণ্টা আগে")
        } else {
            format!("{hours} h ago")
        }
    }
}

/// Pure chip suffix for a recorded blocker (or its honest
/// absence). Split out for tests.
fn suffix(blocker: Option<(SessionBlocker, u64)>, now: u64, bn: bool) -> String {
    match blocker {
        Some((blocker, at)) => format!(
            "{} — {} ({})",
            blocker.code(),
            blocker.explain(bn),
            age_label(now.saturating_sub(at), bn)
        ),
        None if bn => "NO_ATTEMPT_YET — এখনো কোনো চেষ্টা ব্যর্থ হয়নি".to_string(),
        None => "NO_ATTEMPT_YET — no attempt has failed yet".to_string(),
    }
}

/// Reason-code suffix for `peer_id`'s retry chip.
pub(crate) fn chip_suffix(peer_id: &str, bn: bool) -> String {
    suffix(current(peer_id), now_millis(), bn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable_and_explained_in_both_languages() {
        for blocker in [
            SessionBlocker::NoCandidate,
            SessionBlocker::DialFailed,
            SessionBlocker::HandshakeTimeout,
            SessionBlocker::HandshakeWaiting,
            SessionBlocker::BundleFailed,
            SessionBlocker::IdentityWaiting,
            SessionBlocker::NodeDown,
            SessionBlocker::ContactPending,
        ] {
            assert!(!blocker.code().is_empty());
            assert!(
                blocker
                    .code()
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c == '_')
            );
            assert!(!blocker.explain(false).is_empty());
            assert!(!blocker.explain(true).is_empty());
            assert_ne!(blocker.explain(false), blocker.explain(true));
        }
    }

    #[test]
    fn suffix_names_code_reason_and_real_age() {
        let at = 1_000_000;
        assert_eq!(
            suffix(Some((SessionBlocker::NoCandidate, at)), at + 125_000, false),
            "NO_CANDIDATE — no DHT address found for peer (2 min ago)"
        );
        assert_eq!(
            suffix(Some((SessionBlocker::DialFailed, at)), at + 9_000, true),
            "DIAL_FAILED — peer-কে dial করা যায়নি (9 সেকেন্ড আগে)"
        );
        // No recorded failure is stated, never guessed.
        assert_eq!(
            suffix(None, at, false),
            "NO_ATTEMPT_YET — no attempt has failed yet"
        );
    }

    #[test]
    fn registry_keeps_latest_and_clears() {
        let peer = "blocker-test-peer";
        clear(peer);
        assert_eq!(current(peer), None);
        record(peer, SessionBlocker::NoCandidate);
        record(peer, SessionBlocker::HandshakeTimeout);
        assert_eq!(
            current(peer).map(|(blocker, _)| blocker),
            Some(SessionBlocker::HandshakeTimeout)
        );
        clear(peer);
        assert_eq!(current(peer), None);
    }
}
