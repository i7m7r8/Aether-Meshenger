//! Honest call security status for the call screen.
//!
//! Audit finding: the call screen showed a lock icon +
//! "End-to-end encrypted" unconditionally — while ringing
//! (no media path exists yet), to a peer whose safety
//! number was never compared, and in group calls during
//! the pre-SFrame window where media is only per-leg
//! DTLS-SRTP inside the relay tree. A security label that
//! never changes teaches users to ignore it and overclaims
//! in exactly the windows that matter.
//!
//! This builder is the single source for that line. The
//! machine-readable code drives the icon/colour in Slint;
//! the text is built here in one language (EN or BN),
//! never by comparing localised strings in the UI.
//!
//! Claims, kept to what the code enforces:
//! - Signalling is ratchet-sealed + hybrid-signed before
//!   any media exists, so pending states say exactly that
//!   and that media is not connected yet.
//! - A connected 1:1 call is DTLS-SRTP with the DTLS
//!   fingerprint bound into the signed signalling; the
//!   identity claim still depends on the safety-number
//!   comparison, so verified and unverified read
//!   differently.
//! - A group call claims end-to-end (`SFrame`) media
//!   encryption only while a media key is held for the
//!   live session; before that it names the per-leg
//!   window instead of borrowing the E2E label. Per-author
//!   authorship detail stays on its own line
//!   (`authorship_status_text`).
//! - Idle / ended / failed show nothing: there is no call
//!   to secure, and a stale lock icon would lie.

/// Where the call is, for security-claim purposes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallSecurityPhase {
    /// No live call (idle / ended / failed): hide the line.
    None,
    /// Incoming offer, ringing, or connecting: signalling
    /// is sealed and signed, media is not up yet.
    Pending,
    /// Media path connected.
    Connected,
}

/// Who is on the call, for security-claim purposes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallSecurityKind {
    /// 1:1 call; `verified` is the stored safety-number
    /// comparison flag for this peer.
    Direct { verified: bool },
    /// Group call; `sframe_armed` is whether a media key
    /// is held for the live session (`SFrame` sealing on).
    Group { sframe_armed: bool },
}

/// `(code, text)` for the call screen. Code is one of
/// `""` (hide), `"pending"`, `"verified"`, `"unverified"`,
/// `"group-e2e"`, `"group-partial"`.
#[must_use]
pub fn call_security_status(
    bn: bool,
    phase: CallSecurityPhase,
    kind: CallSecurityKind,
) -> (&'static str, String) {
    match phase {
        CallSecurityPhase::None => ("", String::new()),
        CallSecurityPhase::Pending => (
            "pending",
            match (bn, kind) {
                (false, CallSecurityKind::Direct { verified: true }) => {
                    "Encrypted signalling · verified contact · media not connected yet".to_string()
                }
                (true, CallSecurityKind::Direct { verified: true }) => {
                    "এনক্রিপ্ট করা সিগন্যালিং · যাচাইকৃত যোগাযোগ · মিডিয়া এখনো সংযুক্ত হয়নি".to_string()
                }
                (false, CallSecurityKind::Direct { verified: false }) => {
                    "Encrypted signalling · identity not verified · media not connected yet"
                        .to_string()
                }
                (true, CallSecurityKind::Direct { verified: false }) => {
                    "এনক্রিপ্ট করা সিগন্যালিং · পরিচয় যাচাই হয়নি · মিডিয়া এখনো সংযুক্ত হয়নি".to_string()
                }
                (false, CallSecurityKind::Group { .. }) => {
                    "Encrypted signalling · group media not connected yet".to_string()
                }
                (true, CallSecurityKind::Group { .. }) => {
                    "এনক্রিপ্ট করা সিগন্যালিং · গ্রুপ মিডিয়া এখনো সংযুক্ত হয়নি".to_string()
                }
            },
        ),
        CallSecurityPhase::Connected => match (bn, kind) {
            (false, CallSecurityKind::Direct { verified: true }) => (
                "verified",
                "End-to-end encrypted · safety number verified".to_string(),
            ),
            (true, CallSecurityKind::Direct { verified: true }) => (
                "verified",
                "এন্ড-টু-এন্ড এনক্রিপ্টেড · সেফটি নম্বর যাচাইকৃত".to_string(),
            ),
            (false, CallSecurityKind::Direct { verified: false }) => (
                "unverified",
                "End-to-end encrypted · identity not verified — compare the safety number"
                    .to_string(),
            ),
            (true, CallSecurityKind::Direct { verified: false }) => (
                "unverified",
                "এন্ড-টু-এন্ড এনক্রিপ্টেড · পরিচয় যাচাই হয়নি — সেফটি নম্বর মেলান".to_string(),
            ),
            (false, CallSecurityKind::Group { sframe_armed: true }) => (
                "group-e2e",
                "End-to-end encrypted group media (SFrame)".to_string(),
            ),
            (true, CallSecurityKind::Group { sframe_armed: true }) => (
                "group-e2e",
                "এন্ড-টু-এন্ড এনক্রিপ্টেড গ্রুপ মিডিয়া (SFrame)".to_string(),
            ),
            (
                false,
                CallSecurityKind::Group {
                    sframe_armed: false,
                },
            ) => (
                "group-partial",
                "Group media encrypted per leg only — end-to-end key not armed yet".to_string(),
            ),
            (
                true,
                CallSecurityKind::Group {
                    sframe_armed: false,
                },
            ) => (
                "group-partial",
                "গ্রুপ মিডিয়া শুধু প্রতি লেগে এনক্রিপ্টেড — এন্ড-টু-এন্ড কী এখনো চালু হয়নি".to_string(),
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{CallSecurityKind, CallSecurityPhase, call_security_status};

    #[test]
    fn no_call_shows_no_security_claim() {
        for bn in [false, true] {
            let (code, text) = call_security_status(
                bn,
                CallSecurityPhase::None,
                CallSecurityKind::Direct { verified: true },
            );
            assert_eq!(code, "");
            assert_eq!(text.len(), 0);
        }
    }

    #[test]
    fn pending_never_claims_media_encryption() {
        for bn in [false, true] {
            for kind in [
                CallSecurityKind::Direct { verified: true },
                CallSecurityKind::Direct { verified: false },
                CallSecurityKind::Group { sframe_armed: true },
            ] {
                let (code, text) = call_security_status(bn, CallSecurityPhase::Pending, kind);
                assert_eq!(code, "pending");
                assert!(!text.contains("End-to-end encrypted"), "{text}");
                assert!(!text.contains("এন্ড-টু-এন্ড এনক্রিপ্টেড"), "{text}");
            }
        }
    }

    #[test]
    fn connected_direct_distinguishes_verified_identity() {
        let (code, text) = call_security_status(
            false,
            CallSecurityPhase::Connected,
            CallSecurityKind::Direct { verified: true },
        );
        assert_eq!(code, "verified");
        assert!(text.contains("safety number verified"), "{text}");
        let (code, text) = call_security_status(
            false,
            CallSecurityPhase::Connected,
            CallSecurityKind::Direct { verified: false },
        );
        assert_eq!(code, "unverified");
        assert!(text.contains("not verified"), "{text}");
        let (code, text) = call_security_status(
            true,
            CallSecurityPhase::Connected,
            CallSecurityKind::Direct { verified: false },
        );
        assert_eq!(code, "unverified");
        assert!(text.contains("যাচাই হয়নি"), "{text}");
        assert!(!text.contains("not verified"), "{text}");
    }

    #[test]
    fn group_claims_e2e_only_with_sframe_key() {
        let (code, _) = call_security_status(
            false,
            CallSecurityPhase::Connected,
            CallSecurityKind::Group { sframe_armed: true },
        );
        assert_eq!(code, "group-e2e");
        let (code, text) = call_security_status(
            false,
            CallSecurityPhase::Connected,
            CallSecurityKind::Group {
                sframe_armed: false,
            },
        );
        assert_eq!(code, "group-partial");
        assert!(text.contains("per leg only"), "{text}");
        assert!(!text.starts_with("End-to-end"), "{text}");
    }
}
