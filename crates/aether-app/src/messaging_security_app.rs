//! Honest messaging security status for the chat header.
//!
//! Audit finding: the chat screen's security claims were
//! scattered and static. The empty-chat pill said
//! "End-to-end encrypted" unconditionally — with no chat
//! selected, to an unverified peer, and in a group whose
//! members were never identity-checked. The header subtitle
//! showed only "Verified"/"Unverified" for direct chats and
//! just the kind ("Group"/"Channel") otherwise, and it
//! vanished entirely behind typing/presence text. The
//! `current-chat-safety` string Rust computed on every
//! refresh was never rendered by the Slint UI at all.
//!
//! This builder is the single source for the line, mirroring
//! `call_security_app`: the machine-readable code drives the
//! icon in Slint; the text is built here in one language
//! (EN or BN), never by comparing localised strings in UI.
//!
//! Claims, kept to what the code enforces:
//! - Direct chats are ratchet-sealed (sealed sender) whether
//!   or not the safety number was compared, so encryption is
//!   claimed always; identity is claimed only when the stored
//!   verified flag is set, and a peer who never exchanged a
//!   fingerprint gets its own honest state (no safety number
//!   exists to compare yet).
//! - Groups/channels are encrypted under the shared group
//!   key; the identity claim is the count of other members
//!   whose safety number this device verified. "All members
//!   verified" only when every other member is verified.
//! - Saved Messages never leaves the device: it says so
//!   instead of borrowing an E2E label.
//! - No open chat shows nothing.

/// Cached group/channel header facts: how many other members
/// are safety-number verified, plus the joined member display
/// names a group header shows.
///
/// Why: the header refreshes on every message-list refresh,
/// and computing these facts used to read every member's
/// contact record each time — worse, the member names went
/// through a helper that decrypted the *whole* contacts table
/// per member, so a large roster paid O(members × contacts)
/// AEAD decrypts per refresh. One entry (the open
/// conversation) is enough: switching chats replaces it, so
/// memory stays O(open roster), with no roster-size cap.
///
/// An entry is only reused when the conversation id, kind,
/// the exact member list (compared element for element, no
/// hash that could collide into a stale security claim) and
/// the store's contacts generation all match. The generation
/// is bumped by the store on every contact write/delete and
/// on backup restore, so marking a member verified (or
/// unmarking, renaming, deleting) can never leave a stale
/// count or name on screen. Callers must capture the
/// generation *before* reading contacts on a miss and store
/// the entry under that captured value: a contact write that
/// lands mid-computation then bumps the generation past the
/// entry, and the next refresh recomputes instead of
/// trusting a possibly mixed snapshot.
#[derive(Debug, Default)]
pub struct GroupVerifiedCountCache {
    entry: Option<GroupVerifiedCountEntry>,
}

#[derive(Debug)]
struct GroupVerifiedCountEntry {
    conversation_id: String,
    channel: bool,
    contacts_generation: u64,
    members: Vec<String>,
    other_members: usize,
    verified: usize,
    /// Joined member display names for a group header;
    /// empty for a channel, which shows no member list.
    member_names: String,
}

impl GroupVerifiedCountCache {
    /// `(other_members, verified, member_names)` when the
    /// cached entry describes exactly this conversation,
    /// kind, roster and contacts generation.
    #[must_use]
    pub fn get(
        &self,
        conversation_id: &str,
        channel: bool,
        contacts_generation: u64,
        members: &[String],
    ) -> Option<(usize, usize, String)> {
        let entry = self.entry.as_ref()?;
        if entry.conversation_id != conversation_id
            || entry.channel != channel
            || entry.contacts_generation != contacts_generation
            || entry.members != members
        {
            return None;
        }
        Some((
            entry.other_members,
            entry.verified,
            entry.member_names.clone(),
        ))
    }

    /// Replace the cached entry. `contacts_generation` must
    /// be the value captured before the contacts behind
    /// `verified` / `member_names` were read (see the type
    /// docs), never a value re-read afterwards.
    pub fn store(
        &mut self,
        conversation_id: &str,
        channel: bool,
        contacts_generation: u64,
        members: &[String],
        facts: (usize, usize, String),
    ) {
        let (other_members, verified, member_names) = facts;
        self.entry = Some(GroupVerifiedCountEntry {
            conversation_id: conversation_id.to_string(),
            channel,
            contacts_generation,
            members: members.to_vec(),
            other_members,
            verified,
            member_names,
        });
    }
}

/// Who the open conversation is with, for security claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessagingSecurityKind {
    /// No open conversation: hide the line.
    None,
    /// Saved Messages self-chat (on-device only).
    Saved,
    /// 1:1 chat. `verified` is the stored safety-number
    /// comparison flag; `safety_available` is whether a
    /// safety number exists to compare at all.
    Direct {
        verified: bool,
        safety_available: bool,
    },
    /// Group chat under the shared group key.
    /// `other_members` excludes this device; `verified` of
    /// them have a compared safety number on this device.
    Group {
        other_members: usize,
        verified: usize,
    },
    /// Broadcast channel; same group-key path as groups.
    Channel {
        other_members: usize,
        verified: usize,
    },
}

/// `(code, text)` for the chat header. Code is one of `""`
/// (hide), `"verified"`, `"unverified"`, `"no-safety"`,
/// `"group-e2e"`, `"group-partial"`, `"saved"`.
#[must_use]
pub fn messaging_security_status(bn: bool, kind: MessagingSecurityKind) -> (&'static str, String) {
    match kind {
        MessagingSecurityKind::None => ("", String::new()),
        MessagingSecurityKind::Saved => (
            "saved",
            if bn {
                "শুধু এই ডিভাইসে — কোথাও পাঠানো হয় না".to_string()
            } else {
                "On this device only — never sent anywhere".to_string()
            },
        ),
        MessagingSecurityKind::Direct { verified: true, .. } => (
            "verified",
            if bn {
                "এন্ড-টু-এন্ড এনক্রিপ্টেড · সেফটি নম্বর যাচাইকৃত".to_string()
            } else {
                "End-to-end encrypted · safety number verified".to_string()
            },
        ),
        MessagingSecurityKind::Direct {
            verified: false,
            safety_available: true,
        } => (
            "unverified",
            if bn {
                "এন্ড-টু-এন্ড এনক্রিপ্টেড · পরিচয় যাচাই হয়নি — সেফটি নম্বর মেলান".to_string()
            } else {
                "End-to-end encrypted · identity not verified — compare the safety number"
                    .to_string()
            },
        ),
        MessagingSecurityKind::Direct {
            verified: false,
            safety_available: false,
        } => (
            "no-safety",
            if bn {
                "এন্ড-টু-এন্ড এনক্রিপ্টেড · এখনো সেফটি নম্বর নেই — ফিঙ্গারপ্রিন্ট বিনিময় হয়নি".to_string()
            } else {
                "End-to-end encrypted · no safety number yet — fingerprint not exchanged"
                    .to_string()
            },
        ),
        MessagingSecurityKind::Group {
            other_members,
            verified,
        } => group_status(bn, false, other_members, verified),
        MessagingSecurityKind::Channel {
            other_members,
            verified,
        } => group_status(bn, true, other_members, verified),
    }
}

fn group_status(
    bn: bool,
    channel: bool,
    other_members: usize,
    verified: usize,
) -> (&'static str, String) {
    // A stale verified count can never exceed the roster.
    let verified = verified.min(other_members);
    if other_members == 0 {
        return (
            "group-partial",
            match (bn, channel) {
                (false, false) => "Group-key encrypted · no other members yet".to_string(),
                (true, false) => "গ্রুপ-কী এনক্রিপ্টেড · এখনো অন্য সদস্য নেই".to_string(),
                (false, true) => "Channel-key encrypted · no subscribers yet".to_string(),
                (true, true) => "চ্যানেল-কী এনক্রিপ্টেড · এখনো সাবস্ক্রাইবার নেই".to_string(),
            },
        );
    }
    if verified == other_members {
        return (
            "group-e2e",
            match (bn, channel) {
                (false, false) => {
                    "End-to-end encrypted (group key) · all members verified".to_string()
                }
                (true, false) => "এন্ড-টু-এন্ড এনক্রিপ্টেড (গ্রুপ কী) · সব সদস্য যাচাইকৃত".to_string(),
                (false, true) => {
                    "End-to-end encrypted (channel key) · all subscribers verified".to_string()
                }
                (true, true) => "এন্ড-টু-এন্ড এনক্রিপ্টেড (চ্যানেল কী) · সব সাবস্ক্রাইবার যাচাইকৃত".to_string(),
            },
        );
    }
    (
        "group-partial",
        match (bn, channel) {
            (false, false) => format!(
                "End-to-end encrypted (group key) · {verified}/{other_members} members verified"
            ),
            (true, false) => {
                format!("এন্ড-টু-এন্ড এনক্রিপ্টেড (গ্রুপ কী) · {verified}/{other_members} সদস্য যাচাইকৃত")
            }
            (false, true) => format!(
                "End-to-end encrypted (channel key) · {verified}/{other_members} subscribers verified"
            ),
            (true, true) => format!(
                "এন্ড-টু-এন্ড এনক্রিপ্টেড (চ্যানেল কী) · {verified}/{other_members} সাবস্ক্রাইবার যাচাইকৃত"
            ),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{GroupVerifiedCountCache, MessagingSecurityKind, messaging_security_status};

    #[test]
    fn no_chat_shows_no_security_claim() {
        for bn in [false, true] {
            let (code, text) = messaging_security_status(bn, MessagingSecurityKind::None);
            assert_eq!(code, "");
            assert_eq!(text.len(), 0);
        }
    }

    #[test]
    fn saved_messages_never_claims_e2e() {
        for bn in [false, true] {
            let (code, text) = messaging_security_status(bn, MessagingSecurityKind::Saved);
            assert_eq!(code, "saved");
            assert!(!text.contains("End-to-end"), "{text}");
            assert!(!text.contains("এন্ড-টু-এন্ড"), "{text}");
        }
    }

    #[test]
    fn direct_distinguishes_verified_unverified_and_no_safety() {
        let (code, text) = messaging_security_status(
            false,
            MessagingSecurityKind::Direct {
                verified: true,
                safety_available: true,
            },
        );
        assert_eq!(code, "verified");
        assert!(text.contains("safety number verified"), "{text}");
        let (code, text) = messaging_security_status(
            false,
            MessagingSecurityKind::Direct {
                verified: false,
                safety_available: true,
            },
        );
        assert_eq!(code, "unverified");
        assert!(text.contains("not verified"), "{text}");
        let (code, text) = messaging_security_status(
            true,
            MessagingSecurityKind::Direct {
                verified: false,
                safety_available: false,
            },
        );
        assert_eq!(code, "no-safety");
        assert!(text.contains("সেফটি নম্বর নেই"), "{text}");
        assert!(!text.contains("not verified"), "{text}");
    }

    #[test]
    fn group_all_verified_only_when_every_member_is() {
        let (code, text) = messaging_security_status(
            false,
            MessagingSecurityKind::Group {
                other_members: 3,
                verified: 3,
            },
        );
        assert_eq!(code, "group-e2e");
        assert!(text.contains("all members verified"), "{text}");
        let (code, text) = messaging_security_status(
            false,
            MessagingSecurityKind::Group {
                other_members: 3,
                verified: 1,
            },
        );
        assert_eq!(code, "group-partial");
        assert!(text.contains("1/3 members verified"), "{text}");
        assert!(!text.contains("all members"), "{text}");
        // Stale count above roster size clamps, never overclaims
        // a fraction like 5/3.
        let (_, text) = messaging_security_status(
            false,
            MessagingSecurityKind::Group {
                other_members: 3,
                verified: 5,
            },
        );
        assert!(!text.contains("5/3"), "{text}");
    }

    #[test]
    fn verified_count_cache_hits_only_on_exact_match() {
        let members = vec!["me".to_string(), "peer-a".to_string(), "peer-b".to_string()];
        let mut cache = GroupVerifiedCountCache::default();
        // Empty cache misses.
        assert!(cache.get("group-1", false, 7, &members).is_none());
        cache.store(
            "group-1",
            false,
            7,
            &members,
            (2, 1, "Me, A, B".to_string()),
        );
        assert_eq!(
            cache.get("group-1", false, 7, &members),
            Some((2, 1, "Me, A, B".to_string()))
        );
        // A contact write (verified flip, rename, delete,
        // restore) bumps the generation: never stale.
        assert!(cache.get("group-1", false, 8, &members).is_none());
        // Roster change, kind change and another
        // conversation all miss, even at the same generation.
        let grown = vec![
            "me".to_string(),
            "peer-a".to_string(),
            "peer-b".to_string(),
            "peer-c".to_string(),
        ];
        assert!(cache.get("group-1", false, 7, &grown).is_none());
        assert!(cache.get("group-1", true, 7, &members).is_none());
        assert!(cache.get("group-2", false, 7, &members).is_none());
        // Same roster in a different order is a different
        // header (names join in roster order): miss.
        let reordered = vec!["peer-a".to_string(), "me".to_string(), "peer-b".to_string()];
        assert!(cache.get("group-1", false, 7, &reordered).is_none());
        // Storing replaces the single entry; the previous
        // conversation no longer hits.
        cache.store("group-2", true, 8, &grown, (3, 3, String::new()));
        assert!(cache.get("group-1", false, 7, &members).is_none());
        assert_eq!(
            cache.get("group-2", true, 8, &grown),
            Some((3, 3, String::new()))
        );
    }

    #[test]
    fn empty_group_and_channel_say_so() {
        let (code, text) = messaging_security_status(
            false,
            MessagingSecurityKind::Group {
                other_members: 0,
                verified: 0,
            },
        );
        assert_eq!(code, "group-partial");
        assert!(text.contains("no other members"), "{text}");
        let (code, text) = messaging_security_status(
            true,
            MessagingSecurityKind::Channel {
                other_members: 2,
                verified: 0,
            },
        );
        assert_eq!(code, "group-partial");
        assert!(text.contains("0/2"), "{text}");
    }
}
