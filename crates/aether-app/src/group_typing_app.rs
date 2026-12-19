//! Group typing indicators: who a typing frame goes to, whose
//! typing frame may be shown, and how several simultaneous
//! typers read in the header / chat-list row.
//!
//! Wire shape is unchanged: one ratchet-encrypted
//! `TypingIndicator` (or rich `typing_action` custom frame) per
//! recipient, carrying the *group* conversation id. There is no
//! server fan-out, so composing in a group sends one frame to
//! every other member (best-effort, throttled by the caller) —
//! exactly like a group message, minus the queue: a member who
//! is offline simply never sees "typing…", which is correct for
//! an ephemeral signal.
//!
//! Channels are excluded both ways: a broadcast channel is not a
//! conversation, and subscribers must not learn that an admin is
//! composing (Telegram/Signal behaviour). Saved Messages and
//! unknown kinds are excluded too.
//!
//! Pure helpers only; `lib.rs` owns the state, the node queue
//! and the repainting.

use aether_messaging::typing::TypingAction;

/// Recipients of our typing frame in a conversation: every
/// member except ourselves, de-duplicated in member order.
/// Empty for channels / saved / unknown kinds, and when we are
/// not a member ourselves (composing in a group we left must
/// not announce typing to it).
pub(crate) fn recipients(kind: &str, members: &[String], local_peer_id: &str) -> Vec<String> {
    if !matches!(kind, "direct" | "group") {
        return Vec::new();
    }
    if !members.iter().any(|member| member == local_peer_id) {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for member in members {
        if member != local_peer_id && !out.contains(member) {
            out.push(member.clone());
        }
    }
    out
}

/// Whether `peer_id`'s typing frame for this conversation may
/// be shown: the peer must be a member (a session peer must not
/// be able to light up "typing…" in a group they are not in, or
/// in a direct chat that is not theirs), we must be a member,
/// and the conversation must be direct or group — never a
/// channel. The caller additionally checks the authenticated
/// envelope sender equals `peer_id` (session layer) and that
/// the peer is not blocked.
pub(crate) fn accepts(kind: &str, members: &[String], local_peer_id: &str, peer_id: &str) -> bool {
    matches!(kind, "direct" | "group")
        && peer_id != local_peer_id
        && members.iter().any(|member| member == local_peer_id)
        && members.iter().any(|member| member == peer_id)
}

/// Verb phrase for one action, singular ("is typing…") or
/// plural ("are typing…"), EN or BN. BN verb forms here do not
/// change with number, so singular and plural share the phrase.
pub(crate) fn action_phrase(action: TypingAction, plural: bool, bn: bool) -> &'static str {
    match (action, plural, bn) {
        // `Unknown` (future action) is ignored before display;
        // generic phrase only as a defensive fallback.
        (TypingAction::Typing | TypingAction::Unknown, false, false) => "is typing…",
        (TypingAction::Typing | TypingAction::Unknown, true, false) => "are typing…",
        (TypingAction::Typing | TypingAction::Unknown, _, true) => "লিখছেন…",
        (TypingAction::RecordingVoice, false, false) => "is recording voice…",
        (TypingAction::RecordingVoice, true, false) => "are recording voice…",
        (TypingAction::RecordingVoice, _, true) => "ভয়েস রেকর্ড করছেন…",
        (TypingAction::RecordingVideoNote, false, false) => "is recording video…",
        (TypingAction::RecordingVideoNote, true, false) => "are recording video…",
        (TypingAction::RecordingVideoNote, _, true) => "ভিডিও রেকর্ড করছেন…",
        (TypingAction::SendingPhoto, false, false) => "is sending a photo…",
        (TypingAction::SendingPhoto, true, false) => "are sending a photo…",
        (TypingAction::SendingPhoto, _, true) => "ছবি পাঠাচ্ছেন…",
        (TypingAction::SendingVideo, false, false) => "is sending a video…",
        (TypingAction::SendingVideo, true, false) => "are sending a video…",
        (TypingAction::SendingVideo, _, true) => "ভিডিও পাঠাচ্ছেন…",
        (TypingAction::SendingFile, false, false) => "is sending a file…",
        (TypingAction::SendingFile, true, false) => "are sending a file…",
        (TypingAction::SendingFile, _, true) => "ফাইল পাঠাচ্ছেন…",
        (TypingAction::ChoosingSticker, false, false) => "is choosing a sticker…",
        (TypingAction::ChoosingSticker, true, false) => "are choosing a sticker…",
        (TypingAction::ChoosingSticker, _, true) => "স্টিকার বাছছেন…",
        (TypingAction::SendingSticker, false, false) => "is sending a sticker…",
        (TypingAction::SendingSticker, true, false) => "are sending a sticker…",
        (TypingAction::SendingSticker, _, true) => "স্টিকার পাঠাচ্ছেন…",
        (TypingAction::SendingGif, false, false) => "is sending a GIF…",
        (TypingAction::SendingGif, true, false) => "are sending a GIF…",
        (TypingAction::SendingGif, _, true) => "GIF পাঠাচ্ছেন…",
    }
}

/// Join display names Signal-style, capping the list so a busy
/// group header stays one line: "Alice", "Alice and Bob",
/// "Alice, Bob and Carol", "Alice, Bob and 3 others"
/// (BN: "Alice ও Bob", "Alice, Bob ও আরও 3 জন").
fn join_names(names: &[String], bn: bool) -> String {
    match names.len() {
        0 => String::new(),
        1 => names[0].clone(),
        2 if bn => format!("{} ও {}", names[0], names[1]),
        2 => format!("{} and {}", names[0], names[1]),
        3 if bn => format!("{}, {} ও {}", names[0], names[1], names[2]),
        3 => format!("{}, {} and {}", names[0], names[1], names[2]),
        n if bn => format!("{}, {} ও আরও {} জন", names[0], names[1], n - 2),
        n => format!("{}, {} and {} others", names[0], names[1], n - 2),
    }
}

/// Header / chat-list line for everyone currently acting in a
/// conversation: "Alice is typing…", "Alice and Bob are
/// typing…", "Alice, Bob and 2 others are typing…". Mixed
/// actions keep each person's own verb for the first two, then
/// count the rest: "Alice is recording voice…; Bob is typing…
/// and 1 more" (BN likewise). Sorted by name so the line does
/// not reshuffle on every refresh frame. Empty when nobody is
/// acting.
pub(crate) fn summary(entries: &[(String, TypingAction)], bn: bool) -> String {
    if entries.is_empty() {
        return String::new();
    }
    let mut sorted: Vec<(String, TypingAction)> = entries.to_vec();
    sorted.sort_by(|a, b| {
        a.0.to_lowercase()
            .cmp(&b.0.to_lowercase())
            .then_with(|| a.1.cmp(&b.1))
    });
    let first_action = sorted[0].1;
    if sorted.iter().all(|(_, action)| *action == first_action) {
        let names: Vec<String> = sorted.into_iter().map(|(name, _)| name).collect();
        let phrase = action_phrase(first_action, names.len() > 1, bn);
        return format!("{} {phrase}", join_names(&names, bn));
    }
    let mut parts: Vec<String> = sorted
        .iter()
        .take(2)
        .map(|(name, action)| {
            format!(
                "{name} {}",
                action_phrase(*action, false, bn).trim_end_matches('…')
            )
        })
        .collect();
    if sorted.len() > 2 {
        let rest = sorted.len() - 2;
        parts.push(if bn {
            format!("আরও {rest} জন")
        } else {
            format!("{rest} more")
        });
        return format!("{}…", parts.join("; "));
    }
    format!("{}…", parts.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn members() -> Vec<String> {
        vec![
            "me".to_string(),
            "alice".to_string(),
            "bob".to_string(),
            "alice".to_string(),
        ]
    }

    #[test]
    fn group_recipients_are_every_other_member_once() {
        assert_eq!(
            recipients("group", &members(), "me"),
            vec!["alice".to_string(), "bob".to_string()]
        );
        assert_eq!(
            recipients("direct", &["me".into(), "alice".into()], "me"),
            vec!["alice".to_string()]
        );
        // Channels, saved/unknown kinds, and groups we are not
        // in: nobody is told we are typing.
        assert_eq!(recipients("channel", &members(), "me").len(), 0);
        assert_eq!(recipients("saved", &members(), "me").len(), 0);
        assert_eq!(recipients("group", &members(), "outsider").len(), 0);
    }

    #[test]
    fn only_members_typing_is_accepted() {
        assert!(accepts("group", &members(), "me", "alice"));
        assert!(accepts("direct", &members(), "me", "bob"));
        // Non-member, ourselves, and channels never show.
        assert!(!accepts("group", &members(), "me", "mallory"));
        assert!(!accepts("group", &members(), "me", "me"));
        assert!(!accepts("channel", &members(), "me", "alice"));
        assert!(!accepts("group", &members(), "outsider", "alice"));
    }

    #[test]
    fn summary_names_every_typer_capped() {
        let t = TypingAction::Typing;
        assert_eq!(summary(&[], false), "");
        assert_eq!(summary(&[("Alice".into(), t)], false), "Alice is typing…");
        assert_eq!(
            summary(&[("Bob".into(), t), ("Alice".into(), t)], false),
            "Alice and Bob are typing…"
        );
        assert_eq!(
            summary(
                &[("Carol".into(), t), ("Alice".into(), t), ("Bob".into(), t)],
                false
            ),
            "Alice, Bob and Carol are typing…"
        );
        assert_eq!(
            summary(
                &[
                    ("Dan".into(), t),
                    ("Alice".into(), t),
                    ("Carol".into(), t),
                    ("Bob".into(), t),
                    ("Eve".into(), t),
                ],
                false
            ),
            "Alice, Bob and 3 others are typing…"
        );
        assert_eq!(
            summary(&[("Alice".into(), t), ("Bob".into(), t)], true),
            "Alice ও Bob লিখছেন…"
        );
        assert_eq!(
            summary(
                &[
                    ("Alice".into(), t),
                    ("Bob".into(), t),
                    ("Carol".into(), t),
                    ("Dan".into(), t),
                ],
                true
            ),
            "Alice, Bob ও আরও 2 জন লিখছেন…"
        );
    }

    #[test]
    fn summary_mixed_actions_keep_each_verb() {
        assert_eq!(
            summary(
                &[
                    ("Bob".into(), TypingAction::Typing),
                    ("Alice".into(), TypingAction::RecordingVoice),
                ],
                false
            ),
            "Alice is recording voice; Bob is typing…"
        );
        assert_eq!(
            summary(
                &[
                    ("Alice".into(), TypingAction::SendingPhoto),
                    ("Bob".into(), TypingAction::Typing),
                    ("Carol".into(), TypingAction::Typing),
                ],
                true
            ),
            "Alice ছবি পাঠাচ্ছেন; Bob লিখছেন; আরও 1 জন…"
        );
    }
}
