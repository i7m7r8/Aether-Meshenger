//! Signal-style search filter chips: sender, date and
//! message kind, applied on top of the chat-list search box.
//!
//! The store's smart search already understands sender /
//! kind / date bounds ([`aether_store::SmartSearchOptions`]);
//! what was missing is a way to reach them without typing
//! `from:` / `kind:` syntax. The chip bar under the search
//! pill sets three codes, and this module turns them into
//! the set of conversations holding at least one message
//! that passes every active filter (and the query, when one
//! is typed).
//!
//! Codes (empty = filter off, never a hidden default):
//! - sender: `me`, `others`, or a specific peer id;
//! - date: `today`, `week`, `month`, `year` (lower bound
//!   only — "since", like Signal's date filter);
//! - kind: `text`, `media`, `voice`, `files`, `polls`,
//!   `location` (groups over the stored message kinds).
//!
//! Honest cost: with a query, candidate messages come from
//! smart search (indexed where possible, scan fallback for
//! sender/kind/date, exactly as the store documents). With
//! filters but no query — browsing "all voice notes this
//! week", which Signal allows — there is no index to ask,
//! so the store is scanned once per filter change. No cap
//! is applied either way.

use std::collections::HashSet;

use aether_store::{MessageRecord, SmartSearchOptions, Store};

const DAY_MILLIS: u64 = 24 * 60 * 60 * 1000;

/// Whether any chip filter is active.
#[must_use]
pub fn filters_active(sender: &str, date: &str, kind: &str) -> bool {
    !sender.is_empty() || !date.is_empty() || !kind.is_empty()
}

/// Lower bound (Unix millis) for a date chip, or `None`
/// when the chip is off/unknown. `today` is the UTC day
/// start, matching the date-separator labels elsewhere in
/// the app; the rest are rolling windows ending now.
#[must_use]
pub fn date_since_millis(code: &str, now_millis: u64) -> Option<u64> {
    match code {
        "today" => Some(now_millis - now_millis % DAY_MILLIS),
        "week" => Some(now_millis.saturating_sub(7 * DAY_MILLIS)),
        "month" => Some(now_millis.saturating_sub(30 * DAY_MILLIS)),
        "year" => Some(now_millis.saturating_sub(365 * DAY_MILLIS)),
        _ => None,
    }
}

/// Stored message kinds a kind chip admits. Unknown/off
/// codes admit everything (empty slice = no restriction).
#[must_use]
pub fn kind_group(code: &str) -> &'static [&'static str] {
    match code {
        "text" => &["text"],
        "media" => &["image", "photo", "video", "gif", "sticker"],
        "voice" => &["voice"],
        "files" => &["file"],
        "polls" => &["poll"],
        "location" => &["live_location"],
        _ => &[],
    }
}

/// Whether one message passes every active chip filter.
/// `sender` may be `me`, `others`, or a specific peer id.
#[must_use]
pub fn message_matches(
    message: &MessageRecord,
    sender: &str,
    date: &str,
    kind: &str,
    local_peer_id: &str,
    now_millis: u64,
) -> bool {
    let sender_ok = match sender {
        "" => true,
        "me" => message.sender_id == local_peer_id,
        "others" => message.sender_id != local_peer_id,
        peer_id => message.sender_id == peer_id,
    };
    if !sender_ok {
        return false;
    }
    if let Some(since) = date_since_millis(date, now_millis)
        && message.sent_millis < since
    {
        return false;
    }
    let kinds = kind_group(kind);
    kinds.is_empty() || kinds.contains(&message.kind.as_str())
}

/// Every message that matches the query (when typed) and
/// every active chip filter, newest first — the per-message
/// snippet results under the chat list. No cap: the result
/// list is virtualized in the UI.
///
/// With a query this rides smart search, pushing the bounds
/// it can express (sender `me`, single-kind `text`, date)
/// into [`SmartSearchOptions`] and post-filtering the rest
/// (`others`, kind groups) with [`message_matches`], so the
/// result is exact either way. Without a query it scans —
/// see the module docs. Errors yield an empty list: a failed
/// search shows nothing, never unfiltered results.
#[must_use]
pub fn matching_messages(
    store: &Store,
    query: &str,
    sender: &str,
    date: &str,
    kind: &str,
    local_peer_id: &str,
    now_millis: u64,
) -> Vec<MessageRecord> {
    let mut messages: Vec<MessageRecord> = if query.trim().is_empty() {
        if !filters_active(sender, date, kind) {
            return Vec::new();
        }
        store
            .list_messages()
            .unwrap_or_default()
            .into_iter()
            .filter(|message| {
                message_matches(message, sender, date, kind, local_peer_id, now_millis)
            })
            .collect()
    } else {
        let options = SmartSearchOptions {
            // `me` and a picked contact both push down;
            // `others` cannot, so it post-filters below.
            sender_id: match sender {
                "me" => Some(local_peer_id.to_string()),
                "" | "others" => None,
                peer_id => Some(peer_id.to_string()),
            },
            kind: (kind == "text").then(|| "text".to_string()),
            since_millis: date_since_millis(date, now_millis),
            ..SmartSearchOptions::default()
        };
        store
            .smart_search_messages(query, &options, now_millis)
            .unwrap_or_default()
            .into_iter()
            .map(|scored| scored.message)
            .filter(|message| {
                message_matches(message, sender, date, kind, local_peer_id, now_millis)
            })
            .collect()
    };
    // Newest first, id as the deterministic tie-break.
    messages.sort_by(|a, b| {
        b.sent_millis
            .cmp(&a.sent_millis)
            .then_with(|| b.id.cmp(&a.id))
    });
    messages
}

/// Conversations holding at least one matching message,
/// derived from the [`matching_messages`] result the caller
/// already resolved — one resolver pass, so the chat rows
/// and the snippet results can never disagree and the store
/// is never scanned twice per keystroke.
#[must_use]
pub fn matching_conversation_ids(messages: &[MessageRecord]) -> HashSet<String> {
    messages
        .iter()
        .map(|message| message.conversation_id.clone())
        .collect()
}

/// Snippet around the first query-term hit in `text`, split
/// into (before, matched, after) so the UI can highlight the
/// matched term. Char-boundary safe (Bengali combining marks
/// are never split from their base by byte slicing; the
/// window counts chars). With no term hit — filter-only
/// browsing, media labels, typo matches — the whole snippet
/// is `before`, truncated, with an empty match.
#[must_use]
pub fn snippet(text: &str, query: &str) -> (String, String, String) {
    const BEFORE_CHARS: usize = 36;
    const AFTER_CHARS: usize = 64;
    let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let lower = flat.to_lowercase();
    // Longest term first so a phrase term wins over its parts.
    let mut terms: Vec<&str> = query.split_whitespace().collect();
    terms.sort_by_key(|term| std::cmp::Reverse(term.chars().count()));
    for term in terms {
        let needle = term.to_lowercase();
        if needle.is_empty() {
            continue;
        }
        if let Some(byte_at) = lower.find(&needle) {
            // Map the lowercase byte offset back to a char
            // index in the original (lowercasing can change
            // byte lengths, so count chars, never slice bytes).
            let char_at = lower[..byte_at].chars().count();
            let match_chars = needle.chars().count();
            let chars: Vec<char> = flat.chars().collect();
            let start = char_at.saturating_sub(BEFORE_CHARS);
            let end = (char_at + match_chars + AFTER_CHARS).min(chars.len());
            let mut before: String = chars[start..char_at].iter().collect();
            if start > 0 {
                before.insert(0, '…');
            }
            let matched: String = chars[char_at..char_at + match_chars].iter().collect();
            let mut after: String = chars[char_at + match_chars..end].iter().collect();
            if end < chars.len() {
                after.push('…');
            }
            return (before, matched, after);
        }
    }
    let chars: Vec<char> = flat.chars().collect();
    let end = (BEFORE_CHARS + AFTER_CHARS).min(chars.len());
    let mut before: String = chars[..end].iter().collect();
    if end < chars.len() {
        before.push('…');
    }
    (before, String::new(), String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000; // fixed clock
    const ME: &str = "peer-me";

    fn message(sender: &str, kind: &str, sent_millis: u64) -> MessageRecord {
        MessageRecord {
            id: "m1".to_string(),
            conversation_id: "conv-1".to_string(),
            sender_id: sender.to_string(),
            kind: kind.to_string(),
            body: "hello".to_string(),
            reply_to: None,
            media_id: None,
            sent_millis,
            status: "read".to_string(),
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: None,
        }
    }

    #[test]
    fn sender_chips_me_others_and_specific_peer() {
        let mine = message(ME, "text", NOW);
        let theirs = message("peer-a", "text", NOW);
        assert!(message_matches(&mine, "me", "", "", ME, NOW));
        assert!(!message_matches(&theirs, "me", "", "", ME, NOW));
        assert!(message_matches(&theirs, "others", "", "", ME, NOW));
        assert!(!message_matches(&mine, "others", "", "", ME, NOW));
        // A specific peer id (contact picker) works too.
        assert!(message_matches(&theirs, "peer-a", "", "", ME, NOW));
        assert!(!message_matches(&theirs, "peer-b", "", "", ME, NOW));
        assert!(message_matches(&theirs, "", "", "", ME, NOW));
    }

    #[test]
    fn date_chips_are_since_bounds() {
        let old = message("peer-a", "text", NOW - 40 * DAY_MILLIS);
        assert!(!message_matches(&old, "", "week", "", ME, NOW));
        assert!(!message_matches(&old, "", "month", "", ME, NOW));
        assert!(message_matches(&old, "", "year", "", ME, NOW));
        // Today starts at the UTC day boundary, not 24h ago.
        let since = date_since_millis("today", NOW).unwrap();
        assert_eq!(since % DAY_MILLIS, 0);
        assert!(NOW - since < DAY_MILLIS);
        assert_eq!(date_since_millis("", NOW), None);
        assert_eq!(date_since_millis("bogus", NOW), None);
    }

    #[test]
    fn kind_chips_group_stored_kinds() {
        for kind in ["image", "photo", "video", "gif", "sticker"] {
            assert!(message_matches(
                &message("peer-a", kind, NOW),
                "",
                "",
                "media",
                ME,
                NOW
            ));
        }
        assert!(!message_matches(
            &message("peer-a", "text", NOW),
            "",
            "",
            "media",
            ME,
            NOW
        ));
        assert!(message_matches(
            &message("peer-a", "voice", NOW),
            "",
            "",
            "voice",
            ME,
            NOW
        ));
        assert!(message_matches(
            &message("peer-a", "live_location", NOW),
            "",
            "",
            "location",
            ME,
            NOW
        ));
        // Unknown code = no restriction, never an empty list.
        assert!(message_matches(
            &message("peer-a", "text", NOW),
            "",
            "",
            "bogus",
            ME,
            NOW
        ));
    }

    #[test]
    fn matching_conversation_ids_dedupes_resolved_messages() {
        let mut other = message("peer-a", "text", NOW);
        other.conversation_id = "conv-2".to_string();
        let ids = matching_conversation_ids(&[message(ME, "text", NOW), other.clone(), other]);
        assert_eq!(ids.len(), 2);
        assert!(ids.contains("conv-1"));
        assert!(ids.contains("conv-2"));
        assert!(matching_conversation_ids(&[]).is_empty());
    }

    #[test]
    fn snippet_highlights_term_with_context() {
        let (before, matched, after) = snippet("the quarterly report is ready tomorrow", "report");
        assert_eq!(before, "the quarterly ");
        assert_eq!(matched, "report");
        assert_eq!(after, " is ready tomorrow");
        // Case-insensitive, original casing kept in the match.
        let (_, matched, _) = snippet("Report ready", "report");
        assert_eq!(matched, "Report");
        // Bengali text: combining marks survive intact.
        let (before, matched, after) = snippet("আগামীকাল স্কুলে ছুটি থাকবে", "স্কুলে");
        assert_eq!(matched, "স্কুলে");
        assert!(before.contains("আগামীকাল"));
        assert!(after.contains("ছুটি"));
        // No hit (filter-only / typo): plain truncated snippet.
        let (before, matched, after) = snippet("voice note", "");
        assert_eq!(before, "voice note");
        assert_eq!(matched, "");
        assert_eq!(after, "");
        // Long text windows with ellipses on both sides.
        let long = format!("{} needle {}", "word ".repeat(30), "tail ".repeat(30));
        let (before, matched, after) = snippet(&long, "needle");
        assert!(before.starts_with('…'));
        assert_eq!(matched, "needle");
        assert!(after.ends_with('…'));
    }

    #[test]
    fn filters_combine_with_and() {
        let hit = message(ME, "voice", NOW - DAY_MILLIS);
        assert!(message_matches(&hit, "me", "week", "voice", ME, NOW));
        assert!(!message_matches(&hit, "others", "week", "voice", ME, NOW));
        assert!(!message_matches(&hit, "me", "today", "voice", ME, NOW));
        assert!(!message_matches(&hit, "me", "week", "media", ME, NOW));
        assert!(filters_active("me", "", ""));
        assert!(!filters_active("", "", ""));
    }
}
