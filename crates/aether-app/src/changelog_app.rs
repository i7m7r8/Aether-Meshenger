//! Bundled release notes (Settings → Updates → "What's new in
//! this version"), in English and Bengali.
//!
//! The update manifest carries the *next* release's notes
//! (`changelog` / `changelogBn` in `aether-update.json`, produced
//! from `docs/releases/v<version>.md`); this table is the notes
//! for the build already installed, so they are readable offline
//! and after updating. Every release adds one entry at the top
//! with both languages filled in — the tests below refuse an
//! entry with a missing or untranslated side, and refuse a build
//! whose own version has no entry, so a release cannot ship
//! without its notes.

/// One release's notes: version name plus bullet lines per
/// language (without the bullet marker; rendering adds it).
pub struct ReleaseNotes {
    /// Version name, matching `CARGO_PKG_VERSION` for the
    /// release that introduced these notes.
    pub version: &'static str,
    /// English bullet lines.
    pub en: &'static [&'static str],
    /// Bengali bullet lines, same order and count as `en`.
    pub bn: &'static [&'static str],
}

/// All bundled release notes, newest first.
pub const RELEASE_NOTES: &[ReleaseNotes] = &[
    ReleaseNotes {
        version: "2.0.1",
        en: &[
            "Fixed the freeze after accepting a contact request and on reopen.",
            "Photo, media, file and camera picking no longer crash or hang; system camera capture added.",
            "Contact requests, room invites and first messages arrive more reliably, with a real Accept button and notification.",
            "In-app delta updates: smaller verified downloads with full-APK fallback.",
        ],
        bn: &[
            "কন্টাক্ট রিকোয়েস্ট accept করার পর ও অ্যাপ আবার খুললে freeze হওয়া ঠিক হয়েছে।",
            "Photo, media, file ও camera আর crash/hang করে না; system camera দিয়ে ছবি তোলা যোগ হয়েছে।",
            "Contact request, room invite ও প্রথম message আরও নির্ভরযোগ্যভাবে আসে, আসল Accept button ও notificationসহ।",
            "In-app delta update: ছোট verified download, ব্যর্থ হলে full APK fallback।",
        ],
    },
    ReleaseNotes {
        version: "2.0.0",
        en: &[
            "AetherMesh rewritten in pure Rust with a Signal-style interface.",
            "Truly serverless: public DHT rendezvous, no central server, no account.",
            "Messages, media, stories and SOS reach you through the DHT mailbox even when the sender has gone offline.",
            "Audio and video calls, group calls and screen share, end-to-end encrypted.",
            "Groups, channels, stories, polls and a collaborative whiteboard.",
            "Linked devices stay in sync: chats, drafts, folders, call history and privacy settings.",
            "Full English and Bengali interface.",
        ],
        bn: &[
            "AetherMesh বিশুদ্ধ Rust-এ নতুন করে লেখা, Signal-ধাঁচের ইন্টারফেসসহ।",
            "সত্যিই সার্ভারবিহীন: পাবলিক DHT দিয়ে যোগাযোগ, কোনো কেন্দ্রীয় সার্ভার বা অ্যাকাউন্ট নেই।",
            "প্রেরক অফলাইন হয়ে গেলেও বার্তা, মিডিয়া, স্টোরি ও SOS DHT মেইলবক্স দিয়ে পৌঁছে যায়।",
            "অডিও ও ভিডিও কল, গ্রুপ কল এবং স্ক্রিন শেয়ার — সব এন্ড-টু-এন্ড এনক্রিপ্টেড।",
            "গ্রুপ, চ্যানেল, স্টোরি, পোল এবং একসঙ্গে আঁকার হোয়াইটবোর্ড।",
            "লিংক করা ডিভাইসগুলো সিঙ্ক থাকে: চ্যাট, খসড়া, ফোল্ডার, কলের ইতিহাস ও গোপনীয়তা সেটিংস।",
            "সম্পূর্ণ ইংরেজি ও বাংলা ইন্টারফেস।",
        ],
    },
];

/// Render one entry's bullets for `bn` (Bengali) or English,
/// one `• line` per bullet. An entry whose Bengali side is
/// empty falls back to English rather than showing nothing;
/// the tests keep that from happening in practice.
#[must_use]
pub fn render_notes(entry: &ReleaseNotes, bn: bool) -> String {
    let lines = if bn && !entry.bn.is_empty() {
        entry.bn
    } else {
        entry.en
    };
    lines
        .iter()
        .map(|line| format!("• {line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Notes for an exact version name, rendered for `bn`.
/// `None` when this build bundles no entry for that version.
#[must_use]
pub fn notes_for(version: &str, bn: bool) -> Option<String> {
    RELEASE_NOTES
        .iter()
        .find(|entry| entry.version == version)
        .map(|entry| render_notes(entry, bn))
}

/// Notes for the installed build (`CARGO_PKG_VERSION`),
/// rendered for `bn`. Empty only if a release shipped without
/// an entry, which the tests refuse.
#[must_use]
pub fn current_notes(bn: bool) -> String {
    notes_for(env!("CARGO_PKG_VERSION"), bn).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has_bengali(text: &str) -> bool {
        text.chars().any(|c| ('\u{0980}'..='\u{09ff}').contains(&c))
    }

    #[test]
    fn current_version_has_bilingual_notes() {
        let en = current_notes(false);
        let bn = current_notes(true);
        assert_ne!(en, "", "no EN notes for this version");
        assert_ne!(bn, "", "no BN notes for this version");
        assert_ne!(en, bn);
        assert!(has_bengali(&bn), "BN notes contain no Bengali script");
        assert!(!has_bengali(&en), "EN notes contain Bengali script");
    }

    #[test]
    fn every_entry_is_complete_and_unique() {
        let mut seen = std::collections::HashSet::new();
        for entry in RELEASE_NOTES {
            assert!(seen.insert(entry.version), "duplicate {}", entry.version);
            assert!(!entry.en.is_empty() && !entry.bn.is_empty());
            assert_eq!(
                entry.en.len(),
                entry.bn.len(),
                "{}: EN/BN bullet counts differ",
                entry.version
            );
            for line in entry.en {
                assert!(!line.trim().is_empty() && !has_bengali(line));
            }
            for line in entry.bn {
                assert!(!line.trim().is_empty() && has_bengali(line));
            }
        }
    }

    #[test]
    fn unknown_version_has_no_notes() {
        assert!(notes_for("0.0.0", false).is_none());
        assert!(notes_for("0.0.0", true).is_none());
    }
}
