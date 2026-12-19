//! Online relay map + nearby relay discovery.
//!
//! Aether is online-only P2P: this map shows peers seen
//! recently who volunteered as a *live* relay, plus nearby
//! peers whose relay status is unknown. It is not an offline
//! mailbox: nobody carries sealed mail for later delivery, and
//! a relay helps only while both endpoints are online.
//! Sightings are short-lived presence facts, pruned after
//! [`RETENTION_MILLIS`]; legacy carry flags are ignored.

use serde::{Deserialize, Serialize};
use slint::{ModelRc, SharedString, VecModel};

use crate::{AppState, AppWindow, RelayHelperItem, avatar_index, display_name_for, is_bn};
use crate::{localise_ui, now_millis, peer_initial, relay_forward_app};

/// Sightings older than this are pruned (15 minutes): this
/// is a live online map, not a stored mailbox directory.
pub(crate) const RETENTION_MILLIS: u64 = 15 * 60 * 1_000;
/// A sighting this recent counts as "nearby now" (encounters
/// re-exchange at most once a minute per peer, so 5 minutes
/// tolerates a few missed rounds without claiming presence).
/// Must stay below [`RETENTION_MILLIS`]: a stale-but-retained
/// helper still gets a row, sorted after fresh ones.
pub(crate) const FRESH_MILLIS: u64 = 5 * 60 * 1_000;

/// One recorded encounter sighting of a potential helper.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[expect(clippy::struct_excessive_bools)] // measured facts, each bool independent
pub(crate) struct HelperSighting {
    pub peer_id: String,
    /// Legacy carry flag from older builds; always ignored
    /// and cleared — offline carrying no longer exists.
    #[serde(default)]
    pub carry: bool,
    /// Volunteered as a peer relay.
    pub relay: bool,
    /// Whether the flags above are known at all. `false` for a
    /// LAN peer we have seen but not exchanged frames with.
    #[serde(default = "default_true")]
    pub flags_known: bool,
    pub is_contact: bool,
    pub last_seen_millis: u64,
}

fn default_true() -> bool {
    true
}

impl HelperSighting {
    /// Volunteered as a live online relay.
    pub(crate) fn is_helper(&self) -> bool {
        self.flags_known && self.relay
    }

    pub(crate) fn is_fresh(&self, now: u64) -> bool {
        now.saturating_sub(self.last_seen_millis) <= FRESH_MILLIS
    }
}

/// All recorded helper sightings, keyed by peer id. Persisted
/// in the encrypted store by `relay_forward_app`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct HelperBook {
    sightings: Vec<HelperSighting>,
}

impl HelperBook {
    /// Record (or refresh) one encounter sighting. Latest
    /// flags win — a peer that revoked carry/relay consent
    /// stops being shown as a helper after its next encounter.
    /// No count cap: every distinct peer is kept until it ages
    /// out of retention.
    pub(crate) fn record(&mut self, sighting: HelperSighting, now: u64) {
        if let Some(existing) = self
            .sightings
            .iter_mut()
            .find(|entry| entry.peer_id == sighting.peer_id)
        {
            existing.carry = false;
            existing.relay = sighting.relay;
            existing.flags_known = sighting.flags_known;
            existing.is_contact = sighting.is_contact;
            existing.last_seen_millis = existing.last_seen_millis.max(sighting.last_seen_millis);
        } else {
            let mut sighting = sighting;
            sighting.carry = false;
            self.sightings.push(sighting);
        }
        self.prune(now);
    }

    /// Drop sightings past retention. Returns how many went.
    pub(crate) fn prune(&mut self, now: u64) -> usize {
        let before = self.sightings.len();
        self.sightings
            .retain(|entry| now.saturating_sub(entry.last_seen_millis) <= RETENTION_MILLIS);
        before - self.sightings.len()
    }

    /// Drop legacy offline-carry flags loaded from old builds.
    pub(crate) fn clear_carry_flags(&mut self) {
        for entry in &mut self.sightings {
            entry.carry = false;
        }
    }

    pub(crate) fn get(&self, peer_id: &str) -> Option<&HelperSighting> {
        self.sightings.iter().find(|entry| entry.peer_id == peer_id)
    }

    pub(crate) fn sightings(&self) -> &[HelperSighting] {
        &self.sightings
    }

    /// Live relay volunteers seen within the fresh window.
    pub(crate) fn fresh_helpers(&self, now: u64) -> usize {
        self.sightings
            .iter()
            .filter(|entry| entry.is_helper() && entry.is_fresh(now))
            .count()
    }
}

/// Online relay facts for the summary line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RelayMapFacts {
    /// Relay volunteers known (encounter + DHT candidates).
    pub candidates: usize,
    /// Live relay sessions currently bound.
    pub bound_sessions: usize,
    pub consent_volunteer: bool,
    pub consent_use_help: bool,
}

/// One rendered helper row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RelayMapRow {
    pub peer_id: String,
    pub name: String,
    pub role: String,
    pub detail: String,
    pub fresh: bool,
    pub helper: bool,
}

fn pick<'a>(bn: bool, en: &'a str, bn_text: &'a str) -> &'a str {
    if bn { bn_text } else { en }
}

/// Plain-language age: "just now", "5 min ago", "3 h ago",
/// "2 d ago" (BN likewise). Future timestamps (clock skew)
/// read as "just now", never a negative age.
pub(crate) fn age_label(bn: bool, last_seen_millis: u64, now: u64) -> String {
    let age = now.saturating_sub(last_seen_millis);
    let minutes = age / 60_000;
    if minutes < 1 {
        pick(bn, "just now", "এইমাত্র").to_string()
    } else if minutes < 60 {
        if bn {
            format!("{minutes} মিনিট আগে")
        } else {
            format!("{minutes} min ago")
        }
    } else if minutes < 24 * 60 {
        let hours = minutes / 60;
        if bn {
            format!("{hours} ঘণ্টা আগে")
        } else {
            format!("{hours} h ago")
        }
    } else {
        let days = minutes / (24 * 60);
        if bn {
            format!("{days} দিন আগে")
        } else {
            format!("{days} d ago")
        }
    }
}

fn role_label(bn: bool, sighting: &HelperSighting) -> String {
    if !sighting.flags_known {
        return pick(
            bn,
            "Nearby peer — relay status unknown",
            "কাছের পিয়ার — রিলে অবস্থা অজানা",
        )
        .to_string();
    }
    if sighting.relay {
        pick(bn, "Online relay volunteer", "অনলাইন রিলে স্বেচ্ছাসেবী").to_string()
    } else {
        pick(bn, "Nearby peer — not relaying", "কাছের পিয়ার — রিলে করছে না").to_string()
    }
}

/// Build the helper rows: helpers first, freshest first, then
/// other nearby peers; ties broken by name so the list is
/// stable between refreshes. Unlimited — every sighting gets
/// a row, the overlay scrolls.
pub(crate) fn build_rows(
    book: &HelperBook,
    lan_peer_ids: &[String],
    now: u64,
    bn: bool,
    name_of: &dyn Fn(&str) -> String,
) -> Vec<RelayMapRow> {
    let mut entries: Vec<HelperSighting> = book.sightings().to_vec();
    // LAN peers with no encounter exchange yet: present, but
    // their helper status is honestly unknown.
    for peer_id in lan_peer_ids {
        if book.get(peer_id).is_none() {
            entries.push(HelperSighting {
                peer_id: peer_id.clone(),
                carry: false,
                relay: false,
                flags_known: false,
                is_contact: false,
                last_seen_millis: now,
            });
        }
    }
    let mut rows: Vec<RelayMapRow> = entries
        .iter()
        .map(|sighting| {
            let trust = if sighting.is_contact {
                pick(bn, "contact", "যোগাযোগ")
            } else {
                pick(bn, "not a contact", "যোগাযোগ নয়")
            };
            RelayMapRow {
                peer_id: sighting.peer_id.clone(),
                name: name_of(&sighting.peer_id),
                role: role_label(bn, sighting),
                detail: format!(
                    "{} · {}",
                    trust,
                    if sighting.flags_known {
                        age_label(bn, sighting.last_seen_millis, now)
                    } else {
                        pick(bn, "on your network now", "এখন আপনার নেটওয়ার্কে").to_string()
                    }
                ),
                fresh: sighting.is_fresh(now),
                helper: sighting.is_helper(),
            }
        })
        .collect();
    rows.sort_by(|a, b| {
        b.helper
            .cmp(&a.helper)
            .then_with(|| b.fresh.cmp(&a.fresh))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.peer_id.cmp(&b.peer_id))
    });
    rows
}

/// Honest online-relay summary. States plainly that there
/// is no offline mailbox and relay help needs both peers
/// online at the same time.
pub(crate) fn summary(bn: bool, facts: &RelayMapFacts, fresh_helpers: usize) -> String {
    if bn {
        let mut parts = vec![
            "অনলাইন P2P: অফলাইন মেইলবক্স নেই".to_string(),
            format!("কাছে এখন {fresh_helpers}জন লাইভ রিলে স্বেচ্ছাসেবী দেখা গেছে"),
            format!("{}জন রিলে স্বেচ্ছাসেবী জানা", facts.candidates),
            format!("{}টি লাইভ রিলে সেশন যুক্ত", facts.bound_sessions),
        ];
        if !facts.consent_use_help {
            parts.push("“আমার বার্তায় পিয়ার রিলে ব্যবহার করুন” বন্ধ".to_string());
        }
        if !facts.consent_volunteer {
            parts.push("আপনি লাইভ রিলে হিসেবে সাহায্য করছেন না (সেটিংসে চালু করা যায়)".to_string());
        }
        parts.join(" · ")
    } else {
        let mut parts = vec![
            "Online P2P only: no offline mailbox".to_string(),
            format!("{fresh_helpers} live relay volunteer(s) seen nearby recently"),
            format!("{} relay volunteer(s) known", facts.candidates),
            format!("{} live relay session(s) bound", facts.bound_sessions),
        ];
        if !facts.consent_use_help {
            parts.push("\"Use peer relay for my messages\" is off".to_string());
        }
        if !facts.consent_volunteer {
            parts.push(
                "you are not volunteering as a live relay (Settings can turn it on)".to_string(),
            );
        }
        parts.join(" · ")
    }
}

/// Repaint the online relay section of the constellation
/// overlay from live relay state + recorded sightings + LAN
/// peers. Called from the node-pill refresh, so it stays as
/// current as the star map itself; opening the overlay never
/// dials anything.
pub(crate) fn refresh(app: &AppWindow, state: &AppState) {
    let bn = is_bn(state);
    let now = now_millis();
    let (facts, book) = relay_forward_app::relay_snapshot(state);
    let lan_peer_ids: Vec<String> = state
        .lan_peers
        .lock()
        .map_or_default(|guard| guard.keys().cloned().collect());
    let rows = build_rows(&book, &lan_peer_ids, now, bn, &|peer_id| {
        display_name_for(state, peer_id)
    });
    let items: Vec<RelayHelperItem> = rows
        .iter()
        .map(|row| RelayHelperItem {
            initial: SharedString::from(peer_initial(&row.name)),
            avatar_index: avatar_index(&row.peer_id),
            name: SharedString::from(localise_ui(row.name.clone())),
            role: SharedString::from(row.role.clone()),
            detail: SharedString::from(row.detail.clone()),
            fresh: row.fresh,
            helper: row.helper,
        })
        .collect();
    app.set_relay_helpers(ModelRc::new(VecModel::from(items)));
    app.set_relay_summary(SharedString::from(summary(
        bn,
        &facts,
        book.fresh_helpers(now),
    )));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sighting(peer: &str, carry: bool, relay: bool, seen: u64) -> HelperSighting {
        HelperSighting {
            peer_id: peer.to_string(),
            carry,
            relay,
            flags_known: true,
            is_contact: false,
            last_seen_millis: seen,
        }
    }

    #[test]
    fn revocation_and_retention_are_honoured_without_count_cap() {
        let now = 100 * RETENTION_MILLIS;
        let mut book = HelperBook::default();
        // Unlimited: far more helpers than any old cap.
        for i in 0..500 {
            book.record(sighting(&format!("peer-{i}"), false, true, now), now);
        }
        assert_eq!(book.sightings().len(), 500);
        assert_eq!(book.fresh_helpers(now), 500);
        // Revoked consent stops helper status at next encounter.
        book.record(sighting("peer-0", false, false, now + 1_000), now + 1_000);
        assert!(!book.get("peer-0").unwrap().is_helper());
        assert_eq!(book.fresh_helpers(now + 1_000), 499);
        // Retention prunes by age only (peer-0 was seen 1s
        // later, so it survives one second longer).
        let later = now + RETENTION_MILLIS + 1;
        assert_eq!(book.prune(later), 499);
        assert_eq!(book.prune(later + 1_000), 1);
        assert_eq!(book.sightings().len(), 0);
    }

    #[test]
    fn rows_sort_helpers_fresh_first_and_mark_unknown_lan_peers() {
        let now = 10_000_000;
        let mut book = HelperBook::default();
        book.record(
            sighting("old-helper", false, true, now - FRESH_MILLIS - 1),
            now,
        );
        book.record(sighting("fresh-relay", false, true, now - 60_000), now);
        book.record(sighting("bystander", false, false, now), now);
        let rows = build_rows(
            &book,
            &["lan-only".to_string(), "fresh-relay".to_string()],
            now,
            false,
            &|id| id.to_string(),
        );
        let order: Vec<&str> = rows.iter().map(|row| row.peer_id.as_str()).collect();
        assert_eq!(
            order,
            ["fresh-relay", "old-helper", "bystander", "lan-only"]
        );
        assert!(rows[0].helper && rows[0].fresh);
        assert_eq!(rows[0].role, "Online relay volunteer");
        assert_eq!(rows[3].role, "Nearby peer — relay status unknown");
        // BN role + age labels.
        let bn_rows = build_rows(&book, &[], now, true, &|id| id.to_string());
        assert!(bn_rows[0].detail.contains("মিনিট আগে"));
    }

    #[test]
    fn summary_is_honest_about_online_only_relay() {
        let facts = RelayMapFacts {
            candidates: 2,
            bound_sessions: 1,
            consent_use_help: false,
            ..RelayMapFacts::default()
        };
        let text = summary(false, &facts, 0);
        assert!(text.contains("no offline mailbox"));
        assert!(text.contains("live relay session"));
        assert!(!text.contains("carrier"));
        let bn = summary(true, &facts, 1);
        assert!(bn.contains("অফলাইন মেইলবক্স নেই"));
        assert!(bn.contains("1জন লাইভ রিলে"));
    }

    #[test]
    fn age_labels_never_go_negative() {
        assert_eq!(age_label(false, 5_000, 1_000), "just now");
        assert_eq!(age_label(false, 0, 5 * 60_000), "5 min ago");
        assert_eq!(age_label(true, 0, 3 * 60 * 60_000), "3 ঘণ্টা আগে");
        assert_eq!(age_label(false, 0, 2 * 24 * 60 * 60_000), "2 d ago");
    }
}
