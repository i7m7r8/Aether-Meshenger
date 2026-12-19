//! Delivery-route explanation sheet (chat long-press ->
//! Delivery route): why the planner would send the next queued
//! message the way it would, in plain language.
//!
//! Innovation (core + UI): Signal/Telegram hide routing
//! entirely; a stuck message just shows a clock. Here the
//! learned per-peer route book is shown honestly — planned
//! try-order (direct / live peer relay), learned
//! success rate and latency from real outcomes only, routes
//! the circuit breaker has parked and for how long, and the
//! retry gate a queued peer is waiting out. A route with no
//! recorded outcome says so; the planner's prior guess is
//! never presented as evidence, and opening this sheet never
//! dials anything. Groups fan out per member, so a group
//! shows one row per member with that member's first planned
//! route instead of pretending there is one group route.

use std::fmt::Write as _;
use std::sync::Arc;

use aether_messaging::delivery_planner::{RouteExplanation, RouteKind};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};

use crate::{
    AppState, AppWindow, RouteRowItem, conversation_record, delivery_planner_app, display_name_for,
    is_bn,
};

/// One rendered row. `state` drives the badge colour in
/// Slint: `first`, `backup`, `parked`, `nodata` or `member`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RouteRow {
    pub badge: String,
    pub label: String,
    pub detail: String,
    pub state: &'static str,
}

fn pick<'a>(bn: bool, en: &'a str, bn_text: &'a str) -> &'a str {
    if bn { bn_text } else { en }
}

/// Short human duration for gate/cooldown remainders.
fn duration_label(millis: i64, bn: bool) -> String {
    let seconds = (millis.max(0) + 999) / 1_000;
    if seconds < 60 {
        if bn {
            format!("{seconds} সেকেন্ড")
        } else {
            format!("{seconds}s")
        }
    } else if seconds < 3_600 {
        let minutes = (seconds + 59) / 60;
        if bn {
            format!("{minutes} মিনিট")
        } else {
            format!("{minutes} min")
        }
    } else {
        let hours = seconds / 3_600;
        let minutes = (seconds % 3_600) / 60;
        if bn {
            format!("{hours} ঘণ্টা {minutes} মিনিট")
        } else {
            format!("{hours} h {minutes} min")
        }
    }
}

fn route_name(kind: RouteKind, bn: bool) -> &'static str {
    match kind {
        RouteKind::Lan => pick(bn, "Same Wi-Fi (LAN)", "একই Wi-Fi (LAN)"),
        RouteKind::Direct => pick(bn, "Direct P2P", "সরাসরি P2P"),
        RouteKind::Relay => pick(bn, "Peer relay", "পিয়ার রিলে"),
        RouteKind::Unknown => pick(
            bn,
            "Legacy offline route (removed)",
            "পুরনো অফলাইন রুট (সরানো হয়েছে)",
        ),
    }
}

fn route_what(kind: RouteKind, bn: bool) -> &'static str {
    match kind {
        RouteKind::Lan => pick(
            bn,
            "straight over the local network",
            "লোকাল নেটওয়ার্ক দিয়ে সরাসরি",
        ),
        RouteKind::Direct => pick(
            bn,
            "straight to their device, no one in between",
            "মাঝে কেউ ছাড়াই সরাসরি তাদের ডিভাইসে",
        ),
        RouteKind::Relay => pick(
            bn,
            "through a consenting peer; it sees timing and size, never content",
            "সম্মত পিয়ারের মাধ্যমে; সে সময় ও আকার দেখে, বিষয়বস্তু কখনো না",
        ),
        RouteKind::Unknown => pick(
            bn,
            "removed: Aether is online-only and never deposits mail for later delivery",
            "সরানো হয়েছে: Aether শুধু অনলাইন, পরে পৌঁছানোর জন্য বার্তা জমা রাখে না",
        ),
    }
}

/// Pure row builder for a 1:1 peer, split out for tests.
fn build_rows(
    explanations: &[RouteExplanation],
    gate: Option<(i64, u32)>,
    bn: bool,
) -> Vec<RouteRow> {
    let mut rows: Vec<RouteRow> = explanations
        .iter()
        .map(|row| {
            let (badge, state) = match row.rank {
                Some(1) => (pick(bn, "First", "প্রথম").to_string(), "first"),
                Some(rank) => (
                    if bn {
                        format!("ব্যাকআপ {rank}")
                    } else {
                        format!("Backup {rank}")
                    },
                    "backup",
                ),
                None => (pick(bn, "Resting", "বিশ্রামে").to_string(), "parked"),
            };
            let evidence = match (row.success_pct, row.latency_ms) {
                (Some(pct), Some(latency)) => {
                    if bn {
                        format!(
                            "শেখা: {}টি চেষ্টায় ~{pct}% সফল, সাধারণত ~{latency} ms",
                            row.samples
                        )
                    } else {
                        format!(
                            "Learned: ~{pct}% success over {} attempts, usually ~{latency} ms",
                            row.samples
                        )
                    }
                }
                _ => pick(
                    bn,
                    "No recorded attempt yet — order is the default, not evidence",
                    "এখনো কোনো চেষ্টা রেকর্ড হয়নি — ক্রমটি ডিফল্ট, প্রমাণ নয়",
                )
                .to_string(),
            };
            let mut detail = format!("{} · {evidence}", route_what(row.kind, bn));
            if row.rank.is_none() && row.parked_remaining_ms > 0 {
                let rest = duration_label(row.parked_remaining_ms, bn);
                if bn {
                    let _ = write!(
                        detail,
                        " · পরপর {} বার ব্যর্থ, আরও {rest} বিশ্রামে, তারপর একবার পরীক্ষা হবে",
                        row.failure_streak
                    );
                } else {
                    let _ = write!(
                        detail,
                        " · {} failures in a row, resting {rest} more, then one probe",
                        row.failure_streak
                    );
                }
            } else if row.failure_streak > 0 {
                if bn {
                    let _ = write!(detail, " · পরপর {} বার ব্যর্থ হয়েছে", row.failure_streak);
                } else {
                    let _ = write!(detail, " · {} failures in a row", row.failure_streak);
                }
            }
            RouteRow {
                badge,
                label: route_name(row.kind, bn).to_string(),
                detail,
                state,
            }
        })
        .collect();
    if let Some((remaining_ms, attempts)) = gate {
        let wait = duration_label(remaining_ms, bn);
        rows.push(RouteRow {
            badge: pick(bn, "Waiting", "অপেক্ষা").to_string(),
            label: pick(bn, "Retry pause", "আবার চেষ্টার বিরতি").to_string(),
            detail: if bn {
                format!(
                    "পরপর {attempts} বার পৌঁছানো যায়নি, তাই ব্যাটারি বাঁচাতে পরের চেষ্টা {wait} পরে। বার্তা সারিতেই আছে, হারায়নি — তারা অনলাইন হলেই সঙ্গে সঙ্গে যাবে।"
                )
            } else {
                format!(
                    "Unreachable {attempts} times in a row, so the next attempt waits {wait} to save battery. Queued mail is kept, never dropped — it goes at once when they come online."
                )
            },
            state: "parked",
        });
    }
    rows
}

/// Open the sheet for one conversation (chat-sheet row).
fn show(app: &AppWindow, state: &AppState, conversation_id: &str) {
    let Ok(uuid) = uuid::Uuid::parse_str(conversation_id) else {
        return;
    };
    let Some(record) = conversation_record(state, uuid) else {
        return;
    };
    let bn = is_bn(state);
    let others: Vec<&String> = record
        .members
        .iter()
        .filter(|member| *member != &state.local_peer_id)
        .collect();
    let (title, rows, note) = if record.kind == "direct" {
        let Some(peer_id) = others.first() else {
            return;
        };
        let (explanations, gate) = delivery_planner_app::explain_peer(state, peer_id);
        (
            display_name_for(state, peer_id),
            build_rows(&explanations, gate, bn),
            pick(
                bn,
                "This is the order the next queued message would try, learned on this device only. Nothing here was sent to anyone, and opening this never dials.",
                "পরের সারির বার্তাটি এই ক্রমেই চেষ্টা করবে, শুধু এই ডিভাইসেই শেখা। এখানকার কিছুই কারো কাছে পাঠানো হয়নি, আর এটি খুললে কোনো ডায়ালও হয় না।",
            )
            .to_string(),
        )
    } else {
        // Group/channel: mail fans out per member, so show each
        // member's own first planned route and retry pause.
        let rows: Vec<RouteRow> = others
            .iter()
            .map(|peer_id| {
                let (explanations, gate) = delivery_planner_app::explain_peer(state, peer_id);
                let first = explanations
                    .iter()
                    .find(|row| row.rank == Some(1))
                    .map_or(RouteKind::Direct, |row| row.kind);
                let mut detail = if bn {
                    format!("প্রথমে চেষ্টা: {}", route_name(first, bn))
                } else {
                    format!("Tries first: {}", route_name(first, bn))
                };
                if let Some((remaining_ms, _)) = gate {
                    let wait = duration_label(remaining_ms, bn);
                    if bn {
                        let _ = write!(detail, " · আবার চেষ্টা {wait} পরে");
                    } else {
                        let _ = write!(detail, " · next attempt in {wait}");
                    }
                }
                RouteRow {
                    badge: pick(bn, "Member", "সদস্য").to_string(),
                    label: display_name_for(state, peer_id),
                    detail,
                    state: "member",
                }
            })
            .collect();
        (
            record.title.clone(),
            rows,
            pick(
                bn,
                "Group mail is sent separately to each member, so each member has their own learned route. Learned on this device only; opening this never dials.",
                "গ্রুপের বার্তা প্রত্যেক সদস্যের কাছে আলাদাভাবে যায়, তাই প্রত্যেকের নিজের শেখা রুট আছে। শুধু এই ডিভাইসেই শেখা; এটি খুললে কোনো ডায়াল হয় না।",
            )
            .to_string(),
        )
    };
    let items: Vec<RouteRowItem> = rows
        .into_iter()
        .map(|row| RouteRowItem {
            badge: SharedString::from(row.badge),
            label: SharedString::from(row.label),
            detail: SharedString::from(row.detail),
            state: SharedString::from(row.state),
        })
        .collect();
    app.set_route_rows(ModelRc::new(VecModel::from(items)));
    app.set_route_title(SharedString::from(title));
    app.set_route_note(SharedString::from(note));
    app.set_route_visible(true);
}

/// Wire the route-explanation sheet callback.
pub(crate) fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_open_route_explain(move |id| {
        if let Some(app) = weak.upgrade() {
            show(&app, &state_clone, id.as_str());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn explanation(kind: RouteKind, rank: Option<usize>) -> RouteExplanation {
        RouteExplanation {
            kind,
            rank,
            samples: 0,
            success_pct: None,
            latency_ms: None,
            failure_streak: 0,
            parked_remaining_ms: 0,
        }
    }

    #[test]
    fn no_data_route_never_claims_evidence() {
        let rows = build_rows(
            &[
                explanation(RouteKind::Direct, Some(1)),
                explanation(RouteKind::Relay, Some(2)),
            ],
            None,
            false,
        );
        assert_eq!(rows[0].badge, "First");
        assert_eq!(rows[0].state, "first");
        assert!(rows[0].detail.contains("not evidence"));
        assert_eq!(rows[1].badge, "Backup 2");
    }

    #[test]
    fn parked_route_and_gate_explain_themselves() {
        let mut direct = explanation(RouteKind::Direct, None);
        direct.samples = 5;
        direct.success_pct = Some(12);
        direct.latency_ms = Some(9_800);
        direct.failure_streak = 3;
        direct.parked_remaining_ms = 90_000;
        let rows = build_rows(
            &[explanation(RouteKind::Relay, Some(1)), direct],
            Some((125_000, 4)),
            false,
        );
        assert_eq!(rows[1].state, "parked");
        assert!(rows[1].detail.contains("~12% success over 5 attempts"));
        assert!(rows[1].detail.contains("resting 2 min more"));
        assert_eq!(rows[2].label, "Retry pause");
        assert!(rows[2].detail.contains("never dropped"));
    }

    #[test]
    fn duration_labels_scale_and_localise() {
        assert_eq!(duration_label(45_000, false), "45s");
        assert_eq!(duration_label(125_000, false), "3 min");
        assert_eq!(duration_label(3_900_000, false), "1 h 5 min");
        assert_eq!(duration_label(125_000, true), "3 মিনিট");
    }
}
