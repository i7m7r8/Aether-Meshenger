//! Queued-message retry countdown chip (innovation, UI).
//!
//! Signal/Telegram show a bare clock on a queued message: no
//! idea whether the next attempt is in five seconds or fifteen
//! minutes, or how many attempts already failed. The delivery
//! planner already knows — it parks an unreachable peer behind
//! an adaptive retry gate — so each own queued bubble now
//! carries a small chip with the real countdown to the next
//! attempt and the consecutive-failure count behind it.
//!
//! Honesty rules:
//! - The countdown is the planner gate itself
//!   (`delivery_planner_app::explain_peer`), never a made-up
//!   timer. With no gate the chip says the message retries
//!   when the peer is reachable (presence/LAN sighting clears
//!   the gate and flushes at once), instead of inventing a
//!   deadline.
//! - Groups fan out per member, so the chip reports how many
//!   members are still waiting out a gate and when the soonest
//!   of them is retried — it never claims one group-wide time.
//! - The chip only ever appears on own `queued` messages; a
//!   sent/delivered/read message never shows it.
//!
//! Send now (innovation, UI): the chip is a button, and the
//! long-press sheet carries the same action. Tapping it is
//! explicit user intent, so the forced flush bypasses the
//! planner retry gate and the battery/network bulk deferral
//! for that conversation and runs at once on the node task
//! (`NodeRequest::ForceRetryQueued`) instead of waiting out
//! a countdown the user can see but previously could not
//! act on. A failed forced attempt records a fresh gate —
//! the chip then shows the new honest countdown, never a
//! fake "sending" state. Double taps are claimed per
//! conversation for [`FORCE_RETRY_CLAIM_MILLIS`], so an
//! impatient tap cannot queue parallel dials.
//!
//! Live update: a 1 s Slint timer in the open conversation
//! calls [`patch`], which rewrites only the queued rows'
//! labels in place (`set_row_data`) when the text changed —
//! no message-list rebuild, no re-decrypt, and with nothing
//! queued it is a row scan and nothing else.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use slint::{ComponentHandle, Model, SharedString, Weak};

use crate::{
    AppState, AppWindow, NodeRequest, conversation_record, delivery_planner_app, dht_mailbox_app,
    is_bn, now_millis, session_blocker_app,
};

fn pick<'a>(bn: bool, en: &'a str, bn_text: &'a str) -> &'a str {
    if bn { bn_text } else { en }
}

/// Short human duration for a gate remainder, rounded up so
/// the chip never promises an attempt sooner than the gate
/// allows.
fn wait_label(remaining_ms: i64, bn: bool) -> String {
    let seconds = (remaining_ms.max(0) + 999) / 1_000;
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

/// Pure chip text from the per-peer retry gates
/// (`(remaining_ms, consecutive_failures)` per gated peer).
/// Empty when there is nobody to retry to (Saved Messages).
fn chip_label(peer_count: usize, gates: &[(i64, u32)], bn: bool) -> String {
    if peer_count == 0 {
        return String::new();
    }
    if gates.is_empty() {
        // No live-dial gate and (checked by the caller) no
        // live mailbox deposit yet: say the deposit is
        // still pending, never imply it already happened —
        // a no-session / deposit-failing row sat for hours
        // under copy that read as if the DHT copy existed.
        return pick(
            bn,
            "Queued — retrying · mailbox deposit pending",
            "অপেক্ষমাণ — আবার চেষ্টা চলছে · mailbox deposit বাকি",
        )
        .to_string();
    }
    let soonest = gates.iter().map(|gate| gate.0).min().unwrap_or(0);
    let wait = wait_label(soonest, bn);
    if peer_count == 1 {
        let attempts = gates.iter().map(|gate| gate.1).max().unwrap_or(0);
        if bn {
            format!("{wait} পরে আবার চেষ্টা · {attempts} বার ব্যর্থ")
        } else if attempts == 1 {
            format!("Retry in {wait} · 1 failed try")
        } else {
            format!("Retry in {wait} · {attempts} failed tries")
        }
    } else if bn {
        format!(
            "পরের চেষ্টা {wait} পরে · {peer_count} জনের মধ্যে {} জন অপেক্ষায়",
            gates.len()
        )
    } else {
        format!(
            "Next retry in {wait} · {} of {peer_count} members waiting",
            gates.len()
        )
    }
}

/// Chip text for one conversation, from the planner book.
/// Read-only: computing the label never dials or mutates.
pub(crate) fn label_for_conversation(state: &AppState, conversation_id: uuid::Uuid) -> String {
    let Some(record) = conversation_record(state, conversation_id) else {
        return String::new();
    };
    let others: Vec<&String> = record
        .members
        .iter()
        .filter(|member| *member != &state.local_peer_id)
        .collect();
    let gates: Vec<(i64, u32)> = others
        .iter()
        .filter_map(|peer_id| delivery_planner_app::explain_peer(state, peer_id).1)
        .collect();
    // A live DHT mailbox deposit outranks the dial gate:
    // the sealed copy already sits on the public DHT and
    // lands on the peer's next online poll, sender online
    // or not — say exactly that instead of a countdown.
    let queued_ids: Vec<uuid::Uuid> = state
        .store
        .list_messages()
        .unwrap_or_default()
        .iter()
        .filter(|record| {
            record.sender_id == state.local_peer_id
                && record.status == "queued"
                && record.conversation_id == conversation_id.to_string()
        })
        .filter_map(|record| uuid::Uuid::parse_str(&record.id).ok())
        .collect();
    if dht_mailbox_app::any_published(state, &queued_ids) {
        return pick(
            is_bn(state),
            "On DHT mailbox — delivers when peer is online",
            "DHT mailbox-এ আছে — peer online হলেই পৌঁছবে",
        )
        .to_string();
    }
    // No ratchet session yet: neither live send nor a
    // sealed mailbox deposit can succeed (the deposit
    // seals under the session secret), so the honest
    // blocker is the session/contact-request handshake,
    // not the mailbox. Naming it stops the chip claiming
    // a deposit path that cannot even start. The exact
    // reason code recorded at the failing step rides
    // along (NO_CANDIDATE / DIAL_FAILED /
    // HANDSHAKE_TIMEOUT / BUNDLE_FAILED / …) with its
    // age, so a screenshot shows which step is stuck
    // instead of a generic "waiting" for hours.
    if others.len() == 1 && !state.session.has_session(others[0]) {
        let bn = is_bn(state);
        return format!(
            "{} · {}",
            pick(
                bn,
                "Waiting for secure session — contact request retrying",
                "নিরাপদ সংযোগের অপেক্ষায় — যোগাযোগের অনুরোধ আবার যাচ্ছে",
            ),
            session_blocker_app::chip_suffix(others[0], bn)
        );
    }
    if others.len() == 1 {
        // Session exists. Still pending acceptance is its
        // own exact blocker; accepted clears any stale
        // establishment code so it can never resurface.
        let pending = state.contact_book.lock().is_ok_and(|book| {
            matches!(
                book.state(others[0]),
                Some(aether_messaging::contact::ContactState::PendingOutgoing)
            )
        });
        if pending {
            let bn = is_bn(state);
            let blocker = session_blocker_app::SessionBlocker::ContactPending;
            return format!(
                "{} · {} — {}",
                pick(bn, "Queued", "অপেক্ষমাণ"),
                blocker.code(),
                blocker.explain(bn)
            );
        }
        session_blocker_app::clear(others[0]);
    }
    chip_label(others.len(), &gates, is_bn(state))
}

/// One-second tick from the open conversation: refresh the
/// countdown on queued rows in place, clear it from rows that
/// left the queue, and touch nothing when no row carries or
/// needs a chip.
fn patch(app: &AppWindow, state: &AppState) {
    let model = app.get_messages();
    let mut needs_chip = false;
    for row in 0..model.row_count() {
        let Some(item) = model.row_data(row) else {
            continue;
        };
        if item.is_mine && item.status == "queued" {
            needs_chip = true;
            break;
        }
        if !item.retry_label.is_empty() {
            needs_chip = true;
            break;
        }
    }
    if !needs_chip {
        return;
    }
    let label = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
        .map_or_else(String::new, |conversation_id| {
            label_for_conversation(state, conversation_id)
        });
    for row in 0..model.row_count() {
        let Some(mut item) = model.row_data(row) else {
            continue;
        };
        let wanted = if item.is_mine && item.status == "queued" {
            label.as_str()
        } else {
            ""
        };
        if item.retry_label != wanted {
            item.retry_label = SharedString::from(wanted);
            model.set_row_data(row, item);
        }
    }
}

/// How long one Send now tap claims its conversation: long
/// enough to cover the node flush (10 s dial timeout), short
/// enough that a genuinely stuck claim never wedges the
/// button. The node handler also releases the claim early
/// via [`finish_force_retry`].
const FORCE_RETRY_CLAIM_MILLIS: u64 = 20_000;

/// In-flight Send now claims, conversation id -> claim time.
fn force_retry_claims() -> &'static Mutex<HashMap<uuid::Uuid, u64>> {
    static CLAIMS: OnceLock<Mutex<HashMap<uuid::Uuid, u64>>> = OnceLock::new();
    CLAIMS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Pure claim rule: a conversation may start a forced retry
/// when it has no claim, or its claim is at least
/// [`FORCE_RETRY_CLAIM_MILLIS`] old (the previous flush must
/// have finished or wedged; either way the user may act).
fn claim_allows(claimed_at: Option<u64>, now: u64) -> bool {
    claimed_at.is_none_or(|at| now.saturating_sub(at) >= FORCE_RETRY_CLAIM_MILLIS)
}

/// Claim `conversation_id` for a forced retry. `false` means
/// one is already in flight and the tap is a no-op.
fn claim_force_retry(conversation_id: uuid::Uuid, now: u64) -> bool {
    let Ok(mut claims) = force_retry_claims().lock() else {
        return false;
    };
    if !claim_allows(claims.get(&conversation_id).copied(), now) {
        return false;
    }
    claims.insert(conversation_id, now);
    true
}

/// Release a conversation's Send now claim (node handler,
/// after the forced flush ends however it ended).
pub(crate) fn finish_force_retry(conversation_id: uuid::Uuid) {
    if let Ok(mut claims) = force_retry_claims().lock() {
        claims.remove(&conversation_id);
    }
}

/// Send now tapped on `message_id`: validate it is still our
/// queued message (the sheet/chip may be stale), clear the
/// planner gates so the chip stops counting down at once,
/// and hand the forced flush to the node task. Returns the
/// status line to show — every outcome is stated honestly,
/// including "no longer queued" and "already retrying".
fn send_now(state: &AppState, message_id: &str) -> String {
    let bn = is_bn(state);
    let record = state.store.get_message(message_id).ok().flatten();
    let Some(record) = record
        .filter(|record| record.sender_id == state.local_peer_id && record.status == "queued")
    else {
        return pick(bn, "No longer queued.", "আর অপেক্ষমাণ নেই।").to_string();
    };
    let Some(conversation_id) = uuid::Uuid::parse_str(&record.conversation_id).ok() else {
        return pick(bn, "No longer queued.", "আর অপেক্ষমাণ নেই।").to_string();
    };
    if !claim_force_retry(conversation_id, now_millis()) {
        return pick(bn, "Already retrying…", "আবার চেষ্টা চলছে…").to_string();
    }
    if let Some(conversation) = conversation_record(state, conversation_id) {
        for member in &conversation.members {
            if member != &state.local_peer_id {
                delivery_planner_app::clear_gate(state, member);
            }
        }
    }
    if matches!(
        state
            .node_tx
            .try_send(NodeRequest::ForceRetryQueued { conversation_id }),
        Ok(())
    ) {
        pick(bn, "Sending now…", "এখনই পাঠানো হচ্ছে…").to_string()
    } else {
        finish_force_retry(conversation_id);
        pick(
            bn,
            "Could not start the retry; it stays queued.",
            "আবার চেষ্টা শুরু করা যায়নি; বার্তা অপেক্ষমাণই থাকল।",
        )
        .to_string()
    }
}

/// Wire the countdown tick callback (Slint `Timer`, 1 s while
/// a conversation is open).
pub(crate) fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_refresh_retry_countdown(move || {
        if let Some(app) = weak.upgrade() {
            patch(&app, &state_clone);
        }
    });
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_send_now_message(move |message_id| {
        let status = send_now(&state_clone, &message_id);
        if let Some(app) = weak.upgrade() {
            app.set_status_text(SharedString::from(status));
            // Gates were cleared: repaint the chip at once
            // instead of waiting for the 1 s tick.
            patch(&app, &state_clone);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_gate_never_invents_a_deadline() {
        assert_eq!(
            chip_label(1, &[], false),
            "Queued — retrying · mailbox deposit pending"
        );
        assert_eq!(
            chip_label(3, &[], true),
            "অপেক্ষমাণ — আবার চেষ্টা চলছে · mailbox deposit বাকি"
        );
        assert_eq!(chip_label(0, &[(5_000, 2)], false), "");
    }

    #[test]
    fn direct_countdown_rounds_up_and_counts_failures() {
        // 41.2 s of gate left reads as 42s, never 41s.
        assert_eq!(
            chip_label(1, &[(41_200, 3)], false),
            "Retry in 42s · 3 failed tries"
        );
        assert_eq!(
            chip_label(1, &[(900, 1)], false),
            "Retry in 1s · 1 failed try"
        );
        assert_eq!(
            chip_label(1, &[(125_000, 4)], true),
            "3 মিনিট পরে আবার চেষ্টা · 4 বার ব্যর্থ"
        );
    }

    #[test]
    fn send_now_claim_blocks_double_tap_then_expires() {
        assert!(claim_allows(None, 1_000));
        assert!(!claim_allows(Some(1_000), 1_000));
        assert!(!claim_allows(
            Some(1_000),
            1_000 + FORCE_RETRY_CLAIM_MILLIS - 1
        ));
        assert!(claim_allows(Some(1_000), 1_000 + FORCE_RETRY_CLAIM_MILLIS));
        // A clock step backwards never wedges or frees early.
        assert!(!claim_allows(Some(5_000), 1_000));
    }

    #[test]
    fn group_chip_reports_waiting_members_and_soonest_retry() {
        assert_eq!(
            chip_label(5, &[(300_000, 2), (45_000, 6)], false),
            "Next retry in 45s · 2 of 5 members waiting"
        );
        assert_eq!(
            chip_label(5, &[(300_000, 2), (45_000, 6)], true),
            "পরের চেষ্টা 45 সেকেন্ড পরে · 5 জনের মধ্যে 2 জন অপেক্ষায়"
        );
    }
}
