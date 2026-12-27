//! Queued-message retry chip (innovation, UI).
//!
//! The inbox chip stays short and human: plain words for the
//! current step (waiting to connect, will deliver when they are
//! online, trying again in 18s) plus Send now. The technical
//! detail — reason codes, exact counts, ages, transport stages —
//! is built separately ([`detail_for_conversation`]) and written
//! to the app log shown under Settings → About, never rendered
//! in the inbox.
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
//! fake "sending" state. The same tap event-drives the
//! first-contact deposit (`first_contact_app::wake_poll`:
//! create/republish + inbox poll at once), because when
//! dialing cannot work the deposit is the delivery path —
//! a Send-now that only redialed left it waiting out the
//! poll cadence. Double taps are claimed per
//! conversation for [`FORCE_RETRY_CLAIM_MILLIS`], so an
//! impatient tap cannot queue parallel dials.
//!
//! Live update: a 1 s Slint timer in the open conversation
//! calls [`patch`], which rewrites only the queued rows'
//! labels in place (`set_row_data`) when the text changed —
//! no message-list rebuild, no re-decrypt, and with nothing
//! queued it is a row scan and nothing else.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use slint::{ComponentHandle, Model, SharedString, Weak};

use crate::{
    AppState, AppWindow, NodeRequest, conversation_record, delivery_planner_app, dht_mailbox_app,
    first_contact_app, is_bn, now_millis, session_blocker_app,
};

fn pick<'a>(bn: bool, en: &'a str, bn_text: &'a str) -> &'a str {
    if bn { bn_text } else { en }
}

/// WAKE_* suffix for the queued chip: exact wake blocker
/// code + EN/BN explanation + age. Pure for tests.
fn wake_suffix_label(blocker: aether_push::WakeBlocker, age_ms: u64, bn: bool) -> String {
    let error = match blocker {
        aether_push::WakeBlocker::NoEndpoint => crate::ui_error_app::UiError::WakeNoEndpoint,
        aether_push::WakeBlocker::FcmNeedsCredentials => {
            crate::ui_error_app::UiError::WakeFcmNoCredentials
        }
        aether_push::WakeBlocker::Failed { .. } => crate::ui_error_app::UiError::WakeFailed,
    };
    let http = match blocker {
        aether_push::WakeBlocker::Failed {
            http_status: Some(status),
        } => format!(
            ", HTTP {}",
            crate::ui_error_app::format_number(bn, u64::from(status))
        ),
        _ => String::new(),
    };
    format!(
        " · {} — {}{http} ({})",
        blocker.code(),
        error.message(bn),
        session_blocker_app::age_label(age_ms, bn)
    )
}

fn wake_suffix(state: &AppState, others: &[&String]) -> String {
    let bn = is_bn(state);
    others
        .iter()
        .find_map(|peer_id| state.push.wake_blocker(peer_id))
        .map_or_default(|(blocker, age)| {
            wake_suffix_label(
                blocker,
                u64::try_from(age.as_millis()).unwrap_or(u64::MAX),
                bn,
            )
        })
}

/// Short human duration for a gate remainder, rounded up so
/// the chip never promises an attempt sooner than the gate
/// allows.
fn wait_label(remaining_ms: i64, bn: bool) -> String {
    // slice15: BN digits via the single number formatter.
    let num = |value: i64| {
        crate::ui_error_app::format_number(bn, u64::try_from(value.max(0)).unwrap_or(0))
    };
    let seconds = (remaining_ms.max(0) + 999) / 1_000;
    if seconds < 60 {
        if bn {
            format!("{} সেকেন্ড", num(seconds))
        } else {
            format!("{seconds}s")
        }
    } else if seconds < 3_600 {
        let minutes = (seconds + 59) / 60;
        if bn {
            format!("{} মিনিট", num(minutes))
        } else {
            format!("{minutes} min")
        }
    } else {
        let hours = seconds / 3_600;
        let minutes = (seconds % 3_600) / 60;
        if bn {
            format!("{} ঘণ্টা {} মিনিট", num(hours), num(minutes))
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
            "Queued · mailbox deposit pending",
            "অপেক্ষমাণ · mailbox deposit বাকি",
        )
        .to_string();
    }
    let soonest = gates.iter().map(|gate| gate.0).min().unwrap_or(0);
    let wait = wait_label(soonest, bn);
    if peer_count == 1 {
        let attempts = gates.iter().map(|gate| gate.1).max().unwrap_or(0);
        if bn {
            format!(
                "{wait} পরে আবার চেষ্টা · {} বার ব্যর্থ",
                crate::ui_error_app::format_number(true, u64::from(attempts))
            )
        } else if attempts == 1 {
            format!("Retry in {wait} · 1 failed try")
        } else {
            format!("Retry in {wait} · {attempts} failed tries")
        }
    } else if bn {
        format!(
            "পরের চেষ্টা {wait} পরে · {} জনের মধ্যে {} জন অপেক্ষায়",
            crate::ui_error_app::format_number(true, u64::try_from(peer_count).unwrap_or(0)),
            crate::ui_error_app::format_number(true, u64::try_from(gates.len()).unwrap_or(0))
        )
    } else {
        format!(
            "Next retry in {wait} · {} of {peer_count} members waiting",
            gates.len()
        )
    }
}

/// Compact relay-refusal segment from the relay path's
/// chip text (`RELAY_NO_CANDIDATE — … (known K, ranked
/// R); discovering`, EN/BN): code + exact counts only.
/// Empty when there is no live refusal, or when `suffix`
/// already carries `RELAY_NO_CANDIDATE` (typed recorder
/// landed) so the code never prints twice. Unparseable
/// text falls back to the bare code — presence is still
/// honest, counts are never invented.
fn compact_relay_suffix(relay_chip: Option<&str>, suffix: &str, bn: bool) -> String {
    let Some(text) = relay_chip else {
        return String::new();
    };
    if suffix.contains("RELAY_") {
        return String::new();
    }
    let counts: Vec<&str> = text
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .collect();
    match counts.as_slice() {
        [known, ranked] => {
            let num =
                |value: &str| crate::ui_error_app::format_number(bn, value.parse().unwrap_or(0));
            if bn {
                format!(
                    " · RELAY_NO_CANDIDATE (জানা {}, ranked {})",
                    num(known),
                    num(ranked)
                )
            } else {
                format!(" · RELAY_NO_CANDIDATE (known {known}, ranked {ranked})")
            }
        }
        _ => " · RELAY_NO_CANDIDATE".to_string(),
    }
}

/// Group no-session chip: exact waiting/total counts plus
/// the chosen member's exact blocker suffix, EN/BN. The
/// chip previously only named a blocker for exactly-one-
/// peer conversations; a group queued behind members with
/// no session showed only a gate countdown (or nothing).
fn group_no_session_label(waiting: usize, total: usize, suffix: &str, bn: bool) -> String {
    if bn {
        format!(
            "সংযোগের অপেক্ষায় · {} জনের মধ্যে {} জন · {suffix}",
            crate::ui_error_app::format_number(true, u64::try_from(total).unwrap_or(0)),
            crate::ui_error_app::format_number(true, u64::try_from(waiting).unwrap_or(0))
        )
    } else {
        format!("Waiting for session · {waiting} of {total} members · {suffix}")
    }
}

/// Some queued rows live on the DHT mailbox, the rest do
/// not: exact counts, EN/BN — never a blanket "on DHT
/// mailbox" for a partly deposited queue.
fn partial_mailbox_label(published: usize, total: usize, bn: bool) -> String {
    if bn {
        format!(
            "আংশিক DHT mailbox-এ আছে · {}টির মধ্যে {}টি · বাকিগুলো অপেক্ষমাণ",
            crate::ui_error_app::format_number(true, u64::try_from(total).unwrap_or(0)),
            crate::ui_error_app::format_number(true, u64::try_from(published).unwrap_or(0))
        )
    } else {
        format!("Partly on DHT mailbox · {published} of {total} · rest queued")
    }
}

/// Short, human bubble label for one conversation. The inbox shows
/// only this: plain words, no reason codes, ages or transport
/// stages. The full diagnostic text is built by
/// [`detail_for_conversation`] and recorded in the app log shown
/// under Settings → About. Read-only: computing it never dials.
pub(crate) fn label_for_conversation(state: &AppState, conversation_id: uuid::Uuid) -> String {
    let Some(record) = conversation_record(state, conversation_id) else {
        return String::new();
    };
    let others: Vec<&String> = record
        .members
        .iter()
        .filter(|member| *member != &state.local_peer_id)
        .collect();
    if others.is_empty() {
        return String::new();
    }
    let bn = is_bn(state);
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
    let published = dht_mailbox_app::published_ids(state, &queued_ids);
    if !queued_ids.is_empty() && published.len() == queued_ids.len() {
        return pick(
            bn,
            "Will deliver when they are online",
            "তারা অনলাইন হলেই পৌঁছাবে",
        )
        .to_string();
    }
    if !published.is_empty() {
        return pick(bn, "Sending…", "পাঠানো হচ্ছে…").to_string();
    }
    let pending = state.contact_book.lock().is_ok_and(|book| {
        others.iter().any(|peer_id| {
            matches!(
                book.state(peer_id.as_str()),
                Some(aether_messaging::contact::ContactState::PendingOutgoing)
            )
        })
    });
    if pending {
        return pick(bn, "Waiting for them to accept", "তাদের গ্রহণের অপেক্ষায়").to_string();
    }
    if !others
        .iter()
        .all(|peer_id| state.session.has_session(peer_id.as_str()))
    {
        return pick(bn, "Waiting to connect", "সংযোগের অপেক্ষায়").to_string();
    }
    let gates: Vec<(i64, u32)> = others
        .iter()
        .filter_map(|peer_id| delivery_planner_app::explain_peer(state, peer_id).1)
        .collect();
    if gates.is_empty() {
        return pick(bn, "Waiting to send", "পাঠানোর অপেক্ষায়").to_string();
    }
    let soonest = gates.iter().map(|gate| gate.0).min().unwrap_or(0);
    let wait = wait_label(soonest, bn);
    if bn {
        format!("{wait} পরে আবার চেষ্টা")
    } else {
        format!("Trying again in {wait}")
    }
}

/// Full diagnostic text for one conversation, from the planner book
/// (reason codes, counts, ages, transport stages). Written to the
/// app log for Settings → About, never rendered in the inbox.
/// Computing it never dials.
#[expect(clippy::too_many_lines)] // one cohesive diagnostic decision flow
pub(crate) fn detail_for_conversation(state: &AppState, conversation_id: uuid::Uuid) -> String {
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
    // Live-published truth (stored somewhere, health not
    // at-risk — see `dht_mailbox_app::published_ids`): a
    // registered-but-stored-nowhere deposit must not read
    // as "on DHT mailbox", and one deposited row must not
    // claim the whole queue deposited.
    let published = dht_mailbox_app::published_ids(state, &queued_ids);
    if !queued_ids.is_empty() && published.len() == queued_ids.len() {
        return format!(
            "{}{}",
            pick(
                is_bn(state),
                "On DHT mailbox · delivers when online",
                "DHT mailbox-এ আছে · online হলেই পৌঁছবে",
            ),
            wake_suffix(state, &others)
        );
    }
    if !published.is_empty() {
        return format!(
            "{}{}",
            partial_mailbox_label(published.len(), queued_ids.len(), is_bn(state)),
            wake_suffix(state, &others)
        );
    }
    // No ratchet session yet: neither live send nor a
    // sealed mailbox deposit can succeed (the deposit
    // seals under the session secret), so the honest
    // blocker is the session/contact-request handshake,
    // not the mailbox. Naming it stops the chip claiming
    // a deposit path that cannot even start. The exact
    // reason code recorded at the failing step rides
    // along with its age, so a screenshot shows which
    // step is stuck instead of a generic "waiting".
    //
    // Deposit stage first (P0): DIAL_FAILED alone was
    // dishonest while the first-contact deposit was
    // publishing / stored nowhere / suppressed / never
    // published / ineligible (no fingerprint). Observed
    // facts (deposit_active, held fingerprint) derive
    // the stage until the deposit path records its own;
    // the dial code rides along compact with its age.
    // Prefix shortens when a deposit stage shows, keeping
    // the wrapped chip compact at 360px.
    if others.len() == 1 && !state.session.has_session(others[0]) {
        let bn = is_bn(state);
        let deposit_active = first_contact_app::deposit_active(others[0]);
        // urgent-sender-finish: all deposit fingerprint
        // sources, not the invite pin alone (see
        // `deposit_fingerprint_held`).
        let has_fingerprint = first_contact_app::deposit_fingerprint_held(state, others[0]);
        let prefix = if session_blocker_app::deposit_stage_shown(
            others[0],
            deposit_active,
            has_fingerprint,
            state.dht_enabled(),
        ) {
            pick(bn, "Waiting for session", "সংযোগের অপেক্ষায়")
        } else {
            pick(
                bn,
                "Waiting for session · request retrying",
                "সংযোগের অপেক্ষায় · অনুরোধ আবার যাচ্ছে",
            )
        };
        let suffix = session_blocker_app::chip_suffix_observed(
            others[0],
            bn,
            deposit_active,
            has_fingerprint,
            state.dht_enabled(),
        );
        // slice8: RELAY_NO_CANDIDATE+counts rides the chip
        // when relay was needed and zero volunteers ranked,
        // compacted to code+counts (the full relay sentence
        // pushed the wrapped chip past four lines at
        // 360px) and suppressed when the session slot
        // already carries the typed relay refusal.
        let relay_suffix = compact_relay_suffix(
            crate::relay_forward_app::relay_no_candidate_chip(state, others[0], bn).as_deref(),
            &suffix,
            bn,
        );
        return format!(
            "{prefix} · {suffix}{relay_suffix}{}",
            wake_suffix(state, &others)
        );
    }
    // Group with members lacking a session: name the exact
    // count and the most informative member's blocker
    // (relay refusal first, then any recorded stage).
    if others.len() > 1 {
        let no_session: Vec<&&String> = others
            .iter()
            .filter(|peer_id| !state.session.has_session(peer_id))
            .collect();
        if !no_session.is_empty() {
            let bn = is_bn(state);
            let chosen = no_session
                .iter()
                .find(|peer_id| session_blocker_app::current_relay(peer_id).is_some())
                .or_else(|| {
                    no_session
                        .iter()
                        .find(|peer_id| session_blocker_app::has_recorded(peer_id))
                })
                .copied()
                .unwrap_or(no_session[0]);
            let suffix = session_blocker_app::chip_suffix_observed(
                chosen,
                bn,
                first_contact_app::deposit_active(chosen),
                first_contact_app::deposit_fingerprint_held(state, chosen),
                state.dht_enabled(),
            );
            let relay_suffix = compact_relay_suffix(
                crate::relay_forward_app::relay_no_candidate_chip(state, chosen, bn).as_deref(),
                &suffix,
                bn,
            );
            return group_no_session_label(
                no_session.len(),
                others.len(),
                &format!("{suffix}{relay_suffix}{}", wake_suffix(state, &others)),
                bn,
            );
        }
    }
    if others.len() == 1 {
        // Session exists. Still pending acceptance is its
        // own exact blocker; accepted clears stale
        // establishment codes but keeps a current relay
        // delivery refusal (queued mail may still be
        // blocked on the relay path).
        let pending = state.contact_book.lock().is_ok_and(|book| {
            matches!(
                book.state(others[0]),
                Some(aether_messaging::contact::ContactState::PendingOutgoing)
            )
        });
        let bn = is_bn(state);
        let relay_suffix = session_blocker_app::relay_chip_suffix(others[0], bn).map_or_else(
            || {
                compact_relay_suffix(
                    crate::relay_forward_app::relay_no_candidate_chip(state, others[0], bn)
                        .as_deref(),
                    "",
                    bn,
                )
            },
            |suffix| format!(" · {suffix}"),
        );
        if pending {
            let blocker = session_blocker_app::SessionBlocker::ContactPending;
            return format!(
                "{} · {} — {}{relay_suffix}{}",
                pick(bn, "Queued", "অপেক্ষমাণ"),
                blocker.code(),
                blocker.explain(bn),
                wake_suffix(state, &others)
            );
        }
        session_blocker_app::clear_establishment(others[0]);
        let label = chip_label(others.len(), &gates, bn);
        return format!("{label}{relay_suffix}{}", wake_suffix(state, &others));
    }
    // Group, all sessions present: gate label plus the
    // first member's exact relay refusal and WAKE_*
    // blocker, if any.
    let bn = is_bn(state);
    let label = chip_label(others.len(), &gates, bn);
    let relay_suffix = others
        .iter()
        .find_map(|peer_id| session_blocker_app::relay_chip_suffix(peer_id, bn))
        .map_or_default(|suffix| format!(" · {suffix}"));
    format!("{label}{relay_suffix}{}", wake_suffix(state, &others))
}

/// Upper-case reason-code signature of a diagnostic text, so the
/// one-second tick logs only when the blocking step changes (ages
/// tick every second and must not flood the bounded app log).
fn detail_signature(detail: &str) -> String {
    let mut codes: Vec<&str> = detail
        .split(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
        .filter(|token| token.len() >= 3 && token.chars().any(|c| c.is_ascii_uppercase()))
        .collect();
    codes.sort_unstable();
    codes.dedup();
    codes.join(",")
}

/// Record the current delivery diagnostic in the app log (Settings →
/// About). Computed at most every 30 s; a new line is written when
/// the blocker signature changes, else at most once per 5 minutes.
pub(crate) fn log_diagnostics(state: &AppState, conversation_id: uuid::Uuid) {
    const RECOMPUTE_MILLIS: u64 = 30_000;
    const REPEAT_MILLIS: u64 = 5 * 60_000;
    static LAST_COMPUTED: Mutex<Option<(uuid::Uuid, u64)>> = Mutex::new(None);
    static LAST_LOGGED: Mutex<Option<(uuid::Uuid, String, u64)>> = Mutex::new(None);
    let now = now_millis();
    match LAST_COMPUTED.lock() {
        Ok(mut guard) => {
            if let Some((id, at)) = *guard
                && id == conversation_id
                && now.saturating_sub(at) < RECOMPUTE_MILLIS
            {
                return;
            }
            *guard = Some((conversation_id, now));
        }
        Err(_) => return,
    }
    let detail = detail_for_conversation(state, conversation_id);
    if detail.is_empty() {
        return;
    }
    let signature = detail_signature(&detail);
    let previous = match LAST_LOGGED.lock() {
        Ok(guard) => guard
            .as_ref()
            .map(|(id, last_signature, at)| (*id, last_signature.clone(), *at)),
        Err(_) => return,
    };
    let should_log = match previous {
        Some((id, last_signature, at)) => {
            id != conversation_id
                || last_signature != signature
                || now.saturating_sub(at) >= REPEAT_MILLIS
        }
        None => true,
    };
    if should_log {
        if let Ok(mut guard) = LAST_LOGGED.lock() {
            *guard = Some((conversation_id, signature, now));
        }
        crate::delivery_log_append(&detail);
    }
}

/// Single-flight guard for the off-UI chip label worker (the
/// next 1 s tick picks up anything that changed meanwhile).
static LABEL_INFLIGHT: AtomicBool = AtomicBool::new(false);

/// Paint `label` on every own queued row and clear stale
/// labels from rows that left the queue. UI thread only.
fn apply_label(app: &AppWindow, label: &str) {
    let model = app.get_messages();
    for row in 0..model.row_count() {
        let Some(mut item) = model.row_data(row) else {
            continue;
        };
        let wanted = if item.is_mine && item.status == "queued" {
            label
        } else {
            ""
        };
        if item.retry_label != wanted {
            item.retry_label = SharedString::from(wanted);
            model.set_row_data(row, item);
        }
    }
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
        if (item.is_mine && item.status == "queued") || !item.retry_label.is_empty() {
            needs_chip = true;
            break;
        }
    }
    if !needs_chip {
        return;
    }
    // ANR: building the label decrypts every stored message
    // (`list_messages`) plus the planner / relay facts, and
    // writing the diagnostics line touches the app log. On the
    // UI thread this ran every second while a chat with a
    // queued row was open and froze the screen for seconds at
    // a time (the call screen sat behind the same freeze), so
    // it runs on a worker (one at a time) and patches the rows
    // back on the event loop: the chip may lag one tick, the
    // UI never blocks on it.
    let Some(conversation_id) = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
    else {
        return;
    };
    if LABEL_INFLIGHT.swap(true, Ordering::AcqRel) {
        return;
    }
    let Some(state_arc) = state.arc_self() else {
        LABEL_INFLIGHT.store(false, Ordering::Release);
        return;
    };
    let weak = app.as_weak();
    std::thread::spawn(move || {
        log_diagnostics(&state_arc, conversation_id);
        let label = label_for_conversation(&state_arc, conversation_id);
        let _ = slint::invoke_from_event_loop(move || {
            LABEL_INFLIGHT.store(false, Ordering::Release);
            if let Some(app) = weak.upgrade() {
                apply_label(&app, &label);
            }
        });
    });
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
fn send_now(state: &Arc<AppState>, message_id: &str) -> String {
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
        // Send now event-drives the first-contact deposit
        // too, not just the live dial: wake_poll starts a
        // deposit round at once (create/republish pending
        // deposits + poll inbox for the Respond) instead
        // of waiting out the poll cadence. Coalesced with
        // a running round inside first_contact_app. The
        // Explicit user intent also clears the deposit
        // create throttle per peer (request_deposit_now).
        if let Some(conversation) = conversation_record(state, conversation_id) {
            let others: Vec<&String> = conversation
                .members
                .iter()
                .filter(|member| *member != &state.local_peer_id)
                .collect();
            for member in &others {
                first_contact_app::request_deposit_now(state, member);
            }
            // Send now also event-drives route/session
            // heal for every peer in the conversation
            // (fresh DHT candidates + identity/handshake),
            // bypassing the 15 s heal throttle: explicit
            // user intent must not be a heal no-op because
            // a background heal ran seconds earlier. The
            // per-conversation claim above bounds taps.
            for member in &others {
                crate::heal_peer_route_and_session_force(state, member);
            }
        }
        first_contact_app::wake_poll(state);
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
            "Queued · mailbox deposit pending"
        );
        assert_eq!(chip_label(3, &[], true), "অপেক্ষমাণ · mailbox deposit বাকি");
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
            "৩ মিনিট পরে আবার চেষ্টা · ৪ বার ব্যর্থ"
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
    fn relay_suffix_compact_counts_no_duplicate() {
        let en = "RELAY_NO_CANDIDATE — no volunteer relay known (known 0, ranked 0); discovering"
            .to_string();
        assert_eq!(
            compact_relay_suffix(Some(&en), "DEPOSIT_UNPUBLISHED — x", false),
            " · RELAY_NO_CANDIDATE (known 0, ranked 0)"
        );
        let bn = "RELAY_NO_CANDIDATE — কোনো স্বেচ্ছাসেবী রিলে জানা নেই (জানা 3, ranked 0); খোঁজ চলছে"
            .to_string();
        assert_eq!(
            compact_relay_suffix(Some(&bn), "DEPOSIT_UNPUBLISHED — x", true),
            " · RELAY_NO_CANDIDATE (জানা ৩, ranked ০)"
        );
        // Typed recorder already in the suffix: no dup.
        assert_eq!(
            compact_relay_suffix(
                Some("RELAY_NO_CANDIDATE (known 0, ranked 0)"),
                "DEPOSIT_PUT_FAILED — x · RELAY_NO_CANDIDATE (0 candidates, 0 volunteers, 9s ago)",
                false
            ),
            ""
        );
        assert_eq!(compact_relay_suffix(None, "DIAL_FAILED", false), "");
        // Unparseable: bare code, counts never invented.
        assert_eq!(
            compact_relay_suffix(Some("RELAY_NO_CANDIDATE"), "x", false),
            " · RELAY_NO_CANDIDATE"
        );
    }

    #[test]
    fn send_now_force_bypasses_heal_throttle() {
        assert!(crate::heal_due(None, 1_000, false));
        assert!(!crate::heal_due(Some(1_000), 1_000, false));
        assert!(!crate::heal_due(Some(1_000), 15_999, false));
        assert!(crate::heal_due(Some(1_000), 16_000, false));
        // Explicit Send-now intent: always due.
        assert!(crate::heal_due(Some(1_000), 1_001, true));
    }

    #[test]
    fn partial_mailbox_chip_names_exact_counts_en_bn() {
        assert_eq!(
            partial_mailbox_label(1, 3, false),
            "Partly on DHT mailbox · 1 of 3 · rest queued"
        );
        assert_eq!(
            partial_mailbox_label(1, 3, true),
            "আংশিক DHT mailbox-এ আছে · ৩টির মধ্যে ১টি · বাকিগুলো অপেক্ষমাণ"
        );
    }

    #[test]
    fn group_no_session_chip_names_exact_counts_en_bn() {
        assert_eq!(
            group_no_session_label(2, 5, "RELAY_TARGET_OFFLINE (known 3, ranked 0)", false),
            "Waiting for session · 2 of 5 members · RELAY_TARGET_OFFLINE (known 3, ranked 0)"
        );
        assert_eq!(
            group_no_session_label(2, 5, "RELAY_TARGET_OFFLINE (জানা ৩, ranked ০)", true),
            "সংযোগের অপেক্ষায় · ৫ জনের মধ্যে ২ জন · RELAY_TARGET_OFFLINE (জানা ৩, ranked ০)"
        );
    }

    #[test]
    fn group_chip_reports_waiting_members_and_soonest_retry() {
        assert_eq!(
            chip_label(5, &[(300_000, 2), (45_000, 6)], false),
            "Next retry in 45s · 2 of 5 members waiting"
        );
        assert_eq!(
            chip_label(5, &[(300_000, 2), (45_000, 6)], true),
            "পরের চেষ্টা ৪৫ সেকেন্ড পরে · ৫ জনের মধ্যে ২ জন অপেক্ষায়"
        );
    }
}
