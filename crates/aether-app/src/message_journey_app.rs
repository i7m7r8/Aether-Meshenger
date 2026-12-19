//! Message journey: an honest delivery-path timeline for one
//! message, opened from the long-press action sheet.
//!
//! Innovation (core + UI): Signal/Telegram show ticks; this
//! shows the whole recorded journey — written here, waiting in
//! the outbox, sealed copy waiting for a custody carrier, left
//! this device, delivered, read, viewed, played — as a vertical
//! timeline with real receipt times and how long delivery took.
//!
//! Honesty rules, enforced by construction:
//! - Only recorded events appear. A step whose time was never
//!   recorded says so instead of inventing one (the exact
//!   moment a message left this device is not stored).
//! - Route hops come from the per-message hop record
//!   (`route_hops_app`): direct flush, relay bind, custody
//!   deposit/receipt/expiry, media chunk transfers,
//!   per-member group fan-out and edit/delete/reaction
//!   fan-out as they really ended. A carrier
//!   receipt is never presented as delivery, and a message
//!   with no hop record says so instead of reconstructing a
//!   path. A custody deposit still waiting for a carrier is
//!   also shown from the real pending-deposit record.
//! - Read/viewed/played steps obey read-receipt reciprocity:
//!   with receipts off they collapse into one "hidden" step,
//!   exactly like the ticks.
//! - The route line is labelled as the route *right now*; it
//!   is not claimed to be the path this message took.

use std::sync::Arc;

use slint::{ModelRc, SharedString, VecModel, Weak};

use aether_messaging::delivery_planner::RouteKind;
use aether_messaging::route_hops::{HopOutcome, HopScope, MessageHops};

use crate::{
    AppState, AppWindow, JourneyStepItem, conversation_record, date_label_for, display_name_for,
    format_time, is_bn, now_millis, read_receipts_app, route_hops_app,
};

/// One timeline step. `state` is `"done"`, `"current"`,
/// `"pending"`, `"failed"` or `"hidden"` for the Slint dot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct JourneyStep {
    pub label: String,
    pub detail: String,
    pub state: &'static str,
}

/// Aggregated receipt event across peers (group fan-out).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct EventAgg {
    pub count: usize,
    pub first_millis: Option<u64>,
}

/// One recorded route hop with its peer name resolved.
#[derive(Clone, Debug)]
pub(crate) struct HopView {
    pub route: RouteKind,
    pub outcome: HopOutcome,
    pub scope: HopScope,
    /// Display name for the hop's peer, empty when unknown.
    pub peer_name: String,
    pub at_millis: u64,
    pub latency_millis: Option<u64>,
}

/// Everything the pure builder needs; gathered by [`show`]
/// from the store, seen book, custody deposits and the
/// per-message hop record.
#[derive(Clone, Debug)]
pub(crate) struct JourneyInput {
    pub is_mine: bool,
    pub sender_name: String,
    pub kind: String,
    pub status: String,
    pub sent_millis: u64,
    pub edited_millis: Option<u64>,
    pub expires_at_millis: Option<u64>,
    /// Pending custody deposit creation time, if a sealed copy
    /// is still waiting for a carrier peer.
    pub custody_since_millis: Option<u64>,
    /// Recorded route hops, oldest first. Empty means no
    /// record was kept for this message.
    pub hops: Vec<HopView>,
    /// Earlier hops dropped by the per-message cap.
    pub hops_dropped_earlier: u32,
    pub delivered: EventAgg,
    pub read: EventAgg,
    pub viewed: EventAgg,
    pub played: EventAgg,
    /// Read-receipt reciprocity gate for read/viewed/played.
    pub receipts_visible: bool,
    pub now_millis: u64,
    pub bn: bool,
}

fn pick<'a>(bn: bool, en: &'a str, bn_text: &'a str) -> &'a str {
    if bn { bn_text } else { en }
}

/// `"Today 14:32"` / `"12 Dec 2026 14:32"` (UTC, like the
/// rest of the app's times).
fn time_label(millis: u64, now_millis: u64, bn: bool) -> String {
    format!(
        "{} {}",
        date_label_for(millis, None, now_millis, bn),
        format_time(millis)
    )
}

/// Humanised elapsed time for "took ~…" details.
fn took_label(delta_millis: u64, bn: bool) -> String {
    let secs = delta_millis / 1_000;
    if secs < 60 {
        return pick(bn, "under a minute", "এক মিনিটের কম").to_string();
    }
    let mins = secs / 60;
    if mins < 60 {
        return if bn {
            format!("{mins} মিনিট")
        } else {
            format!("{mins} min")
        };
    }
    let hours = mins / 60;
    if hours < 24 {
        let rest = mins % 60;
        return if bn {
            if rest == 0 {
                format!("{hours} ঘণ্টা")
            } else {
                format!("{hours} ঘণ্টা {rest} মিনিট")
            }
        } else if rest == 0 {
            format!("{hours} h")
        } else {
            format!("{hours} h {rest} min")
        };
    }
    let days = hours / 24;
    let rest = hours % 24;
    if bn {
        if rest == 0 {
            format!("{days} দিন")
        } else {
            format!("{days} দিন {rest} ঘণ্টা")
        }
    } else if rest == 0 {
        format!("{days} d")
    } else {
        format!("{days} d {rest} h")
    }
}

fn step(label: String, detail: String, state: &'static str) -> JourneyStep {
    JourneyStep {
        label,
        detail,
        state,
    }
}

/// Detail for a receipt event step: first time, peer count
/// (groups) and elapsed time since sending, when recorded.
fn event_detail(input: &JourneyInput, agg: EventAgg) -> String {
    let bn = input.bn;
    match agg.first_millis {
        Some(first) => {
            let mut detail = time_label(first, input.now_millis, bn);
            if agg.count > 1 {
                detail.push_str(&if bn {
                    format!(" · প্রথম · {} জন", agg.count)
                } else {
                    format!(" · first of {}", agg.count)
                });
            }
            let took = took_label(first.saturating_sub(input.sent_millis), bn);
            detail.push_str(&if bn {
                format!(" · লেগেছে ~{took}")
            } else {
                format!(" · took ~{took}")
            });
            detail
        }
        None => pick(
            bn,
            "Confirmed — the exact time was not recorded",
            "নিশ্চিত — সঠিক সময় রেকর্ড করা হয়নি",
        )
        .to_string(),
    }
}

/// One receipt step (delivered / read / viewed / played).
fn receipt_step(
    input: &JourneyInput,
    label_pair: (&str, &str),
    agg: EventAgg,
    status_confirms: bool,
    pending_pair: (&str, &str),
    current: bool,
) -> JourneyStep {
    let label = pick(input.bn, label_pair.0, label_pair.1).to_string();
    if agg.count > 0 || status_confirms {
        step(label, event_detail(input, agg), "done")
    } else {
        step(
            label,
            pick(input.bn, pending_pair.0, pending_pair.1).to_string(),
            if current { "current" } else { "pending" },
        )
    }
}

/// Label + dot state for one recorded hop. Carrier/relay
/// success is never worded as delivery.
fn hop_label(hop: &HopView, bn: bool) -> (String, &'static str) {
    // Media and group-member hops name what actually moved:
    // "the attachment transfer failed" and "this member's
    // copy is queued" are different facts from an envelope
    // hop, and the peer name in the detail says who.
    let scoped = match (hop.scope, hop.outcome) {
        (HopScope::Media, HopOutcome::Sent) => Some((
            "Media transfer sent direct P2P",
            "মিডিয়া ট্রান্সফার সরাসরি P2P পাঠানো হয়েছে",
            "done",
        )),
        (HopScope::Media, HopOutcome::Failed) => {
            Some(("Media transfer failed", "মিডিয়া ট্রান্সফার ব্যর্থ হয়েছে", "failed"))
        }
        (HopScope::Media, HopOutcome::Queued) => {
            Some(("Media transfer queued", "মিডিয়া ট্রান্সফার কিউতে আছে", "current"))
        }
        (HopScope::GroupMember, HopOutcome::Sent) => Some((
            "Group copy sent to member",
            "গ্রুপ কপি সদস্যের কাছে পাঠানো হয়েছে",
            "done",
        )),
        (HopScope::GroupMember, HopOutcome::Failed) => Some((
            "Group copy to member failed, will retry",
            "সদস্যের কাছে গ্রুপ কপি ব্যর্থ হয়েছে, আবার চেষ্টা হবে",
            "failed",
        )),
        (HopScope::GroupMember, HopOutcome::Queued) => Some((
            "Group copy queued for member",
            "সদস্যের জন্য গ্রুপ কপি কিউতে আছে",
            "current",
        )),
        (HopScope::GroupMember, HopOutcome::Expired) => Some((
            "Group copy for member expired undelivered",
            "সদস্যের গ্রুপ কপি না পৌঁছে মেয়াদ শেষ হয়েছে",
            "failed",
        )),
        // Edit/delete/reaction fan-out: "the edit reached
        // Bob but the delete never did" is exactly what the
        // journey must be able to say. Sent is the frame
        // handed to that peer, never proof they applied it.
        (HopScope::Edit, HopOutcome::Sent) => Some((
            "Edit frame sent to peer",
            "এডিট ফ্রেম পিয়ারের কাছে পাঠানো হয়েছে",
            "done",
        )),
        (HopScope::Edit, HopOutcome::Failed) => Some((
            "Edit frame could not reach peer",
            "এডিট ফ্রেম পিয়ারের কাছে পৌঁছাতে পারেনি",
            "failed",
        )),
        (HopScope::Delete, HopOutcome::Sent) => Some((
            "Delete frame sent to peer",
            "ডিলিট ফ্রেম পিয়ারের কাছে পাঠানো হয়েছে",
            "done",
        )),
        (HopScope::Delete, HopOutcome::Failed) => Some((
            "Delete frame could not reach peer",
            "ডিলিট ফ্রেম পিয়ারের কাছে পৌঁছাতে পারেনি",
            "failed",
        )),
        (HopScope::Reaction, HopOutcome::Queued) => Some((
            "Reaction queued for peer",
            "পিয়ারের জন্য রিঅ্যাকশন কিউতে আছে",
            "current",
        )),
        (HopScope::Reaction, HopOutcome::Sent) => Some((
            "Reaction sent to peer",
            "রিঅ্যাকশন পিয়ারের কাছে পাঠানো হয়েছে",
            "done",
        )),
        (HopScope::Reaction, HopOutcome::Failed) => Some((
            "Reaction to peer failed, will retry",
            "পিয়ারের কাছে রিঅ্যাকশন ব্যর্থ হয়েছে, আবার চেষ্টা হবে",
            "failed",
        )),
        (HopScope::Reaction, HopOutcome::Expired) => Some((
            "Reaction for peer expired undelivered",
            "পিয়ারের রিঅ্যাকশন না পৌঁছে মেয়াদ শেষ হয়েছে",
            "failed",
        )),
        _ => None,
    };
    if let Some((en, bn_text, state)) = scoped {
        return (pick(bn, en, bn_text).to_string(), state);
    }
    let (en, bn_text, state) = match (hop.route, hop.outcome) {
        (RouteKind::Lan, HopOutcome::Sent) => (
            "Sent over same Wi-Fi (LAN)",
            "একই Wi-Fi (LAN) দিয়ে পাঠানো হয়েছে",
            "done",
        ),
        (RouteKind::Direct, HopOutcome::Sent) => {
            ("Sent direct P2P", "সরাসরি P2P পাঠানো হয়েছে", "done")
        }
        (RouteKind::Lan | RouteKind::Direct, HopOutcome::Failed) => {
            ("Direct P2P failed", "সরাসরি P2P ব্যর্থ হয়েছে", "failed")
        }
        (RouteKind::Lan | RouteKind::Direct, HopOutcome::TimedOut) => (
            "Direct P2P timed out",
            "সরাসরি P2P সময় শেষ হয়ে গেছে",
            "failed",
        ),
        (RouteKind::Relay, HopOutcome::RelayBound) => (
            "Relay bound, frame handed over",
            "রিলে যুক্ত হয়েছে, ফ্রেম দেওয়া হয়েছে",
            "done",
        ),
        (RouteKind::Relay, HopOutcome::Failed) => {
            ("Peer relay failed", "পিয়ার রিলে ব্যর্থ হয়েছে", "failed")
        }
        (RouteKind::Relay, HopOutcome::TimedOut) => (
            "Peer relay timed out",
            "পিয়ার রিলের সময় শেষ হয়ে গেছে",
            "failed",
        ),
        (RouteKind::Custody, HopOutcome::Deposited) => (
            "Sealed copy deposited for a carrier",
            "বাহকের জন্য সিল করা কপি রাখা হয়েছে",
            "done",
        ),
        (RouteKind::Custody, HopOutcome::CarrierAccepted) => (
            "Carrier accepted the sealed copy",
            "বাহক সিল করা কপি নিয়েছে",
            "done",
        ),
        (RouteKind::Custody, HopOutcome::Expired) => (
            "Custody copy expired unclaimed",
            "কাস্টডি কপি কেউ না নিয়ে মেয়াদ শেষ হয়েছে",
            "failed",
        ),
        // Combinations the recorders never write; shown
        // plainly rather than hidden if one ever appears.
        _ => ("Route attempt recorded", "রুট চেষ্টা রেকর্ড হয়েছে", "done"),
    };
    (pick(bn, en, bn_text).to_string(), state)
}

/// Hop steps for the timeline, oldest first, plus the honest
/// "not recorded" / "earlier attempts dropped" markers.
fn push_hop_steps(input: &JourneyInput, steps: &mut Vec<JourneyStep>) {
    let bn = input.bn;
    if input.hops.is_empty() {
        if input.status != "queued" {
            steps.push(step(
                pick(bn, "Route hops not recorded", "রুট হপ রেকর্ড হয়নি").to_string(),
                pick(
                    bn,
                    "Sent before hop recording, or the record was pruned — the path is not reconstructed",
                    "হপ রেকর্ড শুরুর আগে পাঠানো, বা রেকর্ড মুছে গেছে — পথ অনুমান করা হয়নি",
                )
                .to_string(),
                "hidden",
            ));
        }
        return;
    }
    if input.hops_dropped_earlier > 0 {
        let dropped = input.hops_dropped_earlier;
        steps.push(step(
            if bn {
                format!("আগের {dropped}টি চেষ্টা রাখা হয়নি")
            } else {
                format!("{dropped} earlier attempts not kept")
            },
            pick(
                bn,
                "Only the most recent hops are stored",
                "শুধু সাম্প্রতিক হপগুলোই রাখা হয়",
            )
            .to_string(),
            "hidden",
        ));
    }
    for hop in &input.hops {
        let (label, state) = hop_label(hop, bn);
        let mut detail = time_label(hop.at_millis, input.now_millis, bn);
        if let Some(latency) = hop.latency_millis {
            detail.push_str(&if latency < 1_000 {
                format!(" · {latency} ms")
            } else {
                let took = took_label(latency, bn);
                if bn {
                    format!(" · লেগেছে ~{took}")
                } else {
                    format!(" · took ~{took}")
                }
            });
        }
        if !hop.peer_name.is_empty() {
            detail.push_str(&if hop.outcome == HopOutcome::CarrierAccepted {
                if bn {
                    format!(" · বাহক: {}", hop.peer_name)
                } else {
                    format!(" · carrier: {}", hop.peer_name)
                }
            } else {
                format!(" · {}", hop.peer_name)
            });
        }
        if hop.outcome == HopOutcome::CarrierAccepted {
            detail.push_str(&format!(
                " · {}",
                pick(
                    bn,
                    "a carrier receipt is not delivery",
                    "বাহকের রসিদ মানেই পৌঁছানো নয়",
                )
            ));
        }
        steps.push(step(label, detail, state));
    }
}

/// Build the timeline. Pure: every fact comes from `input`,
/// nothing is guessed.
#[must_use]
pub(crate) fn build_steps(input: &JourneyInput) -> Vec<JourneyStep> {
    let bn = input.bn;
    let mut steps = Vec::new();
    if !input.is_mine {
        steps.push(step(
            if bn {
                format!("{} পাঠিয়েছেন", input.sender_name)
            } else {
                format!("Sent by {}", input.sender_name)
            },
            format!(
                "{} · {}",
                time_label(input.sent_millis, input.now_millis, bn),
                pick(bn, "sender's clock", "প্রেরকের ঘড়ি অনুযায়ী")
            ),
            "done",
        ));
        steps.push(step(
            pick(bn, "Arrived on this device", "এই ডিভাইসে পৌঁছেছে").to_string(),
            pick(
                bn,
                "Arrival time was not recorded",
                "পৌঁছানোর সময় রেকর্ড করা হয়নি",
            )
            .to_string(),
            "done",
        ));
        push_edited_expiry(input, &mut steps);
        return steps;
    }

    steps.push(step(
        pick(bn, "Written on this device", "এই ডিভাইসে লেখা হয়েছে").to_string(),
        time_label(input.sent_millis, input.now_millis, bn),
        "done",
    ));
    push_hop_steps(input, &mut steps);
    match input.status.as_str() {
        "queued" => {
            steps.push(step(
                pick(bn, "Waiting in the outbox", "আউটবক্সে অপেক্ষা করছে").to_string(),
                pick(
                    bn,
                    "Still on this device — it sends when the peer is reachable",
                    "এখনো এই ডিভাইসেই আছে — পিয়ার reachable হলেই যাবে",
                )
                .to_string(),
                "current",
            ));
        }
        "failed" => {
            steps.push(step(
                pick(bn, "Sending failed", "পাঠানো ব্যর্থ হয়েছে").to_string(),
                pick(bn, "It never left this device", "এটি এই ডিভাইস ছেড়ে যায়নি").to_string(),
                "failed",
            ));
            push_edited_expiry(input, &mut steps);
            return steps;
        }
        _ if input.hops.is_empty() => {
            steps.push(step(
                pick(bn, "Left this device", "এই ডিভাইস ছেড়ে গেছে").to_string(),
                pick(
                    bn,
                    "Exact send time was not recorded",
                    "পাঠানোর সঠিক সময় রেকর্ড করা হয়নি",
                )
                .to_string(),
                "done",
            ));
        }
        // Hop steps above already say how it left.
        _ => {}
    }
    if let Some(since) = input.custody_since_millis {
        steps.push(step(
            pick(
                bn,
                "Sealed copy waiting for a carrier peer",
                "সিল করা কপি বাহক পিয়ারের অপেক্ষায়",
            )
            .to_string(),
            format!(
                "{} · {}",
                time_label(since, input.now_millis, bn),
                pick(
                    bn,
                    "a carrier receipt is not delivery",
                    "বাহকের রসিদ মানেই পৌঁছানো নয়",
                )
            ),
            "current",
        ));
    }
    let awaiting_delivery = input.status == "sent";
    steps.push(receipt_step(
        input,
        ("Delivered to their device", "তাদের ডিভাইসে পৌঁছেছে"),
        input.delivered,
        matches!(input.status.as_str(), "delivered" | "read"),
        ("No delivery receipt yet", "এখনো ডেলিভারি রসিদ আসেনি"),
        awaiting_delivery,
    ));
    if !input.receipts_visible {
        steps.push(step(
            pick(bn, "Read times hidden", "পড়ার সময় লুকানো").to_string(),
            pick(
                bn,
                "Read receipts are off, so neither side sees read times",
                "রিড রসিদ বন্ধ, তাই কোনো পক্ষই পড়ার সময় দেখে না",
            )
            .to_string(),
            "hidden",
        ));
    } else {
        steps.push(receipt_step(
            input,
            ("Read", "পড়া হয়েছে"),
            input.read,
            input.status == "read",
            ("No read receipt yet", "এখনো পড়ার রসিদ আসেনি"),
            false,
        ));
        if matches!(
            input.kind.as_str(),
            "image" | "video" | "file" | "gif" | "sticker"
        ) {
            steps.push(receipt_step(
                input,
                ("Viewed", "খুলে দেখা হয়েছে"),
                input.viewed,
                false,
                ("Media not opened yet", "মিডিয়া এখনো খোলা হয়নি"),
                false,
            ));
        }
        if matches!(input.kind.as_str(), "voice" | "video" | "video_note") {
            steps.push(receipt_step(
                input,
                ("Played", "চালানো হয়েছে"),
                input.played,
                false,
                ("Not played yet", "এখনো চালানো হয়নি"),
                false,
            ));
        }
    }
    push_edited_expiry(input, &mut steps);
    steps
}

fn push_edited_expiry(input: &JourneyInput, steps: &mut Vec<JourneyStep>) {
    if let Some(edited) = input.edited_millis {
        steps.push(step(
            pick(input.bn, "Edited", "সম্পাদিত").to_string(),
            time_label(edited, input.now_millis, input.bn),
            "done",
        ));
    }
    if let Some(expires) = input.expires_at_millis {
        let gone = expires <= input.now_millis;
        steps.push(step(
            pick(input.bn, "Disappears", "মুছে যাবে").to_string(),
            time_label(expires, input.now_millis, input.bn),
            if gone { "done" } else { "pending" },
        ));
    }
}

/// Current route line for the note — explicitly *not* claimed
/// as this message's historical path.
fn route_now(state: &AppState, conversation_id: &str, bn: bool) -> String {
    let Ok(uuid) = uuid::Uuid::parse_str(conversation_id) else {
        return String::new();
    };
    let Some(record) = conversation_record(state, uuid) else {
        return String::new();
    };
    if record.kind == "group" || record.kind == "channel" {
        let members = record.members.len();
        return if bn {
            format!("গ্রুপের {members} সদস্যের কাছে আলাদাভাবে যায়")
        } else {
            format!("sent separately to {members} group members")
        };
    }
    let peer = record
        .members
        .iter()
        .find(|member| *member != &state.local_peer_id);
    let has_direct = peer.is_some_and(|peer_id| {
        state
            .peer_addr(peer_id)
            .is_some_and(|addr| !addr.ip_addrs().collect::<Vec<_>>().is_empty())
    });
    if has_direct {
        pick(bn, "direct P2P, address known", "সরাসরি P2P, ঠিকানা জানা আছে").to_string()
    } else if state
        .extra_settings
        .lock()
        .is_ok_and(|guard| !guard.relay_url.is_empty())
        || state.store.settings().is_ok_and(|s| s.use_n0_relay)
    {
        pick(bn, "via relay", "রিলে দিয়ে").to_string()
    } else {
        pick(bn, "direct P2P, no relay", "সরাসরি P2P, রিলে নেই").to_string()
    }
}

/// Open the journey sheet for one message.
fn show(app: &AppWindow, state: &AppState, message_id: &str) {
    let Ok(Some(record)) = state.store.get_message(message_id) else {
        return;
    };
    let bn = is_bn(state);
    let agg = |count: usize, first: Option<u64>| EventAgg {
        count,
        first_millis: first,
    };
    let (delivered, read, viewed, played) = state
        .seen_book
        .lock()
        .ok()
        .and_then(|book| {
            book.get(message_id).map(|seen| {
                (
                    agg(
                        seen.delivered_count(),
                        seen.by_peer
                            .values()
                            .filter_map(|peer| peer.delivered_millis)
                            .min(),
                    ),
                    agg(seen.read_count(), seen.first_read_millis()),
                    agg(seen.viewed_count(), seen.first_viewed_millis()),
                    agg(seen.played_count(), seen.first_played_millis()),
                )
            })
        })
        .unwrap_or_default();
    let custody_since_millis = state
        .relay_forward
        .lock()
        .ok()
        .and_then(|guard| guard.pending_deposit_created(message_id));
    let hop_record: Option<MessageHops> = route_hops_app::hops_for(state, message_id);
    let (hops, hops_dropped_earlier) = match hop_record {
        Some(record) => (
            record
                .hops
                .iter()
                .map(|hop| HopView {
                    route: hop.route,
                    outcome: hop.outcome,
                    scope: hop.scope,
                    peer_name: hop
                        .peer_id
                        .as_deref()
                        .map(|peer_id| display_name_for(state, peer_id))
                        .unwrap_or_default(),
                    at_millis: hop.at_millis,
                    latency_millis: hop.latency_millis,
                })
                .collect(),
            record.dropped_earlier,
        ),
        None => (Vec::new(), 0),
    };
    let input = JourneyInput {
        is_mine: record.sender_id == state.local_peer_id,
        sender_name: display_name_for(state, &record.sender_id),
        kind: record.kind.clone(),
        status: record.status.clone(),
        sent_millis: record.sent_millis,
        edited_millis: record.edited_millis,
        expires_at_millis: record.expires_at_millis,
        custody_since_millis,
        hops,
        hops_dropped_earlier,
        delivered,
        read,
        viewed,
        played,
        receipts_visible: read_receipts_app::enabled(state),
        now_millis: now_millis(),
        bn,
    };
    let steps = build_steps(&input);
    let last = steps.len().saturating_sub(1);
    let items: Vec<JourneyStepItem> = steps
        .into_iter()
        .enumerate()
        .map(|(index, step)| JourneyStepItem {
            label: SharedString::from(step.label),
            detail: SharedString::from(step.detail),
            state: SharedString::from(step.state),
            last: index == last,
        })
        .collect();
    app.set_journey_steps(ModelRc::new(VecModel::from(items)));
    let route = route_now(state, &record.conversation_id, bn);
    let note = if bn {
        format!(
            "শুধু রেকর্ড করা ঘটনাই দেখানো হয়েছে — সময় না থাকলে তা রেকর্ড হয়নি, অনুমান করা হয়নি। হপ রেকর্ড শুধু এই ডিভাইসেই থাকে, কোথাও পাঠানো হয় না। এখনকার রুট: {route}।"
        )
    } else {
        format!(
            "Only recorded events are shown — a missing time was not recorded, never guessed. Hop records stay on this device and are never sent anywhere. Route right now: {route}."
        )
    };
    app.set_journey_note(SharedString::from(note));
    app.set_journey_visible(true);
}

/// Wire the message-journey sheet callback.
pub(crate) fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let weak: Weak<AppWindow> = app.as_weak();
    let state_clone = state.clone();
    app.on_open_message_journey(move |id| {
        if let Some(app) = weak.upgrade() {
            show(&app, &state_clone, id.as_str());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> JourneyInput {
        JourneyInput {
            is_mine: true,
            sender_name: "Me".to_string(),
            kind: "text".to_string(),
            status: "sent".to_string(),
            sent_millis: 1_000_000,
            edited_millis: None,
            expires_at_millis: None,
            custody_since_millis: None,
            hops: Vec::new(),
            hops_dropped_earlier: 0,
            delivered: EventAgg::default(),
            read: EventAgg::default(),
            viewed: EventAgg::default(),
            played: EventAgg::default(),
            receipts_visible: true,
            now_millis: 2_000_000,
            bn: false,
        }
    }

    #[test]
    fn queued_message_waits_in_outbox_and_custody_is_not_delivery() {
        let mut input = base();
        input.status = "queued".to_string();
        input.custody_since_millis = Some(1_500_000);
        let steps = build_steps(&input);
        assert_eq!(steps[1].state, "current");
        assert!(steps[1].label.contains("outbox"));
        assert!(steps[2].label.contains("carrier"));
        assert!(steps[2].detail.contains("not delivery"));
        // Delivered step stays pending, never faked.
        assert_eq!(steps[3].state, "pending");
    }

    #[test]
    fn delivered_and_read_show_real_times_and_elapsed() {
        let mut input = base();
        input.status = "read".to_string();
        input.delivered = EventAgg {
            count: 3,
            first_millis: Some(1_000_000 + 125_000),
        };
        input.read = EventAgg {
            count: 1,
            first_millis: Some(1_000_000 + 3_600_000),
        };
        let steps = build_steps(&input);
        // No hop record: honest hidden marker, then Left.
        assert_eq!(steps[1].state, "hidden");
        assert!(steps[1].label.contains("not recorded"));
        let delivered = &steps[3];
        assert_eq!(delivered.state, "done");
        assert!(delivered.detail.contains("first of 3"));
        assert!(delivered.detail.contains("took ~2 min"));
        assert_eq!(steps[4].state, "done");
        assert!(steps[4].detail.contains("took ~1 h"));
    }

    #[test]
    fn receipts_off_hides_read_steps() {
        let mut input = base();
        input.kind = "voice".to_string();
        input.receipts_visible = false;
        input.read = EventAgg {
            count: 1,
            first_millis: Some(1_100_000),
        };
        let steps = build_steps(&input);
        assert!(steps.iter().any(|step| step.state == "hidden"));
        assert!(!steps.iter().any(|step| step.label == "Read"));
        assert!(!steps.iter().any(|step| step.label == "Played"));
    }

    #[test]
    fn failed_and_incoming_never_invent_times() {
        let mut input = base();
        input.status = "failed".to_string();
        let steps = build_steps(&input);
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[2].state, "failed");

        let mut incoming = base();
        incoming.is_mine = false;
        incoming.sender_name = "Alice".to_string();
        let steps = build_steps(&incoming);
        assert!(steps[0].label.contains("Alice"));
        assert!(steps[1].detail.contains("not recorded"));
    }

    #[test]
    fn recorded_hops_show_real_path_and_carrier_is_not_delivery() {
        let mut input = base();
        input.hops_dropped_earlier = 2;
        input.hops = vec![
            HopView {
                route: RouteKind::Direct,
                outcome: HopOutcome::TimedOut,
                scope: HopScope::Message,
                peer_name: "Alice".to_string(),
                at_millis: 1_010_000,
                latency_millis: Some(10_000),
            },
            HopView {
                route: RouteKind::Custody,
                outcome: HopOutcome::Deposited,
                scope: HopScope::Message,
                peer_name: "Alice".to_string(),
                at_millis: 1_011_000,
                latency_millis: None,
            },
            HopView {
                route: RouteKind::Custody,
                outcome: HopOutcome::CarrierAccepted,
                scope: HopScope::Message,
                peer_name: "Bob".to_string(),
                at_millis: 1_371_000,
                latency_millis: Some(360_000),
            },
        ];
        let steps = build_steps(&input);
        assert!(steps[1].label.contains("2 earlier attempts"));
        assert_eq!(steps[2].state, "failed");
        assert!(steps[2].label.contains("timed out"));
        assert!(steps[4].label.contains("Carrier accepted"));
        assert!(steps[4].detail.contains("carrier: Bob"));
        assert!(steps[4].detail.contains("not delivery"));
        // No invented "Left this device" step over real hops.
        assert!(!steps.iter().any(|step| step.label == "Left this device"));
    }

    #[test]
    fn took_label_scales() {
        assert_eq!(took_label(5_000, false), "under a minute");
        assert_eq!(took_label(125_000, false), "2 min");
        assert_eq!(took_label(3_900_000, false), "1 h 5 min");
        assert_eq!(took_label(90_000_000, false), "1 d 1 h");
    }
    #[test]
    fn media_and_group_hops_name_what_moved() {
        let mut input = base();
        input.hops = vec![
            HopView {
                route: RouteKind::Direct,
                outcome: HopOutcome::Queued,
                scope: HopScope::Media,
                peer_name: "Alice".to_string(),
                at_millis: 1_010_000,
                latency_millis: None,
            },
            HopView {
                route: RouteKind::Direct,
                outcome: HopOutcome::Sent,
                scope: HopScope::GroupMember,
                peer_name: "Bob".to_string(),
                at_millis: 1_011_000,
                latency_millis: Some(40),
            },
            HopView {
                route: RouteKind::Direct,
                outcome: HopOutcome::Queued,
                scope: HopScope::GroupMember,
                peer_name: "Carol".to_string(),
                at_millis: 1_011_000,
                latency_millis: None,
            },
        ];
        let steps = build_steps(&input);
        assert!(
            steps
                .iter()
                .any(|step| step.label == "Media transfer queued")
        );
        assert!(
            steps.iter().any(
                |step| step.label == "Group copy sent to member" && step.detail.contains("Bob")
            )
        );
        assert!(
            steps
                .iter()
                .any(|step| step.label == "Group copy queued for member"
                    && step.detail.contains("Carol")
                    && step.state == "current")
        );
        // Bengali labels exist for the same hops.
        input.bn = true;
        let steps = build_steps(&input);
        assert!(steps.iter().any(|step| step.label.contains("মিডিয়া")));
        assert!(steps.iter().any(|step| step.label.contains("গ্রুপ কপি")));
    }

    #[test]
    fn edit_delete_reaction_hops_name_what_moved() {
        let mut input = base();
        let hop = |scope, outcome, peer: &str, at| HopView {
            route: RouteKind::Direct,
            outcome,
            scope,
            peer_name: peer.to_string(),
            at_millis: at,
            latency_millis: None,
        };
        input.hops = vec![
            hop(HopScope::Edit, HopOutcome::Sent, "Bob", 1_010_000),
            hop(HopScope::Edit, HopOutcome::Failed, "Carol", 1_011_000),
            hop(HopScope::Delete, HopOutcome::Sent, "Bob", 1_012_000),
            hop(HopScope::Delete, HopOutcome::Failed, "Carol", 1_013_000),
            hop(HopScope::Reaction, HopOutcome::Queued, "Bob", 1_014_000),
            hop(HopScope::Reaction, HopOutcome::Expired, "Bob", 1_015_000),
        ];
        let steps = build_steps(&input);
        // The exact story this exists for: Bob got the edit
        // and the delete, Carol got neither.
        assert!(steps.iter().any(|step| {
            step.label == "Edit frame sent to peer" && step.detail.contains("Bob")
        }));
        assert!(steps.iter().any(|step| {
            step.label == "Delete frame could not reach peer"
                && step.detail.contains("Carol")
                && step.state == "failed"
        }));
        assert!(
            steps
                .iter()
                .any(|step| step.label == "Reaction queued for peer" && step.state == "current")
        );
        assert!(steps.iter().any(|step| {
            step.label == "Reaction for peer expired undelivered" && step.state == "failed"
        }));
        input.bn = true;
        let steps = build_steps(&input);
        assert!(steps.iter().any(|step| step.label.contains("এডিট ফ্রেম")));
        assert!(steps.iter().any(|step| step.label.contains("ডিলিট ফ্রেম")));
        assert!(steps.iter().any(|step| step.label.contains("রিঅ্যাকশন")));
    }
}
