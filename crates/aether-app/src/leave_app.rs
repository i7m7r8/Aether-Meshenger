//! Leave group / channel wiring (core: `roles::can_leave`,
//! `group_leave` frame, `channels_v2` leave).
//!
//! Owner guard: the owner cannot leave while members remain
//! — transfer ownership first, so a group/channel is never
//! stranded ownerless. A sole-member owner may leave; it
//! dissolves. The UI shows the note, but enforcement is
//! here and in the core, never button visibility.
//!
//! On leave the leaver notifies, over each recipient's 1:1
//! ratchet: every remaining member (group) or every admin
//! (channel — subscribers do not need a leave frame; the
//! roster reaches them on the next key distribution), plus
//! their own linked devices so every device leaves. Exactly
//! one remaining member — the deterministic rotator (owner,
//! else smallest admin) — rotates the group key; other
//! receivers only drop the leaver from their roster, so two
//! rotations never fork the epoch. Locally the session key
//! is forgotten and the channel state dropped; chat history
//! stays on this device.
//!
//! Every recipient copy is also queued as a public-DHT
//! mailbox deposit (keeper-seeded until ack or the bounded
//! deposit expiry), so a member/admin who is offline at
//! leave time drops the leaver — and the deterministic
//! rotator rotates the key — on their next online, even if
//! the leaver went offline first. Fetch runs the exact
//! live gates below; only an applied (or already-gone)
//! leave earns the tombstone ack.
//!
//! Honest limits: the deposit needs DHT on and an
//! established session to seal under (the pending entry
//! waits for both until expiry); until the rotator is
//! online the leaver is excluded from fan-out but still
//! holds the old key. Rejoining needs a fresh
//! invite/approval, exactly like a new member.

use std::sync::Arc;

use aether_messaging::channels_v2::ChannelFrame;
use aether_messaging::envelope::{CustomFrame, Envelope};
use aether_messaging::group_leave::GroupLeaveFrame;
use aether_messaging::roles;
use aether_store::records::MessageRecord;
use slint::{ComponentHandle, SharedString};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    AppState, AppWindow, app_weak, capabilities_app, channel_app, clear_error, dht_mailbox_app,
    display_name_for, is_bn, linked_devices_app, now_millis, refresh_chats, refresh_groups,
    remove_group_member, run_in_background, send_envelope_to_peer, show_error, tr,
};

/// Outcome of a local leave attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaveOutcome {
    /// Left; `channel` picks the status wording.
    Left {
        /// True for a broadcast channel, false for a group.
        channel: bool,
    },
    /// Owner with members remaining: transfer first.
    OwnerBlocked {
        /// True for a broadcast channel, false for a group.
        channel: bool,
    },
    /// Not a member (or unknown group): nothing changed.
    NotMember,
}

fn system_message(state: &AppState, conversation_id: Uuid, body: String) {
    let record = MessageRecord {
        id: Uuid::now_v7().to_string(),
        conversation_id: conversation_id.to_string(),
        sender_id: state.local_peer_id.clone(),
        kind: "system".to_string(),
        body,
        reply_to: None,
        media_id: None,
        sent_millis: now_millis(),
        status: "sent".to_string(),
        edited_millis: None,
        forwarded_from: None,
        expires_at_millis: None,
    };
    if let Err(e) = state.store.put_message(&record) {
        warn!("could not store leave system message: {e}");
    }
}

fn notify(state: &AppState, conversation_id: Uuid, custom: &CustomFrame, recipients: &[String]) {
    let envelope =
        Envelope::for_custom(state.local_peer_id.clone(), conversation_id, custom.clone());
    for recipient in recipients {
        if recipient != &state.local_peer_id {
            send_envelope_to_peer(state, recipient, &envelope);
            // Offline copy: durably queue a DHT mailbox
            // deposit (keeper-seeded until ack/expiry) so
            // the leave lands on their next online even if
            // this device goes offline first. A peer known
            // to lack the mailbox kind gets live only;
            // `Unknown` still deposits (old builds never
            // fetch the kind, the deposit just expires).
            if capabilities_app::gate(state, recipient, "leave_dht_mailbox")
                != aether_messaging::capabilities::CapabilityGate::Unsupported
            {
                dht_mailbox_app::queue_leave_deposit(state, custom, recipient);
            }
        }
    }
}

/// Drop the local user from the group record + conversation
/// roster (history stays), forget the session key.
fn drop_local_membership(state: &AppState, id: Uuid) {
    if let Ok(Some(mut record)) = state.store.get_group_record(&id.to_string()) {
        record.members.retain(|m| m != &state.local_peer_id);
        record.admins.retain(|m| m != &state.local_peer_id);
        if record.members.is_empty() {
            record.owner_id = None;
        }
        if let Err(e) = state.store.put_group_record(&record) {
            warn!("could not save group record after leave: {e}");
        }
    }
    if let Ok(Some(mut conversation)) = state.store.get_conversation(&id.to_string()) {
        conversation.members.retain(|m| m != &state.local_peer_id);
        if let Err(e) = state.store.put_conversation(&conversation) {
            warn!("could not save conversation after leave: {e}");
        }
    }
    let _ = state.session.forget_group(id);
    if let Ok(mut current) = state.current_conversation.lock()
        && *current == Some(id)
    {
        *current = None;
    }
}

/// Leave a group or channel. Dials recipients, so callers
/// run this off the UI thread.
pub fn leave_group_or_channel(state: &AppState, id: Uuid) -> LeaveOutcome {
    let me = state.local_peer_id.clone();
    let Some(record) = state.store.get_group_record(&id.to_string()).ok().flatten() else {
        return LeaveOutcome::NotMember;
    };
    let own_devices = linked_devices_app::own_other_device_ids(state);
    if record.is_channel {
        let Some(channel) = channel_app::state_for(&state.store, &id.to_string()) else {
            return LeaveOutcome::NotMember;
        };
        if !channel.subscribers.contains(&me) {
            return LeaveOutcome::NotMember;
        }
        if !channel.can_leave(&me) {
            return LeaveOutcome::OwnerBlocked { channel: true };
        }
        let mut recipients: Vec<String> = channel.admins.iter().cloned().collect();
        recipients.extend(own_devices);
        if let Ok(custom) = ChannelFrame::leave(id.to_string(), me.clone()).to_custom_frame() {
            notify(state, id, &custom, &recipients);
        }
        // slice3: DAG leave commit before the key is forgotten.
        crate::group_dag_app::on_left_group(state, id);
        channel_app::remove_state(&state.store, &id.to_string());
        drop_local_membership(state, id);
        system_message(
            state,
            id,
            tr(state, "You left the channel.", "আপনি চ্যানেল ছেড়েছেন।").to_string(),
        );
        info!("left channel {id}");
        LeaveOutcome::Left { channel: true }
    } else {
        if !roles::is_member(&record, &me) {
            return LeaveOutcome::NotMember;
        }
        if !roles::can_leave(&record, &me) {
            return LeaveOutcome::OwnerBlocked { channel: false };
        }
        let mut recipients = record.members.clone();
        recipients.extend(own_devices);
        let frame = GroupLeaveFrame::new(id, me.clone(), now_millis());
        if let Ok(custom) = frame.to_custom_frame() {
            notify(state, id, &custom, &recipients);
        }
        // slice3: DAG leave commit before the key is forgotten.
        crate::group_dag_app::on_left_group(state, id);
        drop_local_membership(state, id);
        system_message(
            state,
            id,
            tr(state, "You left the group.", "আপনি গ্রুপ ছেড়েছেন।").to_string(),
        );
        info!("left group {id}");
        LeaveOutcome::Left { channel: false }
    }
}

/// Apply a peer's group-leave frame. Returns true when the
/// frame was a leave frame (handled or honestly ignored).
/// The envelope sender is authenticated; the payload must
/// name the same peer, the peer must be a current member,
/// and an owner with members remaining cannot strand the
/// group — that frame is ignored. Our own linked device
/// leaving means this device leaves too (without
/// re-notifying: the primary already told everyone).
pub fn handle_frame(state: &Arc<AppState>, peer: &str, custom: &CustomFrame) -> bool {
    // Own linked device leaving a channel: leave here too.
    // (A peer's channel leave is the channel handler's job.)
    if custom.kind == aether_messaging::channels_v2::CHANNEL_LEAVE_KIND {
        if !linked_devices_app::own_other_device_ids(state)
            .iter()
            .any(|device| device == peer)
        {
            return false;
        }
        if let Ok(Some(frame)) = ChannelFrame::from_custom_frame(custom)
            && let Ok(id) = Uuid::parse_str(&frame.channel_id)
        {
            channel_app::remove_state(&state.store, &id.to_string());
            drop_local_membership(state, id);
            system_message(
                state,
                id,
                tr(state, "You left the channel.", "আপনি চ্যানেল ছেড়েছেন।").to_string(),
            );
        }
        return true;
    }
    let Ok(Some(frame)) = GroupLeaveFrame::from_custom_frame(custom) else {
        return custom.kind == aether_messaging::group_leave::GROUP_LEAVE_KIND;
    };
    if frame.peer_id != peer {
        warn!("group leave frame from {peer} names another peer; ignored");
        return true;
    }
    let Some(id) = frame.group_uuid() else {
        return true;
    };
    if linked_devices_app::own_other_device_ids(state)
        .iter()
        .any(|device| device == peer)
    {
        // Sibling device left for the whole identity. The
        // frame names the sibling; membership here is under
        // our own id.
        drop_local_membership(state, id);
        channel_app::remove_state(&state.store, &id.to_string());
        system_message(
            state,
            id,
            tr(state, "You left the group.", "আপনি গ্রুপ ছেড়েছেন।").to_string(),
        );
        return true;
    }
    let Some(mut record) = state.store.get_group_record(&id.to_string()).ok().flatten() else {
        return true;
    };
    if record.is_channel || !roles::can_leave(&record, peer) {
        warn!("group leave from {peer} refused: not a member, channel, or owner guard");
        return true;
    }
    let rotator = roles::leave_rotator(&record, peer);
    if roles::apply_leave(&mut record, peer).is_err() {
        return true;
    }
    if let Err(e) = state.store.put_group_record(&record) {
        warn!("could not save group record after peer leave: {e}");
    }
    if let Ok(Some(mut conversation)) = state.store.get_conversation(&id.to_string()) {
        conversation.members.retain(|m| m != peer);
        let _ = state.store.put_conversation(&conversation);
    }
    let name = display_name_for(state, peer);
    system_message(
        state,
        id,
        if is_bn(state) {
            format!("{name} গ্রুপ ছেড়েছেন।")
        } else {
            format!("{name} left the group.")
        },
    );
    info!("{peer} left group {id}");
    // Exactly one member rotates; everyone else only drops
    // the leaver from the session roster (fan-out excludes
    // them immediately, epoch stays single-sourced).
    if rotator.as_deref() == Some(state.local_peer_id.as_str()) {
        let state_for_work = state.clone();
        let peer_owned = peer.to_string();
        std::thread::spawn(move || {
            let _ = remove_group_member(&state_for_work, id, &peer_owned);
        });
    } else {
        let _ = state.session.forget_group_member(id, peer);
    }
    true
}

/// What handling one fetched leave deposit did, for DHT
/// mailbox ack honesty: only [`Self::Applied`] and
/// [`Self::AlreadyGone`] earn the tombstone ack. A refused
/// deposit stays unacked and retries on later polls until
/// deposit expiry — the group may be joined, or ownership
/// transferred, in the meantime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeaveIngest {
    /// Leave applied through the live gates.
    Applied,
    /// Leaver already gone (live copy landed first):
    /// idempotent, ack frees the slot.
    AlreadyGone,
    /// Forged/stale/unknown/owner-guard: no ack, retry
    /// until deposit expiry.
    Refused,
    /// Transient (no UI handle yet): retry next poll.
    Retry,
}

/// Apply a leave frame fetched from the DHT mailbox.
/// Same gates as the live path ([`handle_frame`] for
/// groups and own devices; the channel handler via
/// `handle_custom_frame` for a peer's channel leave, so
/// rotation/refresh stay single-sourced), plus a
/// freshness bound: a stale or future-dated frame is
/// refused, never applied.
pub(crate) fn handle_deposit_frame(
    state: &Arc<AppState>,
    peer: &str,
    custom: &CustomFrame,
) -> LeaveIngest {
    let Some(created) = aether_messaging::group_leave::leave_frame_created_millis(custom) else {
        return LeaveIngest::Refused;
    };
    if aether_messaging::group_leave::leave_deposit_expires_millis(created, now_millis()).is_none()
    {
        warn!("dht mailbox leave from {peer} is stale or future-dated; refused");
        return LeaveIngest::Refused;
    }
    let own_device = linked_devices_app::own_other_device_ids(state)
        .iter()
        .any(|device| device == peer);
    if custom.kind == aether_messaging::channels_v2::CHANNEL_LEAVE_KIND {
        let Ok(Some(frame)) = ChannelFrame::from_custom_frame(custom) else {
            return LeaveIngest::Refused;
        };
        if frame.peer_id != peer {
            warn!("channel leave deposit from {peer} names another peer; refused");
            return LeaveIngest::Refused;
        }
        let Ok(id) = Uuid::parse_str(&frame.channel_id) else {
            return LeaveIngest::Refused;
        };
        if own_device {
            let existed = channel_app::state_for(&state.store, &id.to_string()).is_some()
                || state
                    .store
                    .get_group_record(&id.to_string())
                    .ok()
                    .flatten()
                    .is_some_and(|record| roles::is_member(&record, &state.local_peer_id));
            if !existed {
                return LeaveIngest::AlreadyGone;
            }
            handle_frame(state, peer, custom);
            return LeaveIngest::Applied;
        }
        let Some(channel) = channel_app::state_for(&state.store, &id.to_string()) else {
            // Unknown channel: retry until expiry (we may
            // join it meanwhile), unless we hold the record
            // and the leaver is already out of it.
            return match state.store.get_group_record(&id.to_string()).ok().flatten() {
                Some(record) if record.is_channel && !roles::is_member(&record, peer) => {
                    LeaveIngest::AlreadyGone
                }
                _ => LeaveIngest::Refused,
            };
        };
        if !channel.subscribers.contains(peer) {
            return LeaveIngest::AlreadyGone;
        }
        if !channel.can_leave(peer) {
            warn!("channel leave deposit from {peer} refused: owner guard");
            return LeaveIngest::Refused;
        }
        let Some(weak) = app_weak() else {
            return LeaveIngest::Retry;
        };
        crate::handle_custom_frame(state, &weak, peer, custom);
        return LeaveIngest::Applied;
    }
    let Ok(Some(frame)) = GroupLeaveFrame::from_custom_frame(custom) else {
        return LeaveIngest::Refused;
    };
    if frame.peer_id != peer {
        warn!("group leave deposit from {peer} names another peer; refused");
        return LeaveIngest::Refused;
    }
    let Some(id) = frame.group_uuid() else {
        return LeaveIngest::Refused;
    };
    if own_device {
        let existed = state
            .store
            .get_group_record(&id.to_string())
            .ok()
            .flatten()
            .is_some_and(|record| roles::is_member(&record, &state.local_peer_id));
        if !existed {
            return LeaveIngest::AlreadyGone;
        }
        handle_frame(state, peer, custom);
        return LeaveIngest::Applied;
    }
    let Some(record) = state.store.get_group_record(&id.to_string()).ok().flatten() else {
        return LeaveIngest::Refused;
    };
    if record.is_channel {
        return LeaveIngest::Refused;
    }
    if !roles::is_member(&record, peer) {
        return LeaveIngest::AlreadyGone;
    }
    if !roles::can_leave(&record, peer) {
        warn!("group leave deposit from {peer} refused: owner guard");
        return LeaveIngest::Refused;
    }
    handle_frame(state, peer, custom);
    LeaveIngest::Applied
}

/// Wire the Leave button (Groups page editing card). The
/// button itself is two-tap armed in Slint; this runs the
/// leave on a worker thread and reports honestly.
pub fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_leave_group(move |group_id| {
        let Ok(id) = Uuid::parse_str(group_id.as_str()) else {
            show_error(&weak, "invalid group id");
            return;
        };
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        let state_for_work = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || leave_group_or_channel(&state_for_work, id),
            move |app, outcome| {
                let (en, bn) = match outcome {
                    LeaveOutcome::Left { channel: true } => {
                        ("You left the channel.", "আপনি চ্যানেল ছেড়েছেন।")
                    }
                    LeaveOutcome::Left { channel: false } => {
                        ("You left the group.", "আপনি গ্রুপ ছেড়েছেন।")
                    }
                    LeaveOutcome::OwnerBlocked { channel: true } => (
                        "You own this channel. Transfer ownership before leaving.",
                        "আপনি এই চ্যানেলের মালিক। ছাড়ার আগে মালিকানা হস্তান্তর করুন।",
                    ),
                    LeaveOutcome::OwnerBlocked { channel: false } => (
                        "You own this group. Transfer ownership before leaving.",
                        "আপনি এই গ্রুপের মালিক। ছাড়ার আগে মালিকানা হস্তান্তর করুন।",
                    ),
                    LeaveOutcome::NotMember => (
                        "You are not a member of this group or channel.",
                        "আপনি এই গ্রুপ বা চ্যানেলের সদস্য নন।",
                    ),
                };
                if matches!(outcome, LeaveOutcome::Left { .. }) {
                    clear_error(&weak_for_done);
                    app.set_group_editing_id(SharedString::default());
                    app.set_leave_armed_id(SharedString::default());
                }
                app.set_status_text(SharedString::from(tr(&state_for_done, en, bn)));
                refresh_chats(app, &state_for_done);
                refresh_groups(app, &state_for_done);
            },
        );
    });
}
