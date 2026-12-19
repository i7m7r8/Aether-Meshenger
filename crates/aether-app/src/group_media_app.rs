//! Group media live fan-out support (online-only).
//!
//! Live path (in `send_media_source_to`): header + chunks are
//! ratchet-sealed per member device, exactly like 1:1 media,
//! with the group conversation id in the sealed header. A
//! member who cannot be reached live gets nothing deposited
//! anywhere — no DHT mailbox, no peer custody; the copy
//! retries inside the short online window, then fails.

use uuid::Uuid;

use crate::{AppState, conversation_record, is_blocked, linked_devices_app};

/// Every member a group-media copy must reach: all other
/// members, no size limit, blocked excluded, duplicates
/// collapsed. Falls back to the stored conversation record
/// when the live group session is gone (restored backup).
pub(crate) fn recipients(state: &AppState, conversation_id: Uuid) -> Vec<String> {
    let candidates = state
        .session
        .group_members(conversation_id)
        .ok()
        .or_else(|| conversation_record(state, conversation_id).map(|record| record.members))
        .unwrap_or_default();
    let mut out: Vec<String> = Vec::new();
    for member in candidates {
        if member != state.local_peer_id && !is_blocked(state, &member) && !out.contains(&member) {
            out.push(member);
        }
    }
    out
}

/// Every *device* a group-media copy must reach: each other
/// member expanded to the devices in its signed list
/// (primary + linked, like the reaction/envelope fan-out),
/// plus a self-sync copy to each of our own other devices so
/// the media shows there too. No size limit; this device and
/// blocked identities/devices are excluded; duplicates
/// collapse; member order is preserved.
///
/// View-once media stays primary-only per member and gets no
/// own-device copy: fanning the bytes out to every linked
/// device would give one identity a fresh view per device,
/// which is exactly what view-once promises not to do. A
/// member whose primary is offline therefore does not get a
/// view-once copy on a linked device (same as 1:1 today).
pub(crate) fn device_recipients(
    state: &AppState,
    conversation_id: Uuid,
    view_once: bool,
) -> Vec<String> {
    let members = recipients(state, conversation_id);
    if view_once {
        return members;
    }
    let member_devices: Vec<Vec<String>> = members
        .iter()
        .map(|member| linked_devices_app::peer_device_ids(state, member))
        .collect();
    let own_devices = linked_devices_app::own_other_device_ids(state);
    expand_device_recipients(&member_devices, &own_devices, &state.local_peer_id, |id| {
        is_blocked(state, id)
    })
}

/// Pure expansion behind [`device_recipients`]: flatten each
/// member's device list, append own devices, drop this
/// device and blocked ids, collapse duplicates, keep order.
pub(crate) fn expand_device_recipients(
    member_devices: &[Vec<String>],
    own_devices: &[String],
    local_peer_id: &str,
    blocked: impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let push = |out: &mut Vec<String>, device_id: &str| {
        if device_id != local_peer_id
            && !blocked(device_id)
            && !out.iter().any(|id| id == device_id)
        {
            out.push(device_id.to_string());
        }
    };
    for devices in member_devices {
        for device_id in devices {
            push(&mut out, device_id);
        }
    }
    for device_id in own_devices {
        push(&mut out, device_id);
    }
    out
}
