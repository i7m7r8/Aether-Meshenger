//! Peer capability negotiation wiring.
//!
//! Advertisements ride the ratchet custom-frame channel
//! (`capabilities` kind, see `aether_messaging::capabilities`)
//! and are stored in the encrypted store (`app_state` key
//! `peer_capabilities`) — never a plaintext side file.
//!
//! When we learn a peer's set we reply with ours once per
//! learned update, so both sides converge after contact
//! accept without a request/response ping-pong: a reply is
//! only sent when the peer's record actually changed, and
//! stale replays change nothing, so the exchange terminates.
//!
//! Feature senders gate on [`gate`]: `Unsupported` must warn
//! or block (an old peer would silently ignore the frame and
//! the sender would believe a protection exists that does
//! not), `Unknown` is baseline behaviour surfaced honestly.

use std::sync::Arc;

use aether_messaging::capabilities::{
    CAPABILITIES_FRAME_KIND, CapabilityFrame, CapabilityGate, PeerCapabilityBook,
};
use aether_messaging::envelope::CustomFrame;
use tracing::warn;
use uuid::Uuid;

use crate::{AppState, NodeRequest, now_millis};

/// Encrypted-store key for the peer capability book.
const BOOK_KEY: &str = "peer_capabilities";

fn load_book(state: &AppState) -> PeerCapabilityBook {
    match state.store.get_app_state::<PeerCapabilityBook>(BOOK_KEY) {
        Ok(Some(book)) => book,
        Ok(None) => PeerCapabilityBook::default(),
        Err(e) => {
            warn!("could not load peer capabilities: {e}");
            PeerCapabilityBook::default()
        }
    }
}

/// Negotiation verdict for `feature` with `peer`.
pub(crate) fn gate(state: &AppState, peer: &str, feature: &str) -> CapabilityGate {
    load_book(state).gate(peer, feature)
}

/// Peer's advertised app version, if known (honest UI:
/// "peer is on an older version" instead of a guess).
/// Advertisements are recorded under the sending device
/// and its canonical identity, so try both. The string is
/// peer-controlled: only a short version-shaped value is
/// ever handed to the UI, anything else reads as unknown.
pub(crate) fn peer_app_version(state: &AppState, peer: &str) -> Option<String> {
    let book = load_book(state);
    let frame = book
        .get(peer)
        .or_else(|| book.get(&state.session.canonical_identity(peer)))?;
    displayable_version(&frame.app_version)
}

/// A peer-advertised version safe to show: bounded length,
/// version characters only, at least one digit. A hostile
/// or buggy peer cannot put arbitrary text in our UI by
/// advertising it as its "version".
fn displayable_version(raw: &str) -> Option<String> {
    let raw = raw.trim();
    (!raw.is_empty()
        && raw.len() <= 32
        && raw.bytes().any(|b| b.is_ascii_digit())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_')))
    .then(|| raw.to_string())
}

/// Send this build's advertisement to a peer in a
/// conversation. Best-effort: no known address, no send.
pub(crate) fn send_advertisement(state: &Arc<AppState>, conversation_id: Uuid, peer: &str) {
    let frame = CapabilityFrame::local(
        env!("CARGO_PKG_VERSION"),
        i64::try_from(now_millis()).unwrap_or(i64::MAX),
    );
    let Ok(custom) = frame.to_custom_frame() else {
        return;
    };
    // Every known device of the identity learns our set;
    // feature gates are decided per identity in the UI.
    for device in crate::linked_devices_app::peer_device_ids(state, peer) {
        if let Some(addr) = state.peer_addr(&device) {
            let _ = state.node_tx.try_send(NodeRequest::SendCustom {
                addr,
                conversation_id,
                frame: custom.clone(),
            });
        }
    }
}

/// The direct conversation with `peer`, if one exists.
fn direct_conversation_for(state: &AppState, peer: &str) -> Option<Uuid> {
    state
        .store
        .list_conversations()
        .ok()?
        .into_iter()
        .find_map(|c| {
            (c.kind == "direct" && c.members.iter().any(|m| m == peer))
                .then(|| Uuid::parse_str(&c.id).ok())
                .flatten()
        })
}

/// Handle an incoming custom frame; `true` when it was a
/// capability advertisement (valid or malformed — either way
/// it must not fall through to other handlers).
pub(crate) fn handle_frame(state: &Arc<AppState>, peer: &str, custom: &CustomFrame) -> bool {
    if custom.kind != CAPABILITIES_FRAME_KIND {
        return false;
    }
    match CapabilityFrame::from_custom_frame(custom) {
        Ok(Some(frame)) => {
            let mut book = load_book(state);
            // Record under the device and its identity: an
            // advertisement from the peer's tablet must
            // answer the identity-level gate the UI asks.
            let canonical = state.session.canonical_identity(peer);
            let learned = book.record(peer, frame.clone());
            let learned = book.record(&canonical, frame) || learned;
            if learned {
                if let Err(e) = state.store.put_app_state(BOOK_KEY, &book) {
                    warn!("could not persist peer capabilities: {e}");
                }
                // Converge: reply with our set once per learned
                // update. Stale replays record nothing, so this
                // cannot ping-pong.
                if let Some(conversation_id) = direct_conversation_for(state, peer) {
                    send_advertisement(state, conversation_id, peer);
                }
            }
        }
        Ok(None) => {}
        Err(e) => warn!("bad capability frame from {peer}: {e}"),
    }
    true
}

#[cfg(test)]
mod tests {
    use super::displayable_version;
    use aether_messaging::capabilities::LOCAL_CAPABILITIES;

    #[test]
    fn peer_version_shown_only_when_version_shaped() {
        assert_eq!(displayable_version("1.2").as_deref(), Some("1.2"));
        assert_eq!(
            displayable_version(" 2.0.7-beta+3 ").as_deref(),
            Some("2.0.7-beta+3")
        );
        // Peer-controlled text must not reach the UI raw.
        assert_eq!(displayable_version(""), None);
        assert_eq!(displayable_version("tap here to update"), None);
        assert_eq!(displayable_version("vX.Y"), None);
        assert_eq!(displayable_version(&"1".repeat(33)), None);
        assert_eq!(displayable_version("1.2\nspoofed"), None);
    }

    #[test]
    fn local_set_covers_gated_features() {
        // Features other slices gate on must be advertised,
        // or every peer would look Unsupported to us.
        for feature in [
            "view_once",
            "disappearing_timer_sync",
            "group_typing",
            "dag_epoch_key",
            "transfer_holder_fetch", // wire-gate
        ] {
            assert!(LOCAL_CAPABILITIES.contains(&feature), "{feature}");
        }
    }
}
