//! Peer capability negotiation.
//!
//! Before this module the app sent feature frames (view-once,
//! disappearing-timer sync, group typing, stories, …) blind:
//! an older peer silently ignored kinds it did not know, so
//! the sender believed e.g. a view-once photo was protected
//! when the receiving build might render it as a plain photo.
//! Capability negotiation fixes that honestly:
//!
//! - Each side advertises its feature set in a
//!   [`CapabilityFrame`] over the ratchet custom-frame channel
//!   (authenticated sender, sealed like every custom frame).
//! - The receiver stores it in a [`PeerCapabilityBook`]
//!   (persisted by the app in the encrypted store).
//! - Before using a negotiated feature the sender asks
//!   [`PeerCapabilityBook::gate`]: `Supported`, `Unsupported`
//!   (known peer, feature absent — warn/block, never pretend),
//!   or `Unknown` (no advertisement yet — baseline behaviour,
//!   surfaced as unknown rather than assumed support).
//!
//! Capability ids are stable lowercase `snake_case` strings;
//! unknown ids from a newer peer are kept (forward-compatible)
//! but never treated as support for a different feature.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{MessagingError, Result, envelope::CustomFrame};

/// Custom-frame kind for a capability advertisement.
pub const CAPABILITIES_FRAME_KIND: &str = "capabilities";

/// Capability protocol version. Bump only for wire-shape
/// changes; new capability ids do not need a bump.
pub const CAPABILITY_PROTOCOL: u32 = 1;

/// Most capability ids one advertisement may carry.
pub const MAX_CAPABILITIES: usize = 1_000_000;
/// Longest capability id accepted.
pub const MAX_CAPABILITY_ID_LEN: usize = 4_096;
/// Most peers kept in the book (oldest evicted).
pub const MAX_CAPABILITY_PEERS: usize = 1_000_000;

/// Every peer-visible feature this build supports. Local-only
/// features (notification profiles, app lock) are deliberately
/// absent: a peer cannot act on them.
pub const LOCAL_CAPABILITIES: &[&str] = &[
    "view_once",
    "disappearing_timer_sync",
    "message_edit_delete",
    "reactions",
    "polls",
    "stories",
    "channels",
    "channel_history_sync",
    "channel_poll_reaction_pin_history",
    "channel_view_counts",
    "channel_viewport_views",
    "group_typing",
    "group_leave",
    "leave_dht_mailbox",
    "group_media",
    "media_caption",
    "media_album",
    "scheduled_media",
    "channel_media_dht_mailbox",
    "dht_mailbox",
    "media_dht_mailbox",
    "story_dht_mailbox",
    "sos_dht_mailbox",
    "group_media_dht_mailbox",
    "rich_typing",
    "seen_events",
    "live_location",
    "linked_devices",
    "call_forking",
    "call_busy_decline_hold",
    // slice6: add-video consent, group moderation orders,
    // stepped-away presence, 1:1<->group escalation.
    "call_media_change_consent",
    "group_call_moderation",
    "call_stepped_away",
    "call_escalation",
    "group_call_forking",
    "group_call_device_pinning",
    "answered_elsewhere_sync",
    "outgoing_call_history_sync",
    "incoming_call_history_sync",
    "call_history_delete_sync",
    "saved_search_sync",
    "draft_sync",
    "story_draft_sync",
    "story_media_draft_preview",
    "story_video_trim",
    "privacy_settings_sync",
    "chat_organization_sync",
    "notification_profile_sync",
    "read_state_sync",
    "unread_reminder_sync",
    "reaction_device_copy",
    "username",
    "frame_padding",
    "sealed_sender",
    "relay_forward",
    "relay_tree_seeded",
    "group_call",
    "screen_share",
    "mesh_vpn",
    "contact_requests",
    "first_contact_dht_deposit",
    "presence",
    "cover_traffic",
    "whiteboard",
    "whiteboard_text",
    "whiteboard_text_transform",
    "whiteboard_shapes",
    "whiteboard_shape_transform",
    "whiteboard_image",
    "whiteboard_z_order",
    "whiteboard_stroke_selection",
    "whiteboard_stroke_transform",
    "whiteboard_rotation",
    "whiteboard_image_crop",
    "whiteboard_freeform_crop",
    "whiteboard_crop_aspect",
    "signed_key_rotation",
    "key_rotation_gossip",
    "key_rotation_gossip_dht_mailbox",
    "sos_mesh",
    "sos_location_update",
    "sos_location_update_dht_mailbox",
    "sframe_media",
    "sframe_authorship",
    "direct_pq_media",
    "group_message_hybrid_auth",
    // DAG epoch-key binding: recipient can receive
    // secret+binding and derive the usable group key;
    // everyone else gets the usable key raw (legacy form).
    "dag_epoch_key",
    "transfer_control",
    // wire-gate: slice9 holder ops (AlreadyHave /
    // HolderAdvertise / Fetch / FetchFailed). Freeze
    // builds advertise transfer_control without these
    // ops, so that id alone cannot gate them.
    "transfer_holder_fetch",
    "channel_negotiation",
    // Public-channel signed DHT descriptor publish/fetch +
    // join-by-link, and subscriber comments (reply to an
    // admin post, can_comment-gated both sides).
    "channel_dht_descriptor",
    "channel_comments",
];

/// Whether `id` is a well-formed capability id.
#[must_use]
pub fn valid_capability_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_CAPABILITY_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// One side's capability advertisement.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityFrame {
    /// Capability protocol version ([`CAPABILITY_PROTOCOL`]).
    pub protocol: u32,
    /// Sender app version, for honest UI ("peer is on 1.2.1").
    pub app_version: String,
    /// Sorted, deduplicated capability ids.
    pub capabilities: Vec<String>,
    /// Sender clock, millis. Newer replaces older in the book;
    /// a replayed stale advertisement never downgrades a peer.
    pub sent_at_millis: i64,
}

impl CapabilityFrame {
    /// This build's advertisement.
    #[must_use]
    pub fn local(app_version: &str, sent_at_millis: i64) -> Self {
        // Coarse version only (major.minor): the exact build is
        // a fingerprint that helps target old-version exploits,
        // and no peer decision needs the patch level
        // (external-handoffs audit).
        let app_version = app_version.split('.').take(2).collect::<Vec<_>>().join(".");
        let app_version = &app_version;
        let mut capabilities: Vec<String> = LOCAL_CAPABILITIES
            .iter()
            .map(|id| (*id).to_string())
            .collect();
        capabilities.sort();
        capabilities.dedup();
        Self {
            protocol: CAPABILITY_PROTOCOL,
            app_version: app_version.clone(),
            capabilities,
            sent_at_millis,
        }
    }

    /// Validate shape: bounded count, well-formed ids, sane
    /// version string. Unknown ids are allowed (newer peer).
    ///
    /// # Errors
    ///
    /// Returns an error for any malformed field.
    pub fn validate(&self) -> Result<()> {
        if self.protocol == 0 || self.protocol > CAPABILITY_PROTOCOL + 16 {
            return Err(MessagingError::Invalid(format!(
                "capability protocol {} out of range",
                self.protocol
            )));
        }
        if self.app_version.is_empty() || self.app_version.len() > 4_096 {
            return Err(MessagingError::Invalid(
                "capability app_version malformed".into(),
            ));
        }
        if self.capabilities.len() > MAX_CAPABILITIES {
            return Err(MessagingError::Invalid(format!(
                "too many capabilities: {}",
                self.capabilities.len()
            )));
        }
        for id in &self.capabilities {
            if !valid_capability_id(id) {
                return Err(MessagingError::Invalid(format!(
                    "malformed capability id: {id:?}"
                )));
            }
        }
        Ok(())
    }

    /// Whether this advertisement claims `feature`.
    #[must_use]
    pub fn supports(&self, feature: &str) -> bool {
        self.capabilities.iter().any(|id| id == feature)
    }

    /// Encode as a ratchet custom frame.
    ///
    /// # Errors
    ///
    /// Returns an error when validation or serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        self.validate()?;
        Ok(CustomFrame {
            kind: CAPABILITIES_FRAME_KIND.to_string(),
            payload_json: serde_json::to_string(self)
                .map_err(|e| MessagingError::Invalid(e.to_string()))?,
        })
    }

    /// Decode a custom frame; `Ok(None)` for other kinds.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed capability payload.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        if frame.kind != CAPABILITIES_FRAME_KIND {
            return Ok(None);
        }
        let parsed: Self = serde_json::from_str(&frame.payload_json)
            .map_err(|e| MessagingError::Invalid(e.to_string()))?;
        parsed.validate()?;
        Ok(Some(parsed))
    }
}

/// Negotiation verdict for one feature with one peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityGate {
    /// Peer advertised the feature: safe to use it.
    Supported,
    /// Peer advertised a set without the feature: using it
    /// would silently degrade — warn or block.
    Unsupported,
    /// No advertisement from this peer yet: support is
    /// unknown, never assume it.
    Unknown,
}

/// Stored advertisements, keyed by peer id.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerCapabilityBook {
    peers: BTreeMap<String, CapabilityFrame>,
}

impl PeerCapabilityBook {
    /// Record a peer's advertisement. A stale replay (older
    /// `sent_at_millis`) never replaces a newer record, so an
    /// attacker/buggy relay cannot downgrade a peer's known
    /// features. Returns whether the book changed.
    pub fn record(&mut self, peer_id: &str, frame: CapabilityFrame) -> bool {
        if let Some(existing) = self.peers.get(peer_id)
            && existing.sent_at_millis >= frame.sent_at_millis
        {
            return false;
        }
        self.peers.insert(peer_id.to_string(), frame);
        while self.peers.len() > MAX_CAPABILITY_PEERS {
            let oldest = self
                .peers
                .iter()
                .min_by_key(|(_, frame)| frame.sent_at_millis)
                .map(|(peer, _)| peer.clone());
            match oldest {
                Some(peer) => {
                    self.peers.remove(&peer);
                }
                None => break,
            }
        }
        true
    }

    /// The peer's stored advertisement, if any.
    #[must_use]
    pub fn get(&self, peer_id: &str) -> Option<&CapabilityFrame> {
        self.peers.get(peer_id)
    }

    /// Negotiation verdict for `feature` with `peer_id`.
    #[must_use]
    pub fn gate(&self, peer_id: &str, feature: &str) -> CapabilityGate {
        match self.peers.get(peer_id) {
            None => CapabilityGate::Unknown,
            Some(frame) if frame.supports(feature) => CapabilityGate::Supported,
            Some(_) => CapabilityGate::Unsupported,
        }
    }

    /// Features both sides support with this peer (empty when
    /// unknown). Sorted.
    #[must_use]
    pub fn negotiated(&self, peer_id: &str) -> Vec<&'static str> {
        let Some(frame) = self.peers.get(peer_id) else {
            return Vec::new();
        };
        let mut common: Vec<&'static str> = LOCAL_CAPABILITIES
            .iter()
            .copied()
            .filter(|feature| frame.supports(feature))
            .collect();
        common.sort_unstable();
        common
    }

    /// Local features this peer is known to lack (empty when
    /// unknown — unknown is not "lacks everything").
    #[must_use]
    pub fn missing(&self, peer_id: &str) -> Vec<&'static str> {
        let Some(frame) = self.peers.get(peer_id) else {
            return Vec::new();
        };
        let mut missing: Vec<&'static str> = LOCAL_CAPABILITIES
            .iter()
            .copied()
            .filter(|feature| !frame.supports(feature))
            .collect();
        missing.sort_unstable();
        missing
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(caps: &[&str], at: i64) -> CapabilityFrame {
        CapabilityFrame {
            protocol: CAPABILITY_PROTOCOL,
            app_version: "2.0.0".into(),
            capabilities: caps.iter().map(|c| (*c).to_string()).collect(),
            sent_at_millis: at,
        }
    }

    #[test]
    fn local_advertisement_coarsens_app_version() {
        // Exact patch version is a fingerprint; peers only get
        // major.minor (external-handoffs audit).
        assert_eq!(CapabilityFrame::local("2.0.7", 1).app_version, "2.0");
        assert_eq!(CapabilityFrame::local("2", 1).app_version, "2");
    }

    #[test]
    fn local_advertisement_round_trips_and_gates() {
        let local = CapabilityFrame::local("2.0.0", 100);
        let custom = local.to_custom_frame().unwrap();
        let parsed = CapabilityFrame::from_custom_frame(&custom)
            .unwrap()
            .unwrap();
        assert_eq!(parsed, local);
        let mut book = PeerCapabilityBook::default();
        assert_eq!(book.gate("peer", "view_once"), CapabilityGate::Unknown);
        assert!(book.record("peer", parsed));
        assert_eq!(book.gate("peer", "view_once"), CapabilityGate::Supported);
        assert_eq!(
            book.gate("peer", "hologram_call"),
            CapabilityGate::Unsupported
        );
        assert_eq!(book.missing("peer"), Vec::<&str>::new());
        assert_eq!(book.negotiated("peer").len(), LOCAL_CAPABILITIES.len());
    }

    #[test]
    fn old_peer_missing_feature_is_unsupported_not_unknown() {
        let mut book = PeerCapabilityBook::default();
        book.record("old", frame(&["reactions"], 10));
        assert_eq!(book.gate("old", "view_once"), CapabilityGate::Unsupported);
        assert!(book.missing("old").contains(&"view_once"));
        assert_eq!(book.negotiated("old"), vec!["reactions"]);
        // Unknown peer: missing stays empty, gate stays Unknown.
        assert_eq!(book.missing("nobody"), Vec::<&str>::new());
        assert_eq!(book.gate("nobody", "view_once"), CapabilityGate::Unknown);
    }

    #[test]
    fn stale_replay_never_downgrades() {
        let mut book = PeerCapabilityBook::default();
        assert!(book.record("p", frame(&["view_once", "stories"], 200)));
        assert!(!book.record("p", frame(&[], 100)));
        assert_eq!(book.gate("p", "view_once"), CapabilityGate::Supported);
        assert!(book.record("p", frame(&["view_once"], 300)));
        assert_eq!(book.gate("p", "stories"), CapabilityGate::Unsupported);
    }

    #[test]
    fn malformed_advertisements_rejected() {
        assert!(frame(&["View Once"], 1).validate().is_err());
        assert!(frame(&[""], 1).validate().is_err());
        let many: Vec<String> = vec!["cap_x".to_string(); MAX_CAPABILITIES + 1];
        let mut big = frame(&[], 1);
        big.capabilities = many;
        assert!(big.validate().is_err());
        let other = CustomFrame {
            kind: "typing".into(),
            payload_json: "{}".into(),
        };
        assert!(
            CapabilityFrame::from_custom_frame(&other)
                .unwrap()
                .is_none()
        );
        // Unknown future ids are kept, not rejected.
        assert!(frame(&["hologram_call"], 1).validate().is_ok());
    }
}
