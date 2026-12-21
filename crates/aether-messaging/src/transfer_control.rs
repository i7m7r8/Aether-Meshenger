//! Transfer control, data-channel negotiation and plugin
//! capability model — mechanisms studied clean-room from Jami's
//! daemon (file-transfer offer/accept/cancel, multiplexed
//! channel request/accept, plugin handlers) and reimplemented
//! in pure Rust with Aether's stricter rules:
//!
//! - File transfer gains an explicit control protocol over the
//!   ratchet custom-frame channel: offer (name, size, chunk
//!   count, BLAKE3), accept/resume carrying *compressed missing
//!   ranges* instead of a full bitmap, decline, pause, cancel,
//!   complete, failed. A deterministic state machine makes
//!   duplicate frames idempotent and terminal states final, so
//!   a late cancel can never resurrect a finished transfer.
//! - Data channels are negotiated by name + version range with
//!   a deterministic highest-common-version pick; unknown or
//!   malformed names are refused, never guessed.
//! - Plugins are *capability-scoped by construction*: a signed
//!   manifest must declare every capability it wants, grants
//!   are default-deny and per-conversation where relevant, and
//!   there is deliberately no network/filesystem/key capability
//!   to grant. This module is the policy core; the sandboxed
//!   runtime (WASM) binds to it and cannot widen it.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::envelope::CustomFrame;
use crate::transfer::{ResumeState, total_chunks_for};
use crate::{MessagingError, Result};

/// Custom-frame kind for transfer-control frames.
pub const TRANSFER_CONTROL_FRAME_KIND: &str = "transfer_control";
/// Custom-frame kind for data-channel negotiation frames.
pub const CHANNEL_NEGOTIATION_FRAME_KIND: &str = "channel_negotiation";
/// Transfer-control protocol version.
pub const TRANSFER_CONTROL_PROTOCOL: u32 = 1;
/// Most missing ranges one accept/resume frame may carry.
/// Ranges compress a bitmap, so this bounds frame size while
/// covering pathological fragmentation; a receiver needing
/// more sends a follow-up resume frame.
pub const MAX_MISSING_RANGES: usize = 4096;
/// Longest file name an offer may carry.
pub const MAX_OFFER_NAME_LEN: usize = 512;
/// Longest channel name accepted.
pub const MAX_CHANNEL_NAME_LEN: usize = 128;

/// Inclusive chunk-index range `[start, end]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRange {
    /// First missing chunk index.
    pub start: u32,
    /// Last missing chunk index (inclusive).
    pub end: u32,
}

/// Compress a resume bitmap into missing ranges.
#[must_use]
pub fn missing_ranges(state: &ResumeState) -> Vec<ChunkRange> {
    let mut ranges = Vec::new();
    let mut start: Option<u32> = None;
    for index in 0..state.total_chunks {
        if state.is_received(index) {
            if let Some(s) = start.take() {
                ranges.push(ChunkRange {
                    start: s,
                    end: index - 1,
                });
            }
        } else if start.is_none() {
            start = Some(index);
        }
    }
    if let Some(s) = start {
        ranges.push(ChunkRange {
            start: s,
            end: state.total_chunks - 1,
        });
    }
    ranges
}

/// Validate missing ranges against a transfer shape: sorted,
/// non-overlapping, in-bounds, bounded count.
///
/// # Errors
/// On any malformed range set — a hostile peer must not make
/// the sender spray arbitrary chunk indexes.
pub fn validate_ranges(ranges: &[ChunkRange], total_chunks: u32) -> Result<()> {
    if ranges.len() > MAX_MISSING_RANGES {
        return Err(MessagingError::Invalid(format!(
            "too many missing ranges: {}",
            ranges.len()
        )));
    }
    let mut previous_end: Option<u32> = None;
    for range in ranges {
        if range.start > range.end || range.end >= total_chunks {
            return Err(MessagingError::Invalid(format!(
                "missing range {}..={} out of bounds for {total_chunks} chunks",
                range.start, range.end
            )));
        }
        if let Some(prev) = previous_end
            && range.start <= prev
        {
            return Err(MessagingError::Invalid(
                "missing ranges overlap or are unsorted".into(),
            ));
        }
        previous_end = Some(range.end);
    }
    Ok(())
}

/// Expand validated ranges into chunk indexes (sender resend
/// list). Caller must [`validate_ranges`] first.
#[must_use]
pub fn expand_ranges(ranges: &[ChunkRange]) -> Vec<u32> {
    let mut out = Vec::new();
    for range in ranges {
        out.extend(range.start..=range.end);
    }
    out
}

/// A file-transfer offer: everything the receiver needs to
/// decide before a single chunk moves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferOffer {
    /// Transfer id shared by control frames and chunks.
    pub transfer_id: Uuid,
    /// Display file name (basename only, sanitised).
    pub name: String,
    /// Total size in bytes.
    pub size_bytes: u64,
    /// Total chunk count (must agree with `size_bytes`).
    pub total_chunks: u32,
    /// BLAKE3 hex of the whole file; receiver verifies before
    /// the file is exposed.
    pub blake3_hex: String,
    /// MIME type hint, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
}

impl TransferOffer {
    /// Build and validate an offer, sanitising the name to a
    /// basename with no path separators or control characters.
    ///
    /// # Errors
    /// On chunk-count overflow or a malformed hash.
    pub fn new(
        transfer_id: Uuid,
        name: &str,
        size_bytes: u64,
        blake3_hex: &str,
        mime: Option<String>,
    ) -> Result<Self> {
        let offer = Self {
            transfer_id,
            name: sanitise_offer_name(name),
            size_bytes,
            total_chunks: total_chunks_for(size_bytes)?,
            blake3_hex: blake3_hex.to_ascii_lowercase(),
            mime,
        };
        offer.validate()?;
        Ok(offer)
    }

    /// Validate shape (also applied to offers from the wire).
    ///
    /// # Errors
    /// On name/hash/chunk-count disagreement.
    pub fn validate(&self) -> Result<()> {
        if self.name.is_empty() || self.name.len() > MAX_OFFER_NAME_LEN {
            return Err(MessagingError::Invalid("offer name length".into()));
        }
        if self.name != sanitise_offer_name(&self.name) {
            return Err(MessagingError::Invalid("offer name not sanitised".into()));
        }
        if self.total_chunks != total_chunks_for(self.size_bytes)? {
            return Err(MessagingError::Invalid(
                "offer chunk count disagrees with size".into(),
            ));
        }
        if self.blake3_hex.len() != 64 || !self.blake3_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(MessagingError::Invalid("offer hash malformed".into()));
        }
        Ok(())
    }
}

/// Basename-only, control-char-free display name. Never used
/// as a filesystem path by the receiver without its own
/// storage naming, but defence in depth starts at the wire.
#[must_use]
pub fn sanitise_offer_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_OFFER_NAME_LEN)
        .collect();
    let trimmed = cleaned.trim().trim_matches('.').trim();
    if trimmed.is_empty() {
        "file".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Why a transfer was declined/cancelled/failed. Stable wire
/// strings; unknown reasons from newer peers parse as
/// `Other` rather than failing the frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferEndReason {
    /// User declined the offer.
    Declined,
    /// User cancelled mid-transfer.
    Cancelled,
    /// No storage room for the declared size.
    NoSpace,
    /// Whole-file hash mismatch after reassembly.
    HashMismatch,
    /// Peer went away / stall timeout.
    Stalled,
    /// Anything else, with a bounded detail string.
    Other(String),
}

/// One transfer-control frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TransferControl {
    /// Sender offers a file.
    Offer {
        /// Protocol version.
        protocol: u32,
        /// The offer.
        offer: TransferOffer,
        /// Conversation the file belongs to (additive;
        /// absent from older senders).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<String>,
        /// Media kind (`file`, `image`, ...), additive.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        media_kind: Option<String>,
    },
    /// Receiver accepts; `missing` is empty for a fresh
    /// download, or the exact ranges still needed on resume.
    Accept {
        /// Transfer id.
        transfer_id: Uuid,
        /// Ranges the sender should (re)send.
        missing: Vec<ChunkRange>,
    },
    /// Receiver pauses; sender stops until `Resume`.
    Pause {
        /// Transfer id.
        transfer_id: Uuid,
    },
    /// Receiver resumes with the ranges still missing.
    Resume {
        /// Transfer id.
        transfer_id: Uuid,
        /// Ranges the sender should (re)send.
        missing: Vec<ChunkRange>,
    },
    /// Either side ends the transfer terminally.
    End {
        /// Transfer id.
        transfer_id: Uuid,
        /// Why.
        reason: TransferEndReason,
    },
    /// Receiver verified size + hash; transfer is done.
    Complete {
        /// Transfer id.
        transfer_id: Uuid,
    },
}

impl TransferControl {
    /// Transfer id this frame concerns.
    #[must_use]
    pub fn transfer_id(&self) -> Uuid {
        match self {
            Self::Offer { offer, .. } => offer.transfer_id,
            Self::Accept { transfer_id, .. }
            | Self::Pause { transfer_id }
            | Self::Resume { transfer_id, .. }
            | Self::End { transfer_id, .. }
            | Self::Complete { transfer_id } => *transfer_id,
        }
    }

    /// Wrap as a ratchet custom frame.
    ///
    /// # Errors
    /// On serialisation failure (plain data; chained by caller).
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: TRANSFER_CONTROL_FRAME_KIND.to_string(),
            payload_json: serde_json::to_string(self)?,
        })
    }

    /// Parse from a custom frame, validating the offer shape
    /// and protocol version.
    ///
    /// # Errors
    /// On wrong kind, malformed JSON, newer protocol, or an
    /// invalid offer.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Self> {
        if frame.kind != TRANSFER_CONTROL_FRAME_KIND {
            return Err(MessagingError::Invalid(format!(
                "not a transfer-control frame: {}",
                frame.kind
            )));
        }
        let control: Self = serde_json::from_str(&frame.payload_json)?;
        if let Self::Offer {
            protocol, offer, ..
        } = &control
        {
            if *protocol > TRANSFER_CONTROL_PROTOCOL {
                return Err(MessagingError::Invalid(format!(
                    "transfer-control protocol {protocol} newer than supported"
                )));
            }
            offer.validate()?;
        }
        Ok(control)
    }
}

/// Lifecycle of one transfer on either side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferPhase {
    /// Offer sent/received, awaiting accept.
    Offered,
    /// Accepted, chunks flowing.
    Active,
    /// Paused by receiver.
    Paused,
    /// Verified complete (terminal).
    Complete,
    /// Declined/cancelled/failed (terminal).
    Ended,
}

impl TransferPhase {
    /// Terminal phases never transition again.
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Complete | Self::Ended)
    }
}

/// Deterministic transfer state machine. Duplicate frames are
/// idempotent; illegal transitions are refused, not guessed.
#[derive(Clone, Debug)]
pub struct TransferControlState {
    /// The agreed offer.
    pub offer: TransferOffer,
    /// Current phase.
    pub phase: TransferPhase,
    /// End reason when `phase == Ended`.
    pub end_reason: Option<TransferEndReason>,
}

impl TransferControlState {
    /// Start from an offer (either side).
    #[must_use]
    pub fn new(offer: TransferOffer) -> Self {
        Self {
            offer,
            phase: TransferPhase::Offered,
            end_reason: None,
        }
    }

    /// Apply a control frame for this transfer. Returns the
    /// chunk indexes the sender should (re)send as a result
    /// (accept/resume), empty otherwise.
    ///
    /// # Errors
    /// On id mismatch, invalid ranges, or an illegal
    /// transition from a terminal phase.
    pub fn apply(&mut self, control: &TransferControl) -> Result<Vec<u32>> {
        if control.transfer_id() != self.offer.transfer_id {
            return Err(MessagingError::Invalid(
                "control frame for a different transfer".into(),
            ));
        }
        match control {
            TransferControl::Offer { offer, .. } => {
                // Duplicate offer: idempotent only if identical.
                if *offer != self.offer {
                    return Err(MessagingError::Invalid(
                        "conflicting re-offer for same transfer id".into(),
                    ));
                }
                Ok(Vec::new())
            }
            TransferControl::Accept { missing, .. } | TransferControl::Resume { missing, .. } => {
                if self.phase.is_terminal() {
                    return Err(MessagingError::Invalid(
                        "accept/resume after transfer ended".into(),
                    ));
                }
                validate_ranges(missing, self.offer.total_chunks)?;
                self.phase = TransferPhase::Active;
                Ok(expand_ranges(missing))
            }
            TransferControl::Pause { .. } => {
                if self.phase == TransferPhase::Active {
                    self.phase = TransferPhase::Paused;
                }
                Ok(Vec::new())
            }
            TransferControl::End { reason, .. } => {
                if !self.phase.is_terminal() {
                    self.phase = TransferPhase::Ended;
                    self.end_reason = Some(reason.clone());
                }
                Ok(Vec::new())
            }
            TransferControl::Complete { .. } => {
                if self.phase == TransferPhase::Ended {
                    return Err(MessagingError::Invalid(
                        "complete after transfer ended".into(),
                    ));
                }
                self.phase = TransferPhase::Complete;
                Ok(Vec::new())
            }
        }
    }
}

/// Exponentially-weighted transfer rate + ETA estimator.
/// Feed it cumulative bytes with monotonic millisecond stamps;
/// it never reports a rate from a single sample.
#[derive(Clone, Debug, Default)]
pub struct RateEstimator {
    last_bytes: Option<u64>,
    last_millis: Option<u64>,
    rate_bps: Option<f64>,
}

impl RateEstimator {
    /// New estimator with no samples.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record cumulative progress at `now_millis`.
    pub fn sample(&mut self, bytes_done: u64, now_millis: u64) {
        if let (Some(prev_bytes), Some(prev_millis)) = (self.last_bytes, self.last_millis)
            && now_millis > prev_millis
            && bytes_done >= prev_bytes
        {
            let instant =
                (bytes_done - prev_bytes) as f64 * 1000.0 / (now_millis - prev_millis) as f64;
            self.rate_bps = Some(match self.rate_bps {
                None => instant,
                Some(prev) => prev * 0.7 + instant * 0.3,
            });
        }
        self.last_bytes = Some(bytes_done);
        self.last_millis = Some(now_millis);
    }

    /// Smoothed bytes/second, if at least two samples landed.
    #[must_use]
    pub fn rate_bps(&self) -> Option<f64> {
        self.rate_bps.filter(|r| *r > 0.0)
    }

    /// Estimated seconds remaining for `bytes_left`.
    #[must_use]
    pub fn eta_seconds(&self, bytes_left: u64) -> Option<f64> {
        self.rate_bps().map(|r| bytes_left as f64 / r)
    }
}

/// Purpose of a negotiated data channel. New purposes are
/// additive; unknown purposes from newer peers are refused
/// honestly instead of being treated as a known channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelPurpose {
    /// File-transfer chunks/control.
    FileTransfer,
    /// Call signalling/media companion data.
    CallData,
    /// Device-sync payloads.
    DeviceSync,
    /// Plugin-scoped channel (capability-gated separately).
    Plugin,
}

/// Data-channel request: name + supported version range.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelRequest {
    /// Channel name, `aether/<purpose>` style, validated.
    pub name: String,
    /// Purpose.
    pub purpose: ChannelPurpose,
    /// Lowest version the requester supports.
    pub min_version: u32,
    /// Highest version the requester supports.
    pub max_version: u32,
}

/// Outcome of channel negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelDecision {
    /// Accepted at this version (highest common).
    Accepted(u32),
    /// Refused: no common version or invalid name.
    Refused,
}

/// Validate a channel name: lowercase ASCII, digits, `-`, `_`,
/// `/` separators, bounded length, no empty segments.
#[must_use]
pub fn valid_channel_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_CHANNEL_NAME_LEN
        && !name.starts_with('/')
        && !name.ends_with('/')
        && !name.contains("//")
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'/')
        })
}

/// Negotiate a channel against locally supported versions:
/// deterministic highest-common-version pick.
#[must_use]
pub fn negotiate_channel(
    request: &ChannelRequest,
    local_min: u32,
    local_max: u32,
) -> ChannelDecision {
    if !valid_channel_name(&request.name)
        || request.min_version > request.max_version
        || local_min > local_max
    {
        return ChannelDecision::Refused;
    }
    let low = request.min_version.max(local_min);
    let high = request.max_version.min(local_max);
    if low > high {
        ChannelDecision::Refused
    } else {
        ChannelDecision::Accepted(high)
    }
}

/// A capability a plugin may declare and a user may grant.
/// There is intentionally no network, filesystem, key or
/// account capability: what cannot be declared cannot be
/// granted, and the runtime exposes no such host function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginCapability {
    /// Transform draft/compose text the user invokes it on.
    ComposeTransform,
    /// Observe messages in granted conversations (copies).
    ChatObserve,
    /// Send messages in granted conversations.
    ChatSend,
    /// Transform display rendering (never stored messages).
    DisplayTransform,
    /// Process call audio frames (bounded ring, copied).
    MediaAudio,
    /// Process call video frames (bounded ring, copied).
    MediaVideo,
    /// Own preferences storage.
    Prefs,
    /// Own quota-bounded storage.
    Storage,
    /// Declarative UI panel.
    UiPanel,
}

impl PluginCapability {
    /// Whether grants of this capability are scoped per
    /// conversation (user picks which chats, revocable).
    #[must_use]
    pub fn is_conversation_scoped(self) -> bool {
        matches!(
            self,
            Self::ChatObserve | Self::ChatSend | Self::DisplayTransform
        )
    }
}

/// Plugin manifest: the signed declaration the user reviews
/// at install. Author key is pinned for upgrades (same-key
/// rule); fingerprint is shown, never silently trusted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    /// Stable plugin id (reverse-domain style).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Version string, compared only for upgrade ordering by
    /// the installer together with the pinned author key.
    pub version: String,
    /// Host API range the plugin supports.
    pub host_api_min: u32,
    /// Host API range the plugin supports.
    pub host_api_max: u32,
    /// Every capability the plugin wants; undeclared use is
    /// refused by [`PluginGrantBook::allows`].
    pub capabilities: BTreeSet<PluginCapability>,
    /// Author identity fingerprint (hex), pinned at install.
    pub author_fingerprint_hex: String,
}

impl PluginManifest {
    /// Validate manifest shape.
    ///
    /// # Errors
    /// On malformed id/version/API range/fingerprint.
    pub fn validate(&self) -> Result<()> {
        if self.id.is_empty()
            || self.id.len() > 128
            || !self.id.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
            })
        {
            return Err(MessagingError::Invalid("plugin id malformed".into()));
        }
        if self.name.is_empty() || self.version.is_empty() {
            return Err(MessagingError::Invalid(
                "plugin name/version required".into(),
            ));
        }
        if self.host_api_min > self.host_api_max {
            return Err(MessagingError::Invalid("plugin host API range".into()));
        }
        if self.author_fingerprint_hex.len() != 64
            || !self
                .author_fingerprint_hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err(MessagingError::Invalid(
                "plugin author fingerprint malformed".into(),
            ));
        }
        Ok(())
    }

    /// Whether an upgrade from `self` to `next` is allowed:
    /// same id, same pinned author key. Version ordering is
    /// the installer's check on top of this.
    #[must_use]
    pub fn allows_upgrade_to(&self, next: &Self) -> bool {
        self.id == next.id
            && self
                .author_fingerprint_hex
                .eq_ignore_ascii_case(&next.author_fingerprint_hex)
    }
}

/// User grants for one installed plugin. Default-deny:
/// nothing is allowed until granted, conversation-scoped
/// capabilities only in granted conversations, and nothing
/// beyond the manifest declaration can ever be granted.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PluginGrantBook {
    /// Granted non-conversation capabilities.
    pub granted: BTreeSet<PluginCapability>,
    /// Per-conversation grants: conversation id → capabilities.
    pub per_conversation: std::collections::BTreeMap<String, BTreeSet<PluginCapability>>,
    /// Master enable switch; disabled plugins get nothing.
    pub enabled: bool,
}

impl PluginGrantBook {
    /// Whether `capability` may be used right now, optionally
    /// in `conversation`. Manifest declaration, enablement
    /// and the matching grant must all hold.
    #[must_use]
    pub fn allows(
        &self,
        manifest: &PluginManifest,
        capability: PluginCapability,
        conversation: Option<&str>,
    ) -> bool {
        if !self.enabled || !manifest.capabilities.contains(&capability) {
            return false;
        }
        if capability.is_conversation_scoped() {
            conversation.is_some_and(|id| {
                self.per_conversation
                    .get(id)
                    .is_some_and(|set| set.contains(&capability))
            })
        } else {
            self.granted.contains(&capability)
        }
    }

    /// Grant a capability (refused silently by `allows` if
    /// undeclared; stored grants for undeclared capabilities
    /// are inert, so a later manifest widening still needs a
    /// fresh user decision at upgrade review).
    pub fn grant(&mut self, capability: PluginCapability, conversation: Option<&str>) {
        if capability.is_conversation_scoped() {
            if let Some(id) = conversation {
                self.per_conversation
                    .entry(id.to_string())
                    .or_default()
                    .insert(capability);
            }
        } else {
            self.granted.insert(capability);
        }
    }

    /// Revoke a capability everywhere or in one conversation.
    pub fn revoke(&mut self, capability: PluginCapability, conversation: Option<&str>) {
        self.granted.remove(&capability);
        match conversation {
            Some(id) => {
                if let Some(set) = self.per_conversation.get_mut(id) {
                    set.remove(&capability);
                }
            }
            None => {
                for set in self.per_conversation.values_mut() {
                    set.remove(&capability);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer() -> TransferOffer {
        TransferOffer::new(
            Uuid::now_v7(),
            "../../etc/passwd",
            200_000,
            &"ab".repeat(32),
            None,
        )
        .unwrap()
    }

    #[test]
    fn offer_name_is_sanitised_and_shape_validated() {
        let o = offer();
        assert_eq!(o.name, "passwd");
        assert_eq!(o.total_chunks, 4);
        assert!(TransferOffer::new(Uuid::now_v7(), "x", 1, "zz", None).is_err());
    }

    #[test]
    fn missing_ranges_compress_and_validate() {
        let id = Uuid::now_v7();
        let mut state = ResumeState::new(id, 4, 200_000).unwrap();
        state.mark_received(1).unwrap();
        let ranges = missing_ranges(&state);
        assert_eq!(
            ranges,
            vec![
                ChunkRange { start: 0, end: 0 },
                ChunkRange { start: 2, end: 3 }
            ]
        );
        assert_eq!(expand_ranges(&ranges), vec![0, 2, 3]);
        assert!(validate_ranges(&ranges, 4).is_ok());
        assert!(validate_ranges(&[ChunkRange { start: 3, end: 9 }], 4).is_err());
        assert!(
            validate_ranges(
                &[
                    ChunkRange { start: 2, end: 3 },
                    ChunkRange { start: 0, end: 0 }
                ],
                4
            )
            .is_err()
        );
    }

    #[test]
    fn state_machine_terminal_is_final_and_duplicates_idempotent() {
        let o = offer();
        let mut state = TransferControlState::new(o.clone());
        let accept = TransferControl::Accept {
            transfer_id: o.transfer_id,
            missing: vec![ChunkRange { start: 0, end: 3 }],
        };
        assert_eq!(state.apply(&accept).unwrap(), vec![0, 1, 2, 3]);
        assert_eq!(state.apply(&accept).unwrap(), vec![0, 1, 2, 3]);
        state
            .apply(&TransferControl::Complete {
                transfer_id: o.transfer_id,
            })
            .unwrap();
        assert!(state.apply(&accept).is_err());
        // Late cancel cannot un-complete.
        state
            .apply(&TransferControl::End {
                transfer_id: o.transfer_id,
                reason: TransferEndReason::Cancelled,
            })
            .unwrap();
        assert_eq!(state.phase, TransferPhase::Complete);
    }

    #[test]
    fn control_frame_round_trips_through_custom_frame() {
        let control = TransferControl::Offer {
            protocol: TRANSFER_CONTROL_PROTOCOL,
            offer: offer(),
            conversation_id: Some("conv-1".into()),
            media_kind: Some("file".into()),
        };
        let frame = control.to_custom_frame().unwrap();
        assert_eq!(TransferControl::from_custom_frame(&frame).unwrap(), control);
    }

    #[test]
    fn rate_estimator_needs_two_samples() {
        let mut rate = RateEstimator::new();
        rate.sample(0, 0);
        assert!(rate.rate_bps().is_none());
        rate.sample(100_000, 1000);
        assert_eq!(rate.rate_bps(), Some(100_000.0));
        assert_eq!(rate.eta_seconds(50_000), Some(0.5));
    }

    #[test]
    fn channel_negotiation_picks_highest_common() {
        let request = ChannelRequest {
            name: "aether/file-transfer".into(),
            purpose: ChannelPurpose::FileTransfer,
            min_version: 1,
            max_version: 3,
        };
        assert_eq!(
            negotiate_channel(&request, 2, 5),
            ChannelDecision::Accepted(3)
        );
        assert_eq!(negotiate_channel(&request, 4, 5), ChannelDecision::Refused);
        let bad = ChannelRequest {
            name: "Aether//Bad".into(),
            ..request
        };
        assert_eq!(negotiate_channel(&bad, 1, 3), ChannelDecision::Refused);
    }

    #[test]
    fn plugin_grants_are_default_deny_and_scoped() {
        let manifest = PluginManifest {
            id: "org.example.echo".into(),
            name: "Echo".into(),
            version: "1.0.0".into(),
            host_api_min: 1,
            host_api_max: 1,
            capabilities: [PluginCapability::ChatObserve, PluginCapability::Prefs]
                .into_iter()
                .collect(),
            author_fingerprint_hex: "cd".repeat(32),
        };
        manifest.validate().unwrap();
        let mut grants = PluginGrantBook {
            enabled: true,
            ..Default::default()
        };
        assert!(!grants.allows(&manifest, PluginCapability::Prefs, None));
        grants.grant(PluginCapability::Prefs, None);
        assert!(grants.allows(&manifest, PluginCapability::Prefs, None));
        // Undeclared capability can never be allowed.
        grants.grant(PluginCapability::ChatSend, Some("chat-1"));
        assert!(!grants.allows(&manifest, PluginCapability::ChatSend, Some("chat-1")));
        // Conversation-scoped grant does not leak to other chats.
        grants.grant(PluginCapability::ChatObserve, Some("chat-1"));
        assert!(grants.allows(&manifest, PluginCapability::ChatObserve, Some("chat-1")));
        assert!(!grants.allows(&manifest, PluginCapability::ChatObserve, Some("chat-2")));
        grants.revoke(PluginCapability::ChatObserve, None);
        assert!(!grants.allows(&manifest, PluginCapability::ChatObserve, Some("chat-1")));
        // Same-key upgrade rule.
        let mut next = manifest.clone();
        next.version = "1.1.0".into();
        assert!(manifest.allows_upgrade_to(&next));
        next.author_fingerprint_hex = "ef".repeat(32);
        assert!(!manifest.allows_upgrade_to(&next));
    }
}
