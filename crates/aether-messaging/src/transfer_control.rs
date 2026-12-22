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

/// Most chunk indexes one expansion may materialise
/// (4M indexes = 256 GiB of 64 KiB chunks; larger resends
/// must stay in range form, as the app sender does).
pub const MAX_EXPANDED_INDEXES: u64 = 4_000_000;

/// Expand ranges into chunk indexes (sender resend list),
/// bounded: the shape is validated here, not trusted from
/// the caller, and an expansion over
/// [`MAX_EXPANDED_INDEXES`] is refused instead of
/// materialising a hostile `0..=u32::MAX` vector.
///
/// # Errors
/// On inverted/overlapping/unsorted ranges, too many
/// ranges, or an over-cap expansion.
pub fn expand_ranges(ranges: &[ChunkRange]) -> Result<Vec<u32>> {
    validate_range_shape(ranges)?;
    let total: u64 = ranges
        .iter()
        .map(|range| u64::from(range.end - range.start) + 1)
        .sum();
    if total > MAX_EXPANDED_INDEXES {
        return Err(MessagingError::Invalid(format!(
            "range expansion of {total} indexes exceeds cap {MAX_EXPANDED_INDEXES}"
        )));
    }
    let mut out = Vec::with_capacity(usize::try_from(total).unwrap_or(0));
    for range in ranges {
        out.extend(range.start..=range.end);
    }
    Ok(out)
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
    // slice9: receiver already holds verified identical
    // content (BLAKE3 + size match): zero chunks move.
    /// Already-have short-circuit reply to an offer.
    AlreadyHave {
        /// Transfer id.
        transfer_id: Uuid,
        /// BLAKE3 hex the receiver verified locally.
        blake3_hex: String,
    },
    // slice9: group holder advertisement — a member that
    // holds (part of) a file tells the group which chunk
    // ranges it can serve, so a downloader can split its
    // missing ranges across holders instead of only the
    // author. Sent as a ratchet custom frame per member
    // (the group frame path), never broadcast in clear.
    /// Holder advertisement for multi-source serving.
    HolderAdvertise {
        /// Transfer id.
        transfer_id: Uuid,
        /// BLAKE3 hex of the whole file.
        blake3_hex: String,
        /// Conversation (group) the file belongs to.
        conversation_id: String,
        /// Chunk ranges this holder can serve.
        held: Vec<ChunkRange>,
    },
    // slice9: request ranges from a holder (not the
    // author). The holder re-verifies before serving.
    /// Fetch ranges from an advertised holder.
    Fetch {
        /// Transfer id.
        transfer_id: Uuid,
        /// BLAKE3 hex expected by the requester.
        blake3_hex: String,
        /// Conversation (group) the file belongs to.
        conversation_id: String,
        /// Ranges requested from this holder.
        missing: Vec<ChunkRange>,
    },
    // slice9: holder cannot serve (content gone or failed
    // re-verification). Honest failure so the requester
    // re-plans those ranges to another holder/author
    // instead of waiting forever.
    /// Holder fetch failed honestly.
    FetchFailed {
        /// Transfer id.
        transfer_id: Uuid,
        /// Why serving failed.
        reason: TransferEndReason,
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
            | Self::Complete { transfer_id }
            // slice9:
            | Self::AlreadyHave { transfer_id, .. }
            | Self::HolderAdvertise { transfer_id, .. }
            | Self::Fetch { transfer_id, .. }
            | Self::FetchFailed { transfer_id, .. } => *transfer_id,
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
        // slice9 R3: Fetch/Advertise/AlreadyHave shape checks.
        match &control {
            Self::AlreadyHave { blake3_hex, .. } if !valid_blake3_hex(blake3_hex) => {
                return Err(MessagingError::Invalid(
                    "already-have hash malformed".into(),
                ));
            }
            Self::HolderAdvertise {
                blake3_hex,
                conversation_id,
                held,
                ..
            } => {
                if !valid_blake3_hex(blake3_hex) || Uuid::parse_str(conversation_id).is_err() {
                    return Err(MessagingError::Invalid("holder advertise malformed".into()));
                }
                validate_range_shape(held)?;
            }
            Self::Fetch {
                blake3_hex,
                conversation_id,
                missing,
                ..
            } => {
                if !valid_blake3_hex(blake3_hex) || Uuid::parse_str(conversation_id).is_err() {
                    return Err(MessagingError::Invalid("fetch malformed".into()));
                }
                validate_range_shape(missing)?;
            }
            _ => {}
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
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Complete | Self::Ended)
    }
}

/// Which side of a transfer the local device is on, for
/// control-op direction checks. The peer is the other
/// side (for group holder ops, the peer is a holder or a
/// downloader in the same conversation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferParty {
    /// We authored/offered the file; the peer receives it.
    Sender,
    /// The peer authored/offered the file; we receive it
    /// (or hold it for other downloaders).
    Receiver,
}

impl TransferControl {
    /// Whether this op may arrive from the peer when the
    /// local device is `local`. Direction is part of the
    /// protocol, not app folklore: an `Accept` is only
    /// meaningful from the receiver, an `Offer` only from
    /// the sender, and so on. `End` is legitimate from
    /// either side (decline/cancel), and `Fetch` from
    /// either side (any group member may download from a
    /// holder; conversation/hash binding gates it at serve
    /// time). Everything else from the wrong side is
    /// refused, never applied.
    #[must_use]
    pub fn allowed_from_peer(&self, local: TransferParty) -> bool {
        match self {
            Self::Offer { .. } | Self::HolderAdvertise { .. } | Self::FetchFailed { .. } => {
                local == TransferParty::Receiver
            }
            Self::Accept { .. }
            | Self::Pause { .. }
            | Self::Resume { .. }
            | Self::Complete { .. }
            | Self::AlreadyHave { .. } => local == TransferParty::Sender,
            Self::End { .. } | Self::Fetch { .. } => true,
        }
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
    #[allow(clippy::too_many_lines)]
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
                expand_ranges(missing)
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
            // slice9: already-have completes with zero
            // transfer, but only for the exact offered hash.
            TransferControl::AlreadyHave { blake3_hex, .. } => {
                if self.phase == TransferPhase::Ended {
                    return Err(MessagingError::Invalid(
                        "already-have after transfer ended".into(),
                    ));
                }
                if !blake3_hex.eq_ignore_ascii_case(&self.offer.blake3_hex) {
                    return Err(MessagingError::Invalid(
                        "already-have hash does not match offer".into(),
                    ));
                }
                self.phase = TransferPhase::Complete;
                Ok(Vec::new())
            }
            // slice9: holder advertisement / fetch failure
            // never move the author-side phase; a fetch
            // returns the ranges the holder should serve.
            TransferControl::HolderAdvertise {
                held, blake3_hex, ..
            } => {
                // slice9 falsify: an advertisement for other
                // content must not attach holders to this
                // transfer.
                if !blake3_hex.eq_ignore_ascii_case(&self.offer.blake3_hex) {
                    return Err(MessagingError::Invalid(
                        "holder advertise hash does not match offer".into(),
                    ));
                }
                validate_ranges(held, self.offer.total_chunks)?;
                Ok(Vec::new())
            }
            TransferControl::Fetch {
                missing,
                blake3_hex,
                ..
            } => {
                // slice9 falsify: a fetch against a terminal
                // transfer serves nothing.
                if self.phase.is_terminal() {
                    return Err(MessagingError::Invalid("fetch after transfer ended".into()));
                }
                if !blake3_hex.eq_ignore_ascii_case(&self.offer.blake3_hex) {
                    return Err(MessagingError::Invalid(
                        "fetch hash does not match offer".into(),
                    ));
                }
                validate_ranges(missing, self.offer.total_chunks)?;
                expand_ranges(missing)
            }
            TransferControl::FetchFailed { .. } => Ok(Vec::new()),
        }
    }
}

impl TransferControlState {
    /// Apply a control frame received from the peer,
    /// refusing ops from the wrong direction for the local
    /// party before any state change (see
    /// [`TransferControl::allowed_from_peer`]).
    ///
    /// # Errors
    /// On wrong direction, or as [`Self::apply`].
    pub fn apply_as(
        &mut self,
        local: TransferParty,
        control: &TransferControl,
    ) -> Result<Vec<u32>> {
        if !control.allowed_from_peer(local) {
            return Err(MessagingError::Invalid(
                "control op from the wrong direction".into(),
            ));
        }
        self.apply(control)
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
    // The `u64` -> `f64` casts lose sub-unit precision only
    // past 2^53 bytes/millis, far above any real transfer,
    // and this only feeds a rate estimate.
    #[expect(clippy::cast_precision_loss)]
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
    #[expect(clippy::cast_precision_loss)]
    #[must_use]
    pub fn eta_seconds(&self, bytes_left: u64) -> Option<f64> {
        self.rate_bps().map(|r| bytes_left as f64 / r)
    }
}

// slice2: one canonical purpose enum for the workspace.
// The transport definition in `aether-p2p` is authoritative
// (it owns the stream-header wire byte and the per-purpose
// stream caps); this module re-exports it so channel
// negotiation and stream admission can never disagree
// about what a purpose is. Wire break, documented: legacy
// names `file_transfer` / `call_data` still parse (serde
// aliases on the canonical enum), but new serialisation
// emits `bulk_transfer` / `call_signalling`, which older
// builds refuse as an unknown purpose — shipped with the
// stream purpose header + `aether/2` ALPN bump, so mixed
// versions fail at connect, never mid-conversation.
pub use aether_p2p::ChannelPurpose;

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

/// Canonical channel name for a purpose. The name is
/// bound to the purpose: a request naming another
/// purpose's channel is refused, so a bulk-transfer
/// stream cannot be negotiated under a messaging name
/// (or vice versa) to dodge per-purpose caps/gates.
#[must_use]
pub const fn channel_name_for_purpose(purpose: ChannelPurpose) -> &'static str {
    match purpose {
        ChannelPurpose::Messaging => "aether/messaging",
        ChannelPurpose::CallSignalling => "aether/call-signalling",
        // The deployed bulk name; `aether/bulk-transfer`
        // is accepted as its alias in negotiation.
        ChannelPurpose::BulkTransfer => "aether/file-transfer",
        ChannelPurpose::SwarmSync => "aether/swarm-sync",
        ChannelPurpose::DeviceSync => "aether/device-sync",
        ChannelPurpose::Relay => "aether/relay",
        ChannelPurpose::Plugin => "aether/plugin",
    }
}

/// Whether `name` is the canonical (or accepted alias)
/// channel name for `purpose`.
#[must_use]
pub fn channel_name_matches_purpose(name: &str, purpose: ChannelPurpose) -> bool {
    name == channel_name_for_purpose(purpose)
        || (purpose == ChannelPurpose::BulkTransfer && name == "aether/bulk-transfer")
}

/// Negotiate a channel against locally supported versions:
/// deterministic highest-common-version pick. The name
/// must match the purpose (see
/// [`channel_name_matches_purpose`]).
#[must_use]
pub fn negotiate_channel(
    request: &ChannelRequest,
    local_min: u32,
    local_max: u32,
) -> ChannelDecision {
    if !valid_channel_name(&request.name)
        || !channel_name_matches_purpose(&request.name, request.purpose)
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

// slice9: ---- hold-until-accept, content index,
// multi-source planning, conflict naming, auto-accept ----

/// How an outgoing file send proceeds. Capable peers get
/// true hold-until-accept: the offer goes first and no
/// chunk (and no spool on either side) moves until the
/// receiver accepts. Legacy peers keep the labelled push
/// path, because they cannot answer an offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendMode {
    /// Offer first; chunks parked until Accept.
    HoldUntilAccept,
    /// Legacy push: header + chunks immediately.
    LegacyPush,
}

impl SendMode {
    /// Stable label for UI/logs (legacy is never silent).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::HoldUntilAccept => "hold_until_accept",
            Self::LegacyPush => "legacy_push",
        }
    }
}

/// Decide the send mode from peer capability. Unknown
/// capability is legacy (push), never a guessed hold that
/// would strand the file waiting for an answer that
/// cannot come.
#[must_use]
pub const fn decide_send_mode(peer_supports_transfer_control: bool) -> SendMode {
    if peer_supports_transfer_control {
        SendMode::HoldUntilAccept
    } else {
        SendMode::LegacyPush
    }
}

/// wire-gate: reply to an offer whose content we already
/// hold verified. `AlreadyHave` is a slice9 op a freeze
/// sender cannot parse (its receiver warns and drops the
/// frame, leaving the outgoing entry Offered and retrying
/// forever), and freeze builds advertise `transfer_control`
/// without it — so the reply is gated on the separate
/// `transfer_holder_fetch` capability. Peers not known to
/// support it (old or unknown) get the legacy `Complete`,
/// which every build parses and which settles the send
/// identically; only the hash binding is lost.
#[must_use]
pub fn already_have_reply(
    peer_supports_holder_fetch: bool,
    transfer_id: Uuid,
    blake3_hex: &str,
) -> TransferControl {
    if peer_supports_holder_fetch {
        TransferControl::AlreadyHave {
            transfer_id,
            blake3_hex: blake3_hex.to_string(),
        }
    } else {
        TransferControl::Complete { transfer_id }
    }
}

/// wire-gate: whether a `HolderAdvertise` may be sent to
/// one group member. A member known to lack
/// `transfer_holder_fetch` (advertised set without it)
/// would only warn-and-drop it, so it is suppressed.
/// Unknown capability still receives it: the advertisement
/// is sent once at finalize, and suppressing it for a new
/// peer whose advertisement we have not learned yet would
/// silently lose holder discovery, while an unknown old
/// peer drops it harmlessly.
#[must_use]
pub const fn holder_advertise_allowed(peer_known_unsupported: bool) -> bool {
    !peer_known_unsupported
}

/// slice9 R3: outcome of registering an outgoing file
/// send. `Refused` (purpose gate said no) must never fall
/// through to the legacy push path: the caller sends
/// nothing at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationDecision {
    /// Capable peer: offer first, chunks parked.
    Held,
    /// Legacy peer: labelled push, as before.
    Legacy,
    /// Not authorised: send nothing, no legacy fallback.
    Refused,
}

/// slice9 R3: registration decision from peer capability
/// and the purpose-gate verdict. Authorisation is checked
/// first, so a refused capable *or* legacy send is
/// `Refused`, never `Legacy`.
#[must_use]
pub const fn registration_decision(capable: bool, authorized: bool) -> RegistrationDecision {
    if !authorized {
        RegistrationDecision::Refused
    } else if capable {
        RegistrationDecision::Held
    } else {
        RegistrationDecision::Legacy
    }
}

/// slice9 R3: a BLAKE3 hex string is exactly 64 hex chars.
#[must_use]
pub fn valid_blake3_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// slice9 R3: shape-only range validation for frames that
/// carry no agreed total yet (holder advertise / fetch):
/// bounded count, each `start <= end`, sorted and
/// non-overlapping. Bounds against the offer total are
/// [`validate_ranges`] at apply/serve time.
///
/// # Errors
/// On any malformed range set.
pub fn validate_range_shape(ranges: &[ChunkRange]) -> Result<()> {
    if ranges.len() > MAX_MISSING_RANGES {
        return Err(MessagingError::Invalid(format!(
            "too many ranges: {}",
            ranges.len()
        )));
    }
    let mut previous_end: Option<u32> = None;
    for range in ranges {
        if range.start > range.end {
            return Err(MessagingError::Invalid(format!(
                "range {}..={} inverted",
                range.start, range.end
            )));
        }
        if let Some(prev) = previous_end
            && range.start <= prev
        {
            return Err(MessagingError::Invalid(
                "ranges overlap or are unsorted".into(),
            ));
        }
        previous_end = Some(range.end);
    }
    Ok(())
}

/// Whether chunks/headers for a transfer with *no* offer
/// on record may spool. Fail-closed for capable and
/// unknown-capability senders: they must offer first, so
/// hold-until-accept is receiver-enforced, not merely
/// sender-cooperative. Only a peer that advertised
/// *without* transfer control (legacy push, which cannot
/// answer an offer) and our own other devices (self-sync
/// copy) are admitted unknown.
#[must_use]
pub fn unknown_transfer_spool_allowed(
    gate: crate::capabilities::CapabilityGate,
    own_device: bool,
) -> bool {
    own_device || gate == crate::capabilities::CapabilityGate::Unsupported
}

/// Whether incoming chunks may spool for a transfer in
/// `phase` under `mode`. On the hold path only `Active`
/// (accepted) spools: `Offered`/`Paused`/terminal chunks
/// are dropped, so nothing lands on disk before Accept
/// and a Decline leaves no spool behind. Legacy push has
/// no offer phase, so its chunks spool as before.
#[must_use]
pub const fn chunk_spool_allowed(mode: SendMode, phase: TransferPhase) -> bool {
    match mode {
        SendMode::HoldUntilAccept => matches!(phase, TransferPhase::Active),
        SendMode::LegacyPush => !phase.is_terminal(),
    }
}

/// Whether an offer auto-accepts under the user's size
/// setting: `None` = never auto-accept, `Some(limit)` =
/// auto-accept at or below `limit` bytes (`u64::MAX` =
/// unlimited). Manual Accept/Decline is unaffected.
#[must_use]
pub const fn auto_accept(size_bytes: u64, limit: Option<u64>) -> bool {
    match limit {
        Some(limit) => size_bytes <= limit,
        None => false,
    }
}

/// One verified local copy in the BLAKE3 content index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentEntry {
    /// BLAKE3 hex of the whole file (index key).
    pub blake3_hex: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Local reference (path) of the verified copy.
    pub local_ref: String,
    /// Per-chunk BLAKE3 hex, index-aligned, when computed.
    /// Holders re-verify each chunk against these before
    /// resending; empty means whole-file verify only.
    #[serde(default)]
    pub chunk_blake3_hex: Vec<String>,
}

/// BLAKE3 content index: dedupe for re-share/forward and
/// the already-have short-circuit. Keyed by whole-file
/// hash; an entry only counts when size also matches, so
/// a hash-prefix or size collision can never alias two
/// different files. Callers must verify the local bytes
/// (whole-file BLAKE3) before trusting an entry — the
/// index is a lookup, not proof.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ContentIndex {
    entries: std::collections::BTreeMap<String, ContentEntry>,
}

impl ContentIndex {
    /// Empty index.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register (or refresh) a verified local copy.
    pub fn register(&mut self, entry: ContentEntry) {
        self.entries
            .insert(entry.blake3_hex.to_ascii_lowercase(), entry);
    }

    /// Look up by hash + exact size.
    #[must_use]
    pub fn lookup(&self, blake3_hex: &str, size_bytes: u64) -> Option<&ContentEntry> {
        self.entries
            .get(&blake3_hex.to_ascii_lowercase())
            .filter(|entry| entry.size_bytes == size_bytes)
    }

    /// Whether `offer` is already held (hash + size).
    #[must_use]
    pub fn already_have(&self, offer: &TransferOffer) -> bool {
        self.lookup(&offer.blake3_hex, offer.size_bytes).is_some()
    }

    /// Drop an entry (file deleted / failed re-verify).
    pub fn remove(&mut self, blake3_hex: &str) {
        self.entries.remove(&blake3_hex.to_ascii_lowercase());
    }

    /// Number of indexed copies.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the index is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// BLAKE3 hex of one chunk's bytes.
#[must_use]
pub fn chunk_blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Verify one chunk against its indexed per-chunk hash.
/// `None`/missing hash means no per-chunk proof exists:
/// returns `false` so a holder never claims a verification
/// it did not perform (whole-file verify is separate).
#[must_use]
pub fn verify_chunk(entry: &ContentEntry, index: u32, data: &[u8]) -> bool {
    entry
        .chunk_blake3_hex
        .get(usize::try_from(index).unwrap_or(usize::MAX))
        .is_some_and(|expected| expected.eq_ignore_ascii_case(&chunk_blake3_hex(data)))
}

/// Compute per-chunk BLAKE3 hexes streaming from `reader`
/// (64 KiB chunks, one in RAM at a time), also returning
/// the whole-file hash and size so a holder can register
/// + verify in one pass.
///
/// # Errors
/// On read failure.
pub fn hash_chunks_reader<R: std::io::Read>(mut reader: R) -> Result<(String, u64, Vec<String>)> {
    let mut whole = blake3::Hasher::new();
    let mut size: u64 = 0;
    let mut chunks = Vec::new();
    loop {
        let mut buf = vec![0u8; crate::transfer::CHUNK_SIZE];
        let mut filled = 0usize;
        while filled < buf.len() {
            match reader.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) => {
                    return Err(MessagingError::Invalid(format!(
                        "failed hashing file chunks: {e}"
                    )));
                }
            }
        }
        if filled == 0 {
            if chunks.is_empty() {
                // Empty file: one empty chunk, matching
                // the transfer shape.
                chunks.push(chunk_blake3_hex(&[]));
            }
            break;
        }
        buf.truncate(filled);
        whole.update(&buf);
        size += filled as u64;
        chunks.push(chunk_blake3_hex(&buf));
        if filled < crate::transfer::CHUNK_SIZE {
            break;
        }
    }
    Ok((whole.finalize().to_hex().to_string(), size, chunks))
}

/// One holder's advertised ranges for multi-source
/// planning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderRanges {
    /// Holder peer id.
    pub holder: String,
    /// Ranges the holder can serve.
    pub held: Vec<ChunkRange>,
}

/// Ranges assigned to one holder by the planner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderAssignment {
    /// Holder peer id.
    pub holder: String,
    /// Ranges to fetch from this holder (coalesced).
    pub ranges: Vec<ChunkRange>,
}

/// Split `missing` ranges across `holders` by their
/// advertised bitmaps: every missing chunk is assigned to
/// exactly one holder that holds it, least-loaded first
/// (deterministic tie-break by holder order), so sources
/// share the work instead of the first holder taking all.
/// Returns `(assignments, uncovered)` — uncovered chunks
/// no holder advertised stay for the author. Assignments
/// with no ranges are omitted.
#[must_use]
pub fn plan_multi_source(
    missing: &[ChunkRange],
    holders: &[HolderRanges],
) -> (Vec<HolderAssignment>, Vec<ChunkRange>) {
    // slice9: hostile/huge range sets must not expand
    // unboundedly; over the cap everything is uncovered
    // (author path) rather than an OOM.
    let total_missing: u64 = missing
        .iter()
        .map(|r| u64::from(r.end.saturating_sub(r.start)) + 1)
        .sum();
    if total_missing > 4_000_000 {
        return (Vec::new(), missing.to_vec());
    }
    let mut loads: Vec<usize> = vec![0; holders.len()];
    let mut per_holder: Vec<Vec<u32>> = vec![Vec::new(); holders.len()];
    let mut uncovered: Vec<u32> = Vec::new();
    // Over-cap sets returned above; expansion is bounded.
    for index in expand_ranges(missing).unwrap_or_default() {
        let mut best: Option<usize> = None;
        for (at, holder) in holders.iter().enumerate() {
            let holds = holder
                .held
                .iter()
                .any(|range| range.start <= index && index <= range.end);
            if holds && best.is_none_or(|b| loads[at] < loads[b]) {
                best = Some(at);
            }
        }
        match best {
            Some(at) => {
                loads[at] += 1;
                per_holder[at].push(index);
            }
            None => uncovered.push(index),
        }
    }
    let assignments = holders
        .iter()
        .zip(per_holder)
        .filter(|(_, indexes)| !indexes.is_empty())
        .map(|(holder, indexes)| HolderAssignment {
            holder: holder.holder.clone(),
            ranges: coalesce_indexes(&indexes),
        })
        .collect();
    (assignments, coalesce_indexes(&uncovered))
}

/// Coalesce sorted chunk indexes into inclusive ranges.
#[must_use]
pub fn coalesce_indexes(indexes: &[u32]) -> Vec<ChunkRange> {
    let mut ranges: Vec<ChunkRange> = Vec::new();
    for &index in indexes {
        match ranges.last_mut() {
            // slice9: checked — end == u32::MAX must not wrap.
            Some(last) if last.end.checked_add(1) == Some(index) => last.end = index,
            _ => ranges.push(ChunkRange {
                start: index,
                end: index,
            }),
        }
    }
    ranges
}

/// Destination conflict rename: `name.ext`, then
/// `name (1).ext`, `name (2).ext`, … — the first form
/// `taken` rejects. Extension is the final `.ext` (a
/// leading dot is not an extension). Never overwrites.
#[must_use]
pub fn conflict_free_name(name: &str, taken: &dyn Fn(&str) -> bool) -> String {
    if !taken(name) {
        return name.to_string();
    }
    let (stem, ext) = match name.rfind('.') {
        Some(at) if at > 0 && at + 1 < name.len() => (&name[..at], &name[at..]),
        _ => (name, ""),
    };
    let mut n: u64 = 1;
    loop {
        let candidate = format!("{stem} ({n}){ext}");
        if !taken(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

/// Whether a waiting transfer should retry now: it is
/// still offered/active/paused-by-network (not terminal,
/// not user-paused) and the peer just came online or a
/// session was established. User-paused and terminal
/// entries never auto-retry.
#[must_use]
pub const fn waiting_retry_due(phase: TransferPhase, peer_online_or_session: bool) -> bool {
    peer_online_or_session && matches!(phase, TransferPhase::Offered | TransferPhase::Active)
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
        assert_eq!(expand_ranges(&ranges).unwrap(), vec![0, 2, 3]);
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
            purpose: ChannelPurpose::BulkTransfer,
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
        // slice2: legacy purpose names from older builds
        // still parse into the canonical enum; new output
        // uses the canonical name (documented wire break).
        let legacy: ChannelRequest = serde_json::from_str(
            r#"{"name":"aether/file-transfer","purpose":"file_transfer","min_version":1,"max_version":3}"#,
        )
        .unwrap();
        assert_eq!(legacy.purpose, ChannelPurpose::BulkTransfer);
        let legacy_call: ChannelPurpose = serde_json::from_str(r#""call_data""#).unwrap();
        assert_eq!(legacy_call, ChannelPurpose::CallSignalling);
        assert_eq!(
            serde_json::to_string(&ChannelPurpose::BulkTransfer).unwrap(),
            r#""bulk_transfer""#
        );
        // The re-export is the transport type, not a copy:
        // wire byte and caps come from aether-p2p.
        assert_eq!(ChannelPurpose::BulkTransfer.to_wire_byte(), 3);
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
    // slice9 tests
    #[test]
    fn wire_gate_already_have_falls_back_to_complete_for_old_peers() {
        // wire-gate: a freeze sender parses Complete and
        // settles; AlreadyHave would be warn-and-dropped
        // there, stranding its outgoing entry Offered.
        let transfer_id = Uuid::new_v4();
        assert_eq!(
            already_have_reply(false, transfer_id, "ab"),
            TransferControl::Complete { transfer_id }
        );
        assert_eq!(
            already_have_reply(true, transfer_id, "ab"),
            TransferControl::AlreadyHave {
                transfer_id,
                blake3_hex: "ab".to_string(),
            }
        );
        // HolderAdvertise: suppressed only for a member
        // known to lack the holder ops.
        assert!(!holder_advertise_allowed(true));
        assert!(holder_advertise_allowed(false));
    }

    #[test]
    fn hold_until_accept_never_spools_before_accept() {
        assert_eq!(decide_send_mode(true), SendMode::HoldUntilAccept);
        assert_eq!(decide_send_mode(false), SendMode::LegacyPush);
        assert_eq!(SendMode::LegacyPush.label(), "legacy_push");
        // Chunks before Accept / after Decline(Ended) /
        // while Paused must not spool on the new path.
        assert!(!chunk_spool_allowed(
            SendMode::HoldUntilAccept,
            TransferPhase::Offered
        ));
        assert!(chunk_spool_allowed(
            SendMode::HoldUntilAccept,
            TransferPhase::Active
        ));
        assert!(!chunk_spool_allowed(
            SendMode::HoldUntilAccept,
            TransferPhase::Paused
        ));
        assert!(!chunk_spool_allowed(
            SendMode::HoldUntilAccept,
            TransferPhase::Ended
        ));
        assert!(chunk_spool_allowed(
            SendMode::LegacyPush,
            TransferPhase::Offered
        ));
        assert!(!chunk_spool_allowed(
            SendMode::LegacyPush,
            TransferPhase::Complete
        ));
    }

    #[test]
    fn content_index_already_have_and_chunk_verify() {
        let data = vec![9u8; crate::transfer::CHUNK_SIZE + 5];
        let (hash, size, chunks) = hash_chunks_reader(std::io::Cursor::new(data.clone())).unwrap();
        assert_eq!(size, data.len() as u64);
        assert_eq!(chunks.len(), 2);
        let mut index = ContentIndex::new();
        index.register(ContentEntry {
            blake3_hex: hash.clone(),
            size_bytes: size,
            local_ref: "/tmp/x".into(),
            chunk_blake3_hex: chunks,
        });
        let offer = TransferOffer::new(Uuid::now_v7(), "x.bin", size, &hash, None).unwrap();
        assert!(index.already_have(&offer));
        // Size mismatch never aliases.
        assert!(index.lookup(&hash, size + 1).is_none());
        let entry = index.lookup(&hash, size).unwrap().clone();
        assert!(verify_chunk(
            &entry,
            1,
            &data[crate::transfer::CHUNK_SIZE..]
        ));
        assert!(!verify_chunk(&entry, 1, b"tampered"));
        assert!(!verify_chunk(&entry, 99, b"x"));
        // Empty file hashes as one empty chunk.
        let (_, size, chunks) = hash_chunks_reader(std::io::Cursor::new(Vec::new())).unwrap();
        assert_eq!((size, chunks.len()), (0, 1));
        index.remove(&hash);
        assert!(index.is_empty());
    }

    #[test]
    fn multi_source_split_covers_once_and_reports_uncovered() {
        let missing = vec![ChunkRange { start: 0, end: 5 }];
        let holders = vec![
            HolderRanges {
                holder: "a".into(),
                held: vec![ChunkRange { start: 0, end: 3 }],
            },
            HolderRanges {
                holder: "b".into(),
                held: vec![ChunkRange { start: 2, end: 4 }],
            },
        ];
        let (assignments, uncovered) = plan_multi_source(&missing, &holders);
        assert_eq!(uncovered, vec![ChunkRange { start: 5, end: 5 }]);
        let mut all: Vec<u32> = assignments
            .iter()
            .flat_map(|a| expand_ranges(&a.ranges).unwrap())
            .collect();
        all.sort_unstable();
        assert_eq!(all, vec![0, 1, 2, 3, 4]); // exactly once each
        // Both holders share work (least-loaded), not a-only.
        assert!(assignments.iter().all(|a| !a.ranges.is_empty()));
        assert_eq!(assignments.len(), 2);
    }

    #[test]
    fn conflict_name_and_auto_accept_and_retry() {
        let taken = ["report.pdf", "report (1).pdf", "archive"];
        assert_eq!(
            conflict_free_name("report.pdf", &|n| taken.contains(&n)),
            "report (2).pdf"
        );
        assert_eq!(
            conflict_free_name("archive", &|n| taken.contains(&n)),
            "archive (1)"
        );
        assert_eq!(conflict_free_name("new.txt", &|_| false), "new.txt");
        assert!(auto_accept(10, Some(10)));
        assert!(!auto_accept(11, Some(10)));
        assert!(!auto_accept(0, None));
        assert!(auto_accept(u64::MAX, Some(u64::MAX)));
        assert!(waiting_retry_due(TransferPhase::Offered, true));
        assert!(waiting_retry_due(TransferPhase::Active, true));
        assert!(!waiting_retry_due(TransferPhase::Paused, true));
        assert!(!waiting_retry_due(TransferPhase::Offered, false));
    }

    #[test]
    fn already_have_and_holder_frames_round_trip() {
        let o = offer();
        let mut state = TransferControlState::new(o.clone());
        let frame = TransferControl::AlreadyHave {
            transfer_id: o.transfer_id,
            blake3_hex: o.blake3_hex.clone(),
        };
        let wire = frame.to_custom_frame().unwrap();
        assert_eq!(TransferControl::from_custom_frame(&wire).unwrap(), frame);
        state.apply(&frame).unwrap();
        assert_eq!(state.phase, TransferPhase::Complete);
        // Wrong-hash already-have is refused.
        let mut state = TransferControlState::new(o.clone());
        assert!(
            state
                .apply(&TransferControl::AlreadyHave {
                    transfer_id: o.transfer_id,
                    blake3_hex: "cd".repeat(32),
                })
                .is_err()
        );
        let fetch = TransferControl::Fetch {
            transfer_id: o.transfer_id,
            blake3_hex: o.blake3_hex.clone(),
            conversation_id: "g".into(),
            missing: vec![ChunkRange { start: 1, end: 2 }],
        };
        assert_eq!(state.apply(&fetch).unwrap(), vec![1, 2]);
    }
    #[test]
    fn slice9_r3_refused_never_falls_through_to_legacy() {
        assert_eq!(
            registration_decision(true, true),
            RegistrationDecision::Held
        );
        assert_eq!(
            registration_decision(false, true),
            RegistrationDecision::Legacy
        );
        assert_eq!(
            registration_decision(true, false),
            RegistrationDecision::Refused
        );
        assert_eq!(
            registration_decision(false, false),
            RegistrationDecision::Refused
        );
    }

    #[test]
    fn slice9_r3_coalesce_overflow_and_range_shape_and_planner_cap() {
        assert_eq!(
            coalesce_indexes(&[u32::MAX - 1, u32::MAX]),
            vec![ChunkRange {
                start: u32::MAX - 1,
                end: u32::MAX
            }]
        );
        assert!(validate_range_shape(&[ChunkRange { start: 2, end: 1 }]).is_err());
        assert!(
            validate_range_shape(&[
                ChunkRange { start: 0, end: 2 },
                ChunkRange { start: 2, end: 3 },
            ])
            .is_err()
        );
        let (assignments, uncovered) = plan_multi_source(
            &[ChunkRange {
                start: 0,
                end: u32::MAX,
            }],
            &[HolderRanges {
                holder: "a".into(),
                held: vec![ChunkRange {
                    start: 0,
                    end: u32::MAX,
                }],
            }],
        );
        assert_eq!(
            assignments,
            [] as [crate::transfer_control::HolderAssignment; 0]
        );
        assert_eq!(uncovered.len(), 1);
        // Malformed fetch frame is refused at parse.
        let bad = TransferControl::Fetch {
            transfer_id: Uuid::now_v7(),
            blake3_hex: "zz".into(),
            conversation_id: "not-a-uuid".into(),
            missing: vec![],
        };
        assert!(TransferControl::from_custom_frame(&bad.to_custom_frame().unwrap()).is_err());
    }
}
