//! Linked devices, Signal-style, with no server.
//!
//! Model: one identity (hybrid signing key) owns any number
//! of devices (no fixed limit, Jami-style; each added device
//! costs one more fan-out copy per message). The primary
//! device holds the
//! identity secret and signs the device list
//! ([`SignedDeviceList`]); every other device is a separate
//! endpoint with its own ratchet sessions
//! (`aether_crypto::MultiDeviceRatchet`, one session per peer
//! device — a sender encrypts a copy per recipient device).
//!
//! Linking: the primary shows a short-lived link code
//! ([`LinkedDeviceBook::begin_link`]); the new device proves it
//! saw the code by sending a [`LinkedDeviceFrame::LinkRequest`]
//! carrying only the code's hash. The primary approves
//! explicitly ([`LinkedDeviceBook::approve_link`]) — a correct
//! code alone never links anything — then broadcasts the new
//! signed list. Revocation is a new signed list with a higher
//! sequence; receivers accept a list only when the signature
//! verifies against the identity key AND the sequence is newer
//! than the one they hold, so a revoked device cannot replay
//! an old list to resurrect itself.
//!
//! Self-sync: sent messages, edits and deletes of our own
//! messages, delete-for-me of any message, read marks, the
//! answered-elsewhere call fact (a forked incoming call
//! answered here cancels the ring and the missed row on
//! every sibling), finished outgoing calls (the Calls
//! tab shows the dialled call on every device, not only
//! the one that dialled), finished incoming calls (a
//! device that never rang still shows the missed /
//! declined / completed row, badge included), call-
//! history deletions and clears (deleted history stays
//! deleted everywhere), composer drafts (half-typed
//! text follows the user between devices; sending or
//! clearing anywhere clears it everywhere), and identity-
//! level privacy settings (one privacy choice must not
//! silently differ by device), and chat organisation
//! (folders, per-chat mutes and archiving follow the
//! identity, not the device), and unread-chat reminder
//! timers (set on one device, read-cancels everywhere)
//! fan out to own devices as
//! [`LinkedDeviceFrame::SyncSent`] etc. over the per-device
//! ratchet; [`SyncDedupe`] makes re-delivery harmless, and
//! edit/delete application is idempotent and stale-safe, so
//! copies arriving in any order converge.
//!
//! Honest limits: there is no server directory, so a peer only
//! learns our device list from us (signed, over an existing
//! session or the invite). A device linked while a peer is
//! offline receives nothing until the peer next sees the new
//! list — the UI must not claim otherwise.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use aether_crypto::Identity;
use aether_crypto::hash::blake3_hex;
use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};

use crate::call_history::{CallHistoryTombstone, CallRecord, HistoryMedia};
use crate::drafts::StoryDraftMedia;
use crate::envelope::CustomFrame;
use crate::{MessagingError, Result};

/// `CustomFrame.kind` for linked-device frames.
pub const LINKED_DEVICE_KIND: &str = "linked_device";
/// A link code stays valid this long.
pub const LINK_CODE_TTL_MILLIS: u64 = 5 * 60 * 1_000;
/// Wrong-code attempts before the pending link is burned.
pub const LINK_CODE_MAX_ATTEMPTS: u32 = 5;
/// Current signing domain. V3 additionally binds each
/// device's identity fingerprint, so the primary-signed list
/// is the certificate that lets peers fetch that device's own
/// signed DHT announcement (identity/prekey record) and verify
/// it names the listed endpoint — Jami's per-device announce,
/// over public DHT. V2 excludes `last_active_millis`
/// from the signed bytes: activity is a local annotation the
/// holder updates without re-signing ([`LinkedDeviceBook::note_active`]),
/// and under v1 every such update silently invalidated the
/// list signature. Membership, names, platforms, link times
/// and the primary flag stay signed.
const DEVICE_LIST_DOMAIN: &[u8] = b"aether linked-device list v3";
/// Pre-v3 domain (no fingerprint binding). Verify-only.
const DEVICE_LIST_DOMAIN_V2: &[u8] = b"aether linked-device list v2";
/// Pre-v2 signing domain (bound `last_active_millis` too).
/// Verify-only, so lists signed by older builds still
/// verify; new signatures are always v2. Accepting both is
/// safe: each form still requires the identity's hybrid
/// signature, and the monotonic `seq` rule stops an old
/// v1 list replaying over a newer one.
const DEVICE_LIST_DOMAIN_V1: &[u8] = b"aether linked-device list v1";

/// One device belonging to an identity.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRecord {
    /// Endpoint id (hex) of this device.
    pub device_id: String,
    /// User-visible name, e.g. "Redmi 14C".
    pub name: String,
    /// "android" / "desktop" / free-form platform tag.
    pub platform: String,
    /// When the primary approved this device (Unix millis).
    pub linked_at_millis: u64,
    /// Last authenticated activity seen from it (Unix millis).
    pub last_active_millis: u64,
    /// The primary holds the identity secret; exactly one.
    pub primary: bool,
    /// This device's own identity fingerprint (64 hex), or
    /// empty for records linked before announcements existed.
    /// Primary-signed, so a peer can fetch the device's signed
    /// DHT identity record by fingerprint and check it names
    /// `device_id` before trusting it as that device's
    /// announcement. Empty = no announcement fetch, never a
    /// guessed one.
    #[serde(default)]
    pub fingerprint: String,
}

/// The identity-signed device list. `seq` only ever grows.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedDeviceList {
    /// Monotonic list version.
    pub seq: u64,
    /// Devices, primary first.
    pub devices: Vec<DeviceRecord>,
    /// Hybrid signature (hex) over [`Self::signing_bytes`].
    pub signature_hex: String,
}

impl SignedDeviceList {
    /// Canonical bytes the signature covers (v2: everything
    /// except the unsigned `last_active_millis` annotation).
    #[must_use]
    pub fn signing_bytes(seq: u64, devices: &[DeviceRecord]) -> Vec<u8> {
        Self::signing_bytes_domain(DEVICE_LIST_DOMAIN, seq, devices, false, true)
    }

    fn signing_bytes_domain(
        domain: &[u8],
        seq: u64,
        devices: &[DeviceRecord],
        bind_last_active: bool,
        bind_fingerprint: bool,
    ) -> Vec<u8> {
        let mut out = domain.to_vec();
        out.extend_from_slice(&seq.to_be_bytes());
        for d in devices {
            for field in [&d.device_id, &d.name, &d.platform] {
                out.extend_from_slice(
                    &u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes(),
                );
                out.extend_from_slice(field.as_bytes());
            }
            if bind_fingerprint {
                out.extend_from_slice(
                    &u32::try_from(d.fingerprint.len())
                        .unwrap_or(u32::MAX)
                        .to_be_bytes(),
                );
                out.extend_from_slice(d.fingerprint.as_bytes());
            }
            out.extend_from_slice(&d.linked_at_millis.to_be_bytes());
            if bind_last_active {
                out.extend_from_slice(&d.last_active_millis.to_be_bytes());
            }
            out.push(u8::from(d.primary));
        }
        out
    }

    /// Sign a list with the primary identity.
    #[must_use]
    pub fn sign(identity: &Identity, seq: u64, devices: Vec<DeviceRecord>) -> Self {
        let signature = identity.sign(&Self::signing_bytes(seq, &devices));
        Self {
            seq,
            devices,
            signature_hex: hex_encode(&signature.to_bytes()),
        }
    }

    /// Verify against the identity's public signing key.
    ///
    /// # Errors
    /// Malformed signature hex/bytes or signature mismatch.
    pub fn verify(&self, public: &HybridVerifyingKey) -> Result<()> {
        let bytes = hex_decode(&self.signature_hex)
            .ok_or_else(|| MessagingError::Invalid("bad device-list signature".into()))?;
        let signature = HybridSignature::from_bytes(&bytes)
            .map_err(|e| MessagingError::Invalid(format!("bad device-list signature: {e}")))?;
        HybridSigningKeypair::verify(
            public,
            &Self::signing_bytes(self.seq, &self.devices),
            &signature,
        )
        .or_else(|_| {
            // Legacy v2 form (no fingerprint binding).
            HybridSigningKeypair::verify(
                public,
                &Self::signing_bytes_domain(
                    DEVICE_LIST_DOMAIN_V2,
                    self.seq,
                    &self.devices,
                    false,
                    false,
                ),
                &signature,
            )
        })
        .or_else(|_| {
            // Legacy v1 form (see DEVICE_LIST_DOMAIN_V1).
            HybridSigningKeypair::verify(
                public,
                &Self::signing_bytes_domain(
                    DEVICE_LIST_DOMAIN_V1,
                    self.seq,
                    &self.devices,
                    true,
                    false,
                ),
                &signature,
            )
        })
        .map_err(|e| MessagingError::Invalid(format!("device list verification failed: {e}")))
    }

    /// Structural sanity: at least one device (no fixed count
    /// limit), exactly one primary, no duplicate ids, and
    /// bounded field lengths so a signed-but-hostile list
    /// cannot plant megabyte names in the store/UI. Checked
    /// before any list is applied.
    #[must_use]
    pub fn is_sane(&self) -> bool {
        !self.devices.is_empty()
            && self.devices.iter().filter(|d| d.primary).count() == 1
            && self.devices.iter().all(|d| {
                !d.device_id.is_empty()
                    && d.device_id.len() <= 128
                    && d.name.len() <= 128
                    && d.platform.len() <= 64
                    && (d.fingerprint.is_empty()
                        || (d.fingerprint.len() == 64
                            && d.fingerprint.bytes().all(|b| b.is_ascii_hexdigit())))
            })
            && {
                let mut seen = BTreeSet::new();
                self.devices.iter().all(|d| seen.insert(&d.device_id))
            }
    }
}

/// Identity-level privacy choices synced between own
/// devices. Deliberately excludes device-local security
/// and network consent: app-lock PIN/biometric, notification
/// permission/state, DHT/STUN/relay/TURN configuration and
/// credentials, and peer-relay volunteering stay on the
/// device where the user chose them. Always-relay is here
/// because a sibling left direct would leak the identity's
/// IP in calls; TURN credentials themselves are not synced,
/// so a sibling without TURN fails closed instead.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools)]
// Independent user toggles, not a state machine.
pub struct PrivacySettingsSync {
    /// Send read receipts (reciprocity applies).
    pub read_receipts: bool,
    /// Send typing indicators (reciprocity applies).
    pub typing_indicators: bool,
    /// `everyone` | `contacts_only` | `hidden`.
    pub presence_privacy: String,
    /// `contacts` | `hidden`.
    pub story_privacy: String,
    /// Send story view receipts.
    pub story_view_receipts: bool,
    /// `everyone` | `contacts_only` | `nobody`.
    pub username_privacy: String,
    /// Strip outgoing media metadata.
    pub strip_media_metadata: bool,
    /// Rename outgoing attachments generically.
    pub rename_attachments: bool,
    /// Cover-traffic level: 0 off, 1 light, 2 standard.
    pub cover_traffic: u8,
    /// Clipboard auto-clear seconds: 0 never, else
    /// 15 | 30 | 60 | 120 | 300.
    pub clipboard_clear_secs: u32,
    /// Relay-only calls (fail closed without TURN).
    pub always_relay_calls: bool,
    /// Block screenshots/screen recording where supported.
    pub screenshot_block: bool,
    /// Ask the keyboard not to learn typed text.
    pub incognito_keyboard: bool,
}

impl PrivacySettingsSync {
    /// Exact-shape validation. Unknown enum/range values
    /// refuse the whole snapshot rather than silently
    /// weakening (or inventing) a privacy choice.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        matches!(
            self.presence_privacy.as_str(),
            "everyone" | "contacts_only" | "hidden"
        ) && matches!(self.story_privacy.as_str(), "contacts" | "hidden")
            && matches!(
                self.username_privacy.as_str(),
                "everyone" | "contacts_only" | "nobody"
            )
            && self.cover_traffic <= 2
            && matches!(self.clipboard_clear_secs, 0 | 15 | 30 | 60 | 120 | 300)
    }
}

/// Wire frames, ratchet-encrypted via [`CustomFrame`].
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LinkedDeviceFrame {
    /// New device → primary: "I saw the code, link me."
    LinkRequest {
        /// The requesting device.
        device: DeviceRecord,
        /// BLAKE3 hex of the link code (never the code itself).
        code_hash: String,
    },
    /// Primary → everyone: the new signed list (approve/revoke).
    DeviceList {
        /// Signed list, higher `seq` wins.
        list: SignedDeviceList,
    },
    /// Own device → own devices: a message we sent, for sync.
    SyncSent {
        /// Conversation the message went to.
        conversation_id: String,
        /// Message id (dedupe key).
        message_id: String,
        /// Message body.
        body: String,
        /// Send time (Unix millis).
        sent_at_millis: u64,
        /// Quoted message id, when the sent message was a
        /// reply. `#[serde(default)]` so sync frames from
        /// older builds still parse.
        #[serde(default)]
        reply_to: Option<String>,
        /// Disappearing-message expiry (Unix millis), when
        /// the conversation timer was on. Without this the
        /// synced copy on our other devices never expired
        /// while the original did. `#[serde(default)]` for
        /// older builds.
        #[serde(default)]
        expires_at_millis: Option<u64>,
        /// Forwarded-from attribution JSON, when forwarded.
        /// `#[serde(default)]` for older builds.
        #[serde(default)]
        forwarded_from: Option<String>,
    },
    /// Own device → own devices: we edited one of our own
    /// messages. Carries the same fields as the peer-facing
    /// edit frame; the receiver applies it only to a message
    /// stored as ours, so a sync copy can never rewrite a
    /// peer's message.
    SyncEdit {
        /// Conversation the message is in.
        conversation_id: String,
        /// Message being edited.
        message_id: String,
        /// New body (text or caption).
        new_body: String,
        /// Edit time (Unix millis); older edits never
        /// overwrite newer ones.
        edited_millis: u64,
    },
    /// Own device → own devices: we deleted one of our own
    /// messages for everyone. The receiver tombstones its
    /// copy; a peer's message is never tombstoned by sync.
    SyncDelete {
        /// Conversation the message is in.
        conversation_id: String,
        /// Message being deleted.
        message_id: String,
        /// Delete time (Unix millis).
        deleted_millis: u64,
    },
    /// Own device → own devices: we deleted a message for
    /// ourselves only. Unlike [`Self::SyncDelete`] this works
    /// for anyone's message (own or a peer's): the receiver
    /// removes its local copy outright, no tombstone, and
    /// nothing is ever sent to the peer — their copy stays.
    /// Only trusted from an own device in our signed list;
    /// a peer sending this frame must be dropped, or anyone
    /// could delete messages from our devices.
    SyncDeleteForMe {
        /// Conversation the message is in.
        conversation_id: String,
        /// Message being deleted locally.
        message_id: String,
        /// Delete time (Unix millis).
        deleted_millis: u64,
    },
    /// Own device → own devices: conversation read up to here.
    SyncRead {
        /// Conversation read.
        conversation_id: String,
        /// Read-up-to time (Unix millis).
        read_up_to_millis: u64,
    },
    /// Own device → own devices: a contact-book entry
    /// changed here (request sent, accepted, declined,
    /// blocked). Accept is per identity: accepting on the
    /// phone must unlock the tablet without a second
    /// accept, and blocking anywhere blocks everywhere.
    /// Applied last-writer-wins by `updated_millis`.
    SyncContact {
        /// The synced entry.
        entry: crate::contact::ContactEntry,
    },
    /// Own device -> own devices: saved + recent search
    /// book snapshot (JSON). Search terms are as sensitive
    /// as message text, so this rides the ratchet like
    /// every sync frame and is only trusted from an own
    /// device in our signed list. The receiver merges
    /// per entry (last-writer-wins + tombstones), never
    /// whole-book replace, so concurrent edits on two
    /// devices converge instead of clobbering.
    SyncSearchHistory {
        /// Serialised search-history book.
        book_json: String,
        /// Snapshot time (Unix millis).
        updated_millis: u64,
    },
    /// Own device → own devices: "I answered this incoming
    /// call" (call forking rang every device; this one
    /// won). Siblings cancel their ring without telling
    /// the caller anything and record the call as
    /// answered-elsewhere, never missed — including when
    /// the caller-cancel already landed as a missed row
    /// (that row upgrades) or this device never rang (the
    /// row inserts, so history agrees everywhere). Only
    /// trusted from an own device in our signed list: a
    /// peer sending this could otherwise silence our ring
    /// and rewrite our history.
    SyncCallAnswered {
        /// Call id (shared for group calls; the answering
        /// device's history id for 1:1, whose rows are
        /// minted per device and matched by peer + window).
        call_id: String,
        /// Caller (1:1) or host (group) peer id.
        peer_id: String,
        /// Display-name snapshot from the answering device.
        display_name: String,
        /// Group conversation id for a group call.
        group_id: Option<String>,
        /// Audio or video.
        media: HistoryMedia,
        /// Ring start on the answering device (Unix millis).
        started_millis: u64,
        /// When this device answered (Unix millis).
        answered_millis: u64,
    },
    /// Own device → own devices: an outgoing call placed
    /// here finished (1:1 dialled, or a group call hosted
    /// here), with its final history record. Siblings
    /// record the same row — outcome, real duration,
    /// seen, never badged — so call history agrees on
    /// every device. Also resent as a backlog when a new
    /// device is linked; application is idempotent by
    /// call id and refuses anything an outgoing call
    /// cannot be (see
    /// `CallHistoryBook::apply_synced_outgoing`). Only
    /// trusted from an own device in our signed list: a
    /// peer sending this could otherwise plant call
    /// history on our devices.
    SyncOutgoingCall {
        /// The finished outgoing call's history record.
        record: CallRecord,
    },
    /// Own device → own devices: an incoming call that
    /// finished here (missed / declined / completed /
    /// failed / answered-elsewhere), with its final
    /// history record. Siblings that never rang record
    /// the same row — a missed call badges there too —
    /// and siblings that did ring merge their per-device
    /// copy by outcome rank (see
    /// `CallHistoryBook::apply_synced_incoming`). Also
    /// resent as a backlog when a new device is linked,
    /// and re-sent with `seen = true` when the user
    /// looks at the missed call here, so the badge
    /// clears everywhere. Only trusted from an own
    /// device in our signed list: a peer sending this
    /// could otherwise plant missed-call rows and badge
    /// state on our devices.
    SyncIncomingCall {
        /// The finished incoming call's history record.
        record: CallRecord,
    },
    /// Own device → own devices: the user deleted one
    /// call-history row here. Siblings remove their copy
    /// (exact id, or the per-device-id 1:1 incoming copy
    /// matched by caller + media + start window) and
    /// keep the tombstone, so a later backlog resend
    /// cannot resurrect the row. Also resent in the
    /// link-approval backlog, before the records. Only
    /// trusted from an own device in our signed list: a
    /// peer sending this could otherwise erase our call
    /// history.
    SyncCallHistoryDelete {
        /// The deleted row's tombstone.
        tombstone: CallHistoryTombstone,
    },
    /// Own device → own devices: the user cleared call
    /// history here. Siblings drop every row that had
    /// ended by `cleared_millis` and raise their clear
    /// watermark, so cleared history cannot resurrect
    /// from a backlog; a call still in progress at clear
    /// time survives. Also resent in the link-approval
    /// backlog. Only trusted from an own device in our
    /// signed list, for the same reason as
    /// [`Self::SyncCallHistoryDelete`].
    SyncCallHistoryClear {
        /// When history was cleared (Unix millis).
        cleared_millis: u64,
    },
    /// Own device → own devices: the composer draft for one
    /// conversation changed here. An empty `body` is the
    /// clear tombstone (sent, or erased): receivers merge
    /// last-writer-wins by `updated_millis`, so a stale
    /// copy can never resurrect sent text. Draft text is
    /// unsent plaintext, as sensitive as message text, so
    /// this rides the ratchet like every sync frame and is
    /// only trusted from an own device in our signed list:
    /// a peer sending this could otherwise plant text in
    /// our composer. `peer_id` names the other side of a
    /// direct chat by canonical identity, because each
    /// device may hold the direct conversation under a
    /// different local id; group/channel/saved drafts key
    /// on the shared `conversation_id` alone.
    SyncDraft {
        /// Conversation the draft belongs to (sender side).
        conversation_id: String,
        /// "direct" / "group" / "channel" / "saved".
        conversation_kind: String,
        /// Canonical peer identity for a direct chat.
        peer_id: Option<String>,
        /// Draft text; empty means cleared.
        body: String,
        /// Edit/clear time (Unix millis); newer wins.
        updated_millis: u64,
    },
    /// Own device -> own devices: identity-level privacy
    /// settings snapshot. Last-writer-wins by
    /// `updated_millis`; receivers validate the exact shape
    /// and never echo. Only trusted from an own device in
    /// our signed list: a peer sending this could otherwise
    /// weaken read/typing/presence/story privacy, disable
    /// metadata stripping, or turn always-relay off and
    /// expose this device's IP in calls.
    /// Own device → own devices: the story-composer draft
    /// changed here. An empty `body` is the clear tombstone
    /// (posted or discarded): receivers merge
    /// last-writer-wins by `updated_millis`, so a stale copy
    /// can never resurrect a story already posted. Draft
    /// text is unsent plaintext, so this rides the ratchet
    /// and is only trusted from an own device in our signed
    /// list: a peer sending this could otherwise plant text
    /// in, or erase text from, our story composer.
    SyncStoryDraft {
        /// Draft text/caption; empty with no media means
        /// cleared.
        body: String,
        /// Background colour index.
        color_index: u8,
        /// Staged photo/video descriptor + preview, when
        /// the draft is a media story. The bytes stay on
        /// the picking device; receivers show the preview
        /// and caption but cannot post the original.
        /// `serde(default)`: pre-media frames still parse,
        /// and older builds ignore the field.
        #[serde(default)]
        media: Option<StoryDraftMedia>,
        /// Edit/clear time (Unix millis); newer wins.
        updated_millis: u64,
    },
    SyncPrivacySettings {
        /// The privacy snapshot.
        settings: PrivacySettingsSync,
        /// Local change time (Unix millis); newer wins.
        /// Zero only for a pre-sync snapshot sent at link
        /// approval to a device that has never synced.
        updated_millis: u64,
    },
    /// Own device -> own devices: folder / mute / archive
    /// organisation book snapshot (JSON; see
    /// `crate::chat_organization`). Folder names and which
    /// chats are muted/archived are private organisation,
    /// so this rides the ratchet like every sync frame and
    /// is only trusted from an own device in our signed
    /// list: a peer sending this could otherwise reorganise
    /// our chat list, silence chats, or archive them away.
    /// Receivers merge per entry (last-writer-wins +
    /// tombstones), never whole-book replace.
    SyncChatOrganization {
        /// Serialised organisation book.
        book_json: String,
        /// Snapshot time (Unix millis).
        updated_millis: u64,
    },
    /// Own device -> own devices: read / unread state
    /// book snapshot (JSON; see `crate::read_state`).
    /// Conversations are named canonically and each entry
    /// carries a read watermark plus manual-unread flag,
    /// replacing the raw-local-id `SyncRead` (kept for
    /// older builds). Only trusted from an own device in
    /// our signed list: a peer sending this could
    /// otherwise clear our badges or mark chats unread.
    /// Receivers merge per entry, never whole-book replace.
    SyncReadState {
        /// Serialised read-state book.
        book_json: String,
        /// Snapshot time (Unix millis).
        updated_millis: u64,
    },
    /// Own device -> own devices: unread-chat reminder
    /// timer book snapshot (JSON; see
    /// `crate::unread_reminders`). Which chats the user
    /// asked to be reminded about, and when, is private,
    /// so this rides the ratchet like every sync frame
    /// and is only trusted from an own device in our
    /// signed list: a peer sending this could otherwise
    /// plant reminder notifications on our devices or
    /// cancel real ones. Receivers merge per entry
    /// (last-writer-wins + cancel tombstones), never
    /// whole-book replace, and never echo. Firing is
    /// device-local: the entry stays until a read or
    /// cancel tombstones it.
    SyncUnreadReminders {
        /// Serialised reminder book.
        book_json: String,
        /// Snapshot time (Unix millis).
        updated_millis: u64,
    },
    /// Own device -> own devices: notification-profile sync
    /// book snapshot (JSON; see
    /// `crate::notification_profiles`). OPT-IN on both
    /// sides: profiles are device-local by default, a
    /// device only sends after the user turns sync on
    /// there, and a device that has not turned it on drops
    /// this frame unstored — a sibling can never silently
    /// start silencing this device. Profile names and
    /// allowed-exception chats are private, so this rides
    /// the ratchet and is only trusted from an own device
    /// in our signed list: a peer sending this could
    /// otherwise silence our notifications and calls.
    /// Receivers merge per profile (last-writer-wins +
    /// tombstones) and never echo, except the one reply a
    /// `request_reply` snapshot asks for when a device
    /// first opts in, so both books converge then.
    SyncNotificationProfiles {
        /// Serialised sync book.
        book_json: String,
        /// Ask an opted-in receiver to send its merged book
        /// back once (opt-in enable / convergence).
        #[serde(default)]
        request_reply: bool,
    },
}

// Sync frames carry plaintext bodies: Debug shows variant + byte
// length only, Drop zeroizes body/new_body.
impl fmt::Debug for LinkedDeviceFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, bytes) = match self {
            Self::LinkRequest { .. } => ("LinkRequest", 0),
            Self::DeviceList { .. } => ("DeviceList", 0),
            Self::SyncSent { body, .. } => ("SyncSent", body.len()),
            Self::SyncEdit { new_body, .. } => ("SyncEdit", new_body.len()),
            Self::SyncDelete { .. } => ("SyncDelete", 0),
            Self::SyncDeleteForMe { .. } => ("SyncDeleteForMe", 0),
            Self::SyncRead { .. } => ("SyncRead", 0),
            Self::SyncContact { .. } => ("SyncContact", 0),
            Self::SyncSearchHistory { book_json, .. } => ("SyncSearchHistory", book_json.len()),
            Self::SyncCallAnswered { .. } => ("SyncCallAnswered", 0),
            Self::SyncOutgoingCall { record } => ("SyncOutgoingCall", record.display_name.len()),
            Self::SyncIncomingCall { record } => ("SyncIncomingCall", record.display_name.len()),
            Self::SyncCallHistoryDelete { .. } => ("SyncCallHistoryDelete", 0),
            Self::SyncCallHistoryClear { .. } => ("SyncCallHistoryClear", 0),
            Self::SyncDraft { body, .. } => ("SyncDraft", body.len()),
            Self::SyncStoryDraft { body, .. } => ("SyncStoryDraft", body.len()),
            Self::SyncPrivacySettings { .. } => ("SyncPrivacySettings", 0),
            Self::SyncChatOrganization { book_json, .. } => {
                ("SyncChatOrganization", book_json.len())
            }
            Self::SyncReadState { book_json, .. } => ("SyncReadState", book_json.len()),
            Self::SyncNotificationProfiles { book_json, .. } => {
                ("SyncNotificationProfiles", book_json.len())
            }
            Self::SyncUnreadReminders { book_json, .. } => ("SyncUnreadReminders", book_json.len()),
        };
        write!(f, "LinkedDeviceFrame::{name}([{bytes} bytes redacted])")
    }
}
impl Drop for LinkedDeviceFrame {
    fn drop(&mut self) {
        match self {
            Self::SyncSent { body, .. }
            | Self::SyncDraft { body, .. }
            | Self::SyncStoryDraft { body, .. } => body.zeroize(),
            Self::SyncEdit { new_body, .. } => new_body.zeroize(),
            Self::SyncSearchHistory { book_json, .. }
            | Self::SyncChatOrganization { book_json, .. }
            | Self::SyncReadState { book_json, .. }
            | Self::SyncNotificationProfiles { book_json, .. }
            | Self::SyncUnreadReminders { book_json, .. } => book_json.zeroize(),
            _ => {}
        }
    }
}

impl LinkedDeviceFrame {
    /// Wrap for the ratchet custom-frame passthrough.
    ///
    /// # Errors
    /// Serialisation failure (should not happen).
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: LINKED_DEVICE_KIND.to_string(),
            payload_json: serde_json::to_string(self)?,
        })
    }

    /// Parse a custom frame; `None` for other kinds/malformed.
    #[must_use]
    pub fn from_custom_frame(frame: &CustomFrame) -> Option<Self> {
        if frame.kind != LINKED_DEVICE_KIND {
            return None;
        }
        serde_json::from_str(&frame.payload_json).ok()
    }
}

/// A pending link awaiting primary approval.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingLink {
    /// Hash of the code the primary displayed.
    pub code_hash: String,
    /// When the code expires (Unix millis).
    pub expires_at_millis: u64,
    /// Wrong-code attempts so far.
    pub attempts: u32,
    /// Device that presented the correct code, awaiting approval.
    pub requesting: Option<DeviceRecord>,
}

/// Why a link step was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkRefusal {
    /// No link in progress, or it expired/was burned.
    NoPendingLink,
    /// Code hash did not match.
    WrongCode,
    /// Legacy refusal kept for wire/API compatibility; no
    /// fixed device limit exists, so this is never returned.
    DeviceCapReached,
    /// Device id already linked.
    AlreadyLinked,
    /// Nobody is waiting for approval.
    NothingToApprove,
    /// The primary cannot unlink itself.
    CannotUnlinkPrimary,
    /// No such device.
    UnknownDevice,
    /// Another device already presented the correct code and
    /// is parked for approval; it cannot be silently swapped
    /// for a different device before the user approves.
    ApprovalPending,
    /// The requesting device record is malformed (empty or
    /// oversized id/name/platform).
    InvalidDevice,
    /// Link code shorter than 8 characters: too little
    /// entropy for the online-guessing budget.
    WeakCode,
}

/// Our own device book: current signed list + pending link.
/// Persisted by the app in the encrypted store.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkedDeviceBook {
    /// Current list (signed by the primary; on a secondary this
    /// is the newest verified list received).
    pub list: SignedDeviceList,
    /// In-progress link, primary side only.
    pub pending: Option<PendingLink>,
}

impl LinkedDeviceBook {
    /// Fresh book for a brand-new primary device.
    #[must_use]
    pub fn new_primary(identity: &Identity, own: DeviceRecord) -> Self {
        let mut own = own;
        own.primary = true;
        Self {
            list: SignedDeviceList::sign(identity, 1, vec![own]),
            pending: None,
        }
    }

    /// Start linking: returns the code to display (the book
    /// keeps only its hash). Caller supplies fresh randomness
    /// as 8 decimal digits worth of entropy via `code`.
    ///
    /// # Errors
    pub fn begin_link(
        &mut self,
        code: &str,
        now_millis: u64,
    ) -> std::result::Result<(), LinkRefusal> {
        if code.chars().count() < 8 {
            return Err(LinkRefusal::WeakCode);
        }
        self.pending = Some(PendingLink {
            code_hash: blake3_hex(code.as_bytes()),
            expires_at_millis: now_millis + LINK_CODE_TTL_MILLIS,
            attempts: 0,
            requesting: None,
        });
        Ok(())
    }

    /// A device presented a code hash. Correct code parks the
    /// device for explicit approval; it does NOT link yet.
    ///
    /// # Errors
    /// See [`LinkRefusal`]; wrong codes burn the pending link
    /// after [`LINK_CODE_MAX_ATTEMPTS`].
    pub fn present_code(
        &mut self,
        device: DeviceRecord,
        code_hash: &str,
        now_millis: u64,
    ) -> std::result::Result<(), LinkRefusal> {
        let Some(pending) = &mut self.pending else {
            return Err(LinkRefusal::NoPendingLink);
        };
        if now_millis > pending.expires_at_millis {
            self.pending = None;
            return Err(LinkRefusal::NoPendingLink);
        }
        if !constant_time_eq(code_hash.as_bytes(), pending.code_hash.as_bytes()) {
            pending.attempts += 1;
            if pending.attempts >= LINK_CODE_MAX_ATTEMPTS {
                self.pending = None;
            }
            return Err(LinkRefusal::WrongCode);
        }
        if device.device_id.is_empty()
            || device.device_id.len() > 128
            || device.name.len() > 128
            || device.platform.len() > 64
            || !(device.fingerprint.is_empty()
                || (device.fingerprint.len() == 64
                    && device.fingerprint.bytes().all(|b| b.is_ascii_hexdigit())))
        {
            return Err(LinkRefusal::InvalidDevice);
        }
        if self
            .list
            .devices
            .iter()
            .any(|d| d.device_id == device.device_id)
        {
            return Err(LinkRefusal::AlreadyLinked);
        }
        // First device to present the correct code parks for
        // approval and cannot be swapped: a second presenter
        // (shoulder-surfed code, race against the user's
        // approval tap) must not silently replace the device
        // the user is about to approve. The parked device
        // itself may re-present (retry) idempotently.
        if let Some(parked) = &pending.requesting
            && parked.device_id != device.device_id
        {
            return Err(LinkRefusal::ApprovalPending);
        }
        pending.requesting = Some(device);
        Ok(())
    }

    /// Primary approves the parked device: new signed list.
    ///
    /// # Errors
    /// [`LinkRefusal::NothingToApprove`].
    pub fn approve_link(
        &mut self,
        identity: &Identity,
        now_millis: u64,
    ) -> std::result::Result<SignedDeviceList, LinkRefusal> {
        let Some(pending) = self.pending.take() else {
            return Err(LinkRefusal::NothingToApprove);
        };
        let Some(mut device) = pending.requesting else {
            return Err(LinkRefusal::NothingToApprove);
        };
        if now_millis > pending.expires_at_millis {
            return Err(LinkRefusal::NoPendingLink);
        }
        device.primary = false;
        device.linked_at_millis = now_millis;
        device.last_active_millis = now_millis;
        let mut devices = self.list.devices.clone();
        devices.push(device);
        self.list = SignedDeviceList::sign(identity, self.list.seq + 1, devices);
        Ok(self.list.clone())
    }

    /// Primary revokes a device: new signed list without it.
    /// Its ratchet sessions must be dropped by the caller.
    ///
    /// # Errors
    /// Primary/unknown device.
    pub fn unlink(
        &mut self,
        identity: &Identity,
        device_id: &str,
    ) -> std::result::Result<SignedDeviceList, LinkRefusal> {
        let Some(record) = self.list.devices.iter().find(|d| d.device_id == device_id) else {
            return Err(LinkRefusal::UnknownDevice);
        };
        if record.primary {
            return Err(LinkRefusal::CannotUnlinkPrimary);
        }
        let devices: Vec<_> = self
            .list
            .devices
            .iter()
            .filter(|d| d.device_id != device_id)
            .cloned()
            .collect();
        self.list = SignedDeviceList::sign(identity, self.list.seq + 1, devices);
        Ok(self.list.clone())
    }

    /// Apply a received list (peer telling us their devices, or
    /// primary telling us ours): signature + sanity + newer seq
    /// or it is ignored. Returns true when applied.
    pub fn apply_remote_list(
        &mut self,
        list: SignedDeviceList,
        public: &HybridVerifyingKey,
    ) -> bool {
        if list.seq <= self.list.seq || !list.is_sane() || list.verify(public).is_err() {
            return false;
        }
        self.list = list;
        true
    }

    /// Note authenticated activity from a linked device.
    /// `last_active_millis` is an unsigned annotation (v2
    /// signing bytes exclude it), so this never invalidates
    /// the list signature and needs no re-sign or `seq` bump.
    pub fn note_active(&mut self, device_id: &str, now_millis: u64) {
        if let Some(d) = self
            .list
            .devices
            .iter_mut()
            .find(|d| d.device_id == device_id)
        {
            d.last_active_millis = d.last_active_millis.max(now_millis);
        }
    }
}

/// Dedupe for self-sync frames (bounded).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncDedupe {
    seen: BTreeSet<String>,
}

impl SyncDedupe {
    /// True the first time a message id is seen.
    pub fn first_time(&mut self, message_id: &str) -> bool {
        if self.seen.len() >= 1_000_000 {
            self.seen.clear();
        }
        self.seen.insert(message_id.to_string())
    }
}

/// Constant-time byte equality for the link-code hash
/// comparison (lengths are public: hex BLAKE3 is 64 chars).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(id: &str) -> DeviceRecord {
        DeviceRecord {
            device_id: id.into(),
            name: format!("dev-{id}"),
            platform: "android".into(),
            linked_at_millis: 0,
            last_active_millis: 0,
            primary: false,
            fingerprint: String::new(),
        }
    }

    #[test]
    fn link_approve_unlink_signed_and_seq_grows() {
        let identity = Identity::generate();
        let mut book = LinkedDeviceBook::new_primary(&identity, device("aa"));
        book.begin_link("12345678", 1_000).unwrap();
        // Wrong code never parks a device.
        assert_eq!(
            book.present_code(device("bb"), &blake3_hex(b"00000000"), 1_100),
            Err(LinkRefusal::WrongCode)
        );
        book.present_code(device("bb"), &blake3_hex(b"12345678"), 1_200)
            .unwrap();
        // Correct code alone did not link: still one device.
        assert_eq!(book.list.devices.len(), 1);
        let list = book.approve_link(&identity, 1_300).unwrap();
        assert_eq!(list.devices.len(), 2);
        list.verify(&identity.signing_public()).unwrap();
        // Primary cannot unlink itself; secondary can be revoked.
        assert_eq!(
            book.unlink(&identity, "aa"),
            Err(LinkRefusal::CannotUnlinkPrimary)
        );
        let list = book.unlink(&identity, "bb").unwrap();
        assert_eq!(list.devices.len(), 1);
        assert!(list.seq > 2);
    }

    #[test]
    fn replayed_or_forged_list_rejected() {
        let identity = Identity::generate();
        let other = Identity::generate();
        let mut book = LinkedDeviceBook::new_primary(&identity, device("aa"));
        let old = book.list.clone();
        book.begin_link("12345678", 0).unwrap();
        book.present_code(device("bb"), &blake3_hex(b"12345678"), 1)
            .unwrap();
        book.approve_link(&identity, 2).unwrap();
        // Replay of the pre-link list: older seq, ignored.
        assert!(!book.apply_remote_list(old, &identity.signing_public()));
        // Forged list signed by another identity, higher seq.
        let forged = SignedDeviceList::sign(&other, 99, vec![device("aa"), device("evil")]);
        assert!(!book.apply_remote_list(forged, &identity.signing_public()));
        assert_eq!(book.list.devices.len(), 2);
    }

    #[test]
    fn code_burns_after_attempts_and_expires() {
        let identity = Identity::generate();
        let mut book = LinkedDeviceBook::new_primary(&identity, device("aa"));
        book.begin_link("12345678", 0).unwrap();
        for _ in 0..LINK_CODE_MAX_ATTEMPTS {
            let _ = book.present_code(device("bb"), &blake3_hex(b"nope"), 1);
        }
        assert_eq!(
            book.present_code(device("bb"), &blake3_hex(b"12345678"), 2),
            Err(LinkRefusal::NoPendingLink)
        );
        book.begin_link("12345678", 0).unwrap();
        assert_eq!(
            book.present_code(
                device("bb"),
                &blake3_hex(b"12345678"),
                LINK_CODE_TTL_MILLIS + 1
            ),
            Err(LinkRefusal::NoPendingLink)
        );
    }

    #[test]
    fn parked_device_cannot_be_swapped_and_weak_code_refused() {
        let identity = Identity::generate();
        let mut book = LinkedDeviceBook::new_primary(&identity, device("aa"));
        assert_eq!(book.begin_link("1234567", 0), Err(LinkRefusal::WeakCode));
        book.begin_link("12345678", 0).unwrap();
        book.present_code(device("bb"), &blake3_hex(b"12345678"), 1)
            .unwrap();
        // A second device with the same code cannot replace
        // the parked one; the parked device may retry.
        assert_eq!(
            book.present_code(device("cc"), &blake3_hex(b"12345678"), 2),
            Err(LinkRefusal::ApprovalPending)
        );
        book.present_code(device("bb"), &blake3_hex(b"12345678"), 3)
            .unwrap();
        let list = book.approve_link(&identity, 4).unwrap();
        assert!(list.devices.iter().any(|d| d.device_id == "bb"));
        assert!(!list.devices.iter().any(|d| d.device_id == "cc"));
    }

    #[test]
    fn note_active_keeps_signature_and_legacy_v1_list_verifies() {
        let identity = Identity::generate();
        let mut book = LinkedDeviceBook::new_primary(&identity, device("aa"));
        book.note_active("aa", 999_999);
        book.list.verify(&identity.signing_public()).unwrap();
        // A list signed in the legacy v1 form (last_active
        // bound) still verifies; tampering with membership
        // under either form does not.
        let devices = vec![device("aa"), device("bb")];
        let legacy_sig = identity.sign(&SignedDeviceList::signing_bytes_domain(
            DEVICE_LIST_DOMAIN_V1,
            7,
            &devices,
            true,
            false,
        ));
        let legacy = SignedDeviceList {
            seq: 7,
            devices,
            signature_hex: hex_encode(&legacy_sig.to_bytes()),
        };
        legacy.verify(&identity.signing_public()).unwrap();
        let mut tampered = legacy.clone();
        tampered.devices[1].device_id = "evil".into();
        assert!(tampered.verify(&identity.signing_public()).is_err());
        // V3 binds the announcement fingerprint: swapping it
        // under a current signature fails verification.
        let mut current = SignedDeviceList::sign(&identity, 8, vec![device("aa")]);
        current.devices[0].fingerprint = "ab".repeat(32);
        assert!(current.verify(&identity.signing_public()).is_err());
        // Insane field lengths are refused structurally.
        let mut insane = legacy;
        insane.devices[0].name = "x".repeat(129);
        assert!(!insane.is_sane());
    }

    #[test]
    #[expect(clippy::too_many_lines)]
    fn frame_round_trip_and_sync_dedupe() {
        let frame = LinkedDeviceFrame::SyncSent {
            conversation_id: "c1".into(),
            message_id: "m1".into(),
            body: "hi".into(),
            sent_at_millis: 5,
            reply_to: Some("m0".into()),
            expires_at_millis: Some(99),
            forwarded_from: None,
        };
        let custom = frame.to_custom_frame().unwrap();
        assert_eq!(LinkedDeviceFrame::from_custom_frame(&custom), Some(frame));
        for frame in [
            LinkedDeviceFrame::SyncEdit {
                conversation_id: "c1".into(),
                message_id: "m1".into(),
                new_body: "hi, edited".into(),
                edited_millis: 6,
            },
            LinkedDeviceFrame::SyncDelete {
                conversation_id: "c1".into(),
                message_id: "m1".into(),
                deleted_millis: 7,
            },
            LinkedDeviceFrame::SyncDeleteForMe {
                conversation_id: "c1".into(),
                message_id: "m2".into(),
                deleted_millis: 8,
            },
            LinkedDeviceFrame::SyncDraft {
                conversation_id: "c1".into(),
                conversation_kind: "direct".into(),
                peer_id: Some("bob".into()),
                body: "half typed".into(),
                updated_millis: 42,
            },
            LinkedDeviceFrame::SyncOutgoingCall {
                record: CallRecord {
                    id: uuid::Uuid::from_u128(9),
                    peer_id: "peer".into(),
                    display_name: "Peer".into(),
                    group_id: None,
                    direction: crate::call_history::HistoryDirection::Outgoing,
                    media: HistoryMedia::Video,
                    outcome: crate::call_history::CallOutcome::Completed,
                    started_millis: 100_000,
                    connected_millis: Some(105_000),
                    ended_millis: 165_000,
                    seen: true,
                },
            },
            LinkedDeviceFrame::SyncIncomingCall {
                record: CallRecord {
                    id: uuid::Uuid::from_u128(10),
                    peer_id: "peer".into(),
                    display_name: "Peer".into(),
                    group_id: None,
                    direction: crate::call_history::HistoryDirection::Incoming,
                    media: HistoryMedia::Audio,
                    outcome: crate::call_history::CallOutcome::Missed,
                    started_millis: 100_000,
                    connected_millis: None,
                    ended_millis: 145_000,
                    seen: false,
                },
            },
            LinkedDeviceFrame::SyncCallHistoryDelete {
                tombstone: CallHistoryTombstone {
                    id: uuid::Uuid::from_u128(10),
                    peer_id: "peer".into(),
                    group_id: None,
                    direction: crate::call_history::HistoryDirection::Incoming,
                    media: HistoryMedia::Audio,
                    started_millis: 100_000,
                    ended_millis: 145_000,
                    deleted_millis: 200_000,
                },
            },
            LinkedDeviceFrame::SyncCallHistoryClear {
                cleared_millis: 200_000,
            },
            LinkedDeviceFrame::SyncStoryDraft {
                body: "half a story".into(),
                color_index: 3,
                media: None,
                updated_millis: 43,
            },
            LinkedDeviceFrame::SyncStoryDraft {
                body: "caption".into(),
                color_index: 0,
                media: Some(StoryDraftMedia {
                    kind: "video".into(),
                    mime_type: "video/mp4".into(),
                    file_name: "video-abc.mp4".into(),
                    size_bytes: 9_876_543,
                    width: 0,
                    height: 0,
                    preview_b64: "aGVsbG8=".into(),
                    duration_ms: 0,
                    trim_start_ms: 0,
                    trim_end_ms: 0,
                }),
                updated_millis: 44,
            },
        ] {
            let custom = frame.to_custom_frame().unwrap();
            assert_eq!(LinkedDeviceFrame::from_custom_frame(&custom), Some(frame));
        }
        let mut dedupe = SyncDedupe::default();
        assert!(dedupe.first_time("m1"));
        assert!(!dedupe.first_time("m1"));
    }
}
