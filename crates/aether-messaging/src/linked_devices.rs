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

use aether_crypto::hash::blake3_hex;
use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use aether_crypto::{Identity, PublicIdentity};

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
    // slice5: conversation-info / tombstone / metadata /
    // rename / leave / bundle frames. All own-device only.
    /// Own device -> own devices: group/channel roster,
    /// title and invite state (see [`ConversationInfoSync`]).
    /// A device linked after the group was created learns
    /// the conversation from this, not from re-invites.
    SyncConversationInfo {
        /// One entry per group/channel conversation.
        infos: Vec<ConversationInfoSync>,
        /// Snapshot time (Unix millis).
        updated_millis: u64,
    },
    /// Own device -> own devices: a contact was deleted
    /// here. Tombstone (not mere absence) so a stale
    /// `SyncContact` from a third device cannot resurrect
    /// it; a strictly newer contact entry (fresh request)
    /// revives the peer.
    SyncContactTombstone {
        /// Deleted peer id.
        peer_id: String,
        /// Delete time (Unix millis).
        deleted_millis: u64,
    },
    /// Own device -> own devices: profile/settings LWW
    /// registers (allowlisted keys only, see
    /// [`MetadataBook`]). Credentials never ride this.
    SyncMetadata {
        /// Registers changed / snapshot at link time.
        registers: Vec<MetadataRegister>,
    },
    /// Secondary -> primary: rename a device (usually
    /// itself). Names are primary-signed, so only the
    /// primary can apply this, by re-signing the list.
    SyncDeviceRename {
        /// Device to rename.
        device_id: String,
        /// New display name.
        name: String,
        /// Request time (Unix millis).
        updated_millis: u64,
    },
    /// Secondary -> primary: this device removes itself.
    /// The primary unlinks it and broadcasts the new list;
    /// the leaving device resets to standalone locally
    /// whether or not the primary is reachable (honest
    /// limit: peers keep fanning out to it until they see
    /// the primary's newer list).
    SyncDeviceLeave {
        /// Leaving device (must equal the sender).
        device_id: String,
        /// Leave time (Unix millis).
        left_millis: u64,
    },
    /// Full-state bundle framing after approve/join: the
    /// sender emits begin, then ordered domain frames
    /// (device list, contacts + tombstones, conversation
    /// infos, prefs/metadata, read state, then the rest),
    /// then end, so the receiver can show real progress
    /// and know when the initial sync is complete.
    SyncBundle {
        /// Bundle id (unique per send).
        bundle_id: String,
        /// True = begin, false = end.
        begin: bool,
        /// Frames between begin and end (begin only).
        frame_count: u32,
    },
    /// Own device -> own devices: trust book snapshot
    /// (JSON `TrustSyncSnapshot`, slice4 CRDT). Verified/
    /// blocked/changed facts and device revocations must
    /// agree on every own device, or a tablet would trust
    /// what the phone already distrusts. Replay-guarded
    /// per sender by `version_millis` on receipt.
    SyncTrust {
        /// Serialised trust snapshot.
        snapshot_json: String,
        /// Snapshot version (Unix millis).
        version_millis: u64,
    },
    /// slice5: one frame of a full-state bundle, tagged
    /// with the bundle id and its index. Progress counting
    /// must only count these: untagged domain frames are
    /// ordinary sync traffic, and counting them inflated
    /// (or prematurely completed) initial-sync progress.
    /// The index makes duplicate delivery count once.
    SyncBundleFrame {
        /// Bundle this frame belongs to.
        bundle_id: String,
        /// Position within the bundle (0-based).
        index: u32,
        /// The bundled domain frame (never itself a
        /// bundle frame).
        frame: Box<LinkedDeviceFrame>,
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
            // slice5:
            Self::SyncConversationInfo { infos, .. } => (
                "SyncConversationInfo",
                infos.iter().map(|i| i.title.len()).sum(),
            ),
            Self::SyncContactTombstone { .. } => ("SyncContactTombstone", 0),
            Self::SyncMetadata { registers } => (
                "SyncMetadata",
                registers.iter().map(|r| r.value.len()).sum(),
            ),
            Self::SyncDeviceRename { .. } => ("SyncDeviceRename", 0),
            Self::SyncDeviceLeave { .. } => ("SyncDeviceLeave", 0),
            Self::SyncBundle { .. } => ("SyncBundle", 0),
            Self::SyncTrust { snapshot_json, .. } => ("SyncTrust", snapshot_json.len()),
            Self::SyncBundleFrame { .. } => ("SyncBundleFrame", 0),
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
            Self::SyncTrust { snapshot_json, .. } => snapshot_json.zeroize(),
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

// slice5: secondary adoption, conversation-info sync,
// contact tombstones, metadata LWW registers, archive
// never-export filter.

/// This device's role in its identity. A fresh install is
/// its own primary; joining another device as a secondary
/// must suppress that auto-primary state, otherwise the
/// secondary holds a self-signed seq-1 list and can never
/// adopt the primary's signed list (it would verify the
/// primary's signature against its own, different,
/// identity key and refuse it forever).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum DeviceRole {
    /// This device holds the identity that signs the list.
    #[default]
    Primary,
    /// Linked under another device's identity. The
    /// primary's public identity is pinned at join when
    /// already exchanged, else pinned from the first
    /// verified list; afterwards a list signed by any
    /// other key is refused, so the primary identity
    /// cannot be silently swapped.
    Secondary {
        /// Primary device endpoint id.
        primary_id: String,
        /// Pinned primary public identity, once known.
        #[serde(default)]
        primary_public: Option<PublicIdentity>,
        /// When the join was started (Unix millis).
        joined_millis: u64,
    },
}

/// One group/channel conversation's identity-level info,
/// synced so a newly linked device converges on the same
/// roster/title/invite state without a fresh invite.
/// Membership changes made by peers still arrive through
/// the group protocol; this is the own-device snapshot
/// that seeds a new device, merged last-writer-wins.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConversationInfoSync {
    /// Shared conversation id (UUID string).
    pub conversation_id: String,
    /// "group" or "channel".
    pub kind: String,
    /// Display title.
    pub title: String,
    /// Member identity ids (canonical).
    pub members: Vec<String>,
    /// Admin identity ids.
    pub admins: Vec<String>,
    /// Owner identity id, when known.
    #[serde(default)]
    pub owner_id: Option<String>,
    /// Invite link/token for the conversation, when this
    /// device holds one. Own devices only, ratchet-sealed
    /// like every sync frame; never sent to peers here.
    #[serde(default)]
    pub invite: Option<String>,
    /// Last change time (Unix millis); newer wins.
    pub updated_millis: u64,
    /// Tombstone: conversation deleted/left everywhere.
    #[serde(default)]
    pub deleted: bool,
}

impl ConversationInfoSync {
    /// Bounded-shape check before applying a synced entry.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.conversation_id.is_empty()
            && self.conversation_id.len() <= 128
            && matches!(self.kind.as_str(), "group" | "channel")
            && self.title.len() <= 256
            && self.members.len() <= 10_000
            && self.admins.len() <= 10_000
            && self
                .members
                .iter()
                .chain(self.admins.iter())
                .all(|id| !id.is_empty() && id.len() <= 512)
            && self.invite.as_ref().is_none_or(|i| i.len() <= 2_048)
            && self.updated_millis > 0
    }
}

/// Merge rule for conversation infos: per conversation,
/// strictly newer `updated_millis` wins; equal stamps
/// keep the held entry (echoes terminate). Returns the
/// entries that changed the held map.
#[must_use]
pub fn merge_conversation_infos(
    held: &mut std::collections::BTreeMap<String, ConversationInfoSync>,
    incoming: Vec<ConversationInfoSync>,
) -> Vec<ConversationInfoSync> {
    let mut changed = Vec::new();
    for info in incoming {
        if !info.is_valid() {
            continue;
        }
        let wins = held
            .get(&info.conversation_id)
            .is_none_or(|old| info.updated_millis > old.updated_millis);
        if wins {
            held.insert(info.conversation_id.clone(), info.clone());
            changed.push(info);
        }
    }
    changed
}

/// Contact deletion tombstones, merged with contact
/// entries by time: a tombstone at/after an entry's
/// update deletes it; a strictly newer entry (fresh
/// request after deletion) revives the peer and drops
/// the tombstone. Coordinate: the contact-book CRDT
/// itself is slice4's; this is the own-sync frame side.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContactTombstones {
    /// `peer_id` -> `deleted_millis`.
    pub deleted: std::collections::BTreeMap<String, u64>,
}

impl ContactTombstones {
    /// Record/merge a tombstone. True when it advanced.
    pub fn apply(&mut self, peer_id: &str, deleted_millis: u64) -> bool {
        if peer_id.is_empty() || peer_id.len() > 512 || deleted_millis == 0 {
            return false;
        }
        let entry = self.deleted.entry(peer_id.to_string()).or_insert(0);
        if deleted_millis > *entry {
            *entry = deleted_millis;
            true
        } else {
            false
        }
    }

    /// Whether a contact entry with this update time is
    /// suppressed by a tombstone.
    #[must_use]
    pub fn suppresses(&self, peer_id: &str, entry_updated_millis: u64) -> bool {
        self.deleted
            .get(peer_id)
            .is_some_and(|deleted| *deleted >= entry_updated_millis)
    }

    /// A strictly newer entry revives the peer.
    pub fn revive_if_newer(&mut self, peer_id: &str, entry_updated_millis: u64) -> bool {
        if self
            .deleted
            .get(peer_id)
            .is_some_and(|deleted| entry_updated_millis > *deleted)
        {
            self.deleted.remove(peer_id);
            true
        } else {
            false
        }
    }
}

/// Profile/settings keys allowed to sync between own
/// devices. Allowlist, not denylist: a new settings field
/// does not sync (and cannot leak) until added here.
/// Credentials, endpoints, paths and device-local consent
/// are deliberately absent.
pub const METADATA_SYNC_KEYS: &[&str] = &[
    "profile.display_name",
    "settings.theme",
    "settings.accent",
    "settings.max_video_quality",
    "settings.active_emoji_set_id",
    // Deliberately absent: profile.about (no such field
    // exists in the store) and settings.language
    // (per-device locale choice, not identity state).
];

/// One LWW metadata register.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MetadataRegister {
    /// Allowlisted key (see [`METADATA_SYNC_KEYS`]).
    pub key: String,
    /// Value (empty clears profile text).
    pub value: String,
    /// Change time (Unix millis); newer wins.
    pub updated_millis: u64,
    /// Origin device id; deterministic tie-break so two
    /// devices editing in the same millisecond converge
    /// on the same winner everywhere.
    pub origin_device: String,
}

/// LWW register book for profile/settings metadata.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MetadataBook {
    /// key -> register.
    pub registers: std::collections::BTreeMap<String, MetadataRegister>,
}

impl MetadataBook {
    /// Set locally (allowlisted keys only). True when the
    /// register advanced and should be synced.
    /// Local user action incl. clearing: stamp supersedes held
    /// register so same-ms / behind-clock / future-dated sibling
    /// register cannot resurrect old value. No-op if already held.
    pub fn set_local_superseding(
        &mut self,
        key: &str,
        value: &str,
        now_millis: u64,
        origin_device: &str,
    ) -> bool {
        if self.get(key) == Some(value) {
            return false;
        }
        let stamp = self.registers.get(key).map_or(now_millis, |old| {
            now_millis.max(old.updated_millis.saturating_add(1))
        });
        self.set_local(key, value, stamp, origin_device)
    }

    pub fn set_local(
        &mut self,
        key: &str,
        value: &str,
        updated_millis: u64,
        origin_device: &str,
    ) -> bool {
        self.apply(MetadataRegister {
            key: key.to_string(),
            value: value.to_string(),
            updated_millis,
            origin_device: origin_device.to_string(),
        })
    }

    /// Merge one register. True when it won.
    pub fn apply(&mut self, register: MetadataRegister) -> bool {
        if !METADATA_SYNC_KEYS.contains(&register.key.as_str())
            || register.value.len() > 1_024
            || register.updated_millis == 0
            || register.origin_device.is_empty()
            || register.origin_device.len() > 128
        {
            return false;
        }
        let wins = self.registers.get(&register.key).is_none_or(|old| {
            (register.updated_millis, register.origin_device.as_str())
                > (old.updated_millis, old.origin_device.as_str())
        });
        if wins {
            self.registers.insert(register.key.clone(), register);
        }
        wins
    }

    /// Current value for a key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.registers.get(key).map(|r| r.value.as_str())
    }

    /// All registers, for the link-time snapshot.
    #[must_use]
    pub fn snapshot(&self) -> Vec<MetadataRegister> {
        self.registers.values().cloned().collect()
    }
}

/// Archive (backup) never-export filter: canonical table in
/// `aether_store::archive_filter`, applied by the store on
/// every backup export AND import path. Re-exported here for
/// the slice5 callers; do not fork the lists — a second table
/// is how the app-layer-only filter left the store API and
/// imports leaking.
pub use aether_store::archive_filter::{
    ARCHIVE_NEVER_EXPORT_APP_STATE_KEYS, ARCHIVE_NEVER_EXPORT_FIELDS, archive_row_allowed,
    scrub_archive_row,
};

/// Link QR payload: primary id + code, scanned/pasted on
/// the new device. The code inside is the same short-
/// lived approval-gated code; the QR is only transport.
#[must_use]
pub fn link_qr_payload(primary_id: &str, code: &str) -> String {
    format!("aether-link:v1:{primary_id}:{code}")
}

/// Parse a link QR payload. `None` for anything else.
#[must_use]
pub fn parse_link_qr_payload(text: &str) -> Option<(String, String)> {
    let rest = text.trim().strip_prefix("aether-link:v1:")?;
    let (primary_id, code) = rest.rsplit_once(':')?;
    if primary_id.is_empty() || code.len() != 8 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((primary_id.to_string(), code.to_string()))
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
    // slice5:
    /// Only the primary may begin/approve/unlink/rename.
    /// A secondary attempting it is refused, never
    /// silently re-signed with its own identity.
    NotPrimary,
    /// Rename target name empty/oversized.
    InvalidName,
    /// Frame could not be queued to the primary (offline /
    /// no known address); nothing was applied or claimed.
    NotQueued,
    /// Left locally, but the primary was not notified; it
    /// still lists this device until it revokes or the
    /// leave frame is delivered by another path.
    LeaveNotNotified,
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
    // slice5:
    /// Primary vs linked-secondary role. Legacy books
    /// (pre-role) deserialize as primary, which is what
    /// they were: every install auto-created self-primary.
    #[serde(default)]
    pub role: DeviceRole,
    /// This device's endpoint id. Legacy books leave it
    /// empty; the app backfills it on load.
    #[serde(default)]
    pub own_device_id: String,
}

impl LinkedDeviceBook {
    /// Fresh book for a brand-new primary device.
    #[must_use]
    pub fn new_primary(identity: &Identity, own: DeviceRecord) -> Self {
        let mut own = own;
        own.primary = true;
        // slice5: the primary record always binds the
        // signing identity's fingerprint exactly.
        own.fingerprint = identity.fingerprint();
        let own_device_id = own.device_id.clone();
        Self {
            list: SignedDeviceList::sign(identity, 1, vec![own]),
            pending: None,
            // slice5:
            role: DeviceRole::Primary,
            own_device_id,
        }
    }

    // slice5: secondary join/adoption + primary-only guards.

    /// Fresh book for a device joining as a secondary.
    /// Deliberately NOT a self-signed primary list: the
    /// held list is an unsigned seq-0 placeholder naming
    /// only ourselves until the primary's signed list is
    /// adopted, so adoption is never blocked by a seq or
    /// signature of our own making.
    #[must_use]
    pub fn new_secondary(
        own: DeviceRecord,
        primary_id: &str,
        primary_public: Option<PublicIdentity>,
        joined_millis: u64,
    ) -> Self {
        let mut own = own;
        own.primary = false;
        let own_device_id = own.device_id.clone();
        Self {
            list: SignedDeviceList {
                seq: 0,
                devices: vec![own],
                signature_hex: String::new(),
            },
            pending: None,
            role: DeviceRole::Secondary {
                primary_id: primary_id.to_string(),
                primary_public,
                joined_millis,
            },
            own_device_id,
        }
    }

    /// True when this device signs the list.
    #[must_use]
    pub fn is_primary(&self) -> bool {
        matches!(self.role, DeviceRole::Primary)
    }

    /// Primary endpoint id when secondary.
    #[must_use]
    pub fn primary_id(&self) -> Option<&str> {
        match &self.role {
            DeviceRole::Primary => None,
            DeviceRole::Secondary { primary_id, .. } => Some(primary_id),
        }
    }

    /// True once a primary-signed list naming us has been
    /// adopted (secondary), or always on the primary.
    #[must_use]
    pub fn is_linked(&self) -> bool {
        self.is_primary()
            || (self.list.seq > 0
                && self
                    .list
                    .devices
                    .iter()
                    .any(|d| d.device_id == self.own_device_id && !d.primary))
    }

    /// Secondary whose adopted list no longer names us:
    /// the primary revoked (or another secondary left and
    /// the list moved on). Sync trust ends here.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        !self.is_primary()
            && self.list.seq > 0
            && !self
                .list
                .devices
                .iter()
                .any(|d| d.device_id == self.own_device_id)
    }

    /// Own other devices, for sync fan-out and sync-frame
    /// trust. Empty unless we are in the held list: a
    /// pending/revoked secondary trusts nobody for sync,
    /// and a primary trusts its listed secondaries.
    #[must_use]
    pub fn own_other_device_ids(&self) -> Vec<String> {
        if !self
            .list
            .devices
            .iter()
            .any(|d| d.device_id == self.own_device_id)
        {
            return Vec::new();
        }
        self.list
            .devices
            .iter()
            .map(|d| d.device_id.clone())
            .filter(|id| id != &self.own_device_id)
            .collect()
    }

    /// Adopt the primary's signed list as a secondary.
    /// `sender_id` is the authenticated endpoint the list
    /// arrived from; `exchanged_public` is that endpoint's
    /// public identity from the session handshake, used
    /// (and then pinned) only when no key is pinned yet.
    /// Refuses: wrong sender, list whose primary is not
    /// our primary, stale seq, insane shape, bad signature
    /// under the pinned/exchanged key. A newer verified
    /// list that no longer names us is adopted too — that
    /// is how revocation reaches us — and [`Self::is_revoked`]
    /// then reports it. The very first adoption must name
    /// us (approval actually happened).
    pub fn adopt_primary_list(
        &mut self,
        list: SignedDeviceList,
        sender_id: &str,
        exchanged_public: Option<&PublicIdentity>,
    ) -> bool {
        let DeviceRole::Secondary {
            primary_id,
            primary_public,
            ..
        } = &mut self.role
        else {
            return false;
        };
        if sender_id != primary_id.as_str()
            || !list.is_sane()
            || list.seq <= self.list.seq
            || list
                .devices
                .iter()
                .find(|d| d.primary)
                .is_none_or(|d| d.device_id != *primary_id)
        {
            return false;
        }
        let first_adoption = self.list.seq == 0;
        if first_adoption
            && !list
                .devices
                .iter()
                .any(|d| d.device_id == self.own_device_id && !d.primary)
        {
            return false;
        }
        let public = match (&*primary_public, exchanged_public) {
            (Some(pinned), _) => pinned.clone(),
            (None, Some(exchanged)) => exchanged.clone(),
            (None, None) => return false,
        };
        let Ok(verifying) = HybridVerifyingKey::from_bytes(&public.signing_public) else {
            return false;
        };
        if list.verify(&verifying).is_err() {
            return false;
        }
        // slice5: fingerprint binding, exact. The primary
        // record must name the fingerprint of the key that
        // signed the list — an empty (stripped) binding is
        // refused, not treated as legacy, because current
        // primaries always bind it (approve/rename/unlink
        // backfill it before re-signing). Our own record
        // must name the fingerprint we presented at join
        // (held in the placeholder/held list); a stripped
        // or swapped own binding is refused too.
        let primary_record = list.devices.iter().find(|d| d.primary);
        if primary_record.is_none_or(|record| record.fingerprint != public.fingerprint()) {
            return false;
        }
        let presented_fingerprint = self
            .list
            .devices
            .iter()
            .find(|d| d.device_id == self.own_device_id)
            .map_or_default(|d| d.fingerprint.clone());
        if !presented_fingerprint.is_empty()
            && let Some(record) = list
                .devices
                .iter()
                .find(|d| d.device_id == self.own_device_id)
            && record.fingerprint != presented_fingerprint
        {
            return false;
        }
        // Pin on first verified adoption; never re-pin.
        if primary_public.is_none() {
            *primary_public = Some(public);
        }
        self.list = list;
        self.pending = None;
        true
    }

    /// Structural consistency for the device holding this
    /// book. A book that fails this is corrupt or restored
    /// from another device: callers must fail closed
    /// (no sync, no silent re-primary), never repair it
    /// into a fresh primary list.
    #[must_use]
    pub fn is_consistent_for(&self, own_device_id: &str) -> bool {
        if own_device_id.is_empty()
            || (!self.own_device_id.is_empty() && self.own_device_id != own_device_id)
        {
            return false;
        }
        match &self.role {
            DeviceRole::Primary => {
                self.list.seq > 0
                    && self.list.is_sane()
                    && self
                        .list
                        .devices
                        .iter()
                        .find(|d| d.primary)
                        .is_some_and(|d| d.device_id == own_device_id)
                    && self.pending.as_ref().is_none_or(|pending| {
                        pending.code_hash.len() == 64
                            && pending.code_hash.bytes().all(|b| b.is_ascii_hexdigit())
                            && pending.attempts <= LINK_CODE_MAX_ATTEMPTS
                            && pending.requesting.as_ref().is_none_or(|device| {
                                !device.device_id.is_empty()
                                    && device.device_id.len() <= 128
                                    && !self
                                        .list
                                        .devices
                                        .iter()
                                        .any(|d| d.device_id == device.device_id)
                            })
                    })
            }
            DeviceRole::Secondary { primary_id, .. } => {
                if primary_id.is_empty() || primary_id == own_device_id || self.pending.is_some() {
                    return false;
                }
                if self.list.seq == 0 {
                    // slice5: pending placeholder — exactly
                    // ourselves, not primary, unsigned. The
                    // old check ran `is_sane` (exactly one
                    // primary) over this list, so every
                    // legitimate pending join loaded as
                    // "corrupt" and adoption could never
                    // proceed after a restart.
                    self.list.signature_hex.is_empty()
                        && self.list.devices.len() == 1
                        && self.list.devices[0].device_id == own_device_id
                        && !self.list.devices[0].primary
                        && self.list.devices[0].name.len() <= 128
                        && self.list.devices[0].platform.len() <= 64
                        && (self.list.devices[0].fingerprint.is_empty()
                            || (self.list.devices[0].fingerprint.len() == 64
                                && self.list.devices[0]
                                    .fingerprint
                                    .bytes()
                                    .all(|b| b.is_ascii_hexdigit())))
                } else {
                    self.list.is_sane()
                        && self
                            .list
                            .devices
                            .iter()
                            .find(|d| d.primary)
                            .is_some_and(|d| &d.device_id == primary_id)
                }
            }
        }
    }

    /// slice5: full persisted-book verification for the
    /// fail-closed load path. Structural consistency plus
    /// signature verification of the held list: a primary
    /// book must verify under this device's own identity,
    /// an adopted secondary book under its pinned primary
    /// key (a seq>0 secondary with no pin is corrupt —
    /// adoption always pins). Fingerprint bindings are
    /// checked where present (empty is a legacy record);
    /// a non-empty own-record fingerprint must be ours.
    /// A parseable-but-tampered book (inserted device,
    /// swapped role, bad signature) fails here instead of
    /// being trusted by `is_linked`/`own_other_device_ids`.
    #[must_use]
    pub fn verify_persisted(
        &self,
        own_device_id: &str,
        own_fingerprint: &str,
        own_public: Option<&PublicIdentity>,
    ) -> bool {
        if !self.is_consistent_for(own_device_id) {
            return false;
        }
        let own_record_fp_ok = self
            .list
            .devices
            .iter()
            .find(|d| d.device_id == own_device_id)
            .is_none_or(|d| {
                d.fingerprint.is_empty()
                    || own_fingerprint.is_empty()
                    || d.fingerprint == own_fingerprint
            });
        if !own_record_fp_ok {
            return false;
        }
        match &self.role {
            DeviceRole::Primary => {
                let Some(public) = own_public else {
                    return false;
                };
                if !own_fingerprint.is_empty() && public.fingerprint() != own_fingerprint {
                    return false;
                }
                let Ok(verifying) = HybridVerifyingKey::from_bytes(&public.signing_public) else {
                    return false;
                };
                self.list.verify(&verifying).is_ok()
                    && self
                        .list
                        .devices
                        .iter()
                        .find(|d| d.primary)
                        .is_some_and(|d| {
                            d.fingerprint.is_empty() || d.fingerprint == public.fingerprint()
                        })
            }
            DeviceRole::Secondary { primary_public, .. } => {
                if self.list.seq == 0 {
                    // Pending: pin, if held, must at least be
                    // a well-formed verifying key.
                    return primary_public.as_ref().is_none_or(|public| {
                        HybridVerifyingKey::from_bytes(&public.signing_public).is_ok()
                    });
                }
                let Some(public) = primary_public else {
                    return false;
                };
                let Ok(verifying) = HybridVerifyingKey::from_bytes(&public.signing_public) else {
                    return false;
                };
                self.list.verify(&verifying).is_ok()
                    && self
                        .list
                        .devices
                        .iter()
                        .find(|d| d.primary)
                        .is_some_and(|d| {
                            d.fingerprint.is_empty() || d.fingerprint == public.fingerprint()
                        })
            }
        }
    }

    /// Guard for primary-only actions. Also verifies the
    /// supplied identity actually signed the held list,
    /// so a secondary (or a restored book under a
    /// different identity) cannot re-sign membership.
    fn require_primary(&self, identity: Option<&Identity>) -> std::result::Result<(), LinkRefusal> {
        if !self.is_primary() {
            return Err(LinkRefusal::NotPrimary);
        }
        if let Some(identity) = identity
            && self.list.seq > 0
            && self.list.verify(&identity.signing_public()).is_err()
        {
            return Err(LinkRefusal::NotPrimary);
        }
        Ok(())
    }

    /// Re-sign membership, binding the primary record to
    /// the signing identity's fingerprint exactly (legacy
    /// lists with an empty/stale primary fingerprint are
    /// healed here, at the moment the primary signs).
    fn resign(&mut self, identity: &Identity, mut devices: Vec<DeviceRecord>) -> SignedDeviceList {
        for device in &mut devices {
            if device.primary {
                device.fingerprint = identity.fingerprint();
            }
        }
        self.list = SignedDeviceList::sign(identity, self.list.seq + 1, devices);
        self.list.clone()
    }

    /// Primary renames a device: re-signed list, seq+1.
    ///
    /// # Errors
    /// Not primary, unknown device, invalid name.
    pub fn rename_device(
        &mut self,
        identity: &Identity,
        device_id: &str,
        name: &str,
    ) -> std::result::Result<SignedDeviceList, LinkRefusal> {
        self.require_primary(Some(identity))?;
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 64 {
            return Err(LinkRefusal::InvalidName);
        }
        if !self.list.devices.iter().any(|d| d.device_id == device_id) {
            return Err(LinkRefusal::UnknownDevice);
        }
        let mut devices = self.list.devices.clone();
        for device in &mut devices {
            if device.device_id == device_id {
                device.name = name.to_string();
            }
        }
        Ok(self.resign(identity, devices))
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
        // slice5: primary-only.
        self.require_primary(None)?;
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
        // slice5: only a primary parks link requests.
        self.require_primary(None)?;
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
        // slice5: primary-only (checked before consuming
        // the pending link, so a refused call loses nothing).
        self.require_primary(Some(identity))?;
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
        Ok(self.resign(identity, devices))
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
        // slice5: primary-only; a secondary leaves via
        // SyncDeviceLeave instead of revoking siblings.
        self.require_primary(Some(identity))?;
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
        Ok(self.resign(identity, devices))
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

    // slice5: fresh secondary adoption with two distinct
    // identities — the regression this slice fixes.
    #[test]
    fn fresh_secondary_adopts_primary_list_and_sync_trust_follows() {
        let primary_identity = Identity::generate();
        let secondary_identity = Identity::generate();
        assert_ne!(
            primary_identity.fingerprint(),
            secondary_identity.fingerprint()
        );
        let mut primary = LinkedDeviceBook::new_primary(&primary_identity, device("phone"));
        // Fresh secondary: no self-primary seq-1 list.
        let mut secondary = LinkedDeviceBook::new_secondary(
            device("tablet"),
            "phone",
            Some(primary_identity.to_public_identity()),
            10,
        );
        assert!(!secondary.is_primary());
        assert!(!secondary.is_linked());
        assert_eq!(secondary.own_other_device_ids(), [] as [String; 0]);
        // Primary-only guards on the secondary.
        assert_eq!(
            secondary.begin_link("12345678", 11),
            Err(LinkRefusal::NotPrimary)
        );
        assert_eq!(
            secondary.approve_link(&secondary_identity, 11),
            Err(LinkRefusal::NotPrimary)
        );
        assert_eq!(
            secondary.unlink(&secondary_identity, "phone"),
            Err(LinkRefusal::NotPrimary)
        );
        assert_eq!(
            secondary.rename_device(&secondary_identity, "tablet", "Tab"),
            Err(LinkRefusal::NotPrimary)
        );
        // Link flow on the primary.
        primary.begin_link("12345678", 12).unwrap();
        primary
            .present_code(device("tablet"), &blake3_hex(b"12345678"), 13)
            .unwrap();
        let list = primary.approve_link(&primary_identity, 14).unwrap();
        // Wrong sender / forged signer / stale seq refused.
        assert!(!secondary.adopt_primary_list(list.clone(), "evil", None));
        let forged = SignedDeviceList::sign(
            &secondary_identity,
            99,
            vec![
                DeviceRecord {
                    primary: true,
                    ..device("phone")
                },
                device("tablet"),
            ],
        );
        assert!(!secondary.adopt_primary_list(forged, "phone", None));
        // Adoption verifies against the PRIMARY public key,
        // not the secondary's own identity.
        assert!(secondary.adopt_primary_list(list.clone(), "phone", None));
        assert!(secondary.is_linked());
        assert_eq!(secondary.own_other_device_ids(), vec!["phone".to_string()]);
        assert_eq!(primary.own_other_device_ids(), vec!["tablet".to_string()]);
        // Replay refused.
        assert!(!secondary.adopt_primary_list(list, "phone", None));
        // Sync frame acceptance predicate: sender must be
        // in own_other_device_ids on both sides.
        let frame = LinkedDeviceFrame::SyncContactTombstone {
            peer_id: "bob".into(),
            deleted_millis: 20,
        };
        let custom = frame.to_custom_frame().unwrap();
        assert_eq!(LinkedDeviceFrame::from_custom_frame(&custom), Some(frame));
        assert!(
            secondary
                .own_other_device_ids()
                .iter()
                .any(|id| id == "phone")
        );
        assert!(
            !secondary
                .own_other_device_ids()
                .iter()
                .any(|id| id == "evil")
        );
        // Rename by primary re-signs; secondary adopts.
        let renamed = primary
            .rename_device(&primary_identity, "tablet", "Kitchen tablet")
            .unwrap();
        assert!(secondary.adopt_primary_list(renamed, "phone", None));
        assert_eq!(secondary.list.devices[1].name, "Kitchen tablet");
        // Revocation: newer list without us is adopted and
        // sync trust ends.
        let revoked = primary.unlink(&primary_identity, "tablet").unwrap();
        assert!(secondary.adopt_primary_list(revoked, "phone", None));
        assert!(secondary.is_revoked());
        assert_eq!(secondary.own_other_device_ids(), [] as [String; 0]);
    }

    // slice5 completion: pending secondary book must be
    // consistent (load_book fail-closed gate must not brick
    // a legitimate pending join), and a primary-signed list
    // that strips fingerprint binding must be refused.
    #[test]
    fn slice5_pending_book_consistent_and_stripped_fingerprints_refused() {
        let primary_identity = Identity::generate();
        let secondary_identity = Identity::generate();
        let mut primary_record = device("phone");
        primary_record.fingerprint = primary_identity.fingerprint();
        let mut primary = LinkedDeviceBook::new_primary(&primary_identity, primary_record);
        let mut tablet = device("tablet");
        tablet.fingerprint = secondary_identity.fingerprint();
        let mut secondary = LinkedDeviceBook::new_secondary(
            tablet.clone(),
            "phone",
            Some(primary_identity.to_public_identity()),
            10,
        );
        assert!(secondary.is_consistent_for("tablet"));
        primary.begin_link("12345678", 11).unwrap();
        primary
            .present_code(tablet, &blake3_hex(b"12345678"), 12)
            .unwrap();
        let list = primary.approve_link(&primary_identity, 13).unwrap();
        // Genuinely signed, but primary fingerprint stripped.
        let mut stripped_primary = list.devices.clone();
        stripped_primary[0].fingerprint.clear();
        let stripped_primary =
            SignedDeviceList::sign(&primary_identity, list.seq + 1, stripped_primary);
        assert!(!secondary.adopt_primary_list(stripped_primary, "phone", None));
        // Genuinely signed, but our own fingerprint stripped.
        let mut stripped_own = list.devices.clone();
        stripped_own[1].fingerprint.clear();
        let stripped_own = SignedDeviceList::sign(&primary_identity, list.seq + 2, stripped_own);
        assert!(!secondary.adopt_primary_list(stripped_own, "phone", None));
        assert!(!secondary.is_linked());
        // Untouched list still adopts.
        assert!(secondary.adopt_primary_list(list, "phone", None));
        assert!(secondary.is_consistent_for("tablet"));
    }

    // slice5 completion: corrupt-but-parseable persisted
    // books fail verification; bundle frames round-trip.
    #[test]
    fn slice5_verify_persisted_rejects_tampered_books() {
        let primary_identity = Identity::generate();
        let secondary_identity = Identity::generate();
        let attacker = Identity::generate();
        let mut tablet = device("tablet");
        tablet.fingerprint = secondary_identity.fingerprint();
        let mut primary = LinkedDeviceBook::new_primary(&primary_identity, device("phone"));
        primary.begin_link("12345678", 10).unwrap();
        primary
            .present_code(tablet.clone(), &blake3_hex(b"12345678"), 11)
            .unwrap();
        let list = primary.approve_link(&primary_identity, 12).unwrap();
        // Primary book verifies under its own identity only.
        assert!(primary.verify_persisted(
            "phone",
            &primary_identity.fingerprint(),
            Some(&primary_identity.to_public_identity())
        ));
        assert!(!primary.verify_persisted(
            "phone",
            &attacker.fingerprint(),
            Some(&attacker.to_public_identity())
        ));
        assert!(!primary.verify_persisted("tablet", "", None));
        // Tampered primary book: inserted device, old signature.
        let mut tampered = primary.clone();
        tampered.list.devices.push(device("evil"));
        assert!(!tampered.verify_persisted(
            "phone",
            &primary_identity.fingerprint(),
            Some(&primary_identity.to_public_identity())
        ));
        // Adopted secondary verifies under the pinned key.
        let mut secondary = LinkedDeviceBook::new_secondary(
            tablet,
            "phone",
            Some(primary_identity.to_public_identity()),
            10,
        );
        assert!(secondary.verify_persisted(
            "tablet",
            &secondary_identity.fingerprint(),
            Some(&secondary_identity.to_public_identity())
        ));
        assert!(secondary.adopt_primary_list(list, "phone", None));
        assert!(secondary.verify_persisted(
            "tablet",
            &secondary_identity.fingerprint(),
            Some(&secondary_identity.to_public_identity())
        ));
        // Tampered adopted list (extra device) fails.
        let mut tampered = secondary.clone();
        tampered.list.devices.push(device("evil"));
        assert!(!tampered.verify_persisted("tablet", &secondary_identity.fingerprint(), None));
        // Adopted seq>0 with the pin stripped is corrupt.
        let mut unpinned = secondary.clone();
        if let DeviceRole::Secondary { primary_public, .. } = &mut unpinned.role {
            *primary_public = None;
        }
        assert!(!unpinned.verify_persisted("tablet", &secondary_identity.fingerprint(), None));
        // Role/list mismatch: secondary book on the primary.
        assert!(!secondary.verify_persisted("phone", "", None));
        // Bundle frame wrapper round-trips with its index.
        let frame = LinkedDeviceFrame::SyncBundleFrame {
            bundle_id: "b1".into(),
            index: 3,
            frame: Box::new(LinkedDeviceFrame::SyncContactTombstone {
                peer_id: "bob".into(),
                deleted_millis: 42,
            }),
        };
        let custom = frame.to_custom_frame().unwrap();
        assert_eq!(LinkedDeviceFrame::from_custom_frame(&custom), Some(frame));
    }

    #[test]
    fn secondary_pins_primary_key_on_first_adoption() {
        let primary_identity = Identity::generate();
        let mut primary = LinkedDeviceBook::new_primary(&primary_identity, device("phone"));
        primary.begin_link("12345678", 0).unwrap();
        primary
            .present_code(device("tablet"), &blake3_hex(b"12345678"), 1)
            .unwrap();
        let list = primary.approve_link(&primary_identity, 2).unwrap();
        // No key pinned and none exchanged: cannot verify.
        let mut secondary = LinkedDeviceBook::new_secondary(device("tablet"), "phone", None, 0);
        assert!(!secondary.adopt_primary_list(list.clone(), "phone", None));
        // Exchanged key verifies and pins.
        assert!(secondary.adopt_primary_list(
            list,
            "phone",
            Some(&primary_identity.to_public_identity())
        ));
        // A different identity can no longer take over.
        let impostor = Identity::generate();
        let forged = SignedDeviceList::sign(
            &impostor,
            50,
            vec![
                DeviceRecord {
                    primary: true,
                    ..device("phone")
                },
                device("tablet"),
            ],
        );
        assert!(!secondary.adopt_primary_list(
            forged,
            "phone",
            Some(&impostor.to_public_identity())
        ));
        // Legacy book JSON (no role) still loads as primary.
        let legacy = serde_json::json!({
            "list": primary.list,
            "pending": null,
        });
        let book: LinkedDeviceBook = serde_json::from_value(legacy).unwrap();
        assert!(book.is_primary());
    }

    #[test]
    fn conversation_info_tombstone_and_metadata_merge() {
        let mut held = std::collections::BTreeMap::new();
        let info = |title: &str, updated: u64| ConversationInfoSync {
            conversation_id: "g1".into(),
            kind: "group".into(),
            title: title.into(),
            members: vec!["a".into(), "b".into()],
            admins: vec!["a".into()],
            owner_id: Some("a".into()),
            invite: Some("aether-group:g1".into()),
            updated_millis: updated,
            deleted: false,
        };
        assert_eq!(
            merge_conversation_infos(&mut held, vec![info("Old", 10)]).len(),
            1
        );
        assert_eq!(
            merge_conversation_infos(&mut held, vec![info("Stale", 5)]),
            [] as [crate::linked_devices::ConversationInfoSync; 0]
        );
        assert_eq!(
            merge_conversation_infos(&mut held, vec![info("New", 20)]).len(),
            1
        );
        assert_eq!(held["g1"].title, "New");

        let mut tombstones = ContactTombstones::default();
        assert!(tombstones.apply("bob", 100));
        assert!(tombstones.suppresses("bob", 100));
        assert!(tombstones.suppresses("bob", 50));
        assert!(!tombstones.suppresses("bob", 101));
        assert!(tombstones.revive_if_newer("bob", 101));
        assert!(!tombstones.suppresses("bob", 50));

        let mut meta = MetadataBook::default();
        assert!(meta.set_local("profile.display_name", "Imran", 10, "phone"));
        assert!(!meta.set_local("profile.display_name", "Stale", 9, "tablet"));
        // Same-millisecond tie breaks by origin, everywhere.
        assert!(meta.set_local("profile.display_name", "Tablet name", 10, "tablet"));
        assert!(!meta.set_local("profile.display_name", "Phone name", 10, "phone"));
        assert_eq!(meta.get("profile.display_name"), Some("Tablet name"));
        // Non-allowlisted keys never sync.
        assert!(!meta.set_local("turn_credential", "secret", 99, "phone"));
        assert_eq!(meta.get("turn_credential"), None);
    }

    #[test]
    fn archive_never_export_filter_table() {
        for key in ARCHIVE_NEVER_EXPORT_APP_STATE_KEYS {
            assert!(!archive_row_allowed("app_state", key), "{key}");
        }
        assert!(!archive_row_allowed("app_state", "push_anything"));
        assert!(!archive_row_allowed("app_state", "my_passphrase_blob"));
        assert!(archive_row_allowed(
            "app_state",
            "privacy_settings_updated_millis"
        ));
        assert!(archive_row_allowed("messages", "m1"));
        let mut row = serde_json::json!({
            "peer_id": "bob",
            "push_endpoint": "https://push.example/x",
            "device_id": "phone",
            "nested": [{"local_path": "/data/x.jpg", "passphrase": "hunter2", "body": "hi"}],
            "turn_credential": "secret",
        });
        assert_eq!(scrub_archive_row(&mut row), 4);
        let text = row.to_string();
        for banned in ["push.example", "/data/x.jpg", "hunter2", "secret"] {
            assert!(!text.contains(banned), "{banned} leaked: {text}");
        }
        assert!(text.contains("bob") && text.contains("hi") && text.contains("\"phone\""));
        // Link QR payload round-trips and rejects junk.
        let payload = link_qr_payload("phone-id", "12345678");
        assert_eq!(
            parse_link_qr_payload(&payload),
            Some(("phone-id".to_string(), "12345678".to_string()))
        );
        assert_eq!(parse_link_qr_payload("aether-link:v1:phone:123"), None);
        assert_eq!(parse_link_qr_payload("hello"), None);
    }
}
