//! Navigation / chat-surface state machines (slice11).
//!
//! Clean-room, original logic for: conversation bottom
//! states by mode, the system-Back precedence table, the
//! `aether://chat|invite` deep-link grammar, share-intent
//! preview sanitisation, search-or-add section/state
//! honesty, chat-list filter empty states, pending-request
//! capping, chat-row preview precedence, and per-conversation
//! reply-draft persistence. The Slint side (`ui/app.slint`,
//! `// slice11` markers) renders what these decide; Rust
//! wiring here owns the callbacks the new surfaces add.
//! Nothing here auto-sends: a deep link or a share intent
//! only ever produces a preview the user confirms.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use slint::{ComponentHandle, SharedString, Weak};
use uuid::Uuid;

use crate::{
    AppState, AppWindow, add_contact, clear_error, conversation_record, is_blocked, refresh_chats,
    refresh_messages, reply_quote_for, run_in_background, select_chat_by_id,
    send_text_to_conversation, show_error, tr,
};

// ---------------------------------------------------------------------------
// Conversation mode -> bottom state
// ---------------------------------------------------------------------------

/// Why a conversation's bottom area is not the plain
/// composer. Derived from real records only (contact book,
/// contact row, group roster) — never guessed from presence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConversationMode {
    /// Accepted contact / group member / Saved Messages.
    Normal,
    /// Direct chat with no contact record and no accepted
    /// book entry: we do not know who this is yet.
    Unknown,
    /// They asked to connect; our Accept/Decline/Block
    /// decision is still owed.
    TrustRequest,
    /// Our request is out (or the session is still being
    /// established): waiting, nothing to compose into yet.
    Syncing,
    /// Blocked peer: incoming is dropped, composer hidden.
    Blocked,
    /// Group/channel we are no longer a member of.
    Ended,
}

impl ConversationMode {
    /// Stable code the Slint side switches on.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Unknown => "unknown",
            Self::TrustRequest => "trust-request",
            Self::Syncing => "syncing",
            Self::Blocked => "blocked",
            Self::Ended => "ended",
        }
    }

    /// Only a normal conversation shows the composer and
    /// the header call/search actions. Every other mode
    /// replaces the bottom area with its own decision row,
    /// so a blocked/unknown/ended chat can never be typed
    /// or called into by accident.
    #[must_use]
    pub const fn composer_visible(self) -> bool {
        matches!(self, Self::Normal)
    }

    /// Header call + in-chat search visibility (same gate
    /// as the composer).
    #[must_use]
    pub const fn header_actions_visible(self) -> bool {
        matches!(self, Self::Normal)
    }
}

/// Facts the mode derivation reads. All booleans are
/// record-backed at the call site.
#[derive(Clone, Copy, Debug, Default)]
#[expect(clippy::struct_excessive_bools)] // independent record-backed facts, not a state machine
pub struct ModeFacts {
    pub is_saved_messages: bool,
    pub is_group_or_channel: bool,
    pub local_is_member: bool,
    pub blocked: bool,
    pub pending_incoming: bool,
    pub pending_outgoing: bool,
    pub known_contact: bool,
}

/// Precedence: blocked beats everything (safety first),
/// then ended (not a member), then an owed trust decision,
/// then our own outgoing wait, then unknown, else normal.
/// Saved Messages is always normal.
#[must_use]
pub fn conversation_mode(facts: ModeFacts) -> ConversationMode {
    if facts.is_saved_messages {
        return ConversationMode::Normal;
    }
    // Group/channel first: a blocked *member* must not
    // block the whole group (first-member bug, R3).
    if facts.is_group_or_channel {
        return if facts.local_is_member {
            ConversationMode::Normal
        } else {
            ConversationMode::Ended
        };
    }
    if facts.blocked {
        return ConversationMode::Blocked;
    }
    if facts.pending_incoming {
        ConversationMode::TrustRequest
    } else if facts.pending_outgoing {
        ConversationMode::Syncing
    } else if facts.known_contact {
        ConversationMode::Normal
    } else {
        ConversationMode::Unknown
    }
}

/// Derive one record's mode (+ the peer id the trust/block
/// decision buttons act on) from the contact book / store.
/// Single derivation for the header refresh and for the
/// share-send gate, so the two can never disagree.
fn mode_for_record(
    state: &AppState,
    record: &aether_store::records::ConversationRecord,
) -> (ConversationMode, String) {
    let raw_peer_id = record
        .members
        .iter()
        .find(|member| *member != &state.local_peer_id)
        .cloned()
        .unwrap_or_default();
    // Slice5 room Accept: the contact book is keyed by
    // canonical identity, but a direct room's member row can
    // name a sibling device. Derive the mode (and the peer id
    // the Accept/Decline/Block row acts on) from the
    // canonical identity, or a pending request opened as a
    // room reads "unknown" and offers no Accept at all.
    let peer_id = if raw_peer_id.is_empty() || record.kind != "direct" {
        raw_peer_id.clone()
    } else {
        state.session.canonical_identity(&raw_peer_id)
    };
    // Snapshot every key: the actionable entry can sit
    // under a device alias, and a crossed redeemed
    // `PendingOutgoing` owes a TrustRequest decision, not
    // Syncing. A settled canonical entry suppresses alias
    // resurrection exactly as in the pending list.
    let snapshot: Vec<(
        String,
        Option<aether_messaging::contact::ContactState>,
        bool,
    )> = if peer_id.is_empty() {
        Vec::new()
    } else {
        state.contact_book.lock().map_or_else(
            |_| Vec::new(),
            |book| {
                book.keys()
                    .into_iter()
                    .map(|key| {
                        let entry = book.get(&key);
                        (
                            key,
                            entry.map(|entry| entry.state),
                            entry.is_some_and(|entry| entry.crossed_incoming),
                        )
                    })
                    .collect()
            },
        )
    };
    let book_state = snapshot
        .iter()
        .find(|(key, _, _)| key == &peer_id)
        .and_then(|(_, entry_state, _)| *entry_state);
    let (pending_incoming, pending_outgoing, accepted) = {
        use aether_messaging::contact::ContactState;
        let settled = matches!(
            book_state,
            Some(ContactState::Accepted | ContactState::Declined | ContactState::Blocked)
        );
        let alias_incoming = !settled
            && snapshot.iter().any(|(key, entry_state, _)| {
                *entry_state == Some(ContactState::PendingIncoming)
                    && state.session.canonical_identity(key) == peer_id
            });
        // Crossed marker (their request crossed ours) owes
        // the same Accept row as a redeemed room.
        let crossed_redeemed = !settled
            && snapshot.iter().any(|(key, entry_state, crossed)| {
                *entry_state == Some(ContactState::PendingOutgoing)
                    && state.session.canonical_identity(key) == peer_id
                    && (*crossed
                        || crate::ephemeral_room_app::room_redeemed_by(state, key)
                        || crate::ephemeral_room_app::room_redeemed_by(state, &peer_id))
            });
        (
            book_state == Some(ContactState::PendingIncoming) || alias_incoming || crossed_redeemed,
            book_state == Some(ContactState::PendingOutgoing) && !crossed_redeemed,
            book_state == Some(ContactState::Accepted),
        )
    };
    // A store contact row alone is not "known": one is
    // created for every pending requester, so counting it
    // after a decline/block would hand back the composer.
    // Only a row with no book verdict (or an accepted one)
    // counts.
    let known_contact = accepted
        || (book_state.is_none()
            && !peer_id.is_empty()
            && (state.store.get_contact(&peer_id).ok().flatten().is_some()
                || state
                    .store
                    .get_contact(&raw_peer_id)
                    .ok()
                    .flatten()
                    .is_some()));
    let mode = conversation_mode(ModeFacts {
        is_saved_messages: record.is_saved_messages,
        is_group_or_channel: record.kind == "group" || record.kind == "channel",
        local_is_member: record.members.iter().any(|m| m == &state.local_peer_id),
        blocked: record.kind == "direct" && !peer_id.is_empty() && is_blocked(state, &peer_id),
        pending_incoming,
        pending_outgoing,
        known_contact,
    });
    (mode, peer_id)
}

/// Push the open conversation's mode (+ the peer id the
/// trust/block decision buttons act on) to the UI. Called
/// from the header refresh so mode can never go stale or
/// survive its conversation.
pub fn refresh_conversation_mode(
    app: &AppWindow,
    state: &AppState,
    record: Option<&aether_store::records::ConversationRecord>,
) {
    let Some(record) = record else {
        app.set_conversation_mode(SharedString::from("normal"));
        app.set_composer_visible(true);
        app.set_header_actions_visible(true);
        app.set_conversation_peer_id(SharedString::from(""));
        return;
    };
    let (mode, peer_id) = mode_for_record(state, record);
    app.set_conversation_mode(SharedString::from(mode.code()));
    // The mode's own visibility verdicts drive the Slint
    // composer / header call+search actions, so the UI
    // table and this state machine cannot drift apart.
    app.set_composer_visible(mode.composer_visible());
    app.set_header_actions_visible(mode.header_actions_visible());
    app.set_conversation_peer_id(SharedString::from(peer_id));
}

// ---------------------------------------------------------------------------
// System Back precedence table
// ---------------------------------------------------------------------------

/// One layer Back can consume, highest precedence first:
/// modal -> search -> pending/selection -> conversation ->
/// settings parent -> exit confirm. The Slint
/// `handle-back` implements this order; this table is the
/// tested contract it is checked against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackAction {
    CloseModal,
    ClearSearch,
    ClosePending,
    ClearSelection,
    CloseConversation,
    SettingsSectionToIndex,
    PageToChats,
    ShowExitConfirm,
    DismissExitConfirm,
}

impl BackAction {
    /// Stable code the Slint dispatcher switches on. The
    /// shipped `handle-back` calls `resolve-back`, whose
    /// Rust handler is exactly [`back_action`]; before init
    /// wires it, the callback's Slint default body mirrors
    /// this table (guard-enforced), so Back from a tab can
    /// never fall through to the exit dialog unwired.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::CloseModal => "close-modal",
            Self::ClearSearch => "clear-search",
            Self::ClosePending => "close-pending",
            Self::ClearSelection => "clear-selection",
            Self::CloseConversation => "close-conversation",
            Self::SettingsSectionToIndex => "settings-section",
            Self::PageToChats => "page-to-chats",
            Self::ShowExitConfirm => "show-exit-confirm",
            Self::DismissExitConfirm => "dismiss-exit-confirm",
        }
    }
}

/// Which layers are currently up.
#[derive(Clone, Copy, Debug, Default)]
#[expect(clippy::struct_excessive_bools)] // independent layer-visibility flags, not a state machine
pub struct BackState {
    pub exit_confirm_visible: bool,
    pub locked: bool,
    pub two_pane: bool,
    pub modal_open: bool,
    pub search_active: bool,
    pub pending_route_open: bool,
    pub selection_active: bool,
    pub conversation_open: bool,
    pub settings_section_open: bool,
    pub on_settings_page: bool,
    pub on_other_page: bool,
}

/// The single action one Back press performs.
#[must_use]
pub fn back_action(state: BackState) -> BackAction {
    if state.exit_confirm_visible {
        BackAction::DismissExitConfirm
    } else if state.locked {
        BackAction::ShowExitConfirm
    } else if state.modal_open {
        BackAction::CloseModal
    } else if state.search_active {
        BackAction::ClearSearch
    } else if state.pending_route_open {
        BackAction::ClosePending
    } else if state.selection_active {
        BackAction::ClearSelection
    } else if state.conversation_open && !state.two_pane {
        // Two-pane: list and detail are both visible, so
        // there is no conversation layer to pop; Back
        // falls through to settings/page/exit.
        BackAction::CloseConversation
    } else if state.settings_section_open {
        BackAction::SettingsSectionToIndex
    } else if state.on_settings_page || state.on_other_page {
        BackAction::PageToChats
    } else {
        BackAction::ShowExitConfirm
    }
}

// ---------------------------------------------------------------------------
// Deep links: aether://chat/<uuid> | aether://invite/<payload>
// ---------------------------------------------------------------------------

/// Longest deep link accepted; an invite payload is a few
/// hundred chars, anything past this is not ours.
pub const DEEP_LINK_MAX_CHARS: usize = 4096;

/// What a parsed deep link may do. There is deliberately
/// no variant that sends a request or a message: chat
/// opens an existing conversation, invite only previews.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeepLink {
    OpenChat(Uuid),
    InvitePreview(String),
}

/// Why a link was refused (routed Home + error).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeepLinkError {
    TooLong,
    BadScheme,
    BadHost,
    EmptyPayload,
    ExtraSegments,
    Fragment,
    ControlChars,
    BadPercentEncoding,
    BadChatId,
    BadInvitePayload,
}

fn percent_decode(text: &str) -> Result<String, DeepLinkError> {
    // Canonical encoding only: unreserved bytes raw,
    // everything else %XX with uppercase hex. A raw `:`,
    // `@`, `#`, `;`, `=`, `+`, lowercase %xx, etc. is a
    // non-canonical spelling and is refused, so one invite
    // has exactly one link form.
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = text
                    .get(i + 1..i + 3)
                    .ok_or(DeepLinkError::BadPercentEncoding)?;
                if !hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
                {
                    return Err(DeepLinkError::BadPercentEncoding);
                }
                let value =
                    u8::from_str_radix(hex, 16).map_err(|_| DeepLinkError::BadPercentEncoding)?;
                // Encoding an unreserved byte is non-canonical.
                if value.is_ascii_alphanumeric() || matches!(value, b'-' | b'.' | b'_' | b'~') {
                    return Err(DeepLinkError::BadPercentEncoding);
                }
                out.push(value);
                i += 3;
            }
            b if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') => {
                out.push(b);
                i += 1;
            }
            _ => return Err(DeepLinkError::BadPercentEncoding),
        }
    }
    String::from_utf8(out).map_err(|_| DeepLinkError::BadPercentEncoding)
}

fn canonical_uuid(text: &str) -> Option<Uuid> {
    // Lowercase hyphenated only: no braces, urn:, bare hex,
    // or uppercase spellings of the same id.
    let bytes = text.as_bytes();
    if bytes.len() != 36 {
        return None;
    }
    for (i, b) in bytes.iter().enumerate() {
        let ok = if matches!(i, 8 | 13 | 18 | 23) {
            *b == b'-'
        } else {
            b.is_ascii_digit() || (b'a'..=b'f').contains(b)
        };
        if !ok {
            return None;
        }
    }
    Uuid::parse_str(text).ok()
}

/// Parse the deep-link grammar. Canonical forms only:
/// `aether://chat/<lowercase-uuid>` and
/// `aether://invite/<percent-encoded invite>`. No query
/// spelling, no surrounding whitespace, no fragment, no
/// extra segments. Everything else is malformed.
///
/// # Errors
/// Returns the [`DeepLinkError`] naming why the link was
/// refused (too long, bad scheme/host, empty or extra
/// segments, fragment, control characters, bad percent
/// encoding, or a malformed chat id / invite payload).
pub fn parse_deep_link(text: &str) -> Result<DeepLink, DeepLinkError> {
    if text.chars().count() > DEEP_LINK_MAX_CHARS {
        return Err(DeepLinkError::TooLong);
    }
    if text.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(DeepLinkError::ControlChars);
    }
    if text.contains('#') {
        return Err(DeepLinkError::Fragment);
    }
    let rest = text
        .strip_prefix("aether://")
        .ok_or(DeepLinkError::BadScheme)?;
    let (host, tail) = match rest.split_once('/') {
        Some((host, tail)) => (host, Some(tail)),
        None => (rest, None),
    };
    match host {
        "chat" => {
            let tail = tail.ok_or(DeepLinkError::EmptyPayload)?;
            if tail.contains('/') || tail.contains('?') {
                return Err(DeepLinkError::ExtraSegments);
            }
            if tail.is_empty() {
                return Err(DeepLinkError::EmptyPayload);
            }
            canonical_uuid(tail)
                .map(DeepLink::OpenChat)
                .ok_or(DeepLinkError::BadChatId)
        }
        "invite" => {
            let tail = tail.ok_or(DeepLinkError::EmptyPayload)?;
            if tail.is_empty() {
                return Err(DeepLinkError::EmptyPayload);
            }
            if tail.contains('/') || tail.contains('?') {
                return Err(DeepLinkError::ExtraSegments);
            }
            let payload = percent_decode(tail)?;
            // A bare prefix (`aether2:` / `aether://u/` with
            // nothing after it) is not an invite: refuse it
            // here instead of previewing a confirm that can
            // only fail in `add_contact`.
            let plausible = (payload
                .strip_prefix("aether2:")
                .is_some_and(|rest| !rest.is_empty())
                || payload
                    .strip_prefix("aether://u/")
                    .is_some_and(|rest| !rest.is_empty()))
                && !payload.chars().any(char::is_whitespace)
                && !payload.chars().any(char::is_control);
            if !plausible {
                return Err(DeepLinkError::BadInvitePayload);
            }
            Ok(DeepLink::InvitePreview(payload))
        }
        _ => Err(DeepLinkError::BadHost),
    }
}

// ---------------------------------------------------------------------------
// Share-intent preview sanitisation
// ---------------------------------------------------------------------------

/// Cap for shared text staged into the composer preview.
/// Longer shares are truncated with a visible marker, not
/// silently sent whole.
pub const SHARE_TEXT_MAX_CHARS: usize = 4000;

/// Sanitised share preview: control/bidi-override chars
/// stripped (they can disguise what will be sent), CRLF
/// normalised, outer whitespace trimmed, length capped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharePreview {
    pub text: String,
    pub truncated: bool,
    pub stripped_controls: bool,
}

#[must_use]
pub fn sanitise_share_text(raw: &str) -> SharePreview {
    let mut stripped = false;
    let mut out = String::with_capacity(raw.len().min(SHARE_TEXT_MAX_CHARS));
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        // Bidi overrides/isolates and marks, plus invisible
        // format chars that can disguise the previewed text.
        // ZWNJ/ZWJ (U+200C/U+200D) are kept: they are
        // load-bearing in Bengali/Indic shaping and emoji.
        let bidi_override = matches!(
            ch,
            '\u{061C}'
                | '\u{00AD}'
                | '\u{200B}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        );
        if bidi_override || (ch.is_control() && !matches!(ch, '\n' | '\t' | '\r')) {
            stripped = true;
            continue;
        }
        // CR and CRLF both normalise to LF; a lone CR is a
        // line break, never silently deleted (and plain
        // CRLF is not "stripped controls").
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
            continue;
        }
        out.push(ch);
    }
    // Collapse the blank-line runs a stripped payload can
    // leave, but keep single paragraph breaks.
    let mut cleaned = String::with_capacity(out.len());
    let mut blank_run = 0usize;
    for line in out.lines() {
        if line.trim().is_empty() {
            blank_run += 1;
            if blank_run > 1 {
                continue;
            }
        } else {
            blank_run = 0;
        }
        cleaned.push_str(line.trim_end());
        cleaned.push('\n');
    }
    let cleaned = cleaned.trim().to_string();
    let truncated = cleaned.chars().count() > SHARE_TEXT_MAX_CHARS;
    let text = if truncated {
        let mut cut: String = cleaned.chars().take(SHARE_TEXT_MAX_CHARS).collect();
        cut.push('…');
        cut
    } else {
        cleaned
    };
    SharePreview {
        text,
        truncated,
        stripped_controls: stripped,
    }
}

// ---------------------------------------------------------------------------
// Search-or-add honesty + chat-list filters + pending cap
// ---------------------------------------------------------------------------

/// State of the Add-by-ID lookup row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LookupState {
    /// Pre-search default: no lookup submitted yet (or the
    /// query was cleared). Wired as the initial
    /// `peer-lookup-state` in `wire_telegram_search`.
    #[default]
    Idle,
    Searching,
    Found,
    NoResults,
    Offline,
    Failed,
}

impl LookupState {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Searching => "searching",
            Self::Found => "found",
            Self::NoResults => "no-results",
            Self::Offline => "offline",
            Self::Failed => "failed",
        }
    }
}

/// Derive the lookup row state from real inputs: offline
/// (DHT off / node down) is never reported as "no such
/// person", and a failed lookup is never "no results".
#[must_use]
#[expect(clippy::fn_params_excessive_bools)] // independent lookup inputs, mirroring the UI row state
pub fn lookup_state(
    query_is_endpoint_id: bool,
    searching: bool,
    found: bool,
    lookup_failed: bool,
    online: bool,
) -> LookupState {
    if !query_is_endpoint_id {
        // A submitted non-ID is a failed lookup, not idle;
        // Idle is only the pre-search default property.
        LookupState::Failed
    } else if searching {
        LookupState::Searching
    } else if found {
        LookupState::Found
    } else if !online {
        LookupState::Offline
    } else if lookup_failed {
        LookupState::Failed
    } else {
        LookupState::NoResults
    }
}

/// Pending requests shown before the collapse banner:
/// a flood of requests must not bury the chat list.
pub const PENDING_VISIBLE_CAP: usize = 3;

/// `(visible, hidden)` for the pending banner given the
/// total and whether the user expanded it.
#[must_use]
pub fn pending_cap(total: usize, expanded: bool) -> (usize, usize) {
    if expanded || total <= PENDING_VISIBLE_CAP {
        (total, 0)
    } else {
        (PENDING_VISIBLE_CAP, total - PENDING_VISIBLE_CAP)
    }
}

// ---------------------------------------------------------------------------
// Chat-row preview precedence
// ---------------------------------------------------------------------------

/// What a chat row's preview line shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreviewKind {
    Typing,
    Draft,
    Failed,
    LastMessage,
    Empty,
}

impl PreviewKind {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Typing => "typing",
            Self::Draft => "draft",
            Self::Failed => "failed",
            Self::LastMessage => "message",
            Self::Empty => "empty",
        }
    }
}

/// Typing (live, ephemeral) wins, then our unsent draft,
/// then a failed own last message, then the last message.
/// A draft never hides a live typing signal, and a failed
/// send is never dressed up as delivered text.
#[must_use]
#[expect(clippy::fn_params_excessive_bools)] // independent preview inputs in precedence order
pub fn preview_kind(
    typing: bool,
    has_draft: bool,
    last_failed: bool,
    has_last: bool,
) -> PreviewKind {
    if typing {
        PreviewKind::Typing
    } else if has_draft {
        PreviewKind::Draft
    } else if last_failed {
        PreviewKind::Failed
    } else if has_last {
        PreviewKind::LastMessage
    } else {
        PreviewKind::Empty
    }
}

// ---------------------------------------------------------------------------
// Reply-draft persistence (per conversation)
// ---------------------------------------------------------------------------

const APP_STATE_REPLY_DRAFTS: &str = "reply_drafts_v1";

fn load_reply_drafts(state: &AppState) -> HashMap<String, String> {
    state
        .store
        .get_app_state(APP_STATE_REPLY_DRAFTS)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_reply_drafts(state: &AppState, map: &HashMap<String, String>) {
    if let Err(e) = state.store.put_app_state(APP_STATE_REPLY_DRAFTS, map) {
        tracing::warn!("could not save reply drafts: {e}");
    }
}

/// Persist the current reply target against the open
/// conversation (`None` clears that conversation's entry),
/// so switching chats or restarting restores the reply
/// context instead of silently dropping it.
pub fn persist_reply_target(
    state: &AppState,
    conversation_id: Option<Uuid>,
    reply_to: Option<Uuid>,
) {
    let Some(conversation_id) = conversation_id else {
        return;
    };
    let mut map = load_reply_drafts(state);
    match reply_to {
        Some(message_id) => {
            map.insert(conversation_id.to_string(), message_id.to_string());
        }
        None => {
            map.remove(&conversation_id.to_string());
        }
    }
    save_reply_drafts(state, &map);
}

/// Restore the persisted reply target for a conversation
/// being opened. A target whose message no longer exists
/// (deleted / expired) is dropped, never resurrected.
pub fn restore_reply_target(app: &AppWindow, state: &AppState, conversation_id: Option<Uuid>) {
    let target = conversation_id.and_then(|id| {
        load_reply_drafts(state)
            .get(&id.to_string())
            .and_then(|raw| Uuid::parse_str(raw).ok())
    });
    let valid = target.filter(|message_id| {
        state
            .store
            .get_message(&message_id.to_string())
            .ok()
            .flatten()
            .is_some()
    });
    if target.is_some() && valid.is_none() {
        persist_reply_target(state, conversation_id, None);
    }
    if let Ok(mut reply_to) = state.reply_to.lock() {
        *reply_to = valid;
    }
    let context = valid.map_or_else(String::new, |message_id| {
        let quote = reply_quote_for(state, &message_id.to_string());
        if quote.is_empty() {
            "Replying…".to_string()
        } else {
            format!("Replying — {quote}")
        }
    });
    if let Ok(mut stored) = state.reply_context.lock() {
        stored.clone_from(&context);
    }
    app.set_reply_context(SharedString::from(crate::localise_ui(context)));
}

// ---------------------------------------------------------------------------
// Wiring: deep-link / share previews + external intent poll
// ---------------------------------------------------------------------------

/// Staged preview payloads. Held in Rust, not in Slint
/// properties, so an invite payload is never rendered or
/// copied by accident; the UI shows only a summary.
#[derive(Default)]
struct StagedPreview {
    invite_payload: Option<String>,
    share_text: Option<String>,
}

fn staged() -> &'static Mutex<StagedPreview> {
    static STAGED: OnceLock<Mutex<StagedPreview>> = OnceLock::new();
    STAGED.get_or_init(|| Mutex::new(StagedPreview::default()))
}

fn home_with_error(app: &AppWindow, weak: &Weak<AppWindow>, state: &AppState, en: &str, bn: &str) {
    app.set_current_page(SharedString::from("chats"));
    app.set_deep_link_preview_visible(false);
    app.set_share_preview_visible(false);
    show_error(weak, tr(state, en, bn));
}

pub(crate) fn clear_staged_previews(app: &AppWindow) {
    if let Ok(mut guard) = staged().lock() {
        guard.invite_payload = None;
        guard.share_text = None;
    }
    app.set_deep_link_preview_visible(false);
    app.set_share_preview_visible(false);
    app.set_share_preview_text(SharedString::default());
}

/// Route one deep link: existing chat opens, invite
/// previews (explicit Add only), malformed goes Home
/// with an error. Never sends a contact request.
fn route_deep_link(app: &AppWindow, weak: &Weak<AppWindow>, state: &Arc<AppState>, text: &str) {
    if crate::app_lock_app::is_locked() {
        return; // drop, never defer past the PIN pad
    }
    match parse_deep_link(text) {
        Ok(DeepLink::OpenChat(conversation_id)) => {
            match conversation_record(state, conversation_id) {
                Some(_) => {
                    app.set_current_page(SharedString::from("chats"));
                    clear_error(weak);
                    select_chat_by_id(app, state, conversation_id); // slice11 R3: by id, never title
                }
                None => home_with_error(
                    app,
                    weak,
                    state,
                    "That chat link does not match a conversation on this device.",
                    "এই চ্যাট লিংক এই ডিভাইসের কোনো কথোপকথনের সঙ্গে মেলে না।",
                ),
            }
        }
        Ok(DeepLink::InvitePreview(payload)) => {
            if let Ok(mut guard) = staged().lock() {
                guard.invite_payload = Some(payload);
            }
            app.set_current_page(SharedString::from("chats"));
            app.set_deep_link_preview_visible(true);
            clear_error(weak);
        }
        Err(_) => home_with_error(
            app,
            weak,
            state,
            "That link is not a valid Aether chat or invite link.",
            "এই লিংকটি বৈধ Aether চ্যাট বা ইনভাইট লিংক নয়।",
        ),
    }
}

/// Stage shared text for preview. Sending happens only
/// from the preview's explicit Send button, into the
/// currently open chat.
fn stage_share_text(app: &AppWindow, weak: &Weak<AppWindow>, state: &AppState, raw: &str) {
    if crate::app_lock_app::is_locked() {
        return;
    }
    let preview = sanitise_share_text(raw);
    if preview.text.is_empty() {
        home_with_error(
            app,
            weak,
            state,
            "Nothing to share: the shared text was empty after cleaning.",
            "শেয়ার করার মতো কিছু নেই: পরিষ্কারের পর লেখাটি খালি।",
        );
        return;
    }
    app.set_share_preview_text(SharedString::from(preview.text.clone()));
    app.set_share_preview_truncated(preview.truncated);
    app.set_share_preview_stripped(preview.stripped_controls);
    if let Ok(mut guard) = staged().lock() {
        guard.share_text = Some(preview.text);
    }
    app.set_share_preview_visible(true);
    clear_error(weak);
}

/// Wire the slice11 callbacks. Called once from init.
#[expect(clippy::too_many_lines)] // one cohesive wiring flow; splitting hurts locality
pub fn wire(app: &AppWindow, state: &Arc<AppState>) {
    // Back precedence: the shipped Slint dispatcher asks
    // this table, so tests and behaviour cannot drift.
    app.on_resolve_back(
        |exit_confirm,
         locked,
         modal,
         search,
         pending,
         selection,
         conversation,
         settings_section,
         other_page,
         two_pane| {
            SharedString::from(
                back_action(BackState {
                    exit_confirm_visible: exit_confirm,
                    locked,
                    two_pane,
                    modal_open: modal,
                    search_active: search,
                    pending_route_open: pending,
                    selection_active: selection,
                    conversation_open: conversation,
                    settings_section_open: settings_section,
                    on_settings_page: false,
                    on_other_page: other_page,
                })
                .code(),
            )
        },
    );
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_open_deep_link(move |text| {
        if let Some(app) = weak.upgrade() {
            route_deep_link(&app, &weak, &state_clone, text.as_str());
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_confirm_deep_link_invite(move || {
        let payload = staged()
            .lock()
            .ok()
            .and_then(|mut guard| guard.invite_payload.take());
        let Some(app) = weak.upgrade() else { return };
        app.set_deep_link_preview_visible(false);
        if crate::app_lock_app::is_locked() {
            return;
        }
        let Some(payload) = payload else { return };
        // Explicit user confirmation is the only path from
        // a link to a contact request (worker thread: the
        // handshake dial blocks).
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        let state_for_work = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || add_contact(&state_for_work, &payload, ""),
            move |app, result| match result {
                Ok(()) => {
                    clear_error(&weak_for_done);
                    refresh_chats(app, &state_for_done);
                    refresh_messages(app, &state_for_done);
                }
                Err(e) => show_error(&weak_for_done, &e.to_string()),
            },
        );
    });

    let weak = app.as_weak();
    app.on_cancel_deep_link_preview(move || {
        if let Ok(mut guard) = staged().lock() {
            guard.invite_payload = None;
        }
        if let Some(app) = weak.upgrade() {
            app.set_deep_link_preview_visible(false);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_preview_share_text(move |text| {
        if let Some(app) = weak.upgrade() {
            stage_share_text(&app, &weak, &state_clone, text.as_str());
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_confirm_share_send(move || {
        let text = staged()
            .lock()
            .ok()
            .and_then(|mut guard| guard.share_text.take());
        let Some(app) = weak.upgrade() else { return };
        app.set_share_preview_visible(false);
        if crate::app_lock_app::is_locked() {
            return;
        }
        let Some(text) = text else { return };
        // Pin the target conversation NOW, from Rust state
        // (never the Slint title string): the worker below
        // must send into the chat the preview named, even
        // if the user switches chats while it runs.
        let conversation_id = state_clone
            .current_conversation
            .lock()
            .ok()
            .and_then(|guard| *guard);
        let Some(conversation_id) = conversation_id else {
            show_error(
                &weak,
                tr(
                    &state_clone,
                    "Open a chat first, then share into it.",
                    "আগে একটি চ্যাট খুলুন, তারপর সেখানে শেয়ার করুন।",
                ),
            );
            return;
        };
        // Mode gate: the composer is hidden outside normal
        // mode, so a share must not become the back door
        // into a blocked / unknown / trust-request /
        // syncing / ended conversation. (The composer's
        // `send-message` handler has no such gate, and
        // invoking it would also hijack an in-progress
        // edit and clear the unsent draft on success.)
        let mode = conversation_record(&state_clone, conversation_id)
            .map(|record| mode_for_record(&state_clone, &record).0);
        if !mode.is_some_and(ConversationMode::composer_visible) {
            show_error(
                &weak,
                tr(
                    &state_clone,
                    "This conversation cannot receive messages right now, so the shared text was not sent.",
                    "এই কথোপকথনে এখন বার্তা পাঠানো যাবে না, তাই শেয়ার করা লেখাটি পাঠানো হয়নি।",
                ),
            );
            return;
        }
        // The one explicit Send: straight into the pinned
        // conversation, bypassing composer state (edit
        // target, reply quote, draft) entirely.
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        let state_for_work = state_clone.clone();
        run_in_background(
            weak.clone(),
            move || send_text_to_conversation(&state_for_work, conversation_id, &text),
            move |app, result| match result {
                Ok(()) => {
                    clear_error(&weak_for_done);
                    refresh_chats(app, &state_for_done);
                    refresh_messages(app, &state_for_done);
                }
                Err(e) => show_error(&weak_for_done, &e.to_string()),
            },
        );
    });

    let weak = app.as_weak();
    app.on_cancel_share_preview(move || {
        if let Ok(mut guard) = staged().lock() {
            guard.share_text = None;
        }
        if let Some(app) = weak.upgrade() {
            app.set_share_preview_visible(false);
        }
    });

    // External intent poll (Android VIEW/SEND via the
    // DeepLinkActivity trampoline queue). Desktop no-op.
    let weak = app.as_weak();
    app.on_poll_external_intent(move || {
        let Some((kind, payload)) = take_external_intent() else {
            return;
        };
        let Some(app) = weak.upgrade() else { return };
        // External intents enter through the same callbacks
        // as any in-app link/share, so there is one path.
        match kind.as_str() {
            "view" => app.invoke_open_deep_link(SharedString::from(payload)),
            "send" => app.invoke_preview_share_text(SharedString::from(payload)),
            _ => {}
        }
    });
}

/// Take the staged Android intent from the
/// `DeepLinkActivity` trampoline: `("view", uri)` for
/// `aether://…` links, `("send", text)` for shared text.
/// `None` on desktop or when nothing is staged. Taking
/// clears the slot, so repeats route again.
#[cfg(not(target_os = "android"))]
fn take_external_intent() -> Option<(String, String)> {
    None
}

#[cfg(target_os = "android")]
fn take_external_intent() -> Option<(String, String)> {
    // DeepLinkActivity trampoline queue: VIEW/SEND land
    // there (warm onNewIntent never reaches this
    // singleTask NativeActivity), are staged in a bounded
    // FIFO (8; oldest dropped), and cleared on take — so
    // the same link tapped twice routes twice, with no
    // fingerprint dedup. One entry per 2 s poll.
    let app = crate::android::android_app()?;
    let vm = crate::android::java_vm(&app)?;
    let outcome =
        vm.attach_current_thread(|env| -> jni::errors::Result<Option<(String, String)>> {
            let class = crate::android::load_app_class_current(env, "org.aether.DeepLinkActivity")?;
            let result = env
                .call_static_method(
                    class,
                    jni::jni_str!("takePending"),
                    jni::jni_sig!("()[Ljava/lang/String;"),
                    &[],
                )?
                .l()?;
            if result.is_null() {
                return Ok(None);
            }
            let array: jni::objects::JObjectArray<'_, jni::objects::JString<'_>> =
                env.cast_local::<jni::objects::JObjectArray<'_, jni::objects::JString<'_>>>(
                    result,
                )?;
            if array.len(env)? != 2 {
                return Ok(None);
            }
            let kind = array.get_element(env, 0)?.try_to_string(env)?;
            let payload = array.get_element(env, 1)?.try_to_string(env)?;
            Ok(Some((kind, payload)))
        });
    outcome.ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> ModeFacts {
        ModeFacts {
            local_is_member: true,
            known_contact: true,
            ..ModeFacts::default()
        }
    }

    #[test]
    fn mode_precedence_table() {
        assert_eq!(conversation_mode(facts()), ConversationMode::Normal);
        // Saved Messages is always normal, even "blocked".
        assert_eq!(
            conversation_mode(ModeFacts {
                is_saved_messages: true,
                blocked: true,
                ..facts()
            }),
            ConversationMode::Normal
        );
        // Blocked beats pending-incoming.
        assert_eq!(
            conversation_mode(ModeFacts {
                blocked: true,
                pending_incoming: true,
                ..facts()
            }),
            ConversationMode::Blocked
        );
        // Group: member normal, non-member ended (even if
        // a contact row exists).
        assert_eq!(
            conversation_mode(ModeFacts {
                is_group_or_channel: true,
                ..facts()
            }),
            ConversationMode::Normal
        );
        assert_eq!(
            conversation_mode(ModeFacts {
                is_group_or_channel: true,
                local_is_member: false,
                ..facts()
            }),
            ConversationMode::Ended
        );
        // A blocked group member does not block the group.
        assert_eq!(
            conversation_mode(ModeFacts {
                is_group_or_channel: true,
                blocked: true,
                ..facts()
            }),
            ConversationMode::Normal
        );
        // Direct states in precedence order.
        assert_eq!(
            conversation_mode(ModeFacts {
                pending_incoming: true,
                pending_outgoing: true,
                ..facts()
            }),
            ConversationMode::TrustRequest
        );
        assert_eq!(
            conversation_mode(ModeFacts {
                pending_outgoing: true,
                ..facts()
            }),
            ConversationMode::Syncing
        );
        assert_eq!(
            conversation_mode(ModeFacts {
                known_contact: false,
                ..facts()
            }),
            ConversationMode::Unknown
        );
        // Composer/header actions only in normal mode.
        for mode in [
            ConversationMode::Unknown,
            ConversationMode::TrustRequest,
            ConversationMode::Syncing,
            ConversationMode::Blocked,
            ConversationMode::Ended,
        ] {
            assert!(!mode.composer_visible(), "{mode:?}");
            assert!(!mode.header_actions_visible(), "{mode:?}");
        }
        assert!(ConversationMode::Normal.composer_visible());
    }

    #[test]
    fn back_precedence_table() {
        // Each layer beats every layer below it.
        let all = BackState {
            exit_confirm_visible: false,
            locked: false,
            two_pane: false,
            modal_open: true,
            search_active: true,
            pending_route_open: true,
            selection_active: true,
            conversation_open: true,
            settings_section_open: true,
            on_settings_page: true,
            on_other_page: true,
        };
        assert_eq!(back_action(all), BackAction::CloseModal);
        let step = BackState {
            modal_open: false,
            ..all
        };
        assert_eq!(back_action(step), BackAction::ClearSearch);
        let step = BackState {
            search_active: false,
            ..step
        };
        assert_eq!(back_action(step), BackAction::ClosePending);
        let step = BackState {
            pending_route_open: false,
            ..step
        };
        assert_eq!(back_action(step), BackAction::ClearSelection);
        let step = BackState {
            selection_active: false,
            ..step
        };
        assert_eq!(back_action(step), BackAction::CloseConversation);
        let step = BackState {
            conversation_open: false,
            ..step
        };
        assert_eq!(back_action(step), BackAction::SettingsSectionToIndex);
        let step = BackState {
            settings_section_open: false,
            ..step
        };
        assert_eq!(back_action(step), BackAction::PageToChats);
        assert_eq!(
            back_action(BackState::default()),
            BackAction::ShowExitConfirm
        );
        // Two-pane: conversation layer does not pop.
        assert_eq!(
            back_action(BackState {
                conversation_open: true,
                two_pane: true,
                ..BackState::default()
            }),
            BackAction::ShowExitConfirm
        );
        assert_eq!(
            back_action(BackState {
                locked: true,
                modal_open: true,
                ..BackState::default()
            }),
            BackAction::ShowExitConfirm
        );
        assert_eq!(
            back_action(BackState {
                exit_confirm_visible: true,
                modal_open: true,
                ..BackState::default()
            }),
            BackAction::DismissExitConfirm
        );
    }

    #[test]
    fn back_from_any_tab_never_exits() {
        // User directive: Back from a tab/page steps to
        // chats; only the chats root asks before exit.
        // (on_other_page is current-page != "chats" in
        // handle-back: calls/contacts/groups/stories/
        // settings/new-message/pending all land here, and
        // pending/settings-section are consumed earlier.)
        for two_pane in [false, true] {
            assert_eq!(
                back_action(BackState {
                    on_other_page: true,
                    two_pane,
                    ..BackState::default()
                }),
                BackAction::PageToChats
            );
            assert_eq!(
                back_action(BackState {
                    on_settings_page: true,
                    two_pane,
                    ..BackState::default()
                }),
                BackAction::PageToChats
            );
        }
        // Root chats list: ask, never exit directly; the
        // dialog's own Back dismisses it and stays.
        assert_eq!(
            back_action(BackState::default()),
            BackAction::ShowExitConfirm
        );
        assert_eq!(
            back_action(BackState {
                exit_confirm_visible: true,
                ..BackState::default()
            }),
            BackAction::DismissExitConfirm
        );
        // Every code the Slint default body / dispatcher
        // switches on (guard enforces the Slint side).
        let codes: Vec<&str> = [
            BackAction::CloseModal,
            BackAction::ClearSearch,
            BackAction::ClosePending,
            BackAction::ClearSelection,
            BackAction::CloseConversation,
            BackAction::SettingsSectionToIndex,
            BackAction::PageToChats,
            BackAction::ShowExitConfirm,
            BackAction::DismissExitConfirm,
        ]
        .iter()
        .map(|a| a.code())
        .collect();
        assert_eq!(
            codes,
            [
                "close-modal",
                "clear-search",
                "close-pending",
                "clear-selection",
                "close-conversation",
                "settings-section",
                "page-to-chats",
                "show-exit-confirm",
                "dismiss-exit-confirm",
            ]
        );
    }

    #[test]
    fn deep_link_grammar_accepts_canonical_forms() {
        let id = Uuid::now_v7();
        assert_eq!(
            parse_deep_link(&format!("aether://chat/{id}")),
            Ok(DeepLink::OpenChat(id))
        );
        // Invite payload is percent-encoded aether2: invite.
        assert_eq!(
            parse_deep_link("aether://invite/aether2%3Aabc%40host%23fp"),
            Ok(DeepLink::InvitePreview("aether2:abc@host#fp".to_string()))
        );
        // Query spelling is non-canonical: refused.
        assert_eq!(
            parse_deep_link("aether://invite?invite=aether2%3Aabc"),
            Err(DeepLinkError::BadHost)
        );
    }

    #[test]
    fn deep_link_grammar_rejects_malformed() {
        for (link, err) in [
            ("https://chat/abc", DeepLinkError::BadScheme),
            ("aether://settings/x", DeepLinkError::BadHost),
            ("aether://chat/", DeepLinkError::EmptyPayload),
            ("aether://chat/not-a-uuid", DeepLinkError::BadChatId),
            (
                "aether://chat/123e4567-e89b-12d3-a456-426614174000/extra",
                DeepLinkError::ExtraSegments,
            ),
            ("aether://invite/", DeepLinkError::EmptyPayload),
            (
                "aether://invite/hello%20world",
                DeepLinkError::BadInvitePayload,
            ),
            ("aether://invite/%zz", DeepLinkError::BadPercentEncoding),
            ("aether://chat/abc#frag", DeepLinkError::Fragment),
            // Non-canonical spellings of the same target.
            (
                "aether://chat/123E4567-E89B-12D3-A456-426614174000",
                DeepLinkError::BadChatId,
            ),
            (
                "aether://chat/{123e4567-e89b-12d3-a456-426614174000}",
                DeepLinkError::BadChatId,
            ),
            (
                "aether://chat/123e4567e89b12d3a456426614174000",
                DeepLinkError::BadChatId,
            ),
            ("AETHER://chat/abc", DeepLinkError::BadScheme),
            (" aether://chat/abc", DeepLinkError::ControlChars),
            (
                "aether://invite/aether2:abc",
                DeepLinkError::BadPercentEncoding,
            ),
            (
                "aether://invite/aether2%3aabc",
                DeepLinkError::BadPercentEncoding,
            ),
            (
                "aether://invite/%61ether2%3Aabc",
                DeepLinkError::BadPercentEncoding,
            ),
            // Bare invite prefixes preview nothing.
            (
                "aether://invite/aether2%3A",
                DeepLinkError::BadInvitePayload,
            ),
            (
                "aether://invite/aether%3A%2F%2Fu%2F",
                DeepLinkError::BadInvitePayload,
            ),
        ] {
            assert_eq!(parse_deep_link(link), Err(err), "{link}");
        }
        let long = format!("aether://invite/{}", "a".repeat(DEEP_LINK_MAX_CHARS));
        assert_eq!(parse_deep_link(&long), Err(DeepLinkError::TooLong));
        // An invite link can only ever preview: the enum has
        // no send/request variant to reach by parsing.
        assert!(matches!(
            parse_deep_link("aether://invite/aether2%3Aabc"),
            Ok(DeepLink::InvitePreview(_))
        ));
    }

    #[test]
    fn share_sanitisation_strips_disguise_and_caps() {
        let preview = sanitise_share_text("  hello\u{202E}evil\u{0007}\r\nworld  \n\n\nnext ");
        assert_eq!(preview.text, "helloevil\nworld\n\nnext");
        assert!(preview.stripped_controls);
        assert!(!preview.truncated);
        let long = sanitise_share_text(&"x".repeat(SHARE_TEXT_MAX_CHARS + 10));
        assert!(long.truncated);
        assert_eq!(long.text.chars().count(), SHARE_TEXT_MAX_CHARS + 1);
        assert_eq!(sanitise_share_text("\u{0001}\u{202E}").text, "");
        // Lone CR is a line break, not a deletion; plain
        // CRLF normalises without claiming stripped controls.
        let cr = sanitise_share_text("a\rb\r\nc\nd");
        assert_eq!(cr.text, "a\nb\nc\nd");
        assert!(!cr.stripped_controls);
        // Bidi marks / invisible format chars are stripped;
        // ZWJ survives (Bengali shaping, emoji sequences).
        let marks =
            sanitise_share_text("x\u{200E}\u{200F}\u{061C}\u{200B}\u{2060}\u{00AD}y\u{200D}z");
        assert_eq!(marks.text, "xy\u{200D}z");
        assert!(marks.stripped_controls);
    }

    #[test]
    fn lookup_states_are_honest() {
        // Pre-search default is idle, never a result claim.
        assert_eq!(LookupState::default(), LookupState::Idle);
        assert_eq!(LookupState::default().code(), "idle");
        // Submitted non-ID: failed, no directory implied.
        assert_eq!(
            lookup_state(false, false, false, false, true),
            LookupState::Failed
        );
        assert_eq!(
            lookup_state(true, true, false, false, true),
            LookupState::Searching
        );
        assert_eq!(
            lookup_state(true, false, true, false, true),
            LookupState::Found
        );
        // Offline is not "no such person".
        assert_eq!(
            lookup_state(true, false, false, false, false),
            LookupState::Offline
        );
        // Failure is not "no results".
        assert_eq!(
            lookup_state(true, false, false, true, true),
            LookupState::Failed
        );
        assert_eq!(
            lookup_state(true, false, false, false, true),
            LookupState::NoResults
        );
    }

    #[test]
    fn pending_cap_collapses_floods() {
        assert_eq!(pending_cap(0, false), (0, 0));
        assert_eq!(pending_cap(3, false), (3, 0));
        assert_eq!(pending_cap(10, false), (3, 7));
        assert_eq!(pending_cap(10, true), (10, 0));
    }

    #[test]
    fn preview_precedence() {
        assert_eq!(preview_kind(true, true, true, true), PreviewKind::Typing);
        assert_eq!(preview_kind(false, true, true, true), PreviewKind::Draft);
        assert_eq!(preview_kind(false, false, true, true), PreviewKind::Failed);
        assert_eq!(
            preview_kind(false, false, false, true),
            PreviewKind::LastMessage
        );
        assert_eq!(preview_kind(false, false, false, false), PreviewKind::Empty);
    }
}
