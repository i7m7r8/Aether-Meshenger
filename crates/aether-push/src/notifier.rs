//! Local (on-device) notification backends.
//!
//! The [`LocalNotifier`] trait is the seam between the push layer
//! and the platform: Android implements it over JNI (the Java
//! `PushNotifications` helper in `aether-app`), desktop over
//! `notify-send`, and tests over [`NoopNotifier`]. The trait only
//! ever receives the title/body the app already decided to show —
//! never message content from the network (see the sender's
//! privacy rule: notifications carry the sender's name and a
//! generic "New message", never the text).

/// Localised action labels for a message notification. The app
/// fills these in the UI language (EN/BN); the platform backend
/// only renders them, so no English leaks into a BN notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationLabels {
    /// "Reply" action button.
    pub reply: String,
    /// Hint inside the reply text field.
    pub reply_hint: String,
    /// "Mark as read" action button.
    pub mark_read: String,
    /// Group-summary line ("New messages").
    pub summary: String,
    /// "Accept" action button (contact-request kind only).
    pub accept: String,
    /// "Decline" action button (contact-request kind only).
    pub decline: String,
}

impl Default for NotificationLabels {
    fn default() -> Self {
        Self {
            reply: "Reply".to_string(),
            reply_hint: "Reply…".to_string(),
            mark_read: "Mark as read".to_string(),
            summary: "New messages".to_string(),
            accept: "Accept".to_string(),
            decline: "Decline".to_string(),
        }
    }
}

/// What a local notification is for. Kinds never share a
/// platform tag / channel / group: before this, a contact
/// request, SOS alert or geofence alert reused the message
/// notification for the same conversation (or the empty-id
/// slot) and silently replaced it, and cancelling the chat
/// notification cancelled the alert too.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum NotificationKind {
    /// Ordinary incoming message (grouped, Reply actions).
    #[default]
    Message,
    /// Contact request awaiting accept (no Reply).
    ContactRequest,
    /// Emergency SOS alert / cancellation (high priority).
    Sos,
    /// Live-location geofence arrival / departure.
    Geofence,
    /// Unread-chat reminder timer fired (tap opens the
    /// chat; never merged into its message notification,
    /// so the reminder alerts even when the chat's
    /// message notification is already in the shade).
    Reminder,
}

impl NotificationKind {
    /// Stable wire / JNI code.
    #[must_use]
    pub const fn code(self) -> i32 {
        match self {
            Self::Message => 0,
            Self::ContactRequest => 1,
            Self::Sos => 2,
            Self::Geofence => 3,
            Self::Reminder => 4,
        }
    }

    /// Short stable tag prefix, distinct per kind.
    #[must_use]
    pub const fn tag_prefix(self) -> &'static str {
        match self {
            Self::Message => "message:",
            Self::ContactRequest => "contact:",
            Self::Sos => "sos:",
            Self::Geofence => "geofence:",
            Self::Reminder => "reminder:",
        }
    }
}

/// One message notification to show, Signal-style: one
/// notification per conversation (replaced, not stacked, as more
/// messages arrive), grouped under a summary, with Reply /
/// Mark-as-read actions when `allow_reply` is set.
///
/// Privacy rule (unchanged): `body` is a generic line such as
/// "New message" — never message content. `sender_name` is the
/// display name the user already knows; for a group, `title` is
/// the group name and `sender_name` the member who wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationRequest {
    /// What this notification is for (tag/channel separation).
    pub kind: NotificationKind,
    /// Conversation title: sender name (1:1) or group title.
    pub title: String,
    /// Generic body line, never message content.
    pub body: String,
    /// Conversation the notification opens / replies into.
    pub conversation_id: String,
    /// Requester peer id (contact-request kind only): the
    /// Accept / Decline shade actions carry it back so the app
    /// settles exactly this request. Empty for every other kind.
    pub peer_id: String,
    /// Display name of the member who sent the message.
    pub sender_name: String,
    /// Whether this is a group/channel conversation.
    pub is_group: bool,
    /// Unread count in this conversation (badge / summary).
    pub unread_count: u32,
    /// Whether Reply + Mark-as-read actions are offered. Off for
    /// contact requests, where replying before accepting would
    /// bypass the accept flow.
    pub allow_reply: bool,
    /// Silent count-refresh update: replace the existing
    /// notification without sound / vibration / heads-up
    /// (Android `onlyAlertOnce`). Set by the app's
    /// message-flood guard once a peer is over its alert
    /// budget; the message itself is unaffected.
    pub silent_update: bool,
    /// Localised action labels.
    pub labels: NotificationLabels,
}

impl NotificationRequest {
    /// A plain notification with no actions (the old behaviour,
    /// kept for contact requests and simple callers).
    #[must_use]
    pub fn plain(title: &str, body: &str, conversation_id: &str) -> Self {
        Self::plain_with_kind(NotificationKind::Message, title, body, conversation_id)
    }

    /// A plain notification of an explicit kind (contact
    /// request / SOS / geofence): no actions, and never
    /// merged into the conversation's message notification.
    #[must_use]
    pub fn plain_with_kind(
        kind: NotificationKind,
        title: &str,
        body: &str,
        conversation_id: &str,
    ) -> Self {
        Self {
            kind,
            title: title.to_string(),
            body: body.to_string(),
            conversation_id: conversation_id.to_string(),
            peer_id: String::new(),
            sender_name: title.to_string(),
            is_group: false,
            unread_count: 1,
            allow_reply: false,
            silent_update: false,
            labels: NotificationLabels::default(),
        }
    }
}

/// Localised action labels for a missed-call notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissedCallLabels {
    /// "Call back" action button.
    pub call_back: String,
    /// "Message" action button.
    pub message: String,
}

impl Default for MissedCallLabels {
    fn default() -> Self {
        Self {
            call_back: "Call back".to_string(),
            message: "Message".to_string(),
        }
    }
}

/// One missed-call notification, Signal-style: one per caller
/// (or group), replaced in place as more calls are missed,
/// with Call-back / Message actions. Tapping it opens the
/// Calls tab. `body` is a generic line such as "Missed video
/// call" — there is no message content to leak.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissedCallRequest {
    /// Caller display name, or the group title.
    pub title: String,
    /// Generic body line ("Missed audio call", "3 missed calls").
    pub body: String,
    /// Caller peer id (host peer for a group invite; may be
    /// empty for a group call with no single host).
    pub peer_id: String,
    /// Group conversation id, empty for a 1:1 call.
    pub group_id: String,
    /// Whether the missed call was a video call; Call back
    /// redials with the same media kind.
    pub video: bool,
    /// Unseen missed calls from this caller / group (badge).
    pub count: u32,
    /// Whether Call-back / Message actions are offered. Off
    /// while the app screen lock is engaged (or due past its
    /// relock timeout), mirroring `allow_reply` on message
    /// notifications: the shade must not dial or open a chat
    /// around the PIN pad. The notification itself still
    /// shows and tapping it opens the app onto the pad; the
    /// action handler re-checks at tap time, because the lock
    /// can engage after posting.
    pub allow_actions: bool,
    /// Silent update: replace the existing notification
    /// without sound / vibration / heads-up (Android
    /// `onlyAlertOnce`). Set for the action-less "unlock
    /// first" repost after a locked shade action is refused,
    /// so the refusal does not alert a second time.
    pub silent_update: bool,
    /// Localised action labels.
    pub labels: MissedCallLabels,
}

impl MissedCallRequest {
    /// Stable key identifying this caller / group, used to
    /// replace and cancel the notification.
    #[must_use]
    pub fn key(&self) -> String {
        missed_call_key(&self.peer_id, &self.group_id)
    }
}

/// Localised action labels for an incoming-call notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingCallLabels {
    /// "Answer" action button.
    pub answer: String,
    /// "Decline" action button.
    pub decline: String,
}

impl Default for IncomingCallLabels {
    fn default() -> Self {
        Self {
            answer: "Answer".to_string(),
            decline: "Decline".to_string(),
        }
    }
}

/// One ringing incoming call to surface outside the app:
/// Android `CallStyle` + full-screen intent, so a call that
/// arrives while the app is backgrounded (or the screen is
/// off / locked) can be answered or declined without first
/// hunting for the app — ringtone alone was the old behaviour.
///
/// There is only ever one ringing call, so the platform
/// backend replaces this notification in place and
/// [`LocalNotifier::cancel_incoming_call`] needs no key.
/// `body` is a generic localised line ("Incoming video
/// call"); when `allow_actions` is off (app screen lock
/// engaged) the app passes its "unlock first" line instead
/// and the backend posts without Answer / Decline, so the
/// shade can never answer around the PIN pad.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingCallRequest {
    /// Caller display name, or the group title.
    pub title: String,
    /// Generic body line, never message content.
    pub body: String,
    /// Caller peer id (host peer for a group invite). The
    /// answer / decline actions carry it back so the app can
    /// refuse a stale tap aimed at a call that already ended
    /// and was replaced by a different ringing call.
    pub peer_id: String,
    /// Group conversation id, empty for a 1:1 call.
    pub group_id: String,
    /// Whether the ringing call is a video call.
    pub video: bool,
    /// Whether Answer / Decline actions are offered. Off
    /// while the app screen lock is engaged (or due), the
    /// same rule as every other shade action; the
    /// notification still posts and tapping it opens the
    /// app onto the PIN pad. The action handler re-checks
    /// at tap time, because the lock can engage after
    /// posting.
    pub allow_actions: bool,
    /// Localised action labels.
    pub labels: IncomingCallLabels,
}

/// Stable missed-call notification key for a caller / group.
#[must_use]
pub fn missed_call_key(peer_id: &str, group_id: &str) -> String {
    if group_id.is_empty() {
        format!("peer:{peer_id}")
    } else {
        format!("group:{group_id}")
    }
}

/// Show a local notification on this device. Implementations are
/// best-effort: they return `false` when notifications cannot be
/// shown (no permission, no backend), never an error that would
/// break message delivery.
pub trait LocalNotifier: Send + Sync {
    /// Show a message notification. `title` is the sender's
    /// display name (or the group title), `body` is a generic
    /// line such as "New message" — never message content.
    /// `conversation_id` lets the platform open the right chat
    /// when the user taps the notification, where the platform
    /// supports it.
    fn notify_message(&self, title: &str, body: &str, conversation_id: &str) -> bool {
        self.notify_request(&NotificationRequest::plain(title, body, conversation_id))
    }

    /// Show a full Signal-style notification (per-conversation,
    /// grouped, with actions). The default falls back to the
    /// plain title/body form for backends without actions.
    fn notify_request(&self, request: &NotificationRequest) -> bool {
        let _ = request;
        false
    }

    /// Cancel the notification for one conversation (chat opened,
    /// marked read, or replied to). Default: unsupported.
    fn cancel_conversation(&self, conversation_id: &str) -> bool {
        let _ = conversation_id;
        false
    }

    /// Cancel the contact-request notification for one
    /// conversation (request accepted / declined in-app or from
    /// the shade). Default: unsupported.
    fn cancel_contact_request(&self, conversation_id: &str) -> bool {
        let _ = conversation_id;
        false
    }

    /// Show a missed-call notification. The default falls back
    /// to the plain title/body form for backends without
    /// actions; the key rides in the conversation slot so a
    /// later cancel still finds it where supported.
    fn notify_missed_call(&self, request: &MissedCallRequest) -> bool {
        self.notify_message(&request.title, &request.body, &request.key())
    }

    /// Cancel the missed-call notification for one caller /
    /// group key ([`missed_call_key`]). Default: unsupported.
    fn cancel_missed_call(&self, key: &str) -> bool {
        let _ = key;
        false
    }

    /// Cancel every missed-call notification (Calls tab
    /// opened, history cleared). Default: unsupported.
    fn cancel_all_missed_calls(&self) -> bool {
        false
    }

    /// Show the ringing incoming-call notification. The
    /// default falls back to the plain title/body form for
    /// backends without call actions.
    fn notify_incoming_call(&self, request: &IncomingCallRequest) -> bool {
        self.notify_message(&request.title, &request.body, "incoming-call")
    }

    /// Cancel the ringing incoming-call notification (the
    /// call was answered, declined, hung up, or expired).
    /// Default: unsupported.
    fn cancel_incoming_call(&self) -> bool {
        false
    }
}

/// A notifier that does nothing. Used on platforms without a
/// notification backend, and in tests.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopNotifier;

impl LocalNotifier for NoopNotifier {
    fn notify_message(&self, _title: &str, _body: &str, _conversation_id: &str) -> bool {
        false
    }
}

/// Desktop notifier via `notify-send` (freedesktop.org, present
/// on most Linux desktops). Best-effort: when `notify-send` is
/// missing or fails, this returns `false` and the message is
/// still in the chat — the notification is never load-bearing.
/// macOS / Windows have no backend here yet (`false`); the trait
/// keeps the door open for a real one.
///
/// Signal-style on desktop too, as far as `notify-send` allows:
/// `--replace-id` keyed by conversation (one notification per
/// chat, updated in place) and the unread count in the body.
/// Reply-from-notification needs a D-Bus action listener, which
/// `notify-send` cannot provide — not faked here.
#[derive(Clone, Debug, Default)]
pub struct CommandNotifier;

impl CommandNotifier {
    /// Stable per-conversation replace id for `notify-send`
    /// (FNV-1a over the conversation id, kept in a range that
    /// cannot collide with the app's other notification ids).
    #[must_use]
    pub fn replace_id(conversation_id: &str) -> u32 {
        let mut hash: u32 = 0x811c_9dc5;
        for byte in conversation_id.bytes() {
            hash ^= u32::from(byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
        100_000 + (hash % 900_000)
    }
}

impl LocalNotifier for CommandNotifier {
    fn notify_request(&self, request: &NotificationRequest) -> bool {
        // `notify-send` cannot replace silently — every post
        // pops up — so a silent flood update is coalesced
        // away on desktop; the next alerting post (or the
        // in-app badge) carries the exact count.
        if request.silent_update {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            let body = if request.unread_count > 1 {
                format!("{} ({})", request.body, request.unread_count)
            } else {
                request.body.clone()
            };
            let mut command = std::process::Command::new("notify-send");
            command.arg("--app-name=aether").arg(format!(
                "--replace-id={}",
                Self::replace_id(&format!(
                    "{}{}",
                    request.kind.tag_prefix(),
                    request.conversation_id
                ))
            ));
            if request.kind == NotificationKind::Sos {
                command.arg("--urgency=critical");
            }
            command
                .arg(&request.title)
                .arg(body)
                .output()
                .is_ok_and(|output| output.status.success())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = request;
            false
        }
    }

    fn notify_missed_call(&self, request: &MissedCallRequest) -> bool {
        // As with message notifications: `notify-send` cannot
        // replace silently, so a silent update (the locked
        // "unlock first" repost) is coalesced away on desktop.
        if request.silent_update {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            // notify-send cannot offer a Call-back action (no
            // D-Bus action listener); the notification itself
            // still shows, replaced per caller.
            std::process::Command::new("notify-send")
                .arg("--app-name=aether")
                .arg(format!(
                    "--replace-id={}",
                    Self::missed_replace_id(&request.key())
                ))
                .arg("--icon=call-missed")
                .arg(&request.title)
                .arg(&request.body)
                .output()
                .is_ok_and(|output| output.status.success())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = request;
            false
        }
    }

    fn notify_incoming_call(&self, request: &IncomingCallRequest) -> bool {
        // Desktop has no full-screen call surface here and
        // `notify-send` cannot offer Answer / Decline (no
        // D-Bus action listener); the notification still
        // shows, replaced in place while the call rings.
        // The app only posts this while backgrounded, which
        // desktop never reports, so this is a fallback path.
        #[cfg(target_os = "linux")]
        {
            std::process::Command::new("notify-send")
                .arg("--app-name=aether")
                .arg(format!("--replace-id={}", Self::incoming_call_replace_id()))
                .arg("--urgency=critical")
                .arg("--icon=call-start")
                .arg(&request.title)
                .arg(&request.body)
                .output()
                .is_ok_and(|output| output.status.success())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = request;
            false
        }
    }
}

impl CommandNotifier {
    /// Replace id for a missed-call notification: offset from
    /// the message range so the two never replace each other.
    #[must_use]
    pub fn missed_replace_id(key: &str) -> u32 {
        Self::replace_id(key) + 1_000_000
    }

    /// Replace id for the ringing incoming-call notification:
    /// its own offset, so it never replaces a message or a
    /// missed-call notification (or the reverse).
    #[must_use]
    pub fn incoming_call_replace_id() -> u32 {
        Self::replace_id("incoming-call") + 2_000_000
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_id_is_stable_per_conversation() {
        let a = CommandNotifier::replace_id("conv-a");
        assert_eq!(a, CommandNotifier::replace_id("conv-a"));
        assert_ne!(a, CommandNotifier::replace_id("conv-b"));
        assert!((100_000..1_000_000).contains(&a));
    }

    #[test]
    fn missed_call_key_and_replace_id_are_distinct() {
        assert_eq!(missed_call_key("peer-a", ""), "peer:peer-a");
        assert_eq!(missed_call_key("peer-a", "g1"), "group:g1");
        let request = MissedCallRequest {
            title: "Aku".to_string(),
            body: "Missed audio call".to_string(),
            peer_id: "peer-a".to_string(),
            group_id: String::new(),
            video: false,
            count: 1,
            allow_actions: false,
            silent_update: true,
            labels: MissedCallLabels::default(),
        };
        assert!(!request.allow_actions);
        assert!(request.silent_update);
        assert_eq!(request.key(), "peer:peer-a");
        assert_ne!(
            CommandNotifier::missed_replace_id(&request.key()),
            CommandNotifier::replace_id(&request.key())
        );
    }

    #[test]
    fn incoming_call_replace_id_is_its_own_range() {
        let incoming = CommandNotifier::incoming_call_replace_id();
        assert!((2_100_000..3_000_000).contains(&incoming));
        assert_ne!(incoming, CommandNotifier::missed_replace_id("peer:peer-a"));
        assert_ne!(incoming, CommandNotifier::replace_id("incoming-call"));
    }

    #[test]
    fn plain_request_has_no_reply_action() {
        let request = NotificationRequest::plain("Aku", "New message", "conv-1");
        assert_eq!(request.kind, NotificationKind::Message);
        assert!(!request.allow_reply);
        assert_eq!(request.sender_name, "Aku");
        assert_eq!(request.unread_count, 1);
    }
}
