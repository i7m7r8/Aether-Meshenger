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
}

impl Default for NotificationLabels {
    fn default() -> Self {
        Self {
            reply: "Reply".to_string(),
            reply_hint: "Reply…".to_string(),
            mark_read: "Mark as read".to_string(),
            summary: "New messages".to_string(),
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
    /// Conversation title: sender name (1:1) or group title.
    pub title: String,
    /// Generic body line, never message content.
    pub body: String,
    /// Conversation the notification opens / replies into.
    pub conversation_id: String,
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
    /// Localised action labels.
    pub labels: NotificationLabels,
}

impl NotificationRequest {
    /// A plain notification with no actions (the old behaviour,
    /// kept for contact requests and simple callers).
    #[must_use]
    pub fn plain(title: &str, body: &str, conversation_id: &str) -> Self {
        Self {
            title: title.to_string(),
            body: body.to_string(),
            conversation_id: conversation_id.to_string(),
            sender_name: title.to_string(),
            is_group: false,
            unread_count: 1,
            allow_reply: false,
            labels: NotificationLabels::default(),
        }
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
        #[cfg(target_os = "linux")]
        {
            let body = if request.unread_count > 1 {
                format!("{} ({})", request.body, request.unread_count)
            } else {
                request.body.clone()
            };
            std::process::Command::new("notify-send")
                .arg("--app-name=aether")
                .arg(format!(
                    "--replace-id={}",
                    Self::replace_id(&request.conversation_id)
                ))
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
    fn plain_request_has_no_reply_action() {
        let request = NotificationRequest::plain("Aku", "New message", "conv-1");
        assert!(!request.allow_reply);
        assert_eq!(request.sender_name, "Aku");
        assert_eq!(request.unread_count, 1);
    }
}
