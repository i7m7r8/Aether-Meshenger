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
    fn notify_message(&self, title: &str, body: &str, conversation_id: &str) -> bool;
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
#[derive(Clone, Debug, Default)]
pub struct CommandNotifier;

impl LocalNotifier for CommandNotifier {
    fn notify_message(&self, title: &str, body: &str, _conversation_id: &str) -> bool {
        #[cfg(target_os = "linux")]
        {
            std::process::Command::new("notify-send")
                .arg("--app-name=aether")
                .arg(title)
                .arg(body)
                .output()
                .is_ok_and(|output| output.status.success())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (title, body);
            false
        }
    }
}
