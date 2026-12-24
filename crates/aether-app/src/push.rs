//! Push wiring for the app: UnifiedPush registration, the
//! distributor event forwarder, local notifications, and the
//! incoming-call ringtone.
//!
//! The platform-independent push logic lives in `aether-push`
//! (endpoints, wake pings, the notification sender, the ringtone
//! controller). This module is the app's seam to it:
//!
//! - **Android:** JNI bridges to the Java `PushConnector` /
//!   `PushNotifications` helpers, the native callbacks the Java
//!   `PushReceiver` calls into (registered the same way as the
//!   screen-capture `onFrame` native in `android.rs`), and the
//!   forwarder thread that turns distributor events into
//!   [`NodeRequest`]s (`WakeFetch` on a wake ping, `PublishPush`
//!   when our endpoint changes).
//! - **Desktop:** [`CommandNotifier`] (`notify-send`) for local
//!   notifications and no ringtone / distributor — UnifiedPush is
//!   an Android IPC protocol, so there is nothing to register
//!   with on desktop.
//!
//! The notifications toggle becomes real here: [`start_push`]
//! registers with a distributor when notifications are on,
//! [`apply_notifications_setting`] (un)registers when the toggle
//! changes, and [`notify_for_incoming_message`] is the hook the
//! message path calls for every incoming message.

use std::sync::Arc;
// `Mutex` is only used by the Android-gated push event channel
// (see `PUSH_EVENT_TX` below), so the import is gated too —
// otherwise the host build warns about an unused import.
#[cfg(target_os = "android")]
use std::sync::Mutex;

#[cfg(target_os = "android")]
use aether_crypto::SecretString;
use aether_push::{
    IncomingCallLabels, IncomingCallRequest, LocalNotifier, MissedCallLabels, MissedCallRequest,
    NotificationKind, NotificationLabels, NotificationRequest, PushEndpoint, PushManager,
    RingtonePlayer,
};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{AppState, NodeRequest};

/// A distributor event delivered by the Java `PushReceiver`.
#[cfg(target_os = "android")]
#[derive(Clone, Debug)]
pub enum PushEvent {
    /// The distributor issued (or re-issued) our endpoint.
    NewEndpoint {
        /// Connection token, echoed for verification.
        token: SecretString,
        /// Endpoint URL.
        endpoint: String,
        /// Message id, if the distributor sent one (the ACK
        /// is already sent from Java; the id dedupes
        /// at-least-once redelivery in the handler).
        id: Option<String>,
    },
    /// A push message arrived: the raw POST body the sender sent
    /// to our endpoint. For aether this is a [`aether_push::WakePing`].
    Message {
        /// Connection token, echoed for verification.
        token: SecretString,
        /// Raw message bytes.
        bytes: Vec<u8>,
        /// Message id, if the distributor sent one (the ACK
        /// is already sent from Java; the id dedupes
        /// at-least-once redelivery in the handler).
        id: Option<String>,
    },
    /// The distributor refused the registration.
    RegistrationFailed {
        /// Connection token, echoed for verification.
        token: SecretString,
        /// Spec reason (`INTERNAL_ERROR` / `NETWORK` /
        /// `ACTION_REQUIRED` / `VAPID_REQUIRED`), if sent.
        reason: Option<String>,
    },
    /// The distributor unregistered us.
    Unregistered {
        /// Connection token, echoed for verification.
        token: SecretString,
    },
    /// The push server is temporarily down.
    TempUnavailable {
        /// Connection token, echoed for verification.
        token: SecretString,
        /// Fallback distributor the distributor suggests, if any.
        /// Logged, not auto-followed: switching distributors
        /// changes where wake pings go, so it needs the user's
        /// choice, not a silent switch.
        use_distributor: Option<String>,
    },
    /// Firebase SDK minted an FCM token (only when
    /// `assets/firebase.properties` is present AND the SDK
    /// was dex-injected at CI time; the stub never
    /// fabricates one).
    FcmToken {
        /// Firebase project id from the config.
        project_id: String,
        /// FCM registration token.
        token: String,
    },
    /// Firebase stub reported why no token exists
    /// (not-configured / SDK absent / init failed).
    FcmError {
        /// Short machine-readable reason code.
        error: String,
    },
    /// Play services issued our GMS `WebPush` token
    /// (`GmsPushReceiver` REGISTRATION answer).
    GmsToken {
        /// Registration token (endpoint suffix).
        token: SecretString,
    },
    /// Play services refused GMS registration.
    GmsError {
        /// GMS error string (`SERVICE_NOT_AVAILABLE`, …).
        error: String,
    },
    /// A GMS push arrived: RFC 8291-encrypted `rawData` body.
    GmsMessage {
        /// Encrypted body bytes.
        bytes: Vec<u8>,
    },
}

/// Channel the native callbacks forward distributor events into,
/// mirroring `SCREEN_TX` in `android.rs`: a std channel, because
/// the Java receiver calls into Rust on arbitrary binder threads
/// and the forwarder thread owns the receive end.
#[cfg(target_os = "android")]
static PUSH_EVENT_TX: Mutex<Option<std::sync::mpsc::Sender<PushEvent>>> = Mutex::new(None);

/// A notification action the user took in the shade (Signal-style
/// Reply / Mark as read / tap-to-open), delivered by the Java
/// `NotificationActionReceiver` / `NotificationOpenActivity`
/// natives, or replayed from the pending-actions queue when the
/// process was dead at action time.
#[cfg(target_os = "android")]
#[derive(Clone, Debug)]
pub enum NotificationAction {
    /// Reply typed in the notification shade.
    Reply {
        /// Conversation to reply into.
        conversation_id: String,
        /// The typed reply text.
        text: String,
    },
    /// Mark-as-read tapped.
    MarkRead {
        /// Conversation to mark read.
        conversation_id: String,
    },
    /// Notification tapped: open this conversation.
    Open {
        /// Conversation to open.
        conversation_id: String,
    },
    /// "Call back" tapped on a missed-call notification.
    CallBack {
        /// Caller to dial (host peer for a group).
        peer_id: String,
        /// Group conversation id, empty for 1:1.
        group_id: String,
        /// Redial with video, as the missed call was.
        video: bool,
    },
    /// "Message" tapped on a missed-call notification.
    Message {
        /// Caller whose chat to open.
        peer_id: String,
        /// Group conversation id, empty for 1:1.
        group_id: String,
    },
    /// Missed-call notification tapped: open the Calls tab.
    OpenCalls,
    /// Contact-request notification tapped: open Contacts,
    /// where the pending request can be accepted/declined.
    /// Carries the request's conversation id so Rust can
    /// cancel exactly that notification once Contacts opens
    /// unlocked — Java no longer cancels it on tap, or a
    /// PIN-locked tap erased the Accept surface.
    OpenContacts {
        /// Conversation the request named (notification key).
        conversation_id: String,
    },
    /// "Accept" tapped on a contact-request notification.
    AcceptContact {
        /// Requester to accept.
        peer_id: String,
        /// Conversation the request named (notification key).
        conversation_id: String,
    },
    /// "Decline" tapped on a contact-request notification.
    DeclineContact {
        /// Requester to decline.
        peer_id: String,
        /// Conversation the request named (notification key).
        conversation_id: String,
    },
    /// "Answer" tapped on the ringing incoming-call
    /// notification / full-screen surface.
    AnswerCall {
        /// Caller the notification was posted for.
        peer_id: String,
        /// Group conversation id, empty for 1:1.
        group_id: String,
    },
    /// "Decline" tapped on the ringing incoming-call
    /// notification / full-screen surface.
    DeclineCall {
        /// Caller the notification was posted for.
        peer_id: String,
        /// Group conversation id, empty for 1:1.
        group_id: String,
    },
}

/// Channel the notification-action natives forward into; the
/// action thread in [`start_push`] owns the receive end. A std
/// channel for the same reason as `PUSH_EVENT_TX`.
#[cfg(target_os = "android")]
static NOTIFICATION_ACTION_TX: Mutex<Option<std::sync::mpsc::Sender<NotificationAction>>> =
    Mutex::new(None);

/// Bounded call-decision lane: Answer/Decline off the
/// serial shade thread (Decline dials synchronously),
/// FIFO so first tap wins, duplicates coalesced while
/// queued.
#[cfg(any(target_os = "android", test))]
const CALL_DECISION_CAP: usize = 4;
#[cfg(any(target_os = "android", test))]
type CallDecisionKey = (bool, String, String);
#[cfg(any(target_os = "android", test))]
#[derive(Default)]
struct CallDecisionGate {
    queued: std::collections::HashSet<CallDecisionKey>,
}
#[cfg(any(target_os = "android", test))]
impl CallDecisionGate {
    fn admit(&mut self, key: CallDecisionKey) -> bool {
        self.queued.len() < CALL_DECISION_CAP && self.queued.insert(key)
    }
    fn release(&mut self, key: &CallDecisionKey) {
        self.queued.remove(key);
    }
}
#[cfg(target_os = "android")]
static CALL_DECISION_LANE: Mutex<
    Option<(
        std::sync::mpsc::SyncSender<NotificationAction>,
        CallDecisionGate,
    )>,
> = Mutex::new(None);

#[cfg(target_os = "android")]
impl NotificationAction {
    fn call_decision_key(&self) -> Option<CallDecisionKey> {
        match self {
            Self::AnswerCall { peer_id, group_id } => {
                Some((true, peer_id.clone(), group_id.clone()))
            }
            Self::DeclineCall { peer_id, group_id } => {
                Some((false, peer_id.clone(), group_id.clone()))
            }
            _ => None,
        }
    }
}

/// Whether the `PushReceiver` natives were registered this
/// process lifetime (registration is once; a second activity
/// re-creation must not re-register).
#[cfg(target_os = "android")]
static PUSH_NATIVES_REGISTERED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Build a [`PushManager`] with the platform backends:
/// Android JNI notification + ringtone, desktop
/// `notify-send` + no ringtone. The registration state lives
/// in the encrypted store (audit C5); a legacy plaintext
/// `push-state.json` in `data_dir` is migrated and deleted
/// on load, and every save deletes any leftover.
#[must_use]
pub fn new_push_manager(
    store: &Arc<aether_store::Store>,
    data_dir: &std::path::Path,
) -> PushManager {
    let state = crate::load_push_state(store, data_dir);
    let data_dir = data_dir.to_path_buf();
    let store_for_save = store.clone();
    let manager = PushManager::new_with_state(
        state,
        Arc::new(move |state| {
            crate::save_push_state_to(&store_for_save, &data_dir, state)
                .map_err(|e| aether_push::PushError::Storage(std::io::Error::other(e.to_string())))
        }),
        platform_notifier(),
        platform_ringtone(),
    );
    // Peer endpoints learned before their contact record
    // existed (DHT lookup during a contact request): reload
    // them so a wake ping works after a restart, not only in
    // the process that happened to learn the endpoint.
    if let Ok(Some(pending)) =
        store.get_app_state::<std::collections::BTreeMap<String, String>>(PENDING_PEER_PUSH_KEY)
    {
        for (peer_id, encoded) in pending {
            if let Some(endpoint) = PushEndpoint::from_contact_str(&encoded) {
                manager.set_peer_endpoint(&peer_id, endpoint);
            }
        }
    }
    manager
}

/// Store key for peer push endpoints learned before the
/// contact record exists (see [`note_peer_push_endpoint`]).
const PENDING_PEER_PUSH_KEY: &str = "pending_peer_push_endpoints_v1";
/// Bound on that map: a flood of lookups for strangers must
/// not grow the store without limit.
const PENDING_PEER_PUSH_MAX: usize = 256;

/// The platform local notifier: Android JNI on Android,
/// `notify-send` elsewhere.
#[must_use]
pub fn platform_notifier() -> Arc<dyn LocalNotifier> {
    #[cfg(target_os = "android")]
    {
        Arc::new(AndroidNotifier)
    }
    #[cfg(not(target_os = "android"))]
    {
        Arc::new(aether_push::CommandNotifier)
    }
}

/// The platform ringtone player: Android JNI on Android, silent
/// elsewhere (no system ringtone API is wired on desktop yet).
#[must_use]
pub fn platform_ringtone() -> Arc<dyn RingtonePlayer> {
    #[cfg(target_os = "android")]
    {
        Arc::new(AndroidRingtone)
    }
    #[cfg(not(target_os = "android"))]
    {
        Arc::new(aether_push::NoopRingtone)
    }
}

/// Pick the distributor to register with: the stored one when it
/// is still installed, else the first discovered one, else none.
/// Pure, so the choice is unit-tested here.
#[cfg(any(target_os = "android", test))]
#[must_use]
pub fn choose_distributor(stored: Option<&str>, discovered: &[String]) -> Option<String> {
    if let Some(stored) = stored
        && discovered.iter().any(|package| package == stored)
    {
        return Some(stored.to_string());
    }
    discovered.first().cloned()
}

/// Start push for the app: register the `PushReceiver` natives
/// and the event forwarder (Android), then register with a
/// distributor when notifications are on. Safe to call once at
/// startup; on desktop this only logs (`UnifiedPush` is Android-only).
#[expect(clippy::too_many_lines)] // one cohesive push startup wiring
pub fn start_push(state: &Arc<AppState>) {
    #[cfg(target_os = "android")]
    {
        // Channels + consumer threads FIRST, natives last:
        // the Java receivers queue an action for replay only
        // when the native call throws UnsatisfiedLinkError
        // (natives unregistered). Registering natives before
        // NOTIFICATION_ACTION_TX / PUSH_EVENT_TX existed opened
        // a startup window where a shade Accept/Decline (or a
        // distributor event) reached a live native, Java
        // considered it delivered and never queued it, and
        // forward_* silently dropped it for lack of a channel
        // — the tap did nothing and the notification lingered.
        // With this order a successful native call always
        // implies a live channel behind it.
        let (tx, rx) = std::sync::mpsc::channel::<PushEvent>();
        if let Ok(mut guard) = PUSH_EVENT_TX.lock() {
            *guard = Some(tx);
        }
        // Forwarder thread: distributor events arrive on Java
        // binder threads; this thread owns the receive end and
        // hands each event to the runtime as a task, so the
        // handler can await the node channel and the store.
        let state_for_forwarder = state.clone();
        std::thread::spawn(move || {
            while let Ok(event) = rx.recv() {
                let state_clone = state_for_forwarder.clone();
                state_for_forwarder.runtime.spawn(async move {
                    handle_push_event(&state_clone, event).await;
                });
            }
        }); // Notification-action thread: Reply sends block on the
        // P2P dial (bounded, queued at worst), so actions run on
        // their own thread, never the runtime or a binder thread.
        let (action_tx, action_rx) = std::sync::mpsc::channel::<NotificationAction>();
        if let Ok(mut guard) = NOTIFICATION_ACTION_TX.lock() {
            *guard = Some(action_tx);
        }
        let state_for_actions = state.clone();
        std::thread::spawn(move || {
            while let Ok(action) = action_rx.recv() {
                // Head-of-line split (freeze audit 6/12): Reply
                // blocks on the P2P dial and AnswerCall/CallBack
                // can wait up to 30s on the mic permission
                // dialog. Running them on this sole serial thread
                // queued a shade Accept/Decline tapped meanwhile
                // behind that wait, so the contact tap looked
                // dead. Heavy actions get their own thread;
                // contact decisions and opens stay serial here,
                // preserving their relative order.
                if matches!(
                    action,
                    NotificationAction::Reply { .. } | NotificationAction::CallBack { .. }
                ) {
                    let state_clone = state_for_actions.clone();
                    std::thread::spawn(move || {
                        handle_notification_action(&state_clone, action);
                    });
                } else {
                    handle_notification_action(&state_for_actions, action);
                }
            }
        });
        // Call-decision lane before natives register, so a
        // live native always finds a live lane.
        let (decision_tx, decision_rx) =
            std::sync::mpsc::sync_channel::<NotificationAction>(CALL_DECISION_CAP);
        if let Ok(mut guard) = CALL_DECISION_LANE.lock() {
            *guard = Some((decision_tx, CallDecisionGate::default()));
        }
        let state_for_decisions = state.clone();
        std::thread::spawn(move || {
            while let Ok(action) = decision_rx.recv() {
                if let Some(key) = action.call_decision_key()
                    && let Ok(mut guard) = CALL_DECISION_LANE.lock()
                    && let Some((_, gate)) = guard.as_mut()
                {
                    gate.release(&key);
                }
                handle_notification_action(&state_for_decisions, action);
            }
        });
        register_push_natives();
        mark_rust_alive();
        // Actions taken while the process was dead (queued by the
        // Java receiver) and a cold-start notification tap (launch
        // extra) replay now that the store is open. The screen
        // lock gate in `handle_notification_action` still
        // applies: with the PIN lock on, a cold start begins
        // locked, so a replayed reply is refused (and an
        // "unlock first" notice reposted) instead of sending
        // before the PIN pad is ever shown.
        for (action_id, kind, conversation_id, text) in peek_pending_notification_actions() {
            match kind.as_str() {
                "reply" => forward_notification_action(NotificationAction::Reply {
                    conversation_id,
                    text,
                }),
                "mark_read" => {
                    forward_notification_action(NotificationAction::MarkRead { conversation_id })
                }
                // Queued contact decision: the id field carries
                // the requester peer id, text the conversation id.
                "accept_contact" => {
                    forward_notification_action(NotificationAction::AcceptContact {
                        peer_id: conversation_id,
                        conversation_id: text,
                    })
                }
                "decline_contact" => {
                    forward_notification_action(NotificationAction::DeclineContact {
                        peer_id: conversation_id,
                        conversation_id: text,
                    })
                }
                "call_back" | "message" => {
                    // Queued text: "<group_id>\n<video 0|1>".
                    let (group_id, video) = match text.split_once('\n') {
                        Some((group, flag)) => (group.to_string(), flag == "1"),
                        None => (text.clone(), false),
                    };
                    if kind == "call_back" {
                        forward_notification_action(NotificationAction::CallBack {
                            peer_id: conversation_id,
                            group_id,
                            video,
                        });
                    } else {
                        forward_notification_action(NotificationAction::Message {
                            peer_id: conversation_id,
                            group_id,
                        });
                    }
                }
                // Cold-process UnifiedPush events queued by
                // PushReceiver (natives unregistered): the
                // conversation-id field carries the token.
                "push_endpoint" => forward_push_event(PushEvent::NewEndpoint {
                    token: conversation_id.into(),
                    endpoint: text,
                    id: None,
                }),
                "push_message" => {
                    use base64::Engine as _;
                    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&text) {
                        forward_push_event(PushEvent::Message {
                            token: conversation_id.into(),
                            bytes,
                            id: None,
                        });
                    }
                }
                "push_failed" => forward_push_event(PushEvent::RegistrationFailed {
                    token: conversation_id.into(),
                    reason: (!text.is_empty()).then_some(text),
                }),
                "push_unregistered" => forward_push_event(PushEvent::Unregistered {
                    token: conversation_id.into(),
                }),
                "gms_token" => forward_push_event(PushEvent::GmsToken { token: text.into() }),
                "gms_error" => forward_push_event(PushEvent::GmsError { error: text }),
                "gms_message" => {
                    use base64::Engine as _;
                    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&text) {
                        forward_push_event(PushEvent::GmsMessage { bytes });
                    }
                }
                "push_temp" => forward_push_event(PushEvent::TempUnavailable {
                    token: conversation_id.into(),
                    use_distributor: (!text.is_empty()).then_some(text),
                }),
                _ => {}
            }
            // Ack only after forwarding: a crash before this
            // replays the action instead of losing it.
            ack_pending_notification_action(&action_id);
        }
        // Contacts before conversation: a cold contact-
        // request tap carries both extras (the conversation
        // id is the notification key Rust cancels on an
        // unlocked open), and forwarding Open first would
        // open the not-yet-accepted chat instead of the
        // pending-request surface.
        let launch_conversation_id = consume_launch_conversation_id();
        if consume_launch_open_contacts() {
            forward_notification_action(NotificationAction::OpenContacts {
                conversation_id: launch_conversation_id.unwrap_or_default(),
            });
        } else if let Some(conversation_id) = launch_conversation_id {
            forward_notification_action(NotificationAction::Open { conversation_id });
        }
        if consume_launch_open_calls() {
            forward_notification_action(NotificationAction::OpenCalls);
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        info!("push: UnifiedPush is Android-only; desktop uses local notifications only");
        let _ = state;
    }
    // Registration itself is async-free JNI + a file write; run
    // it on the runtime so startup never blocks on it. The
    // supervisor keeps auto-registering until an endpoint
    // exists: a one-shot attempt at launch left push dead
    // forever when no distributor was installed yet, the
    // REGISTER broadcast failed, NEW_ENDPOINT never arrived,
    // or the distributor later unregistered us — the user had
    // to find Settings and tap Register by hand.
    // slice10: rotation re-exchange / key-watch / wake-mode
    // tasks + announcement presence poller.
    start_slice10_tasks(state);
    let state_clone = state.clone();
    state.runtime.spawn(async move {
        push_registration_supervisor(&state_clone).await;
    });
}

/// Delay before the next auto-register attempt, by consecutive
/// unregistered rounds: quick at first (distributor still
/// starting / just installed), then capped so a phone with no
/// distributor at all is not woken constantly. Pure, tested.
#[cfg(any(target_os = "android", test))]
#[must_use]
pub fn auto_register_backoff_secs(unregistered_rounds: u32) -> u64 {
    match unregistered_rounds {
        0 => 15,
        1 => 30,
        2 => 60,
        3 => 120,
        _ => 300,
    }
}

/// Whether the supervisor should (re-)register now: whenever
/// notifications are on and we hold no endpoint, or the
/// distributor we registered with is no longer installed
/// (its endpoint is dead even though it is still stored).
/// Pure, tested.
#[cfg(any(target_os = "android", test))]
#[must_use]
pub fn auto_register_needed(
    notifications_on: bool,
    registered: bool,
    stored_distributor: Option<&str>,
    discovered: &[String],
) -> bool {
    if !notifications_on {
        return false;
    }
    if !registered {
        return true;
    }
    match stored_distributor {
        // The built-in embedded fallback is not an installed
        // package, so discovery never lists it; while no
        // distributor exists its endpoint is the live one
        // and there is nothing to re-register (the supervisor
        // separately heals a dead embedded subscription).
        // A real distributor appearing later replaces the
        // fallback, so registration is needed again then.
        Some(stored) if stored == aether_push::EMBEDDED_DISTRIBUTOR => !discovered.is_empty(),
        Some(stored) => !discovered.iter().any(|package| package == stored),
        None => true,
    }
}

/// Supervisor sleep between auto-register rounds. Pure, tested.
///
/// The old loop slept 15 minutes whenever `UnifiedPush` was
/// registered, even when GMS (the killed-app wake path) had no
/// token yet — one refused REGISTER intent or `SERVICE_NOT_AVAILABLE`
/// answer stranded Google push for a quarter hour with no
/// manual setup to fall back on. Now a missing GMS token keeps
/// the widening backoff cadence (capped at 5 minutes, so a
/// no-GMS phone is not woken constantly) regardless of the
/// `UnifiedPush` state; both registered (or notifications
/// off — re-enabling registers immediately from Settings)
/// sleeps the full 15 minutes.
#[cfg(any(target_os = "android", test))]
#[must_use]
pub fn supervisor_sleep_secs(
    notifications_on: bool,
    unifiedpush_registered: bool,
    gms_registered: bool,
    unregistered_rounds: u32,
    gms_unregistered_rounds: u32,
) -> u64 {
    if !notifications_on {
        return 900;
    }
    let mut delay = 900;
    if !unifiedpush_registered {
        delay = delay.min(auto_register_backoff_secs(unregistered_rounds));
    }
    if !gms_registered {
        delay = delay.min(auto_register_backoff_secs(gms_unregistered_rounds));
    }
    delay
}

/// Whether a GMS registration error may spawn a prompt retry:
/// at most one per 5 minutes, so a persistently failing Play
/// services cannot turn the retry into a hot loop, while a
/// transient error still heals in a minute instead of waiting
/// for the next supervisor round. Pure, tested.
#[cfg(any(target_os = "android", test))]
#[must_use]
pub fn gms_error_retry_due(last_retry_millis: u64, now_millis: u64) -> bool {
    last_retry_millis == 0 || now_millis.saturating_sub(last_retry_millis) >= 300_000
}

/// Whether an endpoint exchange round may run: only with a
/// real endpoint to share. "No endpoint yet" (registration
/// still in flight at startup / after a token rotation) is
/// NOT "push cleared" — exchanging the empty form told every
/// accepted contact to drop the endpoint it held, and the
/// equal-generation stamp made that clear apply. The genuine
/// cleared exchange is sent explicitly when notifications are
/// turned off. Pure, tested.
#[must_use]
pub fn should_exchange_endpoint(exchange_setting_on: bool, has_endpoint: bool) -> bool {
    exchange_setting_on && has_endpoint
}

/// Auto-register loop: register at startup, retry with backoff
/// until registered, then re-check every 15 minutes so a
/// distributor uninstall / silent unregister heals without a
/// restart or a manual Settings tap. Desktop has no
/// distributor, so it registers once (a log line) and stops.
#[cfg_attr(
    not(target_os = "android"),
    expect(
        clippy::unused_async,
        reason = "the Android body awaits in its retry loop; only the desktop body is await-free"
    )
)]
async fn push_registration_supervisor(state: &Arc<AppState>) {
    #[cfg(not(target_os = "android"))]
    {
        ensure_push_registered(state);
    }
    #[cfg(target_os = "android")]
    {
        let mut unregistered_rounds: u32 = 0;
        let mut gms_unregistered_rounds: u32 = 0;
        loop {
            let discovered = discover_distributors();
            let stored = state.push.registration_distributor();
            if auto_register_needed(
                notifications_enabled(state),
                state.push.is_registered(),
                stored.as_deref(),
                &discovered,
            ) {
                ensure_push_registered(state);
            } else if notifications_enabled(state)
                && stored.as_deref() == Some(aether_push::EMBEDDED_DISTRIBUTOR)
                && discovered.is_empty()
            {
                // Registered on the embedded fallback with no
                // distributor to replace it: no re-register is
                // needed, but the subscription task itself can
                // have died (or its foreground hold been
                // refused) while the stored endpoint still
                // looks registered. `ensure_embedded_registered`
                // is idempotent — it republishes the endpoint,
                // restarts the hold, and respawns the
                // subscription only when none is running.
                ensure_embedded_registered(state);
            }
            // GMS registration runs alongside every round until
            // Play services issues a token (and re-registers
            // periodically after, so a rotated token heals).
            if notifications_enabled(state) {
                ensure_gms_registered(state);
                // Route A Firebase stub: inert without config
                // + SDK; with both, retries until a token is
                // stored, then stops asking.
                if !state.push.fcm_registered() {
                    ensure_firebase_registered(state);
                }
            }
            let delay = supervisor_sleep_secs(
                notifications_enabled(state),
                state.push.is_registered(),
                state.push.gms_registered(),
                unregistered_rounds,
                gms_unregistered_rounds,
            );
            if state.push.is_registered() {
                unregistered_rounds = 0;
            } else {
                unregistered_rounds = unregistered_rounds.saturating_add(1);
            }
            if state.push.gms_registered() {
                gms_unregistered_rounds = 0;
            } else {
                gms_unregistered_rounds = gms_unregistered_rounds.saturating_add(1);
            }
            tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
        }
    }
}

/// Register with a distributor when notifications are on, or do
/// nothing when they are off / no distributor is installed.
/// Re-registers on every start with the same token (the spec
/// asks connectors to re-register on start, so a distributor
/// that lost the registration re-learns it). Called from
/// [`start_push`] and from [`apply_notifications_setting`].
pub fn ensure_push_registered(state: &Arc<AppState>) {
    if !notifications_enabled(state) {
        info!("push: notifications are off; not registering with a distributor");
        return;
    }
    #[cfg(not(target_os = "android"))]
    {
        info!("push: no UnifiedPush distributor on this platform");
        let _ = state;
    }
    #[cfg(target_os = "android")]
    {
        let discovered = discover_distributors();
        if discovered.is_empty() {
            // No distributor app: auto-register the built-in
            // fallback instead of leaving push dead until the
            // user installs one (the "notifications must
            // auto-register" requirement). A distributor
            // installed later can still take over from
            // Settings; GMS registration runs alongside.
            ensure_embedded_registered(state);
            return;
        }
        let stored_distributor = state.push.registration_distributor();
        let Some(distributor) = choose_distributor(stored_distributor.as_deref(), &discovered)
        else {
            return;
        };
        // Reuse the stored token when re-registering with the
        // same distributor; a fresh UUIDv4 otherwise (and after a
        // REGISTRATION_FAILED, which clears the token — the spec
        // says the token MUST change before the next attempt).
        let token = if let Some(token) = state.push.registration_token()
            && stored_distributor.as_deref() == Some(distributor.as_str())
        {
            token
        } else {
            Uuid::new_v4().to_string().into()
        };
        // Persist the pending token BEFORE the broadcast: a
        // fast distributor can answer NEW_ENDPOINT before this
        // function returns, and the event handler drops events
        // for a token the manager does not know yet — that race
        // left registration permanently unanswered.
        if let Err(e) = state.push.note_registration_started(&token, &distributor) {
            warn!("push: could not persist the registration attempt: {e}");
            return;
        }
        if !register_with_distributor(&distributor, &token) {
            warn!("push: REGISTER broadcast to {distributor} could not be sent");
            return;
        }
        info!("push: REGISTER sent to {distributor}; waiting for NEW_ENDPOINT");
    }
}

/// slice6: Settings Register button — kick BOTH auto-register
/// paths now. The button previously called only
/// [`ensure_push_registered`], so a missing/failed GMS token
/// (the FCM killed-app wake path) could not be retried from
/// the visible diagnostics UI at all; it waited for the
/// supervisor cadence with no user-visible reason.
pub fn register_push_now(state: &Arc<AppState>) {
    ensure_push_registered(state);
    #[cfg(target_os = "android")]
    {
        ensure_gms_registered(state);
        // Route A: config-conditional Firebase stub. Absent
        // assets/firebase.properties (the shipped state) this
        // is inert and logs why; present config + dex-injected
        // SDK manual-inits and the token arrives as
        // PushEvent::FcmToken. Never a fabricated token.
        ensure_firebase_registered(state);
    }
}

/// Ask the Java Firebase stub to manual-init if configured.
/// Returns its status code for diagnostics
/// (`not-configured` / `configured-no-sdk` / `init-started`
/// / `unavailable`).
#[cfg(target_os = "android")]
fn ensure_firebase_registered(state: &Arc<AppState>) {
    if !notifications_enabled(state) {
        return;
    }
    let status = call_firebase_stub_status();
    info!("push: Firebase FCM stub status: {status}");
}

/// JNI: `FirebasePushService.tryManualInit(Context) -> String`.
#[cfg(target_os = "android")]
fn call_firebase_stub_status() -> String {
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<String> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class =
                crate::android::load_app_class_current(env, "org.aether.FirebasePushService")?;
            let result = env
                .call_static_method(
                    class,
                    jni::jni_str!("tryManualInit"),
                    jni::jni_sig!("(Landroid/content/Context;)Ljava/lang/String;"),
                    &[jni::objects::JValue::Object(activity.as_ref())],
                )?
                .l()?;
            let text: jni::objects::JString<'_> =
                env.cast_local::<jni::objects::JString<'_>>(result)?;
            Ok(text.try_to_string(env).unwrap_or_default())
        })
    }) else {
        return "unavailable".to_string();
    };
    match outcome {
        Ok(status) if !status.is_empty() => status,
        Ok(_) => "unavailable".to_string(),
        Err(error) => {
            warn!("push: FirebasePushService.tryManualInit failed: {error}");
            "unavailable".to_string()
        }
    }
}

/// Auto-register with Google Play services (GMS `WebPush`, see
/// `aether_push::gms`): generate keys on first use, send the
/// raw C2DM REGISTER intent, and let the `REGISTRATION`
/// broadcast deliver the token to [`handle_push_event`]. No
/// Firebase project, no SDK, no user step. Runs alongside
/// UnifiedPush/embedded: GMS is the path that wakes a killed
/// app on a stock phone, the others cover no-GMS devices and
/// the pre-accept contact-request bootstrap (GMS wake keys are
/// only shared with accepted contacts).
#[cfg(target_os = "android")]
fn ensure_gms_registered(state: &Arc<AppState>) {
    if !notifications_enabled(state) {
        return;
    }
    let (vapid_public, subtype) = match state.push.gms_registration_material() {
        Ok(material) => material,
        Err(e) => {
            warn!("push: GMS registration material failed: {e}");
            return;
        }
    };
    if call_gms_connector_bool("register", &vapid_public, &subtype) {
        info!("push: GMS REGISTER sent to Play services; waiting for token");
    } else {
        info!("push: Play services unavailable; GMS push not registered");
    }
}

/// Call a `GmsPushConnector` static method with the shape
/// `(Context, String, String) -> boolean`.
#[cfg(target_os = "android")]
fn call_gms_connector_bool(method: &str, vapid_public: &str, subtype: &str) -> bool {
    let method_name = match method {
        "register" => jni::jni_str!("register"),
        "unregister" => jni::jni_str!("unregister"),
        _ => return false,
    };
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class = crate::android::load_app_class_current(env, "org.aether.GmsPushConnector")?;
            let vapid_public = env.new_string(vapid_public)?;
            let subtype = env.new_string(subtype)?;
            env.call_static_method(
                class,
                method_name,
                jni::jni_sig!("(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Z"),
                &[
                    jni::objects::JValue::Object(activity.as_ref()),
                    jni::objects::JValue::Object(vapid_public.as_ref()),
                    jni::objects::JValue::Object(subtype.as_ref()),
                ],
            )?
            .z()
        })
    }) else {
        return false;
    };
    match outcome {
        Ok(value) => value,
        Err(error) => {
            warn!("push: GmsPushConnector.{method} failed: {error}");
            false
        }
    }
}

/// Endpoint the embedded subscription task is currently
/// holding, so the supervisor's periodic re-check does not
/// spawn a second subscription for the same registration.
#[cfg(target_os = "android")]
static EMBEDDED_SUBSCRIPTION: Mutex<Option<String>> = Mutex::new(None);

/// Auto-register the built-in push fallback (see
/// `aether_push::embedded`): generate the topic endpoint once,
/// store + publish it like a distributor endpoint, hold the
/// subscription, and start the foreground hold so Android does
/// not freeze it in the background. Idempotent — the supervisor
/// calls this on every re-check while no distributor exists,
/// which also heals a subscription task that died.
#[cfg(target_os = "android")]
#[expect(clippy::too_many_lines)] // one cohesive embedded registration flow
fn ensure_embedded_registered(state: &Arc<AppState>) {
    let existing = state
        .push
        .unifiedpush_registration()
        .and_then(|(distributor, endpoint)| {
            (distributor == aether_push::EMBEDDED_DISTRIBUTOR
                && aether_push::is_embedded_endpoint(&endpoint))
            .then(|| endpoint.to_string())
        });
    let endpoint = match existing {
        Some(endpoint) => endpoint,
        None => {
            let Some(endpoint) =
                aether_push::embedded_endpoint(&aether_push::new_embedded_topic_secret())
            else {
                warn!("push: could not generate the built-in push endpoint");
                return;
            };
            // Replacing a stored endpoint (a distributor that
            // is no longer installed, or a stale embedded
            // topic) rotates it: contacts holding the old one
            // must be re-exchanged, not left pinging it until
            // the periodic round.
            let old_endpoint = our_push_endpoint(state);
            let token: SecretString = Uuid::new_v4().to_string().into();
            match state.push.set_unifiedpush_registration(
                &token,
                aether_push::EMBEDDED_DISTRIBUTOR,
                &endpoint,
            ) {
                Ok(published) => {
                    on_endpoint_rotated(state, old_endpoint.as_ref(), Some(&published));
                    info!(
                        "push: auto-registered built-in push ({})",
                        published.describe()
                    );
                    let state_clone = state.clone();
                    state.runtime.spawn(async move {
                        let _ = state_clone
                            .node_tx
                            .send(NodeRequest::PublishPush {
                                endpoint: Some(published),
                            })
                            .await;
                    });
                }
                Err(e) => {
                    warn!("push: built-in push registration could not be stored: {e}");
                    return;
                }
            }
            endpoint
        }
    };
    // slice6: republish the (possibly pre-existing) embedded
    // endpoint on every supervisor round. The existing-endpoint
    // branch previously published nothing, so after a restart /
    // DHT-record expiry contacts resolving us learned no push
    // endpoint at all until a rotation that might never come —
    // auto-register looked done in Settings while the public
    // endpoint publish was silently absent.
    if let Some(published) = our_push_endpoint(state) {
        let state_clone = state.clone();
        state.runtime.spawn(async move {
            let _ = state_clone
                .node_tx
                .send(NodeRequest::PublishPush {
                    endpoint: Some(published),
                })
                .await;
        });
    }
    start_push_watch_service();
    let already_running = EMBEDDED_SUBSCRIPTION
        .lock()
        .map_or(false, |guard| guard.as_deref() == Some(endpoint.as_str()));
    if already_running {
        return;
    }
    if let Ok(mut guard) = EMBEDDED_SUBSCRIPTION.lock() {
        *guard = Some(endpoint.clone());
    }
    let state_clone = state.clone();
    state.runtime.spawn(async move {
        let client = aether_push::embedded_http_client();
        let subscribed_endpoint = endpoint.clone();
        let state_for_continue = state_clone.clone();
        aether_push::run_embedded_subscription(
            &client,
            &endpoint,
            move || {
                // Stop when notifications go off, a real
                // distributor replaces the fallback, or the
                // endpoint rotates: the current registration
                // must still be exactly this embedded endpoint.
                notifications_enabled(&state_for_continue)
                    && state_for_continue
                        .push
                        .unifiedpush_registration()
                        .is_some_and(|(_, current)| {
                            current.expose_secret() == subscribed_endpoint.as_str()
                        })
            },
            move |bytes| {
                // Same gate as a distributor MESSAGE broadcast:
                // forward through the event handler, which
                // checks the token, the accepted-contact /
                // bootstrap rules, and sends WakeFetch.
                if let Some(token) = state_clone.push.registration_token() {
                    forward_push_event(PushEvent::Message {
                        token,
                        bytes: bytes.to_vec(),
                        id: None,
                    });
                }
            },
        )
        .await;
        if let Ok(mut guard) = EMBEDDED_SUBSCRIPTION.lock()
            && guard.as_deref() == Some(endpoint.as_str())
        {
            *guard = None;
        }
        info!("push: built-in push subscription stopped");
    });
}

/// Start/stop the Java foreground hold for the embedded
/// subscription (`PushWatchService`). Best-effort: a refused
/// background FGS start is logged in Java and retried on the
/// next supervisor round / launch.
#[cfg(target_os = "android")]
fn start_push_watch_service() {
    call_push_watch_service("start");
}

#[cfg(target_os = "android")]
fn stop_push_watch_service() {
    call_push_watch_service("stop");
}

#[cfg(target_os = "android")]
fn call_push_watch_service(method: &str) {
    let method_name = match method {
        "start" => jni::jni_str!("start"),
        "stop" => jni::jni_str!("stop"),
        _ => return,
    };
    let _ = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<()> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class = crate::android::load_app_class_current(env, "org.aether.PushWatchService")?;
            env.call_static_method(
                class,
                method_name,
                jni::jni_sig!("(Landroid/content/Context;)V"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?;
            Ok(())
        })
    });
}

/// Apply the notifications toggle after Settings are saved: turn
/// push on (register) or off (unregister + clear the endpoint so
/// peers stop pinging a dead distributor). Spawned on the runtime
/// because the unregister path awaits the node channel.
pub fn apply_notifications_setting(state: &Arc<AppState>) {
    if notifications_enabled(state) {
        // Turning notifications on must also (re-)ask Android
        // for POST_NOTIFICATIONS: the startup ask happens once,
        // and a denial there silently dropped every contact /
        // message / call notification afterwards.
        crate::android::request_notification_permission();
    }
    let state_clone = state.clone();
    state.runtime.spawn(async move {
        if notifications_enabled(&state_clone) {
            ensure_push_registered(&state_clone);
            // GMS too: turning notifications back on cleared
            // the GMS registration, and only the supervisor
            // (up to 15 minutes away) re-registered it — the
            // killed-app wake path stayed dead meanwhile.
            #[cfg(target_os = "android")]
            ensure_gms_registered(&state_clone);
            return;
        }
        // Notifications off: unregister from the distributor when
        // registered, and always clear the published endpoint.
        #[cfg(target_os = "android")]
        {
            if let (Some(distributor), Some(token)) = (
                state_clone.push.registration_distributor(),
                state_clone.push.registration_token(),
            ) && state_clone.push.is_registered()
                && distributor != aether_push::EMBEDDED_DISTRIBUTOR
            {
                let _ = unregister_from_distributor(&distributor, &token);
            }
            // Built-in fallback: clearing the registration
            // below stops the subscription (its continue-check
            // reads the registration); stop the foreground
            // hold with it.
            stop_push_watch_service();
            if let Ok((vapid_public, subtype)) = state_clone.push.gms_registration_material() {
                let _ = call_gms_connector_bool("unregister", &vapid_public, &subtype);
            }
        }
        // slice10: peers must stop pinging/watching a dead
        // endpoint: revoke leases + exchange the cleared
        // endpoint before clearing local state.
        send_key_watch_revoke(&state_clone);
        // Rotation-to-cleared: bumps the generation and
        // exchanges the cleared form before local state is
        // cleared below (no-op when no endpoint was held).
        // Runs on every platform, not just Android: a stored
        // endpoint from an earlier Android registration must
        // still be withdrawn when notifications go off.
        let old_endpoint =
            our_gms_push_endpoint(&state_clone).or_else(|| our_push_endpoint(&state_clone));
        on_endpoint_rotated(&state_clone, old_endpoint.as_ref(), None);
        if let Err(e) = state_clone.push.clear_gms_registration() {
            warn!("push: could not clear the GMS registration: {e}");
        }
        if let Err(e) = state_clone.push.clear_fcm_registration() {
            warn!("push: could not clear the FCM registration: {e}");
        }
        if let Err(e) = state_clone.push.clear_unifiedpush_registration() {
            warn!("push: could not clear the push registration: {e}");
        }
        let _ = state_clone
            .node_tx
            .send(NodeRequest::PublishPush { endpoint: None })
            .await;
        info!("push: notifications off; push endpoint cleared");
    });
}

/// Handle one distributor event, on the runtime.
#[cfg(target_os = "android")]
#[expect(clippy::too_many_lines)]
async fn handle_push_event(state: &Arc<AppState>, event: PushEvent) {
    // GMS events carry no UnifiedPush connection token (Play
    // services is authenticated by the c2dm SEND signature
    // permission on the receiver, and the payload still has to
    // decrypt under our subscription keys).
    match event {
        PushEvent::FcmToken { project_id, token } => {
            if !notifications_enabled(state) {
                info!("push: ignoring FCM token while notifications are off");
                return;
            }
            match state.push.set_fcm_token(&project_id, &token) {
                Ok(endpoint) => {
                    info!(
                        "push: registered with Firebase FCM ({})",
                        endpoint.describe()
                    );
                    // Publish like any public endpoint; UP
                    // still wins our_endpoint() when present.
                    if let Some(published) = our_push_endpoint(state) {
                        let state_clone = state.clone();
                        state.runtime.spawn(async move {
                            let _ = state_clone
                                .node_tx
                                .send(NodeRequest::PublishPush {
                                    endpoint: Some(published),
                                })
                                .await;
                        });
                    }
                }
                Err(e) => warn!("push: FCM token unusable, not storing it: {e}"),
            }
            return;
        }
        PushEvent::FcmError { error } => {
            // Expected steady state in shipped builds
            // (not-configured / configured-no-sdk): log once
            // per Register tap, never alarm, never fake.
            info!("push: Firebase FCM unavailable: {error}");
            return;
        }
        PushEvent::GmsToken { token } => {
            // slice6: a REGISTRATION answer racing the
            // notifications-off unregister must not resurrect
            // the endpoint (stored + re-exchanged to contacts)
            // after the user turned push off.
            if !notifications_enabled(state) {
                info!("push: ignoring GMS token while notifications are off");
                return;
            }
            // slice10: capture the old endpoint first so a
            // rotated token triggers re-exchange to contacts.
            let old_endpoint = our_gms_push_endpoint(state);
            match state.push.set_gms_token(&token) {
                Ok(endpoint) => {
                    info!(
                        "push: registered with Google Play services ({})",
                        endpoint.describe()
                    );
                    set_last_gms_error(None);
                    on_endpoint_rotated(state, old_endpoint.as_ref(), Some(&endpoint));
                }
                Err(e) => {
                    set_last_gms_error(Some("token unusable".to_string()));
                    warn!("push: GMS token unusable, not storing it: {e}");
                }
            }
            return;
        }
        PushEvent::GmsError { error } => {
            // Transient on most builds (SERVICE_NOT_AVAILABLE
            // while Play services updates); nothing to clear.
            // Retry promptly (rate-limited) instead of waiting
            // for the next supervisor round, but only while we
            // hold no token — a failed periodic re-register
            // with a live token heals on the supervisor cadence.
            set_last_gms_error(Some(error.clone()));
            warn!("push: GMS registration failed: {error}; will retry");
            if notifications_enabled(state) && !state.push.gms_registered() {
                use std::sync::atomic::{AtomicU64, Ordering};
                static LAST_GMS_ERROR_RETRY_MILLIS: AtomicU64 = AtomicU64::new(0);
                let now = crate::now_millis();
                let last = LAST_GMS_ERROR_RETRY_MILLIS.load(Ordering::Relaxed);
                if gms_error_retry_due(last, now)
                    && LAST_GMS_ERROR_RETRY_MILLIS
                        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                        .is_ok()
                {
                    let state_clone = state.clone();
                    state.runtime.spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                        ensure_gms_registered(&state_clone);
                    });
                }
            }
            return;
        }
        PushEvent::GmsMessage { bytes } => {
            match state.push.on_gms_wake(&bytes) {
                Some((sender_id, kind)) => {
                    handle_wake_ping(state, sender_id, kind).await;
                }
                None => {
                    warn!("push: ignoring a GMS push that does not decrypt to a wake ping");
                }
            }
            return;
        }
        event => return handle_distributor_event(state, event).await,
    }
}

/// Bounded at-least-once dedupe for distributor event ids:
/// returns `true` when `key` was already seen (a redelivery
/// the handler must not act on twice — a duplicate wake ping
/// would re-dial, a duplicate endpoint event would
/// re-publish/re-exchange), otherwise records it. Events
/// without an id are never deduped. Pure, tested.
#[cfg(any(target_os = "android", test))]
#[must_use]
fn push_event_id_seen(seen: &mut std::collections::VecDeque<String>, key: Option<&str>) -> bool {
    let Some(key) = key.filter(|key| !key.is_empty()) else {
        return false;
    };
    if seen.iter().any(|held| held.as_str() == key) {
        return true;
    }
    seen.push_back(key.to_string());
    while seen.len() > 64 {
        seen.pop_front();
    }
    false
}

/// Handle one UnifiedPush distributor event, on the runtime.
#[cfg(target_os = "android")]
#[expect(clippy::too_many_lines)] // one cohesive distributor event dispatch
async fn handle_distributor_event(state: &Arc<AppState>, event: PushEvent) {
    static SEEN_EVENT_IDS: Mutex<std::collections::VecDeque<String>> =
        Mutex::new(std::collections::VecDeque::new());
    // Every event echoes the connection token: ignore anything
    // that is not for our current registration (a stale broadcast
    // for a previous token, or a token from before a
    // REGISTRATION_FAILED cleared it). The Java receiver already
    // checks the token against its own stored copy; this is the
    // Rust-side check against the manager's authoritative state.
    let current_token = state.push.registration_token();
    let event_token: SecretString = match &event {
        PushEvent::NewEndpoint { token, .. }
        | PushEvent::Message { token, .. }
        | PushEvent::RegistrationFailed { token, .. }
        | PushEvent::Unregistered { token }
        | PushEvent::TempUnavailable { token, .. } => token.clone(),
        // Handled in `handle_push_event` before this point.
        PushEvent::GmsToken { .. }
        | PushEvent::GmsError { .. }
        | PushEvent::GmsMessage { .. }
        | PushEvent::FcmToken { .. }
        | PushEvent::FcmError { .. } => {
            return;
        }
    };
    if current_token.as_deref() != Some(event_token.expose_secret()) {
        warn!("push: ignoring distributor event for an unknown token");
        return;
    }
    // At-least-once redelivery dedupe by distributor message
    // id, after the token check (an event ignored for a stale
    // token must not burn its id for the real registration).
    // Kind-prefixed: ids are only unique within their kind.
    let dedupe_key = if let PushEvent::NewEndpoint { id, .. } = &event {
        id.as_ref().map(|id| format!("endpoint:{id}"))
    } else if let PushEvent::Message { id, .. } = &event {
        id.as_ref().map(|id| format!("message:{id}"))
    } else {
        None
    };
    if SEEN_EVENT_IDS
        .lock()
        .is_ok_and(|mut seen| push_event_id_seen(&mut seen, dedupe_key.as_deref()))
    {
        info!("push: ignoring redelivered distributor event (duplicate message id)");
        return;
    }
    match event {
        PushEvent::NewEndpoint { endpoint, .. } => {
            // slice6: same late-answer race as GMS — do not
            // store/publish an endpoint after notifications off.
            if !notifications_enabled(state) {
                info!("push: ignoring distributor endpoint while notifications are off");
                return;
            }
            let Some(distributor) = state.push.registration_distributor() else {
                return;
            };
            let old_endpoint = our_push_endpoint(state);
            match state
                .push
                .set_unifiedpush_registration(&event_token, &distributor, &endpoint)
            {
                Ok(published) => {
                    // slice10: re-exchange on rotation.
                    on_endpoint_rotated(state, old_endpoint.as_ref(), Some(&published));
                    info!(
                        "push: registered with {distributor} ({})",
                        published.describe()
                    );
                    // A real distributor replaces the built-in
                    // fallback: its endpoint no longer needs
                    // the in-app subscription foreground hold.
                    if distributor != aether_push::EMBEDDED_DISTRIBUTOR {
                        stop_push_watch_service();
                    }
                    let _ = state
                        .node_tx
                        .send(NodeRequest::PublishPush {
                            endpoint: Some(published),
                        })
                        .await;
                }
                Err(e) => {
                    warn!("push: distributor endpoint is unusable, not publishing it: {e}");
                }
            }
        }
        PushEvent::Message { bytes, .. } => {
            match state.push.on_wake_ping_kind(&bytes) {
                Some((sender_id, kind)) => {
                    handle_wake_ping(state, sender_id, kind).await;
                }
                None => {
                    // Not a aether wake ping (spam POST to the
                    // endpoint, a distributor health check, or
                    // garbage): ignored, never acted on.
                    warn!("push: ignoring a push message that is not a aether wake ping");
                }
            }
        }
        PushEvent::RegistrationFailed { reason, .. } => {
            let failure = aether_push::RegistrationFailureReason::from_reason(reason.as_deref());
            warn!("push: registration failed — {}", failure.advice());
            if let Err(e) = state.push.clear_registration_token() {
                warn!("push: could not clear the failed registration token: {e}");
            }
            // Retryable failures get one delayed retry (60 s):
            // a transient distributor / network failure at startup
            // should not leave push off until the next launch.
            // VAPID_REQUIRED / ACTION_REQUIRED need the user, so
            // they do not retry.
            if matches!(
                failure,
                aether_push::RegistrationFailureReason::InternalError
                    | aether_push::RegistrationFailureReason::Network
            ) {
                let state_clone = state.clone();
                state.runtime.spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                    ensure_push_registered(&state_clone);
                });
            }
        }
        PushEvent::Unregistered { .. } => {
            warn!("push: distributor unregistered us; clearing the endpoint");
            if let Err(e) = state.push.clear_unifiedpush_registration() {
                warn!("push: could not clear the push registration: {e}");
            }
            let _ = state
                .node_tx
                .send(NodeRequest::PublishPush { endpoint: None })
                .await;
        }
        PushEvent::TempUnavailable {
            use_distributor, ..
        } => {
            info!(
                "push: distributor push server temporarily unavailable{}",
                use_distributor.map_or_else(String::new, |d| format!(
                    "; distributor suggests fallback {d}"
                ))
            );
        }
        // Handled in `handle_push_event` before this point.
        PushEvent::GmsToken { .. }
        | PushEvent::GmsError { .. }
        | PushEvent::GmsMessage { .. }
        | PushEvent::FcmToken { .. }
        | PushEvent::FcmError { .. } => {}
    }
}

/// Wake kinds a not-yet-accepted sender may bootstrap with,
/// under the strict global bound in `handle_wake_ping`:
/// `Message` (contact-request frames ride it) and
/// `FirstContact` (the key-watch / deposit wake a requester
/// sends before any session exists — dropping it left the
/// receiver asleep through the very deposit that would
/// surface the request). Call/Transfer still need an
/// accepted contact. Pure for tests.
#[cfg(any(target_os = "android", test))]
fn bootstrap_wake_kind_allowed(kind: aether_push::WakeKind) -> bool {
    matches!(
        kind,
        aether_push::WakeKind::Message | aether_push::WakeKind::FirstContact
    )
}

/// Act on a decoded wake ping from any push path (UnifiedPush
/// distributor, embedded subscription, GMS): the accepted-
/// contact / bootstrap gate, then `WakeFetch`.
#[cfg(target_os = "android")]
async fn handle_wake_ping(state: &Arc<AppState>, sender_id: String, kind: aether_push::WakeKind) {
    // The ping is unauthenticated (anyone who learned the
    // endpoint can POST one naming any peer): a call ping still
    // needs an accepted contact. A message / first-contact
    // ping from a not-yet-accepted sender is the
    // contact-request bootstrap wake — the requester cannot
    // become accepted while this
    // device sleeps through every identity/handshake/request
    // frame — so it is honoured under a strict global bound
    // (one non-accepted wake per minute, never for a blocked
    // sender). WakeFetch only dials the named peer and sends
    // our public identity; no message, ring, or notification
    // follows until verified frames pass the usual inbound
    // gates.
    if !crate::peer_is_accepted_contact(state, &sender_id) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static LAST_BOOTSTRAP_WAKE_MILLIS: AtomicU64 = AtomicU64::new(0);
        let now = crate::now_millis();
        let last = LAST_BOOTSTRAP_WAKE_MILLIS.load(Ordering::Relaxed);
        if !bootstrap_wake_kind_allowed(kind)
            || crate::is_blocked(state, &sender_id)
            || now.saturating_sub(last) < 60_000
            || LAST_BOOTSTRAP_WAKE_MILLIS
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            warn!("push: wake ping from non-accepted {sender_id} ignored");
            return;
        }
        info!("push: bootstrap wake ping from {sender_id}; fetching over P2P");
    }
    // WakeFetch polls the DHT mailbox at once (a deposited
    // call offer rings from there) and dials the caller, whose
    // retransmit / queue flush then lands live.
    info!(
        "push: {} wake ping from {sender_id}; fetching over P2P",
        match kind {
            aether_push::WakeKind::Call => "call",
            aether_push::WakeKind::Message => "message",
            // slice10: key-watch wake; WakeFetch polls the
            // first-contact inbox (and dials the watcher, an
            // accepted contact, harmlessly).
            aether_push::WakeKind::FirstContact => "first-contact",
            // slice10: transfer wake; WakeFetch dials the
            // waker so the sealed transfer session resumes.
            // Non-accepted senders are already blocked above
            // (only Message/FirstContact get the bootstrap
            // allowance).
            aether_push::WakeKind::Transfer => "transfer",
        }
    );
    // slice6: the cold-process generic "New message"
    // notification (GmsPushReceiver, posted when the raise was
    // rate-limited/refused) was never cancelled — it lingered
    // beside the real notification after the fetch. Cancel it
    // once a verified ping starts the fetch; the real
    // notification path re-posts with sender/actions.
    cancel_gms_generic_notification();
    let _ = state
        .node_tx
        .send(NodeRequest::WakeFetch { peer_id: sender_id })
        .await;
}

/// Tell Java Rust push startup ran in this process
/// (`PushNotifications.markRustAlive`): `WakeService` uses
/// it to post the persistent generic fallback only for a
/// cold process, never beside the real notification a warm
/// process is about to post. Best-effort JNI.
#[cfg(target_os = "android")]
fn mark_rust_alive() {
    let _ = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<()> {
            // Safety: as in `discover_distributors`.
            let _activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class =
                crate::android::load_app_class_current(env, "org.aether.PushNotifications")?;
            env.call_static_method(
                class,
                jni::jni_str!("markRustAlive"),
                jni::jni_sig!("()V"),
                &[],
            )?
            .v()
        })
    });
}

/// Cancel `GmsPushReceiver`'s generic cold-wake notification.
/// Best-effort JNI, same shape as the other Java helpers.
#[cfg(target_os = "android")]
fn cancel_gms_generic_notification() {
    let _ = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<()> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class = crate::android::load_app_class_current(env, "org.aether.GmsPushReceiver")?;
            env.call_static_method(
                class,
                jni::jni_str!("cancelGenericNotification"),
                jni::jni_sig!("(Landroid/content/Context;)V"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?;
            Ok(())
        })
    });
}

/// Whether the notifications toggle is on, from the extra
/// settings (defaults to on when the lock fails — the toggle
/// defaults to on, and a poisoned lock must not silently turn
/// push off).
fn notifications_enabled(state: &AppState) -> bool {
    state
        .extra_settings
        .lock()
        .map_or(true, |guard| guard.notifications)
}

/// Notify for one incoming message, when the decision says so.
/// Signal-style: one grouped notification per conversation with
/// Reply / Mark-as-read actions and EN/BN labels. The title is
/// the sender's display name (or the group title); the body is
/// always the generic "New message" — never message content.
/// Called from the message path for 1:1 messages
/// (`group_title` is `None`) and group messages (the group title).
pub fn notify_for_incoming_message(
    state: &AppState,
    conversation_id: Uuid,
    peer_id: &str,
    group_title: Option<&str>,
) {
    // "Open" only suppresses while the app is actually in
    // the foreground: `current_conversation` stays set after
    // the user backgrounds the app from inside a chat, and
    // before this check every later message in that chat was
    // silently un-notified until another chat was opened.
    let conversation_open = crate::android::app_in_foreground()
        && state
            .current_conversation
            .lock()
            .ok()
            .and_then(|guard| *guard)
            .is_some_and(|open| open == conversation_id);
    // Per-chat mute (timed durations expire on their own)
    // and any active notification profile silence the
    // notification; profile allowed exceptions still notify.
    let profile = crate::notification_profiles_app::profile_suppression(state, conversation_id);
    if let Some(name) = &profile {
        info!("push: notification profile {name:?} active for {conversation_id}");
    }
    let muted = crate::notification_profiles_app::conversation_muted(state, conversation_id)
        || profile.is_some();
    let blocked = crate::is_blocked(state, peer_id);
    match aether_push::decide_notification(aether_push::NotificationContext {
        notifications_enabled: notifications_enabled(state),
        conversation_open,
        muted,
        blocked,
    }) {
        aether_push::NotificationDecision::Show => {
            // Flood guard: bound how often the shade may
            // alert (per peer + global), coalescing the
            // rest into silent count updates. The message
            // is already stored and receipted; only the
            // noise is rate-limited.
            let alert = crate::message_flood_app::decide_message_alert(
                peer_id,
                &conversation_id.to_string(),
                crate::now_millis(),
            );
            if alert == crate::message_flood_app::MessageAlert::Suppress {
                info!("push: notification for {conversation_id} coalesced by flood guard");
                return;
            }
            let sender_name = crate::display_name_for(state, peer_id);
            let record = crate::conversation_record(state, conversation_id);
            let is_group = group_title.is_some()
                || record
                    .as_ref()
                    .is_some_and(|r| matches!(r.kind.as_str(), "group" | "channel"));
            let title = group_title.map_or_else(|| sender_name.clone(), str::to_string);
            // Channels are admin-post-only: a subscriber replying
            // from the shade would only error, so no Reply action
            // there (Mark as read still applies via the tap).
            // Screen lock engaged (or due past the relock
            // timeout): no Reply / Mark-as-read actions either —
            // the shade must not become a way around the PIN
            // pad. The action handler re-checks at tap time,
            // because the lock can engage after posting.
            let is_channel = record.as_ref().is_some_and(|r| r.kind == "channel");
            let app_lock_blocked = crate::app_lock_app::notification_action_blocked(state);
            state.push.notify_request(NotificationRequest {
                kind: NotificationKind::Message,
                title,
                body: crate::tr(state, "New message", "নতুন বার্তা").to_string(),
                conversation_id: conversation_id.to_string(),
                peer_id: String::new(),
                sender_name,
                is_group,
                unread_count: record.map_or(1, |r| r.unread_count.max(1)),
                allow_reply: !is_channel && !app_lock_blocked,
                silent_update: alert == crate::message_flood_app::MessageAlert::SilentUpdate,
                labels: NotificationLabels {
                    reply: crate::tr(state, "Reply", "উত্তর দিন").to_string(),
                    reply_hint: crate::tr(state, "Reply…", "উত্তর লিখুন…").to_string(),
                    mark_read: crate::tr(state, "Mark as read", "পঠিত হিসেবে চিহ্নিত করুন")
                        .to_string(),
                    summary: crate::tr(state, "New messages", "নতুন বার্তা").to_string(),
                    ..Default::default()
                },
            });
        }
        aether_push::NotificationDecision::Suppress(reason) => {
            info!("push: no notification for {conversation_id} ({reason})");
        }
    }
}

/// Whether a missed-call notification is suppressed: the
/// notifications toggle, a blocked caller, a muted chat, or
/// an active notification profile all silence it — the same
/// rules that silenced the ring. Pure, so it is unit-tested.
#[must_use]
pub fn missed_call_suppressed(
    notifications_enabled: bool,
    blocked: bool,
    muted_or_profile: bool,
) -> bool {
    !notifications_enabled || blocked || muted_or_profile
}

/// Whether a missed-call notification may offer Call-back /
/// Message actions: never while the screen lock is engaged
/// (or due past the relock timeout) — the same rule that
/// withholds Reply / Mark-as-read on message notifications.
/// The notification still posts action-less and tapping it
/// opens the app onto the PIN pad. Pure, so it is
/// unit-tested; the tap handler re-checks, because the lock
/// can engage after posting.
#[must_use]
pub fn missed_call_actions_allowed(app_lock_blocked: bool) -> bool {
    !app_lock_blocked
}

/// Notify for one missed call, Signal-style: one notification
/// per caller / group (replaced as more are missed, `count`
/// unseen), Call back + Message actions, tap opens the Calls
/// tab. Called by `calls_app` exactly when a missed record
/// lands in history — never for declined / completed calls,
/// which the user already saw.
pub fn notify_missed_call(
    state: &AppState,
    peer_id: &str,
    group_id: Option<Uuid>,
    title: &str,
    video: bool,
    count: u32,
) {
    if peer_id.trim().is_empty() && group_id.is_none() {
        warn!("push: missed-call notification skipped: empty peer_id, no group");
        return;
    }
    // Mute / profile key: the group conversation, else the
    // caller's direct conversation when one exists.
    let conversation_id = group_id.or_else(|| {
        state
            .store
            .list_conversations()
            .unwrap_or_default()
            .into_iter()
            .find(|record| record.kind == "direct" && record.members.iter().any(|m| m == peer_id))
            .and_then(|record| record.id.parse::<Uuid>().ok())
    });
    let muted_or_profile = match (group_id, conversation_id) {
        (Some(group), _) => {
            crate::notification_profiles_app::conversation_muted(state, group)
                || crate::notification_profiles_app::call_suppressed(state, group)
        }
        (None, Some(conversation)) => {
            crate::notification_profiles_app::conversation_muted(state, conversation)
                || crate::notification_profiles_app::call_suppressed_for_peer(state, peer_id)
        }
        (None, None) => crate::notification_profiles_app::call_suppressed_for_peer(state, peer_id),
    };
    if missed_call_suppressed(
        notifications_enabled(state),
        crate::is_blocked(state, peer_id),
        muted_or_profile,
    ) {
        info!("push: missed-call notification suppressed for {peer_id}");
        return;
    }
    let body = if count > 1 {
        if crate::is_bn(state) {
            format!("{count}টি মিসড কল")
        } else {
            format!("{count} missed calls")
        }
    } else if video {
        crate::tr(state, "Missed video call", "মিসড ভিডিও কল").to_string()
    } else {
        crate::tr(state, "Missed audio call", "মিসড অডিও কল").to_string()
    };
    state.push.notify_missed_call(MissedCallRequest {
        title: title.to_string(),
        body,
        peer_id: peer_id.to_string(),
        group_id: group_id.map_or_else(String::new, |id| id.to_string()),
        video,
        count: count.max(1),
        // Screen lock engaged (or due): post action-less,
        // like a message notification without Reply. Before
        // this, Call back / Message showed while locked and
        // tapping one silently did nothing — the handler
        // refused it and the shade entry vanished.
        allow_actions: missed_call_actions_allowed(
            crate::app_lock_app::notification_action_blocked(state),
        ),
        silent_update: false,
        labels: MissedCallLabels {
            call_back: crate::tr(state, "Call back", "ফিরতি কল করুন").to_string(),
            message: crate::tr(state, "Message", "বার্তা পাঠান").to_string(),
        },
    });
}

/// Whether the ringing incoming-call notification is shown
/// at all: the notifications toggle, a blocked caller, or a
/// silencing notification profile all suppress it (the same
/// rules that silenced the ring — a full-screen takeover
/// must not defeat a profile the ringtone obeyed), and while
/// the app is in the foreground the in-app incoming-call
/// screen is already the surface, so no notification posts
/// over it. Pure, so it is unit-tested.
#[must_use]
#[expect(clippy::fn_params_excessive_bools)] // notification gate facts
pub fn incoming_call_notification_shown(
    notifications_enabled: bool,
    app_in_foreground: bool,
    blocked: bool,
    profile_suppressed: bool,
) -> bool {
    notifications_enabled && !app_in_foreground && !blocked && !profile_suppressed
}

/// Whether an Answer / Decline tap still targets the call
/// that is ringing now. The notification is replaced /
/// cancelled as calls settle, but a tap can race that: the
/// caller hangs up, a different call starts ringing, and
/// the queued tap must not answer (or decline) the new
/// call. Pure, so it is unit-tested.
#[cfg(any(target_os = "android", test))]
#[must_use]
pub fn incoming_call_action_matches(
    ringing_peer_id: &str,
    ringing_group_id: &str,
    action_peer_id: &str,
    action_group_id: &str,
) -> bool {
    !(action_peer_id.trim().is_empty() && action_group_id.trim().is_empty())
        && ringing_peer_id == action_peer_id
        && ringing_group_id == action_group_id
}

/// Gate of the incoming-call notification currently posted:
/// `(key, posted, attempt_millis)` — ringing identity plus
/// every fact that changes what posts, whether the platform
/// post actually landed, and when it was attempted. The
/// poll-driven sync below reposts only when something
/// actually changed (never a heads-up per tick), except a
/// *failed* post, which retries after
/// [`INCOMING_CALL_POST_RETRY_MILLIS`]: gating a refused
/// post as shown left a ringing call with no surface for
/// the gate's whole minute bucket, longer than the 45 s
/// ring itself.
static INCOMING_CALL_POSTED: std::sync::Mutex<Option<(String, bool, u64)>> =
    std::sync::Mutex::new(None);

/// Backoff before retrying a refused incoming-call
/// notification post (see [`INCOMING_CALL_POSTED`]).
const INCOMING_CALL_POST_RETRY_MILLIS: u64 = 2_000;

/// Whether the recorded post attempt blocks reposting under
/// `gate` at `now_millis`: a landed post blocks until the
/// gate changes; a failed one blocks only for the retry
/// backoff. Pure, so it is unit-tested.
#[must_use]
pub fn incoming_call_post_blocks(
    posted: Option<&(String, bool, u64)>,
    gate: &str,
    now_millis: u64,
) -> bool {
    posted.is_some_and(|(key, landed, attempted_millis)| {
        key == gate
            && (*landed
                || now_millis.saturating_sub(*attempted_millis) < INCOMING_CALL_POST_RETRY_MILLIS)
    })
}

/// One ringing incoming-call episode, persisted in the
/// encrypted store the moment the ring starts. If the
/// process is killed mid-ring (OEM killer, Doze, crash), the
/// episode survives: on the next launch the caller's offer
/// retransmit re-rings with the original ring clock, and if
/// no retransmit arrives before the ring timeout the episode
/// is recorded as a missed call with its notification —
/// never silently lost.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RingingEpisode {
    peer_id: String,
    group_id: String,
    call_id: String,
    video: bool,
    received_millis: u64,
}

impl RingingEpisode {
    fn is_expired(&self, now_millis: u64) -> bool {
        aether_media::ring_timeout_expired(self.received_millis, now_millis)
    }

    fn matches(&self, peer_id: &str, group_id: &str, call_id: &str) -> bool {
        self.peer_id == peer_id
            && self.group_id == group_id
            && (call_id.is_empty() || self.call_id.is_empty() || self.call_id == call_id)
    }
}

const APP_STATE_RINGING_EPISODE: &str = "ringing_episode_v1";

/// Backoff between ringing foreground-service start retries:
/// a background start refused on Android 12+ usually succeeds
/// once the full-screen surface or the app comes forward, so
/// retry fast at first, then widen — never one shot, never a
/// JNI call per poll tick.
const RINGING_SERVICE_RETRY_BACKOFF_MILLIS: [u64; 5] = [0, 2_000, 5_000, 10_000, 20_000];

/// Whether a ringing-service start retry is due. Pure, so it
/// is unit-tested.
#[must_use]
pub fn ringing_service_retry_due(attempts: u32, last_attempt_millis: u64, now_millis: u64) -> bool {
    if attempts == 0 {
        return true;
    }
    // `attempts` counts starts already made, so it indexes
    // the wait before the next one directly: after the 1st
    // start wait 2 s, after the 2nd 5 s, capped at 20 s.
    // (Indexing `attempts - 1` read the 0 ms first-entry
    // wait after the first start, retrying immediately.)
    let index = usize::try_from(attempts)
        .unwrap_or(usize::MAX)
        .min(RINGING_SERVICE_RETRY_BACKOFF_MILLIS.len() - 1);
    now_millis.saturating_sub(last_attempt_millis) >= RINGING_SERVICE_RETRY_BACKOFF_MILLIS[index]
}

/// Ring-episode sync state for this process.
#[derive(Default)]
struct RingSyncState {
    /// Persisted episode loaded from the store (once).
    loaded: bool,
    /// Episode recovered from a previous process, awaiting a
    /// retransmit or expiry. `None` once it re-rings here or
    /// is recorded missed.
    recovered: Option<RingingEpisode>,
    /// Episode this process rang and persisted.
    persisted: Option<RingingEpisode>,
    /// The ringing foreground service was started by us and
    /// not yet handed to an active call or stopped.
    service_started: bool,
    /// Cached `(episode key, minute bucket, allowed)` for the
    /// ringing service: a blocked caller, a silencing profile,
    /// or notifications off must not get a foreground-service
    /// shade entry either. Rechecked once a minute so a
    /// profile activating mid-ring still takes it down.
    service_allowed: Option<(String, u64, bool)>,
    service_attempts: u32,
    service_last_attempt_millis: u64,
}

static RING_SYNC: std::sync::Mutex<RingSyncState> = std::sync::Mutex::new(RingSyncState {
    loaded: false,
    recovered: None,
    persisted: None,
    service_started: false,
    service_allowed: None,
    service_attempts: 0,
    service_last_attempt_millis: 0,
});

fn load_recovered_episode(state: &AppState, sync: &mut RingSyncState) {
    if sync.loaded {
        return;
    }
    sync.loaded = true;
    match state
        .store
        .get_app_state::<Option<RingingEpisode>>(APP_STATE_RINGING_EPISODE)
    {
        Ok(episode) => sync.recovered = episode.flatten(),
        Err(e) => warn!("push: could not load persisted ringing episode: {e}"),
    }
}

fn persist_episode(state: &AppState, episode: Option<&RingingEpisode>) {
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_RINGING_EPISODE, &episode)
    {
        warn!("push: could not persist ringing episode: {e}");
    }
}

/// Original ring-clock start for a re-offer / re-invite that
/// matches the episode recovered from a previous process, so
/// a process death mid-ring neither extends the ring forever
/// nor restarts it from zero. `None` for a fresh call.
#[must_use]
pub fn recovered_ring_received(
    state: &AppState,
    peer_id: &str,
    group_id: &str,
    call_id: &str,
) -> Option<u64> {
    let mut sync = RING_SYNC.lock().ok()?;
    load_recovered_episode(state, &mut sync);
    sync.recovered
        .as_ref()
        .filter(|episode| {
            episode.matches(peer_id, group_id, call_id) && !episode.is_expired(crate::now_millis())
        })
        .map(|episode| episode.received_millis)
}

/// Whether a live (answered / outgoing / group) call owns the
/// foreground service right now, so the ringing sync must not
/// stop it on settle.
fn active_call_owns_service(state: &AppState) -> bool {
    crate::has_live_call(state)
        || state
            .group_call
            .lock()
            .is_ok_and(|manager| manager.is_active())
}

/// Whether the ringing foreground service may run for this
/// episode: the same suppression facts as the ringing
/// notification, minus foreground (the service holds wake
/// importance even while the app is forward, in case the
/// screen turns off mid-ring).
fn ringing_service_allowed(state: &AppState, episode: &RingingEpisode) -> bool {
    if !notifications_enabled(state) || crate::is_blocked(state, &episode.peer_id) {
        return false;
    }
    let group = episode.group_id.parse::<Uuid>().ok();
    if episode.group_id.is_empty() {
        !crate::notification_profiles_app::call_suppressed_for_peer(state, &episode.peer_id)
    } else {
        !crate::notification_profiles_app::group_call_suppressed(state, group, &episode.peer_id)
    }
}

fn ringing_service_allowed_cached(
    state: &AppState,
    sync: &mut RingSyncState,
    episode: &RingingEpisode,
    now_millis: u64,
) -> bool {
    let key = format!(
        "{}\u{1f}{}\u{1f}{}",
        episode.peer_id, episode.group_id, episode.call_id
    );
    let minute = now_millis / 60_000;
    if let Some((cached_key, cached_minute, allowed)) = &sync.service_allowed
        && *cached_key == key
        && *cached_minute == minute
    {
        return *allowed;
    }
    let allowed = ringing_service_allowed(state, episode);
    sync.service_allowed = Some((key, minute, allowed));
    allowed
}

/// Drive the ringing foreground service + episode persistence
/// from the current ringing state. Called on every sync (ring
/// start and every node poll), before the notification gate,
/// so start retries and recovery expiry converge even when
/// the notification itself does not change.
#[expect(clippy::too_many_lines)] // one cohesive ring-episode sync
fn sync_ringing_episode(state: &Arc<AppState>, ringing: Option<&RingingEpisode>) {
    let now = crate::now_millis();
    let mut missed_recovered: Option<RingingEpisode> = None;
    let mut start_video: Option<bool> = None;
    let mut stop_service = false;
    {
        let Ok(mut sync) = RING_SYNC.lock() else {
            return;
        };
        load_recovered_episode(state, &mut sync);
        if let Some(episode) = ringing {
            if sync.recovered.as_ref().is_some_and(|recovered| {
                recovered.matches(&episode.peer_id, &episode.group_id, &episode.call_id)
            }) {
                // The retransmit arrived: this process owns
                // the ring now, with the original clock.
                sync.recovered = None;
            }
            if sync.persisted.as_ref() != Some(episode) {
                persist_episode(state, Some(episode));
                sync.persisted = Some(episode.clone());
                // A new ring gets a fresh retry ladder.
                sync.service_attempts = 0;
            }
            let allowed = ringing_service_allowed_cached(state, &mut sync, episode, now);
            if !allowed && sync.service_started {
                sync.service_started = false;
                stop_service = true;
            }
            if allowed
                && !sync.service_started
                && ringing_service_retry_due(
                    sync.service_attempts,
                    sync.service_last_attempt_millis,
                    now,
                )
            {
                sync.service_attempts = sync.service_attempts.saturating_add(1);
                sync.service_last_attempt_millis = now;
                start_video = Some(episode.video);
            }
        } else if sync.persisted.is_some() {
            // A ring this process owned settled (answered,
            // declined, caller hangup, expiry — expiry already
            // recorded the missed call). Clear the episode so
            // the next launch does not resurrect it, and stop
            // the ringing service unless an active call took
            // it over.
            sync.persisted = None;
            persist_episode(state, None);
            sync.service_attempts = 0;
            if sync.service_started && !active_call_owns_service(state) {
                stop_service = true;
            }
            sync.service_started = false;
        } else if let Some(recovered) = sync.recovered.clone() {
            if recovered.is_expired(now) {
                sync.recovered = None;
                persist_episode(state, None);
                sync.service_attempts = 0;
                if sync.service_started && !active_call_owns_service(state) {
                    stop_service = true;
                }
                sync.service_started = false;
                missed_recovered = Some(recovered);
            } else if ringing_service_allowed_cached(state, &mut sync, &recovered, now)
                && !sync.service_started
                && ringing_service_retry_due(
                    sync.service_attempts,
                    sync.service_last_attempt_millis,
                    now,
                )
            {
                // Hold wake importance while waiting for the
                // caller's retransmit to re-ring here.
                sync.service_attempts = sync.service_attempts.saturating_add(1);
                sync.service_last_attempt_millis = now;
                start_video = Some(recovered.video);
            }
        }
    }
    if let Some(video) = start_video {
        #[cfg(target_os = "android")]
        {
            if crate::android::start_ringing_call_service(video) {
                if let Ok(mut sync) = RING_SYNC.lock() {
                    sync.service_started = true;
                }
            } else {
                warn!("push: ringing call service start refused; will retry");
            }
        }
        #[cfg(not(target_os = "android"))]
        let _ = video;
    }
    if stop_service {
        #[cfg(target_os = "android")]
        {
            let _ = crate::android::stop_call_service();
        }
    }
    if let Some(episode) = missed_recovered {
        // The process died mid-ring and no retransmit came:
        // record + notify the missed call instead of losing
        // it silently.
        info!(
            "push: recovered ringing episode from {} expired unanswered",
            episode.peer_id
        );
        let media = if episode.video {
            aether_messaging::call_history::HistoryMedia::Video
        } else {
            aether_messaging::call_history::HistoryMedia::Audio
        };
        if episode.group_id.is_empty() {
            crate::calls_app::begin_incoming(state, &episode.peer_id, media);
            crate::calls_app::finish_peer(
                state,
                &episode.peer_id,
                aether_messaging::call_history::CallEndReason::Timeout,
            );
        } else {
            let group_id = episode.group_id.parse::<Uuid>().ok();
            let call_id = episode
                .call_id
                .parse::<Uuid>()
                .unwrap_or_else(|_| Uuid::now_v7());
            let title = if let Some(record) =
                group_id.and_then(|id| crate::conversation_record(state, id))
                && !record.title.trim().is_empty()
            {
                record.title
            } else {
                crate::display_name_for(state, &episode.peer_id)
            };
            crate::calls_app::begin(
                state,
                call_id,
                &episode.peer_id,
                &title,
                group_id,
                aether_messaging::call_history::HistoryDirection::Incoming,
                media,
            );
            crate::calls_app::finish(
                state,
                call_id,
                aether_messaging::call_history::CallEndReason::Timeout,
            );
        }
    }
}

/// The call ringing right now, as a persistable episode: a
/// pending 1:1 offer, else a pending group invite. Waiting
/// calls never ring and never post.
fn ringing_call(state: &AppState) -> Option<RingingEpisode> {
    if let Some(episode) = state.pending_call_offer.lock().ok().and_then(|guard| {
        guard.as_ref().map(|offer| RingingEpisode {
            peer_id: offer.peer_id.clone(),
            group_id: String::new(),
            call_id: String::new(),
            video: offer.offer.has_video(),
            received_millis: offer.received_millis,
        })
    }) {
        return Some(episode);
    }
    state.group_call.lock().ok().and_then(|manager| {
        manager.pending_invite().map(|invite| RingingEpisode {
            peer_id: invite.host_id.clone(),
            group_id: invite
                .group_id
                .map_or_else(String::new, |id| id.to_string()),
            call_id: invite.call_id.to_string(),
            video: invite.call_kind == aether_media::GroupCallKind::Video,
            received_millis: invite.received_millis,
        })
    })
}

/// Sync the ringing incoming-call notification with call
/// state: post (or replace) it while a call rings and the
/// app is backgrounded, cancel it the moment the call
/// settles or the app comes forward. Called when a ring
/// starts and on every node poll, so every settle path —
/// answer, decline, caller hangup, expiry, promotion,
/// foregrounding, PIN lock engaging mid-ring — converges
/// without each path remembering to cancel. Before this, a
/// backgrounded incoming call only rang and the user had
/// to find and open the app to answer.
pub fn sync_incoming_call_notification(state: &Arc<AppState>) {
    let ringing = ringing_call(state);
    // Episode persistence, ringing foreground-service retry,
    // and recovered-episode expiry run on every sync, before
    // the notification gate below can early-return.
    sync_ringing_episode(state, ringing.as_ref());
    let Some(episode) = ringing else {
        if let Ok(mut posted) = INCOMING_CALL_POSTED.lock()
            && posted.take().is_some()
        {
            state.push.cancel_incoming_call();
        }
        return;
    };
    let (peer_id, group_id, video) = (episode.peer_id, episode.group_id, episode.video);
    let enabled = notifications_enabled(state);
    let foreground = crate::android::app_in_foreground();
    let allow_actions = !crate::app_lock_app::notification_action_blocked(state);
    // The minute bucket re-checks profile suppression once
    // a minute, so a profile activating mid-ring still
    // takes the full screen down within the ring window
    // without a store read per poll tick.
    let gate = format!(
        "{peer_id}\u{1f}{group_id}\u{1f}{video}\u{1f}{enabled}\u{1f}{foreground}\
         \u{1f}{allow_actions}\u{1f}{}",
        crate::now_millis() / 60_000
    );
    {
        let Ok(mut posted) = INCOMING_CALL_POSTED.lock() else {
            return;
        };
        if incoming_call_post_blocks(posted.as_ref(), &gate, crate::now_millis()) {
            return;
        }
        // Recorded as landed up front so concurrent syncs do
        // not double-post; a refused post below flips it to
        // failed, which re-arms the retry backoff.
        *posted = Some((gate.clone(), true, crate::now_millis()));
    }
    let group = group_id.parse::<Uuid>().ok();
    let profile_suppressed = if group_id.is_empty() {
        crate::notification_profiles_app::call_suppressed_for_peer(state, &peer_id)
    } else {
        crate::notification_profiles_app::group_call_suppressed(state, group, &peer_id)
    };
    if !incoming_call_notification_shown(
        enabled,
        foreground,
        crate::is_blocked(state, &peer_id),
        profile_suppressed,
    ) {
        state.push.cancel_incoming_call();
        return;
    }
    let title = if let Some(record) = group.and_then(|id| crate::conversation_record(state, id))
        && !record.title.trim().is_empty()
    {
        record.title
    } else {
        crate::display_name_for(state, &peer_id)
    };
    let body = if !allow_actions {
        // Screen lock engaged (or due): action-less post,
        // tapping opens the app onto the PIN pad. The shade
        // must never answer around it.
        crate::tr(state, "Unlock AetherMesh first", "আগে AetherMesh আনলক করুন").to_string()
    } else if !group_id.is_empty() && video {
        crate::tr(state, "Incoming group video call", "ইনকামিং গ্রুপ ভিডিও কল").to_string()
    } else if !group_id.is_empty() {
        crate::tr(state, "Incoming group audio call", "ইনকামিং গ্রুপ অডিও কল").to_string()
    } else if video {
        crate::tr(state, "Incoming video call", "ইনকামিং ভিডিও কল").to_string()
    } else {
        crate::tr(state, "Incoming audio call", "ইনকামিং অডিও কল").to_string()
    };
    let landed = state.push.notify_incoming_call(IncomingCallRequest {
        title,
        body,
        peer_id,
        group_id,
        video,
        allow_actions,
        labels: IncomingCallLabels {
            answer: crate::tr(state, "Answer", "উত্তর দিন").to_string(),
            decline: crate::tr(state, "Decline", "প্রত্যাখ্যান").to_string(),
        },
    });
    if !landed {
        warn!("push: incoming-call notification post failed; will retry while ringing");
        if let Ok(mut posted) = INCOMING_CALL_POSTED.lock()
            && posted.as_ref().is_some_and(|(key, _, _)| key == &gate)
        {
            *posted = Some((gate, false, crate::now_millis()));
        }
    }
}

/// Force the next sync to repost (a shade Answer / Decline
/// was just refused by the screen lock: the action-less
/// "unlock first" form must replace the actionable one the
/// user tapped, not wait for a gate change).
#[cfg(target_os = "android")]
fn repost_incoming_call_notification(state: &Arc<AppState>) {
    if let Ok(mut posted) = INCOMING_CALL_POSTED.lock() {
        *posted = None;
    }
    sync_incoming_call_notification(state);
}

/// Notify for a confirmed geofence crossing on a live-location
/// share. Same suppression rules as messages (toggle, blocked,
/// mute, notification profile); the fence label never reaches
/// the notification — it is the user's own place name and does
/// not belong on a lock screen. The detailed line is shown
/// in-app only.
pub fn notify_geofence_alert(
    state: &AppState,
    conversation_id: Uuid,
    peer_id: &str,
    alert: aether_messaging::location_trail::GeofenceAlert,
) {
    use aether_messaging::location_trail::GeofenceAlert;
    let muted_or_profile =
        crate::notification_profiles_app::conversation_muted(state, conversation_id)
            || crate::notification_profiles_app::profile_suppression(state, conversation_id)
                .is_some();
    if missed_call_suppressed(
        notifications_enabled(state),
        crate::is_blocked(state, peer_id),
        muted_or_profile,
    ) {
        info!("push: geofence notification suppressed for {peer_id}");
        return;
    }
    let sender_name = crate::display_name_for(state, peer_id);
    let body = match alert {
        GeofenceAlert::Arrived => crate::tr(state, "Arrival alert", "পৌঁছানোর অ্যালার্ট").to_string(),
        GeofenceAlert::Left => crate::tr(state, "Departure alert", "ছাড়ার অ্যালার্ট").to_string(),
    };
    state.push.notify_request(NotificationRequest {
        kind: NotificationKind::Geofence,
        title: sender_name.clone(),
        body,
        conversation_id: conversation_id.to_string(),
        peer_id: peer_id.to_string(),
        sender_name,
        is_group: false,
        unread_count: 1,
        allow_reply: false,
        silent_update: false,
        labels: NotificationLabels {
            reply: crate::tr(state, "Reply", "উত্তর দিন").to_string(),
            reply_hint: crate::tr(state, "Reply…", "উত্তর লিখুন…").to_string(),
            mark_read: crate::tr(state, "Mark as read", "পঠিত হিসেবে চিহ্নিত করুন").to_string(),
            summary: crate::tr(state, "New messages", "নতুন বার্তা").to_string(),
            ..Default::default()
        },
    });
}

/// Remember a peer's push endpoint: in the manager's cache (what
/// the wake sender reads) and on the contact record (what
/// survives a restart). Learned from their invite or DHT record.
pub fn note_peer_push_endpoint(state: &Arc<AppState>, peer_id: &str, endpoint: &PushEndpoint) {
    note_peer_push_endpoint_inner(state, peer_id, endpoint, false);
}

/// slice6: authoritative note for the endpoint-exchange frame
/// (accepted contact stating their current endpoint): replaces
/// even a higher-ranked held endpoint, unlike public learns.
pub fn note_peer_push_endpoint_authoritative(
    state: &Arc<AppState>,
    peer_id: &str,
    endpoint: &PushEndpoint,
) {
    note_peer_push_endpoint_inner(state, peer_id, endpoint, true);
}

fn note_peer_push_endpoint_inner(
    state: &Arc<AppState>,
    peer_id: &str,
    endpoint: &PushEndpoint,
    authoritative: bool,
) {
    // slice6: a public DHT/invite learn must not downgrade a
    // held GMS endpoint — neither in the wake cache (manager
    // precedence) nor on the persisted contact/pending record
    // written below, or a restart resurrects the downgrade.
    if !authoritative
        && matches!(
            state.push.peer_endpoint(peer_id),
            Some(PushEndpoint::Gms { .. })
        )
        && !matches!(endpoint, PushEndpoint::Gms { .. })
    {
        return;
    }
    if authoritative {
        state.push.replace_peer_endpoint(peer_id, endpoint.clone());
    } else {
        state.push.set_peer_endpoint(peer_id, endpoint.clone());
    }
    let encoded = endpoint.to_contact_string();
    if let Ok(Some(mut contact)) = state.store.get_contact(peer_id) {
        contact.push_endpoint = encoded;
        if let Err(e) = state.store.put_contact(&contact) {
            warn!("push: could not persist {peer_id}'s push endpoint: {e}");
        }
    } else {
        // No contact record yet (endpoint learned from a DHT
        // lookup while the contact request is still in
        // flight): persist it in the pending map instead of
        // dropping it, so the wake path survives a restart
        // and contact creation. The old code returned here
        // and the endpoint lived only in this process.
        let Some(encoded) = encoded else {
            return;
        };
        let mut pending = state
            .store
            .get_app_state::<std::collections::BTreeMap<String, String>>(PENDING_PEER_PUSH_KEY)
            .ok()
            .flatten()
            .unwrap_or_default();
        if pending.len() >= PENDING_PEER_PUSH_MAX && !pending.contains_key(peer_id) {
            warn!("push: pending peer endpoint map full; not persisting {peer_id}");
            return;
        }
        pending.insert(peer_id.to_string(), encoded);
        if let Err(e) = state.store.put_app_state(PENDING_PEER_PUSH_KEY, &pending) {
            warn!("push: could not persist pending endpoint for {peer_id}: {e}");
        }
    }
}

/// Our push endpoint for publication in our own invite, if
/// registered.
#[must_use]
pub fn our_push_endpoint(state: &AppState) -> Option<PushEndpoint> {
    state.push.our_endpoint()
}

/// Our GMS endpoint for accepted contacts, if Play services
/// registered us. Carries wake keys: share only inside the
/// encrypted session, never in an invite or the DHT record.
#[must_use]
pub fn our_gms_push_endpoint(state: &AppState) -> Option<PushEndpoint> {
    state.push.our_gms_endpoint()
}

/// Route A: wake-ping peers NOW because a message / group
/// copy / media copy just queued for them — independent of
/// whether any DHT deposit succeeds, is possible (DHT off,
/// no session, slots full), or even exists. The woken app
/// burst-polls and re-dials, so a queued copy can still be
/// pulled live; when the deposit does land, the recipient is
/// already awake to fetch it. Fire-and-forget, deduped,
/// never ourselves, never a blocked peer; the push manager
/// throttles per peer and a missing/FCM-only endpoint is an
/// honest no-op. Safe from any thread (spawns on the app
/// runtime via the weak self-reference).
pub fn wake_peers_now(state: &AppState, peer_ids: &[String]) {
    let mut targets: Vec<String> = Vec::new();
    for peer_id in peer_ids {
        if peer_id != &state.local_peer_id
            && !targets.contains(peer_id)
            && !crate::is_blocked(state, peer_id)
        {
            targets.push(peer_id.clone());
        }
    }
    if targets.is_empty() {
        return;
    }
    let Some(state) = state.arc_self() else {
        warn!("push: wake-now skipped, app state has no owning Arc");
        return;
    };
    let runtime = state.runtime.handle().clone();
    runtime.spawn(async move {
        for peer_id in &targets {
            match state.push.wake_peer(peer_id, &state.local_peer_id).await {
                aether_push::WakeOutcome::Pinged => {
                    info!("push: queue-event wake ping sent to {peer_id}");
                }
                aether_push::WakeOutcome::Failed(e) => {
                    warn!("push: queue-event wake ping to {peer_id} failed: {e}");
                }
                // NoEndpoint / Throttled / FcmNeedsCredentials:
                // expected steady states, not errors.
                _ => {}
            }
        }
    });
}

/// Our endpoint for our own invite (Route A): GMS wake
/// capability first (killed-phone first-contact wake,
/// owner-approved), else the public UnifiedPush/FCM
/// endpoint. Invite carrier only — DHT publication must
/// use [`our_push_endpoint`], which cannot encode GMS.
#[must_use]
pub fn our_invite_push_endpoint(state: &AppState) -> Option<PushEndpoint> {
    state.push.first_contact_shareable_endpoint()
}

/// Pure: replace (or add) the `;push=` segment of an invite
/// with `segment`, preserving every other segment (`;pk1=`
/// etc.) and their order. `None` removes the segment. The
/// startup invite goes stale when the GMS token arrives or
/// rotates after it was built; copy/show refresh through
/// this so a shared invite never carries a dead wake
/// capability. Invites without a fingerprint section are
/// returned unchanged (push hangs off that section).
#[must_use]
pub fn with_invite_push_segment(invite: &str, segment: Option<&str>) -> String {
    if !invite.contains("?fp=") && !invite.contains('#') {
        return invite.to_string();
    }
    let mut parts = invite.split(';');
    let Some(head) = parts.next() else {
        return invite.to_string();
    };
    let mut out = head.to_string();
    let mut placed = false;
    for part in parts {
        if part.starts_with("push=") {
            if let Some(segment) = segment.filter(|_| !placed) {
                out.push_str(";push=");
                out.push_str(segment);
            }
            placed = true;
            // Drop duplicate push segments: first wins in the
            // parser, so keeping later ones only misleads.
            continue;
        }
        out.push(';');
        out.push_str(part);
    }
    if !placed && let Some(segment) = segment {
        out.push_str(";push=");
        out.push_str(segment);
    }
    out
}

/// Pure: strip the `;push=` segment (username link: the
/// link is publicly shareable, the GMS wake capability in
/// the invite must not leak through it; a cold username
/// add stays honestly unwakeable).
#[must_use]
pub fn strip_invite_push_segment(invite: &str) -> String {
    with_invite_push_segment(invite, None)
}

/// Refresh an own-invite string's push segment from the
/// current registration (copy/show time).
#[must_use]
pub fn refresh_own_invite(state: &AppState, invite: &str) -> String {
    let segment = our_invite_push_endpoint(state).and_then(|endpoint| endpoint.to_invite_segment());
    with_invite_push_segment(invite, segment.as_deref())
}

/// slice6: last GMS registration error for the visible
/// diagnostics line (cleared on a stored token). Process-local:
/// a restart re-registers and re-learns it if it persists.
static LAST_GMS_ERROR: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

#[cfg(target_os = "android")]
fn set_last_gms_error(error: Option<String>) {
    if let Ok(mut guard) = LAST_GMS_ERROR.lock() {
        *guard = error;
    }
}

/// extra4: pure core of the always-visible FCM-token status
/// row in Settings. `endpoint_description` is
/// `PushEndpoint::describe` output (token prefix only, never
/// the full token); every state — registered, still waiting,
/// last registration error, notifications off, desktop —
/// yields a non-empty line, so the row's absence can never be
/// mistaken for a healthy registration (the old UI only
/// showed the endpoint line when a token already existed,
/// and buried "no token yet" inside the push-status
/// paragraph). The last error is control-stripped and
/// length-bounded: it arrives from a Play-services
/// broadcast and must not break the row layout.
#[must_use]
fn fcm_token_status_line(
    bn: bool,
    notifications_on: bool,
    android: bool,
    gms_description: Option<&str>,
    fcm_description: Option<&str>,
    last_error: Option<&str>,
) -> String {
    // Route A honesty: Firebase FCM and Google GMS WebPush
    // are different paths. The old row labelled the GMS
    // token "FCM token: registered", implying a Firebase
    // registration that never existed. Both are named, in
    // every state, EN/BN.
    let fcm = match (bn, fcm_description) {
        (true, Some(description)) => {
            format!("Firebase FCM: টোকেন নিবন্ধিত ({description})।")
        }
        (false, Some(description)) => {
            format!("Firebase FCM: token registered ({description}).")
        }
        (true, None) => "Firebase FCM: কনফিগ আছে (aethermesh-938a2) কিন্তু Firebase SDK APK-তে নেই (cargo-apk2 AAR প্যাকেজ করতে পারে না; CI dex injection বাকি) — তাই এখনো FCM টোকেন নেই।"
            .to_string(),
        (false, None) => "Firebase FCM: config packaged (aethermesh-938a2) but Firebase SDK not in APK (cargo-apk2 cannot package the AAR; CI dex injection pending) — no FCM token yet."
            .to_string(),
    };
    let gms = if let Some(description) = gms_description {
        if !notifications_on {
            if bn {
                format!(
                    "Google GMS WebPush: নিবন্ধিত ({description}) কিন্তু নোটিফিকেশন বন্ধ — ব্যবহার হবে না, মুছে ফেলা হচ্ছে।"
                )
            } else {
                format!(
                    "Google GMS WebPush: registered ({description}) but notifications are off — not used, being cleared."
                )
            }
        } else if bn {
            format!("Google GMS WebPush: নিবন্ধিত — {description}; শুধু গৃহীত যোগাযোগদের সঙ্গে শেয়ার হয়।")
        } else {
            format!(
                "Google GMS WebPush: registered — {description}; shared only with accepted contacts."
            )
        }
    } else if !notifications_on {
        if bn {
            "Google GMS WebPush: নেই — নোটিফিকেশন বন্ধ, তাই Google-এ নিবন্ধন হয়নি।".to_string()
        } else {
            "Google GMS WebPush: none — notifications are off, so no Google registration is held."
                .to_string()
        }
    } else if !android {
        if bn {
            "Google GMS WebPush: এই ডেস্কটপ বিল্ডে নেই — শুধু স্থানীয় নোটিফিকেশন দেখায়।".to_string()
        } else {
            "Google GMS WebPush: unavailable on desktop — local notifications only.".to_string()
        }
    } else {
        let error = last_error
            .map(|error| {
                error
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(120)
                    .collect::<String>()
            })
            .filter(|error| !error.trim().is_empty());
        match (bn, error) {
            (true, Some(error)) => format!(
                "Google GMS WebPush: এখনো পাওয়া যায়নি — শেষ Google ত্রুটি: {error} (নিজে নিজেই আবার চেষ্টা হচ্ছে; এখনই চেষ্টা করতে Register push ট্যাপ করুন)।"
            ),
            (false, Some(error)) => format!(
                "Google GMS WebPush: not received yet — last Google error: {error} (retrying automatically; tap Register push to retry now)."
            ),
            (true, None) => {
                "Google GMS WebPush: এখনো পাওয়া যায়নি — Google Play services-এ নিজে নিজেই নিবন্ধন হচ্ছে।"
                    .to_string()
            }
            (false, None) => {
                "Google GMS WebPush: not received yet — registering automatically with Google Play services."
                    .to_string()
            }
        }
    };
    format!("{fcm} {gms}")
}

/// extra4: the FCM-token status line for the Settings row
/// (`fcm-token-status`), refreshed with the rest of the push
/// UI on Settings open and after Register/Unregister. Never
/// contains the full token — the registered form carries
/// only the 8-character prefix from `describe()`.
#[must_use]
pub fn fcm_token_status_text(state: &AppState) -> String {
    let gms_description = our_gms_push_endpoint(state).map(|endpoint| endpoint.describe());
    let fcm_description = state
        .push
        .our_fcm_endpoint()
        .map(|endpoint| endpoint.describe());
    let last_error = LAST_GMS_ERROR.lock().ok().and_then(|guard| guard.clone());
    fcm_token_status_line(
        crate::is_bn(state),
        notifications_enabled(state),
        cfg!(target_os = "android"),
        gms_description.as_deref(),
        fcm_description.as_deref(),
        last_error.as_deref(),
    )
}

/// Human push status for the Settings page, for the UI worker to
/// wire to the `push_status` property (see the push report).
/// Never contains a token or a full capability URL.
#[must_use]
pub fn push_status_text(state: &AppState) -> String {
    use std::fmt::Write as _;
    let base = state.push.status_text(notifications_enabled(state));
    // slice6 visible diagnostics: peer endpoints held by kind,
    // last wake outcome, last GMS error — counts/codes only,
    // never a token, URL, or peer id. This is what lets the
    // user (and a screenshot) distinguish "registered" from
    // "actually wakeable / actually pinged".
    let base = if notifications_enabled(state) {
        // Route A diagnostics, EN/BN: own UnifiedPush
        // endpoint, Android notification permission, peer
        // endpoints held by kind, and the last wake attempt
        // (or its absence) — counts/codes/host only, never a
        // token, full URL, or peer id.
        let bn = crate::is_bn(state);
        let (gms, unified, fcm) = state.push.peer_endpoint_counts();
        let own_up = our_push_endpoint(state).map(|endpoint| endpoint.describe());
        let permission = android_notifications_allowed();
        let mut diag = if bn {
            format!(
                "ডায়াগনস্টিক: নিজের UnifiedPush এন্ডপয়েন্ট — {}; Android নোটিফিকেশন অনুমতি — {}; যোগাযোগের wake এন্ডপয়েন্ট — Google GMS {gms}, UnifiedPush {unified}, Firebase FCM {fcm}।",
                own_up.as_deref().unwrap_or("এখনো নেই"),
                if permission {
                    "দেওয়া আছে"
                } else {
                    "বন্ধ"
                },
            )
        } else {
            format!(
                "Diagnostics: own UnifiedPush endpoint — {}; Android notification permission — {}; contact wake endpoints held — Google GMS {gms}, UnifiedPush {unified}, Firebase FCM {fcm}.",
                own_up.as_deref().unwrap_or("none yet"),
                if permission { "granted" } else { "off" },
            )
        };
        match state.push.last_wake_summary() {
            Some(wake) => {
                let _ = write!(&mut diag, " {wake}.");
            }
            None => {
                diag.push_str(if bn {
                    " এখনো কোনো wake চেষ্টা হয়নি।"
                } else {
                    " No wake attempted yet."
                });
            }
        }
        if let Ok(guard) = LAST_GMS_ERROR.lock()
            && let Some(error) = guard.as_deref()
            && !state.push.gms_registered()
        {
            let _ = write!(
                &mut diag,
                " Last Google registration error: {error} (retrying automatically)."
            );
        }
        format!("{base} {diag}")
    } else {
        base
    };
    if notifications_enabled(state) && !android_notifications_allowed() {
        // Android permission denied / a channel switched off:
        // every notification is silently dropped by the OS, so
        // reporting push healthy here was a lie.
        return format!(
            "{base} {}",
            crate::tr(
                state,
                "Android notifications are off for AetherMesh — allow them in system Settings or new messages will not alert you.",
                "AetherMesh-এর জন্য Android নোটিফিকেশন বন্ধ — সিস্টেম সেটিংসে অনুমতি দিন, নাহলে নতুন বার্তায় অ্যালার্ট পাবেন না।",
            )
        );
    }
    if notifications_enabled(state) && !android_can_use_full_screen_intent() {
        // Android 14+ withheld the full-screen grant: a
        // ringing call still posts as a heads-up CallStyle
        // notification with Answer / Decline, but it cannot
        // take over a locked / dark screen. Say so instead
        // of promising a full screen that will never
        // appear; the button under this status opens the
        // exact grant page (Special app access), which the
        // old "Apps → Notifications" path never reaches.
        return format!(
            "{base} {}",
            crate::tr(
                state,
                "Incoming calls cannot take over the lock screen — allow full-screen notifications for AetherMesh with the button below, or answer from the heads-up notification.",
                "ইনকামিং কল লক স্ক্রিনে আসতে পারবে না — নিচের বোতাম দিয়ে AetherMesh-এর জন্য ফুল-স্ক্রিন নোটিফিকেশন অনুমতি দিন, অথবা হেডস-আপ নোটিফিকেশন থেকে উত্তর দিন।",
            )
        );
    }
    if notifications_enabled(state) && !android_incoming_call_channel_can_alert() {
        // The user lowered the Incoming calls channel below
        // high importance: permission and full-screen grant
        // can both be on and a ringing call still never
        // peeks or takes over the screen.
        return format!(
            "{base} {}",
            crate::tr(
                state,
                "The Incoming calls notification channel is set too low to alert — raise it to Urgent in system Settings with the button below, or ringing calls will sit silently in the shade.",
                "ইনকামিং কলের নোটিফিকেশন চ্যানেল অ্যালার্টের জন্য খুব নিচে সেট করা — নিচের বোতাম দিয়ে সিস্টেম সেটিংসে Urgent করুন, নাহলে রিং হওয়া কল নীরবে শেডে পড়ে থাকবে।",
            )
        );
    }
    if notifications_enabled(state) && !android_contact_request_channel_can_alert() {
        // The user lowered the Contact requests channel
        // below high importance: POST_NOTIFICATIONS can be
        // granted and a PendingIncoming request still posts
        // silently into the shade, so the receiver never
        // sees the Accept surface. Name the repair instead
        // of reporting push healthy.
        return format!(
            "{base} {}",
            crate::tr(
                state,
                "The Contact requests notification channel is set too low to alert — raise it to Urgent in system Settings with the button below, or contact requests will sit silently in the shade.",
                "যোগাযোগের অনুরোধের নোটিফিকেশন চ্যানেল অ্যালার্টের জন্য খুব নিচে সেট করা — নিচের বোতাম দিয়ে সিস্টেম সেটিংসে Urgent করুন, নাহলে যোগাযোগের অনুরোধ নীরবে শেডে পড়ে থাকবে।",
            )
        );
    }
    base
}

/// Route A: post a local test notification now (Settings
/// button), so the user can prove the permission/channel/
/// shade path works without a second phone. This tests the
/// local notification surface only — it does not prove a
/// push wake arrived, and the status text says so. Returns
/// whether Android/the desktop backend accepted the post.
#[must_use]
pub fn send_test_notification(state: &AppState) -> bool {
    if !notifications_enabled(state) {
        return false;
    }
    #[cfg(target_os = "android")]
    {
        android_push_bool("showTestNotification")
    }
    #[cfg(not(target_os = "android"))]
    {
        platform_notifier().notify_request(&NotificationRequest {
            kind: NotificationKind::Message,
            title: "AetherMesh".to_string(),
            body: crate::tr(
                state,
                "Test notification — local notifications work. This does not prove a push wake.",
                "টেস্ট নোটিফিকেশন — স্থানীয় নোটিফিকেশন কাজ করছে। এটি push wake-এর প্রমাণ নয়।",
            )
            .to_string(),
            conversation_id: "aether-test-notification".to_string(),
            peer_id: String::new(),
            sender_name: "AetherMesh".to_string(),
            is_group: false,
            unread_count: 1,
            allow_reply: false,
            silent_update: false,
            labels: NotificationLabels::default(),
        })
    }
}

/// Whether Settings should offer the system notification
/// settings button: notifications are on in-app but Android
/// will not post them (permission denied / channel off), or
/// the incoming-call channel is too low to alert.
#[must_use]
pub fn notification_settings_needed(state: &AppState) -> bool {
    notifications_enabled(state)
        && (!android_notifications_allowed()
            || (android_can_use_full_screen_intent() && !android_incoming_call_channel_can_alert())
            || !android_contact_request_channel_can_alert())
}

/// Whether Settings should offer the Android 14+
/// full-screen-intent grant button.
#[must_use]
pub fn full_screen_settings_needed(state: &AppState) -> bool {
    notifications_enabled(state)
        && android_notifications_allowed()
        && !android_can_use_full_screen_intent()
}

/// Open the system notification settings for this app
/// (Android). Desktop: nothing to open, returns `false`.
pub fn open_notification_settings() -> bool {
    android_push_bool("openNotificationSettings")
}

/// Open the Android 14+ full-screen-intent grant page for
/// this app. Desktop: nothing to open, returns `false`.
pub fn open_full_screen_intent_settings() -> bool {
    android_push_bool("openFullScreenIntentSettings")
}

/// Whether Android will honour the incoming-call
/// full-screen intent (Android 14+ per-app grant).
/// Desktop: always true (no such surface).
fn android_can_use_full_screen_intent() -> bool {
    android_push_bool_or("canUseFullScreenIntent", true)
}

/// Whether Android will actually post our notifications
/// (permission + channels). Desktop: always true.
fn android_notifications_allowed() -> bool {
    android_push_bool_or("areNotificationsEnabled", true)
}

/// Whether the incoming-call channel is still at high
/// importance, so a ringing call can peek / take over the
/// screen. Desktop: always true.
fn android_incoming_call_channel_can_alert() -> bool {
    android_push_bool_or("incomingCallChannelCanAlert", true)
}

/// Whether the contact-request channel is still at high
/// importance, so a `PendingIncoming` request heads-up instead
/// of sitting silently in the shade. Desktop: always true.
fn android_contact_request_channel_can_alert() -> bool {
    android_push_bool_or("contactRequestChannelCanAlert", true)
}

/// Call a `PushNotifications` static `(Context) -> boolean`
/// helper, returning `fallback` on desktop or when the JNI
/// call cannot run. The check helpers fall back to `true`
/// (never warn about a permission we could not read); the
/// settings openers fall back to `false` through
/// [`android_push_bool`].
#[cfg(not(target_os = "android"))]
fn android_push_bool_or(_method: &str, fallback: bool) -> bool {
    fallback
}

#[cfg(target_os = "android")]
fn android_push_bool_or(method: &str, fallback: bool) -> bool {
    macro_rules! call_bool {
        ($name:literal) => {
            with_android_vm(|vm, activity_raw| {
                vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
                    // Safety: as in `discover_distributors`.
                    let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
                    let class = crate::android::load_app_class_current(
                        env,
                        "org.aether.PushNotifications",
                    )?;
                    env.call_static_method(
                        class,
                        jni::jni_str!($name),
                        jni::jni_sig!("(Landroid/content/Context;)Z"),
                        &[jni::objects::JValue::Object(activity.as_ref())],
                    )?
                    .z()
                })
            })
        };
    }
    let outcome = match method {
        "canUseFullScreenIntent" => call_bool!("canUseFullScreenIntent"),
        "areNotificationsEnabled" => call_bool!("areNotificationsEnabled"),
        "incomingCallChannelCanAlert" => call_bool!("incomingCallChannelCanAlert"),
        "contactRequestChannelCanAlert" => call_bool!("contactRequestChannelCanAlert"),
        "openNotificationSettings" => call_bool!("openNotificationSettings"),
        "openFullScreenIntentSettings" => call_bool!("openFullScreenIntentSettings"),
        "showTestNotification" => call_bool!("showTestNotification"),
        _ => return fallback,
    };
    outcome.and_then(Result::ok).unwrap_or(fallback)
}

/// Settings-opener form of [`android_push_bool_or`]:
/// `false` when nothing opened.
fn android_push_bool(method: &str) -> bool {
    android_push_bool_or(method, false)
}

// ---------------------------------------------------------------------------
// Android: JNI bridges + native callbacks
// ---------------------------------------------------------------------------

/// Android local notifier: shows the message notification through
/// the Java `PushNotifications` helper.
#[cfg(target_os = "android")]
pub struct AndroidNotifier;

#[cfg(target_os = "android")]
impl LocalNotifier for AndroidNotifier {
    fn notify_request(&self, request: &NotificationRequest) -> bool {
        show_conversation_notification(request)
    }

    fn cancel_conversation(&self, conversation_id: &str) -> bool {
        cancel_conversation_notification(conversation_id)
    }

    fn cancel_contact_request(&self, conversation_id: &str) -> bool {
        call_push_notifications_bool("cancelContactRequestNotification", conversation_id)
    }

    fn notify_missed_call(&self, request: &MissedCallRequest) -> bool {
        show_missed_call_notification(request)
    }

    fn cancel_missed_call(&self, key: &str) -> bool {
        cancel_missed_call_notification(key)
    }

    fn cancel_all_missed_calls(&self) -> bool {
        cancel_all_missed_call_notifications()
    }

    fn notify_incoming_call(&self, request: &IncomingCallRequest) -> bool {
        show_incoming_call_notification(request)
    }

    fn cancel_incoming_call(&self) -> bool {
        cancel_incoming_call_notification()
    }
}

/// Android ringtone player: plays the system default ringtone on
/// loop through the Java `PushNotifications` helper.
#[cfg(target_os = "android")]
pub struct AndroidRingtone;

#[cfg(target_os = "android")]
impl RingtonePlayer for AndroidRingtone {
    fn start(&self, caller_name: &str) -> bool {
        let _ = caller_name;
        play_ringtone()
    }

    fn stop(&self) {
        stop_ringtone();
    }
}

/// Run `f` with the `JavaVM` and the live activity pointer, the
/// same shape as the helpers in `android.rs`. Returns `None` when
/// the activity has not been published yet or there is no VM.
#[cfg(target_os = "android")]
fn with_android_vm<T>(f: impl FnOnce(&jni::JavaVM, jni::sys::jobject) -> T) -> Option<T> {
    let app = crate::android::android_app()?;
    let vm = crate::android::java_vm(&app)?;
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    Some(f(&vm, activity_raw))
}

/// Distributors installed on this device (package names),
/// via `PushConnector.discoverDistributors`.
#[cfg(target_os = "android")]
#[must_use]
pub fn discover_distributors() -> Vec<String> {
    let Some(distributors) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<Vec<String>> {
            // Safety: `activity_raw` is the live activity
            // reference, and the wrapper is a non-owning borrow
            // tied to this JNI frame.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class = crate::android::load_app_class_current(env, "org.aether.PushConnector")?;
            let result = env
                .call_static_method(
                    class,
                    jni::jni_str!("discoverDistributors"),
                    jni::jni_sig!("(Landroid/content/Context;)[Ljava/lang/String;"),
                    &[jni::objects::JValue::Object(activity.as_ref())],
                )?
                .l()?;
            // `result` is the `String[]` the Java method returns; cast
            // it to a typed object array (jni 0.22: `JObjectArray`
            // is generic over the element type and has no
            // `From<JObject>` conversion, so `from(result)` does not
            // compile; and the `Env::get_*` array helpers are
            // deprecated in favour of the `JObjectArray` methods).
            // `get_element` already returns the typed `JString`,
            // so no further cast is needed for the elements.
            let array: jni::objects::JObjectArray<'_, jni::objects::JString<'_>> =
                env.cast_local::<jni::objects::JObjectArray<'_, jni::objects::JString<'_>>>(
                    result,
                )?;
            let len = array.len(env)?;
            let mut packages = Vec::with_capacity(len);
            for index in 0..len {
                let element = array.get_element(env, index)?;
                if element.is_null() {
                    continue;
                }
                packages.push(element.try_to_string(env)?);
            }
            Ok(packages)
        })
    }) else {
        return Vec::new();
    };
    match distributors {
        Ok(packages) => packages,
        Err(error) => {
            warn!("push: distributor discovery failed: {error}");
            Vec::new()
        }
    }
}

/// Send the REGISTER broadcast to `distributor` under `token`,
/// via `PushConnector.register`.
#[cfg(target_os = "android")]
#[must_use]
pub fn register_with_distributor(distributor: &str, token: &str) -> bool {
    call_push_connector_bool("register", distributor, token)
}

/// Send the UNREGISTER broadcast, via `PushConnector.unregister`.
#[cfg(target_os = "android")]
#[must_use]
pub fn unregister_from_distributor(distributor: &str, token: &str) -> bool {
    call_push_connector_bool("unregister", distributor, token)
}

/// Call a `PushConnector` static method with the shape
/// `(Activity, String, String) -> boolean`. `method` selects
/// between the two methods this helper serves (`"register"` /
/// `"unregister"`); anything else is a programming error and
/// returns `false` rather than calling an unknown method.
#[cfg(target_os = "android")]
fn call_push_connector_bool(method: &str, distributor: &str, token: &str) -> bool {
    let method_name = match method {
        "register" => jni::jni_str!("register"),
        "unregister" => jni::jni_str!("unregister"),
        _ => return false,
    };
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class = crate::android::load_app_class_current(env, "org.aether.PushConnector")?;
            let distributor = env.new_string(distributor)?;
            let token = env.new_string(token)?;
            env.call_static_method(
                class,
                method_name,
                jni::jni_sig!("(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Z"),
                &[
                    jni::objects::JValue::Object(activity.as_ref()),
                    jni::objects::JValue::Object(distributor.as_ref()),
                    jni::objects::JValue::Object(token.as_ref()),
                ],
            )?
            .z()
        })
    }) else {
        return false;
    };
    match outcome {
        Ok(value) => value,
        Err(error) => {
            warn!("push: PushConnector.{method} failed: {error}");
            false
        }
    }
}

/// Show the Signal-style conversation notification through
/// `PushNotifications.showConversationNotification`.
#[cfg(target_os = "android")]
#[must_use]
pub fn show_conversation_notification(request: &NotificationRequest) -> bool {
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class = crate::android::load_app_class_current(env, "org.aether.PushNotifications")?;
            let title = env.new_string(&request.title)?;
            let body = env.new_string(&request.body)?;
            let conversation_id = env.new_string(&request.conversation_id)?;
            let sender_name = env.new_string(&request.sender_name)?;
            let reply = env.new_string(&request.labels.reply)?;
            let reply_hint = env.new_string(&request.labels.reply_hint)?;
            let mark_read = env.new_string(&request.labels.mark_read)?;
            let summary = env.new_string(&request.labels.summary)?;
            let peer_id = env.new_string(&request.peer_id)?;
            let accept = env.new_string(&request.labels.accept)?;
            let decline = env.new_string(&request.labels.decline)?;
            env.call_static_method(
                class,
                jni::jni_str!("showConversationNotification"),
                jni::jni_sig!("(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;ZZZILjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;)Z"),
                &[
                    jni::objects::JValue::Object(activity.as_ref()),
                    jni::objects::JValue::Object(title.as_ref()),
                    jni::objects::JValue::Object(body.as_ref()),
                    jni::objects::JValue::Object(conversation_id.as_ref()),
                    jni::objects::JValue::Object(sender_name.as_ref()),
                    jni::objects::JValue::Bool(request.is_group),
                    jni::objects::JValue::Bool(request.allow_reply),
                    jni::objects::JValue::Bool(request.silent_update),
                    jni::objects::JValue::Int(
                        i32::try_from(request.unread_count).unwrap_or(i32::MAX),
                    ),
                    jni::objects::JValue::Object(reply.as_ref()),
                    jni::objects::JValue::Object(reply_hint.as_ref()),
                    jni::objects::JValue::Object(mark_read.as_ref()),
                    jni::objects::JValue::Object(summary.as_ref()),
                    jni::objects::JValue::Int(request.kind.code()),
                    jni::objects::JValue::Object(peer_id.as_ref()),
                    jni::objects::JValue::Object(accept.as_ref()),
                    jni::objects::JValue::Object(decline.as_ref()),
                ],
            )?
            .z()
        })
    }) else {
        return false;
    };
    match outcome {
        Ok(value) => value,
        Err(error) => {
            warn!("push: showConversationNotification failed: {error}");
            false
        }
    }
}

/// Cancel one conversation's notification through
/// `PushNotifications.cancelConversationNotification`.
#[cfg(target_os = "android")]
#[must_use]
pub fn cancel_conversation_notification(conversation_id: &str) -> bool {
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class =
                crate::android::load_app_class_current(env, "org.aether.PushNotifications")?;
            let conversation_id = env.new_string(conversation_id)?;
            env.call_static_method(
                class,
                jni::jni_str!("cancelConversationNotification"),
                jni::jni_sig!("(Landroid/content/Context;Ljava/lang/String;)Z"),
                &[
                    jni::objects::JValue::Object(activity.as_ref()),
                    jni::objects::JValue::Object(conversation_id.as_ref()),
                ],
            )?
            .z()
        })
    }) else {
        return false;
    };
    match outcome {
        Ok(value) => value,
        Err(error) => {
            warn!("push: cancelConversationNotification failed: {error}");
            false
        }
    }
}

/// Show the missed-call notification through
/// `PushNotifications.showMissedCallNotification`.
#[cfg(target_os = "android")]
#[must_use]
pub fn show_missed_call_notification(request: &MissedCallRequest) -> bool {
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class = crate::android::load_app_class_current(env, "org.aether.PushNotifications")?;
            let title = env.new_string(&request.title)?;
            let body = env.new_string(&request.body)?;
            let peer_id = env.new_string(&request.peer_id)?;
            let group_id = env.new_string(&request.group_id)?;
            let call_back = env.new_string(&request.labels.call_back)?;
            let message = env.new_string(&request.labels.message)?;
            env.call_static_method(
                class,
                jni::jni_str!("showMissedCallNotification"),
                jni::jni_sig!("(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;ZIZZLjava/lang/String;Ljava/lang/String;)Z"),
                &[
                    jni::objects::JValue::Object(activity.as_ref()),
                    jni::objects::JValue::Object(title.as_ref()),
                    jni::objects::JValue::Object(body.as_ref()),
                    jni::objects::JValue::Object(peer_id.as_ref()),
                    jni::objects::JValue::Object(group_id.as_ref()),
                    jni::objects::JValue::Bool(request.video),
                    jni::objects::JValue::Int(
                        i32::try_from(request.count).unwrap_or(i32::MAX),
                    ),
                    jni::objects::JValue::Bool(request.allow_actions),
                    jni::objects::JValue::Bool(request.silent_update),
                    jni::objects::JValue::Object(call_back.as_ref()),
                    jni::objects::JValue::Object(message.as_ref()),
                ],
            )?
            .z()
        })
    }) else {
        return false;
    };
    match outcome {
        Ok(value) => value,
        Err(error) => {
            warn!("push: showMissedCallNotification failed: {error}");
            false
        }
    }
}

/// Cancel one missed-call notification through
/// `PushNotifications.cancelMissedCallNotification`.
#[cfg(target_os = "android")]
#[must_use]
pub fn cancel_missed_call_notification(key: &str) -> bool {
    call_push_notifications_bool("cancelMissedCallNotification", key)
}

/// Cancel every missed-call notification through
/// `PushNotifications.cancelAllMissedCallNotifications`.
#[cfg(target_os = "android")]
#[must_use]
pub fn cancel_all_missed_call_notifications() -> bool {
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class =
                crate::android::load_app_class_current(env, "org.aether.PushNotifications")?;
            env.call_static_method(
                class,
                jni::jni_str!("cancelAllMissedCallNotifications"),
                jni::jni_sig!("(Landroid/content/Context;)Z"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?
            .z()
        })
    }) else {
        return false;
    };
    match outcome {
        Ok(value) => value,
        Err(error) => {
            warn!("push: cancelAllMissedCallNotifications failed: {error}");
            false
        }
    }
}

/// Show the ringing incoming-call notification (`CallStyle`,
/// full-screen intent) through
/// `PushNotifications.showIncomingCallNotification`.
#[cfg(target_os = "android")]
#[must_use]
pub fn show_incoming_call_notification(request: &IncomingCallRequest) -> bool {
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class = crate::android::load_app_class_current(env, "org.aether.PushNotifications")?;
            let title = env.new_string(&request.title)?;
            let body = env.new_string(&request.body)?;
            let peer_id = env.new_string(&request.peer_id)?;
            let group_id = env.new_string(&request.group_id)?;
            let answer = env.new_string(&request.labels.answer)?;
            let decline = env.new_string(&request.labels.decline)?;
            env.call_static_method(
                class,
                jni::jni_str!("showIncomingCallNotification"),
                jni::jni_sig!("(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;ZZLjava/lang/String;Ljava/lang/String;)Z"),
                &[
                    jni::objects::JValue::Object(activity.as_ref()),
                    jni::objects::JValue::Object(title.as_ref()),
                    jni::objects::JValue::Object(body.as_ref()),
                    jni::objects::JValue::Object(peer_id.as_ref()),
                    jni::objects::JValue::Object(group_id.as_ref()),
                    jni::objects::JValue::Bool(request.video),
                    jni::objects::JValue::Bool(request.allow_actions),
                    jni::objects::JValue::Object(answer.as_ref()),
                    jni::objects::JValue::Object(decline.as_ref()),
                ],
            )?
            .z()
        })
    }) else {
        return false;
    };
    match outcome {
        Ok(value) => value,
        Err(error) => {
            warn!("push: showIncomingCallNotification failed: {error}");
            false
        }
    }
}

/// Cancel the ringing incoming-call notification (and its
/// full-screen activity) through
/// `PushNotifications.cancelIncomingCallNotification`.
#[cfg(target_os = "android")]
#[must_use]
pub fn cancel_incoming_call_notification() -> bool {
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class =
                crate::android::load_app_class_current(env, "org.aether.PushNotifications")?;
            env.call_static_method(
                class,
                jni::jni_str!("cancelIncomingCallNotification"),
                jni::jni_sig!("(Landroid/content/Context;)Z"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?
            .z()
        })
    }) else {
        return false;
    };
    match outcome {
        Ok(value) => value,
        Err(error) => {
            warn!("push: cancelIncomingCallNotification failed: {error}");
            false
        }
    }
}

/// Call a `PushNotifications` static `(Context, String) -> boolean`
/// method by name (cancel helpers share this shape).
#[cfg(target_os = "android")]
fn call_push_notifications_bool(method: &str, arg: &str) -> bool {
    let method_name = match method {
        "cancelMissedCallNotification" => jni::jni_str!("cancelMissedCallNotification"),
        "cancelContactRequestNotification" => {
            jni::jni_str!("cancelContactRequestNotification")
        }
        _ => return false,
    };
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class =
                crate::android::load_app_class_current(env, "org.aether.PushNotifications")?;
            let arg = env.new_string(arg)?;
            env.call_static_method(
                class,
                method_name,
                jni::jni_sig!("(Landroid/content/Context;Ljava/lang/String;)Z"),
                &[
                    jni::objects::JValue::Object(activity.as_ref()),
                    jni::objects::JValue::Object(arg.as_ref()),
                ],
            )?
            .z()
        })
    }) else {
        return false;
    };
    match outcome {
        Ok(value) => value,
        Err(error) => {
            warn!("push: PushNotifications.{method} failed: {error}");
            false
        }
    }
}

/// Start the incoming-call ringtone through `PushNotifications`.
#[cfg(target_os = "android")]
#[must_use]
pub fn play_ringtone() -> bool {
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class =
                crate::android::load_app_class_current(env, "org.aether.PushNotifications")?;
            env.call_static_method(
                class,
                jni::jni_str!("playRingtone"),
                jni::jni_sig!("(Landroid/content/Context;)Z"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?
            .z()
        })
    }) else {
        return false;
    };
    match outcome {
        Ok(value) => value,
        Err(error) => {
            warn!("push: playRingtone failed: {error}");
            false
        }
    }
}

/// Stop the incoming-call ringtone through `PushNotifications`.
/// The Java method takes no arguments (it stops the static
/// player), so no activity is passed — only the VM is needed.
#[cfg(target_os = "android")]
pub fn stop_ringtone() {
    let Some(outcome) = with_android_vm(|vm, _activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<()> {
            let class =
                crate::android::load_app_class_current(env, "org.aether.PushNotifications")?;
            env.call_static_method(
                class,
                jni::jni_str!("stopRingtone"),
                jni::jni_sig!("()V"),
                &[],
            )?
            .v()
        })
    }) else {
        return;
    };
    if let Err(error) = outcome {
        warn!("push: stopRingtone failed: {error}");
    }
}

/// Register the `PushReceiver` native callbacks on the Java class
/// (same pattern as the screen-capture `onFrame` native in
/// `android.rs`). Once per process; a failure only disables push
/// events, never the app.
#[cfg(target_os = "android")]
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub fn register_push_natives() {
    if PUSH_NATIVES_REGISTERED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    // Latch only on success (slice12 ensure pattern): a
    // failure before the activity/VM exists must retry on
    // the next call, not disable push natives forever.
    let Some(app) = crate::android::android_app() else {
        PUSH_NATIVES_REGISTERED.store(false, std::sync::atomic::Ordering::SeqCst);
        return;
    };
    let Some(vm) = crate::android::java_vm(&app) else {
        PUSH_NATIVES_REGISTERED.store(false, std::sync::atomic::Ordering::SeqCst);
        return;
    };
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        let class = crate::android::load_app_class_current(env, "org.aether.PushReceiver")?;
        // Safety: each function matches the declared signature
        // exactly (see its docs), and each method is registered
        // on the class it belongs to.
        let methods = [
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnNewEndpoint"),
                    jni::jni_str!("(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"),
                    push_new_endpoint_native as *mut std::ffi::c_void,
                )
            },
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnMessage"),
                    jni::jni_str!("(Ljava/lang/String;[BLjava/lang/String;)V"),
                    push_message_native as *mut std::ffi::c_void,
                )
            },
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnRegistrationFailed"),
                    jni::jni_str!("(Ljava/lang/String;Ljava/lang/String;)V"),
                    push_registration_failed_native as *mut std::ffi::c_void,
                )
            },
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnUnregistered"),
                    jni::jni_str!("(Ljava/lang/String;)V"),
                    push_unregistered_native as *mut std::ffi::c_void,
                )
            },
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnTempUnavailable"),
                    jni::jni_str!("(Ljava/lang/String;Ljava/lang/String;)V"),
                    push_temp_unavailable_native as *mut std::ffi::c_void,
                )
            },
        ];
        unsafe {
            env.register_native_methods(class, &methods)?;
        }
        // Notification actions (Reply / Mark as read) and
        // tap-to-open natives, same registration pattern.
        let action_class =
            crate::android::load_app_class_current(env, "org.aether.NotificationActionReceiver")?;
        // Safety: signatures match the Java declarations exactly.
        let action_methods = [
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnNotificationReply"),
                    jni::jni_str!("(Ljava/lang/String;Ljava/lang/String;)V"),
                    notification_reply_native as *mut std::ffi::c_void,
                )
            },
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnNotificationMarkRead"),
                    jni::jni_str!("(Ljava/lang/String;)V"),
                    notification_mark_read_native as *mut std::ffi::c_void,
                )
            },
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnNotificationCallBack"),
                    jni::jni_str!("(Ljava/lang/String;Ljava/lang/String;Z)V"),
                    notification_call_back_native as *mut std::ffi::c_void,
                )
            },
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnNotificationMessage"),
                    jni::jni_str!("(Ljava/lang/String;Ljava/lang/String;)V"),
                    notification_message_native as *mut std::ffi::c_void,
                )
            },
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnNotificationAnswerCall"),
                    jni::jni_str!("(Ljava/lang/String;Ljava/lang/String;)V"),
                    notification_answer_call_native as *mut std::ffi::c_void,
                )
            },
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnNotificationAcceptContact"),
                    jni::jni_str!("(Ljava/lang/String;Ljava/lang/String;)V"),
                    notification_accept_contact_native as *mut std::ffi::c_void,
                )
            },
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnNotificationDeclineContact"),
                    jni::jni_str!("(Ljava/lang/String;Ljava/lang/String;)V"),
                    notification_decline_contact_native as *mut std::ffi::c_void,
                )
            },
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnNotificationDeclineCall"),
                    jni::jni_str!("(Ljava/lang/String;Ljava/lang/String;)V"),
                    notification_decline_call_native as *mut std::ffi::c_void,
                )
            },
        ];
        unsafe {
            env.register_native_methods(action_class, &action_methods)?;
        }
        let open_class =
            crate::android::load_app_class_current(env, "org.aether.NotificationOpenActivity")?;
        // Safety: signature matches the Java declaration exactly.
        let open_methods = [
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnNotificationOpen"),
                    jni::jni_str!("(Ljava/lang/String;)V"),
                    notification_open_native as *mut std::ffi::c_void,
                )
            },
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnNotificationOpenCalls"),
                    jni::jni_str!("()V"),
                    notification_open_calls_native as *mut std::ffi::c_void,
                )
            },
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnNotificationOpenContacts"),
                    jni::jni_str!("(Ljava/lang/String;)V"),
                    notification_open_contacts_native as *mut std::ffi::c_void,
                )
            },
        ];
        unsafe {
            env.register_native_methods(open_class, &open_methods)?;
        }
        // GMS WebPush receiver natives (token / error / message).
        let gms_class = crate::android::load_app_class_current(env, "org.aether.GmsPushReceiver")?;
        // Safety: signatures match the Java declarations exactly.
        let gms_methods = [
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnGmsToken"),
                    jni::jni_str!("(Ljava/lang/String;)V"),
                    gms_token_native as *mut std::ffi::c_void,
                )
            },
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnGmsError"),
                    jni::jni_str!("(Ljava/lang/String;)V"),
                    gms_error_native as *mut std::ffi::c_void,
                )
            },
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnGmsMessage"),
                    jni::jni_str!("([B)V"),
                    gms_message_native as *mut std::ffi::c_void,
                )
            },
        ];
        unsafe {
            env.register_native_methods(gms_class, &gms_methods)?;
        }
        // Firebase stub natives (token / error). Registered
        // unconditionally: the stub class always exists, it
        // just stays inert without config + SDK.
        let fcm_class =
            crate::android::load_app_class_current(env, "org.aether.FirebasePushService")?;
        // Safety: signatures match the Java declarations exactly.
        let fcm_methods = [
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnFcmToken"),
                    jni::jni_str!("(Ljava/lang/String;Ljava/lang/String;)V"),
                    fcm_token_native as *mut std::ffi::c_void,
                )
            },
            unsafe {
                jni::NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeOnFcmError"),
                    jni::jni_str!("(Ljava/lang/String;)V"),
                    fcm_error_native as *mut std::ffi::c_void,
                )
            },
        ];
        unsafe {
            env.register_native_methods(fcm_class, &fcm_methods)?;
        }
        Ok(())
    });
    if let Err(error) = outcome {
        PUSH_NATIVES_REGISTERED.store(false, std::sync::atomic::Ordering::SeqCst);
        warn!("push: registering PushReceiver natives failed: {error}");
    }
}

/// Forward a distributor event to the forwarder thread. Events
/// that arrive before `start_push` (or after a poisoned lock)
/// are dropped: the distributor re-sends `NEW_ENDPOINT` on the
/// next registration, and messages are re-fetched over P2P.
#[cfg(target_os = "android")]
fn forward_push_event(event: PushEvent) {
    if let Ok(guard) = PUSH_EVENT_TX.lock()
        && let Some(tx) = guard.as_ref()
    {
        let _ = tx.send(event);
    }
}

/// Read a nullable Java `String` (a null reference becomes
/// `None`). Used for the optional `id` / `reason` /
/// `useDistributor` extras. The env and value lifetimes are
/// independent: the value outlives the `with_env` call that
/// supplies the env. Uses `JString::try_to_string` (the
/// `Env::get_string` helper is deprecated in jni 0.22).
#[cfg(target_os = "android")]
fn nullable_java_string<'env, 'value>(
    env: &mut jni::Env<'env>,
    value: jni::objects::JString<'value>,
) -> Option<String> {
    if value.as_raw().is_null() {
        return None;
    }
    value.try_to_string(env).ok()
}

/// Read a non-nullable Java `String` (`None` on a null reference
/// or a conversion failure — the event is dropped then).
#[cfg(target_os = "android")]
fn java_string<'env, 'value>(
    env: &mut jni::Env<'env>,
    value: jni::objects::JString<'value>,
) -> Option<String> {
    nullable_java_string(env, value)
}

/// Native callback for `PushReceiver.nativeOnNewEndpoint(String,
/// String, String)`. Forwards the endpoint to the forwarder
/// thread; the handler stores it and asks the node to republish
/// our DHT record with it.
///
/// This is a static native method, so the first two arguments are
/// the unowned `Env` and the class. It must never panic:
/// `with_env` catches panics, and errors are logged instead of
/// thrown, because the caller is the Java broadcast receiver.
#[cfg(target_os = "android")]
extern "system" fn push_new_endpoint_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    token: jni::objects::JString<'_>,
    endpoint: jni::objects::JString<'_>,
    id: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let (Some(token), Some(endpoint)) =
                (java_string(env, token), java_string(env, endpoint))
            else {
                return Ok(());
            };
            let id = nullable_java_string(env, id);
            forward_push_event(PushEvent::NewEndpoint {
                token: token.into(),
                endpoint,
                id,
            });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for `PushReceiver.nativeOnMessage(String,
/// byte[], String)`: one push message (the raw POST body the
/// sender sent to our endpoint). Forwards the bytes; the handler
/// decodes the wake ping and dials the sender over P2P.
#[cfg(target_os = "android")]
extern "system" fn push_message_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    token: jni::objects::JString<'_>,
    bytes: jni::objects::JByteArray<'_>,
    id: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let Some(token) = java_string(env, token) else {
                return Ok(());
            };
            let bytes = env.convert_byte_array(&bytes)?;
            let id = nullable_java_string(env, id);
            forward_push_event(PushEvent::Message {
                token: token.into(),
                bytes,
                id,
            });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for `GmsPushReceiver.nativeOnGmsToken(String)`.
#[cfg(target_os = "android")]
extern "system" fn gms_token_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    token: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let Some(token) = java_string(env, token) else {
                return Ok(());
            };
            forward_push_event(PushEvent::GmsToken {
                token: token.into(),
            });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for `GmsPushReceiver.nativeOnGmsError(String)`.
#[cfg(target_os = "android")]
extern "system" fn gms_error_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    error: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let Some(error) = java_string(env, error) else {
                return Ok(());
            };
            forward_push_event(PushEvent::GmsError { error });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for `GmsPushReceiver.nativeOnGmsMessage(byte[])`:
/// the RFC 8291-encrypted `rawData` body; decryption and the
/// wake gate happen in the handler.
#[cfg(target_os = "android")]
extern "system" fn gms_message_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    bytes: jni::objects::JByteArray<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let bytes = env.convert_byte_array(&bytes)?;
            forward_push_event(PushEvent::GmsMessage { bytes });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for
/// `FirebasePushService.nativeOnFcmToken(String, String)`.
#[cfg(target_os = "android")]
extern "system" fn fcm_token_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    project_id: jni::objects::JString<'_>,
    token: jni::objects::JString<'_>,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let (Some(project_id), Some(token)) =
                (java_string(env, project_id), java_string(env, token))
            else {
                return Ok(());
            };
            forward_push_event(PushEvent::FcmToken { project_id, token });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for
/// `FirebasePushService.nativeOnFcmError(String)`.
#[cfg(target_os = "android")]
extern "system" fn fcm_error_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    error: jni::objects::JString<'_>,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let Some(error) = java_string(env, error) else {
                return Ok(());
            };
            forward_push_event(PushEvent::FcmError { error });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for
/// `PushReceiver.nativeOnRegistrationFailed(String, String)`.
#[cfg(target_os = "android")]
extern "system" fn push_registration_failed_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    token: jni::objects::JString<'_>,
    reason: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let Some(token) = java_string(env, token) else {
                return Ok(());
            };
            let reason = nullable_java_string(env, reason);
            forward_push_event(PushEvent::RegistrationFailed {
                token: token.into(),
                reason,
            });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for `PushReceiver.nativeOnUnregistered(String)`.
#[cfg(target_os = "android")]
extern "system" fn push_unregistered_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    token: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let Some(token) = java_string(env, token) else {
                return Ok(());
            };
            forward_push_event(PushEvent::Unregistered {
                token: token.into(),
            });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for
/// `PushReceiver.nativeOnTempUnavailable(String, String)`.
#[cfg(target_os = "android")]
extern "system" fn push_temp_unavailable_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    token: jni::objects::JString<'_>,
    use_distributor: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let Some(token) = java_string(env, token) else {
                return Ok(());
            };
            let use_distributor = nullable_java_string(env, use_distributor);
            forward_push_event(PushEvent::TempUnavailable {
                token: token.into(),
                use_distributor,
            });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

// ---------------------------------------------------------------------------
// Android: notification actions (Reply / Mark as read / tap-to-open)
// ---------------------------------------------------------------------------

/// Forward a notification action to the action thread.
/// `start_push` installs the channel before registering the
/// natives, so a native-delivered action always has a channel;
/// before that the Java side queues it in the pending-actions
/// file instead (`UnsatisfiedLinkError`), which `start_push`
/// replays through here.
#[cfg(target_os = "android")]
fn forward_notification_action(action: NotificationAction) {
    if let Some(key) = action.call_decision_key() {
        if let Ok(mut guard) = CALL_DECISION_LANE.lock()
            && let Some((tx, gate)) = guard.as_mut()
        {
            if !gate.admit(key.clone()) {
                warn!("push: call decision coalesced/dropped (lane full or duplicate)");
                return;
            }
            if tx.try_send(action).is_err() {
                gate.release(&key);
            }
        }
        return;
    }
    if let Ok(guard) = NOTIFICATION_ACTION_TX.lock()
        && let Some(tx) = guard.as_ref()
    {
        let _ = tx.send(action);
    }
}

/// Repost a conversation notification without actions after
/// a shade Reply / Mark-as-read was refused by the screen
/// lock: the Java receiver already cancelled the original,
/// so without this the refusal would be silent and the
/// unread conversation would vanish from the shade. The
/// body says to unlock first (EN/BN); tapping opens the app
/// onto the PIN pad. Silent update — no second alert sound
/// for a refusal the user just caused.
#[cfg(target_os = "android")]
fn repost_locked_conversation_notice(state: &Arc<AppState>, conversation_id: Uuid) {
    let Some(record) = crate::conversation_record(state, conversation_id) else {
        return;
    };
    state.push.notify_request(NotificationRequest {
        kind: NotificationKind::Message,
        title: record.title.clone(),
        body: crate::tr(state, "Unlock AetherMesh first", "আগে AetherMesh আনলক করুন").to_string(),
        conversation_id: conversation_id.to_string(),
        peer_id: String::new(),
        sender_name: record.title,
        is_group: matches!(record.kind.as_str(), "group" | "channel"),
        unread_count: record.unread_count.max(1),
        allow_reply: false,
        silent_update: true,
        labels: NotificationLabels {
            reply: crate::tr(state, "Reply", "উত্তর দিন").to_string(),
            reply_hint: crate::tr(state, "Reply…", "উত্তর লিখুন…").to_string(),
            mark_read: crate::tr(state, "Mark as read", "পঠিত হিসেবে চিহ্নিত করুন").to_string(),
            summary: crate::tr(state, "New messages", "নতুন বার্তা").to_string(),
            ..Default::default()
        },
    });
}

/// Repost a missed-call notification without actions after
/// a shade Call-back / Message was refused by the screen
/// lock — the missed-call twin of
/// [`repost_locked_conversation_notice`]. The Java receiver
/// no longer cancels the original (Rust cancels it on the
/// success paths), so this replaces it in place with the
/// "unlock first" body; if the caller can no longer be
/// named, the original simply stays. Silent update — no
/// second alert for a refusal the user just caused. The
/// missed record stays unseen: after unlocking, tapping
/// the notice opens the Calls tab, where call-back dials
/// with the recorded media kind.
#[cfg(target_os = "android")]
fn repost_locked_missed_call_notice(
    state: &Arc<AppState>,
    peer_id: &str,
    group_id: &str,
    video: bool,
) {
    let group = group_id.parse::<Uuid>().ok();
    let title = match group.and_then(|id| crate::conversation_record(state, id)) {
        Some(record) if !record.title.trim().is_empty() => record.title,
        _ if !peer_id.is_empty() => crate::display_name_for(state, peer_id),
        _ => return,
    };
    state.push.notify_missed_call(MissedCallRequest {
        title,
        body: crate::tr(state, "Unlock AetherMesh first", "আগে AetherMesh আনলক করুন").to_string(),
        peer_id: peer_id.to_string(),
        group_id: group_id.to_string(),
        video,
        count: crate::calls_app::unseen_missed_for(state, peer_id, group).max(1),
        allow_actions: false,
        silent_update: true,
        labels: MissedCallLabels {
            call_back: crate::tr(state, "Call back", "ফিরতি কল করুন").to_string(),
            message: crate::tr(state, "Message", "বার্তা পাঠান").to_string(),
        },
    });
}

/// Apply one notification action on the action thread. Reply
/// sends through the same path as the composer (persisted
/// Queued at worst) and settles the unread badge; Mark as
/// read and tap-to-open settle badge + shade + UI.
///
/// Screen lock first: while the PIN lock is engaged — or
/// due, backgrounded past the relock timeout — every shade
/// action is refused and dropped. Reply must not send as
/// the user, Mark as read must not emit read receipts, Call
/// back must not dial, and tap-to-open must not clear unread
/// behind the PIN pad. Dropped, never deferred: running an
/// unauthenticated shade action after a later unlock would
/// still act as the user without their review. Reply /
/// Mark-as-read and Call-back / Message refusals repost an
/// action-less "unlock first" notice so the refusal is
/// visible, not silent; a refused tap-to-open (chat or
/// Calls tab) leaves its notification in the shade — the
/// Java side no longer cancels it — while the tap itself
/// brings the app forward onto the PIN pad.
/// Repost a contact-request notification after a shade
/// Accept / Decline was refused by the screen lock: same
/// tag/id, "unlock first" body, but peer id + Accept /
/// Decline labels preserved — stripping them destroyed
/// the only shade Accept surface, and after unlocking
/// there was nothing left to tap. A tap while still
/// locked is refused again by the same gate. Silent
/// update; the request stays pending in the banner/list.
#[cfg(target_os = "android")]
fn repost_locked_contact_notice(state: &Arc<AppState>, peer_id: &str, conversation_id: &str) {
    if peer_id.trim().is_empty() {
        return;
    }
    let name = crate::display_name_for(state, peer_id);
    let mut request = NotificationRequest::plain_with_kind(
        NotificationKind::ContactRequest,
        &name,
        crate::tr(state, "Unlock AetherMesh first", "আগে AetherMesh আনলক করুন"),
        conversation_id,
    );
    request.peer_id = peer_id.to_string();
    request.silent_update = true;
    request.labels.summary = crate::tr(state, "New messages", "নতুন বার্তা").to_string();
    request.labels.accept = crate::tr(state, "Accept", "গ্রহণ করুন").to_string();
    request.labels.decline = crate::tr(state, "Decline", "প্রত্যাখ্যান").to_string();
    state.push.notify_request(request);
}

/// Whether a shade Accept / Decline still names the live
/// pending request it was posted for. The call actions have
/// the same stale-tap guard (`incoming_call_action_matches`);
/// contact actions did not: a notification left in the shade
/// after the request was settled in-app (or a queued dead-
/// process decision replayed after a fresh request from the
/// same peer) would accept / decline whatever request is
/// pending NOW, which the user never saw on that surface.
/// Current means: still actionable — `PendingIncoming`, or
/// crossed `PendingOutgoing` whose room redeem already
/// proved consent (`room_redeemed`, the same gate
/// `accept_contact` / `decline_contact` apply) — and the
/// notification conversation is the entry's conversation
/// (or the crossed peer conversation paired with it).
/// Settled `Blocked` / `Declined` / `Accepted` (and plain
/// `PendingOutgoing` with no redeem) are stale. Pure, tested.
#[cfg(any(target_os = "android", test))]
#[must_use]
fn contact_notification_action_current(
    entry: Option<&aether_messaging::contact::ContactEntry>,
    notification_conversation_id: &str,
    room_redeemed: bool,
) -> bool {
    use aether_messaging::contact::ContactState;
    let Some(entry) = entry else {
        return false;
    };
    let actionable = entry.state == ContactState::PendingIncoming
        || (entry.state == ContactState::PendingOutgoing
            && (entry.crossed_incoming || room_redeemed));
    if !actionable {
        return false;
    }
    let Ok(conversation_id) = Uuid::parse_str(notification_conversation_id) else {
        return false;
    };
    entry.conversation_id == conversation_id || entry.peer_conversation_id == Some(conversation_id)
}

/// Shade Accept / Decline currency across book keys,
/// resolved actionable-style exactly like
/// `accept_contact` / `decline_contact` resolve the key
/// they act on: exact key, then canonical identity, then
/// any alias key of the canonical identity. Checking only
/// the exact notification peer id left the shade button
/// dead (stale-ignore + cancel) whenever the live entry
/// sat under the canonical or a device-alias key, or was
/// a crossed redeem `PendingOutgoing`. A settled canonical
/// entry (`Blocked` / `Declined` / `Accepted`) is stale
/// and never falls back to an alias, mirroring the
/// resolver: a block/decline decision must not be bypassed
/// by a stale device-keyed entry. Pure, tested.
#[cfg(any(target_os = "android", test))]
#[must_use]
fn contact_notification_action_current_resolved<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a aether_messaging::contact::ContactEntry)>,
    raw_peer_id: &str,
    canonical_peer_id: &str,
    canonical_of: impl Fn(&str) -> String,
    room_redeemed: impl Fn(&str) -> bool,
    notification_conversation_id: &str,
) -> bool {
    if raw_peer_id.trim().is_empty() {
        return false;
    }
    use aether_messaging::contact::ContactState;
    let entries: Vec<(&str, &aether_messaging::contact::ContactEntry)> =
        entries.into_iter().collect();
    let entry_of = |key: &str| {
        entries
            .iter()
            .find(|(candidate, _)| *candidate == key)
            .map(|(_, entry)| *entry)
    };
    if matches!(
        entry_of(canonical_peer_id).map(|entry| entry.state),
        Some(ContactState::Blocked | ContactState::Declined | ContactState::Accepted)
    ) {
        return false;
    }
    let current = |key: &str| {
        contact_notification_action_current(
            entry_of(key),
            notification_conversation_id,
            room_redeemed(key),
        )
    };
    if current(raw_peer_id) {
        return true;
    }
    if canonical_peer_id != raw_peer_id && current(canonical_peer_id) {
        return true;
    }
    entries.iter().any(|(key, entry)| {
        *key != raw_peer_id
            && *key != canonical_peer_id
            && canonical_of(key) == canonical_peer_id
            && contact_notification_action_current(
                Some(entry),
                notification_conversation_id,
                room_redeemed(key),
            )
    })
}

/// Live shade-action currency for `peer_id`: snapshot the
/// book under one lock, then resolve exact / canonical /
/// alias (see `contact_notification_action_current_resolved`)
/// so the tap reaches the `accept_contact` /
/// `decline_contact` resolver instead of stale-ignoring.
#[cfg(target_os = "android")]
fn contact_notification_action_current_for(
    state: &Arc<AppState>,
    peer_id: &str,
    conversation_id: &str,
) -> bool {
    let canonical = state.session.canonical_identity(peer_id);
    let snapshot: Vec<(String, aether_messaging::contact::ContactEntry)> =
        state.contact_book.lock().map_or_else(
            |_| Vec::new(),
            |book| {
                book.keys()
                    .into_iter()
                    .filter_map(|key| book.get(&key).map(|entry| (key, entry.clone())))
                    .collect()
            },
        );
    contact_notification_action_current_resolved(
        snapshot.iter().map(|(key, entry)| (key.as_str(), entry)),
        peer_id,
        &canonical,
        |key| state.session.canonical_identity(key),
        |key| crate::ephemeral_room_app::room_redeemed_by(state, key),
        conversation_id,
    )
}

/// Still-actionable pending entry for a peer (exact /
/// canonical / alias), for reposting a notification whose
/// conversation id was orphaned by agreed-id adoption:
/// the stale guard must not just cancel the only Accept
/// surface while the request is still pending.
#[cfg(target_os = "android")]
fn actionable_pending_entry(
    state: &Arc<AppState>,
    peer_id: &str,
) -> Option<(String, aether_messaging::contact::ContactEntry)> {
    use aether_messaging::contact::ContactState;
    let canonical = state.session.canonical_identity(peer_id);
    let snapshot: Vec<(String, aether_messaging::contact::ContactEntry)> =
        state.contact_book.lock().map_or_else(
            |_| Vec::new(),
            |book| {
                book.keys()
                    .into_iter()
                    .filter_map(|key| book.get(&key).map(|entry| (key, entry.clone())))
                    .collect()
            },
        );
    snapshot.into_iter().find(|(key, entry)| {
        (key == peer_id || key == &canonical || state.session.canonical_identity(key) == canonical)
            && (entry.state == ContactState::PendingIncoming
                || (entry.state == ContactState::PendingOutgoing
                    && (entry.crossed_incoming
                        || crate::ephemeral_room_app::room_redeemed_by(state, key))))
    })
}

/// Stale shade tap: if the request is still actionable
/// under a different (adopted) conversation id, repost
/// the notification for the live entry instead of only
/// cancelling; truly settled requests just cancel.
#[cfg(target_os = "android")]
fn settle_stale_contact_tap(state: &Arc<AppState>, peer_id: &str, conversation_id: &str) {
    if let Some((key, entry)) = actionable_pending_entry(state, peer_id) {
        crate::contact_presence::notify_contact_request(state, &key, entry.conversation_id);
    }
    state
        .push
        .cancel_contact_request_notification(conversation_id);
    crate::refresh_contacts_from_notification(state);
}

/// Panic guard for one shade action: a panicking handler
/// must not kill the sole notification-action thread, or
/// every later shade tap is silently swallowed for the
/// life of the process. The panicked action is dropped,
/// never retried (reply/accept/dial are not idempotent).
#[cfg(any(target_os = "android", test))]
fn run_notification_action_guarded(run: impl FnOnce()) {
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).is_err() {
        warn!("push: notification action panicked; action dropped, dispatcher kept alive");
    }
}

#[cfg(target_os = "android")]
fn handle_notification_action(state: &Arc<AppState>, action: NotificationAction) {
    run_notification_action_guarded(|| handle_notification_action_inner(state, action));
}

#[cfg(target_os = "android")]
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn handle_notification_action_inner(state: &Arc<AppState>, action: NotificationAction) {
    if crate::app_lock_app::notification_action_blocked(state) {
        match &action {
            NotificationAction::Reply {
                conversation_id, ..
            }
            | NotificationAction::MarkRead { conversation_id } => {
                if let Ok(conversation_id) = Uuid::parse_str(conversation_id) {
                    repost_locked_conversation_notice(state, conversation_id);
                }
            }
            NotificationAction::CallBack {
                peer_id,
                group_id,
                video,
            } => {
                repost_locked_missed_call_notice(state, peer_id, group_id, *video);
            }
            NotificationAction::Message { peer_id, group_id } => {
                // No media kind rides this action; the repost
                // body is the unlock notice either way, and
                // call-back after unlock uses the recorded
                // kind from the Calls tab.
                repost_locked_missed_call_notice(state, peer_id, group_id, false);
            }
            // Tap-to-open: the app is already coming forward
            // onto the PIN pad and the notification stays in
            // the shade (Java no longer cancels it), so there
            // is nothing to repost.
            NotificationAction::Open { .. }
            | NotificationAction::OpenCalls
            | NotificationAction::OpenContacts { .. } => {}
            // Accept / Decline behind the PIN pad: refused
            // like every shade action. Java did not cancel
            // the notification, so replace it in place with
            // the action-less "unlock first" form; after
            // unlocking, the banner/list still holds the
            // request.
            NotificationAction::AcceptContact {
                peer_id,
                conversation_id,
            }
            | NotificationAction::DeclineContact {
                peer_id,
                conversation_id,
            } => {
                repost_locked_contact_notice(state, peer_id, conversation_id);
            }
            // Answer / Decline behind the PIN pad: refused
            // like every shade action (the call keeps
            // ringing; unlock and answer in-app). The Java
            // receiver already cancelled the notification
            // with the tap, so repost the action-less
            // "unlock first" form instead of leaving the
            // ringing call with no surface at all.
            NotificationAction::AnswerCall { .. } | NotificationAction::DeclineCall { .. } => {
                repost_incoming_call_notification(state);
            }
        }
        info!("push: notification action refused while screen lock is on");
        return;
    }
    match action {
        NotificationAction::Reply {
            conversation_id,
            text,
        } => {
            let text = text.trim().to_string();
            let Ok(conversation_id) = Uuid::parse_str(&conversation_id) else {
                warn!("push: notification reply for invalid conversation id");
                return;
            };
            if text.is_empty() {
                return;
            }
            match crate::send_text_to_conversation(state, conversation_id, &text) {
                Ok(()) => {
                    info!("push: notification reply sent to {conversation_id}");
                    crate::mark_conversation_read(state, conversation_id);
                }
                Err(e) => warn!("push: notification reply failed: {e}"),
            }
        }
        NotificationAction::MarkRead { conversation_id } => {
            if let Ok(conversation_id) = Uuid::parse_str(&conversation_id) {
                crate::mark_conversation_read(state, conversation_id);
            }
        }
        NotificationAction::Open { conversation_id } => {
            if let Ok(conversation_id) = Uuid::parse_str(&conversation_id) {
                crate::open_conversation_from_notification(state, conversation_id);
            }
        }
        NotificationAction::CallBack {
            peer_id,
            group_id,
            video,
        } => {
            crate::call_back_from_notification(state, &peer_id, &group_id, video);
        }
        NotificationAction::Message { peer_id, group_id } => {
            crate::message_from_missed_call(state, &peer_id, &group_id);
        }
        NotificationAction::OpenCalls => {
            crate::open_calls_from_notification(state);
        }
        NotificationAction::OpenContacts { conversation_id } => {
            crate::open_contacts_from_notification(state, &conversation_id);
        }
        NotificationAction::AcceptContact {
            peer_id,
            conversation_id,
        } => {
            // Stale-tap guard (see
            // `contact_notification_action_current`): settle
            // only the exact pending request this notification
            // was posted for, never a later one from the peer.
            let current =
                contact_notification_action_current_for(state, &peer_id, &conversation_id);
            if !current {
                warn!("push: stale shade accept tap for {peer_id} ignored");
                settle_stale_contact_tap(state, &peer_id, &conversation_id);
                return;
            }
            // Cancel the shade entry BEFORE the accept
            // transition (freeze audit 6): the notification
            // lingering through store writes read as a frozen
            // shade. The request stays actionable in-app if
            // accept errors. Shade split: only the book
            // transition + persist run on this serial action
            // thread (tap order preserved); deposit copies,
            // frame send/watcher and presence/push fan-out
            // run on the accept tail thread, which repaints
            // again (coalesced) when it lands — later shade
            // actions no longer queue behind the tail.
            match crate::contact_presence::accept_contact_shade(state, &peer_id) {
                Ok(()) => {
                    state
                        .push
                        .cancel_contact_request_notification(&conversation_id);
                    info!("push: contact request from {peer_id} accepted from shade");
                }
                Err(e) => warn!("push: shade accept for {peer_id} failed: {e}"),
            }
            crate::refresh_contacts_from_notification(state);
        }
        NotificationAction::DeclineContact {
            peer_id,
            conversation_id,
        } => {
            // Stale-tap guard (see
            // `contact_notification_action_current`): settle
            // only the exact pending request this notification
            // was posted for, never a later one from the peer.
            let current =
                contact_notification_action_current_for(state, &peer_id, &conversation_id);
            if !current {
                warn!("push: stale shade decline tap for {peer_id} ignored");
                settle_stale_contact_tap(state, &peer_id, &conversation_id);
                return;
            }
            // Same shade split as Accept above: cancel
            // before the transition, repaint right after it;
            // own-device sync + trust-cache tail runs on its
            // own thread and repaints again when done.
            match crate::contact_presence::decline_contact_shade(state, &peer_id) {
                Ok(()) => {
                    state
                        .push
                        .cancel_contact_request_notification(&conversation_id);
                    info!("push: contact request from {peer_id} declined from shade");
                }
                Err(e) => warn!("push: shade decline for {peer_id} failed: {e}"),
            }
            crate::refresh_contacts_from_notification(state);
        }
        NotificationAction::AnswerCall { peer_id, group_id } => {
            // Stale-tap guard: only answer the exact call
            // this notification was posted for. If it already
            // settled and a different call is ringing, the
            // tap answers nothing.
            if let Some(episode) = ringing_call(state)
                && incoming_call_action_matches(
                    &episode.peer_id,
                    &episode.group_id,
                    &peer_id,
                    &group_id,
                )
            {
                match crate::accept_pending_call(state) {
                    Ok(true) => info!("push: answered incoming call from {peer_id}"),
                    Ok(false) => {
                        warn!("push: answer tap for {peer_id} found no ringing call")
                    }
                    Err(e) => warn!("push: answering incoming call failed: {e}"),
                }
            } else {
                warn!("push: stale answer tap for {peer_id} ignored");
            }
            sync_incoming_call_notification(state);
        }
        NotificationAction::DeclineCall { peer_id, group_id } => {
            if let Some(episode) = ringing_call(state)
                && incoming_call_action_matches(
                    &episode.peer_id,
                    &episode.group_id,
                    &peer_id,
                    &group_id,
                )
            {
                if crate::decline_pending_call(state) {
                    info!("push: declined incoming call from {peer_id}");
                }
            } else {
                warn!("push: stale decline tap for {peer_id} ignored");
            }
            sync_incoming_call_notification(state);
        }
    }
}

/// Queued notification actions from while the process was dead:
/// `(kind, conversation_id, text)` triples, consumed (deleted)
/// by the Java helper. Empty on any failure.
#[cfg(target_os = "android")]
fn peek_pending_notification_actions() -> Vec<(String, String, String, String)> {
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<Vec<String>> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class =
                crate::android::load_app_class_current(env, "org.aether.PushNotifications")?;
            let result = env
                .call_static_method(
                    class,
                    jni::jni_str!("peekPendingActions"),
                    jni::jni_sig!("(Landroid/content/Context;)[Ljava/lang/String;"),
                    &[jni::objects::JValue::Object(activity.as_ref())],
                )?
                .l()?;
            let array: jni::objects::JObjectArray<'_, jni::objects::JString<'_>> =
                env.cast_local::<jni::objects::JObjectArray<'_, jni::objects::JString<'_>>>(
                    result,
                )?;
            let len = array.len(env)?;
            let mut lines = Vec::with_capacity(len);
            for index in 0..len {
                let element = array.get_element(env, index)?;
                if !element.is_null() {
                    lines.push(element.try_to_string(env)?);
                }
            }
            Ok(lines)
        })
    }) else {
        return Vec::new();
    };
    match outcome {
        Ok(lines) => lines
            .into_iter()
            .filter_map(|line| {
                let mut parts = line.splitn(4, '\t');
                Some((
                    parts.next()?.to_string(),
                    parts.next()?.to_string(),
                    parts.next()?.to_string(),
                    parts.next().unwrap_or_default().to_string(),
                ))
            })
            .collect(),
        Err(error) => {
            warn!("push: consuming pending notification actions failed: {error}");
            Vec::new()
        }
    }
}

/// Ack one peeked pending action by id (Java removes only
/// its line). Legacy lines without id ack as no-op and age
/// out via the Java max-age filter.
#[cfg(target_os = "android")]
fn ack_pending_notification_action(action_id: &str) {
    if action_id.is_empty() {
        return;
    }
    let _ = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<()> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class =
                crate::android::load_app_class_current(env, "org.aether.PushNotifications")?;
            let id = env.new_string(action_id)?;
            env.call_static_method(
                class,
                jni::jni_str!("ackPendingAction"),
                jni::jni_sig!("(Landroid/content/Context;Ljava/lang/String;)Z"),
                &[
                    jni::objects::JValue::Object(activity.as_ref()),
                    jni::objects::JValue::Object(id.as_ref()),
                ],
            )?;
            Ok(())
        })
    });
}

/// The conversation id a cold-start notification tap carried in
/// the launch intent, consumed so a resume does not re-open it.
#[cfg(target_os = "android")]
fn consume_launch_conversation_id() -> Option<String> {
    let outcome = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<Option<String>> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class =
                crate::android::load_app_class_current(env, "org.aether.PushNotifications")?;
            let result = env
                .call_static_method(
                    class,
                    jni::jni_str!("consumeLaunchConversationId"),
                    jni::jni_sig!("(Landroid/app/Activity;)Ljava/lang/String;"),
                    &[jni::objects::JValue::Object(activity.as_ref())],
                )?
                .l()?;
            if result.is_null() {
                return Ok(None);
            }
            let text: jni::objects::JString<'_> =
                env.cast_local::<jni::objects::JString<'_>>(result)?;
            Ok(Some(text.try_to_string(env)?))
        })
    })?;
    match outcome {
        Ok(conversation_id) => conversation_id.filter(|id| !id.is_empty()),
        Err(error) => {
            warn!("push: consuming launch conversation id failed: {error}");
            None
        }
    }
}

/// Native callback for
/// `NotificationActionReceiver.nativeOnNotificationReply`.
#[cfg(target_os = "android")]
extern "system" fn notification_reply_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    conversation_id: jni::objects::JString<'_>,
    text: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let (Some(conversation_id), Some(text)) =
                (java_string(env, conversation_id), java_string(env, text))
            else {
                return Ok(());
            };
            forward_notification_action(NotificationAction::Reply {
                conversation_id,
                text,
            });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for
/// `NotificationActionReceiver.nativeOnNotificationMarkRead`.
#[cfg(target_os = "android")]
extern "system" fn notification_mark_read_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    conversation_id: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let Some(conversation_id) = java_string(env, conversation_id) else {
                return Ok(());
            };
            forward_notification_action(NotificationAction::MarkRead { conversation_id });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for
/// `NotificationOpenActivity.nativeOnNotificationOpen`.
#[cfg(target_os = "android")]
extern "system" fn notification_open_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    conversation_id: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let Some(conversation_id) = java_string(env, conversation_id) else {
                return Ok(());
            };
            forward_notification_action(NotificationAction::Open { conversation_id });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Whether a cold-start missed-call tap asked for the Calls
/// tab, consuming the launch extra.
#[cfg(target_os = "android")]
fn consume_launch_open_calls() -> bool {
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class =
                crate::android::load_app_class_current(env, "org.aether.PushNotifications")?;
            env.call_static_method(
                class,
                jni::jni_str!("consumeLaunchOpenCalls"),
                jni::jni_sig!("(Landroid/app/Activity;)Z"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?
            .z()
        })
    }) else {
        return false;
    };
    match outcome {
        Ok(open) => open,
        Err(error) => {
            warn!("push: consuming launch open-calls failed: {error}");
            false
        }
    }
}

/// Whether a cold-start contact-request tap asked for
/// Contacts, consuming the launch extra.
#[cfg(target_os = "android")]
fn consume_launch_open_contacts() -> bool {
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class =
                crate::android::load_app_class_current(env, "org.aether.PushNotifications")?;
            env.call_static_method(
                class,
                jni::jni_str!("consumeLaunchOpenContacts"),
                jni::jni_sig!("(Landroid/app/Activity;)Z"),
                &[jni::objects::JValue::Object(activity.as_ref())],
            )?
            .z()
        })
    }) else {
        return false;
    };
    match outcome {
        Ok(open) => open,
        Err(error) => {
            warn!("push: consuming launch open-contacts failed: {error}");
            false
        }
    }
}

/// Native callback for
/// `NotificationActionReceiver.nativeOnNotificationCallBack`.
#[cfg(target_os = "android")]
extern "system" fn notification_call_back_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    peer_id: jni::objects::JString<'_>,
    group_id: jni::objects::JString<'_>,
    video: jni::sys::jboolean,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let (Some(peer_id), Some(group_id)) =
                (java_string(env, peer_id), java_string(env, group_id))
            else {
                return Ok(());
            };
            forward_notification_action(NotificationAction::CallBack {
                peer_id,
                group_id,
                video,
            });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for
/// `NotificationActionReceiver.nativeOnNotificationMessage`.
#[cfg(target_os = "android")]
extern "system" fn notification_message_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    peer_id: jni::objects::JString<'_>,
    group_id: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let (Some(peer_id), Some(group_id)) =
                (java_string(env, peer_id), java_string(env, group_id))
            else {
                return Ok(());
            };
            forward_notification_action(NotificationAction::Message { peer_id, group_id });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for
/// `NotificationActionReceiver.nativeOnNotificationAnswerCall`.
#[cfg(target_os = "android")]
extern "system" fn notification_answer_call_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    peer_id: jni::objects::JString<'_>,
    group_id: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let (Some(peer_id), Some(group_id)) =
                (java_string(env, peer_id), java_string(env, group_id))
            else {
                return Ok(());
            };
            forward_notification_action(NotificationAction::AnswerCall { peer_id, group_id });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for
/// `NotificationActionReceiver.nativeOnNotificationDeclineCall`.
#[cfg(target_os = "android")]
extern "system" fn notification_decline_call_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    peer_id: jni::objects::JString<'_>,
    group_id: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let (Some(peer_id), Some(group_id)) =
                (java_string(env, peer_id), java_string(env, group_id))
            else {
                return Ok(());
            };
            forward_notification_action(NotificationAction::DeclineCall { peer_id, group_id });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for
/// `NotificationActionReceiver.nativeOnNotificationAcceptContact`.
#[cfg(target_os = "android")]
extern "system" fn notification_accept_contact_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    peer_id: jni::objects::JString<'_>,
    conversation_id: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let (Some(peer_id), Some(conversation_id)) =
                (java_string(env, peer_id), java_string(env, conversation_id))
            else {
                return Ok(());
            };
            forward_notification_action(NotificationAction::AcceptContact {
                peer_id,
                conversation_id,
            });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for
/// `NotificationActionReceiver.nativeOnNotificationDeclineContact`.
#[cfg(target_os = "android")]
extern "system" fn notification_decline_contact_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    peer_id: jni::objects::JString<'_>,
    conversation_id: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let (Some(peer_id), Some(conversation_id)) =
                (java_string(env, peer_id), java_string(env, conversation_id))
            else {
                return Ok(());
            };
            forward_notification_action(NotificationAction::DeclineContact {
                peer_id,
                conversation_id,
            });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for
/// `NotificationOpenActivity.nativeOnNotificationOpenCalls`.
#[cfg(target_os = "android")]
extern "system" fn notification_open_calls_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|_env| -> jni::errors::Result<()> {
            forward_notification_action(NotificationAction::OpenCalls);
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

/// Native callback for
/// `NotificationOpenActivity.nativeOnNotificationOpenContacts`.
#[cfg(target_os = "android")]
extern "system" fn notification_open_contacts_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    conversation_id: jni::objects::JString<'_>,
) {
    // Outer panic guard: `with_env` already catches panics
    // inside its closure, but a panic in `resolve` (logging
    // the error/panic) would still unwind across the JNI
    // boundary into the JVM and abort the process. Catch
    // everything; the event is dropped, Java sees a normal
    // return.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<()> {
            let conversation_id = java_string(env, conversation_id).unwrap_or_default();
            forward_notification_action(NotificationAction::OpenContacts { conversation_id });
            Ok(())
        })
        .resolve::<jni::errors::LogErrorAndDefault>();
    }));
}

// ---------------------------------------------------------------------------
// slice10: endpoint rotation re-exchange, volunteer key-watch,
// wake-kind metadata mode. Pure cores live in
// `aether_push::{rotation, watch, unifiedpush}`; this is the
// app wiring: sealed custom frames to accepted contacts, the
// watcher DHT slot probe, and the Settings toggles. Push
// tokens/endpoints are never logged (describe() only).
// ---------------------------------------------------------------------------

/// slice10: sealed frame kind for a key-watch lease.
pub const KEY_WATCH_LEASE_KIND: &str = "key_watch_lease";
/// slice10: sealed frame kind for a key-watch revocation.
pub const KEY_WATCH_REVOKE_KIND: &str = "key_watch_revoke";
const APP_STATE_EXCHANGE_BOOK: &str = "push_exchange_book_v1";
const APP_STATE_KEY_WATCH_LEASES: &str = "key_watch_leases_v1";
/// slice10 completion: persisted revocation memory, so a
/// replayed pre-revoke lease stays refused after a restart.
const APP_STATE_KEY_WATCH_REVOKED: &str = "key_watch_revoked_v1";

fn slice10_settings(state: &AppState) -> (bool, bool, bool, bool) {
    state
        .extra_settings
        .lock()
        .map_or((false, false, false, true), |guard| {
            (
                guard.key_watch_owner,
                guard.key_watch_volunteer,
                guard.wake_kind_opaque,
                guard.endpoint_exchange_share,
            )
        })
}

/// slice10: apply the wake-kind mode setting to the manager.
pub fn apply_wake_kind_mode(state: &AppState) {
    let (_, _, opaque, _) = slice10_settings(state);
    state.push.set_wake_kind_mode(if opaque {
        aether_push::WakeKindMode::Opaque
    } else {
        aether_push::WakeKindMode::Distinct
    });
}

fn accepted_peer_ids(state: &AppState) -> Vec<String> {
    let mut peers: Vec<String> = state
        .contact_book
        .lock()
        .map_or_default(|book| book.accepted_peers());
    if let Ok(contacts) = state.store.list_contacts() {
        for contact in contacts {
            if !contact.blocked
                && crate::peer_is_accepted_contact(state, &contact.peer_id)
                && !peers.contains(&contact.peer_id)
            {
                peers.push(contact.peer_id.clone());
            }
        }
    }
    peers.retain(|peer_id| peer_id != &state.local_peer_id);
    peers
}

/// slice10: queue one sealed custom frame to a peer
/// (id-only address fallback, same as contact/presence).
fn send_sealed_frame(
    state: &AppState,
    peer_id: &str,
    frame: aether_messaging::envelope::CustomFrame,
) -> bool {
    let addr = match state.peer_addr(peer_id) {
        Some(addr) => addr,
        None => match peer_id.parse::<iroh::EndpointId>() {
            Ok(id) => iroh::EndpointAddr::new(id),
            Err(_) => return false,
        },
    };
    let conversation_id = state
        .contact_book
        .lock()
        .ok()
        .and_then(|book| book.get(peer_id).map(|entry| entry.conversation_id))
        .unwrap_or_else(Uuid::now_v7);
    state
        .node_tx
        .try_send(NodeRequest::SendCustom {
            addr,
            conversation_id,
            frame,
        })
        .is_ok()
}

struct AppExchangeTransport<'a> {
    state: &'a AppState,
}

impl aether_push::ExchangeTransport for AppExchangeTransport<'_> {
    fn send_exchange(&mut self, peer_id: &str, exchange: &aether_push::EndpointExchange) -> bool {
        let Ok(payload_json) = exchange.to_payload_json() else {
            return false;
        };
        send_sealed_frame(
            self.state,
            peer_id,
            aether_messaging::envelope::CustomFrame {
                kind: aether_push::ENDPOINT_EXCHANGE_KIND.to_string(),
                payload_json,
            },
        )
    }

    fn send_wake(&mut self, _endpoint: &PushEndpoint, _kind: aether_push::WakeKind) -> bool {
        // Wakes go through PushManager::wake_endpoint (async,
        // throttled); the sync transport seam is only for the
        // exchange half in production.
        false
    }
}

/// slice10: exchange our current endpoint (GMS first — it is
/// the one with no public carrier — else UnifiedPush) with
/// the given peers at the current generation.
pub fn exchange_endpoint_to_peers(state: &AppState, peers: &[String]) {
    // R3 P1: endpoint exchange (GMS wake keys to accepted
    // contacts) is disclosed in Settings and can be turned
    // off; off means contacts keep whatever endpoint they
    // already hold and rotation no longer heals them.
    let endpoint = our_gms_push_endpoint(state).or_else(|| our_push_endpoint(state));
    if !should_exchange_endpoint(slice10_settings(state).3, endpoint.is_some()) {
        // No endpoint yet (auto-registration still in flight)
        // must not exchange the "cleared" form: contacts would
        // drop the endpoint they hold for us. The genuine
        // clear is exchanged explicitly on notifications-off.
        return;
    }
    let mut transport = AppExchangeTransport { state };
    let report = aether_push::drive_rotation(
        &mut transport,
        peers,
        state.push.endpoint_generation(),
        endpoint.as_ref(),
        crate::now_millis(),
    );
    if report.exchanged > 0 || report.failed > 0 {
        info!(
            "push: endpoint exchange queued to {} peer(s), {} failed (periodic round heals)",
            report.exchanged, report.failed
        );
    }
}

/// slice10: one peer just became accepted: exchange endpoint
/// and (when opted in) key-watch lease with them at once.
pub fn on_contact_accepted(state: &AppState, peer_id: &str) {
    exchange_endpoint_to_peers(state, &[peer_id.to_string()]);
    let (owner_opt_in, _, _, _) = slice10_settings(state);
    if owner_opt_in {
        send_key_watch_lease(state, &[peer_id.to_string()]);
    }
}

/// slice10: an endpoint rotated (GMS token / UnifiedPush
/// re-issue / cleared): bump the generation and re-exchange
/// with every accepted contact, so nobody keeps pinging the
/// dead token. No-op when nothing actually changed.
/// Callers are the Android-gated push event handlers
/// (`handle_push_event` / `handle_distributor_event`), the
/// embedded-registration path, and the notifications-off
/// clear in `apply_notifications_setting` (every platform,
/// so a stored endpoint is withdrawn even off Android).
pub fn on_endpoint_rotated(
    state: &Arc<AppState>,
    old: Option<&PushEndpoint>,
    new: Option<&PushEndpoint>,
) {
    if !aether_push::is_rotation(old, new) {
        return;
    }
    match state.push.bump_endpoint_generation() {
        Ok(generation) => info!("push: endpoint rotated; generation {generation}"),
        Err(e) => warn!("push: could not persist endpoint generation: {e}"),
    }
    let peers = accepted_peer_ids(state);
    if new.is_none() {
        // Genuine clear (notifications off): exchange the
        // cleared form explicitly. `exchange_endpoint_to_peers`
        // refuses a missing endpoint (that guard stops a
        // still-registering startup from telling contacts to
        // drop a live endpoint) and re-reads current state,
        // which still holds the old endpoint at this point —
        // either would leave contacts pinging the dead token.
        // The clear also bypasses the exchange-share setting:
        // a contact who received the endpoint while sharing
        // was on must still learn it is gone. No lease
        // refresh: the caller revokes leases, and re-sending
        // one here would resurrect what it just revoked.
        let mut transport = AppExchangeTransport { state };
        let report = aether_push::drive_rotation(
            &mut transport,
            &peers,
            state.push.endpoint_generation(),
            None,
            crate::now_millis(),
        );
        if report.exchanged > 0 || report.failed > 0 {
            info!(
                "push: cleared endpoint exchange queued to {} peer(s), {} failed",
                report.exchanged, report.failed
            );
        }
        return;
    }
    exchange_endpoint_to_peers(state, &peers);
    // A lease naming the old endpoint is stale: refresh it
    // in the same round when the owner opted in.
    let (owner_opt_in, _, _, _) = slice10_settings(state);
    if owner_opt_in {
        send_key_watch_lease(state, &peers);
    }
}

fn clear_peer_push_endpoint(state: &Arc<AppState>, peer_id: &str) {
    state.push.remove_peer_endpoint(peer_id);
    if let Ok(Some(mut contact)) = state.store.get_contact(peer_id) {
        contact.push_endpoint = None;
        if let Err(e) = state.store.put_contact(&contact) {
            warn!("push: could not clear {peer_id}'s push endpoint: {e}");
        }
    }
}

/// slice10: sign + send a fresh key-watch lease to peers.
/// The lease endpoint is our published UnifiedPush/embedded
/// endpoint when present (wake-only capability), else GMS.
pub fn send_key_watch_lease(state: &AppState, peers: &[String]) {
    use rand::TryRng as _;
    let Some(endpoint) = our_push_endpoint(state).or_else(|| our_gms_push_endpoint(state)) else {
        return;
    };
    let Ok(identity) = state.identity.identity() else {
        return;
    };
    let mut nonce = [0u8; 16];
    if rand::rngs::SysRng.try_fill_bytes(&mut nonce).is_err() {
        return;
    }
    let lease = match aether_push::KeyWatchLease::sign(
        &identity,
        &state.local_peer_id,
        &endpoint,
        crate::now_millis(),
        nonce,
    ) {
        Ok(lease) => lease,
        Err(e) => {
            warn!("push: could not sign key-watch lease: {e}");
            return;
        }
    };
    let Ok(payload_json) = serde_json::to_string(&lease) else {
        return;
    };
    let mut sent = 0usize;
    for peer_id in peers {
        if send_sealed_frame(
            state,
            peer_id,
            aether_messaging::envelope::CustomFrame {
                kind: KEY_WATCH_LEASE_KIND.to_string(),
                payload_json: payload_json.clone(),
            },
        ) {
            sent += 1;
        }
    }
    if sent > 0 {
        info!("push: key-watch lease sent to {sent} accepted contact(s)");
    }
}

/// slice10: owner opt-out / notifications off: signed
/// revocation to every accepted contact. Best-effort
/// delivery; lease expiry bounds a lost revocation.
pub fn send_key_watch_revoke(state: &AppState) {
    let Ok(identity) = state.identity.identity() else {
        return;
    };
    let revoke = aether_push::KeyWatchRevoke::sign(&identity, crate::now_millis());
    let Ok(payload_json) = serde_json::to_string(&revoke) else {
        return;
    };
    for peer_id in accepted_peer_ids(state) {
        send_sealed_frame(
            state,
            &peer_id,
            aether_messaging::envelope::CustomFrame {
                kind: KEY_WATCH_REVOKE_KIND.to_string(),
                payload_json: payload_json.clone(),
            },
        );
    }
    info!("push: key-watch revocation sent to accepted contacts");
}

fn key_watcher() -> &'static std::sync::Mutex<aether_push::KeyWatcher> {
    static WATCHER: std::sync::OnceLock<std::sync::Mutex<aether_push::KeyWatcher>> =
        std::sync::OnceLock::new();
    WATCHER.get_or_init(|| std::sync::Mutex::new(aether_push::KeyWatcher::new()))
}

fn persist_watcher_leases(state: &AppState) {
    let (leases, revoked) = key_watcher().lock().map_or_else(
        |_| (Vec::new(), Vec::new()),
        |mut watcher| {
            (
                watcher.poll_plan(crate::now_millis()),
                watcher.revoked_snapshot(),
            )
        },
    );
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_KEY_WATCH_LEASES, &leases)
    {
        warn!("push: could not persist key-watch leases: {e}");
    }
    // slice10 completion: revocation memory persists with
    // the leases (same encrypted store), or a restart
    // forgot the revocation and a replayed pre-revoke
    // lease was accepted again.
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_KEY_WATCH_REVOKED, &revoked)
    {
        warn!("push: could not persist key-watch revocations: {e}");
    }
}

fn load_watcher_leases(state: &AppState) {
    // slice10 completion: restore revocation memory first,
    // even when volunteering is currently off — re-opting
    // in later must not resurrect a revoked lease replay.
    let revoked: Vec<(String, u64)> = state
        .store
        .get_app_state(APP_STATE_KEY_WATCH_REVOKED)
        .ok()
        .flatten()
        .unwrap_or_default();
    if !revoked.is_empty()
        && let Ok(mut watcher) = key_watcher().lock()
    {
        watcher.restore_revoked(revoked);
    }
    let (_, volunteer, _, _) = slice10_settings(state);
    if !volunteer {
        return;
    }
    let leases: Vec<aether_push::KeyWatchLease> = state
        .store
        .get_app_state(APP_STATE_KEY_WATCH_LEASES)
        .ok()
        .flatten()
        .unwrap_or_default();
    let now = crate::now_millis();
    // R3: persisted leases are re-verified on load against
    // the owner's known public identity and accepted-contact
    // status — the encrypted store is not a trust shortcut
    // (a restored/tampered backup must not resurrect leases).
    let identities = state
        .peer_identities
        .lock()
        .map_or_default(|guard| guard.clone());
    if let Ok(mut watcher) = key_watcher().lock() {
        for lease in leases {
            let owner = identities
                .iter()
                .find(|(_, identity)| identity.fingerprint() == lease.owner_fingerprint);
            let Some((peer_id, identity)) = owner else {
                warn!("push: dropping persisted key-watch lease with unknown owner");
                continue;
            };
            if !crate::peer_is_accepted_contact(state, peer_id)
                || lease.verify(identity, now).is_err()
            {
                warn!("push: dropping persisted key-watch lease that fails re-verification");
                continue;
            }
            watcher.accept_lease(lease, now);
        }
    }
}

/// slice10: handle endpoint-exchange / key-watch frames.
/// Returns true when the kind was ours. Every path requires
/// an accepted contact: endpoint wake keys and watch leases
/// are never accepted from strangers.
#[expect(clippy::too_many_lines)] // one cohesive push frame dispatch
pub fn handle_frame(
    state: &Arc<AppState>,
    peer: &str,
    custom: &aether_messaging::envelope::CustomFrame,
) -> bool {
    match custom.kind.as_str() {
        aether_push::ENDPOINT_EXCHANGE_KIND => {
            if !crate::peer_is_accepted_contact(state, peer) {
                return true;
            }
            let Some(exchange) =
                aether_push::EndpointExchange::from_payload_json(&custom.payload_json)
            else {
                warn!("push: malformed endpoint exchange from {peer}; dropped");
                return true;
            };
            let canonical = state.session.canonical_identity(peer);
            let mut book: aether_push::ExchangeBook = state
                .store
                .get_app_state(APP_STATE_EXCHANGE_BOOK)
                .ok()
                .flatten()
                .unwrap_or_default();
            // slice10 completion: equal-generation tie-break
            // on the frame stamp heals a peer reinstall
            // (counter restarted); a far-future stamp is
            // refused so it cannot pin the book and block
            // every later same-generation frame.
            if exchange.sent_millis > crate::now_millis() + 5 * 60 * 1_000
                || !book.apply_stamped(&canonical, exchange.generation, exchange.sent_millis)
            {
                // Stale/replayed pre-rotation frame: never
                // roll back to a dead token.
                return true;
            }
            if let Err(e) = state.store.put_app_state(APP_STATE_EXCHANGE_BOOK, &book) {
                warn!("push: could not persist exchange book: {e}");
            }
            match exchange.endpoint() {
                Some(Some(endpoint)) => {
                    info!(
                        "push: {peer} endpoint updated via exchange ({})",
                        endpoint.describe()
                    );
                    note_peer_push_endpoint_authoritative(state, &canonical, &endpoint);
                }
                Some(None) => clear_peer_push_endpoint(state, &canonical),
                None => warn!("push: endpoint exchange from {peer} malformed; dropped"),
            }
            true
        }
        KEY_WATCH_LEASE_KIND => {
            let (_, volunteer, _, _) = slice10_settings(state);
            if !volunteer || !crate::peer_is_accepted_contact(state, peer) {
                return true;
            }
            let Ok(lease) =
                serde_json::from_str::<aether_push::KeyWatchLease>(&custom.payload_json)
            else {
                warn!("push: malformed key-watch lease from {peer}; dropped");
                return true;
            };
            let canonical = state.session.canonical_identity(peer);
            let owner = state.peer_identities.lock().ok().and_then(|identities| {
                identities
                    .get(&canonical)
                    .or_else(|| identities.get(peer))
                    .cloned()
            });
            let Some(owner) = owner else {
                warn!("push: key-watch lease from {peer} without known identity; dropped");
                return true;
            };
            if let Err(e) = lease.verify(&owner, crate::now_millis()) {
                warn!("push: key-watch lease from {peer} refused: {e}");
                return true;
            }
            let accepted = key_watcher()
                .lock()
                .is_ok_and(|mut watcher| watcher.accept_lease(lease, crate::now_millis()));
            if accepted {
                persist_watcher_leases(state);
                info!("push: watching first-contact inbox for {peer} (key-watch lease)");
            }
            true
        }
        KEY_WATCH_REVOKE_KIND => {
            if !crate::peer_is_accepted_contact(state, peer) {
                return true;
            }
            let Ok(revoke) =
                serde_json::from_str::<aether_push::KeyWatchRevoke>(&custom.payload_json)
            else {
                return true;
            };
            let canonical = state.session.canonical_identity(peer);
            let owner = state.peer_identities.lock().ok().and_then(|identities| {
                identities
                    .get(&canonical)
                    .or_else(|| identities.get(peer))
                    .cloned()
            });
            if let Some(owner) = owner
                && revoke.verify(&owner).is_ok()
            {
                if let Ok(mut watcher) = key_watcher().lock() {
                    watcher.revoke(&revoke.owner_fingerprint, revoke.revoked_millis);
                }
                persist_watcher_leases(state);
                info!("push: key-watch revoked by {peer}; watching stopped");
            }
            true
        }
        _ => false,
    }
}

/// slice10: watcher poll round — probe each leased owner's
/// fingerprint-derived inbox slots on the public DHT and
/// fire a wake-only ping on a genuinely new sealed deposit.
/// The watcher hashes sealed bytes for dedupe and drops
/// them; it cannot unseal and never logs them.
async fn key_watch_poll_round(state: &Arc<AppState>) {
    let (_, volunteer, _, _) = slice10_settings(state);
    if !volunteer || !state.dht_enabled() {
        return;
    }
    // Signalling-tier gate: power-saver / critical battery
    // volunteers do not poll (battery policy owns the tier).
    let may_help = state
        .node_schedule
        .lock()
        .is_ok_and(|schedule| schedule.may_help_signalling);
    if !may_help {
        return;
    }
    let now = crate::now_millis();
    let leases = key_watcher()
        .lock()
        .map_or_default(|mut watcher| watcher.poll_plan(now));
    if leases.is_empty() {
        return;
    }
    let Some(dht) = crate::rendezvous_app::dht_client(state) else {
        return;
    };
    // slice10 completion (cadence): probe leases in
    // parallel. Sequential probing capped the round at
    // leases x 8 s (16 x 8 s = 128 s > the 90 s poll
    // cadence, so later leases starved and the round
    // overran its own interval); concurrent probes bound
    // the round by one probe timeout. Observe/wake then
    // run per lease as before (wake throttling is inside
    // PushManager, per owner).
    let mut probes = Vec::new();
    for lease in leases {
        let dht = dht.clone();
        probes.push(tokio::spawn(async move {
            let fetches = aether_messaging::first_contact_dht::poll_inbox(
                &dht,
                &lease.owner_fingerprint,
                now,
                std::time::Duration::from_secs(8),
            )
            .await
            .ok()?;
            let mut hashes = Vec::new();
            let mut complete = true;
            for fetch in fetches {
                match fetch.fetch {
                    aether_messaging::first_contact_dht::ChunkedFetch::Found {
                        payload, ..
                    } => {
                        // Header stamp only (plaintext metadata,
                        // no unsealing): baseline race fix.
                        let created = aether_messaging::first_contact_dht::parse_deposit_header(
                            &payload, now,
                        )
                        .map_or(0, |header| header.created_millis);
                        hashes.push((aether_push::deposit_hash(&payload), created));
                    }
                    aether_messaging::first_contact_dht::ChunkedFetch::TimedOut => {
                        complete = false;
                    }
                    // NotFound / Invalid (squatter garbage) are
                    // complete answers for that slot: garbage
                    // never wakes the owner.
                    _ => {}
                }
            }
            Some((lease, hashes, complete))
        }));
    }
    for probe in probes {
        let Ok(Some((lease, hashes, complete))) = probe.await else {
            continue;
        };
        let action = key_watcher()
            .lock()
            .map_or(aether_push::WatchAction::None, |mut watcher| {
                watcher.observe(&lease.owner_fingerprint, &hashes, complete, now)
            });
        if let aether_push::WatchAction::Wake { owner_fingerprint } = action
            && let Some(endpoint) = lease.endpoint()
        {
            info!("push: key-watch saw a new first-contact deposit; waking owner");
            let _ = state
                .push
                .wake_endpoint(
                    &owner_fingerprint,
                    &endpoint,
                    &state.local_peer_id,
                    aether_push::WakeKind::FirstContact,
                )
                .await;
        }
    }
    persist_watcher_leases(state);
}

/// slice10: background tasks — wake-mode apply, periodic
/// endpoint re-exchange, owner lease refresh/rotation,
/// watcher polling. Started once from [`start_push`].
pub fn start_slice10_tasks(state: &Arc<AppState>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    apply_wake_kind_mode(state);
    load_watcher_leases(state);
    crate::contact_presence::start_announcement_poller(state.clone());
    // slice1: wiring evidence consumed, not dead API.
    tracing::info!(
        "announcement presence poller started: {}",
        crate::contact_presence::announcement_poller_started()
    );
    let state = state.clone();
    let runtime = state.runtime.handle().clone();
    runtime.spawn(async move {
        let mut last_exchange_millis = 0u64;
        let mut last_lease_millis = 0u64;
        let mut last_poll_millis = 0u64;
        let mut was_owner_opt_in = false;
        loop {
            let now = crate::now_millis();
            apply_wake_kind_mode(&state);
            let (owner_opt_in, volunteer, _, _) = slice10_settings(&state);
            if was_owner_opt_in && !owner_opt_in {
                send_key_watch_revoke(&state);
            }
            was_owner_opt_in = owner_opt_in;
            if !volunteer
                && key_watcher()
                    .lock()
                    .is_ok_and(|watcher| !watcher.is_empty())
            {
                if let Ok(mut watcher) = key_watcher().lock() {
                    watcher.clear();
                }
                persist_watcher_leases(&state);
            }
            // Periodic re-exchange (first round at startup
            // heals rotations missed while a peer was away).
            if now.saturating_sub(last_exchange_millis) >= aether_push::ENDPOINT_REEXCHANGE_MILLIS
                || last_exchange_millis == 0
            {
                last_exchange_millis = now;
                let peers = accepted_peer_ids(&state);
                if !peers.is_empty() {
                    exchange_endpoint_to_peers(&state, &peers);
                }
            }
            // Owner lease refresh/rotation.
            if owner_opt_in
                && (last_lease_millis == 0
                    || now.saturating_sub(last_lease_millis)
                        >= aether_push::KEY_WATCH_REFRESH_MILLIS)
            {
                last_lease_millis = now;
                let peers = accepted_peer_ids(&state);
                if !peers.is_empty() {
                    send_key_watch_lease(&state, &peers);
                }
            }
            if now.saturating_sub(last_poll_millis) >= aether_push::KEY_WATCH_POLL_MILLIS
                || last_poll_millis == 0
            {
                last_poll_millis = now;
                key_watch_poll_round(&state).await;
            }
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    });
}

/// slice10: wire the Settings push-privacy toggles
/// (key-watch owner opt-in, key-watch volunteer opt-in,
/// opaque wake kind) with their EN/BN disclosure text in
/// strings.slint.
pub fn wire_slice10(app: &crate::AppWindow, state: &Arc<AppState>) {
    let (owner, volunteer, opaque, exchange_share) = slice10_settings(state);
    app.set_key_watch_owner(owner);
    app.set_key_watch_volunteer(volunteer);
    app.set_wake_kind_opaque(opaque);
    app.set_endpoint_exchange_share(exchange_share);
    apply_wake_kind_mode(state);
    let state_clone = state.clone();
    app.on_push_privacy_changed(move |owner, volunteer, opaque, exchange_share| {
        let (was_owner, _, _, _) = slice10_settings(&state_clone);
        let mut extra = state_clone
            .extra_settings
            .lock()
            .map_or_else(|_| crate::ExtraSettings::default(), |guard| guard.clone());
        extra.key_watch_owner = owner;
        extra.key_watch_volunteer = volunteer;
        extra.wake_kind_opaque = opaque;
        extra.endpoint_exchange_share = exchange_share;
        if let Err(e) =
            crate::save_extra_settings(&state_clone.store, &state_clone.data_dir, &extra)
        {
            warn!("push: could not save push-privacy settings: {e}");
            return;
        }
        if let Ok(mut guard) = state_clone.extra_settings.lock() {
            *guard = extra;
        }
        apply_wake_kind_mode(&state_clone);
        if owner && !was_owner {
            let peers = accepted_peer_ids(&state_clone);
            send_key_watch_lease(&state_clone, &peers);
        } else if !owner && was_owner {
            send_key_watch_revoke(&state_clone);
        }
        if !volunteer {
            if let Ok(mut watcher) = key_watcher().lock() {
                watcher.clear();
            }
            persist_watcher_leases(&state_clone);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_decision_gate_coalesces_caps_and_releases() {
        let mut gate = CallDecisionGate::default();
        assert!(gate.admit((false, "peer-a".into(), String::new())));
        assert!(!gate.admit((false, "peer-a".into(), String::new())));
        assert!(gate.admit((true, "peer-a".into(), String::new())));
        assert!(gate.admit((false, "peer-b".into(), String::new())));
        assert!(gate.admit((false, "peer-c".into(), String::new())));
        assert!(!gate.admit((false, "peer-d".into(), String::new())));
        gate.release(&(false, "peer-a".into(), String::new()));
        assert!(gate.admit((false, "peer-a".into(), String::new())));
    }

    #[test]
    fn notification_action_guard_survives_panic_and_runs_next_action() {
        let ran = std::cell::Cell::new(0);
        run_notification_action_guarded(|| panic!("shade handler boom"));
        run_notification_action_guarded(|| ran.set(ran.get() + 1));
        assert_eq!(ran.get(), 1);
    }

    #[test]
    fn bootstrap_wake_allows_message_and_first_contact_only() {
        // A requester has no session yet: both the message
        // bootstrap wake and the first-contact deposit wake
        // must pass the non-accepted gate (still bounded to
        // one per minute, never when blocked). Call and
        // transfer pings from strangers stay dropped.
        assert!(bootstrap_wake_kind_allowed(aether_push::WakeKind::Message));
        assert!(bootstrap_wake_kind_allowed(
            aether_push::WakeKind::FirstContact
        ));
        assert!(!bootstrap_wake_kind_allowed(aether_push::WakeKind::Call));
        assert!(!bootstrap_wake_kind_allowed(
            aether_push::WakeKind::Transfer
        ));
    }

    #[test]
    fn distributor_event_id_dedupe_is_bounded_and_id_optional() {
        let mut seen = std::collections::VecDeque::new();
        // No id: never deduped, nothing recorded.
        assert!(!push_event_id_seen(&mut seen, None));
        assert!(!push_event_id_seen(&mut seen, Some("")));
        assert_eq!(seen.len(), 0);
        // First sighting acts, redelivery is dropped; kinds
        // are namespaced by the caller's prefix.
        assert!(!push_event_id_seen(&mut seen, Some("message:1")));
        assert!(push_event_id_seen(&mut seen, Some("message:1")));
        assert!(!push_event_id_seen(&mut seen, Some("endpoint:1")));
        // Bounded: the oldest id is evicted past the cap, so
        // a very late redelivery acts again rather than the
        // ledger growing without bound.
        for n in 2..66 {
            assert!(!push_event_id_seen(
                &mut seen,
                Some(&format!("message:{n}"))
            ));
        }
        assert_eq!(seen.len(), 64);
        assert!(!push_event_id_seen(&mut seen, Some("endpoint:1")));
    }

    #[test]
    fn contact_shade_action_must_match_the_live_pending_request() {
        use aether_messaging::contact::{ContactEntry, ContactState};
        let conversation_id = Uuid::now_v7();
        let crossed_id = Uuid::now_v7();
        let entry = |state, peer_conversation_id| ContactEntry {
            peer_id: "peer-a".to_string(),
            state,
            request_id: Uuid::now_v7(),
            conversation_id,
            display_name: None,
            greeting: None,
            updated_millis: 0,
            peer_request_id: None,
            peer_conversation_id,
            crossed_incoming: false,
        };
        let pending = entry(ContactState::PendingIncoming, None);
        // The exact request the notification was posted for.
        assert!(contact_notification_action_current(
            Some(&pending),
            &conversation_id.to_string(),
            false
        ));
        // Crossed pair: the peer conversation paired with the
        // entry is the same live request.
        let crossed = entry(ContactState::PendingIncoming, Some(crossed_id));
        assert!(contact_notification_action_current(
            Some(&crossed),
            &crossed_id.to_string(),
            false
        ));
        // Crossed room redeem: PendingOutgoing + redeemed is
        // actionable (the accept_contact gate), with the
        // conversation matching either side of the pair.
        let crossed_redeem = entry(ContactState::PendingOutgoing, Some(crossed_id));
        assert!(contact_notification_action_current(
            Some(&crossed_redeem),
            &conversation_id.to_string(),
            true
        ));
        assert!(contact_notification_action_current(
            Some(&crossed_redeem),
            &crossed_id.to_string(),
            true
        ));
        // Redeemed but a different conversation: stale.
        assert!(!contact_notification_action_current(
            Some(&crossed_redeem),
            &Uuid::now_v7().to_string(),
            true
        ));
        // Plain PendingOutgoing with no redeem: stale.
        assert!(!contact_notification_action_current(
            Some(&crossed_redeem),
            &conversation_id.to_string(),
            false
        ));
        // Stale: a later request from the same peer (different
        // conversation) must not be settled by the old shade tap.
        assert!(!contact_notification_action_current(
            Some(&pending),
            &Uuid::now_v7().to_string(),
            false
        ));
        // Already settled in-app stays stale even if a room
        // redeem is recorded / no entry / malformed id.
        for state in [
            ContactState::Accepted,
            ContactState::Declined,
            ContactState::Blocked,
        ] {
            for room_redeemed in [false, true] {
                assert!(!contact_notification_action_current(
                    Some(&entry(state, None)),
                    &conversation_id.to_string(),
                    room_redeemed
                ));
            }
        }
        assert!(!contact_notification_action_current(
            None,
            &conversation_id.to_string(),
            true
        ));
        assert!(!contact_notification_action_current(
            Some(&pending),
            "not-a-uuid",
            false
        ));
        assert!(!contact_notification_action_current(
            Some(&pending),
            "",
            false
        ));
    }

    #[test]
    fn contact_shade_action_resolves_exact_canonical_and_alias_keys() {
        use aether_messaging::contact::{ContactEntry, ContactState};
        let conversation_id = Uuid::now_v7();
        let entry = |peer_id: &str, state| ContactEntry {
            peer_id: peer_id.to_string(),
            state,
            request_id: Uuid::now_v7(),
            conversation_id,
            display_name: None,
            greeting: None,
            updated_millis: 0,
            peer_request_id: None,
            peer_conversation_id: None,
            crossed_incoming: false,
        };
        // raw device id + alias device id both canonicalise
        // to "canon"; "other" is a different identity.
        let canonical_of = |key: &str| match key {
            "device-raw" | "device-alias" | "canon" => "canon".to_string(),
            other => other.to_string(),
        };
        let resolved = |entries: &[(&str, ContactEntry)], redeemed: &[&str]| {
            contact_notification_action_current_resolved(
                entries.iter().map(|(key, entry)| (*key, entry)),
                "device-raw",
                "canon",
                canonical_of,
                |key| redeemed.contains(&key),
                &conversation_id.to_string(),
            )
        };
        // Exact key pending incoming.
        assert!(resolved(
            &[(
                "device-raw",
                entry("device-raw", ContactState::PendingIncoming)
            )],
            &[]
        ));
        // Entry only under the canonical key: shade tap
        // naming the device id must not stale-ignore.
        assert!(resolved(
            &[("canon", entry("canon", ContactState::PendingIncoming))],
            &[]
        ));
        // Entry only under a device-alias key.
        assert!(resolved(
            &[(
                "device-alias",
                entry("device-alias", ContactState::PendingIncoming)
            )],
            &[]
        ));
        // Crossed redeem under canonical / alias keys.
        assert!(resolved(
            &[("canon", entry("canon", ContactState::PendingOutgoing))],
            &["canon"]
        ));
        assert!(resolved(
            &[(
                "device-alias",
                entry("device-alias", ContactState::PendingOutgoing)
            )],
            &["device-alias"]
        ));
        // Crossed but no redeem recorded: stale.
        assert!(!resolved(
            &[("canon", entry("canon", ContactState::PendingOutgoing))],
            &[]
        ));
        // Settled canonical never falls back to a pending
        // alias (block/decline must not be bypassed).
        for state in [
            ContactState::Accepted,
            ContactState::Declined,
            ContactState::Blocked,
        ] {
            assert!(!resolved(
                &[
                    ("canon", entry("canon", state)),
                    (
                        "device-alias",
                        entry("device-alias", ContactState::PendingIncoming)
                    ),
                ],
                &["device-alias"]
            ));
        }
        // Pending entry of a different identity: stale.
        assert!(!resolved(
            &[("other", entry("other", ContactState::PendingIncoming))],
            &[]
        ));
        // No entry at all: stale.
        assert!(!resolved(&[], &[]));
    }

    #[test]
    fn missed_call_suppression_matrix() {
        assert!(!missed_call_suppressed(true, false, false));
        assert!(missed_call_suppressed(false, false, false));
        assert!(missed_call_suppressed(true, true, false));
        assert!(missed_call_suppressed(true, false, true));
    }

    #[test]
    fn missed_call_actions_withheld_while_locked() {
        // Unlocked: Call back / Message offered.
        assert!(missed_call_actions_allowed(false));
        // Screen lock engaged or due: action-less post, tap
        // opens the app onto the PIN pad instead.
        assert!(!missed_call_actions_allowed(true));
    }

    #[test]
    fn incoming_call_notification_suppression_matrix() {
        // Backgrounded, enabled, not blocked, no profile: show.
        assert!(incoming_call_notification_shown(true, false, false, false));
        // Foreground: the in-app incoming screen is the surface.
        assert!(!incoming_call_notification_shown(true, true, false, false));
        // Toggle off / blocked / profile-silenced: no takeover.
        assert!(!incoming_call_notification_shown(
            false, false, false, false
        ));
        assert!(!incoming_call_notification_shown(true, false, true, false));
        assert!(!incoming_call_notification_shown(true, false, false, true));
    }

    #[test]
    fn incoming_call_action_must_match_the_ringing_call() {
        assert!(incoming_call_action_matches("peer-a", "", "peer-a", ""));
        assert!(incoming_call_action_matches("host", "g1", "host", "g1"));
        // Stale tap after a different call started ringing.
        assert!(!incoming_call_action_matches("peer-b", "", "peer-a", ""));
        assert!(!incoming_call_action_matches("host", "g2", "host", "g1"));
        assert!(!incoming_call_action_matches("peer-a", "", "peer-a", "g1"));
    }

    #[test]
    fn failed_incoming_call_post_retries_inside_the_ring() {
        let gate = "peer-a";
        // Nothing posted yet: never blocks.
        assert!(!incoming_call_post_blocks(None, gate, 1_000));
        // A landed post blocks until the gate changes.
        let landed = (gate.to_string(), true, 1_000);
        assert!(incoming_call_post_blocks(Some(&landed), gate, 60_000));
        assert!(!incoming_call_post_blocks(Some(&landed), "peer-b", 60_000));
        // A refused post blocks only for the retry backoff,
        // then reposts — well inside the 45 s ring, not after
        // the gate's minute bucket.
        let failed = (gate.to_string(), false, 1_000);
        assert!(incoming_call_post_blocks(Some(&failed), gate, 2_999));
        assert!(!incoming_call_post_blocks(Some(&failed), gate, 3_000));
    }

    #[test]
    fn ringing_service_retry_backs_off_and_never_stops() {
        // First attempt immediate, then widening backoff, and
        // retries continue for the whole ring window.
        assert!(ringing_service_retry_due(0, 0, 0));
        assert!(!ringing_service_retry_due(1, 1_000, 1_000));
        assert!(ringing_service_retry_due(1, 1_000, 3_000));
        assert!(!ringing_service_retry_due(2, 3_000, 7_999));
        assert!(ringing_service_retry_due(2, 3_000, 8_000));
        assert!(!ringing_service_retry_due(99, 0, 19_999));
        assert!(ringing_service_retry_due(99, 0, 20_000));
    }

    #[test]
    fn ringing_episode_matches_and_expires() {
        let episode = RingingEpisode {
            peer_id: "host".to_string(),
            group_id: "g1".to_string(),
            call_id: "c1".to_string(),
            video: true,
            received_millis: 1_000,
        };
        assert!(episode.matches("host", "g1", "c1"));
        assert!(episode.matches("host", "g1", ""));
        assert!(!episode.matches("host", "g1", "c2"));
        assert!(!episode.matches("other", "g1", "c1"));
        assert!(!episode.is_expired(1_000 + aether_media::RING_TIMEOUT_MILLIS - 1));
        assert!(episode.is_expired(1_000 + aether_media::RING_TIMEOUT_MILLIS));
    }

    #[test]
    fn distributor_choice_prefers_the_stored_one_when_installed() {
        let discovered = vec![
            "io.heckel.ntfy".to_string(),
            "com.nextcloud.push".to_string(),
        ];
        assert_eq!(
            choose_distributor(Some("com.nextcloud.push"), &discovered).as_deref(),
            Some("com.nextcloud.push")
        );
        // Stored distributor gone: fall back to the first found.
        assert_eq!(
            choose_distributor(Some("com.example.gone"), &discovered).as_deref(),
            Some("io.heckel.ntfy")
        );
        // Nothing stored: first found.
        assert_eq!(
            choose_distributor(None, &discovered).as_deref(),
            Some("io.heckel.ntfy")
        );
        // Nothing discovered: no registration possible.
        assert_eq!(choose_distributor(Some("io.heckel.ntfy"), &[]), None);
    }

    #[test]
    fn auto_register_retries_until_registered_and_heals_loss() {
        let discovered = vec!["io.heckel.ntfy".to_string()];
        // Notifications off: never register.
        assert!(!auto_register_needed(false, false, None, &discovered));
        // No endpoint yet: auto-register (no manual tap).
        assert!(auto_register_needed(true, false, None, &discovered));
        assert!(auto_register_needed(
            true,
            false,
            Some("io.heckel.ntfy"),
            &[]
        ));
        // Registered with an installed distributor: leave it.
        assert!(!auto_register_needed(
            true,
            true,
            Some("io.heckel.ntfy"),
            &discovered
        ));
        // Distributor uninstalled: stored endpoint is dead.
        assert!(auto_register_needed(
            true,
            true,
            Some("io.heckel.ntfy"),
            &[]
        ));
        // Registered flag without a distributor is inconsistent.
        assert!(auto_register_needed(true, true, None, &discovered));
        // Embedded fallback with no distributor installed: live.
        assert!(!auto_register_needed(
            true,
            true,
            Some(aether_push::EMBEDDED_DISTRIBUTOR),
            &[]
        ));
        // A real distributor appearing replaces the fallback.
        assert!(auto_register_needed(
            true,
            true,
            Some(aether_push::EMBEDDED_DISTRIBUTOR),
            &discovered
        ));
    }

    #[test]
    fn supervisor_does_not_strand_gms_behind_unifiedpush() {
        // Both registered: 15-minute re-check.
        assert_eq!(supervisor_sleep_secs(true, true, true, 0, 0), 900);
        // UnifiedPush fine but no GMS token yet: backoff
        // cadence, not 15 minutes (killed-app wake path).
        assert_eq!(supervisor_sleep_secs(true, true, false, 0, 0), 15);
        assert_eq!(supervisor_sleep_secs(true, true, false, 0, 2), 60);
        assert_eq!(supervisor_sleep_secs(true, true, false, 0, 99), 300);
        // GMS fine, UnifiedPush missing: its backoff applies.
        assert_eq!(supervisor_sleep_secs(true, false, true, 1, 0), 30);
        // Neither: the quicker of the two cadences.
        assert_eq!(supervisor_sleep_secs(true, false, false, 3, 0), 15);
        // Notifications off: no registration churn (turning
        // them on registers immediately from Settings).
        assert_eq!(supervisor_sleep_secs(false, false, false, 0, 0), 900);
    }

    #[test]
    fn gms_error_retry_is_prompt_but_rate_limited() {
        assert!(gms_error_retry_due(0, 1_000));
        assert!(!gms_error_retry_due(1_000, 61_000));
        assert!(gms_error_retry_due(1_000, 301_000));
    }

    #[test]
    fn pending_registration_never_exchanges_cleared_endpoint() {
        assert!(should_exchange_endpoint(true, true));
        // Registration in flight: no exchange round at all.
        assert!(!should_exchange_endpoint(true, false));
        // Setting off: never exchange, endpoint or not.
        assert!(!should_exchange_endpoint(false, true));
        assert!(!should_exchange_endpoint(false, false));
    }

    #[test]
    fn auto_register_backoff_widens_and_caps() {
        assert_eq!(auto_register_backoff_secs(0), 15);
        assert_eq!(auto_register_backoff_secs(1), 30);
        assert_eq!(auto_register_backoff_secs(2), 60);
        assert_eq!(auto_register_backoff_secs(3), 120);
        assert_eq!(auto_register_backoff_secs(4), 300);
        assert_eq!(auto_register_backoff_secs(10_000), 300);
    }

    #[test]
    fn invite_push_segment_refresh_and_strip() {
        let invite = "aether2:abcd?fp=ff;push=old;pk1=bundle";
        assert_eq!(
            with_invite_push_segment(invite, Some("new")),
            "aether2:abcd?fp=ff;push=new;pk1=bundle"
        );
        assert_eq!(
            strip_invite_push_segment(invite),
            "aether2:abcd?fp=ff;pk1=bundle"
        );
        assert_eq!(
            with_invite_push_segment("aether2:abcd?fp=ff", Some("seg")),
            "aether2:abcd?fp=ff;push=seg"
        );
        // Duplicate push segments collapse to the fresh one.
        assert_eq!(
            with_invite_push_segment("aether2:abcd?fp=ff;push=a;push=b", Some("c")),
            "aether2:abcd?fp=ff;push=c"
        );
        // No fingerprint section: unchanged.
        assert_eq!(with_invite_push_segment("abcd", Some("seg")), "abcd");
    }

    #[test]
    fn fcm_token_status_line_covers_every_state_visibly() {
        // Route A: Firebase FCM and GMS WebPush are named
        // separately in every state; "not configured" is
        // explicit, never implied by a missing row, and a
        // GMS token is never labelled an FCM token.
        let registered = fcm_token_status_line(
            false,
            true,
            true,
            Some("GMS (Play services) token abcd1234…"),
            None,
            None,
        );
        assert!(
            registered.contains("Firebase SDK not in APK"),
            "{registered}"
        );
        assert!(
            registered.contains("Google GMS WebPush: registered"),
            "{registered}"
        );
        assert!(registered.contains("abcd1234…"), "{registered}");
        assert!(
            !registered.contains("FCM token: registered"),
            "{registered}"
        );
        // A real Firebase token (config + SDK build) shows as such.
        let fcm = fcm_token_status_line(
            false,
            true,
            true,
            None,
            Some("FCM project aether-demo token abcd1234…"),
            None,
        );
        assert!(fcm.contains("Firebase FCM: token registered"), "{fcm}");
        // Stored GMS token + notifications off: honest, not "none".
        let off_with_token = fcm_token_status_line(
            false,
            false,
            true,
            Some("GMS (Play services) token abcd1234…"),
            None,
            None,
        );
        assert!(
            off_with_token.contains("notifications are off"),
            "{off_with_token}"
        );
        let off = fcm_token_status_line(false, false, true, None, None, None);
        assert!(off.contains("GMS WebPush: none"), "{off}");
        let waiting = fcm_token_status_line(false, true, true, None, None, None);
        assert!(waiting.contains("not received yet"), "{waiting}");
        let failed =
            fcm_token_status_line(false, true, true, None, None, Some("SERVICE_NOT_AVAILABLE"));
        assert!(failed.contains("SERVICE_NOT_AVAILABLE"), "{failed}");
        assert!(failed.contains("Register push"), "{failed}");
        // Desktop never registers with Play services.
        let desktop = fcm_token_status_line(false, true, false, None, None, None);
        assert!(desktop.contains("unavailable on desktop"), "{desktop}");
        // Bengali forms exist for the same states.
        assert!(fcm_token_status_line(true, true, true, None, None, None).contains("এখনো"));
        assert!(
            fcm_token_status_line(true, true, true, None, None, None).contains("SDK APK-তে নেই")
        );
        assert!(
            fcm_token_status_line(true, true, true, Some("GMS token abcd1234…"), None, None)
                .contains("নিবন্ধিত")
        );
        // A hostile/oversized broadcast error cannot break
        // the row: controls stripped, length bounded.
        let hostile = format!("bad\u{7}error{}", "x".repeat(500));
        let line = fcm_token_status_line(false, true, true, None, None, Some(&hostile));
        assert!(!line.contains('\u{7}'), "{line}");
        assert!(line.chars().count() < 460, "{}", line.chars().count());
    }
}
