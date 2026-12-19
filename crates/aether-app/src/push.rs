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

use aether_push::{
    LocalNotifier, MissedCallLabels, MissedCallRequest, NotificationKind, NotificationLabels,
    NotificationRequest,
    PushEndpoint, PushManager, RingtonePlayer,
};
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
        token: String,
        /// Endpoint URL.
        endpoint: String,
        /// Message id to ack, if the distributor sent one (the
        /// ACK is already sent from Java; this is informational).
        #[allow(dead_code)]
        id: Option<String>,
    },
    /// A push message arrived: the raw POST body the sender sent
    /// to our endpoint. For aether this is a [`aether_push::WakePing`].
    Message {
        /// Connection token, echoed for verification.
        token: String,
        /// Raw message bytes.
        bytes: Vec<u8>,
        /// Message id to ack, if the distributor sent one (the
        /// ACK is already sent from Java; this is informational).
        #[allow(dead_code)]
        id: Option<String>,
    },
    /// The distributor refused the registration.
    RegistrationFailed {
        /// Connection token, echoed for verification.
        token: String,
        /// Spec reason (`INTERNAL_ERROR` / `NETWORK` /
        /// `ACTION_REQUIRED` / `VAPID_REQUIRED`), if sent.
        reason: Option<String>,
    },
    /// The distributor unregistered us.
    Unregistered {
        /// Connection token, echoed for verification.
        token: String,
    },
    /// The push server is temporarily down.
    TempUnavailable {
        /// Connection token, echoed for verification.
        token: String,
        /// Fallback distributor the distributor suggests, if any.
        /// Logged, not auto-followed: switching distributors
        /// changes where wake pings go, so it needs the user's
        /// choice, not a silent switch.
        use_distributor: Option<String>,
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
}

/// Channel the notification-action natives forward into; the
/// action thread in [`start_push`] owns the receive end. A std
/// channel for the same reason as `PUSH_EVENT_TX`.
#[cfg(target_os = "android")]
static NOTIFICATION_ACTION_TX: Mutex<Option<std::sync::mpsc::Sender<NotificationAction>>> =
    Mutex::new(None);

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
    store: Arc<aether_store::Store>,
    data_dir: &std::path::Path,
) -> PushManager {
    let state = crate::load_push_state(&store, data_dir);
    let data_dir = data_dir.to_path_buf();
    PushManager::new_with_state(
        state,
        Arc::new(move |state| {
            crate::save_push_state_to(&store, &data_dir, state)
                .map_err(|e| aether_push::PushError::Storage(std::io::Error::other(e.to_string())))
        }),
        platform_notifier(),
        platform_ringtone(),
    )
}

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
#[must_use]
pub fn choose_distributor(stored: Option<&str>, discovered: &[String]) -> Option<String> {
    if let Some(stored) = stored {
        if discovered.iter().any(|package| package == stored) {
            return Some(stored.to_string());
        }
    }
    discovered.first().cloned()
}

/// Start push for the app: register the `PushReceiver` natives
/// and the event forwarder (Android), then register with a
/// distributor when notifications are on. Safe to call once at
/// startup; on desktop this only logs (`UnifiedPush` is Android-only).
pub fn start_push(state: &Arc<AppState>) {
    #[cfg(target_os = "android")]
    {
        register_push_natives();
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
                handle_notification_action(&state_for_actions, action);
            }
        });
        // Actions taken while the process was dead (queued by the
        // Java receiver) and a cold-start notification tap (launch
        // extra) replay now that the store is open. The screen
        // lock gate in `handle_notification_action` still
        // applies: with the PIN lock on, a cold start begins
        // locked, so a replayed reply is refused (and an
        // "unlock first" notice reposted) instead of sending
        // before the PIN pad is ever shown.
        for (kind, conversation_id, text) in consume_pending_notification_actions() {
            match kind.as_str() {
                "reply" => forward_notification_action(NotificationAction::Reply {
                    conversation_id,
                    text,
                }),
                "mark_read" => {
                    forward_notification_action(NotificationAction::MarkRead { conversation_id })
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
                _ => {}
            }
        }
        if let Some(conversation_id) = consume_launch_conversation_id() {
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
    // it on the runtime so startup never blocks on it.
    let state_clone = state.clone();
    state.runtime.spawn(async move {
        ensure_push_registered(&state_clone);
    });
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
            info!(
                "push: no UnifiedPush distributor installed — install one (e.g. ntfy) to receive pushes while the app is closed"
            );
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
        let token = match state.push.registration_token() {
            Some(token) if stored_distributor.as_deref() == Some(distributor.as_str()) => token,
            _ => Uuid::new_v4().to_string(),
        };
        if !register_with_distributor(&distributor, &token) {
            warn!("push: REGISTER broadcast to {distributor} could not be sent");
            return;
        }
        if let Err(e) = state.push.note_registration_started(&token, &distributor) {
            warn!("push: could not persist the registration attempt: {e}");
            return;
        }
        info!("push: REGISTER sent to {distributor}; waiting for NEW_ENDPOINT");
    }
}

/// Apply the notifications toggle after Settings are saved: turn
/// push on (register) or off (unregister + clear the endpoint so
/// peers stop pinging a dead distributor). Spawned on the runtime
/// because the unregister path awaits the node channel.
pub fn apply_notifications_setting(state: &Arc<AppState>) {
    let state_clone = state.clone();
    state.runtime.spawn(async move {
        if notifications_enabled(&state_clone) {
            ensure_push_registered(&state_clone);
            return;
        }
        // Notifications off: unregister from the distributor when
        // registered, and always clear the published endpoint.
        #[cfg(target_os = "android")]
        {
            if let (Some(distributor), Some(token)) = (
                state_clone.push.registration_distributor(),
                state_clone.push.registration_token(),
            ) {
                if state_clone.push.is_registered() {
                    let _ = unregister_from_distributor(&distributor, &token);
                }
            }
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
async fn handle_push_event(state: &Arc<AppState>, event: PushEvent) {
    // Every event echoes the connection token: ignore anything
    // that is not for our current registration (a stale broadcast
    // for a previous token, or a token from before a
    // REGISTRATION_FAILED cleared it). The Java receiver already
    // checks the token against its own stored copy; this is the
    // Rust-side check against the manager's authoritative state.
    let current_token = state.push.registration_token();
    let event_token: String = match &event {
        PushEvent::NewEndpoint { token, .. }
        | PushEvent::Message { token, .. }
        | PushEvent::RegistrationFailed { token, .. }
        | PushEvent::Unregistered { token }
        | PushEvent::TempUnavailable { token, .. } => token.clone(),
    };
    if current_token.as_deref() != Some(event_token.as_str()) {
        warn!("push: ignoring distributor event for an unknown token");
        return;
    }
    match event {
        PushEvent::NewEndpoint { endpoint, .. } => {
            let Some(distributor) = state.push.registration_distributor() else {
                return;
            };
            match state
                .push
                .set_unifiedpush_registration(&event_token, &distributor, &endpoint)
            {
                Ok(published) => {
                    info!(
                        "push: registered with {distributor} ({})",
                        published.describe()
                    );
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
            match state.push.on_wake_ping(&bytes) {
                Some(sender_id) => {
                    info!("push: wake ping from {sender_id}; fetching over P2P");
                    let _ = state
                        .node_tx
                        .send(NodeRequest::WakeFetch { peer_id: sender_id })
                        .await;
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
    }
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
    // Mute / profile key: the group conversation, else the
    // caller's direct conversation when one exists.
    let conversation_id = group_id.or_else(|| {
        state
            .store
            .list_conversations()
            .unwrap_or_default()
            .into_iter()
            .find(|record| record.kind == "direct" && record.members.iter().any(|m| m == peer_id))
            .map(|record| record.id)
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
        },
    });
}

/// Remember a peer's push endpoint: in the manager's cache (what
/// the wake sender reads) and on the contact record (what
/// survives a restart). Learned from their invite or DHT record.
pub fn note_peer_push_endpoint(state: &Arc<AppState>, peer_id: &str, endpoint: &PushEndpoint) {
    state.push.set_peer_endpoint(peer_id, endpoint.clone());
    let Ok(Some(mut contact)) = state.store.get_contact(peer_id) else {
        return;
    };
    contact.push_endpoint = endpoint.to_user_data_string();
    if let Err(e) = state.store.put_contact(&contact) {
        warn!("push: could not persist {peer_id}'s push endpoint: {e}");
    }
}

/// Our push endpoint for publication in our own invite, if
/// registered.
#[must_use]
pub fn our_push_endpoint(state: &AppState) -> Option<PushEndpoint> {
    state.push.our_endpoint()
}

/// Human push status for the Settings page, for the UI worker to
/// wire to the `push_status` property (see the push report).
/// Never contains a token or a full capability URL.
#[must_use]
pub fn push_status_text(state: &AppState) -> String {
    state.push.status_text(notifications_enabled(state))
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

    fn notify_missed_call(&self, request: &MissedCallRequest) -> bool {
        show_missed_call_notification(request)
    }

    fn cancel_missed_call(&self, key: &str) -> bool {
        cancel_missed_call_notification(key)
    }

    fn cancel_all_missed_calls(&self) -> bool {
        cancel_all_missed_call_notifications()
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
            let class = env.find_class(jni::jni_str!("org/aether/PushConnector"))?;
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
            let class = env.find_class(jni::jni_str!("org/aether/PushConnector"))?;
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
            let class = env.find_class(jni::jni_str!("org/aether/PushNotifications"))?;
            let title = env.new_string(&request.title)?;
            let body = env.new_string(&request.body)?;
            let conversation_id = env.new_string(&request.conversation_id)?;
            let sender_name = env.new_string(&request.sender_name)?;
            let reply = env.new_string(&request.labels.reply)?;
            let reply_hint = env.new_string(&request.labels.reply_hint)?;
            let mark_read = env.new_string(&request.labels.mark_read)?;
            let summary = env.new_string(&request.labels.summary)?;
            env.call_static_method(
                class,
                jni::jni_str!("showConversationNotification"),
                jni::jni_sig!("(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;ZZZILjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Z"),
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
            let class = env.find_class(jni::jni_str!("org/aether/PushNotifications"))?;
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
            let class = env.find_class(jni::jni_str!("org/aether/PushNotifications"))?;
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
            let class = env.find_class(jni::jni_str!("org/aether/PushNotifications"))?;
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

/// Call a `PushNotifications` static `(Context, String) -> boolean`
/// method by name (cancel helpers share this shape).
#[cfg(target_os = "android")]
fn call_push_notifications_bool(method: &str, arg: &str) -> bool {
    let method_name = match method {
        "cancelMissedCallNotification" => jni::jni_str!("cancelMissedCallNotification"),
        _ => return false,
    };
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class = env.find_class(jni::jni_str!("org/aether/PushNotifications"))?;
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
            let class = env.find_class(jni::jni_str!("org/aether/PushNotifications"))?;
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
            let class = env.find_class(jni::jni_str!("org/aether/PushNotifications"))?;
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
pub fn register_push_natives() {
    if PUSH_NATIVES_REGISTERED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let Some(app) = crate::android::android_app() else {
        return;
    };
    let Some(vm) = crate::android::java_vm(&app) else {
        return;
    };
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        let class = env.find_class(jni::jni_str!("org/aether/PushReceiver"))?;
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
            env.find_class(jni::jni_str!("org/aether/NotificationActionReceiver"))?;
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
        ];
        unsafe {
            env.register_native_methods(action_class, &action_methods)?;
        }
        let open_class = env.find_class(jni::jni_str!("org/aether/NotificationOpenActivity"))?;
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
        ];
        unsafe {
            env.register_native_methods(open_class, &open_methods)?;
        }
        Ok(())
    });
    if let Err(error) = outcome {
        warn!("push: registering PushReceiver natives failed: {error}");
    }
}

/// Forward a distributor event to the forwarder thread. Events
/// that arrive before `start_push` (or after a poisoned lock)
/// are dropped: the distributor re-sends NEW_ENDPOINT on the
/// next registration, and messages are re-fetched over P2P.
#[cfg(target_os = "android")]
fn forward_push_event(event: PushEvent) {
    if let Ok(guard) = PUSH_EVENT_TX.lock() {
        if let Some(tx) = guard.as_ref() {
            let _ = tx.send(event);
        }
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
    env.with_env(|env| -> jni::errors::Result<()> {
        let (Some(token), Some(endpoint)) = (java_string(env, token), java_string(env, endpoint))
        else {
            return Ok(());
        };
        let id = nullable_java_string(env, id);
        forward_push_event(PushEvent::NewEndpoint {
            token,
            endpoint,
            id,
        });
        Ok(())
    })
    .resolve::<jni::errors::LogErrorAndDefault>();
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
    env.with_env(|env| -> jni::errors::Result<()> {
        let Some(token) = java_string(env, token) else {
            return Ok(());
        };
        let bytes = env.convert_byte_array(&bytes)?;
        let id = nullable_java_string(env, id);
        forward_push_event(PushEvent::Message { token, bytes, id });
        Ok(())
    })
    .resolve::<jni::errors::LogErrorAndDefault>();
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
    env.with_env(|env| -> jni::errors::Result<()> {
        let Some(token) = java_string(env, token) else {
            return Ok(());
        };
        let reason = nullable_java_string(env, reason);
        forward_push_event(PushEvent::RegistrationFailed { token, reason });
        Ok(())
    })
    .resolve::<jni::errors::LogErrorAndDefault>();
}

/// Native callback for `PushReceiver.nativeOnUnregistered(String)`.
#[cfg(target_os = "android")]
extern "system" fn push_unregistered_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    token: jni::objects::JString<'_>,
) {
    env.with_env(|env| -> jni::errors::Result<()> {
        let Some(token) = java_string(env, token) else {
            return Ok(());
        };
        forward_push_event(PushEvent::Unregistered { token });
        Ok(())
    })
    .resolve::<jni::errors::LogErrorAndDefault>();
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
    env.with_env(|env| -> jni::errors::Result<()> {
        let Some(token) = java_string(env, token) else {
            return Ok(());
        };
        let use_distributor = nullable_java_string(env, use_distributor);
        forward_push_event(PushEvent::TempUnavailable {
            token,
            use_distributor,
        });
        Ok(())
    })
    .resolve::<jni::errors::LogErrorAndDefault>();
}

// ---------------------------------------------------------------------------
// Android: notification actions (Reply / Mark as read / tap-to-open)
// ---------------------------------------------------------------------------

/// Forward a notification action to the action thread. Actions
/// that arrive before `start_push` are dropped here — the Java
/// side queues those in the pending-actions file instead, which
/// `start_push` replays.
#[cfg(target_os = "android")]
fn forward_notification_action(action: NotificationAction) {
    if let Ok(guard) = NOTIFICATION_ACTION_TX.lock() {
        if let Some(tx) = guard.as_ref() {
            let _ = tx.send(action);
        }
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
#[cfg(target_os = "android")]
fn handle_notification_action(state: &Arc<AppState>, action: NotificationAction) {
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
            NotificationAction::Open { .. } | NotificationAction::OpenCalls => {}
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
                Ok(()) => info!("push: notification reply sent to {conversation_id}"),
                Err(e) => warn!("push: notification reply failed: {e}"),
            }
            crate::mark_conversation_read(state, conversation_id);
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
    }
}

/// Queued notification actions from while the process was dead:
/// `(kind, conversation_id, text)` triples, consumed (deleted)
/// by the Java helper. Empty on any failure.
#[cfg(target_os = "android")]
fn consume_pending_notification_actions() -> Vec<(String, String, String)> {
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<Vec<String>> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class = env.find_class(jni::jni_str!("org/aether/PushNotifications"))?;
            let result = env
                .call_static_method(
                    class,
                    jni::jni_str!("consumePendingActions"),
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
                let mut parts = line.splitn(3, '\t');
                Some((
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

/// The conversation id a cold-start notification tap carried in
/// the launch intent, consumed so a resume does not re-open it.
#[cfg(target_os = "android")]
fn consume_launch_conversation_id() -> Option<String> {
    let outcome = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<Option<String>> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class = env.find_class(jni::jni_str!("org/aether/PushNotifications"))?;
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
}

/// Native callback for
/// `NotificationActionReceiver.nativeOnNotificationMarkRead`.
#[cfg(target_os = "android")]
extern "system" fn notification_mark_read_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    conversation_id: jni::objects::JString<'_>,
) {
    env.with_env(|env| -> jni::errors::Result<()> {
        let Some(conversation_id) = java_string(env, conversation_id) else {
            return Ok(());
        };
        forward_notification_action(NotificationAction::MarkRead { conversation_id });
        Ok(())
    })
    .resolve::<jni::errors::LogErrorAndDefault>();
}

/// Native callback for
/// `NotificationOpenActivity.nativeOnNotificationOpen`.
#[cfg(target_os = "android")]
extern "system" fn notification_open_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    conversation_id: jni::objects::JString<'_>,
) {
    env.with_env(|env| -> jni::errors::Result<()> {
        let Some(conversation_id) = java_string(env, conversation_id) else {
            return Ok(());
        };
        forward_notification_action(NotificationAction::Open { conversation_id });
        Ok(())
    })
    .resolve::<jni::errors::LogErrorAndDefault>();
}

/// Whether a cold-start missed-call tap asked for the Calls
/// tab, consuming the launch extra.
#[cfg(target_os = "android")]
fn consume_launch_open_calls() -> bool {
    let Some(outcome) = with_android_vm(|vm, activity_raw| {
        vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
            // Safety: as in `discover_distributors`.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let class = env.find_class(jni::jni_str!("org/aether/PushNotifications"))?;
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
}

/// Native callback for
/// `NotificationOpenActivity.nativeOnNotificationOpenCalls`.
#[cfg(target_os = "android")]
extern "system" fn notification_open_calls_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
) {
    env.with_env(|_env| -> jni::errors::Result<()> {
        forward_notification_action(NotificationAction::OpenCalls);
        Ok(())
    })
    .resolve::<jni::errors::LogErrorAndDefault>();
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
