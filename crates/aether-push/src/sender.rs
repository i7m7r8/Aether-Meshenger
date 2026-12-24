//! The message-notification sender and the push manager.
//!
//! This is the sender the notifications toggle was waiting for:
//! when a message arrives, [`should_notify`] decides whether the
//! user should be told, and [`PushManager`] shows the local
//! notification (while the app is running) and wakes the peer
//! (when a send fails because the peer is offline).
//!
//! # Privacy rule, enforced here
//!
//! A notification never carries message content. The title is the
//! sender's display name (or the group title), the body is the
//! generic line "New message" — the text stays in the encrypted
//! store until the user opens the chat. The same rule holds for
//! the wake ping: it carries only the sender's public endpoint
//! id, never content. A push distributor or FCM therefore learns
//! at most that two endpoint ids talked, never what they said.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::notifier::{IncomingCallRequest, LocalNotifier, MissedCallRequest, NotificationRequest};
use crate::ringtone::{RingtoneController, RingtonePlayer};
use crate::state::{PushState, load_push_state, save_push_state};
use crate::unifiedpush::{UnifiedPushSender, WakeKind, WakeKindMode, WakePing};
use crate::{PushEndpoint, PushError};

/// Minimum time between two wake pings to the same peer. A ping
/// is only a hint that the sender has queued mail; the recipient
/// fetches on the first one. 30 s (not minutes): a phone that
/// woke, fetched, and slept again inside a long throttle would
/// otherwise sit on the next message until its mailbox poll
/// cadence — the exact latency the ping exists to remove. The
/// distributor cost of one small POST per 30 s per active
/// conversation is noise, and the recipient only acts on pings
/// from accepted contacts.
pub const WAKE_PING_MIN_INTERVAL: Duration = Duration::from_secs(30);

/// Minimum time before re-trying a wake ping that *failed*
/// (distributor rejected it or the request errored). Shorter
/// than [`WAKE_PING_MIN_INTERVAL`]: a failure means the peer was
/// not woken at all, so the next queued-message flush should
/// retry soon — but not in a tight loop against a dead endpoint.
pub const WAKE_PING_RETRY_INTERVAL: Duration = Duration::from_secs(10);

/// Minimum time between two *call* wake pings to the same peer.
/// Separate from (and much shorter than) the message throttle:
/// a call offer deposited seconds after a message ping must
/// still wake a frozen/killed callee inside the 45 s ring
/// window, and offer retransmits re-ping so a first ping lost
/// to a distributor hiccup is not the only chance to ring.
pub const CALL_WAKE_PING_MIN_INTERVAL: Duration = Duration::from_secs(15);

/// Minimum time before re-trying a failed call wake ping.
pub const CALL_WAKE_PING_RETRY_INTERVAL: Duration = Duration::from_secs(10);

/// The four facts a notification decision needs, grouped so the
/// decision functions take one argument instead of four bools.
/// The Settings toggle, whether the chat is on screen, whether
/// the conversation is muted, and whether the sender is blocked.
///
/// Four independent booleans is the right shape here: the
/// decision is a matrix over exactly these facts (see the
/// `notification_decision_matrix` test), so an enum per fact
/// would only rename the bools. The pedantic
/// `struct_excessive_bools` lint is allowed for this struct.
#[expect(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NotificationContext {
    /// The Settings notifications toggle.
    pub notifications_enabled: bool,
    /// The chat is on screen right now — the user is already
    /// looking at the message, so no notification.
    pub conversation_open: bool,
    /// The conversation is muted.
    pub muted: bool,
    /// The sender is blocked (their frames are dropped before
    /// this point anyway; this is belt-and-braces).
    pub blocked: bool,
}

/// Whether to show a local notification for an incoming message.
/// Pure, so the whole matrix is unit-tested here; the app only
/// feeds it the facts (see [`NotificationContext`]).
#[must_use]
pub fn should_notify(context: NotificationContext) -> bool {
    context.notifications_enabled
        && !context.conversation_open
        && !context.muted
        && !context.blocked
}

/// What the notification decision was, for logging.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotificationDecision {
    /// Show the notification.
    Show,
    /// Suppress it, with the reason.
    Suppress(&'static str),
}

/// Decide and explain: the same matrix as [`should_notify`], with
/// the reason attached for the log line.
#[must_use]
pub fn decide_notification(context: NotificationContext) -> NotificationDecision {
    if !context.notifications_enabled {
        NotificationDecision::Suppress("notifications are off")
    } else if context.conversation_open {
        NotificationDecision::Suppress("conversation is open")
    } else if context.muted {
        NotificationDecision::Suppress("conversation is muted")
    } else if context.blocked {
        NotificationDecision::Suppress("sender is blocked")
    } else {
        NotificationDecision::Show
    }
}

/// Outcome of a wake attempt, for the caller to log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WakeOutcome {
    /// The ping was `POSTed` to the peer's distributor.
    Pinged,
    /// No ping: the peer has no known push endpoint.
    NoEndpoint,
    /// No ping: one was already sent recently (see
    /// [`WAKE_PING_MIN_INTERVAL`]).
    Throttled,
    /// No ping: this peer's endpoint is FCM, and waking over FCM
    /// needs the recipient project's service-account credential,
    /// which the app does not hold (see `fcm::FCM_GAP`).
    FcmNeedsCredentials,
    /// The ping was attempted and the distributor rejected it
    /// (or the request failed); the reason is in the log, and
    /// the message stays queued for the next P2P retry.
    Failed(String),
}

/// Sanitised per-peer wake blocker for UI chips. Never
/// carries the raw failure string (may embed endpoint URL).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeBlocker {
    /// No endpoint known for the peer.
    NoEndpoint,
    /// FCM endpoint cannot be woken from this app.
    FcmNeedsCredentials,
    /// Wake POST failed, HTTP status if known.
    Failed {
        /// HTTP status, if the failure carried one.
        http_status: Option<u16>,
    },
}

impl WakeBlocker {
    /// Stable machine code shown in both languages.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::NoEndpoint => "WAKE_NO_ENDPOINT",
            Self::FcmNeedsCredentials => "WAKE_FCM_NO_CREDENTIALS",
            Self::Failed { .. } => "WAKE_FAILED",
        }
    }
}

/// How a [`PushManager`] persists its [`PushState`] after every
/// mutation. The app supplies a persister backed by the
/// encrypted store (audit C5: the registration token and
/// capability URL must not sit in a plaintext side file);
/// [`PushManager::new`] keeps the legacy `push-state.json`
/// file persister for tests and migration.
pub type PushStatePersister = Arc<dyn Fn(&PushState) -> Result<(), PushError> + Send + Sync>;

/// Typed result of one local-notification post on the ack
/// channel. Observational only: processed bookkeeping
/// must never wait on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotificationPostOutcome {
    /// Platform backend accepted the post.
    Posted,
    /// Backend refused (permission/channel/no backend or
    /// silent coalesce); backend bool cannot distinguish.
    NotPosted,
    /// Worker gone at enqueue or backend panicked.
    WorkerUnavailable,
}

/// One local-notification operation for the serial worker.
enum NotifyOp {
    Request(
        NotificationRequest,
        Option<mpsc::Sender<NotificationPostOutcome>>,
    ),
    MissedCall(
        MissedCallRequest,
        Option<mpsc::Sender<NotificationPostOutcome>>,
    ),
    /// Ringing-call post with a result ack: the caller must
    /// know whether the post actually landed, or a failed
    /// post is gated as shown for the whole ring window.
    IncomingCall(IncomingCallRequest, mpsc::Sender<bool>),
    CancelIncomingCall,
    CancelConversation(String),
    CancelContactRequest(String),
    CancelMissedCall(String),
    CancelAllMissedCalls,
}

/// The push manager: our registration, peers' endpoints, the
/// local notifier, the ringtone controller, and the throttled
/// wake sender. Everything is internally synchronised; the app
/// holds it behind an `Arc` and calls it from the node task, the
/// UI thread, and the push-event forwarder alike.
///
/// The manager never touches the store or the node directly:
/// the app feeds it peer endpoints (`set_peer_endpoint`), our
/// endpoint id (`wake_peer` takes the local id as an
/// argument), and a [`PushStatePersister`] for the encrypted
/// store, and reads our registration out of it
/// (`our_endpoint`) to publish in invites and the DHT record.
pub struct PushManager {
    persist: PushStatePersister,
    state: Mutex<PushState>,
    peers: Mutex<HashMap<String, PushEndpoint>>,
    /// Last wake attempt per peer: (when, succeeded). The
    /// throttle interval depends on the outcome.
    last_ping: Mutex<HashMap<String, (Instant, bool)>>,
    http: reqwest::Client,
    /// Serialised local-notification operations. Every
    /// notify/cancel used to spawn its own thread, so a
    /// cancel issued after a notify (chat opened right after
    /// a message landed) could run first and the stale
    /// notification then reappeared in the shade. One worker
    /// thread applies operations in call order.
    notify_tx: mpsc::Sender<NotifyOp>,
    ringtone: RingtoneController,
    /// slice10: wake-kind metadata mode (Settings). Distinct
    /// by default; opaque collapses every wake to one kind.
    wake_kind_mode: Mutex<WakeKindMode>,
    /// slice6: last wake attempt (when, kind, outcome) for the
    /// visible push diagnostics line. No peer id / token / URL
    /// is kept here, so the summary can never leak one.
    last_wake: Mutex<Option<(Instant, WakeKind, WakeOutcome)>>,
    last_wake_by_peer: Mutex<HashMap<String, (Instant, WakeBlocker)>>,
}

impl PushManager {
    /// Build a manager for `data_dir`, loading any saved push
    /// state. The notifier / ringtone player are the platform
    /// backends (Android JNI in `aether-app`, `notify-send` /
    /// no-op elsewhere).
    #[must_use]
    pub fn new(
        data_dir: &std::path::Path,
        notifier: Arc<dyn LocalNotifier>,
        ringtone_player: Arc<dyn RingtonePlayer>,
    ) -> Self {
        let state = load_push_state(data_dir).unwrap_or_default();
        let data_dir = data_dir.to_path_buf();
        Self::new_with_state(
            state,
            Arc::new(move |state| save_push_state(&data_dir, state)),
            notifier,
            ringtone_player,
        )
    }

    /// Build a manager from an already-loaded `state`, persisting
    /// every mutation through `persist` (the app's encrypted
    /// store — no plaintext `push-state.json` is written).
    #[must_use]
    pub fn new_with_state(
        state: PushState,
        persist: PushStatePersister,
        notifier: Arc<dyn LocalNotifier>,
        ringtone_player: Arc<dyn RingtonePlayer>,
    ) -> Self {
        // The wake-ping client gets a hard 10 s timeout: a hung
        // distributor must never stall the queue-flush loop (or
        // the FCM sender) indefinitely. A request that times out
        // surfaces as `WakeOutcome::Failed` and the message stays
        // queued for the next flush.
        let http = reqwest::Client::builder()
            // Peer-supplied endpoint: never follow redirects
            // (a hostile contact could bounce the wake POST
            // onto a LAN service; external-handoffs audit).
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let (notify_tx, notify_rx) = mpsc::channel::<NotifyOp>();
        std::thread::spawn(move || {
            while let Ok(op) = notify_rx.recv() {
                // A panicking platform backend must not kill
                // the worker and silently drop every later
                // notification.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match op {
                    NotifyOp::Request(request, ack) => {
                        // A refused post (POST_NOTIFICATIONS
                        // denied / channel off) must not read
                        // as shown: log it, so a PendingIncoming
                        // request with no shade surface is
                        // diagnosable and the duplicate-frame
                        // re-notify is the retry.
                        let posted = notifier.notify_request(&request);
                        if !posted {
                            eprintln!(
                                "aether-push: local notification not posted \
                                 kind={:?} (permission/channel/backend)",
                                request.kind
                            );
                        }
                        if let Some(ack) = ack {
                            let _ = ack.send(if posted {
                                NotificationPostOutcome::Posted
                            } else {
                                NotificationPostOutcome::NotPosted
                            });
                        }
                    }
                    NotifyOp::MissedCall(request, ack) => {
                        let posted = notifier.notify_missed_call(&request);
                        if let Some(ack) = ack {
                            let _ = ack.send(if posted {
                                NotificationPostOutcome::Posted
                            } else {
                                NotificationPostOutcome::NotPosted
                            });
                        }
                    }
                    NotifyOp::IncomingCall(request, ack) => {
                        let posted = notifier.notify_incoming_call(&request);
                        let _ = ack.send(posted);
                    }
                    NotifyOp::CancelIncomingCall => {
                        let _ = notifier.cancel_incoming_call();
                    }
                    NotifyOp::CancelConversation(id) => {
                        let _ = notifier.cancel_conversation(&id);
                    }
                    NotifyOp::CancelContactRequest(id) => {
                        let _ = notifier.cancel_contact_request(&id);
                    }
                    NotifyOp::CancelMissedCall(key) => {
                        let _ = notifier.cancel_missed_call(&key);
                    }
                    NotifyOp::CancelAllMissedCalls => {
                        let _ = notifier.cancel_all_missed_calls();
                    }
                }));
            }
        });
        Self {
            persist,
            state: Mutex::new(state),
            peers: Mutex::new(HashMap::new()),
            last_ping: Mutex::new(HashMap::new()),
            http,
            notify_tx,
            ringtone: RingtoneController::new(ringtone_player),
            wake_kind_mode: Mutex::new(WakeKindMode::Distinct),
            last_wake: Mutex::new(None),
            last_wake_by_peer: Mutex::new(HashMap::new()),
        }
    }

    /// The ringtone controller (incoming calls).
    #[must_use]
    pub fn ringtone(&self) -> &RingtoneController {
        &self.ringtone
    }

    /// Our current push endpoint for publication, if registered.
    #[must_use]
    pub fn our_endpoint(&self) -> Option<PushEndpoint> {
        self.state
            .lock()
            .ok()
            .and_then(|guard| guard.our_endpoint())
    }

    /// Whether we hold a `UnifiedPush` registration.
    #[must_use]
    pub fn is_registered(&self) -> bool {
        self.state.lock().is_ok_and(|guard| guard.is_registered())
    }

    /// Our `UnifiedPush` registration, for status text:
    /// (distributor package, endpoint URL).
    #[must_use]
    pub fn unifiedpush_registration(&self) -> Option<(String, aether_crypto::SecretString)> {
        self.state.lock().ok().and_then(|guard| {
            match (&guard.unifiedpush_distributor, &guard.unifiedpush_endpoint) {
                (Some(distributor), Some(endpoint)) => {
                    Some((distributor.clone(), endpoint.clone()))
                }
                _ => None,
            }
        })
    }

    /// Human push status for the Settings page. Never contains a
    /// token or a full capability URL.
    #[must_use]
    pub fn status_text(&self, notifications_enabled: bool) -> String {
        if !notifications_enabled {
            return "Push notifications are off — turn on notifications to register with a push distributor.".to_string();
        }
        // slice6: report BOTH wake paths. The old text returned
        // on the first registered path, so "registered with
        // Google Play services" hid a dead UnifiedPush publish
        // and the embedded line hid a GMS token that never
        // arrived (the killed-app wake path) — diagnostics
        // looked healthy while wake was broken.
        // Route A honesty: GMS WebPush is NOT Firebase FCM.
        // Conflating them ("FCM/GMS registered") hid that no
        // Firebase project/SDK exists in this build. Name both
        // paths separately, always.
        let gms = if self.gms_registered() {
            "Google push (GMS WebPush, no Firebase project): registered, endpoint shared only with accepted contacts"
        } else {
            "Google push (GMS WebPush, no Firebase project): registering automatically (no token yet)"
        };
        let fcm = if self.fcm_registered() {
            "Firebase FCM: token registered (peers still need the project credential to wake it)"
        } else {
            "Firebase FCM: config packaged (aethermesh-938a2) but Firebase SDK not in APK (cargo-apk2 cannot package the AAR; CI dex injection pending), so no FCM token yet; GMS WebPush above is the Google wake path"
        };
        let unified = match self.unifiedpush_registration() {
            Some((distributor, _)) if distributor == crate::EMBEDDED_DISTRIBUTOR => {
                "built-in push: auto-registered, endpoint published in DHT record + invite"
                    .to_string()
            }
            Some((distributor, _)) => format!(
                "UnifiedPush distributor {distributor}: registered, endpoint published in DHT record + invite"
            ),
            None => "UnifiedPush/built-in push: registering automatically".to_string(),
        };
        format!(
            "Push: {gms}; {fcm}; {unified}. Wake pings carry only your endpoint id, never message content."
        )
    }

    /// Whether Play services has issued us a GMS token.
    #[must_use]
    pub fn gms_registered(&self) -> bool {
        // A stored token + keys is not enough: corrupt keys or
        // an unusable token must not report push healthy while
        // no endpoint can actually be formed/shared.
        self.state
            .lock()
            .is_ok_and(|guard| guard.our_gms_endpoint().is_some())
    }

    /// Our GMS registration material for the Java glue:
    /// (VAPID public key base64url, subtype). Generates and
    /// persists keys + subtype on first call — registration is
    /// fully automatic, there is no user setup step.
    ///
    /// # Errors
    ///
    /// Returns an error when key generation or persistence fails.
    ///
    /// # Panics
    ///
    /// Panics if GMS keys or the subtype are unexpectedly absent
    /// after the preceding checks.
    pub fn gms_registration_material(&self) -> Result<(String, String), PushError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PushError::InvalidEndpoint("push state lock poisoned".to_string()))?;
        if guard.gms_keys().is_none() || guard.gms_subtype.is_none() {
            let keys = crate::GmsKeys::generate()?;
            let subtype = format!("wp:{}", Uuid::new_v4());
            guard.set_gms_keys(&keys, &subtype);
            let state = guard.clone();
            drop(guard);
            (self.persist)(&state)?;
            return Ok((keys.vapid_public_b64url()?, subtype));
        }
        let keys = guard.gms_keys().expect("checked above");
        let subtype = guard.gms_subtype.clone().expect("checked above");
        Ok((keys.vapid_public_b64url()?, subtype))
    }

    /// Record the GMS token Play services issued; returns our
    /// GMS endpoint for accepted contacts (session/contact
    /// record only, never public carriers).
    ///
    /// # Errors
    ///
    /// Returns an error when the token is malformed, keys are
    /// missing, or persistence fails.
    pub fn set_gms_token(&self, token: &str) -> Result<PushEndpoint, PushError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PushError::InvalidEndpoint("push state lock poisoned".to_string()))?;
        // Validate under the lock and roll back on failure:
        // the old order stored the token unconditionally, so
        // one malformed REGISTRATION answer poisoned the
        // in-memory state (registered-looking, no usable
        // endpoint) and clobbered a previously good token
        // until the next successful registration.
        let previous = guard.gms_token.clone();
        guard.gms_token = Some(token.into());
        let Some(endpoint) = guard.our_gms_endpoint() else {
            guard.gms_token = previous;
            return Err(PushError::InvalidEndpoint(
                "GMS token/keys do not form a valid endpoint".to_string(),
            ));
        };
        let state = guard.clone();
        drop(guard);
        if let Err(e) = (self.persist)(&state) {
            // Roll back so memory never claims a registration
            // a restart would not see — but only if the stored
            // token is still the one that failed to persist; a
            // newer registration may have landed meanwhile and
            // must not be clobbered by this one's failure.
            if let Ok(mut guard) = self.state.lock()
                && guard
                    .gms_token
                    .as_ref()
                    .is_some_and(|stored| stored.expose_secret() == token)
            {
                guard.gms_token = previous;
            }
            return Err(e);
        }
        Ok(endpoint)
    }

    /// Whether a Firebase FCM token is stored. False in every
    /// build without `assets/firebase.properties` + a
    /// CI-dex-injected Firebase SDK (see `fcm::FCM_GAP`); the
    /// Settings line must say "not configured", never imply a
    /// registration is merely pending.
    #[must_use]
    pub fn fcm_registered(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|guard| guard.our_fcm_endpoint().is_some())
    }

    /// Our Firebase FCM endpoint, if a token was minted.
    #[must_use]
    pub fn our_fcm_endpoint(&self) -> Option<PushEndpoint> {
        self.state
            .lock()
            .ok()
            .and_then(|guard| guard.our_fcm_endpoint())
    }

    /// Record the Firebase FCM token the SDK minted; returns
    /// our FCM endpoint. Mirrors [`Self::set_gms_token`]:
    /// validate under the lock, roll back on any failure, so
    /// one malformed answer never poisons or clobbers a good
    /// registration. Only reachable when the config-conditional
    /// Firebase stub actually obtained a token — it never
    /// fabricates one.
    ///
    /// # Errors
    ///
    /// Returns an error when the project id / token pair is
    /// malformed or persistence fails.
    pub fn set_fcm_token(&self, project_id: &str, token: &str) -> Result<PushEndpoint, PushError> {
        PushEndpoint::validate_fcm(project_id, token)?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PushError::InvalidEndpoint("push state lock poisoned".to_string()))?;
        let previous_project = guard.fcm_project_id.clone();
        let previous_token = guard.fcm_token.clone();
        guard.set_fcm(project_id, token);
        let Some(endpoint) = guard.our_fcm_endpoint() else {
            guard.fcm_project_id = previous_project;
            guard.fcm_token = previous_token;
            return Err(PushError::InvalidEndpoint(
                "FCM project/token do not form a publishable endpoint".to_string(),
            ));
        };
        let state = guard.clone();
        drop(guard);
        if let Err(e) = (self.persist)(&state) {
            if let Ok(mut guard) = self.state.lock()
                && guard
                    .fcm_token
                    .as_ref()
                    .is_some_and(|stored| stored.expose_secret() == token)
            {
                guard.fcm_project_id = previous_project;
                guard.fcm_token = previous_token;
            }
            return Err(e);
        }
        Ok(endpoint)
    }

    /// Clear the Firebase FCM registration and persist
    /// (notifications off).
    ///
    /// # Errors
    ///
    /// Returns an error when persistence fails.
    pub fn clear_fcm_registration(&self) -> Result<(), PushError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PushError::InvalidEndpoint("push state lock poisoned".to_string()))?;
        guard.clear_fcm();
        let state = guard.clone();
        drop(guard);
        (self.persist)(&state)
    }

    /// Our endpoint that may be shared before acceptance
    /// (invite / DHT / identity record), gated by
    /// [`PushEndpoint::is_first_contact_shareable`]: the
    /// UnifiedPush/embedded endpoint, or an FCM endpoint when
    /// no UnifiedPush one exists. Never the GMS endpoint —
    /// its wake keys are accepted-contacts-only.
    #[must_use]
    pub fn first_contact_shareable_endpoint(&self) -> Option<PushEndpoint> {
        // Invite carrier: GMS first (only it wakes a killed
        // phone pre-acceptance), then the public endpoint.
        // Never use this for DHT publication — that path
        // stays `our_endpoint()` and cannot encode GMS.
        self.our_gms_endpoint()
            .or_else(|| self.our_endpoint())
            .filter(PushEndpoint::is_first_contact_shareable)
    }

    /// Our GMS endpoint for accepted contacts, if registered.
    #[must_use]
    pub fn our_gms_endpoint(&self) -> Option<PushEndpoint> {
        self.state
            .lock()
            .ok()
            .and_then(|guard| guard.our_gms_endpoint())
    }

    /// slice10: set the wake-kind metadata mode from
    /// Settings (applies to the next ping; in-flight pings
    /// keep the kind they were encoded with).
    pub fn set_wake_kind_mode(&self, mode: WakeKindMode) {
        if let Ok(mut guard) = self.wake_kind_mode.lock() {
            *guard = mode;
        }
    }

    /// slice10: current wake-kind metadata mode.
    #[must_use]
    pub fn wake_kind_mode(&self) -> WakeKindMode {
        self.wake_kind_mode
            .lock()
            .map_or(WakeKindMode::Distinct, |guard| *guard)
    }

    /// slice10: current endpoint generation (rotation
    /// counter carried in exchange frames).
    #[must_use]
    pub fn endpoint_generation(&self) -> u64 {
        // Floor of 1 (slice10 completion): generation 0 meant
        // both "never exchanged" and a real first exchange,
        // so a peer holding generation 0 dropped every later
        // generation-0 frame. The first real exchange is 1.
        self.state
            .lock()
            .map_or(1, |guard| guard.endpoint_generation.max(1))
    }

    /// slice10: bump + persist the endpoint generation after
    /// a rotation; returns the new generation for the
    /// re-exchange frame.
    ///
    /// # Errors
    /// When persistence fails (the in-memory generation has
    /// still moved; the periodic re-exchange retries).
    pub fn bump_endpoint_generation(&self) -> Result<u64, PushError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PushError::InvalidEndpoint("push state lock poisoned".to_string()))?;
        guard.endpoint_generation = guard.endpoint_generation.max(1).saturating_add(1);
        let generation = guard.endpoint_generation;
        let state = guard.clone();
        drop(guard);
        (self.persist)(&state)?;
        Ok(generation)
    }

    /// Decrypt a GMS-delivered `rawData` body into a wake ping
    /// (sender id + kind). `None` for anything that does not
    /// decrypt under our subscription keys or is not a ping.
    #[must_use]
    pub fn on_gms_wake(&self, raw_data: &[u8]) -> Option<(String, WakeKind)> {
        let keys = self.state.lock().ok()?.gms_keys()?;
        WakePing::decode_kind(&keys.decrypt(raw_data)?)
    }

    /// Clear GMS state (notifications off) and persist.
    ///
    /// # Errors
    ///
    /// Returns an error when persistence fails.
    pub fn clear_gms_registration(&self) -> Result<(), PushError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PushError::InvalidEndpoint("push state lock poisoned".to_string()))?;
        guard.clear_gms();
        let state = guard.clone();
        drop(guard);
        (self.persist)(&state)
    }

    /// Record a successful `UnifiedPush` registration and persist
    /// it. Returns the endpoint to publish, for the caller to
    /// put in the invite / DHT record.
    ///
    /// # Errors
    ///
    /// Returns an error when the endpoint URL is not a valid
    /// http(s) `UnifiedPush` URL, or when the push state cannot
    /// be persisted.
    pub fn set_unifiedpush_registration(
        &self,
        token: &str,
        distributor: &str,
        endpoint: &str,
    ) -> Result<PushEndpoint, PushError> {
        PushEndpoint::validate_unifiedpush_url(endpoint)?;
        let endpoint = PushEndpoint::UnifiedPush {
            url: endpoint.into(),
        };
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PushError::InvalidEndpoint("push state lock poisoned".to_string()))?;
        guard.set_unifiedpush(token, distributor, endpoint_url(&endpoint));
        let state = guard.clone();
        drop(guard);
        (self.persist)(&state)?;
        Ok(endpoint)
    }

    /// Record a `UnifiedPush` registration *attempt* (token +
    /// distributor, no endpoint yet) and persist it, so the
    /// receiver can verify the distributor's answer and the next
    /// launch re-registers with the same token.
    ///
    /// # Errors
    ///
    /// Returns an error when the push state cannot be persisted.
    pub fn note_registration_started(
        &self,
        token: &str,
        distributor: &str,
    ) -> Result<(), PushError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PushError::InvalidEndpoint("push state lock poisoned".to_string()))?;
        guard.set_unifiedpush_pending(token, distributor);
        let state = guard.clone();
        drop(guard);
        (self.persist)(&state)?;
        Ok(())
    }

    /// Our current registration token, if a registration was
    /// attempted or completed.
    #[must_use]
    pub fn registration_token(&self) -> Option<aether_crypto::SecretString> {
        self.state
            .lock()
            .ok()
            .and_then(|guard| guard.unifiedpush_token.clone())
    }

    /// The distributor we registered (or are registering) with.
    #[must_use]
    pub fn registration_distributor(&self) -> Option<String> {
        self.state
            .lock()
            .ok()
            .and_then(|guard| guard.unifiedpush_distributor.clone())
    }

    /// Clear the registration token and endpoint after a
    /// `REGISTRATION_FAILED` (the token MUST change before the
    /// next attempt) and persist the change. The distributor is
    /// kept for the retry.
    ///
    /// # Errors
    ///
    /// Returns an error when the push state cannot be persisted.
    pub fn clear_registration_token(&self) -> Result<(), PushError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PushError::InvalidEndpoint("push state lock poisoned".to_string()))?;
        guard.clear_unifiedpush_token();
        let state = guard.clone();
        drop(guard);
        (self.persist)(&state)?;
        Ok(())
    }

    /// Clear our `UnifiedPush` registration (unregistered, or the
    /// distributor dropped us) and persist the change.
    ///
    /// # Errors
    ///
    /// Returns an error when the push state cannot be persisted.
    pub fn clear_unifiedpush_registration(&self) -> Result<(), PushError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PushError::InvalidEndpoint("push state lock poisoned".to_string()))?;
        guard.clear_unifiedpush();
        let state = guard.clone();
        drop(guard);
        (self.persist)(&state)?;
        Ok(())
    }

    /// Remember a peer's push endpoint (learned from their invite
    /// or DHT record). The app persists it on the contact record;
    /// this cache is the in-memory copy the wake sender reads.
    pub fn set_peer_endpoint(&self, peer_id: &str, endpoint: PushEndpoint) {
        // slice6 (end-to-end audit): one slot per peer, learned
        // from two carriers with different power — the public
        // DHT/invite UnifiedPush endpoint (cannot wake a killed
        // app via the embedded fallback) and the GMS endpoint
        // exchanged inside the encrypted session (the FCM path
        // that can). Last-writer-wins meant every DHT lookup
        // silently downgraded an accepted contact from GMS to
        // the embedded endpoint, in cache AND (via the app's
        // note path) on the persisted contact record. Public
        // learns therefore never downgrade: GMS > UnifiedPush >
        // FCM-project (never auto-woken). The authoritative
        // exchange path uses `replace_peer_endpoint`.
        if let Ok(mut guard) = self.peers.lock() {
            let downgrade = guard
                .get(peer_id)
                .is_some_and(|held| endpoint_rank(held) > endpoint_rank(&endpoint));
            if !downgrade {
                let changed = guard.get(peer_id) != Some(&endpoint);
                guard.insert(peer_id.to_string(), endpoint);
                drop(guard);
                if changed && let Ok(mut wake) = self.last_wake_by_peer.lock() {
                    wake.remove(peer_id);
                }
            }
        }
    }

    /// Authoritative peer-endpoint replace (slice6): the
    /// endpoint-exchange frame from an accepted contact is the
    /// owner stating their current endpoint, so it replaces
    /// even a higher-ranked held endpoint (GMS turned off,
    /// UnifiedPush now current). Public DHT/invite learns must
    /// use [`Self::set_peer_endpoint`] instead.
    pub fn replace_peer_endpoint(&self, peer_id: &str, endpoint: PushEndpoint) {
        if let Ok(mut guard) = self.peers.lock() {
            guard.insert(peer_id.to_string(), endpoint);
        }
        if let Ok(mut guard) = self.last_wake_by_peer.lock() {
            guard.remove(peer_id);
        }
    }

    /// Held peer endpoints by kind (GMS, UnifiedPush, FCM) for
    /// the visible diagnostics line — counts only, no ids.
    #[must_use]
    pub fn peer_endpoint_counts(&self) -> (usize, usize, usize) {
        let Ok(guard) = self.peers.lock() else {
            return (0, 0, 0);
        };
        let mut counts = (0usize, 0usize, 0usize);
        for endpoint in guard.values() {
            match endpoint {
                PushEndpoint::Gms { .. } => counts.0 += 1,
                PushEndpoint::UnifiedPush { .. } => counts.1 += 1,
                PushEndpoint::Fcm { .. } => counts.2 += 1,
            }
        }
        counts
    }

    fn record_wake(&self, kind: WakeKind, outcome: &WakeOutcome) {
        if let Ok(mut guard) = self.last_wake.lock() {
            *guard = Some((Instant::now(), kind, outcome.clone()));
        }
    }

    /// Last wake attempt as a safe diagnostics summary
    /// (kind + outcome + age; never a peer id, token, URL, or
    /// raw error — HTTP errors can embed the endpoint URL).
    #[must_use]
    pub fn last_wake_summary(&self) -> Option<String> {
        let guard = self.last_wake.lock().ok()?;
        let (when, kind, outcome) = guard.as_ref()?;
        let kind = match kind {
            WakeKind::Message => "message",
            WakeKind::Call => "call",
            WakeKind::FirstContact => "first-contact",
            WakeKind::Transfer => "transfer",
        };
        let outcome = match outcome {
            WakeOutcome::Pinged => "ping sent".to_string(),
            WakeOutcome::NoEndpoint => "no peer endpoint known".to_string(),
            WakeOutcome::Throttled => "throttled (recent ping)".to_string(),
            WakeOutcome::FcmNeedsCredentials => {
                "FCM project endpoint needs credentials".to_string()
            }
            WakeOutcome::Failed(reason) => match http_status_in(reason) {
                Some(status) => format!("failed (HTTP {status})"),
                None => "failed".to_string(),
            },
        };
        Some(format!(
            "last wake: {kind} {outcome}, {}s ago",
            when.elapsed().as_secs()
        ))
    }

    /// Forget a peer's push endpoint (contact removed, or the
    /// peer unregistered).
    pub fn remove_peer_endpoint(&self, peer_id: &str) {
        if let Ok(mut guard) = self.peers.lock() {
            guard.remove(peer_id);
        }
        if let Ok(mut guard) = self.last_ping.lock() {
            guard.remove(peer_id);
        }
        if let Ok(mut guard) = self.last_wake_by_peer.lock() {
            guard.remove(peer_id);
        }
    }

    /// A peer's known push endpoint, if any.
    #[must_use]
    pub fn peer_endpoint(&self, peer_id: &str) -> Option<PushEndpoint> {
        self.peers.lock().ok()?.get(peer_id).cloned()
    }

    /// Show a message notification through the platform notifier.
    /// Queued on the serial notification worker: the notifier
    /// may spawn a process (`notify-send`) or attach a JNI
    /// thread, and the caller (the node task) must never block
    /// on it — but notify/cancel order is preserved.
    /// `title` is the sender / group name, `body` the generic
    /// "New message" line — never message content.
    pub fn notify_message(&self, title: &str, body: &str, conversation_id: Uuid) {
        self.notify_request(NotificationRequest::plain(
            title,
            body,
            &conversation_id.to_string(),
        ));
    }

    /// Show a full Signal-style notification (per-conversation,
    /// grouped, Reply / Mark-as-read actions). Same threading
    /// rule as [`Self::notify_message`]: never block the caller.
    pub fn notify_request(&self, request: NotificationRequest) {
        let _ = self.notify_tx.send(NotifyOp::Request(request, None));
    }

    /// Like [`Self::notify_request`] with a typed ack
    /// receiver. Never blocks; callers must not gate
    /// processed bookkeeping on the outcome.
    #[must_use]
    pub fn notify_request_acked(
        &self,
        request: NotificationRequest,
    ) -> mpsc::Receiver<NotificationPostOutcome> {
        let (ack_tx, ack_rx) = mpsc::channel();
        if let Err(mpsc::SendError(NotifyOp::Request(_, Some(ack)))) = self
            .notify_tx
            .send(NotifyOp::Request(request, Some(ack_tx)))
        {
            let _ = ack.send(NotificationPostOutcome::WorkerUnavailable);
        }
        ack_rx
    }

    /// Show a missed-call notification (Call back / Message
    /// actions on Android). Same threading rule as
    /// [`Self::notify_message`]: never block the caller.
    pub fn notify_missed_call(&self, request: MissedCallRequest) {
        let _ = self.notify_tx.send(NotifyOp::MissedCall(request, None));
    }

    /// Like [`Self::notify_missed_call`] with a typed ack.
    #[must_use]
    pub fn notify_missed_call_acked(
        &self,
        request: MissedCallRequest,
    ) -> mpsc::Receiver<NotificationPostOutcome> {
        let (ack_tx, ack_rx) = mpsc::channel();
        if let Err(mpsc::SendError(NotifyOp::MissedCall(_, Some(ack)))) = self
            .notify_tx
            .send(NotifyOp::MissedCall(request, Some(ack_tx)))
        {
            let _ = ack.send(NotificationPostOutcome::WorkerUnavailable);
        }
        ack_rx
    }

    /// Show the ringing incoming-call notification
    /// (Android `CallStyle` + full-screen intent). The
    /// serial worker keeps post/cancel order exact against
    /// the missed-call notification that follows an
    /// unanswered ring, and the ack reports whether the
    /// platform post actually landed: `false` (worker gone,
    /// post refused, or no ack within a second) means the
    /// caller must retry while the call still rings instead
    /// of gating the ring as notified. A late post after a
    /// timeout is harmless — the retry replaces the same
    /// notification id in place.
    #[must_use]
    pub fn notify_incoming_call(&self, request: IncomingCallRequest) -> bool {
        let (ack_tx, ack_rx) = mpsc::channel::<bool>();
        if self
            .notify_tx
            .send(NotifyOp::IncomingCall(request, ack_tx))
            .is_err()
        {
            return false;
        }
        ack_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .unwrap_or(false)
    }

    /// Cancel the ringing incoming-call notification (the
    /// call settled: answered, declined, hung up, expired,
    /// or the app came to the foreground).
    pub fn cancel_incoming_call(&self) {
        let _ = self.notify_tx.send(NotifyOp::CancelIncomingCall);
    }

    /// Cancel one caller / group's missed-call notification
    /// (called back, record deleted, call completed).
    pub fn cancel_missed_call(&self, key: String) {
        let _ = self.notify_tx.send(NotifyOp::CancelMissedCall(key));
    }

    /// Cancel every missed-call notification (Calls tab
    /// opened, history cleared).
    pub fn cancel_all_missed_calls(&self) {
        let _ = self.notify_tx.send(NotifyOp::CancelAllMissedCalls);
    }

    /// Cancel one conversation's notification (chat opened,
    /// marked read from the shade, or replied to).
    pub fn cancel_notification(&self, conversation_id: Uuid) {
        let _ = self
            .notify_tx
            .send(NotifyOp::CancelConversation(conversation_id.to_string()));
    }

    /// Cancel one contact-request notification (request
    /// accepted / declined, in-app or from the shade).
    pub fn cancel_contact_request_notification(&self, conversation_id: &str) {
        let _ = self
            .notify_tx
            .send(NotifyOp::CancelContactRequest(conversation_id.to_string()));
    }

    /// Wake a peer whose messages are queued: POST the opaque
    /// ping to their distributor endpoint. Throttled to one
    /// successful ping per peer per [`WAKE_PING_MIN_INTERVAL`]
    /// (a failed ping may retry after
    /// [`WAKE_PING_RETRY_INTERVAL`]); FCM endpoints are never
    /// woken automatically (see [`WakeOutcome`]).
    /// `local_endpoint_id_hex` is our own endpoint id, which the
    /// ping carries so the recipient knows who to fetch from.
    pub async fn wake_peer(&self, peer_id: &str, local_endpoint_id_hex: &str) -> WakeOutcome {
        self.wake_peer_kind(peer_id, local_endpoint_id_hex, WakeKind::Message)
            .await
    }

    /// Route A: wake a peer for a first-contact deposit
    /// (contact request / accept bootstrap) with the
    /// first-contact ping kind and its own throttle, so a
    /// message ping moments earlier cannot swallow the wake
    /// that makes a killed phone poll its first-contact
    /// inbox. Uses whatever endpoint is legitimately held for
    /// the peer: pre-acceptance that can only be the
    /// UnifiedPush/embedded endpoint learned from their
    /// invite/DHT record (the GMS endpoint is never shared
    /// pre-acceptance — see
    /// [`PushEndpoint::is_first_contact_shareable`]); after
    /// acceptance the exchanged GMS endpoint wakes the killed
    /// app. No endpoint / FCM-only endpoint is an honest
    /// no-op outcome, poll cadence still covers delivery.
    pub async fn wake_peer_first_contact(
        &self,
        peer_id: &str,
        local_endpoint_id_hex: &str,
    ) -> WakeOutcome {
        self.wake_peer_kind(peer_id, local_endpoint_id_hex, WakeKind::FirstContact)
            .await
    }

    /// Wake a peer for a live call: same POST, but the call
    /// ping kind (the callee's Java layer raises the app on
    /// it before Rust runs) and its own short throttle, so a
    /// message ping moments earlier can never swallow the
    /// only wake that would have rung a frozen/killed phone.
    pub async fn wake_peer_for_call(
        &self,
        peer_id: &str,
        local_endpoint_id_hex: &str,
    ) -> WakeOutcome {
        self.wake_peer_kind(peer_id, local_endpoint_id_hex, WakeKind::Call)
            .await
    }

    /// slice10 (for slice9): wake a peer for a pending file
    /// transfer (accept/resume/fetch could not reach the
    /// author live). Transfer-kind ping: opaque, names only
    /// this device, throttled separately from message/call
    /// wakes so a transfer retry cannot starve — or be
    /// starved by — message wakes.
    pub async fn wake_peer_for_transfer(
        &self,
        peer_id: &str,
        local_endpoint_id_hex: &str,
    ) -> WakeOutcome {
        self.wake_peer_kind(peer_id, local_endpoint_id_hex, WakeKind::Transfer)
            .await
    }

    /// slice10: wake a specific endpoint (key-watch: the
    /// lease endpoint, which may not be a stored peer
    /// endpoint) with an explicit kind. Same throttle,
    /// opaque-mode encoding and never-log-the-token rules as
    /// [`Self::wake_peer`]; `throttle_key` scopes the rate
    /// limit (owner fingerprint for key-watch).
    pub async fn wake_endpoint(
        &self,
        throttle_key: &str,
        endpoint: &PushEndpoint,
        local_endpoint_id_hex: &str,
        kind: WakeKind,
    ) -> WakeOutcome {
        self.wake_endpoint_kind(throttle_key, endpoint, local_endpoint_id_hex, kind)
            .await
    }

    async fn wake_peer_kind(
        &self,
        peer_id: &str,
        local_endpoint_id_hex: &str,
        kind: WakeKind,
    ) -> WakeOutcome {
        let Some(endpoint) = self.peer_endpoint(peer_id) else {
            self.record_wake(kind, &WakeOutcome::NoEndpoint);
            self.record_wake_blocker(peer_id, WakeBlocker::NoEndpoint);
            return WakeOutcome::NoEndpoint;
        };
        let outcome = self
            .wake_endpoint_kind(peer_id, &endpoint, local_endpoint_id_hex, kind)
            .await;
        match &outcome {
            WakeOutcome::Pinged => {
                if let Ok(mut guard) = self.last_wake_by_peer.lock() {
                    guard.remove(peer_id);
                }
            }
            WakeOutcome::FcmNeedsCredentials => {
                self.record_wake_blocker(peer_id, WakeBlocker::FcmNeedsCredentials);
            }
            WakeOutcome::Failed(reason) => {
                self.record_wake_blocker(
                    peer_id,
                    WakeBlocker::Failed {
                        http_status: http_status_in(reason),
                    },
                );
            }
            WakeOutcome::NoEndpoint | WakeOutcome::Throttled => {}
        }
        outcome
    }

    fn record_wake_blocker(&self, peer_id: &str, blocker: WakeBlocker) {
        if let Ok(mut guard) = self.last_wake_by_peer.lock() {
            guard.insert(peer_id.to_string(), (Instant::now(), blocker));
        }
    }

    /// Current wake blocker for a peer and its age.
    #[must_use]
    pub fn wake_blocker(&self, peer_id: &str) -> Option<(WakeBlocker, std::time::Duration)> {
        let guard = self.last_wake_by_peer.lock().ok()?;
        let (when, blocker) = guard.get(peer_id)?;
        Some((*blocker, when.elapsed()))
    }

    async fn wake_endpoint_kind(
        &self,
        peer_id: &str,
        endpoint: &PushEndpoint,
        local_endpoint_id_hex: &str,
        kind: WakeKind,
    ) -> WakeOutcome {
        // FCM project endpoints are never woken automatically
        // and never throttled: if the peer later shares a
        // UnifiedPush/GMS endpoint, the first ping must go out
        // immediately.
        if matches!(endpoint, PushEndpoint::Fcm { .. }) {
            self.record_wake(kind, &WakeOutcome::FcmNeedsCredentials);
            return WakeOutcome::FcmNeedsCredentials;
        }
        // Throttle state is per kind: message and call wakes
        // must not throttle each other.
        let throttle_key = match kind {
            WakeKind::Message => peer_id.to_string(),
            WakeKind::Call => format!("{peer_id}#call"),
            WakeKind::FirstContact => format!("{peer_id}#fc"),
            WakeKind::Transfer => format!("{peer_id}#transfer"),
        };
        let (min_interval, retry_interval) = match kind {
            WakeKind::Message | WakeKind::FirstContact | WakeKind::Transfer => {
                (WAKE_PING_MIN_INTERVAL, WAKE_PING_RETRY_INTERVAL)
            }
            WakeKind::Call => (CALL_WAKE_PING_MIN_INTERVAL, CALL_WAKE_PING_RETRY_INTERVAL),
        };
        if let Ok(guard) = self.last_ping.lock()
            && let Some((last, succeeded)) = guard.get(&throttle_key)
        {
            let interval = if *succeeded {
                min_interval
            } else {
                retry_interval
            };
            if last.elapsed() < interval {
                self.record_wake(kind, &WakeOutcome::Throttled);
                return WakeOutcome::Throttled;
            }
        }
        // slice10: opaque mode collapses the wire kind; the
        // throttle above still keys on the real kind so a
        // call wake is never swallowed by a message throttle.
        let wire_kind = self.wake_kind_mode().wire_kind(kind);
        let mut endpoint_gone = false;
        let outcome = match WakePing::encode_kind(local_endpoint_id_hex, wire_kind) {
            Some(ping) => {
                let result = match endpoint {
                    PushEndpoint::UnifiedPush { url } => {
                        UnifiedPushSender::new(self.http.clone())
                            .send_wake_ping(url, &ping)
                            .await
                    }
                    PushEndpoint::Gms {
                        token,
                        vapid_private,
                        subscription_public,
                        auth_secret,
                    } => {
                        crate::GmsSender::new(self.http.clone())
                            .send_wake_ping(
                                &crate::GmsWakeKeys {
                                    token: token.clone(),
                                    vapid_private: vapid_private.clone(),
                                    subscription_public: subscription_public.clone(),
                                    auth_secret: auth_secret.clone(),
                                },
                                &ping,
                                wire_kind,
                            )
                            .await
                    }
                    PushEndpoint::Fcm { .. } => unreachable!("returned above"),
                };
                match result {
                    Ok(()) => WakeOutcome::Pinged,
                    Err(PushError::Rejected { status, .. }) if status == 404 || status == 410 => {
                        // RFC 8030 / FCM: 404/410 means the
                        // subscription/token is gone (rotated,
                        // uninstalled, unregistered). Drop the
                        // cached endpoint instead of pinging a
                        // dead token on every flush forever;
                        // the owner's rotation re-exchange (or
                        // the next DHT/invite learn) installs
                        // the fresh one. Only drop when the
                        // cache still holds exactly the endpoint
                        // that failed — a rotation frame may
                        // have replaced it while the POST was in
                        // flight, and that newer endpoint must
                        // not be cleared by the old one's 410.
                        endpoint_gone = true;
                        if self.peer_endpoint(peer_id).as_ref() == Some(endpoint) {
                            self.remove_peer_endpoint(peer_id);
                        }
                        WakeOutcome::Failed(format!(
                            "push endpoint gone (HTTP {status}); dropped, awaiting re-exchange"
                        ))
                    }
                    Err(e) => WakeOutcome::Failed(e.to_string()),
                }
            }
            None => WakeOutcome::Failed("our endpoint id is not 64 hex characters".to_string()),
        };
        // A gone endpoint records no throttle: when the fresh
        // (rotated) endpoint is re-exchanged, its first ping
        // must go out immediately, not after a retry interval
        // earned by the dead token.
        self.record_wake(kind, &outcome);
        if !endpoint_gone && let Ok(mut guard) = self.last_ping.lock() {
            guard.insert(
                throttle_key,
                (Instant::now(), outcome == WakeOutcome::Pinged),
            );
        }
        outcome
    }

    /// Handle a wake ping received from a distributor: validate
    /// it and return the sender's endpoint id hex, so the app can
    /// dial them over P2P and fetch the queued message. Returns
    /// `None` for anything that is not a well-formed wake ping
    /// (spam POSTs to the endpoint, a distributor's health check,
    /// garbage) — those are ignored, never acted on.
    #[must_use]
    pub fn on_wake_ping(&self, bytes: &[u8]) -> Option<String> {
        WakePing::decode(bytes)
    }

    /// Like [`Self::on_wake_ping`], with the wake kind so a
    /// call wake can be logged / prioritised as such.
    #[must_use]
    pub fn on_wake_ping_kind(&self, bytes: &[u8]) -> Option<(String, WakeKind)> {
        WakePing::decode_kind(bytes)
    }
}

/// Wake power rank for peer-endpoint precedence (slice6):
/// GMS wakes a killed app, UnifiedPush wakes via a distributor
/// (embedded fallback cannot), an FCM project endpoint is never
/// auto-woken without the project credential.
fn endpoint_rank(endpoint: &PushEndpoint) -> u8 {
    match endpoint {
        PushEndpoint::Gms { .. } => 3,
        PushEndpoint::UnifiedPush { .. } => 2,
        PushEndpoint::Fcm { .. } => 1,
    }
}

/// First `HTTP <status>` in an error string, for the safe
/// diagnostics summary (the raw error may embed a URL).
fn http_status_in(reason: &str) -> Option<u16> {
    let rest = reason.split("HTTP ").nth(1)?;
    rest.chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .ok()
}

fn endpoint_url(endpoint: &PushEndpoint) -> &str {
    match endpoint {
        PushEndpoint::UnifiedPush { url } => url.expose_secret(),
        PushEndpoint::Fcm { .. } | PushEndpoint::Gms { .. } => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notifier::NoopNotifier;
    use crate::ringtone::NoopRingtone;
    use std::sync::Arc;

    fn manager_in(dir: &tempfile::TempDir) -> PushManager {
        PushManager::new(dir.path(), Arc::new(NoopNotifier), Arc::new(NoopRingtone))
    }

    #[test]
    fn notification_decision_matrix() {
        // (enabled, open, muted, blocked) -> show?
        let show = NotificationContext {
            notifications_enabled: true,
            ..NotificationContext::default()
        };
        assert!(should_notify(show));
        assert!(!should_notify(NotificationContext::default()));
        assert!(!should_notify(NotificationContext {
            notifications_enabled: true,
            conversation_open: true,
            ..NotificationContext::default()
        }));
        assert!(!should_notify(NotificationContext {
            notifications_enabled: true,
            muted: true,
            ..NotificationContext::default()
        }));
        assert!(!should_notify(NotificationContext {
            notifications_enabled: true,
            blocked: true,
            ..NotificationContext::default()
        }));
        assert_eq!(
            decide_notification(NotificationContext::default()),
            NotificationDecision::Suppress("notifications are off")
        );
        assert_eq!(
            decide_notification(NotificationContext {
                notifications_enabled: true,
                conversation_open: true,
                ..NotificationContext::default()
            }),
            NotificationDecision::Suppress("conversation is open")
        );
        assert_eq!(decide_notification(show), NotificationDecision::Show);
    }

    #[test]
    fn notification_operations_apply_in_call_order() {
        // Notify-then-cancel must never reorder: with the old
        // thread-per-operation design the cancel could win and
        // the stale notification reappeared afterwards.
        #[derive(Default)]
        struct Recording(Mutex<Vec<String>>);
        impl LocalNotifier for Recording {
            fn notify_request(&self, request: &NotificationRequest) -> bool {
                self.0
                    .lock()
                    .unwrap()
                    .push(format!("notify:{}", request.conversation_id));
                true
            }
            fn cancel_conversation(&self, conversation_id: &str) -> bool {
                self.0
                    .lock()
                    .unwrap()
                    .push(format!("cancel:{conversation_id}"));
                true
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let recording = Arc::new(Recording::default());
        let manager = PushManager::new(dir.path(), recording.clone(), Arc::new(NoopRingtone));
        let conversation = Uuid::now_v7();
        for _ in 0..50 {
            manager.notify_message("Aku", "New message", conversation);
            manager.cancel_notification(conversation);
        }
        // Wait for the serial worker to drain (bounded).
        for _ in 0..200 {
            if recording.0.lock().unwrap().len() == 100 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let ops = recording.0.lock().unwrap();
        assert_eq!(ops.len(), 100);
        for pair in ops.chunks(2) {
            assert!(pair[0].starts_with("notify:"), "{pair:?}");
            assert!(pair[1].starts_with("cancel:"), "{pair:?}");
        }
    }

    #[test]
    fn manager_registration_round_trip_through_state_file() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_in(&dir);
        assert!(!manager.is_registered());
        assert_eq!(manager.our_endpoint(), None);
        let endpoint = manager
            .set_unifiedpush_registration(
                "550e8400-e29b-41d4-a716-446655440000",
                "io.heckel.ntfy",
                "https://ntfy.example.com/aether-abc123",
            )
            .unwrap();
        assert_eq!(
            endpoint,
            PushEndpoint::UnifiedPush {
                url: "https://ntfy.example.com/aether-abc123".into(),
            }
        );
        assert!(manager.is_registered());
        // A fresh manager on the same directory reads it back.
        let manager2 = manager_in(&dir);
        assert!(manager2.is_registered());
        assert_eq!(manager2.our_endpoint(), Some(endpoint));
        manager2.clear_unifiedpush_registration().unwrap();
        assert!(!manager2.is_registered());
        assert_eq!(manager2.our_endpoint(), None);
    }

    #[test]
    fn status_text_never_leaks_the_endpoint_url() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_in(&dir);
        assert!(manager.status_text(false).contains("off"));
        assert!(
            manager
                .status_text(true)
                .contains("registering automatically")
        );
        manager
            .set_unifiedpush_registration(
                "550e8400-e29b-41d4-a716-446655440000",
                "io.heckel.ntfy",
                "https://ntfy.example.com/aether-secret-abc123",
            )
            .unwrap();
        let text = manager.status_text(true);
        assert!(text.contains("io.heckel.ntfy"));
        assert!(!text.contains("aether-secret-abc123"));
    }

    #[tokio::test]
    async fn wake_peer_throttles_and_reports_no_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_in(&dir);
        let local = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            manager.wake_peer("peer-without-endpoint", local).await,
            WakeOutcome::NoEndpoint
        );
        manager.set_peer_endpoint(
            "peer-fcm",
            PushEndpoint::Fcm {
                project_id: "proj".to_string(),
                token: "tok".into(),
            },
        );
        assert_eq!(
            manager.wake_peer("peer-fcm", local).await,
            WakeOutcome::FcmNeedsCredentials
        );
    }

    #[tokio::test]
    async fn wake_peer_pings_the_distributor_once_per_interval() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(0u32));
        let hits_server = Arc::clone(&hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = vec![0u8; 4096];
                let Ok(_) = socket.read(&mut buf).await else {
                    continue;
                };
                *hits_server.lock().unwrap() += 1;
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_in(&dir);
        manager.set_peer_endpoint(
            "peer-up",
            PushEndpoint::UnifiedPush {
                url: format!("http://{addr}/push/xyz").into(),
            },
        );
        let local = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            manager.wake_peer("peer-up", local).await,
            WakeOutcome::Pinged
        );
        // Second attempt inside the interval is throttled, not sent.
        assert_eq!(
            manager.wake_peer("peer-up", local).await,
            WakeOutcome::Throttled
        );
        assert_eq!(*hits.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn failed_wake_ping_retries_sooner_than_successful_one() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_in(&dir);
        let local = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        manager.set_peer_endpoint(
            "peer-up",
            PushEndpoint::UnifiedPush {
                url: "https://ntfy.example.com/topic".into(),
            },
        );
        // A success 31 s ago no longer throttles (30 s
        // interval); a success 10 s ago still does.
        manager.last_ping.lock().unwrap().insert(
            "peer-up".to_string(),
            (
                Instant::now().checked_sub(Duration::from_secs(10)).unwrap(),
                true,
            ),
        );
        assert_eq!(
            manager.wake_peer("peer-up", local).await,
            WakeOutcome::Throttled
        );
        // A failure 31 s ago does not (10 s retry): attempted
        // (and fails here only because nothing listens / no
        // network in the test sandbox — the point is it is not
        // throttled). A malformed local id proves the attempt
        // path without depending on the network.
        manager.last_ping.lock().unwrap().insert(
            "peer-up".to_string(),
            (
                Instant::now().checked_sub(Duration::from_secs(31)).unwrap(),
                false,
            ),
        );
        assert!(matches!(
            manager.wake_peer("peer-up", "not-hex").await,
            WakeOutcome::Failed(_)
        ));
    }

    #[tokio::test]
    async fn call_wake_is_not_throttled_by_a_message_wake() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_in(&dir);
        let local = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        manager.set_peer_endpoint(
            "peer-up",
            PushEndpoint::UnifiedPush {
                url: "https://ntfy.example.com/topic".into(),
            },
        );
        // A message ping succeeded just now: the message
        // throttle is active, but a call wake must still go
        // out (proved via the malformed-id failure path, no
        // network needed) instead of returning Throttled.
        manager
            .last_ping
            .lock()
            .unwrap()
            .insert("peer-up".to_string(), (Instant::now(), true));
        assert_eq!(
            manager.wake_peer("peer-up", local).await,
            WakeOutcome::Throttled
        );
        assert!(matches!(
            manager.wake_peer_for_call("peer-up", "not-hex").await,
            WakeOutcome::Failed(_)
        ));
        // And a successful call ping throttles only call wakes.
        manager
            .last_ping
            .lock()
            .unwrap()
            .insert("peer-up#call".to_string(), (Instant::now(), true));
        assert_eq!(
            manager.wake_peer_for_call("peer-up", local).await,
            WakeOutcome::Throttled
        );
    }

    #[test]
    fn bad_gms_token_never_poisons_or_clobbers_registration() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_in(&dir);
        let _ = manager.gms_registration_material().unwrap();
        // Malformed first token: nothing stored, not registered.
        assert!(manager.set_gms_token("bad token").is_err());
        assert!(!manager.gms_registered());
        assert_eq!(manager.our_gms_endpoint(), None);
        // A real (colon-bearing) token registers.
        let endpoint = manager
            .set_gms_token("instance123:APA91bFakeToken")
            .unwrap();
        assert!(manager.gms_registered());
        assert_eq!(manager.our_gms_endpoint(), Some(endpoint.clone()));
        // A later malformed answer must not clobber the good token.
        assert!(manager.set_gms_token("bad/token").is_err());
        assert!(manager.gms_registered());
        assert_eq!(manager.our_gms_endpoint(), Some(endpoint));
    }

    #[tokio::test]
    async fn gone_endpoint_is_dropped_not_pinged_forever() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = vec![0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_in(&dir);
        manager.set_peer_endpoint(
            "peer-dead",
            PushEndpoint::UnifiedPush {
                url: format!("http://{addr}/push/dead").into(),
            },
        );
        let local = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(matches!(
            manager.wake_peer("peer-dead", local).await,
            WakeOutcome::Failed(ref reason) if reason.contains("endpoint gone")
        ));
        // Dropped: the next flush does not ping the dead token.
        assert_eq!(manager.peer_endpoint("peer-dead"), None);
        assert_eq!(
            manager.wake_peer("peer-dead", local).await,
            WakeOutcome::NoEndpoint
        );
    }

    #[test]
    fn public_learn_never_downgrades_gms_peer_endpoint() {
        // slice6: DHT/invite UnifiedPush learn after the GMS
        // exchange must not evict the killed-app wake path;
        // the authoritative exchange replace still can.
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_in(&dir);
        let keys = crate::GmsKeys::generate().unwrap();
        let gms = PushEndpoint::Gms {
            token: "instance:APA91bFake".into(),
            vapid_private: keys.vapid_private.clone(),
            subscription_public: keys.subscription_public_b64url().unwrap(),
            auth_secret: keys.auth_secret.clone(),
        };
        let up = PushEndpoint::UnifiedPush {
            url: "https://ntfy.example.com/topic".into(),
        };
        manager.set_peer_endpoint("peer", up.clone());
        manager.set_peer_endpoint("peer", gms.clone());
        manager.set_peer_endpoint("peer", up.clone());
        assert_eq!(manager.peer_endpoint("peer"), Some(gms));
        assert_eq!(manager.peer_endpoint_counts(), (1, 0, 0));
        manager.replace_peer_endpoint("peer", up.clone());
        assert_eq!(manager.peer_endpoint("peer"), Some(up));
        assert_eq!(manager.peer_endpoint_counts(), (0, 1, 0));
    }

    #[tokio::test]
    async fn last_wake_summary_is_safe_and_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_in(&dir);
        assert_eq!(manager.last_wake_summary(), None);
        let local = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            manager.wake_peer("peer-without-endpoint", local).await,
            WakeOutcome::NoEndpoint
        );
        let summary = manager.last_wake_summary().unwrap();
        assert!(summary.contains("message"), "{summary}");
        assert!(summary.contains("no peer endpoint"), "{summary}");
        assert!(!summary.contains("peer-without-endpoint"), "{summary}");
        // Status reports both paths even with neither registered.
        let status = manager.status_text(true);
        assert!(status.contains("GMS WebPush"), "{status}");
        assert!(status.contains("Firebase SDK not in APK"), "{status}");
        assert!(status.contains("UnifiedPush"), "{status}");
    }

    #[test]
    fn fcm_token_writer_mirrors_gms_rollback_rules() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_in(&dir);
        assert!(!manager.fcm_registered());
        assert_eq!(manager.our_fcm_endpoint(), None);
        assert!(manager.status_text(true).contains("SDK not in APK"));
        // Malformed pairs store nothing.
        assert!(manager.set_fcm_token("bad:project", "tok").is_err());
        assert!(manager.set_fcm_token("aether-demo", "bad token").is_err());
        assert!(!manager.fcm_registered());
        // A real (colon-bearing) token registers + persists.
        let endpoint = manager
            .set_fcm_token("aether-demo", "instance123:APA91bFakeToken")
            .unwrap();
        assert!(manager.fcm_registered());
        assert_eq!(manager.our_fcm_endpoint(), Some(endpoint.clone()));
        assert_eq!(manager_in(&dir).our_fcm_endpoint(), Some(endpoint));
        // A later malformed answer must not clobber it.
        assert!(manager.set_fcm_token("aether-demo", "bad/token").is_err());
        assert!(manager.fcm_registered());
        // Clear (notifications off) removes it everywhere.
        manager.clear_fcm_registration().unwrap();
        assert!(!manager.fcm_registered());
        assert_eq!(manager_in(&dir).our_fcm_endpoint(), None);
    }

    #[tokio::test]
    async fn first_contact_wake_has_its_own_throttle() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_in(&dir);
        let local = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            manager.wake_peer_first_contact("peer-none", local).await,
            WakeOutcome::NoEndpoint
        );
        manager.set_peer_endpoint(
            "peer-up",
            PushEndpoint::UnifiedPush {
                url: "https://ntfy.example.com/topic".into(),
            },
        );
        // A message ping just succeeded: the first-contact
        // wake must still be attempted (proved via the
        // malformed-id failure path, no network needed).
        manager
            .last_ping
            .lock()
            .unwrap()
            .insert("peer-up".to_string(), (Instant::now(), true));
        assert!(matches!(
            manager.wake_peer_first_contact("peer-up", "not-hex").await,
            WakeOutcome::Failed(_)
        ));
        let summary = manager.last_wake_summary().unwrap();
        assert!(summary.contains("first-contact"), "{summary}");
    }

    #[test]
    fn wake_ping_handling_accepts_only_well_formed_pings() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager_in(&dir);
        let local = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let ping = WakePing::encode(local).unwrap();
        assert_eq!(manager.on_wake_ping(&ping).as_deref(), Some(local));
        assert_eq!(manager.on_wake_ping(b"spam").as_deref(), None);
        assert_eq!(manager.on_wake_ping(b"").as_deref(), None);
    }
}
