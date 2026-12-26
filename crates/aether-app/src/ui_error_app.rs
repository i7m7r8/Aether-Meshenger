//! slice15: typed UI errors, connectivity, queue surface, i18n core.
//!
//! Why this module exists: Rust-generated status/error text used
//! to be localised by string-matching English sentences
//! (`localise_ui_text_bn` in `lib.rs`). Any wording change, any
//! dynamic detail, any error the table had never seen leaked
//! English into BN mode or, worse, could be silently rewritten
//! into a different claim. The surfaces migrated here (retry
//! chip / session blocker, the main per-page error lines via
//! `show_error`, the connectivity banner and the global queued
//! surface) instead carry a typed `UiError` (alias
//! `StatusCause` for status surfaces): a stable machine code,
//! whether retrying can help, the one action the user can
//! take, and exhaustive EN/BN
//! arms — adding a variant without both translations does not
//! compile. Legacy free-text errors still arriving at
//! `show_error` are classified once at that boundary
//! (`UiError::classify_legacy`); anything unrecognised renders
//! as an honest generic with its code and the original detail
//! kept verbatim, never a guessed cause.
//!
//! i18n structure (slice15): strings this slice touches live in
//! one key -> locale table (`StringKey` / `localized`) on
//! the Rust side, mirrored key-for-key in `ui/strings.slint`
//! for the Slint side; a parity test ties the two together.
//! Extraction plan for the remaining ~900 keys: move each
//! surface's keys into this table as that surface is migrated
//! to typed errors, keep `strings.slint` generated-by-hand in
//! lockstep, and delete the corresponding string-match arms in
//! `localise_ui_text_bn` in the same change. Number/date
//! policy (single formatter, below): user-facing counts,
//! durations, clock times and dates use Bengali digits in BN
//! mode; machine codes, ids, versions and percent settings
//! stay Latin digits in both languages so screenshots and
//! support reports match byte-for-byte. RTL: EN and BN are
//! both LTR scripts, so no RTL mirroring is shipped or claimed;
//! adding an RTL locale requires layout mirroring work first
//! (see `docs/audit/accessibility-i18n-slice15.md`).
//!
//! Captions gap (honest): there is no speech-to-text in the
//! app, so voice/video notes and calls have no captions. Voice
//! chapters are pause markers, explicitly not a transcript.
//! Nothing here fabricates caption text.

use std::borrow::Cow;

// ---------------------------------------------------------------------------
// Locale seed (first run) — slice15
// ---------------------------------------------------------------------------

/// System values read once on first run (Android:
/// `Locale.getDefault().getLanguage()` +
/// `Configuration.fontScale`; see `android::system_locale_seed`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SystemSeed {
    /// BCP-47-ish language tag or bare language code, as the
    /// platform reported it (e.g. `"bn"`, `"bn-BD"`, `"en_US"`).
    pub language_tag: String,
    /// Android `Configuration.fontScale` (1.0 = default).
    pub font_scale: f32,
}

/// UI language for a system language tag: Bengali only when the
/// system actually says Bengali; every other language falls
/// back to English (the only other shipped locale) rather than
/// pretending to support it.
pub(crate) fn language_from_locale_tag(tag: &str) -> &'static str {
    let primary = tag
        .split(['-', '_'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if primary == "bn" { "bn" } else { "en" }
}

/// Font-scale buckets the Appearance setting offers.
pub(crate) const FONT_SCALE_BUCKETS: [u32; 7] = [85, 100, 115, 130, 150, 175, 200];

/// Snap a system font scale to the nearest offered bucket.
/// Non-finite / non-positive platform values mean "unknown"
/// and seed the default 100, never a wild scale.
pub(crate) fn font_scale_percent_from_system(scale: f32) -> u32 {
    if !scale.is_finite() || scale <= 0.0 {
        return 100;
    }
    let percent = scale * 100.0;
    FONT_SCALE_BUCKETS
        .into_iter()
        .min_by(|a, b| {
            let a = f32::from(u16::try_from(*a).unwrap_or(u16::MAX));
            let b = f32::from(u16::try_from(*b).unwrap_or(u16::MAX));
            (a - percent).abs().total_cmp(&(b - percent).abs())
        })
        .unwrap_or(100)
}

/// Resolve first-run language/font-scale: the system seed wins
/// only where the user has not made an in-app choice. Once
/// `*_chosen` is set (Settings tap, or a legacy settings file
/// that predates the markers), the stored value is kept
/// exactly, whatever the system later says.
pub(crate) fn resolve_seed(
    stored_language: &str,
    language_chosen: bool,
    stored_font_scale_percent: u32,
    font_scale_chosen: bool,
    seed: Option<&SystemSeed>,
) -> (String, u32) {
    let language = if language_chosen {
        stored_language.to_string()
    } else {
        seed.map_or_else(
            || stored_language.to_string(),
            |seed| language_from_locale_tag(&seed.language_tag).to_string(),
        )
    };
    let font_scale_percent = if font_scale_chosen {
        stored_font_scale_percent
    } else {
        seed.map_or(stored_font_scale_percent, |seed| {
            font_scale_percent_from_system(seed.font_scale)
        })
    };
    (language, font_scale_percent)
}

/// slice15 R4: legacy marker decision, independently per
/// marker. `None` = key absent from a stored settings file
/// (saved before markers existed): that value was what the
/// user was actually using, so it counts as chosen and is
/// never re-seeded. `Some(false)` = slice15-era file where
/// the user has not chosen yet: seed from the current system
/// on every load. `Some(true)` = in-app choice, kept.
pub(crate) const fn seed_decision(
    language_chosen: Option<bool>,
    font_scale_chosen: Option<bool>,
) -> (bool, bool) {
    (
        match language_chosen {
            Some(chosen) => chosen,
            None => true,
        },
        match font_scale_chosen {
            Some(chosen) => chosen,
            None => true,
        },
    )
}

// ---------------------------------------------------------------------------
// Number / date / plural formatting — slice15 single policy
// ---------------------------------------------------------------------------

const BN_DIGITS: [char; 10] = ['০', '১', '২', '৩', '৪', '৫', '৬', '৭', '৮', '৯'];

/// The one number formatter for user-facing counts: BN mode
/// renders Bengali digits, EN mode Latin digits. Machine
/// codes/ids/versions never pass through here.
pub(crate) fn format_number(bn: bool, value: u64) -> String {
    let latin = value.to_string();
    if !bn {
        return latin;
    }
    latin
        .chars()
        .map(|c| c.to_digit(10).map_or(c, |d| BN_DIGITS[d as usize]))
        .collect()
}

/// Clock time `HH:MM` under the same digit policy.
pub(crate) fn format_clock_hm(bn: bool, hour: u32, minute: u32) -> String {
    // HH:MM zero-padded in both scripts (message times).
    let hour_text = format!("{:02}", hour % 24);
    let hour_text = if bn {
        hour_text
            .chars()
            .map(|c| c.to_digit(10).map_or(c, |d| BN_DIGITS[d as usize]))
            .collect::<String>()
    } else {
        hour_text
    };
    format!(
        "{hour_text}:{}",
        // Minutes keep a leading zero in both scripts: "9:০৫".
        if bn {
            format!("{:02}", minute % 60)
                .chars()
                .map(|c| c.to_digit(10).map_or(c, |d| BN_DIGITS[d as usize]))
                .collect::<String>()
        } else {
            format!("{:02}", minute % 60)
        }
    )
}

/// Calendar date `YYYY-MM-DD` under the same digit policy.
pub(crate) fn format_date_ymd(bn: bool, year: u32, month: u32, day: u32) -> String {
    let latin = format!("{year:04}-{month:02}-{day:02}");
    if !bn {
        return latin;
    }
    latin
        .chars()
        .map(|c| c.to_digit(10).map_or(c, |d| BN_DIGITS[d as usize]))
        .collect()
}

/// Plural helper. EN: singular only for exactly 1. BN: the
/// counted noun keeps the টি classifier for every count
/// (১টি / ৫টি), so callers pass the full BN forms; the helper
/// owns the selection rule and the digit policy so no call
/// site re-derives either.
pub(crate) fn plural(
    bn: bool,
    count: u64,
    en_one: &str,
    en_other: &str,
    bn_one: &str,
    bn_other: &str,
) -> String {
    let form = match (bn, count) {
        (false, 1) => en_one,
        (false, _) => en_other,
        (true, 1) => bn_one,
        (true, _) => bn_other,
    };
    form.replacen("{n}", &format_number(bn, count), 1)
}

// ---------------------------------------------------------------------------
// Key -> locale table for strings touched by this slice — slice15
// ---------------------------------------------------------------------------

/// Keys owned by this slice. Each key also exists in
/// `ui/strings.slint` with identical EN/BN text (parity test
/// below); Rust-generated surfaces read this table, Slint
/// surfaces read `S.<key>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StringKey {
    // Connectivity / empty-state / captions copy is rendered
    // by Slint (`ui/strings.slint`) in production; these keys
    // are test-only parity pins tying the Rust table to the
    // Slint table. Only the queue keys below are read by
    // production Rust (`QueueCounts::summary`).
    #[cfg(test)]
    ConnDeviceOffline,
    #[cfg(test)]
    ConnDhtUnreachable,
    #[cfg(test)]
    ConnPeerOffline,
    #[cfg(test)]
    ConnOnline,
    Local,
    Mailbox,
    Relay,
    WaitingTitle,
    #[cfg(test)]
    EmptyStories,
    #[cfg(test)]
    EmptyStoriesHint,
    #[cfg(test)]
    EmptyCallsAction,
    #[cfg(test)]
    CaptionsUnavailable,
}

impl StringKey {
    /// The `strings.slint` property name for this key.
    /// Test-only: the parity test is its only caller.
    #[cfg(test)]
    pub(crate) const fn slint_name(self) -> &'static str {
        match self {
            Self::ConnDeviceOffline => "conn-device-offline",
            Self::ConnDhtUnreachable => "conn-dht-unreachable",
            Self::ConnPeerOffline => "conn-peer-offline",
            Self::ConnOnline => "conn-online",
            Self::Local => "queue-local",
            Self::Mailbox => "queue-mailbox",
            Self::Relay => "queue-relay",
            Self::WaitingTitle => "queue-waiting-title",
            Self::EmptyStories => "empty-stories",
            Self::EmptyStoriesHint => "empty-stories-hint",
            Self::EmptyCallsAction => "empty-calls-action",
            Self::CaptionsUnavailable => "captions-unavailable",
        }
    }

    /// Every key, for the parity test. Test-only.
    #[cfg(test)]
    pub(crate) const ALL: [Self; 12] = [
        Self::ConnDeviceOffline,
        Self::ConnDhtUnreachable,
        Self::ConnPeerOffline,
        Self::ConnOnline,
        Self::Local,
        Self::Mailbox,
        Self::Relay,
        Self::WaitingTitle,
        Self::EmptyStories,
        Self::EmptyStoriesHint,
        Self::EmptyCallsAction,
        Self::CaptionsUnavailable,
    ];
}

/// One row of the key -> locale table: `(en, bn)`. Exhaustive
/// match: a new key without both locales does not compile.
pub(crate) const fn localized(key: StringKey, bn: bool) -> &'static str {
    let (en, bn_text) = match key {
        #[cfg(test)]
        StringKey::ConnDeviceOffline => (
            "■ Device offline — messages stay queued on this phone",
            "■ ডিভাইস অফলাইন — বার্তা এই ফোনেই অপেক্ষমাণ থাকবে",
        ),
        #[cfg(test)]
        StringKey::ConnDhtUnreachable => (
            "▲ Nostr relays unreachable — direct delivery may still work",
            "▲ Nostr রিলে পাওয়া যাচ্ছে না — সরাসরি পাঠানো তবু চলতে পারে",
        ),
        #[cfg(test)]
        StringKey::ConnPeerOffline => (
            "○ Peer offline — queued messages deliver when they return",
            "○ পিয়ার অফলাইন — অপেক্ষমাণ বার্তা তারা ফিরলেই পৌঁছবে",
        ),
        #[cfg(test)]
        StringKey::ConnOnline => ("● Online", "● অনলাইন"),
        StringKey::Local => ("{n} waiting on this device", "{n}টি এই ডিভাইসে অপেক্ষমাণ"),
        StringKey::Mailbox => ("{n} on Nostr relay mailbox", "{n}টি Nostr রিলে mailbox-এ"),
        StringKey::Relay => ("{n} waiting for peer relay", "{n}টি পিয়ার রিলের অপেক্ষায়"),
        StringKey::WaitingTitle => ("Waiting to send", "পাঠানোর অপেক্ষায়"),
        #[cfg(test)]
        StringKey::EmptyStories => ("No stories yet", "এখনো কোনো স্টোরি নেই"),
        #[cfg(test)]
        StringKey::EmptyStoriesHint => (
            "Stories from your contacts will show here for 24 hours. Add your own to start.",
            "যোগাযোগদের স্টোরি এখানে ২৪ ঘণ্টা দেখা যাবে। নিজেরটা যোগ করে শুরু করুন।",
        ),
        #[cfg(test)]
        StringKey::EmptyCallsAction => ("Start a call", "কল শুরু করুন"),
        #[cfg(test)]
        StringKey::CaptionsUnavailable => (
            "Captions are not available — this device does not transcribe speech",
            "ক্যাপশন উপলব্ধ নয় — এই ডিভাইস কথা লেখায় বদলায় না",
        ),
    };
    if bn { bn_text } else { en }
}

// ---------------------------------------------------------------------------
// Typed errors / status causes — slice15
// ---------------------------------------------------------------------------

/// The one action a typed error offers the user.
///
/// Public (not `pub(crate)`): this module is `pub mod` in
/// `lib.rs` so its contracts are integration-testable, and
/// the action a cause offers is part of that contract —
/// `CheckConnection` is constructed in production by
/// `UiError::action` for the device-offline /
/// DHT-unreachable causes (built by `Connectivity::cause`
/// and by `UiError::classify_legacy`) and rendered on the
/// queue strip / error line, never a test-only variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiAction {
    /// Try the same operation again.
    Retry,
    /// Check the device connection / network settings.
    CheckConnection,
    /// Nothing to do but wait for the peer.
    WaitForPeer,
    /// Open Settings (the fix lives there).
    OpenSettings,
    /// Fix the input and try again.
    FixInput,
    /// No user action can change the outcome.
    None,
}

impl UiAction {
    pub(crate) const fn label(self, bn: bool) -> &'static str {
        match (self, bn) {
            (Self::Retry, false) => "Try again",
            (Self::Retry, true) => "আবার চেষ্টা করুন",
            (Self::CheckConnection, false) => "Check your connection",
            (Self::CheckConnection, true) => "সংযোগ পরীক্ষা করুন",
            (Self::WaitForPeer, false) => "Wait for the peer to come online",
            (Self::WaitForPeer, true) => "পিয়ার অনলাইন হওয়ার অপেক্ষা করুন",
            (Self::OpenSettings, false) => "Open Settings",
            (Self::OpenSettings, true) => "সেটিংস খুলুন",
            (Self::FixInput, false) => "Check what you entered",
            (Self::FixInput, true) => "যা লিখেছেন তা পরীক্ষা করুন",
            (Self::None, _) => "",
        }
    }
}

/// Typed cause behind an error/status surface. `StatusCause`
/// is the same type: a status line (peer offline, mailbox
/// pending) and an error line differ in severity, not in the
/// shape of the explanation they owe the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UiError {
    // Connectivity causes, constructed in production by
    // `Connectivity::cause` from the debounced banner state
    // and rendered (code + action) on the queue strip in
    // `refresh_connectivity_and_queue` (lib.rs).
    DeviceOffline,
    DhtUnreachable,
    PeerOffline,
    NoCandidate,
    IdentityDialFailed,
    HandshakeDialFailed,
    RelayNoCandidate,
    RelayConsentOff,
    RelayPayloadTooLarge,
    RelayBindRejected,
    RelayTargetOffline,
    RelayBindTimeout,
    RelayCallNoCandidate,
    HandshakeTimeout,
    HandshakeWaiting,
    BundleFailed,
    IdentityWaiting,
    NodeDown,
    ContactPending,
    // First-contact deposit stages (diagnostics honesty):
    // the sealed contact-request deposit on the public DHT
    // is the path that must work when dialing cannot, so its
    // exact stage is a typed cause, never hidden behind a
    // generic DIAL_FAILED.
    DepositNoFingerprint,
    DepositPublishing,
    DepositPutFailed,
    DepositReadbackFailed,
    DepositWaitingResponse,
    DepositFetchFailed,
    RecordNotFound,
    RecordInvalid,
    DepositSealFailed,
    RecordTimeout,
    DepositSuppressed,
    DepositUnpublished,
    /// urgent-sender-finish2: DHT discovery off in
    /// Settings; no deposit fetch/publish was attempted.
    DhtOff,
    NoAttemptYet,
    InvalidInput,
    PermissionDenied,
    StorageFailed,
    CallMediaDown,
    WakeNoEndpoint,
    WakeFcmNoCredentials,
    WakeFailed,
    /// Unrecognised legacy error. The detail is the original
    /// text, kept verbatim after the honest generic; the code
    /// is always `E_UNKNOWN` so support can tell "we did not
    /// recognise this" apart from a named cause.
    Unknown(String),
}

/// Alias: status surfaces share the typed-cause shape;
/// `Connectivity::cause` returns it for the banner state.
pub type StatusCause = UiError;

impl UiError {
    /// Stable machine code, shown verbatim in both languages.
    /// Never rename a shipped code.
    pub(crate) fn code(&self) -> Cow<'_, str> {
        Cow::Borrowed(match self {
            Self::DeviceOffline => "DEVICE_OFFLINE",
            Self::DhtUnreachable => "DHT_UNREACHABLE",
            Self::PeerOffline => "PEER_OFFLINE",
            Self::NoCandidate => "NO_CANDIDATE",
            Self::IdentityDialFailed => "IDENTITY_DIAL_FAILED",
            Self::HandshakeDialFailed => "HANDSHAKE_DIAL_FAILED",
            Self::RelayNoCandidate => "RELAY_NO_CANDIDATE",
            Self::RelayConsentOff => "RELAY_CONSENT_OFF",
            Self::RelayPayloadTooLarge => "RELAY_PAYLOAD_TOO_LARGE",
            Self::RelayBindRejected => "RELAY_BIND_REJECTED",
            Self::RelayTargetOffline => "RELAY_TARGET_OFFLINE",
            Self::RelayBindTimeout => "RELAY_BIND_TIMEOUT",
            Self::RelayCallNoCandidate => "RELAY_CALL_NO_CANDIDATE",
            Self::HandshakeTimeout => "HANDSHAKE_TIMEOUT",
            Self::HandshakeWaiting => "HANDSHAKE_WAITING",
            Self::BundleFailed => "BUNDLE_FAILED",
            Self::IdentityWaiting => "IDENTITY_WAITING",
            Self::NodeDown => "NODE_DOWN",
            Self::ContactPending => "CONTACT_PENDING",
            Self::DepositNoFingerprint => "DEPOSIT_NO_FINGERPRINT",
            Self::DepositPublishing => "DEPOSIT_PUBLISHING",
            Self::DepositPutFailed => "DEPOSIT_PUT_FAILED",
            Self::DepositReadbackFailed => "DEPOSIT_READBACK_FAILED",
            Self::DepositWaitingResponse => "DEPOSIT_WAITING_RESPONSE",
            Self::DepositFetchFailed => "DEPOSIT_FETCH_FAILED",
            Self::RecordNotFound => "RECORD_NOT_FOUND",
            Self::RecordInvalid => "RECORD_INVALID",
            Self::DepositSealFailed => "DEPOSIT_SEAL_FAILED",
            Self::RecordTimeout => "RECORD_TIMEOUT",
            Self::DepositSuppressed => "DEPOSIT_SUPPRESSED",
            Self::DepositUnpublished => "DEPOSIT_UNPUBLISHED",
            Self::DhtOff => "DHT_OFF",
            Self::NoAttemptYet => "NO_ATTEMPT_YET",
            Self::InvalidInput => "INVALID_INPUT",
            Self::PermissionDenied => "PERMISSION_DENIED",
            Self::StorageFailed => "STORAGE_FAILED",
            Self::CallMediaDown => "CALL_MEDIA_DOWN",
            Self::WakeNoEndpoint => "WAKE_NO_ENDPOINT",
            Self::WakeFcmNoCredentials => "WAKE_FCM_NO_CREDENTIALS",
            Self::WakeFailed => "WAKE_FAILED",
            Self::Unknown(_) => "E_UNKNOWN",
        })
    }

    /// Whether retrying the same operation can plausibly help.
    pub(crate) const fn retryable(&self) -> bool {
        match self {
            Self::DeviceOffline
            | Self::DhtUnreachable
            | Self::PeerOffline
            | Self::NoCandidate
            | Self::IdentityDialFailed
            | Self::HandshakeDialFailed
            | Self::RelayNoCandidate
            | Self::RelayBindRejected
            | Self::RelayTargetOffline
            | Self::RelayBindTimeout
            | Self::RelayCallNoCandidate
            | Self::HandshakeTimeout
            | Self::BundleFailed
            | Self::DepositPutFailed
            | Self::DepositReadbackFailed
            | Self::DepositFetchFailed
            | Self::RecordNotFound
            | Self::RecordInvalid
            | Self::DepositSealFailed
            | Self::RecordTimeout
            | Self::DepositUnpublished
            | Self::CallMediaDown
            | Self::WakeFailed
            | Self::Unknown(_) => true,
            Self::HandshakeWaiting
            | Self::IdentityWaiting
            | Self::NodeDown
            | Self::ContactPending
            // No fingerprint: retrying cannot invent one;
            // a fresh invite is the fix. Publishing/waiting
            // are in progress, not failures to retry.
            | Self::DepositNoFingerprint
            | Self::DepositPublishing
            | Self::DepositWaitingResponse
            | Self::DepositSuppressed
            | Self::DhtOff
            | Self::RelayConsentOff
            | Self::RelayPayloadTooLarge
            | Self::NoAttemptYet
            | Self::InvalidInput
            | Self::PermissionDenied
            | Self::WakeNoEndpoint
            | Self::WakeFcmNoCredentials
            | Self::StorageFailed => false,
        }
    }

    /// The one action offered alongside this cause.
    pub(crate) const fn action(&self) -> UiAction {
        match self {
            Self::DeviceOffline | Self::DhtUnreachable => UiAction::CheckConnection,
            Self::PeerOffline
            | Self::HandshakeWaiting
            | Self::IdentityWaiting
            | Self::ContactPending
            | Self::DepositPublishing
            | Self::DepositWaitingResponse
            | Self::DepositSuppressed
            | Self::WakeNoEndpoint
            | Self::WakeFcmNoCredentials => UiAction::WaitForPeer,
            Self::NoCandidate
            | Self::IdentityDialFailed
            | Self::HandshakeDialFailed
            | Self::RelayNoCandidate
            | Self::RelayBindRejected
            | Self::RelayTargetOffline
            | Self::RelayBindTimeout
            | Self::RelayCallNoCandidate
            | Self::HandshakeTimeout
            | Self::BundleFailed
            | Self::DepositPutFailed
            | Self::DepositReadbackFailed
            | Self::DepositFetchFailed
            | Self::RecordNotFound
            | Self::RecordInvalid
            | Self::DepositSealFailed
            | Self::RecordTimeout
            | Self::DepositUnpublished
            | Self::NoAttemptYet
            | Self::CallMediaDown
            | Self::WakeFailed
            | Self::Unknown(_) => UiAction::Retry,
            Self::NodeDown | Self::PermissionDenied | Self::RelayConsentOff | Self::DhtOff => {
                UiAction::OpenSettings
            }
            // Fresh invite needed: the stored contact has
            // no fingerprint to address a deposit to.
            Self::InvalidInput | Self::DepositNoFingerprint | Self::RelayPayloadTooLarge => {
                UiAction::FixInput
            }
            Self::StorageFailed => UiAction::None,
        }
    }

    /// Human explanation, exhaustive EN/BN arms.
    pub(crate) fn message(&self, bn: bool) -> Cow<'_, str> {
        Cow::Borrowed(match (self, bn) {
            (Self::DeviceOffline, false) => "This device is offline",
            (Self::DeviceOffline, true) => "এই ডিভাইস অফলাইন",
            (Self::DhtUnreachable, false) => "The public Nostr relays cannot be reached",
            (Self::DhtUnreachable, true) => "পাবলিক Nostr রিলে পাওয়া যাচ্ছে না",
            (Self::PeerOffline, false) => "The peer is offline",
            (Self::PeerOffline, true) => "পিয়ার অফলাইন",
            (Self::NoCandidate, false) => "no relay address for peer",
            (Self::NoCandidate, true) => "peer-এর relay address পাওয়া যায়নি",
            (Self::IdentityDialFailed, false) => "identity dial failed",
            (Self::IdentityDialFailed, true) => "identity dial করা যায়নি",
            (Self::HandshakeDialFailed, false) => "handshake dial failed",
            (Self::HandshakeDialFailed, true) => "handshake dial করা যায়নি",
            (Self::RelayNoCandidate, false) => "no relay volunteer candidate",
            (Self::RelayNoCandidate, true) => "relay volunteer candidate নেই",
            (Self::RelayConsentOff, false) => "relay help is off in Settings",
            (Self::RelayConsentOff, true) => "Settings-এ relay help বন্ধ",
            (Self::RelayPayloadTooLarge, false) => "frame too large for relay",
            (Self::RelayPayloadTooLarge, true) => "frame relay-র জন্য বেশি বড়",
            (Self::RelayBindRejected, false) => "relay volunteer rejected the bind",
            (Self::RelayBindRejected, true) => "relay volunteer bind প্রত্যাখ্যান করেছে",
            (Self::RelayTargetOffline, false) => "peer not registered with relay volunteer",
            (Self::RelayTargetOffline, true) => "peer relay volunteer-এ নিবন্ধিত নেই",
            (Self::RelayBindTimeout, false) => "relay bind timed out",
            (Self::RelayBindTimeout, true) => "relay bind-এর সময় শেষ",
            (Self::RelayCallNoCandidate, false) => "no relay volunteer for call media",
            (Self::RelayCallNoCandidate, true) => "কল মিডিয়ার জন্য relay volunteer নেই",
            (Self::HandshakeTimeout, false) => "handshake unanswered",
            (Self::HandshakeTimeout, true) => "peer handshake-এর উত্তর দেয়নি",
            (Self::HandshakeWaiting, false) => "handshake sent, awaiting reply",
            (Self::HandshakeWaiting, true) => "handshake পাঠানো হয়েছে, peer-এর উত্তরের অপেক্ষায়",
            (Self::BundleFailed, false) => "bundle did not arrive",
            (Self::BundleFailed, true) => "prekey bundle আসেনি",
            (Self::IdentityWaiting, false) => "waiting for peer identity",
            (Self::IdentityWaiting, true) => "peer identity-র অপেক্ষায়",
            (Self::NodeDown, false) => "P2P node is not running",
            (Self::NodeDown, true) => "P2P node চলছে না",
            (Self::ContactPending, false) => "awaiting acceptance",
            (Self::ContactPending, true) => "গ্রহণের অপেক্ষায়",
            // Deposit explains stay short: the chip wraps
            // inside 360px with code + age + dial secondary.
            (Self::DepositNoFingerprint, false) => "no invite fingerprint",
            (Self::DepositNoFingerprint, true) => "invite fingerprint নেই",
            (Self::DepositPublishing, false) => "publishing deposit to Nostr relays",
            (Self::DepositPublishing, true) => "Nostr রিলেতে deposit প্রকাশ হচ্ছে",
            (Self::DepositPutFailed, false) => "deposit not stored on Nostr relays",
            (Self::DepositReadbackFailed, false) => "deposit read-back failed on Nostr relays",
            (Self::DepositPutFailed, true) => "deposit Nostr রিলেতে জমা হয়নি",
            (Self::DepositReadbackFailed, true) => "Nostr রিলেতে deposit read-back যাচাই হয়নি",
            (Self::DepositWaitingResponse, false) => "deposit on Nostr relays, awaiting reply",
            (Self::DepositWaitingResponse, true) => "deposit Nostr রিলেতে আছে, উত্তরের অপেক্ষায়",
            (Self::DepositFetchFailed, false) => "identity record fetch failed",
            (Self::DepositFetchFailed, true) => "identity record আনা যায়নি",
            (Self::RecordNotFound, false) => "identity record not on Nostr relays yet",
            (Self::RecordNotFound, true) => "identity record এখনো Nostr রিলেতে নেই",
            (Self::RecordInvalid, false) => "identity record unverified",
            (Self::RecordInvalid, true) => "identity record যাচাই হয়নি",
            (Self::DepositSealFailed, false) => "could not seal deposit",
            (Self::DepositSealFailed, true) => "deposit seal করা যায়নি",
            (Self::RecordTimeout, false) => "identity record fetch timed out",
            (Self::RecordTimeout, true) => "identity record আনতে সময় শেষ",
            // Suppression starts at deposit creation, before
            // any confirmed DHT store: "pending", never
            // "on DHT" (that claim is DepositWaitingResponse).
            (Self::DepositSuppressed, false) => "deposit pending, dial paused",
            (Self::DepositSuppressed, true) => "deposit অপেক্ষমাণ, dial থামানো",
            (Self::DepositUnpublished, false) => "deposit not published yet",
            (Self::DepositUnpublished, true) => "deposit এখনো প্রকাশ হয়নি",
            (Self::DhtOff, false) => "Nostr relay discovery is off in Settings",
            (Self::DhtOff, true) => "Settings-এ Nostr রিলে আবিষ্কার বন্ধ",
            (Self::NoAttemptYet, false) => "no attempt has failed yet",
            (Self::NoAttemptYet, true) => "এখনো কোনো চেষ্টা ব্যর্থ হয়নি",
            (Self::InvalidInput, false) => "That input is not valid",
            (Self::InvalidInput, true) => "ওই ইনপুট বৈধ নয়",
            (Self::PermissionDenied, false) => "Permission was not granted",
            (Self::PermissionDenied, true) => "অনুমতি দেওয়া হয়নি",
            (Self::StorageFailed, false) => "Could not save on this device",
            (Self::StorageFailed, true) => "এই ডিভাইসে সংরক্ষণ করা যায়নি",
            (Self::CallMediaDown, false) => "Call media is not running",
            (Self::CallMediaDown, true) => "কল মিডিয়া চলছে না",
            (Self::WakeNoEndpoint, false) => "no push endpoint to wake their phone",
            (Self::WakeNoEndpoint, true) => "তাঁদের ফোন জাগানোর push endpoint নেই",
            (Self::WakeFcmNoCredentials, false) => {
                "their FCM endpoint cannot be woken from this app"
            }
            (Self::WakeFcmNoCredentials, true) => "তাঁদের FCM endpoint এই অ্যাপ থেকে জাগানো যায় না",
            (Self::WakeFailed, false) => "wake ping failed",
            (Self::WakeFailed, true) => "wake ping ব্যর্থ হয়েছে",
            (Self::Unknown(_), false) => "Something went wrong",
            (Self::Unknown(_), true) => "কিছু একটা ভুল হয়েছে",
        })
    }

    /// Full one-line render: `message (CODE) — action`, with
    /// the unknown detail kept verbatim after the generic.
    pub(crate) fn render(&self, bn: bool) -> String {
        // A Retry action is only offered when retrying can
        // plausibly help (`retryable`); other actions
        // (settings, wait, fix input) always render.
        let action = if self.action() == UiAction::Retry && !self.retryable() {
            ""
        } else {
            self.action().label(bn)
        };
        let mut out = format!("{} ({})", self.message(bn), self.code());
        if let Self::Unknown(detail) = self {
            let detail = detail.trim();
            if !detail.is_empty() {
                out.push_str(": ");
                out.push_str(detail);
            }
        }
        if !action.is_empty() {
            out.push_str(" — ");
            out.push_str(action);
        }
        out
    }

    /// Classify a legacy free-text error at the `show_error`
    /// boundary. Only exact known sentences and unambiguous
    /// prefixes map to a named cause; everything else is
    /// [`UiError::Unknown`] with the original text — the
    /// classifier never guesses a cause from a substring that
    /// could appear inside peer/file names.
    pub(crate) fn classify_legacy(message: &str) -> Self {
        let text = message.trim();
        match text {
            // Connectivity causes reaching `show_error` as
            // legacy text (the exact banner / status
            // sentences this app itself emits): classify to
            // the typed cause so the error line renders its
            // code and action — `CheckConnection` for
            // device-offline / DHT-unreachable, `WaitForPeer`
            // for peer-offline — instead of `E_UNKNOWN`.
            // Exact sentences only; a peer/file name merely
            // containing "offline" never maps here.
            "This device is offline" | "■ Device offline — messages stay queued on this phone" => {
                Self::DeviceOffline
            }
            "The public Nostr relays cannot be reached"
            | "▲ Nostr relays unreachable — direct delivery may still work" => {
                Self::DhtUnreachable
            }
            "The peer is offline"
            | "Peer offline — retrying"
            | "○ Peer offline — queued messages deliver when they return" => Self::PeerOffline,
            // The node-bind failure sentence `lib.rs` shows
            // when the P2P node cannot bind: the node is
            // down, which is not a claim that the device
            // itself is offline.
            "Offline — P2P bind failed, messages will queue" => Self::NodeDown,
            "Call media is not running — try calling again." => Self::CallMediaDown,
            "Call couldn't start — secure-session setup was tried automatically, but they didn't answer in time. Ask them to open AetherMesh and accept the contact request if shown, then call again — no message is needed first." => {
                Self::HandshakeTimeout
            }
            "no conversation open" | "select a chat first" => Self::InvalidInput,
            _ if text.starts_with("invalid ")
                || text.starts_with("enter ")
                || text.starts_with("pick at least")
                || text.starts_with("type a message first") =>
            {
                Self::InvalidInput
            }
            _ if text.starts_with("permission denied") => Self::PermissionDenied,
            _ if text.starts_with("could not save") => Self::StorageFailed,
            _ => Self::Unknown(text.to_string()),
        }
    }
}

// ---------------------------------------------------------------------------
// Three-state connectivity + anti-flap debounce — slice15
// ---------------------------------------------------------------------------

/// Connectivity as the banner states it. The three failure
/// states are deliberately distinct: they have different
/// causes, different user actions, and different delivery
/// consequences, so collapsing them into "offline" misleads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Connectivity {
    Online,
    /// This device has no network at all.
    DeviceOffline,
    /// Device has a network but the public DHT is unreachable
    /// (direct/LAN delivery may still work).
    DhtUnreachable,
    /// We are reachable; the peer we are waiting on is not.
    PeerOffline,
}

impl Connectivity {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::DeviceOffline => "device-offline",
            Self::DhtUnreachable => "dht-unreachable",
            Self::PeerOffline => "peer-offline",
        }
    }

    /// Banner text: shape glyph + words, never colour alone.
    /// Test-only parity pin: production paints the banner in
    /// Slint from [`Connectivity::code`]
    /// (`ConnectivityBanner` in `ui/components.slint`), so no
    /// production Rust caller reads this text.
    #[cfg(test)]
    pub(crate) const fn banner(self, bn: bool) -> &'static str {
        match self {
            Self::Online => localized(StringKey::ConnOnline, bn),
            Self::DeviceOffline => localized(StringKey::ConnDeviceOffline, bn),
            Self::DhtUnreachable => localized(StringKey::ConnDhtUnreachable, bn),
            Self::PeerOffline => localized(StringKey::ConnPeerOffline, bn),
        }
    }

    /// Typed cause for this state: production renders it
    /// (code + [`UiAction`]) beside the queue summary, so
    /// `DeviceOffline`/`DhtUnreachable` genuinely offer
    /// `UiAction::CheckConnection` and `PeerOffline`
    /// offers `UiAction::WaitForPeer`. `Online` has none.
    pub(crate) const fn cause(self) -> Option<StatusCause> {
        match self {
            Self::Online => None,
            Self::DeviceOffline => Some(UiError::DeviceOffline),
            Self::DhtUnreachable => Some(UiError::DhtUnreachable),
            Self::PeerOffline => Some(UiError::PeerOffline),
        }
    }
}

/// Derive the candidate connectivity from observed facts.
/// `network_kind_code` is the Android facts code (4 = known
/// offline, 0 = unknown — unknown never claims offline).
/// `peer_waiting_offline` is true only when something is
/// actually waiting on a peer known to be offline, so the
/// banner never cries peer-offline on an idle app.
#[expect(clippy::fn_params_excessive_bools)] // observed connectivity facts
pub(crate) const fn connectivity_candidate(
    network_kind_code: u8,
    dht_enabled: bool,
    dht_ready: bool,
    dht_starting: bool,
    peer_waiting_offline: bool,
) -> Connectivity {
    if network_kind_code == 4 {
        Connectivity::DeviceOffline
    } else if dht_enabled && !dht_ready && !dht_starting {
        Connectivity::DhtUnreachable
    } else if peer_waiting_offline {
        Connectivity::PeerOffline
    } else {
        Connectivity::Online
    }
}

/// How long a candidate must hold before the banner (and its
/// TalkBack live region) changes. Long enough that a network
/// handover blip never announces, short enough that a real
/// outage is stated promptly.
pub(crate) const CONNECTIVITY_DWELL_MILLIS: u64 = 3_000;

/// Anti-flap debouncer: the shown state changes only after a
/// different candidate has held for [`CONNECTIVITY_DWELL_MILLIS`].
/// Recovery to `Online` obeys the same dwell — a one-sample
/// "back online" between dropouts is exactly the flap this
/// exists to suppress.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnectivityDebouncer {
    shown: Connectivity,
    pending: Option<(Connectivity, u64)>,
}

impl Default for ConnectivityDebouncer {
    fn default() -> Self {
        Self {
            shown: Connectivity::Online,
            pending: None,
        }
    }
}

impl ConnectivityDebouncer {
    /// Feed one observation; returns the state to show now.
    pub(crate) fn observe(&mut self, candidate: Connectivity, now_millis: u64) -> Connectivity {
        if candidate == self.shown {
            self.pending = None;
            return self.shown;
        }
        if let Some((pending, since)) = self.pending
            && pending == candidate
        {
            if now_millis.saturating_sub(since) >= CONNECTIVITY_DWELL_MILLIS {
                self.shown = candidate;
                self.pending = None;
            }
        } else {
            self.pending = Some((candidate, now_millis));
        }
        self.shown
    }

    /// Currently shown state. Test-only: production uses
    /// the return value of [`ConnectivityDebouncer::observe`].
    #[cfg(test)]
    pub(crate) const fn shown(&self) -> Connectivity {
        self.shown
    }
}

// ---------------------------------------------------------------------------
// Global queued / waiting surface — slice15
// ---------------------------------------------------------------------------

/// Where queued messages are actually waiting. The three
/// stages have different survival properties (local queue dies
/// with the phone being off; a mailbox deposit survives the
/// sender going offline; relay-pending needs a live volunteer
/// peer), so the global surface names them separately instead
/// of one undifferentiated "queued" count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct QueueCounts {
    /// Still only on this device (no deposit, direct route).
    pub local: u64,
    /// Sealed copy deposited on the public DHT mailbox.
    pub mailbox: u64,
    /// Direct route parked; waiting on the peer-relay route.
    pub relay: u64,
}

impl QueueCounts {
    pub(crate) const fn total(&self) -> u64 {
        self.local + self.mailbox + self.relay
    }

    /// One-line summary, empty when nothing is waiting (the
    /// surface hides rather than announcing zero).
    pub(crate) fn summary(&self, bn: bool) -> String {
        if self.total() == 0 {
            return String::new();
        }
        let mut parts: Vec<String> = Vec::new();
        if self.local > 0 {
            parts.push(plural(
                bn,
                self.local,
                localized(StringKey::Local, false),
                localized(StringKey::Local, false),
                localized(StringKey::Local, true),
                localized(StringKey::Local, true),
            ));
        }
        if self.mailbox > 0 {
            parts.push(plural(
                bn,
                self.mailbox,
                localized(StringKey::Mailbox, false),
                localized(StringKey::Mailbox, false),
                localized(StringKey::Mailbox, true),
                localized(StringKey::Mailbox, true),
            ));
        }
        if self.relay > 0 {
            parts.push(plural(
                bn,
                self.relay,
                localized(StringKey::Relay, false),
                localized(StringKey::Relay, false),
                localized(StringKey::Relay, true),
                localized(StringKey::Relay, true),
            ));
        }
        format!(
            "{}: {}",
            localized(StringKey::WaitingTitle, bn),
            parts.join(" · ")
        )
    }
}

// ---------------------------------------------------------------------------
// Colour-only redundancy labels — slice15
// ---------------------------------------------------------------------------

/// Presence label with shape + words (filled = online, hollow
/// = offline, ? = unknown), so the dot's colour is never the
/// only carrier.
pub(crate) const fn presence_shape(known: bool, online: bool) -> &'static str {
    match (known, online) {
        (true, true) => "●",
        (true, false) => "○",
        (false, _) => "?",
    }
}

#[cfg(test)]
pub(crate) fn presence_shape_label(known: bool, online: bool, bn: bool) -> String {
    let word = match (known, online, bn) {
        (true, true, false) => "Online",
        (true, true, true) => "অনলাইন",
        (true, false, false) => "Offline",
        (true, false, true) => "অফলাইন",
        (false, _, false) => "Presence unknown",
        (false, _, true) => "উপস্থিতি অজানা",
    };
    format!("{} {word}", presence_shape(known, online))
}

// slice15 R4: DHT pill glyph (●/▲/■) and delivery-tick
// word labels live in ui/components.slint (NodePill /
// SeenTicks accessible-label) — the real surfaces. The Rust
// duplicates were removed rather than kept as dead contract.

// ---------------------------------------------------------------------------
// Empty / loading states — slice15
// ---------------------------------------------------------------------------

// slice15 R4: empty/loading copy lives in ui/strings.slint
// + the Slint empty blocks in ui/app.slint (chats/contacts/
// groups/calls/stories/search, each with a 48px primary
// action). The duplicate Rust EmptySurface table was
// removed; `empty_surfaces_wired_in_slint` below guards the
// real surfaces instead.

/// Touch-target floor for every interactive element
/// (Android guidance). Visuals may stay smaller (40/44px
/// icon buttons, chips, segmented tabs, story reactions):
/// the hit area is expanded to a centred 48px in
/// `ui/app.slint` / `ui/components.slint` without changing
/// layout, so 360px geometry is preserved. The only
/// exemptions are the 8-column emoji grid cell width
/// (41px at 360px) and the inset composer field inside
/// its >=48px whole-pill focus surface; both are pinned
/// by the audit test below.
#[cfg(test)]
pub(crate) const TOUCH_TARGET_MIN_PX: u32 = 48;

/// Whether a hit area meets the floor or is a documented
/// exemption. Test-only: used by the audit test over the
/// component geometry constants; production hit areas are
/// Slint geometry, not Rust-computed.
#[cfg(test)]
pub(crate) const fn touch_target_ok(width_px: u32, height_px: u32, exempt: bool) -> bool {
    exempt || (width_px >= TOUCH_TARGET_MIN_PX && height_px >= TOUCH_TARGET_MIN_PX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_seed_maps_bn_and_falls_back_to_en() {
        assert_eq!(language_from_locale_tag("bn"), "bn");
        assert_eq!(language_from_locale_tag("bn-BD"), "bn");
        assert_eq!(language_from_locale_tag("bn_BD"), "bn");
        assert_eq!(language_from_locale_tag("en-US"), "en");
        assert_eq!(language_from_locale_tag("hi-IN"), "en");
        assert_eq!(language_from_locale_tag(""), "en");
    }

    #[test]
    fn font_scale_seed_snaps_to_buckets() {
        assert_eq!(font_scale_percent_from_system(1.0), 100);
        assert_eq!(font_scale_percent_from_system(1.3), 130);
        assert_eq!(font_scale_percent_from_system(1.22), 115);
        assert_eq!(font_scale_percent_from_system(0.85), 85);
        assert_eq!(font_scale_percent_from_system(3.0), 200);
        assert_eq!(font_scale_percent_from_system(f32::NAN), 100);
        assert_eq!(font_scale_percent_from_system(0.0), 100);
    }

    #[test]
    fn seed_never_overrides_an_in_app_choice() {
        let seed = SystemSeed {
            language_tag: "bn-BD".to_string(),
            font_scale: 1.3,
        };
        // First run: system wins.
        assert_eq!(
            resolve_seed("en", false, 100, false, Some(&seed)),
            ("bn".to_string(), 130)
        );
        // In-app override kept, both independently.
        assert_eq!(
            resolve_seed("en", true, 100, false, Some(&seed)),
            ("en".to_string(), 130)
        );
        assert_eq!(
            resolve_seed("en", false, 115, true, Some(&seed)),
            ("bn".to_string(), 115)
        );
        // No seed (desktop / JNI failure): stored values stand.
        assert_eq!(
            resolve_seed("en", false, 100, false, None),
            ("en".to_string(), 100)
        );
    }

    #[test]
    fn every_ui_error_has_code_action_and_both_languages() {
        let all = [
            UiError::DeviceOffline,
            UiError::DhtUnreachable,
            UiError::PeerOffline,
            UiError::NoCandidate,
            UiError::IdentityDialFailed,
            UiError::HandshakeDialFailed,
            UiError::RelayNoCandidate,
            UiError::RelayConsentOff,
            UiError::RelayPayloadTooLarge,
            UiError::RelayBindRejected,
            UiError::RelayTargetOffline,
            UiError::RelayBindTimeout,
            UiError::RelayCallNoCandidate,
            UiError::HandshakeTimeout,
            UiError::HandshakeWaiting,
            UiError::BundleFailed,
            UiError::IdentityWaiting,
            UiError::NodeDown,
            UiError::ContactPending,
            UiError::DepositNoFingerprint,
            UiError::DepositPublishing,
            UiError::DepositPutFailed,
            UiError::DepositReadbackFailed,
            UiError::DepositWaitingResponse,
            UiError::DepositFetchFailed,
            UiError::RecordNotFound,
            UiError::RecordInvalid,
            UiError::DepositSealFailed,
            UiError::RecordTimeout,
            UiError::DepositSuppressed,
            UiError::DepositUnpublished,
            UiError::DhtOff,
            UiError::NoAttemptYet,
            UiError::InvalidInput,
            UiError::PermissionDenied,
            UiError::StorageFailed,
            UiError::CallMediaDown,
            UiError::WakeNoEndpoint,
            UiError::WakeFcmNoCredentials,
            UiError::WakeFailed,
            UiError::Unknown("boom".to_string()),
        ];
        for error in &all {
            assert!(!error.code().is_empty(), "{error:?}");
            assert!(!error.message(false).is_empty(), "{error:?}");
            assert!(!error.message(true).is_empty(), "{error:?}");
            assert_ne!(error.message(false), error.message(true), "{error:?}");
            // Render always carries the code, both languages.
            assert!(error.render(false).contains(error.code().as_ref()));
            assert!(error.render(true).contains(error.code().as_ref()));
        }
        // Unknown is honest: generic + code + verbatim detail.
        let unknown = UiError::Unknown("disk exploded".to_string());
        assert_eq!(
            unknown.render(false),
            "Something went wrong (E_UNKNOWN): disk exploded — Try again"
        );
        assert!(unknown.render(true).contains("disk exploded"));
        assert!(unknown.retryable());
        // Dial-stage causes are retryable with a Retry action
        // (regression: these three once missed `action()`).
        for error in [
            UiError::IdentityDialFailed,
            UiError::HandshakeDialFailed,
            UiError::RelayNoCandidate,
        ] {
            assert!(error.retryable(), "{error:?}");
            assert_eq!(error.action(), UiAction::Retry, "{error:?}");
        }
    }

    #[test]
    fn legacy_classification_never_guesses() {
        assert_eq!(
            UiError::classify_legacy("Call media is not running — try calling again."),
            UiError::CallMediaDown
        );
        assert_eq!(
            UiError::classify_legacy("invalid group id"),
            UiError::InvalidInput
        );
        // Connectivity legacy sentences classify to the
        // typed causes, whose production action is
        // CheckConnection (device/DHT) / WaitForPeer (peer):
        // this is a production construction path for those
        // variants through `show_error`, alongside
        // `Connectivity::cause` on the queue strip.
        for (text, cause, action) in [
            (
                "■ Device offline — messages stay queued on this phone",
                UiError::DeviceOffline,
                UiAction::CheckConnection,
            ),
            (
                "▲ Nostr relays unreachable — direct delivery may still work",
                UiError::DhtUnreachable,
                UiAction::CheckConnection,
            ),
            (
                "Peer offline — retrying",
                UiError::PeerOffline,
                UiAction::WaitForPeer,
            ),
        ] {
            let classified = UiError::classify_legacy(text);
            assert_eq!(classified, cause, "{text}");
            assert_eq!(classified.action(), action, "{text}");
            assert!(classified.render(false).contains(action.label(false)));
        }
        assert_eq!(
            UiError::classify_legacy("Offline — P2P bind failed, messages will queue"),
            UiError::NodeDown
        );
        // …but "offline" inside a longer, different sentence
        // (e.g. a peer name) is never guessed into a cause.
        assert!(matches!(
            UiError::classify_legacy("Opened offline fan club"),
            UiError::Unknown(_)
        ));
        // A peer named "permission denied fan" must not become
        // a permission error: only the exact pattern maps.
        assert!(matches!(
            UiError::classify_legacy("Opened permission denied fan"),
            UiError::Unknown(_)
        ));
        assert!(matches!(
            UiError::classify_legacy("some brand new failure"),
            UiError::Unknown(_)
        ));
    }

    #[test]
    fn connectivity_states_are_distinct_and_prioritised() {
        // Device offline outranks everything.
        assert_eq!(
            connectivity_candidate(4, true, false, false, true),
            Connectivity::DeviceOffline
        );
        // Unknown network (0) never claims device-offline.
        assert_eq!(
            connectivity_candidate(0, true, false, false, false),
            Connectivity::DhtUnreachable
        );
        // DHT still starting is not "unreachable".
        assert_eq!(
            connectivity_candidate(1, true, false, true, false),
            Connectivity::Online
        );
        // DHT off by choice is not a failure state.
        assert_eq!(
            connectivity_candidate(1, false, false, false, true),
            Connectivity::PeerOffline
        );
        assert_eq!(
            connectivity_candidate(1, true, true, false, false),
            Connectivity::Online
        );
        for state in [
            Connectivity::DeviceOffline,
            Connectivity::DhtUnreachable,
            Connectivity::PeerOffline,
        ] {
            assert_ne!(state.banner(false), state.banner(true));
            assert!(state.cause().is_some());
        }
        // Production action mapping rendered beside the
        // queue summary: device/DHT offline offer
        // CheckConnection, peer offline offers WaitForPeer,
        // online has no cause at all.
        assert_eq!(
            Connectivity::DeviceOffline.cause().map(|c| c.action()),
            Some(UiAction::CheckConnection)
        );
        assert_eq!(
            Connectivity::DhtUnreachable.cause().map(|c| c.action()),
            Some(UiAction::CheckConnection)
        );
        assert_eq!(
            Connectivity::PeerOffline.cause().map(|c| c.action()),
            Some(UiAction::WaitForPeer)
        );
        assert_eq!(Connectivity::Online.cause(), None);
        assert!(
            Connectivity::DeviceOffline
                .cause()
                .is_some_and(|c| c.render(false).contains("Check your connection"))
        );
    }

    #[test]
    fn connectivity_debounce_suppresses_flaps() {
        let mut debouncer = ConnectivityDebouncer::default();
        // A 1 s blip never shows.
        assert_eq!(
            debouncer.observe(Connectivity::DeviceOffline, 0),
            Connectivity::Online
        );
        assert_eq!(
            debouncer.observe(Connectivity::Online, 1_000),
            Connectivity::Online
        );
        // A sustained outage shows after the dwell.
        assert_eq!(
            debouncer.observe(Connectivity::DeviceOffline, 2_000),
            Connectivity::Online
        );
        assert_eq!(
            debouncer.observe(Connectivity::DeviceOffline, 4_999),
            Connectivity::Online
        );
        assert_eq!(
            debouncer.observe(Connectivity::DeviceOffline, 5_000),
            Connectivity::DeviceOffline
        );
        // Recovery obeys the same dwell (no flap back).
        assert_eq!(
            debouncer.observe(Connectivity::Online, 6_000),
            Connectivity::DeviceOffline
        );
        assert_eq!(
            debouncer.observe(Connectivity::DeviceOffline, 7_000),
            Connectivity::DeviceOffline
        );
        assert_eq!(debouncer.shown(), Connectivity::DeviceOffline);
    }

    #[test]
    fn queue_summary_distinguishes_stages_and_hides_at_zero() {
        assert_eq!(QueueCounts::default().summary(false), "");
        let counts = QueueCounts {
            local: 2,
            mailbox: 1,
            relay: 3,
        };
        assert_eq!(
            counts.summary(false),
            "Waiting to send: 2 waiting on this device · 1 on Nostr relay mailbox · 3 waiting for peer relay"
        );
        assert_eq!(
            counts.summary(true),
            "পাঠানোর অপেক্ষায়: ২টি এই ডিভাইসে অপেক্ষমাণ · ১টি Nostr রিলে mailbox-এ · ৩টি পিয়ার রিলের অপেক্ষায়"
        );
    }

    #[test]
    fn number_date_plural_policy_uses_bn_digits() {
        assert_eq!(format_number(false, 42), "42");
        assert_eq!(format_number(true, 42), "৪২");
        assert_eq!(format_clock_hm(true, 9, 5), "০৯:০৫");
        assert_eq!(format_clock_hm(false, 9, 5), "09:05");
        assert_eq!(format_date_ymd(true, 2026, 12, 21), "২০২৬-১২-২১");
        assert_eq!(
            plural(
                false,
                1,
                "{n} message",
                "{n} messages",
                "{n}টি বার্তা",
                "{n}টি বার্তা"
            ),
            "1 message"
        );
        assert_eq!(
            plural(
                true,
                5,
                "{n} message",
                "{n} messages",
                "{n}টি বার্তা",
                "{n}টি বার্তা"
            ),
            "৫টি বার্তা"
        );
    }

    #[test]
    fn shape_labels_never_rely_on_colour_alone() {
        assert!(presence_shape_label(true, true, false).starts_with('●'));
        assert!(presence_shape_label(true, false, false).starts_with('○'));
        assert_eq!(presence_shape(true, true), "●");
        assert_eq!(presence_shape(true, false), "○");
        // Tick word labels + DHT glyph: components.slint.
        let components = include_str!("../ui/components.slint");
        for needle in [
            "S.queued",
            "S.a11y-sent",
            "S.delivered",
            "\"●\"",
            "\"▲\"",
            "\"■\"",
        ] {
            assert!(
                components.contains(needle),
                "components.slint missing {needle}"
            );
        }
    }

    #[test]
    fn empty_surfaces_wired_in_slint() {
        // Real surfaces: each empty block + primary action.
        let app = include_str!("../ui/app.slint");
        for needle in [
            "S.no-chats",
            "S.add-contact",
            "S.no-contacts-yet",
            "S.my-qr",
            "S.no-groups-yet",
            "S.new-group",
            "S.no-calls",
            "S.empty-calls-action",
            "S.empty-stories",
            "S.add-story",
            "S.no-match",
            "S.clear-search",
            "S.loading-chats",
        ] {
            assert!(app.contains(needle), "app.slint missing {needle}");
        }
    }

    #[test]
    fn seed_decision_legacy_markers_independent() {
        // Pre-marker file: both legacy choices kept.
        assert_eq!(seed_decision(None, None), (true, true));
        // Partial: only the absent marker is legacy.
        assert_eq!(seed_decision(None, Some(false)), (true, false));
        assert_eq!(seed_decision(Some(false), None), (false, true));
        // Slice15-era: unchosen seeds, chosen kept.
        assert_eq!(seed_decision(Some(false), Some(false)), (false, false));
        assert_eq!(seed_decision(Some(true), Some(false)), (true, false));
    }

    #[test]
    fn touch_target_floor_and_exemptions() {
        assert!(touch_target_ok(48, 48, false));
        assert!(!touch_target_ok(44, 44, false));
        assert!(touch_target_ok(41, 48, true)); // documented emoji-grid exemption
    }

    #[test]
    #[expect(clippy::too_many_lines)] // one cohesive Slint geometry audit
    fn touch_target_floor_enforced_on_every_interactive_element() {
        // Full audit, not a spot check: parse both Slint
        // sources into an element tree (brace matching with
        // strings/comments blanked) and require every
        // TouchArea / GestureArea / TextInput to prove a
        // >=48px hit area in BOTH dimensions. A dimension is
        // proven by an explicit >=48px size, a
        // `Math.max(parent.<dim>, 48px)` centred expansion
        // (visual stays smaller, layout/360px geometry is
        // untouched), a >=48px layout-scaled size, a stretch /
        // full-width layout cell, or one of the two named
        // exemptions below. Anything unprovable fails with
        // its line, so a new 40/44px button cannot slip in
        // behind an unrelated 48px height nearby (the old
        // any-height-within-14-lines check could not see it).
        #[derive(Debug)]
        struct Node {
            name: String,
            parent: Option<usize>,
            line: usize,
            props: Vec<(String, String)>,
        }
        impl Node {
            fn prop(&self, key: &str) -> Option<&str> {
                self.props
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.as_str())
            }
        }
        fn blank_strings_and_comments(src: &str) -> String {
            let bytes = src.as_bytes();
            let mut out = bytes.to_vec();
            let mut i = 0;
            while i < bytes.len() {
                if src[i..].starts_with("//") {
                    while i < bytes.len() && bytes[i] != b'\n' {
                        out[i] = b' ';
                        i += 1;
                    }
                } else if src[i..].starts_with("/*") {
                    while i < bytes.len() && !src[i..].starts_with("*/") {
                        if bytes[i] != b'\n' {
                            out[i] = b' ';
                        }
                        i += 1;
                    }
                    for _ in 0..2 {
                        if i < bytes.len() {
                            out[i] = b' ';
                            i += 1;
                        }
                    }
                } else if bytes[i] == b'"' {
                    out[i] = b' ';
                    i += 1;
                    while i < bytes.len() && bytes[i] != b'"' {
                        if bytes[i] == b'\\' && i + 1 < bytes.len() {
                            out[i] = b' ';
                            i += 1;
                        }
                        if bytes[i] != b'\n' {
                            out[i] = b' ';
                        }
                        i += 1;
                    }
                    if i < bytes.len() {
                        out[i] = b' ';
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            String::from_utf8(out).expect("blanking keeps UTF-8 boundaries")
        }
        fn parse(src: &str) -> Vec<Node> {
            let blanked = blank_strings_and_comments(src);
            let mut nodes = vec![Node {
                name: "ROOT".to_string(),
                parent: None,
                line: 1,
                props: Vec::new(),
            }];
            let mut stack = vec![0usize];
            let mut last = 0usize;
            let mut line = 1usize;
            for (pos, ch) in blanked.char_indices() {
                match ch {
                    '\n' => line += 1,
                    '{' => {
                        let header = blanked[last..pos].trim();
                        let name = if let Some(rest) = header.rsplit("component ").next() {
                            if header.contains("component ") {
                                let comp =
                                    rest.split_whitespace().next().unwrap_or("?").to_string();
                                format!("component:{comp}")
                            } else {
                                header
                                    .split(|c: char| !c.is_alphanumeric() && c != '-')
                                    .rfind(|t| !t.is_empty())
                                    .unwrap_or("?")
                                    .to_string()
                            }
                        } else {
                            "?".to_string()
                        };
                        let name = if header.contains("=>") {
                            "callback".to_string()
                        } else {
                            name
                        };
                        let parent = *stack.last().unwrap();
                        nodes.push(Node {
                            name,
                            parent: Some(parent),
                            line,
                            props: Vec::new(),
                        });
                        stack.push(nodes.len() - 1);
                        last = pos + 1;
                    }
                    '}' => {
                        // slice15: brace balance is asserted,
                        // never silently absorbed -- an
                        // unbalanced edit is a parse failure.
                        assert!(stack.len() > 1, "unmatched closing brace at line {line}");
                        stack.pop();
                        last = pos + 1;
                    }
                    ';' => {
                        let stmt = blanked[last..pos].trim();
                        if let Some((key, value)) = stmt.split_once(':') {
                            let key = key.trim();
                            if !key.is_empty()
                                && key.chars().all(|c| c.is_alphanumeric() || c == '-')
                            {
                                let idx = *stack.last().unwrap();
                                nodes[idx].props.push((
                                    key.to_string(),
                                    value.split_whitespace().collect::<Vec<_>>().join(" "),
                                ));
                            }
                        }
                        last = pos + 1;
                    }
                    _ => {}
                }
            }
            assert_eq!(stack.len(), 1, "unclosed braces remain at end of source");
            nodes
        }
        fn px(expr: &str) -> Option<f32> {
            expr.strip_suffix("px")?.parse().ok()
        }
        fn touch_min_px() -> f32 {
            f32::from(u16::try_from(TOUCH_TARGET_MIN_PX).unwrap_or(u16::MAX))
        }
        fn expr_ok(nodes: &[Node], idx: usize, dim: &str, expr: &str) -> bool {
            let e = expr.trim();
            if let Some(v) = px(e) {
                return v >= touch_min_px();
            }
            if let Some(base) = e.strip_suffix(" * Theme.layout-scale") {
                // layout-scale is >= 1.0 by construction.
                return px(base).is_some_and(|v| v >= touch_min_px());
            }
            if e == format!("Math.max(parent.{dim}, 48px)")
                || e == format!("clickable ? Math.max(parent.{dim}, 48px) : parent.{dim}")
            {
                return true;
            }
            if e.starts_with("min(max(") && e.contains(", 48px)") {
                return true;
            }
            if e == "tile-size" {
                // min((root.width - 36px) / 3, 220px): 108px at 360px.
                return true;
            }
            if e == "size" {
                // CallButton circle; instance sizes asserted below.
                let mut cur = nodes[idx].parent;
                while let Some(p) = cur {
                    if nodes[p].name == "component:CallButton" {
                        return true;
                    }
                    cur = nodes[p].parent;
                }
                return false;
            }
            if dim == "width"
                && (e.starts_with("parent.width")
                    || e.starts_with("root.width")
                    || e.starts_with("min(parent.width"))
            {
                return true;
            }
            if dim == "height" && e == "root.height" {
                return true;
            }
            if dim == "height" && e == "parent.height - section-h" {
                // Chat row: parent is 72px*layout-scale + section-h.
                return true;
            }
            if e == format!("parent.{dim}") {
                let Some(parent) = nodes[idx].parent else {
                    return false;
                };
                if dim == "height" && nodes[parent].prop("vertical-stretch").is_some() {
                    return true;
                }
                return dim_ok(nodes, parent, dim);
            }
            if e == "self.width" && dim == "height" {
                // Album cell: height tracks its 86/132px width.
                let Some(parent) = nodes[idx].parent else {
                    return false;
                };
                return dim_ok(nodes, parent, "width");
            }
            // Conditional 48-or-absent cell (swatch rows):
            // present cells are 48px, absent take no space.
            if e.ends_with("? 48px : 0px") {
                return true;
            }
            // Conditional with only >=48px literal branches,
            // e.g. `is-narrow ? 180px : 220px`.
            if e.contains('?') {
                let branches: Vec<&str> = e.split(['?', ':']).collect();
                if branches.len() >= 3
                    && branches[1..]
                        .iter()
                        .all(|b| px(b.trim()).is_some_and(|v| v >= 48.0))
                {
                    return true;
                }
            }
            false
        }
        fn dim_ok(nodes: &[Node], idx: usize, dim: &str) -> bool {
            let node = &nodes[idx];
            if let Some(min) = node.prop(&format!("min-{dim}"))
                && px(min).is_some_and(|v| v >= 48.0)
            {
                return true;
            }
            if let Some(expr) = node.prop(dim) {
                return expr_ok(nodes, idx, dim, expr);
            }
            // slice15: no own size = fills the parent cell; a
            // parent min-size of 48px bounds that cell (chip
            // min-width), so the hit area is at least 48px.
            if let Some(parent) = node.parent
                && let Some(min) = nodes[parent].prop(&format!("min-{dim}"))
                && px(min).is_some_and(|v| v >= 48.0)
            {
                return true;
            }
            let Some(parent) = node.parent else {
                return false;
            };
            if let Some(expr) = nodes[parent].prop(dim) {
                return expr_ok(nodes, parent, dim, expr);
            }
            if dim == "width" {
                if nodes[parent].prop("horizontal-stretch").is_some() {
                    return true;
                }
                // Full-width cell of a vertical layout / list.
                if let Some(grand) = nodes[parent].parent
                    && (nodes[grand].name == "VerticalLayout" || nodes[grand].name == "ListView")
                    && !matches!(
                        nodes[grand].prop("alignment"),
                        Some("center" | "start" | "end")
                    )
                {
                    return true;
                }
            }
            false
        }

        let app = include_str!("../ui/app.slint");
        let components = include_str!("../ui/components.slint");
        let mut failures: Vec<String> = Vec::new();
        let mut interactive = 0usize;
        let mut expanded_h = 0usize;
        let mut expanded_w = 0usize;
        let mut emoji_exemptions = 0usize;
        let mut composer_exemptions = 0usize;
        // Named surfaces that were below the floor: each must
        // still exist and (via the universal check) prove 48px.
        let named = [
            "S.back",
            "S.search-chats",
            "S.audio-call",
            "S.video-call",
            "S.more-actions",
            "S.attach-gallery",
            "S.a11y-emoji-picker",
            "S.a11y-camera",
            "S.a11y-voice-message",
            "S.story-close",
            "S.a11y-seek",
            "S.a11y-mute",
            "S.all",
            "S.missed",
            "S.username-code",
            "S.username-scan",
            "S.presence-everyone",
            "S.pending-route-title",
            "S.auto-accept-transfer",
            "S.username-copy-link",
        ];
        let mut named_seen: Vec<&str> = Vec::new();
        for (file, src) in [("app.slint", app), ("components.slint", components)] {
            let nodes = parse(src);
            for (idx, node) in nodes.iter().enumerate() {
                if node.name == "CallButton" {
                    // Instance circle size must clear the floor.
                    let size = node.prop("size").and_then(px).unwrap_or(64.0);
                    if size < 48.0 {
                        failures.push(format!(
                            "{file}:{} CallButton size {size}px below floor",
                            node.line
                        ));
                    }
                    continue;
                }
                if !matches!(
                    node.name.as_str(),
                    "TouchArea" | "GestureArea" | "TextInput"
                ) {
                    continue;
                }
                interactive += 1;
                let parent = node.parent.map(|p| &nodes[p]);
                let label = node
                    .prop("accessible-label")
                    .or_else(|| parent.and_then(|p| p.prop("accessible-label")))
                    .unwrap_or("");
                for needle in named {
                    if label.contains(needle) && !named_seen.contains(&needle) {
                        named_seen.push(needle);
                    }
                }
                if node.prop("height") == Some("Math.max(parent.height, 48px)") {
                    expanded_h += 1;
                }
                if node.prop("width") == Some("Math.max(parent.width, 48px)") {
                    expanded_w += 1;
                }
                // A TouchArea that is a direct layout child gets
                // no usable cell from the layout: always a bug.
                if matches!(
                    parent.map(|p| p.name.as_str()),
                    Some("HorizontalLayout" | "VerticalLayout")
                ) {
                    failures.push(format!(
                        "{file}:{} {} is a direct layout child ({label})",
                        node.line, node.name
                    ));
                    continue;
                }
                for dim in ["width", "height"] {
                    if dim_ok(&nodes, idx, dim) {
                        continue;
                    }
                    // Exemption 1: 8-column emoji grid cell width
                    // (41px at 360px; expansion steals neighbours).
                    if dim == "width"
                        && parent
                            .and_then(|p| p.prop("width"))
                            .is_some_and(|w| w.contains("(root.width - 32px) / 8"))
                    {
                        emoji_exemptions += 1;
                        continue;
                    }
                    // Exemption 2: composer field is inset in a
                    // >=48px pill whose whole surface focuses it
                    // (asserted below); the field itself is 20px+
                    // of text height, not a standalone target.
                    if node.name == "TextInput"
                        && dim == "height"
                        && node.prop("height") == Some("parent.height - 28px")
                    {
                        composer_exemptions += 1;
                        continue;
                    }
                    // TextInput width is the pill width minus
                    // insets; height is proven above, and every
                    // pill is a full-width / stretch surface.
                    if node.name == "TextInput"
                        && dim == "width"
                        && node
                            .prop("width")
                            .is_some_and(|w| w.contains("parent.width"))
                    {
                        continue;
                    }
                    // TextInput height parent.height - 20px in a
                    // >=68px parent (caption/import boxes).
                    if node.name == "TextInput"
                        && dim == "height"
                        && let (Some(h), Some(ph)) = (
                            node.prop("height"),
                            parent.and_then(|p| p.prop("height")).and_then(px),
                        )
                        && h == "parent.height - 20px"
                        && ph - 20.0 >= 48.0
                    {
                        continue;
                    }
                    failures.push(format!(
                        "{file}:{} {} {dim} below/unproven 48px floor \
                         (own={:?} parent={:?} label={label})",
                        node.line,
                        node.name,
                        node.prop(dim),
                        parent.and_then(|p| p.prop(dim)),
                    ));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "touch-target floor failures:\n{}",
            failures.join("\n")
        );
        // Parser sanity: if the tree walk breaks, these counts
        // collapse instead of silently passing an empty audit.
        assert!(
            interactive >= 610,
            "only {interactive} interactive elements audited"
        );
        assert!(expanded_h >= 270, "only {expanded_h} expanded hit heights");
        assert!(expanded_w >= 95, "only {expanded_w} expanded hit widths");
        assert_eq!(emoji_exemptions, 1, "emoji grid exemption count drifted");
        assert_eq!(composer_exemptions, 1, "composer exemption count drifted");
        for needle in named {
            assert!(named_seen.contains(&needle), "named surface {needle} gone");
        }
        // Composer pill: >=48px and whole-pill focus tap.
        assert!(
            app.contains("min(max(message-field.preferred-height + 28px, 48px), 140px)"),
            "composer pill lost its 48px floor"
        );
        assert!(
            app.contains("clicked => { message-field.focus(); }"),
            "composer whole-pill focus tap gone"
        );
        // Component floors that instances rely on.
        for (needle, what) in [
            ("width: 48px; height: 48px;", "IconButton 48x48"),
            ("height: 52px;", "ActionRow 52"),
            ("height: 60px;", "NavItem 60"),
            (
                "clickable ? Math.max(parent.width, 48px)",
                "Avatar clickable expansion",
            ),
            (
                "clickable ? Math.max(parent.height, 48px)",
                "Avatar clickable expansion",
            ),
        ] {
            assert!(components.contains(needle), "components.slint lost {what}");
        }
        // BottomSheet grab handle is a full 48px target.
        assert!(
            components.contains("height: 48px;\n                Rectangle {\n                    width: 36px; height: 4px;"),
            "BottomSheet handle below 48px"
        );
    }

    #[test]
    fn touch_overlap_layout_pins() {
        // slice15: the 14 wrong-target overlap pairs found by
        // falsification are fixed in layout (48px cells /
        // pitch), not by hit-area expansion alone. The full
        // exclusivity proof is tools/check_touch_targets.py;
        // these pins keep the Rust audit honest if that guard
        // is not wired into a given CI run.
        let app = include_str!("../ui/app.slint");
        for (needle, what) in [
            // Header: 48px cells, spacing 0, avatar wrapper.
            (
                "width: 48px; height: 48px; background: transparent;",
                "header 48px cells",
            ),
            // Composer pill: 48px absolute cells partition it.
            ("x: parent.width - 96px", "composer camera cell"),
            ("x: parent.width - 48px", "composer mic cell"),
            // Add-people rows pitch 48.
            ("content-height: contacts.length * 48px", "add-people pitch"),
            // Moderation: own row, 48px cells, content height.
            (
                "group-local-moderator ? 96px : 48px",
                "moderation row height",
            ),
            (
                "tile.pinned ? S.unpin : S.moderation-pin",
                "moderation pin state in words",
            ),
            // Swatches: two rows of four 48px cells.
            ("width: idx < 4 ? 48px : 0px", "swatch row 1"),
            ("width: idx >= 4 ? 48px : 0px", "swatch row 2"),
            // Chips: cell at least the hit area.
            ("min-width: 48px; /* slice15", "chip min-width"),
            // BottomSheet cap: handoff content scrolls.
            ("can never clip the action buttons", "handoff scrollable"),
        ] {
            assert!(app.contains(needle), "app.slint lost {what}: {needle}");
        }
        // No Flickable viewport under the floor (clip truncates
        // expanded hit areas to the viewport height).
        for (idx, _) in app.match_indices("Flickable {") {
            let window = &app[idx..(idx + 200).min(app.len())];
            for h in [36, 40, 44] {
                assert!(
                    !window.contains(&format!("height: {h}px;")),
                    "Flickable at byte {idx} clips at {h}px"
                );
            }
        }
    }

    #[test]
    fn empty_loading_and_colour_redundancy_pins() {
        // slice15 verification: empty states carry a primary
        // action, loading is announced, and no state is
        // colour-only (shape/words/checked/border accompany it).
        let app = include_str!("../ui/app.slint");
        let components = include_str!("../ui/components.slint");
        for (src, needle, what) in [
            (app, "S.loading-chats", "loading chats copy"),
            (app, "accessible-live-region: polite", "live region"),
            (
                app,
                "accessible-checked: story-color-index == idx",
                "swatch checked state",
            ),
            (
                app,
                "border-width: story-color-index == idx ? 3px : 1px",
                "swatch selected ring width",
            ),
            (app, "accessible-checked: msg.selected", "selection checked"),
            (
                app,
                "opt.selected ? col-accent : col-muted",
                "poll selected ring",
            ),
            (components, "\"●\"", "DHT ready glyph"),
            (components, "\"▲\"", "DHT searching glyph"),
            (components, "\"■\"", "DHT off / offline glyph"),
            (components, "\"○ \"", "presence offline glyph"),
        ] {
            assert!(src.contains(needle), "lost {what}: {needle}");
        }
    }

    #[test]
    fn string_table_matches_strings_slint() {
        // Parity: every key this slice owns exists in
        // strings.slint with the identical EN and BN text.
        let slint = include_str!("../ui/strings.slint");
        for key in StringKey::ALL {
            let name = key.slint_name();
            assert!(
                slint.contains(&format!("property <string> {name}:")),
                "strings.slint missing {name}"
            );
            assert!(
                slint.contains(localized(key, false)),
                "strings.slint EN drift for {name}"
            );
            assert!(
                slint.contains(localized(key, true)),
                "strings.slint BN drift for {name}"
            );
        }
    }
}
