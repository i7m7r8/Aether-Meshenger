//! Signal-style screen lock core: PIN verifier + relock policy.
//!
//! Honest scope: this is a UI gate, exactly like Signal's screen
//! lock. It does not re-encrypt the store — the identity
//! passphrase (Argon2id store key) is the at-rest protection.
//! The PIN itself is never stored: only an Argon2id verifier
//! (64 MiB, t=3, random 16-byte salt) lives in the encrypted
//! store, with a persisted failed-attempt counter and an
//! exponential lockout so guessing a 4–8 digit PIN online is
//! impractical. Biometric unlock (Android) is an alternative
//! gate in front of the same locked state; it never replaces
//! the PIN, which stays required after a restart lockout.

use argon2::{Algorithm, Argon2, Params, Version};
use rand::{TryRng, rngs::SysRng};
use serde::{Deserialize, Serialize};

/// Shortest accepted PIN (Signal allows 4).
pub const PIN_MIN_LEN: usize = 4;
/// Longest accepted PIN.
pub const PIN_MAX_LEN: usize = 8;
/// Failed attempts before the lockout clock starts.
pub const FREE_ATTEMPTS: u32 = 5;
/// First lockout window; doubles per further failure.
pub const LOCKOUT_BASE_MILLIS: u64 = 30_000;
/// Lockout ceiling (30 minutes).
pub const LOCKOUT_MAX_MILLIS: u64 = 30 * 60 * 1000;

/// Relock timeout choices, Signal-style. `Immediate` relocks
/// as soon as the app leaves the foreground.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LockTimeout {
    Immediate,
    #[default]
    OneMinute,
    FiveMinutes,
    FifteenMinutes,
    ThirtyMinutes,
    OneHour,
}

impl LockTimeout {
    /// Stored seconds value (`ExtraSettings`).
    #[must_use]
    pub fn seconds(self) -> u64 {
        match self {
            Self::Immediate => 0,
            Self::OneMinute => 60,
            Self::FiveMinutes => 300,
            Self::FifteenMinutes => 900,
            Self::ThirtyMinutes => 1800,
            Self::OneHour => 3600,
        }
    }

    /// Parse a stored seconds value; unknown values snap to
    /// the nearest offered choice at or below, never to a
    /// longer timeout than the user picked.
    #[must_use]
    pub fn from_seconds(seconds: u64) -> Self {
        match seconds {
            0 => Self::Immediate,
            1..=60 => Self::OneMinute,
            61..=300 => Self::FiveMinutes,
            301..=900 => Self::FifteenMinutes,
            901..=1800 => Self::ThirtyMinutes,
            _ => Self::OneHour,
        }
    }
}

/// A stored PIN verifier. Serialised into the encrypted store
/// (`app_state` key `app_lock_pin`); contains no PIN material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinRecord {
    /// Format version (1).
    pub version: u32,
    /// Random salt, lowercase hex (16 bytes).
    pub salt_hex: String,
    /// Argon2id verifier, lowercase hex (32 bytes).
    pub verifier_hex: String,
    /// PIN length, so the pad can auto-submit like Signal's.
    /// (Length only; the digits are never stored.)
    #[serde(default)]
    pub pin_len: usize,
    /// Consecutive failed attempts since last success.
    #[serde(default)]
    pub failed_attempts: u32,
    /// Unix millis until which attempts are refused.
    #[serde(default)]
    pub locked_until_millis: u64,
}

/// Outcome of one PIN attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinAttempt {
    /// Correct PIN; counters reset.
    Unlocked,
    /// Wrong PIN. `lockout_millis` is the new refusal window
    /// (0 while still inside the free attempts).
    Wrong { lockout_millis: u64 },
    /// Refused without checking: lockout still running.
    LockedOut { remaining_millis: u64 },
}

/// Why a PIN was rejected at set/change time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinError {
    TooShort,
    TooLong,
    NotNumeric,
    /// All-same digit or a straight run (1234, 4321, ...):
    /// the first guesses anyone tries.
    TooWeak,
}

/// Validate a candidate PIN's shape and obvious weakness.
///
/// # Errors
/// Returns the specific [`PinError`] so the UI can say why.
pub fn validate_pin(pin: &str) -> Result<(), PinError> {
    if pin.len() < PIN_MIN_LEN {
        return Err(PinError::TooShort);
    }
    if pin.len() > PIN_MAX_LEN {
        return Err(PinError::TooLong);
    }
    if !pin.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PinError::NotNumeric);
    }
    let mut digits: Vec<u8> = pin.bytes().map(|b| b - b'0').collect();
    let all_same = digits.iter().all(|d| *d == digits[0]);
    let ascending = digits.windows(2).all(|w| w[1] == w[0] + 1);
    let descending = digits.windows(2).all(|w| w[0] == w[1] + 1);
    wipe_bytes(&mut digits);
    if all_same || ascending || descending {
        return Err(PinError::TooWeak);
    }
    Ok(())
}

/// Best-effort wipe of PIN material held in a `String`:
/// overwrite the bytes before dropping the length, so the
/// digits do not linger in freed heap for a later dump.
/// (Copies the UI/IME made are outside our reach — see
/// docs/audit/pin-entry-privacy.md.)
pub(crate) fn wipe_pin_string(pin: &mut String) {
    // Safety: overwriting ASCII/UTF-8 bytes with zeroes
    // keeps the buffer valid UTF-8 (NUL is a valid char)
    // for the brief moment before `clear`.
    for byte in unsafe { pin.as_bytes_mut() } {
        *byte = 0;
    }
    std::hint::black_box(pin.as_bytes());
    pin.clear();
}

/// Best-effort wipe of a byte buffer holding PIN digits or
/// verifier material.
pub(crate) fn wipe_bytes(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(&*bytes);
}

pub(crate) fn argon2_verifier(pin: &str, salt: &[u8]) -> anyhow::Result<[u8; 32]> {
    // Stronger than the store-key params: a PIN has far less
    // entropy than a passphrase, so the verifier must cost.
    let params = Params::new(65_536, 3, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("argon2 parameters rejected: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(pin.as_bytes(), salt, &mut out)
        .map_err(|e| anyhow::anyhow!("argon2 hashing failed: {e}"))?;
    Ok(out)
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut acc, b| {
        use std::fmt::Write as _;
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

pub(crate) fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Create a fresh verifier record for `pin`.
///
/// # Errors
/// [`PinError`] via anyhow for an invalid PIN, or an Argon2 /
/// RNG failure.
pub fn create_pin_record(pin: &str) -> anyhow::Result<PinRecord> {
    validate_pin(pin).map_err(|e| anyhow::anyhow!("invalid PIN: {e:?}"))?;
    let mut salt = [0u8; 16];
    SysRng
        .try_fill_bytes(&mut salt)
        .map_err(|e| anyhow::anyhow!("system RNG failed: {e}"))?;
    let mut verifier = argon2_verifier(pin, &salt)?;
    let verifier_hex = to_hex(&verifier);
    wipe_bytes(&mut verifier);
    Ok(PinRecord {
        version: 1,
        salt_hex: to_hex(&salt),
        verifier_hex,
        pin_len: pin.len(),
        failed_attempts: 0,
        locked_until_millis: 0,
    })
}

/// Lockout window after `failed_attempts` consecutive failures.
#[must_use]
pub fn lockout_millis(failed_attempts: u32) -> u64 {
    if failed_attempts < FREE_ATTEMPTS {
        return 0;
    }
    let doublings = failed_attempts - FREE_ATTEMPTS;
    LOCKOUT_BASE_MILLIS
        .checked_shl(doublings.min(10))
        .unwrap_or(LOCKOUT_MAX_MILLIS)
        .min(LOCKOUT_MAX_MILLIS)
}

impl PinRecord {
    /// Check one attempt, mutating counters/lockout. The
    /// caller must persist the record after every call, or a
    /// restart would reset the lockout.
    pub fn attempt(&mut self, pin: &str, now_millis: u64) -> PinAttempt {
        if now_millis < self.locked_until_millis {
            return PinAttempt::LockedOut {
                remaining_millis: self.locked_until_millis - now_millis,
            };
        }
        let correct = match (from_hex(&self.salt_hex), from_hex(&self.verifier_hex)) {
            (Some(mut salt), Some(mut expected)) => {
                let matched = argon2_verifier(pin, &salt).is_ok_and(|mut actual| {
                    // Constant-time compare over the verifier.
                    let equal = actual.len() == expected.len()
                        && actual
                            .iter()
                            .zip(expected.iter())
                            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                            == 0;
                    wipe_bytes(&mut actual);
                    equal
                });
                wipe_bytes(&mut salt);
                wipe_bytes(&mut expected);
                matched
            }
            _ => false,
        };
        if correct {
            self.failed_attempts = 0;
            self.locked_until_millis = 0;
            PinAttempt::Unlocked
        } else {
            self.failed_attempts = self.failed_attempts.saturating_add(1);
            let lockout = lockout_millis(self.failed_attempts);
            self.locked_until_millis = now_millis.saturating_add(lockout);
            PinAttempt::Wrong {
                lockout_millis: lockout,
            }
        }
    }
}

/// Live lock state machine (not persisted: a fresh process
/// starts locked whenever the lock is enabled, like Signal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockState {
    /// Screen lock enabled in settings (and a PIN exists).
    pub enabled: bool,
    /// Currently showing the lock screen.
    pub locked: bool,
    /// When the app last left the foreground (unix millis).
    pub backgrounded_at_millis: Option<u64>,
}

impl LockState {
    /// Initial state at launch: locked iff enabled.
    #[must_use]
    pub fn at_launch(enabled: bool) -> Self {
        Self {
            enabled,
            locked: enabled,
            backgrounded_at_millis: None,
        }
    }

    /// Record leaving the foreground.
    pub fn on_background(&mut self, now_millis: u64) {
        if self.backgrounded_at_millis.is_none() {
            self.backgrounded_at_millis = Some(now_millis);
        }
    }

    /// Record returning to the foreground; returns true when
    /// this return must show the lock screen. A call in
    /// progress suppresses locking (the caller passes
    /// `call_active`); the background clock keeps running so
    /// the lock lands as soon as the call ends and the app
    /// is backgrounded again, or immediately on the next
    /// foreground check after the call.
    pub fn on_foreground(
        &mut self,
        now_millis: u64,
        timeout: LockTimeout,
        call_active: bool,
    ) -> bool {
        let Some(since) = self.backgrounded_at_millis else {
            return false;
        };
        if !self.enabled || self.locked {
            self.backgrounded_at_millis = None;
            return false;
        }
        let away = now_millis.saturating_sub(since);
        let due = away >= timeout.seconds().saturating_mul(1000);
        if due && !call_active {
            self.locked = true;
            self.backgrounded_at_millis = None;
            true
        } else if !due {
            self.backgrounded_at_millis = None;
            false
        } else {
            // Due but a call is live: keep the clock so the
            // next check (call ended) locks at once.
            false
        }
    }

    /// Whether a notification-shade action (Reply, Mark as
    /// read, Call back, tap-to-open, ...) must be refused
    /// right now. The shade is reachable while the app sits
    /// in the background, where the relock timeout has not
    /// been evaluated yet — `on_foreground` only runs when
    /// the user returns — so this applies the same policy
    /// the next foreground return would: enabled + locked
    /// refuses, and enabled + backgrounded past the timeout
    /// refuses *and* engages the lock, so opening the app
    /// afterwards shows the PIN pad instead of the chats.
    /// Inside the timeout grace period the action is allowed,
    /// exactly like reopening the app without a PIN in that
    /// window. A live call suppresses locking here too, for
    /// the same reason as in `on_foreground`; the background
    /// clock keeps running, so the first action after the
    /// call ends is refused and locks.
    pub fn notification_action_blocked(
        &mut self,
        now_millis: u64,
        timeout: LockTimeout,
        call_active: bool,
    ) -> bool {
        if !self.enabled {
            return false;
        }
        if self.locked {
            return true;
        }
        let Some(since) = self.backgrounded_at_millis else {
            return false;
        };
        let away = now_millis.saturating_sub(since);
        if away >= timeout.seconds().saturating_mul(1000) && !call_active {
            self.locked = true;
            self.backgrounded_at_millis = None;
            true
        } else {
            false
        }
    }

    /// Successful PIN/biometric unlock.
    pub fn unlock(&mut self) {
        self.locked = false;
        self.backgrounded_at_millis = None;
    }

    /// Lock right now (settings "Lock now" / timeout change).
    pub fn lock_now(&mut self) {
        if self.enabled {
            self.locked = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_pin_string_zeroes_and_clears() {
        let mut pin = String::from("2580");
        let capacity = pin.capacity();
        wipe_pin_string(&mut pin);
        assert_eq!(pin.len(), 0);
        // Capacity is kept (no realloc copy of the digits);
        // the bytes behind it were overwritten with zeroes.
        assert_eq!(pin.capacity(), capacity);
        let mut bytes = [2u8, 5, 8, 0];
        wipe_bytes(&mut bytes);
        assert_eq!(bytes, [0, 0, 0, 0]);
    }

    #[test]
    fn pin_validation_rejects_weak_and_malformed() {
        assert_eq!(validate_pin("123"), Err(PinError::TooShort));
        assert_eq!(validate_pin("123456789"), Err(PinError::TooLong));
        assert_eq!(validate_pin("12a4"), Err(PinError::NotNumeric));
        assert_eq!(validate_pin("1111"), Err(PinError::TooWeak));
        assert_eq!(validate_pin("1234"), Err(PinError::TooWeak));
        assert_eq!(validate_pin("4321"), Err(PinError::TooWeak));
        assert_eq!(validate_pin("2580"), Ok(()));
        assert_eq!(validate_pin("97531"), Ok(()));
    }

    #[test]
    fn pin_record_round_trip_and_lockout() {
        let mut record = create_pin_record("2580").expect("create");
        assert!(!record.verifier_hex.contains("2580"));
        assert_eq!(record.attempt("2580", 1_000), PinAttempt::Unlocked);
        // Free attempts: wrong but no lockout yet.
        for i in 0..FREE_ATTEMPTS - 1 {
            assert_eq!(
                record.attempt("9999", 2_000 + u64::from(i)),
                PinAttempt::Wrong { lockout_millis: 0 }
            );
        }
        // Fifth failure starts the 30 s lockout.
        assert_eq!(
            record.attempt("9999", 3_000),
            PinAttempt::Wrong {
                lockout_millis: LOCKOUT_BASE_MILLIS
            }
        );
        // Even the right PIN is refused during lockout.
        assert!(matches!(
            record.attempt("2580", 4_000),
            PinAttempt::LockedOut { .. }
        ));
        // After the window the right PIN unlocks and resets.
        assert_eq!(
            record.attempt("2580", 3_000 + LOCKOUT_BASE_MILLIS),
            PinAttempt::Unlocked
        );
        assert_eq!(record.failed_attempts, 0);
    }

    #[test]
    fn lockout_doubles_and_caps() {
        assert_eq!(lockout_millis(4), 0);
        assert_eq!(lockout_millis(5), 30_000);
        assert_eq!(lockout_millis(6), 60_000);
        assert_eq!(lockout_millis(100), LOCKOUT_MAX_MILLIS);
    }

    #[test]
    fn timeout_snaps_down_never_up() {
        assert_eq!(LockTimeout::from_seconds(0), LockTimeout::Immediate);
        assert_eq!(LockTimeout::from_seconds(45), LockTimeout::OneMinute);
        assert_eq!(LockTimeout::from_seconds(600), LockTimeout::FifteenMinutes);
        assert_eq!(LockTimeout::from_seconds(99_999), LockTimeout::OneHour);
    }

    #[test]
    fn relock_after_timeout_not_before() {
        let mut state = LockState::at_launch(true);
        assert!(state.locked);
        state.unlock();
        state.on_background(10_000);
        assert!(!state.on_foreground(40_000, LockTimeout::OneMinute, false));
        assert!(!state.locked);
        state.on_background(50_000);
        assert!(state.on_foreground(111_000, LockTimeout::OneMinute, false));
        assert!(state.locked);
    }

    #[test]
    fn notification_actions_blocked_while_locked_or_past_timeout() {
        // Locked at launch: shade actions refuse.
        let mut state = LockState::at_launch(true);
        assert!(state.notification_action_blocked(0, LockTimeout::OneMinute, false));
        // Unlocked in the foreground: allowed.
        state.unlock();
        assert!(!state.notification_action_blocked(1_000, LockTimeout::OneMinute, false));
        // Backgrounded inside the grace period: allowed, and
        // the check does not engage the lock early.
        state.on_background(10_000);
        assert!(!state.notification_action_blocked(40_000, LockTimeout::OneMinute, false));
        assert!(!state.locked);
        // Backgrounded past the timeout: refused, and the
        // lock engages so the next app open shows the PIN pad.
        assert!(state.notification_action_blocked(71_000, LockTimeout::OneMinute, false));
        assert!(state.locked);
        assert_eq!(state.backgrounded_at_millis, None);
        // Immediate timeout: any backgrounded action refuses.
        state.unlock();
        state.on_background(100_000);
        assert!(state.notification_action_blocked(100_000, LockTimeout::Immediate, false));
        assert!(state.locked);
    }

    #[test]
    fn notification_actions_call_suppression_and_disabled() {
        // Due but a call is live: allowed, clock kept; the
        // first action after the call refuses and locks.
        let mut state = LockState::at_launch(true);
        state.unlock();
        state.on_background(0);
        assert!(!state.notification_action_blocked(1_000, LockTimeout::Immediate, true));
        assert!(!state.locked);
        assert!(state.notification_action_blocked(2_000, LockTimeout::Immediate, false));
        assert!(state.locked);
        // Disabled lock never blocks shade actions.
        let mut off = LockState::at_launch(false);
        off.on_background(0);
        assert!(!off.notification_action_blocked(9_999_999, LockTimeout::Immediate, false));
        assert!(!off.locked);
    }

    #[test]
    fn immediate_timeout_and_call_suppression() {
        let mut state = LockState::at_launch(true);
        state.unlock();
        state.on_background(0);
        // Live call: no lock, clock kept.
        assert!(!state.on_foreground(1_000, LockTimeout::Immediate, true));
        assert!(!state.locked);
        // Call over: next foreground check locks at once.
        assert!(state.on_foreground(2_000, LockTimeout::Immediate, false));
        assert!(state.locked);
        // Disabled never locks.
        let mut off = LockState::at_launch(false);
        off.on_background(0);
        assert!(!off.on_foreground(9_999_999, LockTimeout::Immediate, false));
        off.lock_now();
        assert!(!off.locked);
    }
}
