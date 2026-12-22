//! Signal-style registration lock + PIN core.
//!
//! Signal's registration lock makes a PIN required before a
//! phone number can be re-registered on a new device, so a
//! SIM-swap / number takeover alone cannot claim the account.
//! Aether has no server and no phone number: the identity is
//! the keypair, and "registering" it on a new device means
//! restoring it from an encrypted backup. So the honest
//! serverless equivalent enforced here is: when registration
//! lock is on, restoring a backup that carries this identity
//! (the record travels inside the backup's encrypted app-state)
//! requires the registration PIN in addition to the backup
//! passphrase, before anything is applied. There is no server
//! to enforce a global wait, and none is claimed: someone with
//! the identity secret itself already *is* the identity.
//!
//! Like Signal, the PIN may be numeric (4–8 digits) or
//! alphanumeric (4–64 characters), reminders periodically ask
//! for the PIN so it is not forgotten, and changing/disabling
//! requires the current PIN. The PIN is never stored: only an
//! Argon2id verifier (same cost as the screen lock) in the
//! encrypted store, with persisted failed-attempt lockout.

use rand::{TryRng, rngs::SysRng};
use serde::{Deserialize, Serialize};

use crate::app_lock::{
    PinAttempt, PinError, argon2_verifier, from_hex, lockout_millis, to_hex, validate_pin,
    wipe_bytes,
};

/// Longest accepted alphanumeric PIN (Signal caps PIN length;
/// 64 is generous for a passphrase-style PIN).
pub const ALPHANUMERIC_PIN_MAX_LEN: usize = 64;
/// Shortest accepted alphanumeric PIN.
pub const ALPHANUMERIC_PIN_MIN_LEN: usize = 4;
/// How often a reminder asks for the PIN (Signal reminds
/// periodically, spacing out over time; weekly steady-state).
pub const REMINDER_INTERVAL_MILLIS: u64 = 7 * 24 * 60 * 60 * 1000;
/// First reminder comes sooner, while the PIN is still new.
pub const FIRST_REMINDER_MILLIS: u64 = 2 * 24 * 60 * 60 * 1000;

/// Why a registration PIN was rejected at set/change time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegPinError {
    /// Numeric shape/weakness failure (shared with screen lock).
    Numeric(PinError),
    TooShort,
    TooLong,
    /// All one repeated character.
    TooWeak,
    /// Alphanumeric PINs need at least one letter and one
    /// digit, so they are not just a word or just digits
    /// wearing the alphanumeric label.
    NeedsLetterAndDigit,
}

/// Validate a candidate registration PIN.
///
/// # Errors
/// Returns the specific [`RegPinError`] so the UI can say why.
pub fn validate_reg_pin(pin: &str, alphanumeric: bool) -> Result<(), RegPinError> {
    if !alphanumeric {
        return validate_pin(pin).map_err(RegPinError::Numeric);
    }
    let mut chars: Vec<char> = pin.chars().collect();
    let result = if chars.len() < ALPHANUMERIC_PIN_MIN_LEN {
        Err(RegPinError::TooShort)
    } else if chars.len() > ALPHANUMERIC_PIN_MAX_LEN {
        Err(RegPinError::TooLong)
    } else if chars.iter().all(|c| *c == chars[0]) {
        Err(RegPinError::TooWeak)
    } else if !chars.iter().any(|c| c.is_alphabetic()) || !chars.iter().any(char::is_ascii_digit) {
        Err(RegPinError::NeedsLetterAndDigit)
    } else {
        Ok(())
    };
    chars.fill('\0');
    std::hint::black_box(&chars);
    result
}

/// Stored registration-lock record. Serialised into the
/// encrypted store (`app_state` key `registration_lock`) and
/// therefore inside encrypted backups, which is what lets a
/// restore on a new device demand the PIN. Contains no PIN
/// material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationLockRecord {
    /// Format version (1).
    pub version: u32,
    /// Random salt, lowercase hex (16 bytes).
    pub salt_hex: String,
    /// Argon2id verifier, lowercase hex (32 bytes).
    pub verifier_hex: String,
    /// True when the PIN is alphanumeric (keyboard entry),
    /// false for a numeric PIN.
    #[serde(default)]
    pub alphanumeric: bool,
    /// Registration lock toggle. The PIN can exist with the
    /// lock off (Signal keeps the PIN for other uses); only
    /// `lock_enabled` gates a restore.
    #[serde(default)]
    pub lock_enabled: bool,
    /// Periodic PIN reminders (Signal: on by default, can be
    /// turned off).
    #[serde(default = "default_true")]
    pub reminders_enabled: bool,
    /// Consecutive failed attempts since last success.
    #[serde(default)]
    pub failed_attempts: u32,
    /// Unix millis until which attempts are refused.
    #[serde(default)]
    pub locked_until_millis: u64,
    /// When the PIN was created (unix millis).
    #[serde(default)]
    pub created_millis: u64,
    /// When a reminder was last shown/answered (unix millis).
    #[serde(default)]
    pub last_reminder_millis: u64,
    /// When the PIN was last verified correctly (unix millis).
    #[serde(default)]
    pub last_verified_millis: u64,
}

fn default_true() -> bool {
    true
}

/// Create a fresh record for `pin`. Lock starts enabled —
/// creating a registration PIN from the registration-lock
/// card means the user wants the lock (Signal enables it in
/// the same flow); it can be toggled off afterwards with the
/// PIN.
///
/// # Errors
/// [`RegPinError`] via anyhow for an invalid PIN, or an
/// Argon2 / RNG failure.
pub fn create_registration_lock(
    pin: &str,
    alphanumeric: bool,
    now_millis: u64,
) -> anyhow::Result<RegistrationLockRecord> {
    validate_reg_pin(pin, alphanumeric)
        .map_err(|e| anyhow::anyhow!("invalid registration PIN: {e:?}"))?;
    let mut salt = [0u8; 16];
    SysRng
        .try_fill_bytes(&mut salt)
        .map_err(|e| anyhow::anyhow!("system RNG failed: {e}"))?;
    let mut verifier = argon2_verifier(pin, &salt)?;
    let verifier_hex = to_hex(&verifier);
    wipe_bytes(&mut verifier);
    Ok(RegistrationLockRecord {
        version: 1,
        salt_hex: to_hex(&salt),
        verifier_hex,
        alphanumeric,
        lock_enabled: true,
        reminders_enabled: true,
        failed_attempts: 0,
        locked_until_millis: 0,
        created_millis: now_millis,
        last_reminder_millis: now_millis,
        last_verified_millis: now_millis,
    })
}

impl RegistrationLockRecord {
    /// Check one PIN attempt, mutating counters/lockout. The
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
            self.last_verified_millis = now_millis;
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

    /// Whether a restore/re-registration must demand the PIN.
    #[must_use]
    pub fn gates_registration(&self) -> bool {
        self.lock_enabled
    }

    /// Whether a PIN reminder is due now: lock on, reminders
    /// on, and the interval since the last reminder (or PIN
    /// creation, for the first, sooner reminder) has elapsed.
    /// A clock set backwards never makes a reminder due early.
    #[must_use]
    pub fn reminder_due(&self, now_millis: u64) -> bool {
        if !self.lock_enabled || !self.reminders_enabled {
            return false;
        }
        // A correct PIN verification is the reminder's
        // point, so it restarts the clock too: never nag
        // right after the user just proved they know it.
        let base = self.last_reminder_millis.max(self.last_verified_millis);
        let first = base <= self.created_millis;
        let interval = if first {
            FIRST_REMINDER_MILLIS
        } else {
            REMINDER_INTERVAL_MILLIS
        };
        now_millis.saturating_sub(base) >= interval
    }

    /// Record that a reminder was answered or snoozed.
    pub fn note_reminder(&mut self, now_millis: u64) {
        self.last_reminder_millis = now_millis;
    }

    /// Replace the PIN (caller verified the current PIN
    /// first), keeping lock/reminder toggles. A fresh salt and
    /// verifier; counters reset; the reminder clock restarts
    /// so the new PIN gets its first, sooner reminder.
    ///
    /// # Errors
    /// [`RegPinError`] via anyhow, or an Argon2 / RNG failure.
    pub fn change_pin(
        &mut self,
        pin: &str,
        alphanumeric: bool,
        now_millis: u64,
    ) -> anyhow::Result<()> {
        let fresh = create_registration_lock(pin, alphanumeric, now_millis)?;
        self.salt_hex = fresh.salt_hex;
        self.verifier_hex = fresh.verifier_hex;
        self.alphanumeric = alphanumeric;
        self.failed_attempts = 0;
        self.locked_until_millis = 0;
        self.created_millis = now_millis;
        self.last_reminder_millis = now_millis;
        self.last_verified_millis = now_millis;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_and_alphanumeric_validation() {
        assert_eq!(validate_reg_pin("2580", false), Ok(()));
        assert_eq!(
            validate_reg_pin("1234", false),
            Err(RegPinError::Numeric(PinError::TooWeak))
        );
        assert_eq!(validate_reg_pin("aether42", true), Ok(()));
        assert_eq!(validate_reg_pin("ab1", true), Err(RegPinError::TooShort));
        assert_eq!(
            validate_reg_pin("onlyletters", true),
            Err(RegPinError::NeedsLetterAndDigit)
        );
        assert_eq!(
            validate_reg_pin("123456", true),
            Err(RegPinError::NeedsLetterAndDigit)
        );
        assert_eq!(validate_reg_pin("aaaa", true), Err(RegPinError::TooWeak));
        assert_eq!(
            validate_reg_pin(&"a1".repeat(33), true),
            Err(RegPinError::TooLong)
        );
    }

    #[test]
    fn record_attempt_lockout_and_change() {
        let mut record = create_registration_lock("aether42", true, 1_000).expect("create");
        assert!(record.gates_registration());
        assert!(!record.verifier_hex.contains("aether42"));
        assert_eq!(
            record.attempt("wrong1", 2_000),
            PinAttempt::Wrong { lockout_millis: 0 }
        );
        assert_eq!(record.attempt("aether42", 3_000), PinAttempt::Unlocked);
        assert_eq!(record.failed_attempts, 0);
        assert_eq!(record.last_verified_millis, 3_000);
        // Change keeps toggles, old PIN dies, new PIN works.
        record.reminders_enabled = false;
        record.change_pin("2580", false, 4_000).expect("change");
        assert!(!record.alphanumeric);
        assert!(record.lock_enabled);
        assert!(!record.reminders_enabled);
        assert!(matches!(
            record.attempt("aether42", 5_000),
            PinAttempt::Wrong { .. }
        ));
        assert_eq!(record.attempt("2580", 6_000), PinAttempt::Unlocked);
    }

    #[test]
    fn reminder_schedule_first_sooner_then_weekly() {
        let mut record = create_registration_lock("2580", false, 0).expect("create");
        assert!(!record.reminder_due(FIRST_REMINDER_MILLIS - 1));
        assert!(record.reminder_due(FIRST_REMINDER_MILLIS));
        record.note_reminder(FIRST_REMINDER_MILLIS);
        assert!(!record.reminder_due(FIRST_REMINDER_MILLIS + REMINDER_INTERVAL_MILLIS - 1));
        assert!(record.reminder_due(FIRST_REMINDER_MILLIS + REMINDER_INTERVAL_MILLIS));
        // Lock off or reminders off: never due. Clock backwards:
        // never due early.
        record.lock_enabled = false;
        assert!(!record.reminder_due(u64::MAX / 2));
        record.lock_enabled = true;
        record.reminders_enabled = false;
        assert!(!record.reminder_due(u64::MAX / 2));
        record.reminders_enabled = true;
        assert!(!record.reminder_due(0));
    }

    #[test]
    fn record_serde_round_trip_for_backup_travel() {
        // The record rides inside encrypted backups as an
        // app-state JSON value; that round-trip must be exact.
        let record = create_registration_lock("2580", false, 42).expect("create");
        let value = serde_json::to_value(&record).expect("to value");
        let back: RegistrationLockRecord = serde_json::from_value(value).expect("from value");
        assert_eq!(record, back);
    }
}
