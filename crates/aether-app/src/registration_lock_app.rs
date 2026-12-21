//! Signal-style registration lock wiring: settings card
//! (PIN set/change, lock toggle, alphanumeric option,
//! reminders toggle), periodic PIN reminder overlay, and the
//! restore gate helpers used by backup import.
//!
//! Honest scope (also stated in Settings): Aether has no
//! server or phone number, so there is no server-side
//! registration to lock. The enforceable serverless point is
//! identity restore: the record travels inside the encrypted
//! backup, and restoring that identity on a new device
//! demands this PIN (on top of the backup passphrase) before
//! anything is applied. Changing or disabling the lock
//! requires the current PIN, with persisted lockout.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use slint::{ComponentHandle, SharedString};
use tracing::warn;

use crate::app_lock::{PinAttempt, wipe_pin_string};
use crate::registration_lock::{
    RegPinError, RegistrationLockRecord, create_registration_lock, validate_reg_pin,
};
use crate::{AppState, AppWindow, is_bn, now_millis, tr};

/// Encrypted-store app-state key for the record.
pub const APP_STATE_REGISTRATION_LOCK: &str = "registration_lock";

/// slice13 F7: alphanumeric toggle preference, persisted
/// separately so flipping it before setting a PIN survives
/// reopen/restart. It never relabels an existing PIN record.
const APP_STATE_ALPHANUMERIC_PREF: &str = "registration_lock_alphanumeric_pref";

fn alphanumeric_pref(state: &AppState) -> Option<bool> {
    state
        .store
        .get_app_state::<bool>(APP_STATE_ALPHANUMERIC_PREF)
        .ok()
        .flatten()
}

fn save_alphanumeric_pref(state: &AppState, alphanumeric: bool) {
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_ALPHANUMERIC_PREF, &alphanumeric)
    {
        warn!("could not save alphanumeric preference: {e}");
    }
}

/// Toggle value to show: stored preference wins, else the
/// existing record's kind, else numeric.
fn resolve_alphanumeric(pref: Option<bool>, record: Option<&RegistrationLockRecord>) -> bool {
    pref.unwrap_or_else(|| record.is_some_and(|r| r.alphanumeric))
}

/// One Argon2 PIN verification at a time (same reason as
/// the screen lock's guard): a double submit must not
/// double-count lockout failures or keep a second PIN copy.
static VERIFY_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

/// Clear the registration-lock PIN fields on submit, so a
/// rejected entry never sits in Settings / the reminder
/// overlay waiting to be read.
fn clear_pin_fields(app: &AppWindow) {
    let empty = SharedString::default();
    app.set_reg_lock_current_pin(empty.clone());
    app.set_reg_lock_new_pin(empty.clone());
    app.set_reg_lock_confirm_pin(empty.clone());
    app.set_reg_lock_reminder_pin(empty);
}

pub fn load_record(state: &AppState) -> Option<RegistrationLockRecord> {
    match state
        .store
        .get_app_state::<RegistrationLockRecord>(APP_STATE_REGISTRATION_LOCK)
    {
        Ok(record) => record,
        Err(e) => {
            warn!("could not read registration-lock record: {e}");
            None
        }
    }
}

pub fn save_record(state: &AppState, record: &RegistrationLockRecord) {
    if let Err(e) = state
        .store
        .put_app_state(APP_STATE_REGISTRATION_LOCK, record)
    {
        warn!("could not save registration-lock record: {e}");
    }
}

/// Extract the registration-lock record from a decrypted
/// backup's table snapshot, if the backup carries one with
/// the lock on. `None` = restore needs no registration PIN
/// (older backup, or lock was off).
pub fn record_from_backup_tables(
    tables: &std::collections::BTreeMap<String, Vec<(String, serde_json::Value)>>,
) -> Option<RegistrationLockRecord> {
    let record = tables
        .get("app_state")?
        .iter()
        .find(|(key, _)| key == APP_STATE_REGISTRATION_LOCK)
        .and_then(|(_, value)| {
            serde_json::from_value::<RegistrationLockRecord>(value.clone()).ok()
        })?;
    record.gates_registration().then_some(record)
}

// slice13: pub(crate) for settings rehydrate on open (F6).
pub(crate) fn refresh_ui(app: &AppWindow, state: &AppState) {
    let record = load_record(state);
    app.set_reg_lock_has_pin(record.is_some());
    app.set_reg_lock_enabled(record.as_ref().is_some_and(|r| r.lock_enabled));
    app.set_reg_lock_alphanumeric(resolve_alphanumeric(
        alphanumeric_pref(state),
        record.as_ref(),
    ));
    app.set_reg_lock_reminders(record.as_ref().is_none_or(|r| r.reminders_enabled));
    app.set_reg_lock_reminder_due(
        record
            .as_ref()
            .is_some_and(|r| r.reminder_due(now_millis())),
    );
}

fn set_status(app: &AppWindow, state: &AppState, en: &str, bn: &str) {
    app.set_reg_lock_status(SharedString::from(tr(state, en, bn).to_string()));
}

fn pin_error_text(error: RegPinError) -> (&'static str, &'static str) {
    match error {
        RegPinError::Numeric(_) => (
            "Numeric PIN must be 4-8 digits and not easy to guess.",
            "সংখ্যার PIN ৪–৮ সংখ্যার হতে হবে এবং অনুমান করা সহজ হলে চলবে না।",
        ),
        RegPinError::TooShort => (
            "PIN must be at least 4 characters.",
            "PIN কমপক্ষে ৪ অক্ষরের হতে হবে।",
        ),
        RegPinError::TooLong => (
            "PIN must be at most 64 characters.",
            "PIN সর্বোচ্চ ৬৪ অক্ষরের হতে পারে।",
        ),
        RegPinError::TooWeak => (
            "That PIN is too easy to guess. Choose another.",
            "এই PIN অনুমান করা খুব সহজ। অন্য PIN বেছে নিন।",
        ),
        RegPinError::NeedsLetterAndDigit => (
            "Alphanumeric PIN needs at least one letter and one digit.",
            "অক্ষর-সংখ্যার PIN-এ কমপক্ষে একটি অক্ষর ও একটি সংখ্যা লাগবে।",
        ),
    }
}

/// Verify `pin` on a worker thread (Argon2id is slow),
/// persist counters, then run `on_result` on the UI thread.
/// `None` outcome = no record exists.
fn verify_async<F>(app: &AppWindow, state: &Arc<AppState>, pin: String, on_result: F) -> bool
where
    F: FnOnce(&AppWindow, &Arc<AppState>, Option<PinAttempt>) + Send + 'static,
{
    if VERIFY_IN_FLIGHT.swap(true, Ordering::SeqCst) {
        let mut pin = pin;
        wipe_pin_string(&mut pin);
        return false;
    }
    let weak = app.as_weak();
    let state = state.clone();
    std::thread::spawn(move || {
        let mut pin = pin;
        let outcome = load_record(&state).map(|mut record| {
            let attempt = record.attempt(&pin, now_millis());
            save_record(&state, &record);
            attempt
        });
        wipe_pin_string(&mut pin);
        let _ = slint::invoke_from_event_loop(move || {
            VERIFY_IN_FLIGHT.store(false, Ordering::SeqCst);
            if let Some(app) = weak.upgrade() {
                on_result(&app, &state, outcome);
            }
        });
    });
    true
}

fn wrong_pin_status(app: &AppWindow, state: &AppState, outcome: Option<PinAttempt>) {
    match outcome {
        Some(
            PinAttempt::LockedOut { remaining_millis }
            | PinAttempt::Wrong {
                lockout_millis: remaining_millis,
            },
        ) if remaining_millis > 0 => {
            let secs = remaining_millis.div_ceil(1000);
            app.set_reg_lock_status(SharedString::from(if is_bn(state) {
                format!("ভুল PIN। {secs} সেকেন্ড পর আবার চেষ্টা করুন।")
            } else {
                format!("Wrong PIN. Try again in {secs} seconds.")
            }));
        }
        _ => set_status(app, state, "Wrong current PIN.", "বর্তমান PIN ভুল।"),
    }
}

/// Wire the registration-lock card + reminder overlay.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub fn wire(app: &AppWindow, state: &Arc<AppState>) {
    refresh_ui(app, state);

    // slice13 F7: alphanumeric toggle persists immediately.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_reg_lock_alphanumeric_changed(move |alphanumeric| {
        save_alphanumeric_pref(&state_clone, alphanumeric);
        if let Some(app) = weak.upgrade() {
            refresh_ui(&app, &state_clone);
        }
    });

    // Lock toggle: enabling needs a PIN; disabling needs the
    // current PIN (verified, lockout counts).
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_reg_lock_enabled_changed(move |enabled| {
        let Some(app) = weak.upgrade() else { return };
        if enabled {
            if let Some(mut record) = load_record(&state_clone) {
                record.lock_enabled = true;
                save_record(&state_clone, &record);
                refresh_ui(&app, &state_clone);
                set_status(
                    &app,
                    &state_clone,
                    "Registration lock is on.",
                    "রেজিস্ট্রেশন লক চালু হয়েছে।",
                );
            } else {
                refresh_ui(&app, &state_clone);
                set_status(
                    &app,
                    &state_clone,
                    "Set a PIN first, then turn on registration lock.",
                    "আগে PIN সেট করুন, তারপর রেজিস্ট্রেশন লক চালু করুন।",
                );
            }
            return;
        }
        let current = app.get_reg_lock_current_pin().to_string();
        app.set_reg_lock_current_pin(SharedString::default());
        if current.is_empty() {
            refresh_ui(&app, &state_clone);
            set_status(
                &app,
                &state_clone,
                "Enter your current PIN to turn off registration lock.",
                "রেজিস্ট্রেশন লক বন্ধ করতে বর্তমান PIN দিন।",
            );
            return;
        }
        verify_async(&app, &state_clone, current, |app, state, outcome| {
            if outcome == Some(PinAttempt::Unlocked) {
                if let Some(mut record) = load_record(state) {
                    record.lock_enabled = false;
                    save_record(state, &record);
                }
                app.set_reg_lock_current_pin(SharedString::default());
                refresh_ui(app, state);
                set_status(
                    app,
                    state,
                    "Registration lock is off.",
                    "রেজিস্ট্রেশন লক বন্ধ হয়েছে।",
                );
            } else {
                refresh_ui(app, state);
                wrong_pin_status(app, state, outcome);
            }
        });
    });

    // Set / change PIN: (current, new, confirm, alphanumeric).
    // Current is required only when a PIN already exists.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_reg_lock_set_pin(move |current, new_pin, confirm, alphanumeric| {
        let Some(app) = weak.upgrade() else { return };
        let (current, mut new_pin, mut confirm) = (
            current.to_string(),
            new_pin.to_string(),
            confirm.to_string(),
        );
        clear_pin_fields(&app);
        if new_pin != confirm {
            wipe_pin_string(&mut new_pin);
            wipe_pin_string(&mut confirm);
            set_status(
                &app,
                &state_clone,
                "New PINs do not match.",
                "নতুন PIN দুটি মিলছে না।",
            );
            return;
        }
        wipe_pin_string(&mut confirm);
        if let Err(error) = validate_reg_pin(&new_pin, alphanumeric) {
            wipe_pin_string(&mut new_pin);
            let (en, bn) = pin_error_text(error);
            set_status(&app, &state_clone, en, bn);
            return;
        }
        let apply = move |app: &AppWindow, state: &Arc<AppState>, new_pin: String| {
            let weak = app.as_weak();
            let state = state.clone();
            std::thread::spawn(move || {
                let mut new_pin = new_pin;
                let now = now_millis();
                let result = match load_record(&state) {
                    Some(mut record) => record
                        .change_pin(&new_pin, alphanumeric, now)
                        .map(|()| record),
                    None => create_registration_lock(&new_pin, alphanumeric, now),
                };
                wipe_pin_string(&mut new_pin);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak.upgrade() else { return };
                    match result {
                        Ok(record) => {
                            save_record(&state, &record);
                            // slice13 F7: preference follows the
                            // PIN kind actually saved.
                            save_alphanumeric_pref(&state, record.alphanumeric);
                            app.set_reg_lock_current_pin(SharedString::default());
                            app.set_reg_lock_new_pin(SharedString::default());
                            app.set_reg_lock_confirm_pin(SharedString::default());
                            refresh_ui(&app, &state);
                            set_status(
                                &app,
                                &state,
                                "Registration PIN saved.",
                                "রেজিস্ট্রেশন PIN সংরক্ষিত হয়েছে।",
                            );
                        }
                        Err(e) => {
                            warn!("could not save registration PIN: {e}");
                            set_status(
                                &app,
                                &state,
                                "PIN could not be saved.",
                                "PIN সংরক্ষণ করা যায়নি।",
                            );
                        }
                    }
                });
            });
        };
        if load_record(&state_clone).is_some() {
            if current.is_empty() {
                let mut new_pin = new_pin;
                wipe_pin_string(&mut new_pin);
                set_status(
                    &app,
                    &state_clone,
                    "Enter your current PIN to change it.",
                    "PIN বদলাতে বর্তমান PIN দিন।",
                );
                return;
            }
            if VERIFY_IN_FLIGHT.load(Ordering::SeqCst) {
                let mut new_pin = new_pin;
                wipe_pin_string(&mut new_pin);
                let mut current = current;
                wipe_pin_string(&mut current);
                return;
            }
            let _ = verify_async(&app, &state_clone, current, move |app, state, outcome| {
                if outcome == Some(PinAttempt::Unlocked) {
                    apply(app, state, new_pin);
                } else {
                    let mut new_pin = new_pin;
                    wipe_pin_string(&mut new_pin);
                    wrong_pin_status(app, state, outcome);
                }
            });
        } else {
            apply(&app, &state_clone, new_pin);
        }
    });

    // Reminders toggle (no PIN needed, like Signal).
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_reg_lock_reminders_changed(move |enabled| {
        let Some(app) = weak.upgrade() else { return };
        if let Some(mut record) = load_record(&state_clone) {
            record.reminders_enabled = enabled;
            save_record(&state_clone, &record);
        }
        refresh_ui(&app, &state_clone);
    });

    // Reminder overlay: verify the PIN (resets the reminder
    // clock) or snooze ("remind me later" also resets it, so
    // the prompt cannot nag every launch).
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_reg_lock_reminder_verify(move |pin| {
        let Some(app) = weak.upgrade() else { return };
        let pin = pin.to_string();
        app.set_reg_lock_reminder_pin(SharedString::default());
        if pin.is_empty() {
            return;
        }
        let _ = verify_async(&app, &state_clone, pin, |app, state, outcome| {
            if outcome == Some(PinAttempt::Unlocked) {
                if let Some(mut record) = load_record(state) {
                    record.note_reminder(now_millis());
                    save_record(state, &record);
                }
                app.set_reg_lock_reminder_pin(SharedString::default());
                refresh_ui(app, state);
                set_status(app, state, "PIN confirmed.", "PIN নিশ্চিত হয়েছে।");
            } else {
                app.set_reg_lock_reminder_pin(SharedString::default());
                wrong_pin_status(app, state, outcome);
            }
        });
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_reg_lock_reminder_snooze(move || {
        let Some(app) = weak.upgrade() else { return };
        if let Some(mut record) = load_record(&state_clone) {
            record.note_reminder(now_millis());
            save_record(&state_clone, &record);
        }
        app.set_reg_lock_reminder_pin(SharedString::default());
        refresh_ui(&app, &state_clone);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    // slice13 F7: stored preference wins over record kind.
    #[test]
    fn alphanumeric_pref_resolution() {
        assert!(resolve_alphanumeric(Some(true), None));
        assert!(!resolve_alphanumeric(Some(false), None));
        assert!(!resolve_alphanumeric(None, None));
    }
}
