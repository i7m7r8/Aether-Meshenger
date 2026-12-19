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

use slint::SharedString;
use tracing::warn;

use crate::app_lock::PinAttempt;
use crate::registration_lock::{
    RegPinError, RegistrationLockRecord, create_registration_lock, validate_reg_pin,
};
use crate::{AppState, AppWindow, is_bn, now_millis, tr};

/// Encrypted-store app-state key for the record.
pub const APP_STATE_REGISTRATION_LOCK: &str = "registration_lock";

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

fn refresh_ui(app: &AppWindow, state: &AppState) {
    let record = load_record(state);
    app.set_reg_lock_has_pin(record.is_some());
    app.set_reg_lock_enabled(record.as_ref().is_some_and(|r| r.lock_enabled));
    app.set_reg_lock_alphanumeric(record.as_ref().is_some_and(|r| r.alphanumeric));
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
fn verify_async<F>(app: &AppWindow, state: &Arc<AppState>, pin: String, on_result: F)
where
    F: FnOnce(&AppWindow, &Arc<AppState>, Option<PinAttempt>) + Send + 'static,
{
    let weak = app.as_weak();
    let state = state.clone();
    std::thread::spawn(move || {
        let outcome = load_record(&state).map(|mut record| {
            let attempt = record.attempt(&pin, now_millis());
            save_record(&state, &record);
            attempt
        });
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = weak.upgrade() {
                on_result(&app, &state, outcome);
            }
        });
    });
}

fn wrong_pin_status(app: &AppWindow, state: &AppState, outcome: Option<PinAttempt>) {
    match outcome {
        Some(PinAttempt::LockedOut { remaining_millis })
        | Some(PinAttempt::Wrong {
            lockout_millis: remaining_millis,
        }) if remaining_millis > 0 => {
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
pub fn wire(app: &AppWindow, state: &Arc<AppState>) {
    refresh_ui(app, state);

    // Lock toggle: enabling needs a PIN; disabling needs the
    // current PIN (verified, lockout counts).
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_reg_lock_enabled_changed(move |enabled| {
        let Some(app) = weak.upgrade() else { return };
        if enabled {
            match load_record(&state_clone) {
                Some(mut record) => {
                    record.lock_enabled = true;
                    save_record(&state_clone, &record);
                    refresh_ui(&app, &state_clone);
                    set_status(
                        &app,
                        &state_clone,
                        "Registration lock is on.",
                        "রেজিস্ট্রেশন লক চালু হয়েছে।",
                    );
                }
                None => {
                    refresh_ui(&app, &state_clone);
                    set_status(
                        &app,
                        &state_clone,
                        "Set a PIN first, then turn on registration lock.",
                        "আগে PIN সেট করুন, তারপর রেজিস্ট্রেশন লক চালু করুন।",
                    );
                }
            }
            return;
        }
        let current = app.get_reg_lock_current_pin().to_string();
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
        let (current, new_pin, confirm) = (
            current.to_string(),
            new_pin.to_string(),
            confirm.to_string(),
        );
        if new_pin != confirm {
            set_status(
                &app,
                &state_clone,
                "New PINs do not match.",
                "নতুন PIN দুটি মিলছে না।",
            );
            return;
        }
        if let Err(error) = validate_reg_pin(&new_pin, alphanumeric) {
            let (en, bn) = pin_error_text(error);
            set_status(&app, &state_clone, en, bn);
            return;
        }
        let apply = |app: &AppWindow, state: &Arc<AppState>, new_pin: String| {
            let weak = app.as_weak();
            let state = state.clone();
            std::thread::spawn(move || {
                let now = now_millis();
                let result = match load_record(&state) {
                    Some(mut record) => record
                        .change_pin(&new_pin, alphanumeric, now)
                        .map(|()| record),
                    None => create_registration_lock(&new_pin, alphanumeric, now),
                };
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak.upgrade() else { return };
                    match result {
                        Ok(record) => {
                            save_record(&state, &record);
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
                set_status(
                    &app,
                    &state_clone,
                    "Enter your current PIN to change it.",
                    "PIN বদলাতে বর্তমান PIN দিন।",
                );
                return;
            }
            verify_async(&app, &state_clone, current, move |app, state, outcome| {
                if outcome == Some(PinAttempt::Unlocked) {
                    apply(app, state, new_pin);
                } else {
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
        if pin.is_empty() {
            return;
        }
        verify_async(&app, &state_clone, pin, |app, state, outcome| {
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
