//! Signal-style screen lock wiring: PIN pad overlay, settings
//! card, relock-on-background timeout, Android biometric /
//! device-credential prompt in front of the PIN.
//!
//! Honest scope (also stated in Settings): this is a UI gate
//! like Signal's screen lock. It does not re-encrypt the
//! store; the identity passphrase does that. The PIN verifier
//! (Argon2id, see [`crate::app_lock`]) lives in the encrypted
//! store under `app_lock_pin`, never in settings or plaintext.
//! A live call suppresses locking so a call is never cut off
//! by the lock screen; the lock lands on the next foreground
//! check after the call. Desktop has no background/foreground
//! signal here, so relock there is launch + "Lock now" only,
//! and biometric is Android-only (PIN everywhere).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{SharedString, Weak};
use tracing::warn;

use crate::app_lock::{
    LockState, LockTimeout, PinAttempt, PinError, PinRecord, create_pin_record, validate_pin,
};
use crate::{AppState, AppWindow, ExtraSettings, is_bn, now_millis, save_extra_settings, tr};

/// Encrypted-store app-state key for the PIN verifier.
const APP_STATE_APP_LOCK_PIN: &str = "app_lock_pin";

/// Live lock state. One app process, one lock — the same
/// static shape as `APP_WEAK` in lib.rs, so no AppState field
/// churn. Starts disabled/unlocked; `wire` initialises it
/// from settings (locked at launch when enabled).
static LOCK: Mutex<LockState> = Mutex::new(LockState {
    enabled: false,
    locked: false,
    backgrounded_at_millis: None,
});
/// Biometric prompt already shown for this lock episode, so
/// cancelling it falls back to the PIN pad instead of
/// re-prompting every tick.
static BIOMETRIC_PROMPTED: Mutex<bool> = Mutex::new(false);
/// Last foreground observation, for transition detection.
static WAS_FOREGROUND: Mutex<bool> = Mutex::new(true);

fn load_pin_record(state: &AppState) -> Option<PinRecord> {
    match state
        .store
        .get_app_state::<PinRecord>(APP_STATE_APP_LOCK_PIN)
    {
        Ok(record) => record,
        Err(e) => {
            warn!("could not read app-lock PIN record: {e}");
            None
        }
    }
}

fn save_pin_record(state: &AppState, record: &PinRecord) {
    if let Err(e) = state.store.put_app_state(APP_STATE_APP_LOCK_PIN, record) {
        warn!("could not save app-lock PIN record: {e}");
    }
}

fn extra(state: &AppState) -> ExtraSettings {
    state
        .extra_settings
        .lock()
        .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone())
}

fn persist_extra(state: &AppState, extra: ExtraSettings) {
    if let Err(e) = save_extra_settings(&state.store, &state.data_dir, &extra) {
        warn!("failed to save app-lock settings: {e}");
    }
    if let Ok(mut guard) = state.extra_settings.lock() {
        *guard = extra;
    }
}

fn call_active(state: &AppState) -> bool {
    state.call.lock().is_ok_and(|guard| guard.is_some())
        || state
            .pending_call_offer
            .lock()
            .is_ok_and(|guard| guard.is_some())
        || state.group_call.lock().is_ok_and(|guard| guard.is_active())
}

fn refresh_ui(app: &AppWindow, state: &AppState) {
    let settings = extra(state);
    let pin_record = load_pin_record(state);
    let has_pin = pin_record.is_some();
    app.set_app_lock_pin_length(
        pin_record.map_or(0, |record| i32::try_from(record.pin_len).unwrap_or(0)),
    );
    let locked = LOCK.lock().is_ok_and(|guard| guard.locked);
    app.set_app_lock_enabled(settings.app_lock_enabled && has_pin);
    app.set_app_lock_has_pin(has_pin);
    app.set_app_lock_timeout_secs(
        i32::try_from(LockTimeout::from_seconds(settings.app_lock_timeout_secs).seconds())
            .unwrap_or(60),
    );
    app.set_app_lock_biometric(settings.app_lock_biometric);
    app.set_app_lock_biometric_available(crate::android::biometric_available());
    app.set_app_lock_locked(locked);
    if !locked {
        app.set_app_lock_pin_input(SharedString::default());
        app.set_app_lock_error(SharedString::default());
    }
}

fn set_status(app: &AppWindow, state: &AppState, en: &str, bn: &str) {
    app.set_app_lock_status(SharedString::from(tr(state, en, bn).to_string()));
}

fn set_error(app: &AppWindow, state: &AppState, en: &str, bn: &str) {
    app.set_app_lock_error(SharedString::from(tr(state, en, bn).to_string()));
}

fn pin_error_text(error: PinError) -> (&'static str, &'static str) {
    match error {
        PinError::TooShort => (
            "PIN must be at least 4 digits.",
            "PIN কমপক্ষে ৪ সংখ্যার হতে হবে।",
        ),
        PinError::TooLong => (
            "PIN must be at most 8 digits.",
            "PIN সর্বোচ্চ ৮ সংখ্যার হতে পারে।",
        ),
        PinError::NotNumeric => ("PIN must be digits only.", "PIN শুধু সংখ্যা হতে হবে।"),
        PinError::TooWeak => (
            "That PIN is too easy to guess. Choose another.",
            "এই PIN অনুমান করা খুব সহজ। অন্য PIN বেছে নিন।",
        ),
    }
}

/// Verify `pin` against the stored record on a worker thread
/// (Argon2id is deliberately slow), persist counters, then
/// run `on_result` on the UI thread with the attempt outcome.
/// `None` outcome = no PIN record exists.
fn verify_pin_async<F>(app: &AppWindow, state: &Arc<AppState>, pin: String, on_result: F)
where
    F: FnOnce(&AppWindow, &Arc<AppState>, Option<PinAttempt>) + Send + 'static,
{
    let weak = app.as_weak();
    let state = state.clone();
    std::thread::spawn(move || {
        let outcome = load_pin_record(&state).map(|mut record| {
            let attempt = record.attempt(&pin, now_millis());
            save_pin_record(&state, &record);
            attempt
        });
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = weak.upgrade() {
                on_result(&app, &state, outcome);
            }
        });
    });
}

fn unlock_now(app: &AppWindow, state: &AppState) {
    if let Ok(mut guard) = LOCK.lock() {
        guard.unlock();
    }
    if let Ok(mut prompted) = BIOMETRIC_PROMPTED.lock() {
        *prompted = false;
    }
    refresh_ui(app, state);
}

fn maybe_prompt_biometric(app: &AppWindow, state: &AppState) {
    let settings = extra(state);
    let locked = LOCK.lock().is_ok_and(|guard| guard.locked);
    if !locked || !settings.app_lock_biometric || !crate::android::biometric_available() {
        return;
    }
    if let Ok(mut prompted) = BIOMETRIC_PROMPTED.lock() {
        if *prompted {
            return;
        }
        *prompted = true;
    }
    let (title, subtitle) = if is_bn(state) {
        ("AetherMesh আনলক করুন", "আঙুলের ছাপ, মুখ বা ডিভাইস PIN ব্যবহার করুন")
    } else {
        (
            "Unlock AetherMesh",
            "Use your fingerprint, face, or device PIN",
        )
    };
    if !crate::android::request_biometric_unlock(title, subtitle) {
        set_error(
            app,
            state,
            "Biometric prompt could not start. Enter your PIN.",
            "বায়োমেট্রিক প্রম্পট শুরু করা যায়নি। আপনার PIN দিন।",
        );
    }
}

/// One 500 ms tick: foreground transitions -> relock policy,
/// biometric result polling. Runs on the UI thread.
fn tick(app: &AppWindow, state: &Arc<AppState>) {
    // Biometric result first: success unlocks immediately.
    match crate::android::poll_biometric_result() {
        1 => {
            unlock_now(app, state);
            return;
        }
        2 | 3 => {
            set_error(
                app,
                state,
                "Biometric unlock did not complete. Enter your PIN.",
                "বায়োমেট্রিক আনলক সম্পূর্ণ হয়নি। আপনার PIN দিন।",
            );
        }
        _ => {}
    }
    let foreground = crate::android::app_in_foreground();
    let was = WAS_FOREGROUND.lock().map_or(true, |guard| *guard);
    if let Ok(mut guard) = WAS_FOREGROUND.lock() {
        *guard = foreground;
    }
    if was && !foreground {
        if let Ok(mut guard) = LOCK.lock() {
            guard.on_background(now_millis());
        }
        return;
    }
    if foreground {
        let timeout = LockTimeout::from_seconds(extra(state).app_lock_timeout_secs);
        let due = LOCK
            .lock()
            .is_ok_and(|mut guard| guard.on_foreground(now_millis(), timeout, call_active(state)));
        if due {
            if let Ok(mut prompted) = BIOMETRIC_PROMPTED.lock() {
                *prompted = false;
            }
            refresh_ui(app, state);
        }
        maybe_prompt_biometric(app, state);
    }
}

/// Wire the screen lock: initial state, settings callbacks,
/// PIN pad, biometric button, relock tick.
pub fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let settings = extra(state);
    let pin_record = load_pin_record(state);
    let has_pin = pin_record.is_some();
    app.set_app_lock_pin_length(
        pin_record.map_or(0, |record| i32::try_from(record.pin_len).unwrap_or(0)),
    );
    if let Ok(mut guard) = LOCK.lock() {
        *guard = LockState::at_launch(settings.app_lock_enabled && has_pin);
    }
    refresh_ui(app, state);
    maybe_prompt_biometric(app, state);

    // Relock / biometric tick. The thread ends when the
    // event loop is gone (invoke fails / window dropped).
    {
        let weak: Weak<AppWindow> = app.as_weak();
        let state = state.clone();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(500));
                let weak_tick = weak.clone();
                let state_tick = state.clone();
                let sent = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak_tick.upgrade() {
                        tick(&app, &state_tick);
                    }
                });
                if sent.is_err() || weak.upgrade().is_none() {
                    break;
                }
            }
        });
    }

    wire_pin_pad(app, state);
    wire_settings(app, state);
}

fn wire_pin_pad(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_app_lock_unlock_pin(move |pin| {
        let Some(app) = weak.upgrade() else { return };
        let pin = pin.to_string();
        if pin.is_empty() {
            return;
        }
        app.set_app_lock_error(SharedString::default());
        verify_pin_async(
            &app,
            &state_clone,
            pin,
            |app, state, outcome| match outcome {
                Some(PinAttempt::Unlocked) => unlock_now(app, state),
                Some(PinAttempt::Wrong { lockout_millis }) => {
                    app.set_app_lock_pin_input(SharedString::default());
                    if lockout_millis > 0 {
                        let secs = lockout_millis / 1000;
                        app.set_app_lock_error(SharedString::from(if is_bn(state) {
                            format!("ভুল PIN। {secs} সেকেন্ড পর আবার চেষ্টা করুন।")
                        } else {
                            format!("Wrong PIN. Try again in {secs} seconds.")
                        }));
                    } else {
                        set_error(app, state, "Wrong PIN.", "ভুল PIN।");
                    }
                }
                Some(PinAttempt::LockedOut { remaining_millis }) => {
                    app.set_app_lock_pin_input(SharedString::default());
                    let secs = remaining_millis.div_ceil(1000);
                    app.set_app_lock_error(SharedString::from(if is_bn(state) {
                        format!("অনেকবার ভুল হয়েছে। {secs} সেকেন্ড পর আবার চেষ্টা করুন।")
                    } else {
                        format!("Too many attempts. Try again in {secs} seconds.")
                    }));
                }
                None => {
                    // Enabled but record gone: never trap the user.
                    unlock_now(app, state);
                }
            },
        );
    });

    {
        let weak = app.as_weak();
        app.on_app_lock_pin_backspace(move || {
            let Some(app) = weak.upgrade() else { return };
            let mut pin = app.get_app_lock_pin_input().to_string();
            pin.pop();
            app.set_app_lock_pin_input(SharedString::from(pin));
        });
    }

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_app_lock_biometric_unlock(move || {
        let Some(app) = weak.upgrade() else { return };
        if let Ok(mut prompted) = BIOMETRIC_PROMPTED.lock() {
            *prompted = false;
        }
        maybe_prompt_biometric(&app, &state_clone);
    });
}

fn wire_settings(app: &AppWindow, state: &Arc<AppState>) {
    // Enable/disable. Enabling needs a PIN; disabling needs
    // the current PIN (verified, lockout counts).
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_app_lock_enabled_changed(move |enabled| {
        let Some(app) = weak.upgrade() else { return };
        if enabled {
            if load_pin_record(&state_clone).is_none() {
                refresh_ui(&app, &state_clone);
                set_status(
                    &app,
                    &state_clone,
                    "Set a PIN first, then turn on screen lock.",
                    "আগে PIN সেট করুন, তারপর স্ক্রিন লক চালু করুন।",
                );
                return;
            }
            let mut settings = extra(&state_clone);
            settings.app_lock_enabled = true;
            persist_extra(&state_clone, settings);
            if let Ok(mut guard) = LOCK.lock() {
                guard.enabled = true;
            }
            refresh_ui(&app, &state_clone);
            set_status(
                &app,
                &state_clone,
                "Screen lock is on.",
                "স্ক্রিন লক চালু হয়েছে।",
            );
        } else {
            let current = app.get_app_lock_current_pin().to_string();
            if current.is_empty() {
                refresh_ui(&app, &state_clone);
                set_status(
                    &app,
                    &state_clone,
                    "Enter your current PIN to turn off screen lock.",
                    "স্ক্রিন লক বন্ধ করতে বর্তমান PIN দিন।",
                );
                return;
            }
            verify_pin_async(&app, &state_clone, current, |app, state, outcome| {
                if outcome == Some(PinAttempt::Unlocked) {
                    let mut settings = extra(state);
                    settings.app_lock_enabled = false;
                    persist_extra(state, settings);
                    if let Ok(mut guard) = LOCK.lock() {
                        guard.enabled = false;
                        guard.unlock();
                    }
                    app.set_app_lock_current_pin(SharedString::default());
                    refresh_ui(app, state);
                    set_status(app, state, "Screen lock is off.", "স্ক্রিন লক বন্ধ হয়েছে।");
                } else {
                    refresh_ui(app, state);
                    set_status(
                        app,
                        state,
                        "Wrong current PIN. Screen lock stays on.",
                        "বর্তমান PIN ভুল। স্ক্রিন লক চালুই থাকল।",
                    );
                }
            });
        }
    });

    // Set / change PIN: (current, new, confirm). Current is
    // required only when a PIN already exists.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_app_lock_set_pin(move |current, new_pin, confirm| {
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
        if let Err(error) = validate_pin(&new_pin) {
            let (en, bn) = pin_error_text(error);
            set_status(&app, &state_clone, en, bn);
            return;
        }
        let apply = |app: &AppWindow, state: &Arc<AppState>, new_pin: String| {
            let weak = app.as_weak();
            let state = state.clone();
            std::thread::spawn(move || {
                let created = create_pin_record(&new_pin);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak.upgrade() else { return };
                    match created {
                        Ok(record) => {
                            save_pin_record(&state, &record);
                            app.set_app_lock_current_pin(SharedString::default());
                            app.set_app_lock_new_pin(SharedString::default());
                            app.set_app_lock_confirm_pin(SharedString::default());
                            refresh_ui(&app, &state);
                            set_status(&app, &state, "PIN saved.", "PIN সংরক্ষিত হয়েছে।");
                        }
                        Err(e) => {
                            warn!("could not create app-lock PIN: {e}");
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
        if load_pin_record(&state_clone).is_some() {
            if current.is_empty() {
                set_status(
                    &app,
                    &state_clone,
                    "Enter your current PIN to change it.",
                    "PIN বদলাতে বর্তমান PIN দিন।",
                );
                return;
            }
            verify_pin_async(&app, &state_clone, current, move |app, state, outcome| {
                if outcome == Some(PinAttempt::Unlocked) {
                    apply(app, state, new_pin);
                } else {
                    set_status(
                        app,
                        state,
                        "Wrong current PIN. PIN unchanged.",
                        "বর্তমান PIN ভুল। PIN বদলায়নি।",
                    );
                }
            });
        } else {
            apply(&app, &state_clone, new_pin);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_app_lock_timeout_changed(move |seconds| {
        let Some(app) = weak.upgrade() else { return };
        let mut settings = extra(&state_clone);
        settings.app_lock_timeout_secs =
            LockTimeout::from_seconds(u64::try_from(seconds).unwrap_or(60)).seconds();
        persist_extra(&state_clone, settings);
        refresh_ui(&app, &state_clone);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_app_lock_biometric_changed(move |enabled| {
        let Some(app) = weak.upgrade() else { return };
        let mut settings = extra(&state_clone);
        settings.app_lock_biometric = enabled;
        persist_extra(&state_clone, settings);
        refresh_ui(&app, &state_clone);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_app_lock_now(move || {
        let Some(app) = weak.upgrade() else { return };
        if let Ok(mut guard) = LOCK.lock() {
            guard.lock_now();
        }
        if let Ok(mut prompted) = BIOMETRIC_PROMPTED.lock() {
            *prompted = false;
        }
        refresh_ui(&app, &state_clone);
        maybe_prompt_biometric(&app, &state_clone);
    });
}
