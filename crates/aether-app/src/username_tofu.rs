//! slice10: username TOFU pins + squat/collision warning.
//!
//! Usernames are a local claim with no registrar (see
//! `aether_messaging::username`): anyone can publish a DHT
//! claim for `imran.42`, so a bare-username resolve is
//! self-consistent but squattable. The first time a username
//! resolves (or arrives in a username link) we pin
//! `username -> identity fingerprint` in the encrypted store
//! (trust on first use, like an SSH host key). A later
//! resolve of the same username to a *different* fingerprint
//! is a squat/collision: adding is stopped with a warning
//! instead of silently re-pointing the name at a stranger.
//! The pin is per username, survives restarts, and can only
//! be cleared by the user in Settings (after verifying the
//! new fingerprint out of band — e.g. the person legitimately
//! reinstalled with a fresh identity), never automatically.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use slint::{ComponentHandle, SharedString};
use tracing::{info, warn};

use crate::{AppState, AppWindow, now_millis, tr};

/// Encrypted-store key for the pin book.
const APP_STATE_USERNAME_PINS: &str = "username_tofu_pins_v1";
/// Bound: a flood of distinct usernames must not grow the
/// store without limit. At the cap, new pins are refused
/// (the add still proceeds unpinned only if no pin exists —
/// no: see [`check_and_pin`], it proceeds with a warning log;
/// existing pins are never evicted silently).
const MAX_USERNAME_PINS: usize = 512;

/// One pinned username.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsernamePin {
    /// Identity fingerprint pinned for the username (hex).
    pub fingerprint: String,
    /// Endpoint id the fingerprint resolved to at pin time.
    pub peer_id: String,
    /// When the pin was made (unix millis).
    pub pinned_millis: u64,
}

/// Outcome of a TOFU check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TofuOutcome {
    /// First sight: pinned now.
    Pinned,
    /// Matches the existing pin.
    Matches,
    /// Pin book full: proceeded without pinning (logged).
    UnpinnedFull,
}

/// The pin book (pure core, unit-tested).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsernamePinBook {
    pins: BTreeMap<String, UsernamePin>,
}

impl UsernamePinBook {
    /// Check `username` against the book and pin on first
    /// sight. `Err(pinned_fingerprint)` on collision: the
    /// caller must stop and warn, never re-pin silently.
    ///
    /// # Errors
    /// Returns the previously pinned fingerprint when the
    /// resolved fingerprint differs.
    pub fn check_and_pin(
        &mut self,
        username: &str,
        fingerprint: &str,
        peer_id: &str,
        now_millis: u64,
    ) -> Result<TofuOutcome, String> {
        let key = username.trim().trim_start_matches('@').to_ascii_lowercase();
        if let Some(pin) = self.pins.get(&key) {
            if pin.fingerprint.eq_ignore_ascii_case(fingerprint) {
                return Ok(TofuOutcome::Matches);
            }
            return Err(pin.fingerprint.clone());
        }
        if self.pins.len() >= MAX_USERNAME_PINS {
            return Ok(TofuOutcome::UnpinnedFull);
        }
        self.pins.insert(
            key,
            UsernamePin {
                fingerprint: fingerprint.to_ascii_lowercase(),
                peer_id: peer_id.to_string(),
                pinned_millis: now_millis,
            },
        );
        Ok(TofuOutcome::Pinned)
    }

    /// Collision check without pinning (R3: pin only after
    /// the add actually succeeds, so a failed add cannot
    /// squat-pin a name the user never added).
    ///
    /// # Errors
    /// Previously pinned fingerprint on collision.
    pub fn check(&self, username: &str, fingerprint: &str) -> Result<(), String> {
        let key = username.trim().trim_start_matches('@').to_ascii_lowercase();
        match self.pins.get(&key) {
            Some(pin) if !pin.fingerprint.eq_ignore_ascii_case(fingerprint) => {
                Err(pin.fingerprint.clone())
            }
            _ => Ok(()),
        }
    }

    /// Remove one pin; returns whether it existed.
    pub fn reset_one(&mut self, username: &str) -> bool {
        let key = username.trim().trim_start_matches('@').to_ascii_lowercase();
        self.pins.remove(&key).is_some()
    }

    /// How many usernames are pinned.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pins.len()
    }

    /// Whether the book is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }
}

/// R3: corrupt pin book is surfaced, never silently wiped
/// (a silent wipe would re-TOFU every username and hide a
/// squat). `Err` carries the localised warning.
fn load_book(state: &AppState) -> Result<UsernamePinBook, String> {
    match state.store.get_app_state(APP_STATE_USERNAME_PINS) {
        Ok(Some(book)) => Ok(book),
        Ok(None) => Ok(UsernamePinBook::default()),
        Err(e) => {
            warn!("username pin book unreadable: {e}");
            Err(tr(
                state,
                "Your saved username pins could not be read, so this username cannot be checked safely. Adding is stopped; reset username pins in Settings only if you accept re-verifying every username.",
                "সংরক্ষিত ব্যবহারকারীর নামের পিন পড়া যায়নি, তাই এই নাম নিরাপদে যাচাই করা যাচ্ছে না। যোগ করা বন্ধ রাখা হলো; সব নাম আবার যাচাই করতে রাজি থাকলেই Settings-এ পিন রিসেট করুন।",
            )
            .to_string())
        }
    }
}

fn save_book(state: &AppState, book: &UsernamePinBook) {
    if let Err(e) = state.store.put_app_state(APP_STATE_USERNAME_PINS, book) {
        warn!("could not save username pins: {e}");
    }
}

/// TOFU collision check before adding (no pin written).
///
/// # Errors
/// EN/BN collision/corrupt warning; caller stops the add.
pub fn check(state: &AppState, username: &str, fingerprint: &str) -> Result<(), String> {
    let book = load_book(state)?;
    book.check(username, fingerprint).map_err(|_pinned| {
        warn!(
            "username {username} resolved to a different fingerprint than pinned; \
             possible squat/collision, add stopped"
        );
        tr(
            state,
            "Warning: this username now points to a different identity than the one you first added. It may be squatted or the person changed devices. Verify their safety number out of band; if the change is genuine, reset that username's pin in Settings and add again.",
            "সতর্কতা: এই ব্যবহারকারীর নাম এখন আগের থেকে আলাদা পরিচয়ের দিকে নির্দেশ করছে। নামটি দখল হয়ে থাকতে পারে, অথবা ব্যক্তি ডিভাইস বদলেছেন। বাইরে থেকে সেফটি নম্বর যাচাই করুন; বদল সত্যি হলে Settings-এ ওই নামের পিন রিসেট করে আবার যোগ করুন।",
        )
        .to_string()
    })
}

/// Pin after the add succeeded (R3). Best-effort: a pin
/// write failure is logged, the contact already exists.
pub fn pin_after_add(state: &AppState, username: &str, fingerprint: &str, peer_id: &str) {
    let Ok(mut book) = load_book(state) else {
        return;
    };
    match book.check_and_pin(username, fingerprint, peer_id, now_millis()) {
        Ok(TofuOutcome::Pinned) => {
            save_book(state, &book);
            info!("username {username} pinned to its first-seen fingerprint");
        }
        Ok(TofuOutcome::UnpinnedFull) => {
            warn!("username pin book full; {username} added without a pin");
        }
        Ok(TofuOutcome::Matches) => {}
        Err(_) => warn!("username {username} pin skipped: collision after add"),
    }
}

/// TOFU-pinned fingerprint for a peer id, if exactly one
/// pinned username resolved to it. Feeds first-contact
/// deposit eligibility when the invite carried no
/// fingerprint: the resolved claim fingerprint was pinned
/// at add time, so depositing to it is depositing to the
/// identity the user actually added. Conflicting pins for
/// one peer id return `None` (never guess).
#[must_use]
pub fn fingerprint_for_peer(state: &AppState, peer_id: &str) -> Option<String> {
    let book = load_book(state).ok()?;
    let mut found: Option<String> = None;
    for pin in book.pins.values() {
        if pin.peer_id == peer_id {
            match &found {
                None => found = Some(pin.fingerprint.clone()),
                Some(existing) if *existing != pin.fingerprint => return None,
                Some(_) => {}
            }
        }
    }
    found
}

/// Reset one username's pin (explicit user action).
pub fn reset_pin(state: &AppState, username: &str) -> bool {
    let Ok(mut book) = load_book(state) else {
        // Corrupt book: explicit reset is the recovery path.
        save_book(state, &UsernamePinBook::default());
        return true;
    };
    let removed = book.reset_one(username);
    if removed {
        save_book(state, &book);
        info!("username pin reset by user for {username}");
    }
    removed
}

/// Clear every pin (Settings, explicit user action after
/// out-of-band verification). Returns how many were cleared.
pub fn reset_pins(state: &AppState) -> usize {
    let count = load_book(state).map_or(0, |book| book.len());
    save_book(state, &UsernamePinBook::default());
    info!("username pins reset by user ({count} cleared)");
    count
}

/// Status line for Settings (EN/BN), counts only.
#[must_use]
pub fn pin_status_text(state: &AppState) -> String {
    // slice10-compile-fix: use is_empty (dead-code warning
    // in this private module); corrupt book still reads as
    // empty here, exactly as the old count==0 path did.
    let book = load_book(state).unwrap_or_default();
    let count = book.len();
    if book.is_empty() {
        tr(
            state,
            "No usernames pinned yet. The first identity a username resolves to is pinned; a later change warns instead of silently switching.",
            "এখনো কোনো ব্যবহারকারীর নাম পিন হয়নি। নামটি প্রথম যে পরিচয়ে মেলে সেটাই পিন হয়; পরে বদলালে নীরবে বদলে না গিয়ে সতর্কতা দেখায়।",
        )
        .to_string()
    } else {
        let en = format!(
            "{count} username(s) pinned to their first-seen identity. Reset only after verifying a genuine identity change out of band."
        );
        let bn = format!(
            "{count}টি ব্যবহারকারীর নাম প্রথম দেখা পরিচয়ে পিন করা। সত্যিকারের পরিচয় বদল বাইরে থেকে যাচাই করার পরই রিসেট করুন।"
        );
        tr(state, &en, &bn).to_string()
    }
}

/// Wire the Settings pin-reset button. slice10.
pub fn wire(app: &AppWindow, state: &Arc<AppState>) {
    app.set_username_pin_status(SharedString::from(pin_status_text(state)));
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_reset_username_pins(move |username| {
        // R3 P1: typed username resets only that pin; empty
        // resets all (explicit recovery).
        let username = username.trim();
        if username.is_empty() {
            reset_pins(&state_clone);
        } else {
            reset_pin(&state_clone, username);
        }
        if let Some(app) = weak.upgrade() {
            app.set_username_pin_status(SharedString::from(pin_status_text(&state_clone)));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tofu_pin_match_collision_and_reset_shape() {
        let mut book = UsernamePinBook::default();
        assert_eq!(
            book.check_and_pin("imran.42", "AA".repeat(32).as_str(), "peer1", 1_000),
            Ok(TofuOutcome::Pinned)
        );
        // Same fingerprint (case-insensitive) matches; the
        // username key is canonicalised too.
        assert_eq!(
            book.check_and_pin("@Imran.42", "aa".repeat(32).as_str(), "peer1", 2_000),
            Ok(TofuOutcome::Matches)
        );
        // Different fingerprint = squat/collision, pin kept.
        let err = book
            .check_and_pin("imran.42", "bb".repeat(32).as_str(), "peer2", 3_000)
            .unwrap_err();
        assert_eq!(err, "aa".repeat(32));
        assert_eq!(book.len(), 1);
        // A different username pins independently.
        assert_eq!(
            book.check_and_pin("rahim.07", "bb".repeat(32).as_str(), "peer2", 4_000),
            Ok(TofuOutcome::Pinned)
        );
        assert_eq!(book.len(), 2);
    }
}
