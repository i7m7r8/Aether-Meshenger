//! Sensitive-clipboard auto-clear timer.
//!
//! Every copy Aether makes goes to the *system* clipboard
//! (invite / channel join links are bearer secrets, message
//! copies are plaintext, safety numbers and key-rotation
//! statements are identity material), and Android's
//! sensitive-clip marking only hides the preview — the text
//! otherwise sits there until the user copies something
//! else. So each successful copy arms a timer: after
//! the user-picked delay (Settings -> Messages & privacy,
//! [`DEFAULT_CLEAR_SECS`] by default, or never) the
//! clipboard is cleared, but only
//! if it still holds exactly what Aether put there
//! (clear-if-unchanged). If the user copied something else
//! in the meantime, that newer copy is never clobbered.
//!
//! Only a BLAKE3 hash of the copied text is kept for the
//! comparison, never the text itself, and a newer Aether
//! copy supersedes the older timer (its own window starts
//! from the newer copy). Changing the setting reschedules
//! a still-pending copy from its original copy time, and
//! picking "never" cancels the pending clear.
//!
//! Honest limits: clipboard history, keyboards, and the
//! paste target may keep their own copies — clearing the
//! primary clip does not reach those, and the UI notes say
//! so. Android restricts clipboard reads to the focused
//! app, so while Aether is backgrounded the check may be
//! unable to read the clip; the timer then retries for a
//! bounded window (it clears when the user next brings
//! Aether forward) instead of clearing blind and risking
//! the user's newer copy from another app. If the process
//! dies before the timer fires, nothing clears — the timer
//! is in-memory by design, like the copy itself.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use zeroize::Zeroize;

/// Default delay before an Aether copy is cleared (if
/// unchanged): long enough to switch apps and paste,
/// short enough that a bearer link does not linger.
pub const DEFAULT_CLEAR_SECS: u32 = 60;

/// Delays the Settings picker offers, in seconds; `0`
/// means never clear automatically (the copy then stays
/// until the user copies something else — the picker
/// note says so, bearer links included).
pub const CLEAR_SECS_OPTIONS: [u32; 6] = [15, 30, 60, 120, 300, 0];

/// Snap any stored / UI value to an offered option;
/// anything unexpected falls back to the default rather
/// than a wild delay (or an accidental "never").
#[must_use]
pub fn normalize_clear_secs(secs: u32) -> u32 {
    if CLEAR_SECS_OPTIONS.contains(&secs) {
        secs
    } else {
        DEFAULT_CLEAR_SECS
    }
}

/// Process-wide mirror of the persisted setting, so the
/// single copy funnel (`copy_text_to_clipboard`, which
/// has no `AppState` handle) honours it. Kept in sync by
/// [`set_clear_secs`] at startup and on every change.
static CLEAR_SECS: AtomicU32 = AtomicU32::new(DEFAULT_CLEAR_SECS);

/// The most recent copy still awaiting its clear, kept
/// (hash only, never the text) so a setting change can
/// reschedule or cancel it from the original copy time.
struct Pending {
    hash: String,
    copied_at: Instant,
}

static PENDING: Mutex<Option<Pending>> = Mutex::new(None);

/// Current auto-clear delay in seconds (`0` = never).
#[must_use]
pub fn clear_secs() -> u32 {
    CLEAR_SECS.load(Ordering::SeqCst)
}

/// How much of `secs` is left for a copy made `elapsed`
/// ago; `None` when it is already due (clear at once,
/// still clear-if-unchanged).
fn remaining_delay(elapsed: Duration, secs: u32) -> Option<Duration> {
    Duration::from_secs(u64::from(secs)).checked_sub(elapsed)
}

/// Apply a new setting: update the mirror, then
/// reschedule a still-pending copy from its copy time
/// (already past the new delay = clear now if unchanged)
/// or cancel it outright when the user picked "never".
pub fn set_clear_secs(secs: u32) {
    let secs = normalize_clear_secs(secs);
    CLEAR_SECS.store(secs, Ordering::SeqCst);
    let pending = PENDING.lock().ok().and_then(|guard| {
        guard
            .as_ref()
            .map(|pending| (pending.hash.clone(), pending.copied_at))
    });
    // Supersede any timer armed under the old setting.
    let generation = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    if secs == 0 {
        if let Ok(mut guard) = PENDING.lock() {
            if let Some(mut pending) = guard.take() {
                pending.hash.zeroize();
            }
        }
        return;
    }
    if let Some((hash, copied_at)) = pending {
        let delay = remaining_delay(copied_at.elapsed(), secs).unwrap_or(Duration::ZERO);
        schedule_with(
            generation,
            hash,
            delay,
            RETRY_EVERY,
            MAX_RETRIES,
            read_clipboard_text,
            clear_clipboard,
        );
    }
}

/// Retry cadence when the clipboard cannot be read (Android
/// background read restriction) or the clear itself fails.
const RETRY_EVERY: Duration = Duration::from_secs(30);

/// Bounded retries after the first check: 28 × 30 s ≈ 14
/// more minutes, so a copy is cleared within ~15 minutes
/// even if the user only returns to Aether briefly, and
/// the timer thread never lives forever.
const MAX_RETRIES: u32 = 28;

/// Monotonic copy generation. Each new Aether copy bumps
/// it; a timer whose generation is no longer current exits
/// without touching the clipboard.
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// What one timer check decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClearDecision {
    /// Clipboard still holds our copy: clear it.
    Clear,
    /// Clipboard holds something else (or is empty): the
    /// user moved on, never clobber it.
    KeepChanged,
    /// Clipboard could not be read right now: retry later.
    RetryUnavailable,
    /// A newer Aether copy superseded this timer.
    Superseded,
}

/// Pure decision for one check, split out for tests.
/// `current` is the clipboard text now (`None` when it
/// could not be read), `expected_hash` the BLAKE3 hex of
/// what Aether copied.
fn decide(
    timer_generation: u64,
    current_generation: u64,
    current: Option<&str>,
    expected_hash: &str,
) -> ClearDecision {
    if timer_generation != current_generation {
        return ClearDecision::Superseded;
    }
    match current {
        None => ClearDecision::RetryUnavailable,
        Some(text) if aether_crypto::blake3_hex(text.as_bytes()) == expected_hash => {
            ClearDecision::Clear
        }
        Some(_) => ClearDecision::KeepChanged,
    }
}

/// Arm the auto-clear timer for a copy that just succeeded.
/// Call only after the platform copy returned success, so a
/// failed copy never schedules clearing a clipboard Aether
/// did not write.
pub fn schedule_auto_clear(copied_text: &str) {
    let secs = clear_secs();
    let expected_hash = aether_crypto::blake3_hex(copied_text.as_bytes());
    let generation = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    if let Ok(mut guard) = PENDING.lock() {
        if let Some(mut old) = guard.replace(Pending {
            hash: expected_hash.clone(),
            copied_at: Instant::now(),
        }) {
            old.hash.zeroize();
        }
    }
    if secs == 0 {
        // "Never": no timer, but the pending record stays
        // so switching back to a delay later in this
        // session can still clear this copy if unchanged.
        return;
    }
    schedule_with(
        generation,
        expected_hash,
        Duration::from_secs(u64::from(secs)),
        RETRY_EVERY,
        MAX_RETRIES,
        read_clipboard_text,
        clear_clipboard,
    );
}

/// Timer body with injected platform operations and timings
/// so tests can drive it without a real clipboard or a
/// real minute. Returns the thread handle; production
/// ignores it (detached), tests join it.
fn schedule_with<R, C>(
    generation: u64,
    expected_hash: String,
    delay: Duration,
    retry_every: Duration,
    max_retries: u32,
    mut read: R,
    mut clear: C,
) -> std::thread::JoinHandle<()>
where
    R: FnMut() -> Option<String> + Send + 'static,
    C: FnMut() -> bool + Send + 'static,
{
    std::thread::spawn(move || {
        let mut expected_hash = expected_hash;
        std::thread::sleep(delay);
        for attempt in 0..=max_retries {
            if attempt > 0 {
                std::thread::sleep(retry_every);
            }
            let mut current = read();
            let decision = decide(
                generation,
                GENERATION.load(Ordering::SeqCst),
                current.as_deref(),
                &expected_hash,
            );
            // The read-back text is the secret itself; do
            // not leave it in RAM past the comparison.
            if let Some(text) = current.as_mut() {
                text.zeroize();
            }
            match decision {
                ClearDecision::Clear => {
                    if clear() {
                        break;
                    }
                    // Clear failed (e.g. Android background
                    // restriction): fall through to retry.
                }
                ClearDecision::KeepChanged | ClearDecision::Superseded => break,
                ClearDecision::RetryUnavailable => {}
            }
        }
        expected_hash.zeroize();
    })
}

/// Current system-clipboard text, `None` when unreadable
/// (empty, non-text, or platform-restricted).
fn read_clipboard_text() -> Option<String> {
    #[cfg(target_os = "android")]
    {
        crate::android::clipboard_text()
    }
    #[cfg(not(target_os = "android"))]
    {
        arboard::Clipboard::new()
            .and_then(|mut clipboard| clipboard.get_text())
            .ok()
    }
}

/// Clear the system clipboard. `false` when the platform
/// refused (the timer retries, bounded).
fn clear_clipboard() -> bool {
    #[cfg(target_os = "android")]
    {
        crate::android::clear_clipboard()
    }
    #[cfg(not(target_os = "android"))]
    {
        arboard::Clipboard::new()
            .and_then(|mut clipboard| clipboard.clear())
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};

    /// Timer tests share the global generation counter,
    /// so they must not run concurrently with each other.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn hash(text: &str) -> String {
        aether_crypto::blake3_hex(text.as_bytes())
    }

    #[test]
    fn decide_clears_only_unchanged_own_copy() {
        let expected = hash("aether-invite-secret");
        assert_eq!(
            decide(1, 1, Some("aether-invite-secret"), &expected),
            ClearDecision::Clear
        );
        // User copied something else: never clobber it.
        assert_eq!(
            decide(1, 1, Some("user's newer copy"), &expected),
            ClearDecision::KeepChanged
        );
        // Already empty/cleared elsewhere: nothing to do.
        assert_eq!(
            decide(1, 1, Some(""), &expected),
            ClearDecision::KeepChanged
        );
        // Unreadable (Android background restriction): retry.
        assert_eq!(
            decide(1, 1, None, &expected),
            ClearDecision::RetryUnavailable
        );
        // Newer Aether copy superseded this timer.
        assert_eq!(
            decide(1, 2, Some("aether-invite-secret"), &expected),
            ClearDecision::Superseded
        );
    }

    #[test]
    fn timer_clears_unchanged_and_retries_unreadable() {
        let _guard = TEST_LOCK.lock().expect("test lock");
        // Generation must be the live one for the timer to
        // act; claim it the same way production does.
        let generation = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
        let reads = Arc::new(AtomicUsize::new(0));
        let clears = Arc::new(AtomicUsize::new(0));
        let reads_in = Arc::clone(&reads);
        let clears_in = Arc::clone(&clears);
        let handle = schedule_with(
            generation,
            hash("secret"),
            Duration::ZERO,
            Duration::ZERO,
            5,
            move || {
                // First check unreadable, then our copy.
                if reads_in.fetch_add(1, Ordering::SeqCst) == 0 {
                    None
                } else {
                    Some("secret".to_string())
                }
            },
            move || {
                clears_in.fetch_add(1, Ordering::SeqCst);
                true
            },
        );
        handle.join().expect("timer thread");
        assert_eq!(reads.load(Ordering::SeqCst), 2);
        assert_eq!(clears.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn timer_never_clobbers_changed_clipboard() {
        let _guard = TEST_LOCK.lock().expect("test lock");
        let generation = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
        let clears = Arc::new(AtomicUsize::new(0));
        let clears_in = Arc::clone(&clears);
        let handle = schedule_with(
            generation,
            hash("secret"),
            Duration::ZERO,
            Duration::ZERO,
            5,
            || Some("something the user copied later".to_string()),
            move || {
                clears_in.fetch_add(1, Ordering::SeqCst);
                true
            },
        );
        handle.join().expect("timer thread");
        assert_eq!(clears.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn superseded_timer_exits_without_clearing() {
        let _guard = TEST_LOCK.lock().expect("test lock");
        let stale = GENERATION.load(Ordering::SeqCst);
        // A newer copy lands before the stale timer fires.
        GENERATION.fetch_add(1, Ordering::SeqCst);
        let clears = Arc::new(Mutex::new(0_u32));
        let clears_in = Arc::clone(&clears);
        let handle = schedule_with(
            stale,
            hash("secret"),
            Duration::ZERO,
            Duration::ZERO,
            5,
            || Some("secret".to_string()),
            move || {
                *clears_in.lock().expect("lock") += 1;
                true
            },
        );
        handle.join().expect("timer thread");
        assert_eq!(*clears.lock().expect("lock"), 0);
    }

    #[test]
    fn unreadable_clipboard_gives_up_after_bounded_retries() {
        let _guard = TEST_LOCK.lock().expect("test lock");
        let generation = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
        let reads = Arc::new(AtomicUsize::new(0));
        let reads_in = Arc::clone(&reads);
        let handle = schedule_with(
            generation,
            hash("secret"),
            Duration::ZERO,
            Duration::ZERO,
            3,
            move || {
                reads_in.fetch_add(1, Ordering::SeqCst);
                None
            },
            || true,
        );
        handle.join().expect("timer thread");
        // First check + 3 retries, then it stops: the
        // thread never lives forever.
        assert_eq!(reads.load(Ordering::SeqCst), 4);
    }
    #[test]
    fn clear_secs_normalizes_to_offered_options() {
        for secs in CLEAR_SECS_OPTIONS {
            assert_eq!(normalize_clear_secs(secs), secs);
        }
        // Stored garbage / future values never become an
        // accidental "never" or a wild delay.
        for secs in [1, 45, 61, 3_600, u32::MAX] {
            assert_eq!(normalize_clear_secs(secs), DEFAULT_CLEAR_SECS);
        }
    }

    #[test]
    fn remaining_delay_counts_from_copy_time() {
        assert_eq!(
            remaining_delay(Duration::from_secs(10), 60),
            Some(Duration::from_secs(50))
        );
        assert_eq!(
            remaining_delay(Duration::from_secs(60), 60),
            Some(Duration::ZERO)
        );
        // Already past the new, shorter delay: due now.
        assert_eq!(remaining_delay(Duration::from_secs(90), 30), None);
    }
}
