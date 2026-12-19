//! Ringtone / incoming-screen flood guard.
//!
//! A call offer is the loudest thing a peer can send: it
//! takes over the screen and starts the ringtone. Before
//! this guard, nothing bounded how often that could happen
//! — a caller (or a rotation of fresh identities, which are
//! free in a serverless system) could re-offer the moment
//! each ring expired, was declined, or was superseded, and
//! keep the phone ringing and the incoming screen flipping
//! indefinitely. The missed-call history already coalesces
//! under flood (see `calls_app::missed_coalesces`); this
//! guard bounds the ring and the screen themselves.
//!
//! Rules, applied to every *new* incoming episode (a 1:1
//! offer or a group invite that would ring or wait):
//!
//! - at most [`PER_PEER_LIMIT`] episodes per peer inside
//!   [`WINDOW_MILLIS`];
//! - at most [`GLOBAL_LIMIT`] episodes across all peers
//!   inside the window, so identity rotation does not help.
//!
//! A re-offer / re-invite refreshing an episode that is
//! already ringing or waiting is not a new episode and is
//! never counted — the ring clock already refuses to extend
//! for those. An episode over the limit is busy-declined by
//! the caller of this guard (Hangup / Decline frame) and
//! recorded as missed through the existing coalescing
//! history path: the call is not hidden, it just does not
//! ring or take the screen. Legitimate retries stay well
//! inside the limits (three rings from one person in five
//! minutes), and the window slides, so a suppressed caller
//! rings normally again once their earlier episodes age
//! out — there is no permanent block to get stuck in.
//!
//! State is in-memory only: restarting the app resets the
//! window. That is deliberate — the guard stops a live
//! flood, it is not a blocklist, and persisting it would
//! let a flood before a restart silence real calls after
//! it.

use std::sync::Mutex;

/// Sliding window the episode limits apply over (5 min).
pub const WINDOW_MILLIS: u64 = 5 * 60 * 1_000;
/// New ring/wait episodes one peer may start per window.
pub const PER_PEER_LIMIT: usize = 3;
/// New ring/wait episodes all peers together may start per
/// window (identity-rotation bound).
pub const GLOBAL_LIMIT: usize = 8;

/// Episode ledger: `(peer_id, started_millis)` for admitted
/// episodes still inside the window.
#[derive(Debug, Default)]
pub struct IncomingFloodGuard {
    episodes: Vec<(String, u64)>,
}

impl IncomingFloodGuard {
    /// An empty guard.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Decide a new episode from `peer_id` at `now_millis`.
    /// Admitted episodes are recorded; refused ones are not
    /// (a refused flood must not extend its own window —
    /// the caller rings again as soon as the *admitted*
    /// episodes age out, however often they retried since).
    pub fn admit(&mut self, peer_id: &str, now_millis: u64) -> bool {
        self.episodes
            .retain(|(_, started)| now_millis.saturating_sub(*started) < WINDOW_MILLIS);
        let per_peer = self
            .episodes
            .iter()
            .filter(|(peer, _)| peer == peer_id)
            .count();
        if per_peer >= PER_PEER_LIMIT || self.episodes.len() >= GLOBAL_LIMIT {
            return false;
        }
        self.episodes.push((peer_id.to_string(), now_millis));
        true
    }
}

/// The process-wide guard. One app process rings one phone,
/// so one ledger is the whole state; a poisoned lock fails
/// open (calls ring) rather than silencing every call.
static GUARD: Mutex<Option<IncomingFloodGuard>> = Mutex::new(None);

/// Admit (and record) a new incoming episode from
/// `peer_id`, or refuse it as flood. Refreshes of an
/// already-ringing/waiting episode must not call this.
pub fn admit_incoming(peer_id: &str, now_millis: u64) -> bool {
    let Ok(mut guard) = GUARD.lock() else {
        return true;
    };
    guard
        .get_or_insert_with(IncomingFloodGuard::new)
        .admit(peer_id, now_millis)
}

#[cfg(test)]
mod tests {
    use super::{GLOBAL_LIMIT, IncomingFloodGuard, PER_PEER_LIMIT, WINDOW_MILLIS};

    #[test]
    fn per_peer_limit_then_window_slides() {
        let mut guard = IncomingFloodGuard::new();
        for i in 0..PER_PEER_LIMIT {
            assert!(guard.admit("alice", 1_000 + i as u64 * 1_000));
        }
        // The next episode inside the window is flood.
        assert!(!guard.admit("alice", 10_000));
        // A different peer is unaffected by alice's limit.
        assert!(guard.admit("bob", 10_000));
        // Refused retries do not extend the window: once the
        // admitted episodes age out, alice rings again even
        // though she kept retrying in between.
        assert!(!guard.admit("alice", WINDOW_MILLIS - 1));
        assert!(guard.admit("alice", WINDOW_MILLIS + 1_000));
    }

    #[test]
    fn global_limit_bounds_identity_rotation() {
        let mut guard = IncomingFloodGuard::new();
        for i in 0..GLOBAL_LIMIT {
            assert!(guard.admit(&format!("peer-{i}"), 1_000));
        }
        // A brand-new identity is still refused: rotation
        // does not reset the phone's ring budget.
        assert!(!guard.admit("peer-new", 2_000));
        // After the window, the budget is back.
        assert!(guard.admit("peer-new", WINDOW_MILLIS + 1_000));
    }

    #[test]
    fn clock_going_backwards_never_panics_or_admits_forever() {
        let mut guard = IncomingFloodGuard::new();
        assert!(guard.admit("alice", 100_000));
        // Saturating subtraction keeps the episode in-window
        // instead of underflowing.
        assert!(guard.admit("alice", 50_000));
        assert!(guard.admit("alice", 50_000));
        assert!(!guard.admit("alice", 50_000));
    }
}
