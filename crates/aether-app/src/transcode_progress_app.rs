//! Video transcode progress + cancel registry.
//!
//! A Standard/High video send on Android re-encodes through
//! the hardware `MediaCodec` pipeline (see
//! `media_quality_app` / `org.aether.VideoTranscoder`), and a
//! long 4K clip can take a while. Before this module the only
//! feedback was the generic busy line and there was no way
//! out short of killing the app. Now every running transcode
//! registers a [`TranscodeJob`] here; the send worker polls
//! the Java helper's per-job progress into the job, the UI
//! banner renders the aggregate ([`snapshot`]), and its
//! Cancel button flips every live job's cancel flag, which
//! the poller forwards to Java (`requestCancel`) so the codec
//! loop stops, deletes its partial output, and the send is
//! aborted before any message record exists.
//!
//! Cancel semantics are deliberate: cancelling stops the
//! whole send, it does not silently fall back to sending the
//! original file (that would spend exactly the data the user
//! just declined to spend, at Original size). The banner note
//! says so. A codec *failure* still falls back to the
//! original, as before — only an explicit user cancel aborts.
//!
//! Concurrency is not capped (the unlimited rule): several
//! sends may transcode at once, each with its own job id,
//! progress and cancel flag on both sides of JNI. The banner
//! shows the count and the *slowest* determinate percent, so
//! it never claims more progress than the least-finished
//! video has made; when no job can report a percent (the
//! container stated no duration) the percent is `-1` and the
//! UI shows an indeterminate bar instead of inventing one.
//!
//! Honest limits: progress is presentation-time over stated
//! duration, so a container that lies about duration makes
//! the percent lie the same way (clamped, monotonic per job
//! on the Java side). Cancel is cooperative — the codec loop
//! checks between buffer operations, so stopping is prompt
//! but not instantaneous; the banner shows "Cancelling…"
//! until the job actually ends. A cancel that lands after
//! the transcode finished (banner already gone) does not
//! recall the send.

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Monotonic job id source. Ids cross JNI to key the Java
/// helper's progress/cancel map, so they must never repeat
/// within a process run; `0` is never issued (Java treats an
/// unknown id as "no such job").
static NEXT_JOB_ID: AtomicU64 = AtomicU64::new(1);

/// Every transcode currently running, in start order.
static JOBS: Mutex<Vec<Arc<TranscodeJob>>> = Mutex::new(Vec::new());

/// One running video transcode.
pub struct TranscodeJob {
    /// Process-unique id, also the Java helper's map key.
    pub id: u64,
    /// Set by the UI Cancel button (via [`cancel_all`]); the
    /// send worker's poller forwards it to Java and the send
    /// path checks it before accepting any output.
    pub cancel: AtomicBool,
    /// Measured progress `0..=100`, or `-1` while unknown
    /// (no duration stated / nothing rendered yet).
    percent: AtomicI32,
}

impl TranscodeJob {
    /// Record a measured percent from the Java helper
    /// (`-1` = still unknown). Monotonic: a later smaller
    /// reading never moves the banner backwards.
    pub fn report_percent(&self, percent: i32) {
        if percent < 0 {
            return;
        }
        let percent = percent.min(100);
        let mut current = self.percent.load(Ordering::Relaxed);
        while percent > current {
            match self.percent.compare_exchange_weak(
                current,
                percent,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }

    /// The measured percent, `-1` when unknown.
    #[must_use]
    pub fn percent(&self) -> i32 {
        self.percent.load(Ordering::Relaxed)
    }

    /// Whether the user has asked to cancel this job.
    #[must_use]
    pub fn cancel_requested(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

/// What the progress banner renders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TranscodeSnapshot {
    /// How many transcodes are running.
    pub count: usize,
    /// Slowest determinate percent, `-1` when none of the
    /// running jobs can report one yet.
    pub percent: i32,
    /// True once the user pressed Cancel and at least one
    /// job is still winding down.
    pub cancelling: bool,
}

/// Pure aggregate over `(percent, cancel_requested)` pairs,
/// split out for tests. `None` when nothing is running.
fn aggregate(jobs: &[(i32, bool)]) -> Option<TranscodeSnapshot> {
    if jobs.is_empty() {
        return None;
    }
    let percent = jobs
        .iter()
        .map(|(percent, _)| *percent)
        .filter(|percent| *percent >= 0)
        .min()
        .unwrap_or(-1);
    Some(TranscodeSnapshot {
        count: jobs.len(),
        percent,
        cancelling: jobs.iter().any(|(_, cancel)| *cancel),
    })
}

/// Register a transcode that is about to start. The caller
/// must [`finish`] the job on every outcome (success,
/// failure, cancel) or the banner would stick forever.
#[must_use]
pub fn begin() -> Arc<TranscodeJob> {
    let job = Arc::new(TranscodeJob {
        id: NEXT_JOB_ID.fetch_add(1, Ordering::Relaxed),
        cancel: AtomicBool::new(false),
        percent: AtomicI32::new(-1),
    });
    if let Ok(mut jobs) = JOBS.lock() {
        jobs.push(Arc::clone(&job));
    }
    job
}

/// Unregister a finished transcode.
pub fn finish(job: &TranscodeJob) {
    if let Ok(mut jobs) = JOBS.lock() {
        jobs.retain(|live| live.id != job.id);
    }
}

/// Ask every running transcode to stop (the banner's Cancel
/// button). Returns how many jobs were signalled; the jobs
/// end cooperatively and unregister themselves.
pub fn cancel_all() -> usize {
    let jobs = JOBS
        .lock()
        .map_or_else(|_| Vec::new(), |guard| guard.clone());
    for job in &jobs {
        job.cancel.store(true, Ordering::Relaxed);
    }
    jobs.len()
}

/// The banner state right now; `None` hides the banner.
#[must_use]
pub fn snapshot() -> Option<TranscodeSnapshot> {
    let jobs = JOBS.lock().ok()?;
    let pairs: Vec<(i32, bool)> = jobs
        .iter()
        .map(|job| (job.percent(), job.cancel_requested()))
        .collect();
    aggregate(&pairs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_is_slowest_determinate_and_counts_all() {
        assert_eq!(aggregate(&[]), None);
        // Unknown percent alone stays indeterminate.
        assert_eq!(
            aggregate(&[(-1, false)]),
            Some(TranscodeSnapshot {
                count: 1,
                percent: -1,
                cancelling: false,
            })
        );
        // The banner never claims more than the
        // least-finished determinate job.
        assert_eq!(
            aggregate(&[(80, false), (25, false), (-1, false)]),
            Some(TranscodeSnapshot {
                count: 3,
                percent: 25,
                cancelling: false,
            })
        );
        assert_eq!(
            aggregate(&[(100, true)]),
            Some(TranscodeSnapshot {
                count: 1,
                percent: 100,
                cancelling: true,
            })
        );
    }

    #[test]
    fn registry_begin_report_cancel_finish() {
        // One sequential test: the registry is process-global,
        // so splitting this would race sibling tests.
        let first = begin();
        let second = begin();
        assert_ne!(first.id, second.id);
        assert_ne!(first.id, 0);
        first.report_percent(40);
        first.report_percent(30); // never backwards
        first.report_percent(-1); // unknown never erases
        first.report_percent(140); // clamped
        assert_eq!(first.percent(), 100);
        second.report_percent(10);
        let snap = snapshot().expect("two jobs running");
        assert_eq!(snap.count, 2);
        assert_eq!(snap.percent, 10);
        assert!(!snap.cancelling);
        assert_eq!(cancel_all(), 2);
        assert!(first.cancel_requested());
        assert!(second.cancel_requested());
        assert!(snapshot().expect("still winding down").cancelling);
        finish(&first);
        finish(&second);
        assert_eq!(snapshot(), None);
        // Finishing twice / cancelling nothing is harmless.
        finish(&first);
        assert_eq!(cancel_all(), 0);
    }
}
