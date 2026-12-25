from pathlib import Path


def sub(path, old, new):
    p = Path(path)
    s = p.read_text()
    n = s.count(old)
    if n != 1:
        raise SystemExit(f"{path}: expected 1 match, got {n}: {old[:70]!r}")
    p.write_text(s.replace(old, new))


# feedback_repair.rs expects one gap stat per missing run (two
# dropped packets 1001 and 1003 -> gaps == 2). The counter only
# fired when no gap was being tracked, so a second lost run that
# opened while the first was still open was not counted. Count
# every newly tracked run start instead; one lost burst is still
# one gap, and a capped NACK report does not open a second one.
sub(
    "crates/aether-media/src/vp8_reorder.rs",
    """        // A new gap run starts when a missing sequence appears
        // that was not already being tracked.
        if missing
            .iter()
            .any(|seq| !self.reported_missing.contains(seq))
            && self.reported_missing.is_empty()
        {
            self.stats.gaps = self.stats.gaps.saturating_add(1);
        }
""",
    """        // A new gap run starts at a missing sequence whose
        // predecessor is not missing. Count it only when that
        // run was not already being tracked: one lost burst is
        // one gap, however many packets it spans, and a report
        // cap that defers the rest of a run does not open a
        // second gap.
        let new_gap_runs = missing
            .iter()
            .filter(|seq| {
                let run_start = seq
                    .checked_sub(1)
                    .is_none_or(|prev| !missing_set.contains(&prev));
                run_start && !self.reported_missing.contains(seq)
            })
            .count();
        if new_gap_runs > 0 {
            self.stats.gaps = self
                .stats
                .gaps
                .saturating_add(u64::try_from(new_gap_runs).unwrap_or(u64::MAX));
        }
""",
)
