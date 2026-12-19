//! Voice-note chapters from on-device waveform analysis.
//!
//! This is deliberately **not transcription**: no speech model is
//! bundled and no words are invented. The analyser finds real
//! speech runs and the pauses between them in the 100 ms peak
//! waveform a voice note already carries (or that the app derives
//! locally by decoding a received note). Those pause boundaries
//! become tappable chapters, and they are also the natural chunk
//! boundaries a future on-device speech recogniser would consume
//! (see [`transcription_segments`]).
//!
//! Honesty rules:
//! - A chapter boundary exists only where the waveform really
//!   goes quiet for a sustained pause, or where a very long
//!   chapter is split at its quietest point (labelled by time
//!   only, never by invented topic words).
//! - Silence / near-silence produces no chapters at all rather
//!   than fake structure.
//! - Thresholds adapt to the note's own noise floor and speech
//!   level, so a quiet recording and a loud one segment alike.

/// One chapter of a voice note: a span of speech between real
/// pauses (or a quiet-point split of a very long span).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoiceChapter {
    /// Chapter start, milliseconds from the note start.
    pub start_millis: u64,
    /// Chapter end (exclusive), milliseconds from note start.
    pub end_millis: u64,
    /// Loudest 100 ms peak inside the chapter (0..=255).
    pub peak: u8,
    /// Share of buckets classified as speech, per mille.
    pub speech_permille: u16,
}

impl VoiceChapter {
    /// Chapter length in milliseconds.
    #[must_use]
    pub const fn duration_millis(&self) -> u64 {
        self.end_millis.saturating_sub(self.start_millis)
    }
}

/// One chunk a future on-device recogniser would transcribe:
/// a chapter (or quiet-point sub-span of one) bounded to a
/// recogniser-friendly length, with a small overlap so a word
/// straddling the boundary is heard whole by one side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TranscriptionSegment {
    /// Segment start, milliseconds from the note start.
    pub start_millis: u64,
    /// Segment end (exclusive), milliseconds from note start.
    pub end_millis: u64,
    /// Index of the chapter this segment belongs to.
    pub chapter_index: usize,
}

/// Waveform bucket length the app records: one peak per 100 ms.
pub const CHAPTER_BUCKET_MILLIS: u64 = 100;
/// A pause at least this long separates chapters.
const CHAPTER_PAUSE_MILLIS: u64 = 900;
/// Gaps shorter than this inside speech are bridged (a breath
/// or a stop consonant is not a chapter break).
const BRIDGE_GAP_MILLIS: u64 = 700;
/// Speech bursts shorter than this are treated as clicks /
/// handling noise, not speech, unless nothing else exists.
const MIN_SPEECH_MILLIS: u64 = 400;
/// Chapters shorter than this merge into a neighbour when the
/// note has longer chapters to merge into.
const MIN_CHAPTER_MILLIS: u64 = 4_000;
/// No chapter runs longer than this without a quiet-point
/// split, so a pause-free monologue still gets navigation.
const MAX_CHAPTER_MILLIS: u64 = 90_000;
/// Recogniser chunk ceiling (Whisper-style models take 30 s).
const MAX_SEGMENT_MILLIS: u64 = 30_000;
/// Overlap kept on each side of a forced segment split.
const SEGMENT_OVERLAP_MILLIS: u64 = 200;

fn percentile(sorted: &[u8], permille: usize) -> u8 {
    if sorted.is_empty() {
        return 0;
    }
    let index = (sorted.len() - 1) * permille / 1000;
    sorted[index]
}

/// Adaptive speech threshold for one note's peaks: above its
/// own noise floor, below its typical speech level. `None`
/// when the note has no plausible speech (silence / hiss only).
fn speech_threshold(peaks: &[u8]) -> Option<u8> {
    let mut sorted = peaks.to_vec();
    sorted.sort_unstable();
    // 2nd percentile, not 20th: in a mostly-speech note the
    // pauses are a small minority of buckets, and a higher
    // percentile would call speech itself the noise floor.
    let noise = u16::from(percentile(&sorted, 20));
    let speech = u16::from(percentile(&sorted, 900));
    // A note whose loud buckets barely clear its quiet ones has
    // no separable speech; claiming chapters would be fiction.
    if speech < 18 || speech.saturating_sub(noise) < 10 {
        return None;
    }
    let threshold = noise + (speech - noise) / 4;
    u8::try_from(threshold.max(10)).ok()
}

/// Speech runs as `(start_bucket, end_bucket)` pairs after
/// bridging short gaps and dropping click-length bursts.
fn speech_runs(active: &[bool], bucket_millis: u64) -> Vec<(usize, usize)> {
    let bridge = usize::try_from(BRIDGE_GAP_MILLIS / bucket_millis.max(1)).unwrap_or(0);
    let min_speech = usize::try_from(MIN_SPEECH_MILLIS / bucket_millis.max(1))
        .unwrap_or(1)
        .max(1);
    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut index = 0;
    while index < active.len() {
        if !active[index] {
            index += 1;
            continue;
        }
        let start = index;
        let mut end = index + 1;
        let mut gap = 0;
        while end < active.len() {
            if active[end] {
                end += 1;
                gap = 0;
            } else {
                gap += 1;
                if gap > bridge {
                    break;
                }
                end += 1;
            }
        }
        // Trim the trailing bridged gap back off the run.
        let mut trimmed = end;
        while trimmed > start && !active[trimmed - 1] {
            trimmed -= 1;
        }
        if trimmed - start >= min_speech {
            runs.push((start, trimmed));
        }
        index = end.max(start + 1);
    }
    runs
}

fn chapter_from(
    peaks: &[u8],
    active: &[bool],
    start: usize,
    end: usize,
    bucket: u64,
) -> VoiceChapter {
    let slice = &peaks[start..end];
    let peak = slice.iter().copied().max().unwrap_or(0);
    let speech = active[start..end].iter().filter(|flag| **flag).count();
    let span = (end - start).max(1);
    VoiceChapter {
        start_millis: u64::try_from(start).unwrap_or(u64::MAX) * bucket,
        end_millis: u64::try_from(end).unwrap_or(u64::MAX) * bucket,
        peak,
        speech_permille: u16::try_from(speech * 1000 / span).unwrap_or(1000),
    }
}

/// Split one over-long span at its quietest bucket inside the
/// middle window, recursively, until every piece fits
/// `max_millis`. The split point is a real quiet moment in the
/// audio, never an arbitrary mid-word cut when a quieter bucket
/// exists nearby.
fn split_span(
    peaks: &[u8],
    start: usize,
    end: usize,
    bucket_millis: u64,
    max_millis: u64,
    out: &mut Vec<(usize, usize)>,
) {
    let span_millis = u64::try_from(end - start).unwrap_or(u64::MAX) * bucket_millis;
    if span_millis <= max_millis || end - start < 3 {
        out.push((start, end));
        return;
    }
    // Search the quietest bucket between 40% and 90% of the
    // allowed length from the start, so pieces stay balanced.
    let max_buckets = usize::try_from(max_millis / bucket_millis.max(1)).unwrap_or(usize::MAX);
    let lo = start + (max_buckets * 2 / 5).max(1);
    let hi = (start + max_buckets * 9 / 10).min(end - 1).max(lo + 1);
    let split = (lo..hi)
        .min_by_key(|index| peaks[*index])
        .unwrap_or(lo)
        .clamp(start + 1, end - 1);
    split_span(peaks, start, split, bucket_millis, max_millis, out);
    split_span(peaks, split, end, bucket_millis, max_millis, out);
}

/// Analyse a voice note's peak waveform into chapters.
///
/// `peaks` is one byte per `bucket_millis` (the app records
/// 100 ms buckets). Returns an empty vec for silence, hiss, or
/// a note too short to have structure — the UI then shows no
/// chapters rather than invented ones. A single returned
/// chapter means "one continuous span of speech"; callers
/// typically only render chapter chips for two or more.
#[must_use]
pub fn analyse_waveform(peaks: &[u8], bucket_millis: u64) -> Vec<VoiceChapter> {
    let bucket = bucket_millis.max(1);
    if peaks.len() < 10 {
        return Vec::new();
    }
    let Some(threshold) = speech_threshold(peaks) else {
        return Vec::new();
    };
    let active: Vec<bool> = peaks.iter().map(|peak| *peak >= threshold).collect();
    let runs = speech_runs(&active, bucket);
    if runs.is_empty() {
        return Vec::new();
    }
    // Group runs into chapters: a pause of CHAPTER_PAUSE or
    // more between runs starts a new chapter. The chapter span
    // starts at its first speech and ends at its last, so
    // tapping a chapter lands on speech, not on silence.
    let pause_buckets = usize::try_from(CHAPTER_PAUSE_MILLIS / bucket).unwrap_or(0);
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for run in runs {
        match spans.last_mut() {
            Some(last) if run.0.saturating_sub(last.1) < pause_buckets.max(1) => {
                last.1 = run.1;
            }
            _ => spans.push(run),
        }
    }
    // Merge stub chapters into the previous one (a short aside
    // after a pause is part of the flow, not its own chapter),
    // unless every chapter is short.
    if spans.len() > 1 {
        let min_buckets = usize::try_from(MIN_CHAPTER_MILLIS / bucket).unwrap_or(0);
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for span in spans {
            match merged.last_mut() {
                Some(last) if span.1 - span.0 < min_buckets => {
                    last.1 = span.1;
                }
                _ => merged.push(span),
            }
        }
        // A short first chapter merges forward instead.
        if merged.len() > 1 && merged[0].1 - merged[0].0 < min_buckets {
            let first = merged.remove(0);
            merged[0].0 = first.0;
        }
        spans = merged;
    }
    // Split over-long chapters at quiet points.
    let mut pieces: Vec<(usize, usize)> = Vec::new();
    for (start, end) in spans {
        split_span(peaks, start, end, bucket, MAX_CHAPTER_MILLIS, &mut pieces);
    }
    pieces
        .into_iter()
        .map(|(start, end)| chapter_from(peaks, &active, start, end, bucket))
        .collect()
}

/// Chunk chapters into recogniser-sized segments: each chapter
/// is split at quiet points into at most 30 s pieces with a
/// 200 ms overlap, ready for an on-device speech model when
/// one is bundled. No text is produced here — boundaries only.
#[must_use]
pub fn transcription_segments(
    peaks: &[u8],
    bucket_millis: u64,
    chapters: &[VoiceChapter],
) -> Vec<TranscriptionSegment> {
    let bucket = bucket_millis.max(1);
    let mut segments = Vec::new();
    for (chapter_index, chapter) in chapters.iter().enumerate() {
        let start = usize::try_from(chapter.start_millis / bucket).unwrap_or(usize::MAX);
        let end = usize::try_from(chapter.end_millis / bucket)
            .unwrap_or(usize::MAX)
            .min(peaks.len());
        if start >= end {
            continue;
        }
        let mut pieces: Vec<(usize, usize)> = Vec::new();
        split_span(peaks, start, end, bucket, MAX_SEGMENT_MILLIS, &mut pieces);
        let piece_count = pieces.len();
        for (piece_index, (piece_start, piece_end)) in pieces.into_iter().enumerate() {
            // Overlap only forced internal boundaries; chapter
            // edges stay exact so segments never bleed speech
            // from a neighbouring chapter.
            let overlap = usize::try_from(SEGMENT_OVERLAP_MILLIS / bucket).unwrap_or(0);
            let seg_start = if piece_index == 0 {
                piece_start
            } else {
                piece_start.saturating_sub(overlap)
            };
            let seg_end = if piece_index + 1 == piece_count {
                piece_end
            } else {
                (piece_end + overlap).min(peaks.len())
            };
            segments.push(TranscriptionSegment {
                start_millis: u64::try_from(seg_start).unwrap_or(u64::MAX) * bucket,
                end_millis: u64::try_from(seg_end).unwrap_or(u64::MAX) * bucket,
                chapter_index,
            });
        }
    }
    segments
}

/// Downsample peaks to at most `bars` display bars by max
/// pooling, so a note of any length renders as a fixed-width
/// waveform without hiding its loud moments. `bars == 0`
/// returns empty; fewer peaks than bars returns them as-is.
#[must_use]
pub fn display_bars(peaks: &[u8], bars: usize) -> Vec<f32> {
    if bars == 0 || peaks.is_empty() {
        return Vec::new();
    }
    if peaks.len() <= bars {
        return peaks.iter().map(|peak| f32::from(*peak) / 255.0).collect();
    }
    (0..bars)
        .map(|bar| {
            let start = bar * peaks.len() / bars;
            let end = ((bar + 1) * peaks.len() / bars).max(start + 1);
            let peak = peaks[start..end.min(peaks.len())]
                .iter()
                .copied()
                .max()
                .unwrap_or(0);
            f32::from(peak) / 255.0
        })
        .collect()
}

/// `m:ss` (or `h:mm:ss`) label for a chapter start.
#[must_use]
pub fn chapter_time_label(millis: u64) -> String {
    let seconds = millis / 1000;
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;
    if hours == 0 {
        format!("{minutes}:{secs:02}")
    } else {
        format!("{hours}:{minutes:02}:{secs:02}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build peaks: `speech_secs` of loud buckets, then
    /// `pause_secs` of quiet, repeated per entry.
    fn note(parts: &[(u32, u32)]) -> Vec<u8> {
        let mut peaks = Vec::new();
        for (speech, pause) in parts {
            // Slight variation so percentiles behave like a
            // real recording, not a square wave.
            for i in 0..speech * 10 {
                peaks.push(120 + u8::try_from(i % 40).unwrap_or(0));
            }
            peaks.extend(std::iter::repeat_n(
                4u8,
                usize::try_from(pause * 10).unwrap_or(0),
            ));
        }
        peaks
    }

    #[test]
    fn pauses_become_chapters_at_speech_starts() {
        // 20 s speech, 2 s pause, 15 s speech, 3 s pause, 10 s.
        let peaks = note(&[(20, 2), (15, 3), (10, 0)]);
        let chapters = analyse_waveform(&peaks, 100);
        assert_eq!(chapters.len(), 3, "{chapters:?}");
        assert_eq!(chapters[0].start_millis, 0);
        assert_eq!(chapters[0].end_millis, 20_000);
        assert_eq!(chapters[1].start_millis, 22_000);
        assert_eq!(chapters[2].start_millis, 40_000);
        assert!(chapters.iter().all(|chapter| chapter.speech_permille > 900));
    }

    #[test]
    fn breaths_do_not_split_and_stubs_merge() {
        // A 0.5 s breath inside speech, then a 2 s aside after
        // a real pause: still one chapter.
        let mut peaks = note(&[(10, 0)]);
        peaks.extend(std::iter::repeat_n(4u8, 5));
        peaks.extend(note(&[(10, 2), (2, 0)]));
        let chapters = analyse_waveform(&peaks, 100);
        assert_eq!(chapters.len(), 1, "{chapters:?}");
    }

    #[test]
    fn silence_and_hiss_have_no_chapters() {
        assert_eq!(analyse_waveform(&vec![0u8; 600], 100), Vec::new());
        assert_eq!(analyse_waveform(&vec![6u8; 600], 100), Vec::new());
        assert_eq!(analyse_waveform(&[200u8; 5], 100), Vec::new());
        assert_eq!(analyse_waveform(&[], 100), Vec::new());
    }

    #[test]
    fn quiet_recording_still_segments() {
        // Speech peaks ~40 over a floor of 2: adaptive
        // threshold must find the pause.
        let mut peaks = Vec::new();
        peaks.extend(std::iter::repeat_n(40u8, 100));
        peaks.extend(std::iter::repeat_n(2u8, 20));
        peaks.extend(std::iter::repeat_n(38u8, 100));
        let chapters = analyse_waveform(&peaks, 100);
        assert_eq!(chapters.len(), 2, "{chapters:?}");
        assert_eq!(chapters[1].start_millis, 12_000);
    }

    #[test]
    fn monologue_splits_at_quiet_point() {
        // 200 s without a real pause, one quieter moment at
        // 70 s: chapters split near there, none over 90 s.
        let mut peaks = note(&[(200, 0)]);
        for peak in &mut peaks[695..705] {
            *peak = 30;
        }
        let chapters = analyse_waveform(&peaks, 100);
        assert!(chapters.len() >= 3, "{chapters:?}");
        assert!(
            chapters
                .iter()
                .all(|chapter| chapter.duration_millis() <= MAX_CHAPTER_MILLIS)
        );
        // Coverage is contiguous apart from the quiet dip
        // itself, which no chapter claims as speech.
        for pair in chapters.windows(2) {
            assert!(pair[1].start_millis - pair[0].end_millis <= 1_000);
        }
    }

    #[test]
    fn transcription_segments_bound_and_overlap() {
        let peaks = note(&[(75, 2), (10, 0)]);
        let chapters = analyse_waveform(&peaks, 100);
        assert_eq!(chapters.len(), 2);
        let segments = transcription_segments(&peaks, 100, &chapters);
        assert!(segments.len() >= 4, "{segments:?}");
        for segment in &segments {
            assert!(segment.end_millis - segment.start_millis <= MAX_SEGMENT_MILLIS + 400);
        }
        // Chapter edges are exact: first segment starts at 0,
        // last ends at the note's speech end.
        assert_eq!(segments.first().unwrap().start_millis, 0);
        assert_eq!(segments.last().unwrap().chapter_index, 1);
        // Internal boundaries overlap by 200 ms each side.
        assert!(segments[0].end_millis > segments[1].start_millis);
    }

    #[test]
    fn display_bars_pool_by_max() {
        let peaks: Vec<u8> = (0..1000).map(|i| if i == 500 { 255 } else { 10 }).collect();
        let bars = display_bars(&peaks, 50);
        assert_eq!(bars.len(), 50);
        assert!(bars.iter().any(|bar| *bar > 0.99));
        assert_eq!(display_bars(&[0, 255], 50), vec![0.0, 1.0]);
        assert_eq!(display_bars(&peaks, 0), Vec::<f32>::new());
        assert_eq!(display_bars(&[], 50), Vec::<f32>::new());
    }

    #[test]
    fn time_labels() {
        assert_eq!(chapter_time_label(0), "0:00");
        assert_eq!(chapter_time_label(65_000), "1:05");
        assert_eq!(chapter_time_label(3_725_000), "1:02:05");
    }
}
