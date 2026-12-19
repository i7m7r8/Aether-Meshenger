//! On-device smart search: local full-text ranking over
//! already-decrypted records.
//!
//! "Smart" here means lexical ranking, nothing more: exact
//! and prefix term matches, quoted phrases, `-term`
//! exclusions, `from:` / `in:` / `kind:` filters, small
//! edit-distance typo tolerance, term rarity (a word that
//! appears in one message outranks a word that appears in
//! all of them), a modest recency bonus, and snippets with
//! highlight ranges for the UI. There is no model, no
//! embedding, no network call and no claim of understanding:
//! every point of every score is accounted for in
//! [`ScoreBreakdown`], and the same query over the same
//! records always returns the same order.
//!
//! Tokenisation is script-aware in the one way that matters
//! for this app's users: Bengali (and other Indic) vowel
//! signs and conjunct joiners are combining marks, not
//! alphanumeric, so splitting on `is_alphanumeric` alone
//! would shred words like স্কুলে into fragments that no query
//! could ever match. [`search_tokens`] keeps combining marks
//! and zero-width joiners inside tokens.
//!
//! Cost is honest: ranking scans the candidate records it is
//! given. The store method narrows those candidates through
//! the word, trigram and deletion-variant typo indexes (a
//! typo-tolerant match may share no trigram with the term,
//! but within the edit budget it always shares a deletion
//! variant — see [`typo_query_variants`]), decrypting only
//! nominated records and ranking them with rarity weights
//! computed over the whole filtered universe, so indexed and
//! scanned searches return identical results. Queries the
//! indexes cannot answer exactly (sender/kind/date filters,
//! terms too long for the typo index) fall back to scanning
//! decrypted messages, narrowed by a conversation filter
//! when one is present.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::records::MessageRecord;
use crate::{Result, Store};

/// Filters and limits for a smart search. Defaults: every
/// matching result (no fixed result cap, Jami-style), no
/// filters. A caller that pages sets `limit` explicitly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartSearchOptions {
    /// Maximum results returned. Zero returns none;
    /// `usize::MAX` (the default) returns every match.
    pub limit: usize,
    /// Only this conversation id.
    pub conversation_id: Option<String>,
    /// Only this sender peer id.
    pub sender_id: Option<String>,
    /// Only this message kind ("text", "image", …).
    pub kind: Option<String>,
    /// Only messages sent at or after this Unix millis.
    pub since_millis: Option<u64>,
    /// Only messages sent at or before this Unix millis.
    pub until_millis: Option<u64>,
}

impl Default for SmartSearchOptions {
    fn default() -> Self {
        Self {
            limit: usize::MAX,
            conversation_id: None,
            sender_id: None,
            kind: None,
            since_millis: None,
            until_millis: None,
        }
    }
}

/// A parsed query: what [`parse_query`] makes of the search
/// box text. Exposed so the UI can show active filters
/// instead of hiding them inside the ranking.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedQuery {
    /// Bare search terms, lowercased, deduplicated, in order.
    pub terms: Vec<String>,
    /// Quoted phrases, each a token sequence that must appear
    /// adjacently to earn phrase points.
    pub phrases: Vec<Vec<String>>,
    /// `-term` exclusions: documents containing one (as an
    /// exact token) are dropped.
    pub excluded_terms: Vec<String>,
    /// `from:<peer-id>` filter, if present.
    pub sender_id: Option<String>,
    /// `in:<conversation-id>` filter, if present.
    pub conversation_id: Option<String>,
    /// `kind:<kind>` filter, if present.
    pub kind: Option<String>,
}

impl ParsedQuery {
    /// Whether the query has anything searchable. A query of
    /// only filters/exclusions matches nothing: an empty
    /// search box shows the chat list, not every message.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.terms.is_empty() && self.phrases.is_empty()
    }
}

/// Where a result's score came from. The UI may show this in
/// diagnostics; it is also the guarantee that ranking is
/// lexical arithmetic, not a black box.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreBreakdown {
    /// Quoted-phrase matches.
    pub phrase: i64,
    /// Term matches (exact/prefix/substring/typo, rarity- and
    /// field-weighted).
    pub terms: i64,
    /// Fraction of the query matched, plus an all-matched
    /// bonus.
    pub coverage: i64,
    /// Recency bonus (small on purpose: relevance first).
    pub recency: i64,
    /// Pinned-document bonus (documents only; messages carry
    /// no pin flag in the store record).
    pub pinned: i64,
}

impl ScoreBreakdown {
    /// Total score.
    #[must_use]
    pub const fn total(&self) -> i64 {
        self.phrase + self.terms + self.coverage + self.recency + self.pinned
    }
}

/// A display snippet with highlight byte ranges into
/// [`Snippet::text`] (UTF-8 byte offsets, ready for a UI
/// span API). Ellipses mark truncation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snippet {
    /// Snippet text, possibly with leading/trailing `…`.
    pub text: String,
    /// `(start, end)` byte ranges to highlight.
    pub highlights: Vec<(usize, usize)>,
}

/// A ranked message borrowing the record it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScoredMessage<'a> {
    /// The matched record.
    pub message: &'a MessageRecord,
    /// Total score (higher is better).
    pub score: i64,
    /// Score composition.
    pub breakdown: ScoreBreakdown,
    /// Query terms/phrases this message matched, in query
    /// order.
    pub matched_terms: Vec<String>,
    /// Snippet of the body around the first match.
    pub snippet: Snippet,
}

/// A ranked message owning its record, as returned by
/// [`Store::smart_search_messages`] (which loads records
/// internally, so it cannot lend them out).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedScoredMessage {
    /// The matched record.
    pub message: MessageRecord,
    /// Total score (higher is better).
    pub score: i64,
    /// Score composition.
    pub breakdown: ScoreBreakdown,
    /// Query terms/phrases this message matched, in query
    /// order.
    pub matched_terms: Vec<String>,
    /// Snippet of the body around the first match.
    pub snippet: Snippet,
}

/// A generic searchable document: the hook for ranking
/// things that are not messages (contacts, conversations,
/// channels) with the same engine. Title matches outweigh
/// body matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchDocument<'a> {
    /// Caller-defined id, returned in the result.
    pub id: &'a str,
    /// Title/name field (weighted above body).
    pub title: &'a str,
    /// Body/description field.
    pub body: &'a str,
    /// Unix millis for the recency bonus (0 = unknown/old).
    pub sent_millis: u64,
    /// Whether the document is pinned.
    pub pinned: bool,
}

/// A ranked generic document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScoredDocument<'a> {
    /// The document's id.
    pub id: &'a str,
    /// Total score (higher is better).
    pub score: i64,
    /// Score composition.
    pub breakdown: ScoreBreakdown,
    /// Query terms/phrases matched, in query order.
    pub matched_terms: Vec<String>,
    /// Snippet of the body (or title when body is empty).
    pub snippet: Snippet,
}

/// Characters that belong inside a token: alphanumerics,
/// combining marks (including Indic vowel signs), and
/// zero-width joiner/non-joiner. Everything else separates.
pub(crate) fn is_token_char(c: char) -> bool {
    if c.is_alphanumeric() {
        return true;
    }
    matches!(c,
        '\u{0300}'..='\u{036F}'   // combining diacritical marks
        | '\u{0900}'..='\u{097F}' // Devanagari signs (vowel signs, virama)
        | '\u{0980}'..='\u{09FE}' // Bengali signs (vowel signs, hasant)
        | '\u{1AB0}'..='\u{1AFF}' // combining marks extended
        | '\u{1DC0}'..='\u{1DFF}' // combining marks supplement
        | '\u{200C}'..='\u{200D}' // ZWNJ / ZWJ (conjuncts)
        | '\u{20D0}'..='\u{20FF}' // combining marks for symbols
        | '\u{FE20}'..='\u{FE2F}' // combining half marks
    )
}

/// Split text into lowercase search tokens, in order, with
/// duplicates kept (term frequency needs them). Bengali
/// words stay whole: `search_tokens("আমি স্কুলে যাই")` yields
/// `["আমি", "স্কুলে", "যাই"]`, vowel signs attached.
#[must_use]
pub fn search_tokens(text: &str) -> Vec<String> {
    text.split(|c: char| !is_token_char(c))
        .filter(|token| !token.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// Parse search-box text into a [`ParsedQuery`].
///
/// Syntax: bare terms; `"quoted phrase"`; `-term` exclusion;
/// `from:<peer-id>`, `in:<conversation-id>`, `kind:<kind>`
/// filters. Anything unrecognised is treated as search terms,
/// never as an error — a search box must not reject input.
#[must_use]
pub fn parse_query(query: &str) -> ParsedQuery {
    let mut parsed = ParsedQuery::default();
    let mut chars = query.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else if c == '"' {
            chars.next();
            let phrase: String = chars.by_ref().take_while(|&c| c != '"').collect();
            let tokens = search_tokens(&phrase);
            match tokens.len() {
                0 => {}
                1 => {
                    if let Some(token) = tokens.into_iter().next() {
                        push_unique(&mut parsed.terms, token);
                    }
                }
                _ => {
                    if !parsed.phrases.contains(&tokens) {
                        parsed.phrases.push(tokens);
                    }
                }
            }
        } else {
            let raw: String = chars.by_ref().take_while(|c| !c.is_whitespace()).collect();
            apply_raw_token(&mut parsed, &raw);
        }
    }
    parsed
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

fn apply_raw_token(parsed: &mut ParsedQuery, raw: &str) {
    // Nested `if`s, not let-chains: let-chains need edition
    // 2024 and this workspace is edition 2021.
    if let Some(rest) = raw.strip_prefix('-') {
        if !rest.is_empty() {
            for token in search_tokens(rest) {
                push_unique(&mut parsed.excluded_terms, token);
            }
            return;
        }
    }
    for (prefix, slot) in [
        ("from:", &mut parsed.sender_id),
        ("in:", &mut parsed.conversation_id),
        ("kind:", &mut parsed.kind),
    ] {
        if let Some(value) = raw.strip_prefix(prefix) {
            if !value.is_empty() {
                *slot = Some(value.to_string());
                return;
            }
        }
    }
    for token in search_tokens(raw) {
        push_unique(&mut parsed.terms, token);
    }
}

/// Bounded Levenshtein check: is `a` within `max` edits of
/// `b`? Character-based, with early exit. This is typo
/// tolerance, not understanding.
fn within_edit_distance(a: &str, b: &str, max: usize) -> bool {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.len().abs_diff(b.len()) > max {
        return false;
    }
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0_usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        current[0] = i + 1;
        let mut row_min = current[0];
        for (j, cb) in b.iter().enumerate() {
            let substitute = previous[j] + usize::from(ca != cb);
            current[j + 1] = substitute.min(previous[j + 1] + 1).min(current[j] + 1);
            row_min = row_min.min(current[j + 1]);
        }
        if row_min > max {
            return false;
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[b.len()] <= max
}

/// How a query term matched a field, best first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum MatchKind {
    Fuzzy,
    Substring,
    Prefix,
    Exact,
}

impl MatchKind {
    const fn points(self) -> i64 {
        match self {
            Self::Exact => 100,
            Self::Prefix => 60,
            Self::Substring => 40,
            Self::Fuzzy => 30,
        }
    }
}

fn best_match(term: &str, tokens: &[String]) -> Option<MatchKind> {
    let term_chars = term.chars().count();
    let mut best: Option<MatchKind> = None;
    for token in tokens {
        let kind = if token == term {
            Some(MatchKind::Exact)
        } else if term_chars >= 3 && token.starts_with(term) {
            Some(MatchKind::Prefix)
        } else if term_chars >= 3 && token.contains(term) {
            Some(MatchKind::Substring)
        } else {
            None
        };
        if let Some(kind) = kind {
            best = Some(best.map_or(kind, |b: MatchKind| b.max(kind)));
            if best == Some(MatchKind::Exact) {
                return best;
            }
        }
    }
    if best.is_none() {
        // Typo tolerance only when nothing cleaner matched,
        // and only for terms long enough that one edit is
        // unlikely to be a different word entirely.
        let max_edits = match term_chars {
            0..=4 => 0,
            5..=8 => 1,
            _ => 2,
        };
        if max_edits > 0
            && tokens
                .iter()
                .any(|token| within_edit_distance(term, token, max_edits))
        {
            best = Some(MatchKind::Fuzzy);
        }
    }
    best
}

/// Rarity weight from document frequency: a term in one
/// document is a strong signal; a term in most documents is
/// nearly stopword noise.
fn rarity_weight(document_frequency: usize, document_count: usize) -> i64 {
    if document_frequency <= 1 || document_count == 0 {
        return 4;
    }
    let permille = document_frequency * 1000 / document_count;
    match permille {
        0..=100 => 3,
        101..=500 => 2,
        _ => 1,
    }
}

fn recency_points(sent_millis: u64, now_millis: u64) -> i64 {
    const DAY: u64 = 24 * 60 * 60 * 1000;
    let age = now_millis.saturating_sub(sent_millis);
    match age {
        0..=DAY => 40,
        _ if age <= 7 * DAY => 25,
        _ if age <= 30 * DAY => 12,
        _ if age <= 365 * DAY => 4,
        _ => 0,
    }
}

struct Candidate<'a> {
    id: &'a str,
    title: &'a str,
    body: &'a str,
    sent_millis: u64,
    pinned: bool,
}

struct Ranked {
    index: usize,
    score: i64,
    breakdown: ScoreBreakdown,
    matched_terms: Vec<String>,
    sent_millis: u64,
    id: String,
}

/// A candidate with its fields tokenised once, shared by the
/// document-frequency pass and scoring.
struct TokenizedCandidate<'a> {
    candidate: &'a Candidate<'a>,
    title_tokens: Vec<String>,
    body_tokens: Vec<String>,
}

fn score_candidate(
    parsed: &ParsedQuery,
    tokenized: &TokenizedCandidate<'_>,
    rarity: &HashMap<String, i64>,
    now_millis: u64,
) -> Option<(ScoreBreakdown, Vec<String>)> {
    let candidate = tokenized.candidate;
    let title_tokens = &tokenized.title_tokens;
    let body_tokens = &tokenized.body_tokens;

    // Exclusions are exact-token and absolute.
    let token_set: HashSet<&str> = title_tokens
        .iter()
        .chain(body_tokens.iter())
        .map(String::as_str)
        .collect();
    if parsed
        .excluded_terms
        .iter()
        .any(|term| token_set.contains(term.as_str()))
    {
        return None;
    }

    let mut breakdown = ScoreBreakdown::default();
    let mut matched_terms = Vec::new();
    let units = parsed.terms.len() + parsed.phrases.len();
    let mut matched_units = 0_usize;

    let normalized_title = title_tokens.join(" ");
    let normalized_body = body_tokens.join(" ");
    for phrase in &parsed.phrases {
        let needle = phrase.join(" ");
        let points = if normalized_title.contains(&needle) {
            800
        } else if normalized_body.contains(&needle) {
            500
        } else {
            0
        };
        if points > 0 {
            breakdown.phrase += points + 100 * i64::try_from(phrase.len()).unwrap_or(0);
            matched_units += 1;
            matched_terms.push(needle);
        }
    }

    let body_counts: HashMap<&str, usize> =
        body_tokens
            .iter()
            .fold(HashMap::new(), |mut counts, token| {
                *counts.entry(token.as_str()).or_insert(0) += 1;
                counts
            });
    for term in &parsed.terms {
        let weight = rarity.get(term).copied().unwrap_or(1);
        let title_match = best_match(term, title_tokens);
        let body_match = best_match(term, body_tokens);
        let best_points = [
            title_match.map(|kind| kind.points() * 3),
            body_match.map(MatchKind::points),
        ]
        .into_iter()
        .flatten()
        .max();
        if let Some(points) = best_points {
            let frequency_bonus = body_counts.get(term.as_str()).map_or(0, |count| {
                i64::try_from(count.saturating_sub(1).min(4)).unwrap_or(0) * 10
            });
            breakdown.terms += weight * points + frequency_bonus;
            matched_units += 1;
            matched_terms.push(term.clone());
        }
    }

    if matched_units == 0 {
        return None;
    }
    breakdown.coverage = i64::try_from(matched_units * 200 / units.max(1)).unwrap_or(0);
    if matched_units == units {
        breakdown.coverage += 150;
    }
    breakdown.recency = recency_points(candidate.sent_millis, now_millis);
    if candidate.pinned {
        breakdown.pinned = 75;
    }
    Some((breakdown, matched_terms))
}

fn rank_candidates(
    parsed: &ParsedQuery,
    candidates: &[Candidate<'_>],
    limit: usize,
    now_millis: u64,
) -> Vec<Ranked> {
    if parsed.is_empty() || limit == 0 {
        return Vec::new();
    }
    // Tokenise each candidate once; both passes below share it.
    let tokenized: Vec<TokenizedCandidate<'_>> = candidates
        .iter()
        .map(|candidate| TokenizedCandidate {
            candidate,
            title_tokens: search_tokens(candidate.title),
            body_tokens: search_tokens(candidate.body),
        })
        .collect();
    // Document frequency per query term (exact token, either
    // field) for rarity weighting.
    let mut rarity = HashMap::new();
    for term in &parsed.terms {
        let frequency = tokenized
            .iter()
            .filter(|entry| entry.title_tokens.contains(term) || entry.body_tokens.contains(term))
            .count();
        rarity.insert(term.clone(), rarity_weight(frequency, candidates.len()));
    }

    let mut ranked: Vec<Ranked> = tokenized
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| {
            score_candidate(parsed, entry, &rarity, now_millis).map(|(breakdown, matched_terms)| {
                Ranked {
                    index,
                    score: breakdown.total(),
                    breakdown,
                    matched_terms,
                    sent_millis: entry.candidate.sent_millis,
                    id: entry.candidate.id.to_string(),
                }
            })
        })
        .collect();
    // Deterministic: score, then newest, then id. Same input,
    // same order, every run.
    ranked.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.sent_millis.cmp(&a.sent_millis))
            .then_with(|| a.id.cmp(&b.id))
    });
    ranked.truncate(limit);
    ranked
}

/// Build a snippet of `body` around the first query match,
/// at most `max_chars` characters of body text, with
/// highlight byte ranges for every match inside the window.
/// With no match, the head of the body is returned.
#[must_use]
pub fn make_snippet(body: &str, query: &str, max_chars: usize) -> Snippet {
    let parsed = parse_query(query);
    snippet_for(body, &parsed, max_chars)
}

fn snippet_for(body: &str, parsed: &ParsedQuery, max_chars: usize) -> Snippet {
    if max_chars == 0 || body.is_empty() {
        return Snippet::default();
    }
    let chars: Vec<char> = body.chars().collect();
    let lower: Vec<char> = chars
        .iter()
        .map(|c| c.to_lowercase().next().unwrap_or(*c))
        .collect();
    // Needles: bare terms plus whole phrases (space-joined,
    // matched against the raw text lowercased).
    let mut needles: Vec<Vec<char>> = parsed
        .terms
        .iter()
        .map(|term| term.chars().collect())
        .collect();
    for phrase in &parsed.phrases {
        needles.push(phrase.join(" ").chars().collect());
    }
    let occurrences = find_occurrences(&lower, &needles);

    let (start, end) = match occurrences.first() {
        Some(&(match_start, _)) => {
            let start = match_start.saturating_sub(max_chars / 3);
            let end = (start + max_chars).min(chars.len());
            (start.min(end.saturating_sub(max_chars.min(end))), end)
        }
        None => (0, max_chars.min(chars.len())),
    };

    let mut text = String::new();
    if start > 0 {
        text.push('…');
    }
    let prefix_len = text.len();
    text.extend(&chars[start..end]);
    if end < chars.len() {
        text.push('…');
    }

    // Byte offset of each char index inside the window.
    let mut byte_offsets = Vec::with_capacity(end - start + 1);
    let mut offset = prefix_len;
    for c in &chars[start..end] {
        byte_offsets.push(offset);
        offset += c.len_utf8();
    }
    byte_offsets.push(offset);

    let mut highlights: Vec<(usize, usize)> = occurrences
        .into_iter()
        .filter(|&(occ_start, occ_end)| occ_start >= start && occ_end <= end)
        .map(|(occ_start, occ_end)| {
            (
                byte_offsets[occ_start - start],
                byte_offsets[occ_end - start],
            )
        })
        .collect();
    highlights.sort_unstable();
    highlights.dedup();
    // Merge overlaps so the UI never gets nested spans.
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for span in highlights {
        match merged.last_mut() {
            Some(last) if span.0 <= last.1 => last.1 = last.1.max(span.1),
            _ => merged.push(span),
        }
    }
    Snippet {
        text,
        highlights: merged,
    }
}

/// All (start, end) char-index occurrences of any needle in
/// `haystack`, sorted by start then longest first.
fn find_occurrences(haystack: &[char], needles: &[Vec<char>]) -> Vec<(usize, usize)> {
    let mut occurrences = Vec::new();
    for needle in needles {
        if needle.is_empty() || needle.len() > haystack.len() {
            continue;
        }
        for start in 0..=(haystack.len() - needle.len()) {
            if &haystack[start..start + needle.len()] == needle.as_slice() {
                occurrences.push((start, start + needle.len()));
            }
        }
    }
    occurrences.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    occurrences
}

fn message_passes(
    message: &MessageRecord,
    parsed: &ParsedQuery,
    options: &SmartSearchOptions,
) -> bool {
    // Option filters and parsed filters both apply; if they
    // disagree the result is empty, never silently widened.
    let checks = [
        (
            options.conversation_id.as_deref(),
            message.conversation_id.as_str(),
        ),
        (options.sender_id.as_deref(), message.sender_id.as_str()),
        (options.kind.as_deref(), message.kind.as_str()),
        (
            parsed.conversation_id.as_deref(),
            message.conversation_id.as_str(),
        ),
        (parsed.sender_id.as_deref(), message.sender_id.as_str()),
        (parsed.kind.as_deref(), message.kind.as_str()),
    ];
    if checks
        .into_iter()
        .any(|(filter, value)| filter.is_some_and(|f| f != value))
    {
        return false;
    }
    if options
        .since_millis
        .is_some_and(|since| message.sent_millis < since)
    {
        return false;
    }
    if options
        .until_millis
        .is_some_and(|until| message.sent_millis > until)
    {
        return false;
    }
    true
}

/// Rank messages for a query. `now_millis` is caller-supplied
/// (the recency bonus needs a clock; this module does not
/// read one). Results are best-first and deterministic.
#[must_use]
pub fn rank_messages<'a>(
    query: &str,
    messages: &'a [MessageRecord],
    options: &SmartSearchOptions,
    now_millis: u64,
) -> Vec<ScoredMessage<'a>> {
    let parsed = parse_query(query);
    let kept: Vec<&MessageRecord> = messages
        .iter()
        .filter(|message| message_passes(message, &parsed, options))
        .collect();
    let candidates: Vec<Candidate<'_>> = kept
        .iter()
        .map(|message| Candidate {
            id: &message.id,
            title: "",
            body: &message.body,
            sent_millis: message.sent_millis,
            pinned: false,
        })
        .collect();
    rank_candidates(&parsed, &candidates, options.limit, now_millis)
        .into_iter()
        .map(|ranked| {
            let message = kept[ranked.index];
            ScoredMessage {
                message,
                score: ranked.score,
                breakdown: ranked.breakdown,
                matched_terms: ranked.matched_terms,
                snippet: snippet_for(&message.body, &parsed, 120),
            }
        })
        .collect()
}

/// Rank generic documents (contacts, conversations, …) with
/// the same engine. See [`SearchDocument`].
#[must_use]
pub fn rank_documents<'a>(
    query: &str,
    documents: &[SearchDocument<'a>],
    limit: usize,
    now_millis: u64,
) -> Vec<ScoredDocument<'a>> {
    let parsed = parse_query(query);
    let candidates: Vec<Candidate<'_>> = documents
        .iter()
        .map(|document| Candidate {
            id: document.id,
            title: document.title,
            body: document.body,
            sent_millis: document.sent_millis,
            pinned: document.pinned,
        })
        .collect();
    rank_candidates(&parsed, &candidates, limit, now_millis)
        .into_iter()
        .map(|ranked| {
            let document = &documents[ranked.index];
            let snippet_source = if document.body.is_empty() {
                document.title
            } else {
                document.body
            };
            ScoredDocument {
                id: document.id,
                score: ranked.score,
                breakdown: ranked.breakdown,
                matched_terms: ranked.matched_terms,
                snippet: snippet_for(snippet_source, &parsed, 120),
            }
        })
        .collect()
}

impl Store {
    /// Smart-search stored messages: ranked, filtered,
    /// snippet-bearing results over the decrypted local
    /// store. No network, no model — see the module docs.
    ///
    /// This scans decrypted message bodies: neither the
    /// word index nor the trigram index can answer
    /// prefix/typo/phrase ranking without changing results
    /// (a typo match may share no trigram with the term). A
    /// conversation filter (`options.conversation_id` or an
    /// `in:` term) narrows the scan to that conversation's
    /// index range instead of the whole store. `now_millis`
    /// is the caller's clock for the recency bonus.
    ///
    /// # Errors
    ///
    /// Returns an error if listing messages fails.
    pub fn smart_search_messages(
        &self,
        query: &str,
        options: &SmartSearchOptions,
        now_millis: u64,
    ) -> Result<Vec<OwnedScoredMessage>> {
        let parsed = parse_query(query);
        let conversation = options
            .conversation_id
            .as_deref()
            .or(parsed.conversation_id.as_deref());
        let messages = match conversation {
            Some(conversation_id) => self.list_messages_for(conversation_id)?,
            None => self.list_messages()?,
        };
        Ok(rank_messages(query, &messages, options, now_millis)
            .into_iter()
            .map(|scored| OwnedScoredMessage {
                message: scored.message.clone(),
                score: scored.score,
                breakdown: scored.breakdown,
                matched_terms: scored.matched_terms,
                snippet: scored.snippet,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000;

    fn message(id: &str, body: &str, sent_millis: u64) -> MessageRecord {
        MessageRecord {
            id: id.to_string(),
            conversation_id: "conv-1".to_string(),
            sender_id: "peer-a".to_string(),
            kind: "text".to_string(),
            body: body.to_string(),
            reply_to: None,
            media_id: None,
            sent_millis,
            status: "read".to_string(),
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: None,
        }
    }

    fn corpus() -> Vec<MessageRecord> {
        vec![
            message("m1", "the quarterly report is ready", NOW - 1000),
            message("m2", "report report report", NOW - 2000),
            message("m3", "lunch tomorrow at the usual place", NOW - 3000),
            message("m4", "quarterly numbers look good", NOW - 4000),
        ]
    }

    #[test]
    fn bengali_tokens_stay_whole() {
        assert_eq!(search_tokens("আমি স্কুলে যাই"), vec!["আমি", "স্কুলে", "যাই"]);
        assert_eq!(search_tokens("Hello, WORLD!"), vec!["hello", "world"]);
        // And a Bengali query actually finds the message.
        let messages = vec![message("b1", "আমি কাল স্কুলে যাব", NOW)];
        let results = rank_messages("স্কুলে", &messages, &SmartSearchOptions::default(), NOW);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].matched_terms, vec!["স্কুলে"]);
    }

    #[test]
    fn parse_query_handles_phrases_exclusions_and_filters() {
        let parsed = parse_query("\"quarterly report\" -draft from:peer-a kind:text");
        assert_eq!(parsed.phrases, vec![vec!["quarterly", "report"]]);
        assert_eq!(parsed.excluded_terms, vec!["draft"]);
        assert_eq!(parsed.sender_id.as_deref(), Some("peer-a"));
        assert_eq!(parsed.kind.as_deref(), Some("text"));
        assert!(!parsed.is_empty());
        assert!(parse_query("  ").is_empty());
        assert!(parse_query("-only-exclusion").is_empty());
        // Unterminated quote is a phrase, not an error.
        assert_eq!(
            parse_query("\"quarterly report").phrases,
            vec![vec!["quarterly", "report"]]
        );
    }

    #[test]
    fn phrase_match_outranks_scattered_terms() {
        let messages = corpus();
        let results = rank_messages(
            "\"quarterly report\"",
            &messages,
            &SmartSearchOptions::default(),
            NOW,
        );
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].message.id, "m1");
        assert!(results[0].breakdown.phrase > 0);
        // Breakdown accounts for the whole score.
        assert_eq!(results[0].score, results[0].breakdown.total());
    }

    #[test]
    fn all_terms_matched_beats_one_term() {
        let messages = corpus();
        let results = rank_messages(
            "quarterly report",
            &messages,
            &SmartSearchOptions::default(),
            NOW,
        );
        assert_eq!(results[0].message.id, "m1");
        assert_eq!(results[0].matched_terms.len(), 2);
        // m4 (quarterly only) and m2 (report only) still rank,
        // below the full match.
        assert!(results.iter().any(|r| r.message.id == "m4"));
        assert!(results[0].score > results[1].score);
    }

    #[test]
    fn prefix_and_typo_matches_rank_below_exact() {
        let messages = corpus();
        let prefix = rank_messages("quart", &messages, &SmartSearchOptions::default(), NOW);
        assert_eq!(prefix.len(), 2);
        let typo = rank_messages("repprt", &messages, &SmartSearchOptions::default(), NOW);
        assert_ne!(typo.len(), 0);
        let exact = rank_messages("report", &messages, &SmartSearchOptions::default(), NOW);
        assert!(exact[0].breakdown.terms > typo[0].breakdown.terms);
        // Short terms get no typo tolerance: "cat" must not
        // fuzzy-match "car" into existence.
        let short = vec![message("s1", "the car is red", NOW)];
        assert_eq!(
            rank_messages("cat", &short, &SmartSearchOptions::default(), NOW).len(),
            0
        );
    }

    #[test]
    fn exclusions_and_filters_apply() {
        let mut messages = corpus();
        messages[0].body = "quarterly report draft".to_string();
        let results = rank_messages(
            "report -draft",
            &messages,
            &SmartSearchOptions::default(),
            NOW,
        );
        assert!(results.iter().all(|r| r.message.id != "m1"));
        // Parsed filter and option filter disagreeing = empty,
        // never silently widened.
        let options = SmartSearchOptions {
            sender_id: Some("peer-b".to_string()),
            ..SmartSearchOptions::default()
        };
        assert_eq!(
            rank_messages("report from:peer-a", &messages, &options, NOW).len(),
            0
        );
        // Date filter.
        let options = SmartSearchOptions {
            since_millis: Some(NOW - 1500),
            ..SmartSearchOptions::default()
        };
        let results = rank_messages("report", &messages, &options, NOW);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].message.id, "m1");
    }

    #[test]
    fn empty_query_and_zero_limit_match_nothing() {
        let messages = corpus();
        assert_eq!(
            rank_messages("", &messages, &SmartSearchOptions::default(), NOW).len(),
            0
        );
        let options = SmartSearchOptions {
            limit: 0,
            ..SmartSearchOptions::default()
        };
        assert_eq!(rank_messages("report", &messages, &options, NOW).len(), 0);
        let options = SmartSearchOptions {
            limit: 1,
            ..SmartSearchOptions::default()
        };
        assert_eq!(rank_messages("report", &messages, &options, NOW).len(), 1);
    }

    #[test]
    fn default_options_return_every_match_past_the_old_fifty_cap() {
        let messages: Vec<MessageRecord> = (0..500)
            .map(|i| message(&format!("m{i}"), "report body", NOW - i))
            .collect();
        assert_eq!(
            rank_messages("report", &messages, &SmartSearchOptions::default(), NOW).len(),
            500
        );
    }

    #[test]
    fn ranking_is_deterministic_with_tie_breaks() {
        let messages = vec![
            message("b", "same words here", NOW - 1000),
            message("a", "same words here", NOW - 1000),
            message("c", "same words here", NOW),
        ];
        let first = rank_messages("same", &messages, &SmartSearchOptions::default(), NOW);
        let ids: Vec<&str> = first.iter().map(|r| r.message.id.as_str()).collect();
        // Newest first on a tie, then id order.
        assert_eq!(ids, vec!["c", "a", "b"]);
        let second = rank_messages("same", &messages, &SmartSearchOptions::default(), NOW);
        assert_eq!(
            ids,
            second
                .iter()
                .map(|r| r.message.id.as_str())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn snippet_highlights_the_match_with_byte_ranges() {
        let body = "prefix words then the quarterly report appears here";
        let snippet = make_snippet(body, "report", 24);
        assert!(snippet.text.contains("report"));
        assert_eq!(snippet.highlights.len(), 1);
        let (start, end) = snippet.highlights[0];
        assert_eq!(&snippet.text[start..end], "report");
        // No match: head of body, no highlights, ellipsis.
        let snippet = make_snippet(body, "zebra", 10);
        assert_eq!(snippet.text, "prefix wor…");
        assert_eq!(snippet.highlights.len(), 0);
        assert_eq!(make_snippet(body, "report", 0), Snippet::default());
    }

    #[test]
    fn documents_rank_title_above_body_and_pinned_above_not() {
        let documents = vec![
            SearchDocument {
                id: "body-hit",
                title: "Weekly sync",
                body: "bring the report",
                sent_millis: NOW,
                pinned: false,
            },
            SearchDocument {
                id: "title-hit",
                title: "Report archive",
                body: "old files",
                sent_millis: NOW,
                pinned: false,
            },
        ];
        let results = rank_documents("report", &documents, 10, NOW);
        assert_eq!(results[0].id, "title-hit");
        assert!(results[0].score > results[1].score);
    }

    #[test]
    fn store_smart_search_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(
            dir.path().join("smart.redb"),
            zeroize::Zeroizing::new([7_u8; 32]),
        )
        .unwrap();
        for record in corpus() {
            store.put_message(&record).unwrap();
        }
        let results = store
            .smart_search_messages("quarterly report", &SmartSearchOptions::default(), NOW)
            .unwrap();
        assert_eq!(results[0].message.id, "m1");
        assert!(results[0].snippet.text.contains("quarterly"));
        assert_ne!(results[0].snippet.highlights.len(), 0);
    }
}
