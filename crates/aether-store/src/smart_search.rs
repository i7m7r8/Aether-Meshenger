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
//! variant — see `typo_query_variants`), decrypting only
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
    // Danda/double-danda are sentence punctuation, not word
    // characters, though they sit inside the Devanagari
    // block below: `যাই।` must tokenise as `যাই`.
    if matches!(c, '\u{0964}' | '\u{0965}') {
        return false;
    }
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
        .map(|token| normalize_search_text(&token.to_lowercase()))
        .collect()
}

/// Fold canonically-equivalent Bengali spellings to one
/// form so index and query agree however the text was
/// typed: precomposed য়/ড়/ঢ় decompose to base+nukta,
/// and ো/ৌ decompose to ে+া / ে+ৗ. Without this, word and
/// trigram hashes differ between the two spellings of the
/// same word and search silently misses.
#[must_use]
pub fn normalize_search_text(text: &str) -> String {
    if !text.chars().any(|c| {
        matches!(
            c,
            '\u{09DC}' | '\u{09DD}' | '\u{09DF}' | '\u{09CB}' | '\u{09CC}'
        )
    }) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        match c {
            '\u{09DC}' => out.push_str("\u{09A1}\u{09BC}"),
            '\u{09DD}' => out.push_str("\u{09A2}\u{09BC}"),
            '\u{09DF}' => out.push_str("\u{09AF}\u{09BC}"),
            '\u{09CB}' => out.push_str("\u{09C7}\u{09BE}"),
            '\u{09CC}' => out.push_str("\u{09C7}\u{09D7}"),
            other => out.push(other),
        }
    }
    out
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
    if let Some(rest) = raw.strip_prefix('-')
        && !rest.is_empty()
    {
        for token in search_tokens(rest) {
            push_unique(&mut parsed.excluded_terms, token);
        }
        return;
    }
    for (prefix, slot) in [
        ("from:", &mut parsed.sender_id),
        ("in:", &mut parsed.conversation_id),
        ("kind:", &mut parsed.kind),
    ] {
        if let Some(value) = raw.strip_prefix(prefix)
            && !value.is_empty()
        {
            *slot = Some(value.to_string());
            return;
        }
    }
    for token in search_tokens(raw) {
        push_unique(&mut parsed.terms, token);
    }
}

/// Typo budget for a query term of `term_chars` characters:
/// short terms get none (one edit is likely a different word
/// entirely), medium terms one edit, long terms two. This is
/// typo tolerance, not understanding.
pub(crate) const fn typo_max_edits(term_chars: usize) -> usize {
    match term_chars {
        0..=4 => 0,
        5..=8 => 1,
        _ => 2,
    }
}

/// Longest token (in characters) the store's typo index
/// carries deletion variants for. Variant count grows
/// quadratically with token length (a 24-char token has 301
/// variants), so unbounded tokens — pasted hashes, base64
/// runs — would blow up the index. A query term longer than
/// [`TYPO_INDEX_MAX_TERM_CHARS`] could typo-match a token
/// past this bound, so such queries fall back to the scan:
/// the bound limits the index, never the search.
pub(crate) const TYPO_INDEX_MAX_TOKEN_CHARS: usize = 24;

/// Longest query term the typo index can answer exactly:
/// a term within its two-edit budget of an unindexed token
/// (longer than [`TYPO_INDEX_MAX_TOKEN_CHARS`]) must be
/// longer than this, so longer terms use the scan fallback.
pub(crate) const TYPO_INDEX_MAX_TERM_CHARS: usize = TYPO_INDEX_MAX_TOKEN_CHARS - 2;

/// Every string obtainable from `chars` by deleting up to
/// `max_deletions` characters, the string itself included,
/// deduplicated and sorted. Deleting characters from a
/// Bengali token can split a conjunct or orphan a vowel
/// sign; that is fine — variants are only ever compared for
/// equality with variants generated the same way, never
/// displayed or re-tokenised.
fn deletion_variants(chars: &[char], max_deletions: usize) -> Vec<String> {
    let mut variants: HashSet<String> = HashSet::new();
    variants.insert(chars.iter().collect());
    if max_deletions >= 1 {
        for skip in 0..chars.len() {
            variants.insert(
                chars
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| *index != skip)
                    .map(|(_, c)| c)
                    .collect(),
            );
        }
    }
    if max_deletions >= 2 {
        for first in 0..chars.len() {
            for second in (first + 1)..chars.len() {
                variants.insert(
                    chars
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| *index != first && *index != second)
                        .map(|(_, c)| c)
                        .collect(),
                );
            }
        }
    }
    let mut variants: Vec<String> = variants.into_iter().collect();
    variants.sort();
    variants
}

/// Deletion variants the store indexes for one body token,
/// or empty when the token can never typo-match: shorter
/// than 4 characters (the shortest typo term is 5, one edit
/// away) or longer than [`TYPO_INDEX_MAX_TOKEN_CHARS`].
/// Tokens of 4–6 characters only ever meet a one-edit term,
/// so they carry one-deletion variants; longer tokens can
/// meet a two-edit term and carry two-deletion variants.
pub(crate) fn typo_index_variants(token: &str) -> Vec<String> {
    let chars: Vec<char> = token.chars().collect();
    match chars.len() {
        4..=6 => deletion_variants(&chars, 1),
        7..=TYPO_INDEX_MAX_TOKEN_CHARS => deletion_variants(&chars, 2),
        _ => Vec::new(),
    }
}

/// Deletion variants a query term looks up in the typo
/// index: up to its edit budget. The deletion-variant
/// theorem (`SymSpell`): two strings within `k` edits share
/// a string obtainable by deleting at most `k` characters
/// from each — delete the edited positions from both sides.
/// So the union of these variants' posting lists nominates
/// every message holding a typo-matching token, and ranking
/// verifies each candidate with the real edit distance.
pub(crate) fn typo_query_variants(term: &str) -> Vec<String> {
    let chars: Vec<char> = term.chars().collect();
    deletion_variants(&chars, typo_max_edits(chars.len()))
}

/// Bounded Levenshtein check: is `token` within `max` edits
/// of the query term `term_chars`? Character-based, banded
/// (only DP cells within `max` of the diagonal can stay
/// within budget), with the length check before any
/// allocation — the old version collected both strings into
/// `Vec<char>` for every token of every message before
/// rejecting on length.
fn within_edit_distance(term_chars: &[char], token: &str, max: usize) -> bool {
    let token_len = token.chars().count();
    if term_chars.len().abs_diff(token_len) > max {
        return false;
    }
    let token_chars: Vec<char> = token.chars().collect();
    let inf = max + 1;
    let mut previous: Vec<usize> = (0..=token_len).map(|j| j.min(inf)).collect();
    let mut current = vec![inf; token_len + 1];
    for (i, term_char) in term_chars.iter().enumerate() {
        let i = i + 1;
        current[0] = i.min(inf);
        let lo = i.saturating_sub(max).max(1);
        let hi = (i + max).min(token_len);
        if lo > 1 {
            current[lo - 1] = inf;
        }
        let mut row_min = current[0];
        for j in lo..=hi {
            let substitute = previous[j - 1] + usize::from(*term_char != token_chars[j - 1]);
            current[j] = substitute
                .min(previous[j] + 1)
                .min(current[j - 1] + 1)
                .min(inf);
            row_min = row_min.min(current[j]);
        }
        if hi < token_len {
            current[hi + 1] = inf;
        }
        if row_min > max {
            return false;
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[token_len] <= max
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

/// How one query term matches each distinct token in the
/// candidate vocabulary, computed once per query.
///
/// The old scoring ran `best_match` per message per term:
/// prefix/substring scans over every token, and — for every
/// message with no cleaner match — a Levenshtein DP against
/// every token, duplicates included, so a word repeated in
/// a thousand messages paid the DP a thousand times.
/// Matching is a pure function of (term, token), so it is
/// computed once per distinct token and scoring a message
/// is a hash lookup per distinct token it holds. Results
/// are identical: a field's best kind is the maximum over
/// its tokens either way, and a token whose only match is
/// fuzzy still yields to any cleaner token in the field.
struct TermMatcher<'a> {
    kind_by_token: HashMap<&'a str, MatchKind>,
}

impl<'a> TermMatcher<'a> {
    fn new(term: &str, vocabulary: impl Iterator<Item = &'a str>) -> Self {
        let term_chars: Vec<char> = term.chars().collect();
        let max_edits = typo_max_edits(term_chars.len());
        let mut kind_by_token = HashMap::new();
        for token in vocabulary {
            let kind = if token == term {
                Some(MatchKind::Exact)
            } else if term_chars.len() >= 3 && token.starts_with(term) {
                Some(MatchKind::Prefix)
            } else if term_chars.len() >= 3 && token.contains(term) {
                Some(MatchKind::Substring)
            } else if max_edits > 0 && within_edit_distance(&term_chars, token, max_edits) {
                Some(MatchKind::Fuzzy)
            } else {
                None
            };
            if let Some(kind) = kind {
                kind_by_token.insert(token, kind);
            }
        }
        Self { kind_by_token }
    }

    /// Best match kind over a field's distinct tokens.
    fn best_in<'t>(&self, tokens: impl Iterator<Item = &'t str>) -> Option<MatchKind> {
        tokens
            .filter_map(|token| self.kind_by_token.get(token).copied())
            .max()
    }
}

/// Rarity weight from document frequency: a term in one
/// document is a strong signal; a term in most documents is
/// nearly stopword noise.
pub(crate) fn rarity_weight(document_frequency: usize, document_count: usize) -> i64 {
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
/// document-frequency pass and scoring. Distinct-token sets
/// borrow the token strings: exclusions, rarity and term
/// matching are set lookups, not per-message token scans.
struct TokenizedCandidate<'a> {
    candidate: &'a Candidate<'a>,
    title_tokens: Vec<String>,
    body_tokens: Vec<String>,
}

impl TokenizedCandidate<'_> {
    fn title_set(&self) -> HashSet<&str> {
        self.title_tokens.iter().map(String::as_str).collect()
    }

    fn body_set(&self) -> HashSet<&str> {
        self.body_tokens.iter().map(String::as_str).collect()
    }
}

/// Per-query scoring inputs computed once, not per message:
/// phrase needles, one [`TermMatcher`] per term over the
/// distinct vocabulary, and rarity weights.
struct QueryScoring<'a> {
    phrase_needles: Vec<String>,
    matchers: Vec<TermMatcher<'a>>,
    rarity: HashMap<String, i64>,
}

fn score_candidate(
    parsed: &ParsedQuery,
    scoring: &QueryScoring<'_>,
    tokenized: &TokenizedCandidate<'_>,
    now_millis: u64,
) -> Option<(ScoreBreakdown, Vec<String>)> {
    let candidate = tokenized.candidate;
    // Distinct-token sets are only needed for exclusions
    // and term matching; a phrase-only query skips them.
    let need_sets = !parsed.terms.is_empty() || !parsed.excluded_terms.is_empty();
    let title_set = if need_sets {
        tokenized.title_set()
    } else {
        HashSet::new()
    };
    let body_set = if need_sets {
        tokenized.body_set()
    } else {
        HashSet::new()
    };

    // Exclusions are exact-token and absolute.
    if parsed
        .excluded_terms
        .iter()
        .any(|term| title_set.contains(term.as_str()) || body_set.contains(term.as_str()))
    {
        return None;
    }

    let mut breakdown = ScoreBreakdown::default();
    let mut matched_terms = Vec::new();
    let units = parsed.terms.len() + parsed.phrases.len();
    let mut matched_units = 0_usize;

    if !parsed.phrases.is_empty() {
        // Normalised fields are only built for phrase queries;
        // the old code joined every message's tokens on every
        // search, phrase or not.
        // Token-adjacency, not substring: `ab cdef` must
        // not phrase-match `"b cde"`, and indexed candidate
        // nomination (exact longest-token posting) assumes
        // every phrase token appears whole.
        let phrase_in = |tokens: &[String], phrase: &[String]| {
            !phrase.is_empty() && tokens.windows(phrase.len()).any(|window| window == phrase)
        };
        for (phrase, needle) in parsed.phrases.iter().zip(&scoring.phrase_needles) {
            let points = if phrase_in(&tokenized.title_tokens, phrase) {
                800
            } else if phrase_in(&tokenized.body_tokens, phrase) {
                500
            } else {
                0
            };
            if points > 0 {
                breakdown.phrase += points + 100 * i64::try_from(phrase.len()).unwrap_or(0);
                matched_units += 1;
                matched_terms.push(needle.clone());
            }
        }
    }

    for (term, matcher) in parsed.terms.iter().zip(&scoring.matchers) {
        let weight = scoring.rarity.get(term).copied().unwrap_or(1);
        let title_match = matcher.best_in(title_set.iter().copied());
        let body_match = matcher.best_in(body_set.iter().copied());
        let best_points = [
            title_match.map(|kind| kind.points() * 3),
            body_match.map(MatchKind::points),
        ]
        .into_iter()
        .flatten()
        .max();
        if let Some(points) = best_points {
            // Frequency bonus counts exact body occurrences of
            // this term only — no per-message count map over
            // every token.
            let count = tokenized
                .body_tokens
                .iter()
                .filter(|token| *token == term)
                .take(5)
                .count();
            let frequency_bonus = i64::try_from(count.saturating_sub(1).min(4)).unwrap_or(0) * 10;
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

/// Rank `candidates` for `parsed`. `rarity_override` carries
/// rarity weights computed over a larger universe than
/// `candidates` (the store's indexed path ranks only
/// nominated candidates but must score rarity over every
/// message passing the filters, exactly as the scan does);
/// `None` computes rarity over `candidates` themselves.
fn rank_candidates(
    parsed: &ParsedQuery,
    candidates: &[Candidate<'_>],
    limit: usize,
    now_millis: u64,
    rarity_override: Option<HashMap<String, i64>>,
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
    // Distinct vocabulary across all candidates: term
    // matching (including the typo DP) runs once per distinct
    // token, however many messages repeat it.
    let vocabulary: HashSet<&str> = if parsed.terms.is_empty() {
        HashSet::new()
    } else {
        tokenized
            .iter()
            .flat_map(|entry| entry.title_tokens.iter().chain(entry.body_tokens.iter()))
            .map(String::as_str)
            .collect()
    };
    let matchers: Vec<TermMatcher<'_>> = parsed
        .terms
        .iter()
        .map(|term| TermMatcher::new(term, vocabulary.iter().copied()))
        .collect();
    // Document frequency per query term (exact token, either
    // field) for rarity weighting, unless the caller already
    // computed it over the full filtered universe.
    let rarity = rarity_override.unwrap_or_else(|| {
        let mut rarity = HashMap::new();
        for term in &parsed.terms {
            let frequency = tokenized
                .iter()
                .filter(|entry| {
                    entry.title_tokens.iter().any(|token| token == term)
                        || entry.body_tokens.iter().any(|token| token == term)
                })
                .count();
            rarity.insert(term.clone(), rarity_weight(frequency, candidates.len()));
        }
        rarity
    });
    let scoring = QueryScoring {
        phrase_needles: parsed
            .phrases
            .iter()
            .map(|phrase| phrase.join(" "))
            .collect(),
        matchers,
        rarity,
    };

    let mut ranked: Vec<Ranked> = tokenized
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| {
            score_candidate(parsed, &scoring, entry, now_millis).map(
                |(breakdown, matched_terms)| Ranked {
                    index,
                    score: breakdown.total(),
                    breakdown,
                    matched_terms,
                    sent_millis: entry.candidate.sent_millis,
                    id: entry.candidate.id.to_string(),
                },
            )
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
    // Lowercase + Bengali canonical folding, matching the
    // indexed/query form: a precomposed য় in the body must
    // highlight for a decomposed query term (and vice versa).
    // Folding can expand one char into two, so each folded
    // char maps back to its original char index.
    let mut lower: Vec<char> = Vec::with_capacity(chars.len());
    let mut folded_origin: Vec<usize> = Vec::with_capacity(chars.len());
    for (index, c) in chars.iter().enumerate() {
        for lowered in c.to_lowercase() {
            for folded in normalize_search_text(&lowered.to_string()).chars() {
                lower.push(folded);
                folded_origin.push(index);
            }
        }
    }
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
    let occurrences: Vec<(usize, usize)> = find_occurrences(&lower, &needles)
        .into_iter()
        .map(|(start, end)| (folded_origin[start], folded_origin[end - 1] + 1))
        .collect();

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
    rank_messages_parsed(&parsed, messages, options, now_millis, None)
}

/// [`rank_messages`] with the query already parsed and,
/// optionally, rarity weights computed over a larger
/// universe than `messages` (see `rank_candidates`).
fn rank_messages_parsed<'a>(
    parsed: &ParsedQuery,
    messages: &'a [MessageRecord],
    options: &SmartSearchOptions,
    now_millis: u64,
    rarity_override: Option<HashMap<String, i64>>,
) -> Vec<ScoredMessage<'a>> {
    let kept: Vec<&MessageRecord> = messages
        .iter()
        .filter(|message| message_passes(message, parsed, options))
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
    rank_candidates(
        parsed,
        &candidates,
        options.limit,
        now_millis,
        rarity_override,
    )
    .into_iter()
    .map(|ranked| {
        let message = kept[ranked.index];
        ScoredMessage {
            message,
            score: ranked.score,
            breakdown: ranked.breakdown,
            matched_terms: ranked.matched_terms,
            snippet: snippet_for(&message.body, parsed, 120),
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
    rank_candidates(&parsed, &candidates, limit, now_millis, None)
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
    /// Candidate narrowing: exact/prefix/substring matches
    /// are nominated by the word and trigram indexes, typo
    /// matches by the deletion-variant typo index, phrase
    /// matches by the word index — only nominated records
    /// are decrypted, then ranked by the same engine as the
    /// scan, with rarity weights computed from index
    /// document frequencies over the whole filtered universe
    /// so scores and order are identical to scanning. The
    /// scan remains the fallback where the indexes cannot
    /// answer exactly: sender/kind/date filters (no index
    /// carries them, and rarity is defined over the filtered
    /// universe), or a term longer than
    /// `TYPO_INDEX_MAX_TERM_CHARS` (it could typo-match a
    /// token too long to index). A conversation filter
    /// narrows either path. `now_millis` is the caller's
    /// clock for the recency bonus.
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
        if parsed.is_empty() || options.limit == 0 {
            return Ok(Vec::new());
        }
        // Option filters and parsed filters both apply; if
        // they disagree the result is empty, never silently
        // widened (the scan's `message_passes` rule, decided
        // here without decrypting anything).
        let filters_disagree = [
            (
                options.conversation_id.as_deref(),
                parsed.conversation_id.as_deref(),
            ),
            (options.sender_id.as_deref(), parsed.sender_id.as_deref()),
            (options.kind.as_deref(), parsed.kind.as_deref()),
        ]
        .into_iter()
        .any(|(option, parsed_filter)| {
            option.is_some() && parsed_filter.is_some() && option != parsed_filter
        });
        if filters_disagree {
            return Ok(Vec::new());
        }
        let conversation = options
            .conversation_id
            .as_deref()
            .or(parsed.conversation_id.as_deref());
        let indexable = options.sender_id.is_none()
            && parsed.sender_id.is_none()
            && options.kind.is_none()
            && parsed.kind.is_none()
            && options.since_millis.is_none()
            && options.until_millis.is_none()
            && parsed
                .terms
                .iter()
                .all(|term| term.chars().count() <= TYPO_INDEX_MAX_TERM_CHARS);
        if indexable
            && let Some((candidate_ids, rarity)) =
                self.smart_search_index_candidates(&parsed, conversation)?
        {
            let messages = self.get_messages_by_ids(&candidate_ids)?;
            return Ok(own_scored(rank_messages_parsed(
                &parsed,
                &messages,
                options,
                now_millis,
                Some(rarity),
            )));
        }
        let messages = match conversation {
            Some(conversation_id) => self.list_messages_for(conversation_id)?,
            None => self.list_messages()?,
        };
        Ok(own_scored(rank_messages_parsed(
            &parsed, &messages, options, now_millis, None,
        )))
    }
}

/// Detach ranked results from the records they borrow.
fn own_scored(scored: Vec<ScoredMessage<'_>>) -> Vec<OwnedScoredMessage> {
    scored
        .into_iter()
        .map(|scored| OwnedScoredMessage {
            message: scored.message.clone(),
            score: scored.score,
            breakdown: scored.breakdown,
            matched_terms: scored.matched_terms,
            snippet: scored.snippet,
        })
        .collect()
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
        // Precomposed য় (U+09DF) in the body, decomposed
        // য+় query: highlight must still land on the word.
        let body = "আমি \u{09DF}াব কাল";
        let snippet = make_snippet(body, "\u{09AF}\u{09BC}াব", 120);
        assert_eq!(snippet.highlights.len(), 1);
        let (start, end) = snippet.highlights[0];
        assert_eq!(&snippet.text[start..end], "\u{09DF}াব");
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

    #[test]
    fn banded_edit_distance_matches_naive_dp() {
        fn naive(a: &[char], b: &[char]) -> usize {
            let mut previous: Vec<usize> = (0..=b.len()).collect();
            let mut current = vec![0_usize; b.len() + 1];
            for (i, ca) in a.iter().enumerate() {
                current[0] = i + 1;
                for (j, cb) in b.iter().enumerate() {
                    current[j + 1] = (previous[j] + usize::from(ca != cb))
                        .min(previous[j + 1] + 1)
                        .min(current[j] + 1);
                }
                std::mem::swap(&mut previous, &mut current);
            }
            previous[b.len()]
        }
        // Every string over {a,b,c} up to length 5, every pair,
        // every budget the search uses.
        let mut strings: Vec<String> = vec![String::new()];
        for len in 1..=5 {
            for mut code in 0..3_usize.pow(len) {
                let mut text = String::new();
                for _ in 0..len {
                    text.push(['a', 'b', 'c'][code % 3]);
                    code /= 3;
                }
                strings.push(text);
            }
        }
        for term in &strings {
            let term_chars: Vec<char> = term.chars().collect();
            for token in &strings {
                let token_chars: Vec<char> = token.chars().collect();
                let distance = naive(&term_chars, &token_chars);
                for max in 0..=2 {
                    assert_eq!(
                        within_edit_distance(&term_chars, token, max),
                        distance <= max,
                        "term={term} token={token} max={max} distance={distance}"
                    );
                }
            }
        }
    }

    #[test]
    fn deletion_variants_always_meet_within_the_typo_budget() {
        // Deterministic pseudo-random terms, mutated by
        // exactly their typo budget of random edits: the
        // indexed token variants and the query variants must
        // always share a string, or the typo index could
        // miss a match the scan would find.
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet: Vec<char> = "abcdefghij".chars().collect();
        for _ in 0..2000 {
            let term_len = 5 + usize::try_from(next() % 18).unwrap();
            let term: String = (0..term_len)
                .map(|_| alphabet[usize::try_from(next() % 10).unwrap()])
                .collect();
            let mut token: Vec<char> = term.chars().collect();
            for _ in 0..typo_max_edits(term_len) {
                match next() % 3 {
                    0 if !token.is_empty() => {
                        let at =
                            usize::try_from(next() % u64::try_from(token.len()).unwrap()).unwrap();
                        token[at] = alphabet[usize::try_from(next() % 10).unwrap()];
                    }
                    1 if !token.is_empty() => {
                        let at =
                            usize::try_from(next() % u64::try_from(token.len()).unwrap()).unwrap();
                        token.remove(at);
                    }
                    _ => {
                        let at = usize::try_from(next() % u64::try_from(token.len() + 1).unwrap())
                            .unwrap();
                        token.insert(at, alphabet[usize::try_from(next() % 10).unwrap()]);
                    }
                }
            }
            if !(4..=TYPO_INDEX_MAX_TOKEN_CHARS).contains(&token.len()) {
                continue;
            }
            let token: String = token.into_iter().collect();
            let indexed: HashSet<String> = typo_index_variants(&token).into_iter().collect();
            assert!(
                typo_query_variants(&term)
                    .iter()
                    .any(|variant| indexed.contains(variant)),
                "term={term} token={token} share no deletion variant"
            );
        }
        // Out-of-range tokens carry no variants: too short to
        // typo-match, or too long to index (long terms fall
        // back to the scan instead).
        assert_eq!(typo_index_variants("abc"), Vec::<String>::new());
        assert_eq!(
            typo_index_variants(&"a".repeat(TYPO_INDEX_MAX_TOKEN_CHARS + 1)),
            Vec::<String>::new()
        );
        assert_ne!(typo_index_variants("abcd"), Vec::<String>::new());
    }

    #[test]
    fn indexed_store_search_matches_scan_exactly() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(
            dir.path().join("smart-indexed.redb"),
            zeroize::Zeroizing::new([11_u8; 32]),
        )
        .unwrap();
        let mut records = corpus();
        records.push(message("m5", "fresh lemon juice today", NOW - 5000));
        records.push(message("m6", "quarterly, report! final draft", NOW - 6000));
        records.push(message("m7", "আমি কাল স্কুলে যাব", NOW - 7000));
        records.push(message("m8", "ab cd reporting season", NOW - 8000));
        records.push(message(
            "m9",
            "token abcdefghijklmnopqrstuvwxyz end",
            NOW - 9000,
        ));
        let mut other_conv = message("m10", "report from elsewhere lemon", NOW - 10_000);
        other_conv.conversation_id = "conv-2".to_string();
        other_conv.sender_id = "peer-b".to_string();
        records.push(other_conv);
        // Enough filler that rarity weights differ between
        // the whole universe and any candidate subset: if
        // the indexed path scored rarity over candidates
        // only, these comparisons would catch it.
        for i in 0..40 {
            records.push(message(
                &format!("f{i}"),
                "unrelated filler words here",
                NOW - 20_000 - i,
            ));
        }
        for record in &records {
            store.put_message(record).unwrap();
        }
        let all = store.list_messages().unwrap();
        let queries = [
            "report",
            "quart",
            "eport",
            "repprt",
            // Typo with no shared trigram: lemon/lexon.
            "lexon",
            // Two-edit typo on a 9-char term.
            "quxrtxrly",
            "\"quarterly report\"",
            "report -draft",
            "স্কুলা",
            "ab",
            "report lemon",
            "zebra",
            // Term past the typo-index bound: scan fallback,
            // still typo-matches the 26-char token.
            "abcdefghijklmnopqrstuvwxzz",
        ];
        let option_sets = [
            SmartSearchOptions::default(),
            SmartSearchOptions {
                conversation_id: Some("conv-2".to_string()),
                ..SmartSearchOptions::default()
            },
            SmartSearchOptions {
                limit: 2,
                ..SmartSearchOptions::default()
            },
            // Sender/date filters take the scan fallback;
            // results must still agree.
            SmartSearchOptions {
                sender_id: Some("peer-b".to_string()),
                ..SmartSearchOptions::default()
            },
            SmartSearchOptions {
                since_millis: Some(NOW - 6500),
                ..SmartSearchOptions::default()
            },
        ];
        for query in queries {
            for options in &option_sets {
                let indexed: Vec<(String, i64, ScoreBreakdown, Vec<String>)> = store
                    .smart_search_messages(query, options, NOW)
                    .unwrap()
                    .into_iter()
                    .map(|r| (r.message.id.clone(), r.score, r.breakdown, r.matched_terms))
                    .collect();
                let scanned: Vec<(String, i64, ScoreBreakdown, Vec<String>)> =
                    rank_messages(query, &all, options, NOW)
                        .into_iter()
                        .map(|r| (r.message.id.clone(), r.score, r.breakdown, r.matched_terms))
                        .collect();
                assert_eq!(indexed, scanned, "query={query} options={options:?}");
            }
        }
        // The typo-only hits really are found, not just
        // equally empty on both paths.
        let hits = store
            .smart_search_messages("lexon", &SmartSearchOptions::default(), NOW)
            .unwrap();
        assert_eq!(
            hits.iter()
                .map(|r| r.message.id.as_str())
                .collect::<Vec<_>>(),
            vec!["m5", "m10"]
        );
    }

    #[test]
    fn danda_bengali_normalization_and_phrase_adjacency() {
        assert_eq!(search_tokens("আমি স্কুলে যাই।"), vec!["আমি", "স্কুলে", "যাই"]);
        assert_eq!(
            search_tokens("হয়েছে"),
            search_tokens("হ\u{09AF}\u{09BC}েছে")
        );
        let doc = |body: &'static str| SearchDocument {
            id: "1",
            title: "",
            body,
            sent_millis: 0,
            pinned: false,
        };
        assert_eq!(
            rank_documents("\"b cde\"", &[doc("ab cdef")], 10, 0),
            [] as [ScoredDocument<'_>; 0]
        );
        assert_eq!(
            rank_documents("\"quarterly report\"", &[doc("quarterly, report")], 10, 0).len(),
            1
        );
    }

    #[test]
    fn typo_index_tracks_edits_deletes_and_shared_vocabulary() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(
            dir.path().join("smart-typo-edit.redb"),
            zeroize::Zeroizing::new([12_u8; 32]),
        )
        .unwrap();
        let typo_hits = |query: &str| {
            store
                .smart_search_messages(query, &SmartSearchOptions::default(), NOW)
                .unwrap()
                .len()
        };
        store
            .put_message(&message("m1", "fresh lemon juice", NOW))
            .unwrap();
        assert_eq!(typo_hits("lexon"), 1);
        // Editing moves the vocabulary: lemon stops
        // typo-matching, orange starts.
        store
            .put_message(&message("m1", "fresh orange juice", NOW))
            .unwrap();
        assert_eq!(typo_hits("lexon"), 0);
        assert_eq!(typo_hits("orxnge"), 1);
        // A second message shares the word: deleting the
        // first must not drop the shared typo entries.
        store
            .put_message(&message("m2", "orange slices", NOW))
            .unwrap();
        assert!(store.delete_message("m1").unwrap());
        assert_eq!(typo_hits("orxnge"), 1);
        // Deleting the last holder removes them.
        assert!(store.delete_message("m2").unwrap());
        assert_eq!(typo_hits("orxnge"), 0);
    }
}
