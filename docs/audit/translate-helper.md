# On-device dictionary helper (BN <-> EN)

Innovation slice, 2026-12-19; expanded to 2,000 Bengali
headwords the same day. Long-press a message ->
**Dictionary helper / শব্দার্থ সহায়ক** opens a bottom sheet
with a word-by-word gloss. Signal has no translation;
Telegram's sends the message to a cloud translator. Aether
is serverless, so nothing leaves the device.

## What it is

- Bundled tables compiled into the app
  (`crates/aether-app/src/translate_app.rs`): 306 curated
  English chat headwords with Bengali meanings (reverse
  lookup scans the same table), 200 English<->Bengali
  phrases, 295 romanised-Bangla ("Banglish") words and 171
  Banglish phrases — the way many Bangladeshi users
  actually type.
- Expanded table (`crates/aether-app/src/translate_dict_bn.rs`,
  generated, do not hand-edit): **2,000 Bengali headwords**
  with short English glosses, plus **493 English headwords**
  conservatively inverted from it. The curated chat table
  wins over the expanded table in both directions. Both
  expanded tables are sorted and binary-searched.
- Direction is detected from script; Latin text is decided
  by which table (English vs Banglish) matches more words.
- Phrases match embedded in a message, not only as the
  whole message: greedy longest-match scan over the token
  stream ("hi friend, how are you today" glosses the
  phrase as one row; "thank you very much" beats its
  "thank you" prefix). Bengali pronoun variants
  (`তুমি কোথায়/আপনি কোথায়`) are separate candidates;
  single-token Bengali variants are excluded so a lone
  `আছেন` never becomes "how are you". Phrase-covered
  words count toward coverage; the summary says "phrase
  matched", not "whole phrase".
- Token trimming keeps the whole Bengali block: combining
  marks (া ি য় ং) are not `is_alphabetic`, and trimming
  on that alone mutilated কোথায় to কোথায (found by the
  expansion harness, fixed).
- Stem-lite retries: English `-ing`/`-ed`/`-s`/`'s`,
  Bengali suffixes (`গুলোকে`, `টা`, `কে`, `তে`, `এর`, ...),
  longest first. Stemmed matches are marked `~` approximate.
- Copy-gloss button puts the gloss on the clipboard
  (sensitive-marked on Android via the existing path).
- Compose suggestion chips (2026-12-19): while typing in
  the chat composer, a horizontally scrolling chip row
  above the composer offers, from the same on-device
  tables, phrase completions (`tha` -> `thank you`,
  `kemon ac` -> `kemon acho`, `how are ` -> `how are
  you`), exact-word translation (`thanks` -> `ধন্যবাদ`;
  variants such as `you` -> `তুমি` / `আপনি` are separate
  chips, never slash text inserted), whole-phrase
  translation, and dictionary prefix completions in
  English, Bengali and Banglish, each chip glossed.
  Latin ranking follows the draft's own English-vs-
  Banglish table hits. Tapping a chip replaces only the
  matched draft suffix and adds a space; a stale chip
  (draft changed since render) refuses to overwrite
  newer typing. Unknown text and finished sentences
  (trailing punctuation) show no chips — nothing is
  guessed. Chips clear on send; the row is 44px targets
  with EN/BN accessible labels. Chips follow the cursor,
  not just the draft end (2026-12-19, same day): the
  composer reports cursor/anchor byte offsets on every
  edit and cursor move, suggestions key off the word at
  the cursor, and a chip replaces only its matched span,
  preserving text after it and re-placing the cursor
  after the inserted text (separator space added only
  when the following text does not already start with
  whitespace or closing punctuation). A cursor strictly
  inside a word expands to the whole word; a cursor at a
  word boundary keys off the preceding text so phrase
  continuation works before the next word; a non-empty
  selection shows no chips, so a tap can never replace a
  selection by surprise. Display shows the
  best-ranked 18 matches per keystroke (rendering bound,
  not a dictionary cap: all tables are searched and one
  more letter re-ranks the full set).

## Expanded dictionary source (FOSS, honest)

- Data: English Wiktionary Bengali entries by Wiktionary
  contributors, extracted by Wiktextract and published at
  kaikki.org, as repacked with frequency ranks in the
  `anusoft/konjac-dictionaries` dataset (`data/bn.jsonl`,
  revision `05a73bf6c9d0ee42298f78f3bcc79b90aa1800bc`,
  sha256
  `7f39ddd3bdd1ea002013e7d6b1edd75252992b9603e5a422b930ad8d02c853f8`).
  Frequency ranks in the pack come from FrequencyWords
  (OpenSubtitles 2018) and are used only to select/order.
- Licence: **CC BY-SA 4.0**
  (https://creativecommons.org/licenses/by-sa/4.0/), the
  licence of the Wiktionary text. Attribution is in the
  generated file header and in the sheet note (EN+BN).
  No AI-written meanings are included; packs that mix
  AI-written senses were deliberately not used.
- Regenerate with `tools/build_translate_dict.py` (the
  script header documents the exact source URL and rules):
  single-token headwords only (proper names, suffixes,
  prefixes, proverbs, phrases skipped), first short clean
  gloss kept with the entry chosen by part-of-speech
  priority (pronoun/determiner/conjunction/postposition/
  particle/adverb/verb/adjective before noun, so the
  everyday chat sense wins: কি = "what" not "key",
  বড় = "big" not "banyan tree"), form-of/grammar glosses
  ("genitive of ...", "alternative spelling of ...")
  rejected, parentheticals dropped, at most three comma
  synonyms, headwords taken in frequency order until
  exactly 2,000.
- English->Bengali inversion is conservative: only Bengali
  words whose *only* clean gloss in the whole source is a
  single English word are inverted (493 entries), and curated headwords are
  never repeated. This avoids polysemy traps such as
  তারা = "they" being inverted from its "star" sense
  (`star` maps to তারকা instead).
- Romanised-Bangla was not expanded from the source
  romanization: it is scholarly transliteration
  (`śomalōcona`), not the Banglish spelling people type,
  and folding it would create false English/Banglish
  detection hits.

## Honest limits (also stated in the sheet)

- This is a **dictionary gloss, not machine translation**:
  grammar, word order and context are not handled; the
  gloss keeps the original word order.
- Unknown words are shown as "not in dictionary", never
  guessed. The summary reports real coverage
  (`known/total` words) and whether a phrase matched.
- Banglish spelling varies; unlisted variants stay unknown.
- Numbers, emoji and links are skipped, so coverage is
  about words only.
- The expanded table keeps one short gloss per headword:
  other senses are not shown, and Wiktionary is
  volunteer-written and uneven, so an occasional gloss is
  a secondary sense or simply wrong. The curated chat
  table overrides it for common words.
- English->Bengali coverage (306 curated + 493 inverted)
  is thinner than Bengali->English (2,000 headwords);
  that asymmetry is real, not hidden.

## Verification

- Generator run against the pinned source file: exactly
  2,000 BN headwords + 493 EN extra, both tables sorted
  with no duplicate headwords (asserted in unit tests),
  spot-checked glosses (কি = what, বড় = big,
  সমালোচনা = review/criticism, হাতিয়ার = weapon,
  key = চাবি, star = তারকা). Re-running the generator is
  byte-identical (idempotent), and a standalone rustc
  harness including the generated table passes count,
  sortedness and binary-search probe assertions. That
  harness also caught that the generated header must use
  plain `//` comments, not `//!`, because the file is
  `include!`d mid-module.
- Pure gloss logic: standalone rustc harness, all assertions
  pass (phrase match, Bengali suffix stemming, Banglish
  detection, English stemming, unknown/wordless honesty,
  no duplicate headwords in either table).
- Phrase expansion (2026-12-19, same day): 49 -> 200
  EN<->BN phrases, 45 -> 171 Banglish phrases, 205 -> 295
  Banglish words (chat logistics, time/plans, travel,
  food/health/feelings, money/work/study, family, weather,
  emergency; polite আপনি variants added to older
  তুমি-only entries). Standalone rustc harness over the
  real tables passes: embedded EN/BN/Banglish phrase rows,
  longest-match, lone-আছেন honesty, new-phrase round-trip
  both directions, plus every earlier assertion. Unit
  tests added for embedded matching and phrase-table
  duplicate keys; integrated cargo test still owed to the
  coordinator (parallel build locks).
- `rustfmt --edition 2024` clean; Slint brace balance 0 in
  `app.slint`/`strings.slint`; no missing `S.*` keys.
- Integrated compile/test NOT locally proven:
  `cargo check -p aether-app --lib` sat 240s on
  package-cache/build-directory locks (parallel agents),
  zero compiler output. Integrator: integrated
  fmt/clippy `-D warnings`/workspace test + Slint
  generation (`on_open_translate_helper`,
  `on_copy_translation`, `set_translate_rows/original/
  summary/for/visible`, `TranslateRowItem` fields, new
  `translate` icon) before push.
- Compose chips: standalone rustc harness over the real
  tables passes (EN partial/phrase, exact translation,
  variant chips, Banglish partial-tail phrase, after-
  space continuation, Bengali prefix, unknown/finished
  honesty, suffix-only apply, stale-chip refusal). The
  harness caught a real bug: a partial tail covering
  every phrase token (`kemon ac`) produced no phrase
  chip; fixed and re-verified. Unit tests added
  (`compose_chips_complete_translate_and_phrase`,
  `compose_chip_apply_replaces_only_the_matched_suffix`).
  Integrator: Slint generation (`TranslateChipItem`,
  `set_translate_chips`, `on_compose_draft_changed`,
  `on_apply_translate_chip`, `get/set_message_input`)
  in integrated fmt/clippy/test. Mid-text cursor slice
  (same day): standalone rustc harness over the real
  tables passes all 13 tests including the new
  `compose_chips_follow_a_mid_text_cursor` (partial word
  mid-text, cursor inside a word expanding to the whole
  word, phrase completion before/after the space,
  Bengali partial mid-text, closing-punctuation
  separator, start-of-draft and finished-punctuation
  honesty, out-of-range cursor clamp); `rustfmt
  --edition 2024` clean; Slint brace/paren balance 0.
  Integrated compile/test still NOT locally proven
  (`cargo check -p aether-app --lib` sat 200s on
  package-cache/build-directory locks, parallel agents).
  Integrator: Slint generation for the new callback
  signatures (`compose-draft-changed(string, int, int)`,
  `apply-translate-chip(...) -> int`), `TranslateChipItem
  .replace-end`, and the TextInput cursor API used
  (`cursor-position-byte-offset` /
  `anchor-position-byte-offset` out properties,
  `set-selection-offsets`, `focus()`, verified against
  the vendored i-slint-compiler 1.19.1 builtin element
  definitions) in integrated fmt/clippy/test.
- Device proof owed: long-press an English, a Bengali and
  a Banglish message; check gloss rows, coverage line,
  copy, and the sheet at 360px in EN and BN. Type `tha`,
  `kemon ac`, `আমি ভাল` in the composer; check chip row,
  tap-to-replace, send clears chips, 360px EN/BN. Move
  the cursor into the middle of a typed sentence (inside
  a word, after a partial word, after a space before the
  next word), check chips follow, tap one and check the
  following text is untouched and the cursor lands after
  the inserted text; select text and check chips hide.
