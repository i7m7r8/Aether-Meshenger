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
  lookup scans the same table), 49 whole-message
  English<->Bengali phrases, 205 romanised-Bangla
  ("Banglish") words and 45 Banglish phrases — the way many
  Bangladeshi users actually type.
- Expanded table (`crates/aether-app/src/translate_dict_bn.rs`,
  generated, do not hand-edit): **2,000 Bengali headwords**
  with short English glosses, plus **493 English headwords**
  conservatively inverted from it. The curated chat table
  wins over the expanded table in both directions. Both
  expanded tables are sorted and binary-searched.
- Direction is detected from script; Latin text is decided
  by which table (English vs Banglish) matches more words.
- Stem-lite retries: English `-ing`/`-ed`/`-s`/`'s`,
  Bengali suffixes (`গুলোকে`, `টা`, `কে`, `তে`, `এর`, ...),
  longest first. Stemmed matches are marked `~` approximate.
- Copy-gloss button puts the gloss on the clipboard
  (sensitive-marked on Android via the existing path).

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
  (`known/total` words) and whether a whole phrase matched.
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
  key = চাবি, star = তারকা).
- Pure gloss logic: standalone rustc harness, all assertions
  pass (phrase match, Bengali suffix stemming, Banglish
  detection, English stemming, unknown/wordless honesty,
  no duplicate headwords in either table).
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
- Device proof owed: long-press an English, a Bengali and
  a Banglish message; check gloss rows, coverage line,
  copy, and the sheet at 360px in EN and BN.
