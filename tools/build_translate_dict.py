#!/usr/bin/env python3
"""Regenerate the expanded BN<->EN dictionary tables.

Source (FOSS / open data, no AI-written meanings):
  English Wiktionary Bengali entries, extracted by Wiktextract
  and published at kaikki.org, as repacked (frequency-ranked)
  in the `anusoft/konjac-dictionaries` dataset, file
  `data/bn.jsonl`. Wiktionary text is CC BY-SA 4.0; the pack
  is CC BY-SA 4.0. Frequency ranks in the pack come from
  FrequencyWords (OpenSubtitles 2018, CC BY-SA 4.0) and are
  used only to order/select entries here.

Pinned dataset revision:
  05a73bf6c9d0ee42298f78f3bcc79b90aa1800bc
  https://huggingface.co/datasets/anusoft/konjac-dictionaries
  bn.jsonl sha256 (at that revision):
  7f39ddd3bdd1ea002013e7d6b1edd75252992b9603e5a422b930ad8d02c853f8

Selection rules (honest, mechanical, no guessing):
  * single-token Bengali headwords only; proper names,
    suffixes, prefixes, proverbs and phrases are skipped;
  * the first short, clean English gloss wins, choosing the
    entry by part-of-speech priority (pronoun, determiner,
    conjunction, postposition, particle, adverb, verb and
    adjective before noun, so the everyday chat sense wins
    over a rare noun sense: কি = "what", not "key"; বড় =
    "big", not "banyan tree"). Form-of / grammar-description
    glosses such as "genitive of ..." or "alternative
    spelling of ..." are rejected, parentheticals dropped, at
    most three comma synonyms kept;
  * headwords are taken in frequency-rank order until exactly
    2,000 unique Bengali headwords are collected;
  * the English->Bengali extra table is a conservative
    inversion: only Bengali words whose *only* clean gloss in
    the whole source is a single English word are inverted
    (this avoids polysemy traps such as তারা = "they" being
    inverted from its "star" sense), and English headwords
    already in the curated chat table are not repeated.

Usage:
  curl -L -o /tmp/bn.jsonl \
    https://huggingface.co/datasets/anusoft/konjac-dictionaries/resolve/05a73bf6c9d0ee42298f78f3bcc79b90aa1800bc/data/bn.jsonl
  python3 tools/build_translate_dict.py /tmp/bn.jsonl
"""

import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "crates/aether-app/src/translate_dict_bn.rs"
TRANSLATE_APP = ROOT / "crates/aether-app/src/translate_app.rs"
TARGET_BN_WORDS = 2000

BAD_GLOSS = re.compile(
    r"alternative (form|spelling)|inflection|genitive|objective|"
    r"oblique|nominative|accusative|dative|locative|vocative|"
    r"plural of|past tense|comparative|superlative|form of|"
    r"spelling of|romanization|initialism|abbreviation|suffix|"
    r"prefix|classifier|particle|pronoun|postposition|"
    r"conjunction|interjection|used to|denotes|indicates",
    re.IGNORECASE,
)
SKIP_POS = {"name", "suffix", "prefix", "proverb", "phrase"}
# Everyday chat senses first; rare noun senses last.
POS_PRIORITY = {
    "pron": 0,
    "det": 1,
    "conj": 2,
    "postp": 3,
    "particle": 4,
    "adv": 5,
    "verb": 6,
    "adj": 7,
    "intj": 8,
    "num": 9,
    "noun": 10,
    "classifier": 11,
    "prep": 12,
}
BN_WORD = re.compile(r"^[\u0980-\u09ff\u200c\u200d-]+$")
EN_WORD = re.compile(r"^[a-z][a-z-]{2,20}$")


def clean_gloss(gloss: str) -> str | None:
    gloss = gloss.split(";")[0].strip()
    if BAD_GLOSS.search(gloss):
        return None
    gloss = re.sub(r"\([^)]*\)", "", gloss).strip(" .")
    gloss = re.sub(r"\s+", " ", gloss)
    if not gloss or len(gloss) > 42 or len(gloss.split()) > 5:
        return None
    if re.search(r'[\u0980-\u09ff0-9/:=\\"]', gloss):
        return None
    parts = [part.strip() for part in gloss.split(",") if part.strip()][:3]
    if any(part.endswith("-") for part in parts):
        return None
    gloss = ", ".join(parts)
    gloss = re.sub(r"^(a|an|the) ", "", gloss, flags=re.IGNORECASE)
    return gloss or None


def curated_english_headwords() -> set[str]:
    text = TRANSLATE_APP.read_text(encoding="utf-8")
    match = re.search(r"const WORDS:.*?=\s*&\[(.*?)\n\];", text, re.DOTALL)
    if not match:
        raise SystemExit("could not find curated WORDS table")
    return set(re.findall(r'^\s*\("([^"]+)",', match.group(1), re.MULTILINE))


def rust_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    source = Path(sys.argv[1])
    raw = source.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line]

    # Every clean gloss per headword, for the conservative
    # English inversion rule.
    all_glosses: dict[str, set[str]] = defaultdict(set)
    # word -> (pos priority, source order, rank, gloss)
    best: dict[str, tuple[int, int, int, str]] = {}
    for index, row in enumerate(rows):
        word = row["word"].strip()
        if row["pos"] in SKIP_POS or not BN_WORD.match(word):
            continue
        for gloss in row["glosses"]:
            cleaned = clean_gloss(gloss)
            if cleaned:
                all_glosses[word].add(cleaned.lower())
        for gloss in row["glosses"]:
            cleaned = clean_gloss(gloss)
            if cleaned:
                candidate = (
                    POS_PRIORITY.get(row["pos"], 13),
                    index,
                    row.get("rank") or 10**9,
                    cleaned,
                )
                if word not in best or candidate[:2] < best[word][:2]:
                    best[word] = candidate
                break

    ranked = sorted(best.items(), key=lambda item: (item[1][2], item[0]))
    selected = [(word, value[3]) for word, value in ranked[:TARGET_BN_WORDS]]
    if len(selected) != TARGET_BN_WORDS:
        raise SystemExit(f"only {len(selected)} acceptable headwords")

    curated = curated_english_headwords()
    english_extra: dict[str, str] = {}
    for word, gloss in selected:
        english = gloss.lower()
        if (
            len(all_glosses[word]) == 1
            and EN_WORD.match(english)
            and english not in curated
            and english not in english_extra
        ):
            english_extra[english] = word

    bn_table = sorted(selected)
    en_table = sorted(english_extra.items())

    lines = [
        "// Expanded BN<->EN dictionary tables (generated, do not",
        "// hand-edit; regenerate with",
        "// `tools/build_translate_dict.py`).",
        "//",
        "// Data: English Wiktionary Bengali entries by Wiktionary",
        "// contributors, extracted by Wiktextract / kaikki.org and",
        "// repacked with frequency ranks in the",
        "// `anusoft/konjac-dictionaries` dataset (`data/bn.jsonl`,",
        "// revision 05a73bf6c9d0ee42298f78f3bcc79b90aa1800bc,",
        f"// sha256 {digest}).",
        "// Licensed CC BY-SA 4.0",
        "// (https://creativecommons.org/licenses/by-sa/4.0/).",
        "// Changes made: single-token headwords selected in",
        "// frequency order, first short clean gloss kept (entry",
        "// chosen by part-of-speech priority so everyday chat",
        "// senses win over rare noun senses),",
        "// form-of/grammar glosses rejected, tables sorted for",
        "// binary search. No AI-written meanings are included.",
        "",
        f"/// {len(bn_table)} Bengali headwords -> short English gloss,",
        "/// sorted by headword for binary search.",
        "pub(crate) const BN_WORDS: &[(&str, &str)] = &[",
    ]
    lines += [f"    ({rust_str(word)}, {rust_str(gloss)})," for word, gloss in bn_table]
    lines += [
        "];",
        "",
        f"/// {len(en_table)} English headwords -> Bengali, conservatively",
        "/// inverted from `BN_WORDS` (only Bengali words with a",
        "/// single clean gloss in the source; curated chat-table",
        "/// headwords are not repeated). Sorted for binary search.",
        "pub(crate) const EN_WORDS_EXTRA: &[(&str, &str)] = &[",
    ]
    lines += [f"    ({rust_str(word)}, {rust_str(bn)})," for word, bn in en_table]
    lines.append("];")
    lines.append("")
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {OUT}: {len(bn_table)} BN words, {len(en_table)} EN extra")
    print(f"source sha256 {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
