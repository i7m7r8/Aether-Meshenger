#!/usr/bin/env python3
"""Auto-update tools/string-baseline.txt — safely.

The baseline lists every EN/BN string key declared in
crates/aether-app/ui/strings.slint (global S), so a
parallel slice cannot silently drop a translation or a
whole label: tools/check-feature-guard.sh runs this tool
with --check and fails if a baseline key leaves
strings.slint, or a new key has no baseline row
(unprotected against later removal). Hand-maintaining
800+ keys does not scale, so this tool does the
mechanical part while refusing to bless a removal:

  SAFE (applied by --write, no questions asked)
    ADD    a key declared in strings.slint but missing
           from the baseline.

  BLOCKED (never applied silently; --write refuses the
  whole run, all-or-nothing, so a baseline is never
  partially blessed)
    - a baseline key missing from strings.slint
      (label/translation deleted, or a legitimate
      retirement);
    - a duplicate key;
    - an empty EN or BN value;
    - EN == BN (untranslated copy-paste), except the
      IDENTICAL_OK proper nouns below;
    - a BN value with no Bengali-script character, or an
      EN value containing Bengali (swapped sides);
    - placeholder counts ({, }, %) differing EN vs BN;
    - an S.<key> used in another ui/*.slint file but not
      defined in strings.slint (half-done rename). Only
      real code counts as a use: S.<key> mentions inside
      // or /* */ comments or "..." strings are ignored
      (wildcard prose like `S.route-*` / `S.dag-*` in a
      comment is not a use, and a comment naming a real
      key does not make that key used);
    - a declared key used in no other ui/*.slint file and
      not listed in string-unused-justified.txt (wire it
      into the UI, or justify it there deliberately — Rust-
      generated status text localised via tr()/localise_ui
      is the usual legitimate case); a stale justification
      (key now used, or no longer declared) also blocks,
      so the table cannot rot;
    - zero keys (tombstone shape).

  EXPLICIT OVERRIDE (legitimate retirement only)
    --allow-remove=KEY  drop that one baseline row
    Requires --reason="..." and is recorded as a dated
    comment in the baseline header, so the removal is
    explicit and reviewable in the diff. The quality
    blocks above cannot be overridden — fix the string.

strings.slint is parsed strictly, line by line: blank
lines, // comments, the `export global S {` / `}` frame,
the lang/bn properties, and one-line
`out property <string> key: bn ? "…" : "…";` rows
(escaped quotes allowed). Anything else — a multiline
value, a computed expression, an unescaped quote inside
a value — is a parse error naming the line, never a
guess; extend this tool deliberately if the declaration
shape ever changes. (The unescaped-quote case is real:
clipboard-honesty-note and bearer-clipboard-note shipped
that way on 2026-12-19 and would have failed the Slint
compile; this parser is what caught it.)

Usage:
  update_string_baseline.py            # dry-run report
  update_string_baseline.py --check    # exit 1 on drift
  update_string_baseline.py --write    # apply safe adds
  update_string_baseline.py --write \
      --allow-remove=old-label \
      --reason="screen removed, see audit doc"

Exit codes: 0 clean/written, 1 drift or blocked, 2 usage
or parse error. The baseline is rewritten atomically and
only if it did not change under us (parallel slices share
this tree). Keys render sorted, one per line.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

BASELINE_REL = "tools/string-baseline.txt"
SOURCE_REL = "crates/aether-app/ui/strings.slint"
UI_DIR_REL = "crates/aether-app/ui"
KEY_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
ROW_RE = re.compile(
    r'^\s+out property <string> ([a-z0-9-]+): bn \? '
    r'"((?:[^"\\]|\\.)*)" : "((?:[^"\\]|\\.)*)";$'
)
FRAME_LINES = {
    "export global S {",
    "}",
    'in-out property <string> lang: "en";',
    "property <bool> bn: lang == \"bn\";",
}
# Proper nouns / acronyms legitimately identical EN and BN.
IDENTICAL_OK = {"gif-label", "stun-google"}
BENGALI_RE = re.compile(r"[\u0980-\u09ff]")
USED_RE = re.compile(r"S\.([a-z][a-z0-9-]*)")
# Frame properties, not string rows.
USED_OK = {"lang", "bn"}
# Declared keys deliberately not referenced as S.<key> in
# ui/*.slint are listed, with reasons, in
# tools/string-unused-justified.txt (audited 2026-12-19:
# 30 unused found, 11 wired, 11 justified). See
# docs/audit/unused-strings.md.
JUSTIFIED_REL = "tools/string-unused-justified.txt"


def parse_strings(text):
    """Return [(key, bn, en)] in order; raise ValueError."""
    rows = []
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        if stripped in FRAME_LINES:
            continue
        match = ROW_RE.match(line)
        if match is None:
            raise ValueError(
                f"{SOURCE_REL}:{lineno}: unrecognised line "
                f"{stripped[:80]!r}; refusing to guess "
                "(unescaped quote in a value?)"
            )
        rows.append((match.group(1), match.group(2),
                     match.group(3)))
    return rows


def parse_baseline(text):
    """Return (header_lines, [keys]); raise ValueError."""
    header, keys = [], []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith("#"):
            if keys:
                raise ValueError(
                    f"baseline line {lineno}: comment/blank "
                    "after keys"
                )
            header.append(line)
            continue
        if not KEY_RE.match(line):
            raise ValueError(
                f"baseline line {lineno}: malformed {line!r}")
        if line in keys:
            raise ValueError(
                f"baseline line {lineno}: duplicate {line}")
        keys.append(line)
    return header, keys


def quality_blocks(rows):
    """EN/BN completeness problems, as blocked entries."""
    blocked = []
    seen = set()
    for key, bn, en in rows:
        if key in seen:
            blocked.append({"id": key, "why": "duplicate key "
                            "in strings.slint"})
        seen.add(key)
        if not bn.strip() or not en.strip():
            blocked.append({"id": key, "why": "empty EN or "
                            "BN value; translate it, do not "
                            "blank it"})
            continue
        if bn == en and key not in IDENTICAL_OK:
            blocked.append({"id": key, "why": "EN == BN "
                            "(untranslated copy-paste); "
                            "translate or, for a proper "
                            "noun, add to IDENTICAL_OK "
                            "deliberately"})
        elif key not in IDENTICAL_OK and not BENGALI_RE.search(bn):
            blocked.append({"id": key, "why": "BN value has "
                            "no Bengali-script character"})
        if BENGALI_RE.search(en):
            blocked.append({"id": key, "why": "EN value "
                            "contains Bengali (sides "
                            "swapped?)"})
        for mark in ("{", "}", "%"):
            if bn.count(mark) != en.count(mark):
                blocked.append({"id": key, "why":
                                f"placeholder {mark!r} count "
                                "differs EN vs BN"})
                break
    if not rows:
        blocked.append({"id": "(all)", "why": "no string "
                        "keys found; tombstone shape, "
                        "refusing to bless"})
    return blocked


def parse_justified(text):
    """Return {key: reason}; raise ValueError."""
    justified = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        key, sep, reason = line.partition("\t")
        if not sep or not KEY_RE.match(key) \
                or not reason.strip():
            raise ValueError(
                f"justified line {lineno}: expected "
                f"key<TAB>reason, got {line!r}")
        if key in justified:
            raise ValueError(
                f"justified line {lineno}: duplicate {key}")
        justified[key] = reason.strip()
    return justified


def strip_comments_and_strings(text):
    """Blank // and /* */ comments and "..." strings,
    preserving length/newlines so offsets stay valid.
    Same scanner as tools/check_ui_wiring.py; duplicated
    so this tool stays standalone."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("".join(
                "\n" if c == "\n" else " " for c in text[i:j]))
            i = j
        elif text[i] == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            j = min(n, j + 1)
            out.append("".join(
                "\n" if c == "\n" else " " for c in text[i:j]))
            i = j
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def scan_used_keys(text):
    """S.<key> keys used in real Slint code. Mentions in
    comments/strings (e.g. `S.route-*` wildcard prose)
    are not uses and must neither block as used-but-
    undefined nor mask an unused/stale-justified key."""
    return set(USED_RE.findall(
        strip_comments_and_strings(text)))


def plan(rows, baseline_keys, used_keys, allow_remove,
         check_unused=False, justified=None):
    justified = justified or {}
    """Classify. Returns (actions, blocked)."""
    actions = []
    blocked = quality_blocks(rows)
    local_keys = [key for key, _, _ in rows]
    local_set = set(local_keys)
    baseline_set = set(baseline_keys)
    if check_unused:
        for key in sorted(local_set - used_keys
                          - set(justified)):
            blocked.append({
                "id": key,
                "why": "declared but used in no ui/*.slint "
                       "file; wire it into the UI or add a "
                       "justified row in "
                       "string-unused-justified.txt",
            })
        for key in sorted(set(justified) & used_keys):
            blocked.append({
                "id": key,
                "why": "stale justified row: key "
                       "is now used in ui/*.slint; remove "
                       "the justification",
            })
        for key in sorted(set(justified) - local_set):
            blocked.append({
                "id": key,
                "why": "stale justified row: key "
                       "no longer declared; remove the "
                       "justification",
            })
    for key in sorted(used_keys - local_set - USED_OK):
        blocked.append({"id": key, "why": "S." + key +
                        " used in ui/*.slint but not "
                        "defined in strings.slint"})
    for key in sorted(local_set - baseline_set):
        actions.append({"kind": "add", "id": key})
    for key in sorted(baseline_set - local_set):
        if key in allow_remove:
            actions.append({"kind": "remove", "id": key})
        else:
            blocked.append({
                "id": key,
                "why": "baseline string no longer declared; "
                       "restore it or --allow-remove with "
                       "--reason if this was a legitimate "
                       "retirement",
            })
    for key in sorted(allow_remove - baseline_set):
        blocked.append({"id": key, "why": "override names "
                        "a key with no baseline row"})
    for key in sorted(allow_remove & local_set & baseline_set):
        blocked.append({"id": key, "why": "override names "
                        "a key still declared; removing "
                        "its row would leave it "
                        "unprotected"})
    return actions, blocked


def render(header, baseline_keys, actions, reason, today):
    keys = set(baseline_keys)
    notes = []
    for action in actions:
        if action["kind"] == "add":
            keys.add(action["id"])
        else:
            keys.discard(action["id"])
            notes.append(
                f"# baseline-update {today}: remove "
                f"{action['id']} reason: {reason}"
            )
    lines = list(header) + notes + sorted(keys)
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Safely auto-update the EN/BN string "
                    "baseline."
    )
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parent.parent),
        help="repo root (default: parent of tools/)",
    )
    parser.add_argument("--check", action="store_true",
                        help="report only; exit 1 if "
                             "drift/blocked")
    parser.add_argument("--write", action="store_true",
                        help="apply safe changes atomically")
    parser.add_argument("--allow-remove", action="append",
                        default=[], metavar="KEY",
                        help="remove one baseline row "
                             "(needs --reason)")
    parser.add_argument("--reason", default="",
                        help="why a removal is legitimate")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable report")
    args = parser.parse_args(argv)

    if args.check and args.write:
        parser.error("--check and --write are mutually "
                     "exclusive")
    if args.allow_remove and not args.reason.strip():
        parser.error("--allow-remove requires --reason")

    root = Path(args.root).resolve()
    baseline = root / BASELINE_REL
    try:
        original = baseline.read_bytes()
        header, baseline_keys = parse_baseline(
            original.decode("utf-8"))
        source = (root / SOURCE_REL).read_text(
            encoding="utf-8")
        rows = parse_strings(source)
        used_keys = set()
        ui_files_present = False
        ui_dir = root / UI_DIR_REL
        if ui_dir.is_dir():
            for path in sorted(ui_dir.glob("*.slint")):
                if path.name == "strings.slint":
                    continue
                ui_files_present = True
                used_keys |= scan_used_keys(
                    path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"string baseline error: {exc}",
              file=sys.stderr)
        return 2
    digest = hashlib.sha256(original).hexdigest()

    justified_path = root / JUSTIFIED_REL
    try:
        justified = parse_justified(
            justified_path.read_text(encoding="utf-8")) \
            if justified_path.is_file() else {}
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"string baseline error: {exc}",
              file=sys.stderr)
        return 2
    actions, blocked = plan(rows, baseline_keys, used_keys,
                            set(args.allow_remove),
                            check_unused=ui_files_present,
                            justified=justified)

    def report(written):
        if args.json:
            print(json.dumps({
                "actions": actions, "blocked": blocked,
                "baseline": len(baseline_keys),
                "local": len(rows), "written": written,
            }, indent=2, sort_keys=True))
            return
        for a in actions:
            print(f"{a['kind'].upper():6} {a['id']}")
        for b in blocked:
            print(f"BLOCKED {b['id']}: {b['why']}")
        state = "written" if written else (
            "clean" if not actions and not blocked
            else "drift"
        )
        print(f"strings: {len(rows)} local, "
              f"{len(baseline_keys)} baseline, "
              f"{len(actions)} action(s), {len(blocked)} "
              f"blocked — {state}")

    if blocked:
        report(written=False)
        if args.write:
            print("refusing to write: resolve BLOCKED "
                  "entries first (all-or-nothing)",
                  file=sys.stderr)
        return 1
    if not actions:
        report(written=False)
        return 0
    if not args.write:
        report(written=False)
        print("run with --write to apply", file=sys.stderr)
        return 1

    today = datetime.date.today().isoformat()
    text = render(header, baseline_keys, actions,
                  args.reason.strip(), today)
    # Parallel slices share this tree: never clobber a
    # baseline that changed while we were planning.
    if hashlib.sha256(baseline.read_bytes()).hexdigest() \
            != digest:
        print("baseline changed under us; re-run",
              file=sys.stderr)
        return 1
    fd, tmp = tempfile.mkstemp(dir=baseline.parent,
                               prefix=".string-baseline.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, baseline.stat().st_mode)
        os.replace(tmp, baseline)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    report(written=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
