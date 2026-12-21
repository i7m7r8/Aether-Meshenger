#!/usr/bin/env python3
"""Auto-update tools/capability-baseline.txt — safely.

The baseline lists every capability id this build has ever
advertised in LOCAL_CAPABILITIES (capabilities.rs), so a
parallel slice cannot silently de-advertise a feature:
tools/check-feature-guard.sh fails if a baseline id leaves
the array, and also if the array gains an id with no
baseline row (unprotected against later removal). Keeping
the baseline current by hand does not scale — new ids land
unbaselined (answered_elsewhere_sync and whiteboard_z_order
both did, 2026-12-19). This tool does the mechanical part
while refusing to bless a removal:

  SAFE (applied by --write, no questions asked)
    ADD    an id present in LOCAL_CAPABILITIES but missing
           from the baseline.

  BLOCKED (never applied silently; --write refuses the
  whole run, all-or-nothing, so a baseline is never
  partially blessed)
    - a baseline id missing from LOCAL_CAPABILITIES
      (feature de-advertised, or a legitimate retirement);
    - a duplicate or malformed id in LOCAL_CAPABILITIES;
    - an empty LOCAL_CAPABILITIES array (tombstone shape).

  EXPLICIT OVERRIDE (legitimate retirement only)
    --allow-remove=ID   drop that one baseline row
    Requires --reason="..." and is recorded as a dated
    comment in the baseline header, so the removal is
    explicit and reviewable in the diff — the same review
    point the hand-maintained list always required, now
    with the bookkeeping done for you. Duplicate/malformed/
    empty arrays cannot be overridden.

The array is parsed strictly: only string literals,
commas and comments may appear between `&[` and `];`.
Anything else (const references, concat!, …) is a parse
error rather than a guess — extend this tool deliberately
if the declaration shape ever changes. Only real code
counts: a commented-out copy of the whole array, a quoted
id inside a // or /* */ comment, or a `];` inside a
comment must neither mask a removal nor truncate the
advertised set.

Usage:
  update_capability_baseline.py            # dry-run report
  update_capability_baseline.py --check    # exit 1 on drift
  update_capability_baseline.py --write    # apply safe adds
  update_capability_baseline.py --write \
      --allow-remove=old_feature \
      --reason="superseded by new_feature"

Exit codes: 0 clean/written, 1 drift or blocked, 2 usage
or parse error. The baseline is rewritten atomically and
only if it did not change under us (parallel slices share
this tree). Ids render sorted, one per line.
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

BASELINE_REL = "tools/capability-baseline.txt"
SOURCE_REL = "crates/aether-messaging/src/capabilities.rs"
# Mirrors valid_capability_id in capabilities.rs.
ID_RE = re.compile(r"^[a-z0-9_]+$")
ARRAY_RE = re.compile(
    r"pub\s+const\s+LOCAL_CAPABILITIES\s*:\s*&\[&str\]\s*=\s*&\["
)
# Raw string opener: r"..." / r#"..."# / br#"..."#.
RAW_STRING_RE = re.compile(r'(?:br|r)(#*)"')
# Char literal ('a', '"', '\n'); a bare lifetime ('a,) has
# no closing quote and must not be blanked as a literal.
CHAR_RE = re.compile(r"'(?:\\.|[^'\\\n])'")


def _blank(span):
    return "".join("\n" if c == "\n" else " " for c in span)


def rust_code_mask(text):
    """Blank Rust comments and string/char literals,
    preserving length/newlines so offsets stay valid.
    Block comments nest, as in Rust. What remains is code:
    a header or id that only appears in a comment/string
    is not there. Same scanner as check_ui_wiring.py;
    duplicated so this tool stays standalone."""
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
            depth = 1
            j = i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            out.append(_blank(text[i:j]))
            i = j
        elif (m := RAW_STRING_RE.match(text, i)) and (
                i == 0 or not (text[i - 1].isalnum()
                               or text[i - 1] == "_")):
            closer = '"' + m.group(1)
            j = text.find(closer, m.end())
            j = n if j < 0 else j + len(closer)
            out.append(_blank(text[i:j]))
            i = j
        elif text[i] == '"' or (
                text[i] in "bc" and text.startswith('"', i + 1)
                and (i == 0 or not (text[i - 1].isalnum()
                                    or text[i - 1] == "_"))):
            j = i + 2 if text[i] != '"' else i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            j = min(n, j + 1)
            out.append(_blank(text[i:j]))
            i = j
        elif text[i] == "'" and (m := CHAR_RE.match(text, i)):
            out.append(" " * (m.end() - i))
            i = m.end()
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _skip_ws_and_comments(text, i):
    n = len(text)
    while i < n:
        if text[i].isspace():
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            depth = 1
            i += 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth += 1
                    i += 2
                elif text.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
        else:
            break
    return i


def parse_local_capabilities(text):
    """Return ids in declaration order; raise ValueError."""
    # Locate the header in code only (comments/strings
    # blanked, offsets preserved), then tokenise the body
    # strictly: string literals, commas, comments, `];`.
    match = ARRAY_RE.search(rust_code_mask(text))
    if match is None:
        raise ValueError(
            f"LOCAL_CAPABILITIES array not found in {SOURCE_REL}"
        )
    ids = []
    i = match.end()
    while True:
        i = _skip_ws_and_comments(text, i)
        if text.startswith("];", i):
            return ids
        if i < len(text) and text[i] == ",":
            i += 1
            continue
        if i < len(text) and text[i] == '"':
            j = i + 1
            while j < len(text) and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            if j >= len(text):
                raise ValueError(
                    "LOCAL_CAPABILITIES has an unterminated "
                    "string literal; refusing to guess"
                )
            ids.append(text[i + 1:j])
            i = j + 1
            continue
        raise ValueError(
            "LOCAL_CAPABILITIES contains non-literal content "
            f"{text[i:i + 60]!r}; refusing to guess"
        )


def parse_baseline(text):
    """Return (header_lines, [ids]); raise ValueError."""
    header, ids = [], []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith("#"):
            if ids:
                raise ValueError(
                    f"baseline line {lineno}: comment/blank after ids"
                )
            header.append(line)
            continue
        if not ID_RE.match(line):
            raise ValueError(f"baseline line {lineno}: malformed {line!r}")
        if line in ids:
            raise ValueError(f"baseline line {lineno}: duplicate {line}")
        ids.append(line)
    return header, ids


def plan(local_ids, baseline_ids, allow_remove):
    """Classify. Returns (actions, blocked).

    actions: list of dicts {kind, id}
    blocked: list of dicts {id, why}
    """
    actions, blocked = [], []
    seen = set()
    for cap in local_ids:
        if not ID_RE.match(cap):
            blocked.append({
                "id": cap,
                "why": "malformed capability id in "
                       "LOCAL_CAPABILITIES; fix the id, "
                       "not the baseline",
            })
        elif cap in seen:
            blocked.append({
                "id": cap,
                "why": "duplicate id in LOCAL_CAPABILITIES",
            })
        seen.add(cap)
    if not local_ids:
        blocked.append({
            "id": "(all)",
            "why": "LOCAL_CAPABILITIES is empty; tombstone "
                   "shape, refusing to bless",
        })
    local_set = set(local_ids)
    baseline_set = set(baseline_ids)
    for cap in sorted(local_set - baseline_set):
        if ID_RE.match(cap):
            actions.append({"kind": "add", "id": cap})
    for cap in sorted(baseline_set - local_set):
        if cap in allow_remove:
            actions.append({"kind": "remove", "id": cap})
        else:
            blocked.append({
                "id": cap,
                "why": "baseline capability no longer "
                       "advertised; restore it or "
                       "--allow-remove with --reason if "
                       "this was a legitimate retirement",
            })
    for cap in sorted(allow_remove - baseline_set):
        blocked.append({
            "id": cap,
            "why": "override names an id with no baseline row",
        })
    for cap in sorted(allow_remove & local_set & baseline_set):
        blocked.append({
            "id": cap,
            "why": "override names an id still advertised; "
                   "removing its row would leave it "
                   "unprotected",
        })
    return actions, blocked


def render(header, baseline_ids, actions, reason, today):
    ids = set(baseline_ids)
    notes = []
    for action in actions:
        if action["kind"] == "add":
            ids.add(action["id"])
        else:
            ids.discard(action["id"])
            notes.append(
                f"# baseline-update {today}: remove "
                f"{action['id']} reason: {reason}"
            )
    lines = list(header) + notes + sorted(ids)
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Safely auto-update the capability baseline."
    )
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parent.parent),
        help="repo root (default: parent of tools/)",
    )
    parser.add_argument("--check", action="store_true",
                        help="report only; exit 1 if drift/blocked")
    parser.add_argument("--write", action="store_true",
                        help="apply safe changes atomically")
    parser.add_argument("--allow-remove", action="append", default=[],
                        metavar="ID",
                        help="remove one baseline row (needs --reason)")
    parser.add_argument("--reason", default="",
                        help="why a removal is legitimate")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable report")
    args = parser.parse_args(argv)

    if args.check and args.write:
        parser.error("--check and --write are mutually exclusive")
    if args.allow_remove and not args.reason.strip():
        parser.error("--allow-remove requires --reason")

    root = Path(args.root).resolve()
    baseline = root / BASELINE_REL
    try:
        original = baseline.read_bytes()
        header, baseline_ids = parse_baseline(original.decode("utf-8"))
        source = (root / SOURCE_REL).read_text(encoding="utf-8")
        local_ids = parse_local_capabilities(source)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"capability baseline error: {exc}", file=sys.stderr)
        return 2
    digest = hashlib.sha256(original).hexdigest()

    actions, blocked = plan(
        local_ids, baseline_ids, set(args.allow_remove)
    )

    def report(written):
        if args.json:
            print(json.dumps({
                "actions": actions, "blocked": blocked,
                "baseline": len(baseline_ids),
                "local": len(local_ids), "written": written,
            }, indent=2, sort_keys=True))
            return
        for a in actions:
            print(f"{a['kind'].upper():6} {a['id']}")
        for b in blocked:
            print(f"BLOCKED {b['id']}: {b['why']}")
        state = "written" if written else (
            "clean" if not actions and not blocked else "drift"
        )
        print(f"capabilities: {len(local_ids)} local, "
              f"{len(baseline_ids)} baseline, {len(actions)} "
              f"action(s), {len(blocked)} blocked — {state}")

    if blocked:
        report(written=False)
        if args.write:
            print("refusing to write: resolve BLOCKED entries "
                  "first (all-or-nothing)", file=sys.stderr)
        return 1
    if not actions:
        report(written=False)
        return 0
    if not args.write:
        report(written=False)
        print("run with --write to apply", file=sys.stderr)
        return 1

    today = datetime.date.today().isoformat()
    text = render(header, baseline_ids, actions,
                  args.reason.strip(), today)
    # Parallel slices share this tree: never clobber a
    # baseline that changed while we were planning.
    if hashlib.sha256(baseline.read_bytes()).hexdigest() != digest:
        print("baseline changed under us; re-run", file=sys.stderr)
        return 1
    fd, tmp = tempfile.mkstemp(dir=baseline.parent,
                               prefix=".capability-baseline.")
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
