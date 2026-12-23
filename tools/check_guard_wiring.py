#!/usr/bin/env python3
"""Lexer/masking checks behind the shell feature guards.

The shell guards used to grep raw source for wiring, so a
commented-out or quoted copy of the wiring passed exactly
like the real thing (proven fixtures, 2026-12-21):

  - check-feature-guard.sh orphan check: `// mod foo;`,
    `/* mod bar; */`, `"mod baz;"`, a raw string, and a
    commented `include!("qux.rs")` all counted as declared
    modules (5/5 masked, 0 real declarations).
  - check-dht-mailbox-guard.sh: every one of its 22 wiring
    greps (module declarations, poll/publish/deposit/queue
    call sites, capability ids) passed with the wiring only
    in comments/strings (guard exit 0, 0 real wiring).
  - check-feature-guard.sh workflow needles: all 5 needles
    passed from YAML comments / a step name alone; a
    trailing YAML comment (`needs: android-apk # never
    clippy`) false-failed the re-gate check, while a real
    block-list `needs:\\n  - clippy` re-gate was missed.

This helper is the python delegation for those checks, the
same pattern as the capability fix
(tools/update_capability_baseline.py): blank Rust comments
and string/char literals (offsets preserved), then parse
the remaining code tokens; strip YAML comments (quote- and
block-scalar-aware), then check the workflow structure
(job keys, the guard run step inside the feature-guard
job, the artifact name inside android-apk, release's
`needs`, and any quality-job re-gate in scalar/flow/block
needs form). Capability ids are read with the capability
tool's strict LOCAL_CAPABILITIES parser, not by searching
for a quoted id anywhere in the file.

Modes (shell guards delegate; --root defaults to the
parent of tools/):
  declared-modules  print sorted module names declared by
                    `mod name;` / `include!("name.rs")` in
                    real code under crates/**/*.rs
  dht-wiring        print one WIRING MISSING line per
                    absent DHT wiring item (22 checks)
  workflow          print one FEATURE GUARD line per
                    missing workflow needle / re-gate

Exit 0 clean, 1 wiring missing, 2 tooling error (missing
crates tree / workflow file / sibling capability tool).
A missing or unparseable Rust source counts its wiring
items as missing (fail closed, like the old grep did),
never as present. The tombstone/prototype marker greps in
the shell guards stay raw on purpose: they are
present-only (a marker anywhere, even in a comment,
fails; its absence never does) — that policy is unchanged.
"""

import argparse
import re
import sys
from pathlib import Path

# ------------------------------------------------------------------
# Rust masking. Same semantics as rust_code_mask in
# update_capability_baseline.py / check_ui_wiring.py (blank
# // and nested /* */ comments and string/char/raw-string
# literals, preserving length and newlines so offsets stay
# valid), but chunk-scanned with a regex so masking the
# whole crates/ tree (13 MB of Rust) stays fast. The test
# suite pins byte-equality with the capability scanner on
# the tricky shapes (nested comments, raw strings, char
# vs lifetime, escapes, comment/string lookalikes).
# ------------------------------------------------------------------

_TOKEN_RE = re.compile(
    r"//[^\n]*"
    r"|/\*"
    r'|(?<![A-Za-z0-9_])(?:br|cr|r)(#*)"'
    r'|(?<![A-Za-z0-9_])[bc]"'
    r'|"'
    r"|'(?:\\.|[^'\\\n])'"
)


def _blank(span):
    return "".join("\n" if c == "\n" else " " for c in span)


def rust_code_mask(text):
    out = []
    i = 0
    n = len(text)
    while i < n:
        m = _TOKEN_RE.search(text, i)
        if m is None:
            out.append(text[i:])
            break
        out.append(text[i:m.start()])
        tok = m.group(0)
        if tok.startswith("//"):
            out.append(" " * len(tok))
            i = m.end()
        elif tok == "/*":
            depth = 1
            j = m.end()
            while j < n and depth:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            out.append(_blank(text[m.start():j]))
            i = j
        elif tok.endswith('"') and (
                tok.startswith(("r", "br", "cr"))):
            hashes = m.group(1) or ""
            closer = '"' + hashes
            j = text.find(closer, m.end())
            j = n if j < 0 else j + len(closer)
            out.append(_blank(text[m.start():j]))
            i = j
        elif tok.endswith('"'):
            j = m.end()
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            j = min(n, j + 1)
            out.append(_blank(text[m.start():j]))
            i = j
        else:  # char literal
            out.append(" " * len(tok))
            i = m.end()
    return "".join(out)


def _skip_ws_comments(text, i):
    """Skip whitespace and comments (never strings)."""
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


_IDENT_RE = re.compile(r"(?:r#)?([A-Za-z_][A-Za-z0-9_]*)")
_MODULE_RE = re.compile(r"^[a-z_][a-z0-9_]*$")


def _parse_ident(text, i):
    """(name, end) for an identifier at i, else (None, i)."""
    m = _IDENT_RE.match(text, i)
    if m is None:
        return None, i
    return m.group(1), m.end()


def _parse_string(text, i):
    """(content, end) for a plain/raw string literal at i.

    Byte/C strings are not valid where this is used
    (include! path), so they do not parse here.
    """
    m = re.match(r'(r)(#*)"', text[i:])
    if m:
        closer = '"' + m.group(2)
        j = text.find(closer, i + m.end())
        if j < 0:
            return None, i
        return text[i + m.end():j], j + len(closer)
    if i < len(text) and text[i] == '"':
        j = i + 1
        while j < len(text) and text[j] != '"':
            j += 2 if text[j] == "\\" else 1
        if j >= len(text):
            return None, i
        return text[i + 1:j], j + 1
    return None, i


def _mod_decl_at(text, i):
    """Module name if a `mod name;` declaration starts at i
    in the original text (comments between tokens are
    whitespace; a string between tokens is not)."""
    name, j = _parse_ident(text, i)
    if name != "mod":
        return None
    j = _skip_ws_comments(text, j)
    name, j = _parse_ident(text, j)
    if name is None or not _MODULE_RE.match(name):
        return None
    j = _skip_ws_comments(text, j)
    if j < len(text) and text[j] == ";":
        return name
    return None


def _include_at(text, i):
    """Module stem if `include!(".../name.rs")` starts at i."""
    if not text.startswith("include!", i):
        return None
    j = _skip_ws_comments(text, i + len("include!"))
    if j >= len(text) or text[j] != "(":
        return None
    j = _skip_ws_comments(text, j + 1)
    content, j = _parse_string(text, j)
    if content is None:
        return None
    j = _skip_ws_comments(text, j)
    if j >= len(text) or text[j] != ")":
        return None
    base = content.rsplit("/", 1)[-1]
    if base.endswith(".rs") and _MODULE_RE.match(base[:-3]):
        return base[:-3]
    return None


def declared_modules_in(text):
    """Names declared by real `mod name;` / include! code.

    Candidates are located in the masked text (so a match
    inside a comment/string is never even a candidate),
    then re-parsed token by token in the original text at
    the same offset (masking preserves offsets; parsing
    the original stops a blanked string between tokens
    from joining them into a fake declaration).
    """
    mask = rust_code_mask(text)
    names = set()
    for m in re.finditer(r"(?<![A-Za-z0-9_])mod(?![A-Za-z0-9_])",
                         mask):
        name = _mod_decl_at(text, m.start())
        if name:
            names.add(name)
    for m in re.finditer(r"(?<![A-Za-z0-9_])include!", mask):
        name = _include_at(text, m.start())
        if name:
            names.add(name)
    return names


def declared_modules(root):
    crates = root / "crates"
    if not crates.is_dir():
        raise ValueError(f"crates tree not found under {root}")
    names = set()
    for path in sorted(crates.rglob("*.rs")):
        names |= declared_modules_in(
            path.read_text(encoding="utf-8"))
    return names


# ------------------------------------------------------------------
# DHT mailbox wiring (check-dht-mailbox-guard.sh delegation).
# ------------------------------------------------------------------

_MESSAGING_MODS = [
    "dht_mailbox", "dht_storage_check", "dht_seed_keeper",
    "story_dht_mailbox", "sos_mailbox", "media_mailbox",
    "group_media_mailbox",
]
_APP_MODS = [
    "dht_mailbox_app", "story_dht_app",
    "dht_storage_health_app", "group_media_app",
]
# (display, file, kind, value); kind: pub-mod / mod / path /
# ident / capability. Display strings match the old grep
# patterns so failure output is unchanged.
_DHT_CHECKS = (
    [(f"pub mod {m};", "crates/aether-messaging/src/lib.rs",
      "pub-mod", m) for m in _MESSAGING_MODS]
    + [(f"mod {m};", "crates/aether-app/src/lib.rs",
        "mod", m) for m in _APP_MODS]
    + [
        ("dht_mailbox_app::poll",
         "crates/aether-app/src/lib.rs", "path",
         ("dht_mailbox_app", "poll")),
        ("story_dht_app::poll",
         "crates/aether-app/src/lib.rs", "path",
         ("story_dht_app", "poll")),
        ("dht_mailbox_app::publish_queued",
         "crates/aether-app/src/lib.rs", "path",
         ("dht_mailbox_app", "publish_queued")),
        ("deposit_sos", "crates/aether-app/src/sos_app.rs",
         "ident", "deposit_sos"),
        ("queue_story",
         "crates/aether-app/src/stories_app.rs",
         "ident", "queue_story"),
        ("ensure_seeded",
         "crates/aether-app/src/dht_mailbox_app.rs",
         "ident", "ensure_seeded"),
    ]
    + [(f'"{c}"', "crates/aether-messaging/src/capabilities.rs",
        "capability", c)
       for c in ("dht_mailbox", "media_dht_mailbox",
                 "story_dht_mailbox", "sos_dht_mailbox",
                 "group_media_dht_mailbox")]
)


def _has_mod_decl(text, mask, module, public):
    """Real `pub mod module;` / `mod module;` in code."""
    if public:
        starts = [m.start() for m in re.finditer(
            r"(?<![A-Za-z0-9_])pub(?![A-Za-z0-9_])", mask)]
        for i in starts:
            j = _skip_ws_comments(text, i + 3)
            if _mod_decl_at(text, j) == module:
                return True
        return False
    return module in declared_modules_in(text)


def _has_path(text, mask, first, second):
    """Real `first::second` token sequence in code."""
    for m in re.finditer(
            r"(?<![A-Za-z0-9_])" + re.escape(first)
            + r"(?![A-Za-z0-9_])", mask):
        j = _skip_ws_comments(text, m.end())
        if not text.startswith("::", j):
            continue
        j = _skip_ws_comments(text, j + 2)
        name, _ = _parse_ident(text, j)
        if name == second:
            return True
    return False


def _capability_ids(text):
    """Advertised ids via the capability tool's strict
    parser (single source of truth). Import failure is a
    tooling error; a missing/malformed array means no id
    is advertised, so every capability check misses."""
    tools = str(Path(__file__).resolve().parent)
    if tools not in sys.path:
        sys.path.insert(0, tools)
    try:
        from update_capability_baseline import (
            parse_local_capabilities)
    except ImportError as exc:
        raise ValueError(
            "update_capability_baseline.py sibling tool "
            f"unavailable: {exc}") from exc
    if text is None:
        return set()
    try:
        return set(parse_local_capabilities(text))
    except ValueError as exc:
        print(f"capability array unparseable: {exc}",
              file=sys.stderr)
        return set()


def dht_missing(root):
    """[(display, file)] for each absent wiring item."""
    cache = {}

    def load(rel):
        if rel not in cache:
            try:
                text = (root / rel).read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                text = None
            cache[rel] = (
                text, rust_code_mask(text) if text else "")
        return cache[rel]

    missing = []
    caps = None
    for display, rel, kind, value in _DHT_CHECKS:
        text, mask = load(rel)
        if kind == "capability":
            if caps is None:
                caps = _capability_ids(text)
            present = value in caps
        elif text is None:
            present = False
        elif kind == "pub-mod":
            present = _has_mod_decl(text, mask, value, True)
        elif kind == "mod":
            present = _has_mod_decl(text, mask, value, False)
        elif kind == "path":
            present = _has_path(text, mask, *value)
        else:  # ident: whole token in real code only, so
            # deposit_sos_one does not mask deposit_sos.
            present = re.search(
                r"(?<![A-Za-z0-9_])" + re.escape(value)
                + r"(?![A-Za-z0-9_])", mask) is not None
        if not present:
            missing.append((display, rel))
    return missing


# ------------------------------------------------------------------
# Workflow structure (check-feature-guard.sh section 8).
# ------------------------------------------------------------------

_QUALITY_JOBS = ("clippy", "test", "android-check")
_BLOCK_SCALAR_RE = re.compile(
    r"^(\s*)(?:-\s*)?([A-Za-z0-9_-]+):\s*[|>][+-]?[0-9]*\s*$")
_KEY_RE = re.compile(
    r"^(\s*)(?:-\s*)?\"?([A-Za-z0-9_-]+)\"?:\s*(.*?)\s*$")


def _strip_yaml_comment(line):
    """Drop a YAML comment from one line. `#` starts a
    comment only at line start or after whitespace, and
    never inside a quoted scalar; a quote only opens a
    quoted scalar where a value can start (after `:`,
    `-`, `[`, `{`, `,`), so an apostrophe inside a plain
    scalar (don't) does not swallow the comment."""
    i = 0
    n = len(line)
    while i < n:
        c = line[i]
        if c == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
        if c in "\"'":
            prev = line[:i].rstrip()
            if not prev or prev[-1] in ":[{,-":
                i += 1
                while i < n:
                    if c == '"' and line[i] == "\\":
                        i += 2
                        continue
                    if line[i] == c:
                        if c == "'" and i + 1 < n \
                                and line[i + 1] == "'":
                            i += 2
                            continue
                        i += 1
                        break
                    i += 1
                continue
        i += 1
    return line.rstrip()


def _yaml_structure(text):
    """(structural, run_commands).

    structural: [(lineno, indent, comment-stripped line)]
    for every non-blank line outside block scalars.
    run_commands: [(lineno, command)] for trimmed lines
    inside a `run: |`/`run: >` block scalar — shell code,
    where an exact guard invocation is real wiring but an
    echoed needle is not. Other block-scalar content
    (echo text, scripts) is not workflow structure and
    never counts as a needle.
    """
    structural = []
    run_commands = []
    block_indent = None
    block_is_run = False
    for lineno, raw in enumerate(text.splitlines(), 1):
        if block_indent is not None:
            if not raw.strip():
                continue  # blank lines belong to the block
            indent = len(raw) - len(raw.lstrip(" "))
            if indent > block_indent:
                if block_is_run:
                    run_commands.append((lineno, raw.strip()))
                continue
            block_indent = None
            block_is_run = False
        stripped = _strip_yaml_comment(raw)
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        structural.append((lineno, indent, stripped))
        m = _BLOCK_SCALAR_RE.match(stripped)
        if m:
            # The key's indent (a `- run: |` key sits two
            # columns past the dash).
            key_indent = len(m.group(1)) + (
                2 if stripped.lstrip().startswith("- ") else 0)
            block_indent = key_indent
            block_is_run = m.group(2) == "run"
    return structural, run_commands


def _unquote(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] \
            and value[0] in "\"'":
        return value[1:-1]
    return value


def workflow_missing(text):
    """(missing_needles, regated) for the CI workflow.

    Needles in the old grep order. Each must appear as
    structure, in its own job: the feature-guard and
    android-apk job keys, the guard invocation as a run
    step inside feature-guard, the artifact name inside
    android-apk, and `needs: android-apk` on release.
    regated: any job needs a quality job (scalar, flow
    list, or block list), whatever job it is.
    """
    structural, run_commands = _yaml_structure(text)

    # Locate the jobs: section and its job keys.
    jobs = []  # [name, start_idx, end_idx, needs]
    in_jobs = False
    job_indent = None
    for idx, (_lineno, indent, line) in enumerate(structural):
        if indent == 0:
            m = _KEY_RE.match(line)
            in_jobs = bool(m and m.group(2) == "jobs"
                           and not m.group(3))
            job_indent = None
            continue
        if not in_jobs:
            continue
        if job_indent is None:
            job_indent = indent
        if indent == job_indent:
            m = _KEY_RE.match(line)
            if m and not m.group(3):
                if jobs:
                    jobs[-1][2] = idx
                jobs.append([m.group(2), idx, len(structural),
                             []])
    by_name = {job[0]: job for job in jobs}

    # needs per job (scalar / flow / block list forms).
    regated = False
    for name, start, end, needs in jobs:
        prop_indent = None
        i = start + 1
        while i < end:
            _lineno, indent, line = structural[i]
            if prop_indent is None:
                prop_indent = indent
            if indent == prop_indent:
                m = _KEY_RE.match(line)
                if m and m.group(2) == "needs":
                    value = m.group(3)
                    if value.startswith("[") \
                            and value.endswith("]"):
                        items = value[1:-1].split(",")
                        needs += [_unquote(x) for x in items
                                  if x.strip()]
                    elif value:
                        needs.append(_unquote(value))
                    else:
                        j = i + 1
                        while j < end:
                            _l2, ind2, line2 = structural[j]
                            item = re.match(
                                r"^\s*-\s*(.+?)\s*$", line2)
                            if ind2 <= prop_indent \
                                    or not item:
                                break
                            needs.append(
                                _unquote(item.group(1)))
                            j += 1
                        i = j - 1
            i += 1
        if any(n in _QUALITY_JOBS for n in needs):
            regated = True

    def job_lines(name):
        job = by_name.get(name)
        if job is None:
            return [], None, None
        span = structural[job[1]:job[2]]
        first = span[0][0] if span else None
        # Line range: from the job key to the next job key
        # (or EOF), for attributing run-block commands.
        end_line = None
        if job[2] < len(structural):
            end_line = structural[job[2]][0]
        return span, first, end_line

    guard_lines, guard_first, guard_end = job_lines(
        "feature-guard")
    run_ok = any(
        re.match(r"^\s*(?:-\s*)?run:\s*[\"']?sh\s+"
                 r"tools/check-feature-guard\.sh[\"']?\s*$", line)
        for _l, _i, line in guard_lines)
    if not run_ok and guard_first is not None:
        run_ok = any(
            command == "sh tools/check-feature-guard.sh"
            and lineno >= guard_first
            and (guard_end is None or lineno < guard_end)
            for lineno, command in run_commands)

    apk_lines, _f, _e = job_lines("android-apk")
    artifact_ok = any(
        indent >= 6 and re.match(
            r"^\s*name:\s*[\"']?AetherMesh-rust-(?:arm64|\$\{\{\s*matrix\.abi\s*\}\})-apk[\"']?\s*$",
            line)
        for _l, indent, line in apk_lines)

    release = by_name.get("release")
    needs_ok = bool(release and "android-apk" in release[3])

    checks = [
        ("feature-guard:", "feature-guard" in by_name),
        ("check-feature-guard.sh", run_ok),
        ("android-apk:", "android-apk" in by_name),
        ("AetherMesh-rust-arm64-apk", artifact_ok),
        ("needs: android-apk", needs_ok),
    ]
    return [needle for needle, ok in checks if not ok], regated


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Masking checks behind the shell guards.")
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parent.parent),
        help="repo root (default: parent of tools/)")
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("declared-modules")
    sub.add_parser("dht-wiring")
    wf = sub.add_parser("workflow")
    wf.add_argument(
        "--file", default=".github/workflows/rust-ci.yml",
        help="workflow path relative to root")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()

    try:
        if args.mode == "declared-modules":
            for name in sorted(declared_modules(root)):
                print(name)
            return 0
        if args.mode == "dht-wiring":
            missing = dht_missing(root)
            for display, rel in missing:
                print(f"WIRING MISSING: '{display}' not in {rel}")
            return 1 if missing else 0
        # workflow
        text = (root / args.file).read_text(encoding="utf-8")
        missing, regated = workflow_missing(text)
        for needle in missing:
            print("FEATURE GUARD: workflow guard wiring "
                  f"missing: {needle}")
        if regated:
            print("FEATURE GUARD: workflow re-gates APK on "
                  "quality jobs (needs clippy/test/"
                  "android-check)")
        return 1 if missing or regated else 0
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"guard wiring error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
