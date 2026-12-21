#!/usr/bin/env python3
"""UI wiring guard (slice11): Slint <-> Rust dead ends.

Two checks over the AppWindow component in
crates/aether-app/ui/app.slint:

1. Callback <-> handler: every declared callback must be
   invoked somewhere (Slint `root.name(...)` / `name(...)`,
   or Rust `invoke_name(...)`) AND have a Rust handler
   (`on_name`). A callback nobody calls, or one with no
   handler, is a dead button waiting to ship.
2. Dead components: every component declared in ui/*.slint
   must be instantiated somewhere in ui/*.slint (entry
   windows AppWindow/MainWindow are instantiated from
   Rust/build, allowlisted below).
3. Dead properties: every declared AppWindow property must
   be read — a non-assignment use in Slint, or a Rust
   `get_name()` — not merely written via `set_name(...)`.
   Set-but-never-read properties were the slice11 sweep
   (18 of them); this keeps them from coming back.

Only real code counts on both sides: Slint comments/
strings and Rust comments/string/char literals are
blanked before scanning, so a commented-out
`on_name(...)` registration or a quoted "get_name(" does
not mask a dead callback/property.

4. Back fallback: if `resolve-back` is declared it must
   carry a Slint default connection returning every BackAction
   code. Rust registers on_resolve_back only in init, so
   before that (busy shell / unlock / bare test window) an
   unwired callback returns "" and handle-back would fall
   through to the exit dialog from any tab.

Allowlist: properties owned by another slice may be listed
in ALLOW_DEAD_PROPERTIES with the owning slice named.
Currently empty: slice13 removed the dead `accent-color`
property/plumbing, so no exemption remains.

Exit 0 clean, 1 violations, 2 tooling (missing files /
unparseable component). Fixture roots without the UI file
are skipped with exit 0 so prepush fixture tests that
build fake roots keep passing.
"""

import argparse
import re
import sys
from pathlib import Path

UI_REL = "crates/aether-app/ui/app.slint"
SRC_REL = "crates/aether-app/src"

ALLOW_DEAD_PROPERTIES = {}

# Entry windows: instantiated by Rust (AppWindow) or kept
# as the stale-file overwrite stub (MainWindow, main.slint).
ALLOW_DEAD_COMPONENTS = {"AppWindow", "MainWindow"}


def strip_comments_and_strings(text):
    """Blank // and /* */ comments and "..." strings,
    preserving length/newlines so offsets stay valid."""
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
    an on_/invoke_/get_ name that only appears in a
    comment/string is not wiring. Same scanner as
    update_capability_baseline.py; duplicated so this
    tool stays standalone."""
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


def app_window_block(clean):
    """(start, end) offsets of the AppWindow component body."""
    m = re.search(r"export\s+component\s+AppWindow\b[^{]*\{", clean)
    if not m:
        return None
    depth = 0
    for i in range(m.end() - 1, len(clean)):
        if clean[i] == "{":
            depth += 1
        elif clean[i] == "}":
            depth -= 1
            if depth == 0:
                return m.start(), i + 1
    return None


def declarations(block):
    """Property and callback names declared at AppWindow
    level (brace depth 1 inside the component)."""
    props = []
    callbacks = []
    depth = 0
    for line in block.splitlines():
        stripped = line.strip()
        if depth == 1:
            pm = re.match(
                r"(?:in-out|in|out|private)?\s*property\s*"
                r"<[^>]*>\s*([A-Za-z0-9_-]+)\s*[:;]",
                stripped)
            if pm:
                props.append(pm.group(1))
            cm = re.match(r"callback\s+([A-Za-z0-9_-]+)\s*\(", stripped)
            if cm:
                callbacks.append(cm.group(1))
        depth += line.count("{") - line.count("}")
    return props, callbacks


def rust_name(slint_name):
    return slint_name.replace("-", "_")


def check(root):
    ui_path = root / UI_REL
    if not ui_path.is_file():
        return None  # fixture root: nothing to check
    clean = strip_comments_and_strings(ui_path.read_text())
    span = app_window_block(clean)
    if span is None:
        raise ValueError(f"AppWindow component not found in {UI_REL}")
    block = clean[span[0]:span[1]]
    props, callbacks = declarations(block)

    rust = ""
    src = root / SRC_REL
    if src.is_dir():
        for path in sorted(src.rglob("*.rs")):
            # Mask per file: a literal in one file must not
            # blank code in the next.
            rust += rust_code_mask(
                path.read_text(errors="replace")) + "\n"

    violations = []

    # One-pass token scans (the tree is ~15k lines of Slint
    # and ~40k of Rust; per-name regexes over both took
    # minutes). Declaration lines are blanked first so a
    # declaration never counts as its own use.
    # Blank only the declared name, keep the initializer:
    # `property <bool> show: !in-conversation;` reads
    # in-conversation on its declaration line.
    scan = re.sub(
        r"(?m)^(\s*(?:in-out|in|out|private)?\s*property\s*"
        r"<[^>]*>\s*)[A-Za-z0-9_-]+",
        r"\1", block)
    scan = re.sub(
        r"(?m)^(\s*callback\s+)[A-Za-z0-9_-]+",
        r"\1", scan)
    invoked_slint = set(re.findall(
        r"(?<![A-Za-z0-9_-])([a-z][a-z0-9-]*)\s*\(", scan))
    rust_calls = {}
    # `on_name(` direct, or `hook!(on_name, ...)` /
    # `toggle!(on_name, ...)` macro registration.
    for prefix, name in re.findall(
            r"\b(invoke|on|get)_([a-z0-9_]+)\s*[(,]", rust):
        rust_calls.setdefault(prefix, set()).add(name)
    read_props = set()
    for m in re.finditer(
            r"(?<![A-Za-z0-9_-])([a-z][a-z0-9]*(?:-[a-z0-9]+)*)"
            r"(?![A-Za-z0-9_-])", scan):
        rest = scan[m.end():m.end() + 8].lstrip()
        # Pure writes do not count as reads. `==`, `<=`,
        # `>=`, `!=` and `<=>` (two-way) are reads.
        if rest.startswith(("+=", "-=", "*=", "/=")):
            continue
        if rest.startswith("=") and not rest.startswith("=="):
            continue
        read_props.add(m.group(1))

    for name in callbacks:
        invoked = (name in invoked_slint
                   or rust_name(name) in rust_calls.get("invoke", ()))
        handled = rust_name(name) in rust_calls.get("on", ())
        if not invoked:
            violations.append(
                f"callback {name}: declared but never invoked "
                f"(Slint or Rust invoke_{rust_name(name)})")
        if not handled:
            violations.append(
                f"callback {name}: no Rust handler "
                f"on_{rust_name(name)}")

    if "resolve-back" in callbacks:
        raw = ui_path.read_text()
        decl = re.search(
            r"(?m)^\s*resolve-back\s*\([^)]*\)\s*=>\s*\{",
            raw)
        if not decl:
            violations.append(
                "callback resolve-back: no Slint default connection "
                "(pre-wire Back would fall through to exit)")
        else:
            body = raw[decl.end():decl.end() + 2000]
            for code in ("dismiss-exit-confirm", "show-exit-confirm",
                         "close-modal", "clear-search",
                         "close-pending", "clear-selection",
                         "close-conversation", "settings-section",
                         "page-to-chats"):
                if f'"{code}"' not in body:
                    violations.append(
                        f"callback resolve-back: default connection "
                        f"missing action {code!r}")

    for name in props:
        if name in ALLOW_DEAD_PROPERTIES:
            continue
        if rust_name(name) in rust_calls.get("get", ()):
            continue
        if name not in read_props:
            violations.append(
                f"property {name}: set but never read "
                f"(render it, read it via get_{rust_name(name)}, "
                f"or delete property + setters)")

    # Dead components across ui/*.slint.
    ui_dir = root / "crates/aether-app/ui"
    slint_text = ""
    if ui_dir.is_dir():
        for path in sorted(ui_dir.glob("*.slint")):
            slint_text += strip_comments_and_strings(
                path.read_text()) + "\n"
    declaration_matches = list(re.finditer(
        r"(?m)^(?:export\s+)?component\s+([A-Za-z][A-Za-z0-9]*)\b",
        slint_text))
    declared = [m.group(1) for m in declaration_matches]
    # Blank each declared name at its declaration site so
    # `component Foo { }` does not count its own brace as
    # an instantiation (the inherits-base name stays: being
    # inherited from is a use).
    instantiation_text = list(slint_text)
    for m in declaration_matches:
        for i in range(m.start(1), m.end(1)):
            instantiation_text[i] = " "
    instantiation_text = "".join(instantiation_text)
    for name in declared:
        if name in ALLOW_DEAD_COMPONENTS:
            continue
        if not re.search(r"(?<![A-Za-z0-9_])" + name + r"\s*\{",
                         instantiation_text):
            violations.append(
                f"component {name}: declared but never "
                f"instantiated (wire it or delete it)")

    return violations


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Slint callback/handler + dead-property guard.")
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parent.parent),
        help="repo root (default: parent of tools/)")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    try:
        violations = check(root)
    except (OSError, ValueError) as exc:
        print(f"ui wiring guard error: {exc}", file=sys.stderr)
        return 2
    if violations is None:
        print("ui wiring guard: no UI file, skipped")
        return 0
    if violations:
        for violation in violations:
            print(f"UI WIRING: {violation}", file=sys.stderr)
        print(f"ui wiring guard: {len(violations)} violation(s)",
              file=sys.stderr)
        return 1
    print("ui wiring guard OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
