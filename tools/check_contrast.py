#!/usr/bin/env python3
"""WCAG 2.x contrast guard for the Slint theme tokens.

Parses crates/aether-app/ui/theme.slint (light + dark values and
the avatar palette) and asserts every text pair clears AA 4.5
and every essential non-text pair clears 3.0, on every surface
the token is actually painted on (window/surface/raised/btn and
the soft fills) -- not just on white/black. Also pins the two
app.slint invariants this audit fixed: accent *text* must route
through Theme.cobalt-text (plain cobalt fails on raised/btn),
and every selection-background must pair a selection-foreground.

Only real code counts: comments and string literals are
blanked before parsing, so a commented-out token, a
comment quoting the correct `col-accent-text:` line, or a
comment naming selection-foreground-color cannot mask a
removal; every selection background needs its own
foreground (no comment allowance).

Exit 0 = pass, 1 = contrast failure, 2 = parse/tooling error.
Run by tools/check-feature-guard.sh (check 10); standalone too.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
THEME = ROOT / "crates/aether-app/ui/theme.slint"
APP = ROOT / "crates/aether-app/ui/app.slint"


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


def luminance(hex_color):
    h = hex_color.lstrip("#")
    channels = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
           for c in channels]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast(a, b):
    la, lb = luminance(a), luminance(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def parse_theme(text):
    """Return ({token: (light, dark)}, [avatar hex...])."""
    text = strip_comments_and_strings(text)
    tokens = {}
    for name, dark, light in re.findall(
            r"out property <color> ([\w-]+):\s*dark \? (#[0-9A-Fa-f]{6}) : (#[0-9A-Fa-f]{6});",
            text):
        tokens[name] = (light.upper(), dark.upper())
    for name, value in re.findall(
            r"out property <color> ([\w-]+):\s*(#[0-9A-Fa-f]{6});", text):
        tokens.setdefault(name, (value.upper(), value.upper()))
    palette_block = re.search(r"avatar-colors: \[(.*?)\];", text, re.S)
    palette = [c.upper() for c in
               re.findall(r"#[0-9A-Fa-f]{6}", palette_block.group(1))] \
        if palette_block else []
    return tokens, palette


# (foreground token, [background tokens], minimum ratio)
TEXT_PAIRS = [
    ("text", ["window", "surface", "raised", "btn",
              "cobalt-soft", "teal-soft", "amber-bg"], 4.5),
    ("text2", ["window", "surface", "raised", "btn",
               "cobalt-soft", "teal-soft", "amber-bg"], 4.5),
    ("muted", ["window", "surface", "raised", "btn",
               "cobalt-soft", "amber-bg"], 4.5),
    ("cobalt-text", ["window", "surface", "raised", "btn",
                     "cobalt-soft"], 4.5),
    ("danger", ["window", "surface", "raised", "btn"], 4.5),
    ("amber", ["window", "surface", "raised", "btn", "amber-bg"], 4.5),
    ("on-cobalt", ["cobalt", "cobalt-deep"], 4.5),
    ("on-dark", ["call-bg"], 4.5),
    ("on-dark-2", ["call-bg"], 4.5),
    ("selection-fg", ["selection-bg"], 4.5),
    ("text", ["incoming-bubble"], 4.5),
    ("on-teal", ["teal-deep"], 4.5),
]
# White text/icon on these fills (danger buttons, SOS banner).
WHITE_ON = [("cobalt", 4.5), ("danger-bg", 4.5), ("teal-deep", 4.5)]
# Essential non-text: presence/node dots on soft fills.
NON_TEXT_PAIRS = [("teal-deep", ["window", "cobalt-soft", "teal-soft"], 3.0),
                  ("focus", ["window", "surface", "raised", "btn"], 3.0)]


def balance_errors(name, text):
    """Brace/paren/bracket balance (slice15): an unbalanced
    edit must be a tooling error, never a silent pass."""
    blanked = strip_comments_and_strings(text)
    pairs = {"{": "}", "(": ")", "[": "]"}
    stack, line = [], 1
    for ch in blanked:
        if ch == "\n":
            line += 1
        elif ch in pairs:
            stack.append((ch, line))
        elif ch in pairs.values():
            if not stack or pairs[stack[-1][0]] != ch:
                return [f"{name}:{line} unmatched {ch!r}"]
            stack.pop()
    return [f"{name}:{opened} unclosed {ch!r}" for ch, opened in stack]


def check(theme_text, app_text):
    errors = balance_errors("theme.slint", theme_text) + \
        balance_errors("app.slint", app_text)
    if errors:
        return errors, True
    # Duplicate token definitions: the later value would win in
    # Slint while the parser keeps the first -- a false pass.
    blanked_theme = strip_comments_and_strings(theme_text)
    names = re.findall(r"out property <color> ([\w-]+):", blanked_theme)
    dupes = sorted({n for n in names if names.count(n) > 1})
    if dupes:
        return [f"theme tokens defined more than once: {', '.join(dupes)}"], True
    tokens, palette = parse_theme(theme_text)
    failures = []
    needed = {t for t, _, _ in TEXT_PAIRS + NON_TEXT_PAIRS}
    needed |= {b for _, bs, _ in TEXT_PAIRS + NON_TEXT_PAIRS for b in bs}
    needed |= {t for t, _ in WHITE_ON}
    missing = sorted(needed - tokens.keys())
    if missing:
        return [f"theme tokens missing/unparseable: {', '.join(missing)}"], True
    if len(palette) != 8:
        return [f"avatar palette: expected 8 colours, parsed {len(palette)}"], True

    def pair(fg_name, fg, bg_name, bg, minimum, mode):
        ratio = contrast(fg, bg)
        if ratio < minimum:
            failures.append(
                f"{mode}: {fg_name} {fg} on {bg_name} {bg} = "
                f"{ratio:.2f} (< {minimum})")

    for fg_name, bg_names, minimum in TEXT_PAIRS + NON_TEXT_PAIRS:
        for bg_name in bg_names:
            for mode, idx in (("light", 0), ("dark", 1)):
                # teal-deep is a light-mode dot colour; dark mode
                # paints plain teal (checked in the audit doc).
                if fg_name == "teal-deep" and mode == "dark":
                    continue
                pair(fg_name, tokens[fg_name][idx],
                     bg_name, tokens[bg_name][idx], minimum, mode)
    for token, minimum in WHITE_ON:
        # Both modes separately: a dark-only pale value must
        # not hide behind the light one.
        for mode, idx in (("light", 0), ("dark", 1)):
            pair("white", "#FFFFFF", token, tokens[token][idx], minimum, mode)
    # Dark mode paints plain teal dots (teal-deep is light-only):
    # check the colour actually painted, not a skip.
    if "teal" in tokens:
        for bg_name in ("window", "cobalt-soft", "teal-soft"):
            pair("teal", tokens["teal"][1], bg_name,
                 tokens[bg_name][1], 3.0, "dark")
    for colour in palette:
        pair("white", "#FFFFFF", "avatar", colour, 4.5, "both")

    # app.slint invariants (code only, not comments/strings).
    # Anchored property declarations, exactly one each: a
    # renamed x-col-accent-text or a second definition must not
    # satisfy the needle by substring.
    app_text = strip_comments_and_strings(app_text)
    for prop, theme_token in (("col-accent-text", "cobalt-text"),
                              ("col-success", "cobalt-text"),
                              ("col-accent", "cobalt"),
                              ("col-on-accent", "on-cobalt")):
        decls = re.findall(
            rf"(?m)^\s*property <color> {prop}:\s*Theme\.([\w-]+);",
            app_text)
        if decls != [theme_token]:
            failures.append(
                f"app.slint: {prop} must be exactly one "
                f"Theme.{theme_token} declaration, found {decls}")
    # Selection pairing per element, not global counts: every
    # selection-background must share its innermost block with
    # a selection-foreground, and both must be the checked
    # accent pair (white-on-cobalt above).
    blocks = []  # (start, end) of each brace block
    stack = []
    for pos, ch in enumerate(app_text):
        if ch == "{":
            stack.append(pos)
        elif ch == "}":
            blocks.append((stack.pop(), pos))
    for m in re.finditer(r"selection-background-color:\s*([\w-]+);", app_text):
        if m.group(1) != "col-accent":
            failures.append(
                f"app.slint: selection background {m.group(1)} "
                f"is not the contrast-checked col-accent")
        enclosing = [b for b in blocks if b[0] < m.start() < b[1]]
        inner = min(enclosing, key=lambda b: b[1] - b[0]) if enclosing else None
        segment = app_text[inner[0]:inner[1]] if inner else ""
        fg = re.search(r"selection-foreground-color:\s*([\w-]+);", segment)
        if not fg:
            line = app_text.count("\n", 0, m.start()) + 1
            failures.append(
                f"app.slint:{line} selection background without a "
                f"selection foreground in the same element")
        elif fg.group(1) not in ("col-on-accent", "white"):
            failures.append(
                f"app.slint: selection foreground {fg.group(1)} "
                f"is not the contrast-checked col-on-accent")
    return failures, False


def main():
    try:
        theme_text = THEME.read_text()
        app_text = APP.read_text()
    except OSError as exc:
        print(f"contrast guard: cannot read UI files: {exc}")
        return 2
    failures, tooling = check(theme_text, app_text)
    if failures:
        for failure in failures:
            print(f"CONTRAST FAIL: {failure}")
        return 2 if tooling else 1
    print("contrast guard OK (WCAG AA text 4.5 / non-text 3.0, "
          "light+dark, all surfaces)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
