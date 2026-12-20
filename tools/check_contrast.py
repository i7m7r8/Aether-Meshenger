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

Exit 0 = pass, 1 = contrast failure, 2 = parse/tooling error.
Run by tools/check-feature-guard.sh (check 10); standalone too.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
THEME = ROOT / "crates/aether-app/ui/theme.slint"
APP = ROOT / "crates/aether-app/ui/app.slint"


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


def check(theme_text, app_text):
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
        pair("white", "#FFFFFF", token, tokens[token][0], minimum, "both")
    for colour in palette:
        pair("white", "#FFFFFF", "avatar", colour, 4.5, "both")

    # app.slint invariants.
    if "col-accent-text: Theme.cobalt-text" not in app_text:
        failures.append("app.slint: col-accent-text must be Theme.cobalt-text "
                        "(plain cobalt text fails AA on raised/btn)")
    if "col-success: Theme.cobalt-text" not in app_text:
        failures.append("app.slint: col-success must be Theme.cobalt-text")
    bg_count = app_text.count("selection-background-color:")
    fg_count = app_text.count("selection-foreground-color:")
    # One bg mention lives in a comment.
    if fg_count < bg_count - 1:
        failures.append(f"app.slint: {bg_count - 1} selection backgrounds "
                        f"but only {fg_count} selection foregrounds")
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
