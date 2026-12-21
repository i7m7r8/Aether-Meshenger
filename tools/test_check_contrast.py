#!/usr/bin/env python3
"""Tests for tools/check_contrast.py. Run: python3 tools/test_check_contrast.py"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_contrast import check, contrast, parse_theme  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
THEME = (ROOT / "crates/aether-app/ui/theme.slint").read_text()
APP = (ROOT / "crates/aether-app/ui/app.slint").read_text()

passed = 0


def ok(name, condition):
    global passed
    assert condition, name
    passed += 1
    print(f"ok {passed} - {name}")


# Known WCAG reference values.
ok("black/white is 21", abs(contrast("#000000", "#FFFFFF") - 21) < 0.01)
ok("white on cobalt 4.74", abs(contrast("#FFFFFF", "#2C6BED") - 4.74) < 0.01)
ok("cobalt on raised-light fails AA",
   contrast("#2C6BED", "#F0F0F0") < 4.5)

tokens, palette = parse_theme(THEME)
ok("theme tokens parsed", {"text", "muted", "cobalt-text", "danger"} <= tokens.keys())
ok("avatar palette parsed", len(palette) == 8)

failures, tooling = check(THEME, APP)
ok("live tree passes", failures == [] and not tooling)

# Regressions this audit fixed must be caught if reintroduced.
bad_muted = THEME.replace("#666666", "#9A9A9A")
failures, _ = check(bad_muted, APP)
ok("pale muted caught", any("muted" in f for f in failures))

bad_avatar = THEME.replace("#AE5A12", "#D97B29")
failures, _ = check(bad_avatar, APP)
ok("pale avatar caught", any("avatar" in f for f in failures))

bad_app = APP.replace("col-accent-text: Theme.cobalt-text",
                      "col-accent-text: Theme.cobalt")
failures, _ = check(THEME, bad_app)
ok("plain-cobalt accent text caught",
   any("col-accent-text" in f for f in failures))

bad_selection = APP.replace("selection-foreground-color:", "x-selection-fg:")
failures, _ = check(THEME, bad_selection)
ok("missing selection foreground caught",
   any("selection" in f for f in failures))

# Raw-text mentions are not wiring: a comment quoting the
# correct needle / a commented-out token / a comment naming
# the selection foreground must not mask the real removal.
bad_app = ("// col-accent-text: Theme.cobalt-text\n"
           + APP.replace("col-accent-text: Theme.cobalt-text",
                         "col-accent-text: Theme.cobalt"))
failures, _ = check(THEME, bad_app)
ok("comment needle does not mask plain-cobalt accent text",
   any("col-accent-text" in f for f in failures))

import re as _re  # noqa: E402
bad_theme = _re.sub(r"(?m)^(\s*out property <color> muted:.*)$",
                    r"//\1", THEME)
failures, tooling = check(bad_theme, APP)
ok("commented-out muted token is missing, not parsed",
   tooling and any("muted" in f for f in failures))

bad_selection = ("// selection-foreground-color: red\n"
                 + APP.replace("selection-foreground-color:",
                               "x-selection-fg:", 1))
failures, _ = check(THEME, bad_selection)
ok("one missing selection foreground caught (comment "
   "mention does not pair it)",
   any("selection" in f for f in failures))

failures, tooling = check("no tokens here", APP)
ok("unparseable theme is tooling error", bool(failures) and tooling)

# Slice15 false-pass mutants.
bad_app = APP.replace("property <color> col-accent-text:",
                      "property <color> x-col-accent-text:", 1)
failures, _ = check(THEME, bad_app)
ok("renamed col-accent-text caught (no substring pass)",
   any("col-accent-text" in f for f in failures))

bad_theme = THEME + "\n    out property <color> muted: #9A9A9A;\n"
# keep braces balanced: append inside is not required for the
# duplicate check, which fires before balance-sensitive parsing
# only when the file still balances -- it does (no new braces).
failures, tooling = check(bad_theme, APP)
ok("duplicate token definition caught",
   tooling and any("more than once" in f for f in failures))

bad_theme = THEME.replace("out property <color> danger-bg: #C81E1E;",
                          "out property <color> danger-bg: "
                          "dark ? #E8A0A0 : #C81E1E;")
failures, _ = check(bad_theme, APP)
ok("dark-only pale danger-bg caught (white-on checked per mode)",
   any("danger-bg" in f and "dark" in f for f in failures))

# Move one selection foreground into a different element: the
# global count still balances, the pairing does not.
bad_app = APP.replace(
    "selection-background-color: col-accent; "
    "selection-foreground-color: col-on-accent;",
    "selection-background-color: col-accent;", 1)
bad_app = bad_app.replace(
    "property <color> col-success: Theme.cobalt-text;",
    "property <color> col-success: Theme.cobalt-text;\n"
    "    property <color> selection-foreground-color: col-on-accent;", 1)
failures, _ = check(THEME, bad_app)
ok("selection foreground in wrong element caught",
   any("same element" in f for f in failures))

bad_app = APP.replace("selection-background-color: col-accent;",
                      "selection-background-color: col-raised;", 1)
failures, _ = check(THEME, bad_app)
ok("unchecked selection background token caught",
   any("selection background" in f for f in failures))

failures, tooling = check(THEME, APP + "\nRectangle {\n")
ok("unbalanced app.slint is tooling error",
   tooling and any("unclosed" in f for f in failures))

print(f"{passed}/{passed} pass")
