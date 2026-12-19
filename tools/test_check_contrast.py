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

failures, tooling = check("no tokens here", APP)
ok("unparseable theme is tooling error", bool(failures) and tooling)

print(f"{passed}/{passed} pass")
