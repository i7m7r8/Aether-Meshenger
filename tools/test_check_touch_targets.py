#!/usr/bin/env python3
"""Tests for tools/check_touch_targets.py.
Run: python3 tools/test_check_touch_targets.py
Manual/nightly only: each mutant re-parses the 1.2MB
app.slint, so this suite is not wired per-push; the guard
itself (~2s) runs per-push as feature-guard check 11."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_touch_targets import check  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
APP = (ROOT / "crates/aether-app/ui/app.slint").read_text()
COMP = (ROOT / "crates/aether-app/ui/components.slint").read_text()

passed = 0


def ok(name, condition):
    global passed
    assert condition, name
    passed += 1
    print(f"ok {passed} - {name}")


failures, tooling, unmeasured = check(APP, COMP)
ok("live tree passes", failures == [] and not tooling)
ok("zero unmeasured pairs (min-height pins, slice15)",
   unmeasured == 0)

# Mutant: shrink a header cell back to 40px (spacing 0) -- the
# expanded hit must overlap its 48px neighbour.
mutant = APP.replace(
    "width: 48px; height: 48px; background: transparent;\n"
    "                            accessible-role: button;\n"
    "                            accessible-label: S.search-chats;",
    "width: 40px; height: 48px; background: transparent;\n"
    "                            accessible-role: button;\n"
    "                            accessible-label: S.search-chats;", 1)
assert mutant != APP
failures, _, _ = check(mutant, COMP)
ok("shrunk header cell caught", any("overlap" in f for f in failures))

# Mutant: moderation cells back to 36px at spacing 0.
mutant = APP.replace(
    "if group-local-moderator: Rectangle { width: 48px; height: 48px;",
    "if group-local-moderator: Rectangle { width: 36px; height: 36px;", 1)
# restore expansion on its TouchArea to model the old code
mutant = mutant.replace(
    "TouchArea { accessible-role: button; "
    "accessible-label: S.moderation-mute-request;",
    "TouchArea { x: (parent.width - self.width) / 2; "
    "width: Math.max(parent.width, 48px); "
    "y: (parent.height - self.height) / 2; "
    "height: Math.max(parent.height, 48px); accessible-role: button; "
    "accessible-label: S.moderation-mute-request;", 1)
failures, _, _ = check(mutant, COMP)
ok("shrunk moderation cell caught", any("overlap" in f for f in failures))

# Mutant: composer camera cell back to 44px at the old offset.
mutant = APP.replace(
    "width: 48px; height: 48px; x: parent.width - 96px;",
    "width: 44px; height: 48px; x: parent.width - 88px;", 1)
assert mutant != APP
failures, _, _ = check(mutant, COMP)
ok("composer absolute overlap caught",
   any("absolute" in f for f in failures))

# Mutant: add-people rows back to 44px pitch.
mutant = APP.replace("content-height: contacts.length * 48px;",
                     "content-height: contacts.length * 44px;", 1)
mutant = mutant.replace(
    "for contact in contacts: Rectangle {\n"
    "                                            height: 48px;",
    "for contact in contacts: Rectangle {\n"
    "                                            height: 44px;", 1)
failures, _, _ = check(mutant, COMP)
ok("add-people row pitch caught", any("overlap" in f for f in failures))

# Mutant: swatch cell back to 37px (for-loop repeat overlap).
mutant = APP.replace("width: idx < 4 ? 48px : 0px; height: 48px;",
                     "width: 37px; height: 37px;", 1)
mutant = mutant.replace(
    "TouchArea {\n                                accessible-role: button;\n"
    "                                accessible-label: S.story-background",
    "TouchArea { x: (parent.width - self.width) / 2; "
    "width: Math.max(parent.width, 48px); "
    "y: (parent.height - self.height) / 2; "
    "height: Math.max(parent.height, 48px);\n"
    "                                accessible-role: button;\n"
    "                                accessible-label: S.story-background", 1)
failures, _, _ = check(mutant, COMP)
ok("swatch repeat overlap caught", any("overlap" in f for f in failures))

# Mutant: chip Flickable viewport back under the floor (clip).
mutant = APP.replace("height: 48px; // slice15\n"
                     "                        HorizontalLayout {\n"
                     "                            spacing: 6px;\n"
                     "                            padding-left: 16px;",
                     "height: 40px;\n"
                     "                        HorizontalLayout {\n"
                     "                            spacing: 6px;\n"
                     "                            padding-left: 16px;", 1)
assert mutant != APP
failures, _, _ = check(mutant, COMP)
ok("Flickable clip caught", any("clips" in f for f in failures))

# Mutant: drop the handoff Flickable (sheet cap clips buttons).
mutant = APP.replace("        Flickable {\n"
                     "            vertical-stretch: 1;\n"
                     "            content-width: self.width;\n"
                     "        VerticalLayout {\n"
                     "            width: parent.width;\n"
                     "            padding-left: 20px; padding-right: 20px; "
                     "spacing: 14px;",
                     "        VerticalLayout {\n"
                     "            padding-left: 20px; padding-right: 20px; "
                     "spacing: 14px;", 1)
assert mutant != APP
# remove the matching extra closing brace before Network status
mutant = mutant.replace("            }\n        }\n        }\n    }\n"
                        "    // Network status",
                        "            }\n        }\n    }\n"
                        "    // Network status", 1)
failures, _, _ = check(mutant, COMP)
ok("BottomSheet without Flickable caught",
   any("BottomSheet" in f for f in failures))

# Mutant: unbalanced brace is a parse error, never a pass.
mutant = APP + "\nRectangle {\n"
failures, tooling, _ = check(mutant, COMP)
ok("unclosed brace is tooling error",
   tooling and any("unclosed" in f for f in failures))
mutant = APP.replace("component AppWindow inherits Window {",
                     "component AppWindow inherits Window }", 1)
failures, tooling, _ = check(mutant, COMP)
ok("unmatched brace is tooling error", tooling and bool(failures))

# Mutant: a comment quoting a 48px cell must not mask a shrink.
mutant = ("// width: 48px; height: 48px; S.search-chats\n" + APP.replace(
    "accessible-label: S.search-chats;",
    "accessible-label: S.search-chats;", 1))
mutant = mutant.replace(
    "width: 48px; height: 48px; background: transparent;\n"
    "                            accessible-role: button;\n"
    "                            accessible-label: S.search-chats;",
    "width: 40px; height: 48px; background: transparent;\n"
    "                            accessible-role: button;\n"
    "                            accessible-label: S.search-chats;", 1)
failures, _, _ = check(mutant, COMP)
ok("comment does not mask overlap", any("overlap" in f for f in failures))

# Mutant: dropping the safety-banner min-height pin makes its
# expanding pair unmeasured again (counted, never hidden).
mutant = APP.replace(
    'if current-chat-safety-changed != "": Rectangle { '
    'min-height: 48px; /* slice15: cell >= hit, no steal */',
    'if current-chat-safety-changed != "": Rectangle {', 1)
assert mutant != APP
failures, _, unmeasured = check(mutant, COMP)
ok("unpinned banner counted unmeasured",
   failures == [] and unmeasured >= 1)

# Synthetic: conditional cell measured at its smaller branch
# (30px cell, 48px hit, spacing 6 -> 3px steal).
synthetic = """
component X inherits Window {
    VerticalLayout {
        spacing: 6px;
        Rectangle {
            height: wide ? 48px : 30px;
            TouchArea { y: (parent.height - self.height) / 2;
                height: Math.max(parent.height, 48px); }
        }
        Rectangle {
            height: 48px;
            TouchArea { }
        }
    }
}
"""
failures, _, _ = check(synthetic, "")
ok("conditional small branch overlap caught",
   any("overlap" in f for f in failures))

# Synthetic: a BottomSheet whose only Flickable is a fixed
# horizontal tab strip has no shrinkable scroll region.
synthetic = """
component X inherits Window {
    BottomSheet {
        VerticalLayout {
            Flickable { height: 48px; HorizontalLayout { } }
            Text { text: "x"; }
        }
    }
}
"""
failures, _, _ = check(synthetic, "")
ok("sheet with only tab Flickable caught",
   any("BottomSheet" in f for f in failures))

# Synthetic: the emoji-sheet shape (tab Flickable + stretch
# ListView grid) does have a shrinkable scroll region.
synthetic = synthetic.replace(
    'Text { text: "x"; }',
    'ListView { vertical-stretch: 1; }')
failures, _, _ = check(synthetic, "")
ok("sheet with stretch ListView passes", failures == [])

print(f"{passed}/{passed} pass")
