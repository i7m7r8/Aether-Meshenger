#!/usr/bin/env python3
"""Tests for update_string_baseline.py.

Run: python3 tools/test_update_string_baseline.py
Each test builds a throwaway repo fixture; the real tree
is never touched.
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parent / \
    "update_string_baseline.py"
HEADER = "# test baseline\n"
FRAME = (
    "// fixture\n"
    "export global S {\n"
    '    in-out property <string> lang: "en";\n'
    '    property <bool> bn: lang == "bn";\n'
)


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "tools").mkdir()
        (self.root / "crates/aether-app/ui").mkdir(
            parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def source(self, rows, extra=""):
        body = "".join(
            f'    out property <string> {key}: bn ? '
            f'"{bn}" : "{en}";\n'
            for key, bn, en in rows
        )
        return self.write(
            "crates/aether-app/ui/strings.slint",
            FRAME + body + extra + "}\n",
        )

    def baseline(self, keys):
        text = HEADER + "".join(
            f"{key}\n" for key in sorted(keys))
        return self.write("tools/string-baseline.txt", text)

    def rows(self):
        text = (self.root / "tools/string-baseline.txt") \
            .read_text(encoding="utf-8")
        return [line for line in text.splitlines()
                if line and not line.startswith("#")]

    def run_tool(self, *args):
        return subprocess.run(
            [sys.executable, str(TOOL), "--root",
             str(self.root), *args],
            capture_output=True, text=True,
        )


GOOD = [("chats", "চ্যাট", "Chats"),
        ("settings", "সেটিংস", "Settings")]


class TestSafeUpdates(Fixture):
    def test_add_new_key_and_idempotent(self):
        self.source(GOOD)
        self.baseline(["chats"])
        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.rows(), ["chats", "settings"])
        again = self.run_tool("--check")
        self.assertEqual(again.returncode, 0, again.stdout)
        self.assertIn("clean", again.stdout)

    def test_identical_proper_noun_ok(self):
        self.source(GOOD + [("gif-label", "GIF", "GIF")])
        self.baseline(["chats", "gif-label", "settings"])
        self.assertEqual(self.run_tool("--check").returncode, 0)

    def test_escaped_quotes_parse(self):
        self.source([("note", 'বলুন \\"হ্যাঁ\\"',
                      'Say \\"yes\\"')])
        self.baseline(["note"])
        self.assertEqual(self.run_tool("--check").returncode, 0)

    def test_used_defined_and_frame_keys_ok(self):
        self.source(GOOD)
        self.baseline(["chats", "settings"])
        self.write("crates/aether-app/ui/app.slint",
                   "text: S.chats; other: S.settings; "
                   "lang: S.lang;\n")
        self.assertEqual(self.run_tool("--check").returncode, 0)


class TestBlocked(Fixture):
    def check_blocked(self, needle):
        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(needle, result.stdout)

    def test_removed_key_blocked_all_or_nothing(self):
        self.source(GOOD + [("new-key", "নতুন", "New")])
        self.baseline(["chats", "gone", "settings"])
        self.check_blocked("BLOCKED gone")
        # The safe ADD must not have been written either.
        self.assertEqual(self.rows(),
                         ["chats", "gone", "settings"])

    def test_duplicate_key_blocked(self):
        self.source(GOOD + [("chats", "চ্যাট", "Chats")])
        self.baseline(["chats", "settings"])
        self.check_blocked("duplicate")

    def test_empty_value_blocked(self):
        self.source([("chats", "", "Chats")])
        self.baseline(["chats"])
        self.check_blocked("empty")

    def test_untranslated_blocked(self):
        self.source([("chats", "Chats", "Chats")])
        self.baseline(["chats"])
        self.check_blocked("untranslated")

    def test_bn_without_bengali_blocked(self):
        self.source([("chats", "Chat list", "Chats")])
        self.baseline(["chats"])
        self.check_blocked("no Bengali")

    def test_swapped_sides_blocked(self):
        self.source([("chats", "Chats", "চ্যাট")])
        self.baseline(["chats"])
        self.check_blocked("contains Bengali")

    def test_placeholder_mismatch_blocked(self):
        self.source([("count", "{}টি", "items")])
        self.baseline(["count"])
        self.check_blocked("placeholder")

    def test_unused_unjustified_blocked(self):
        self.source(GOOD)
        self.baseline(["chats", "settings"])
        self.write("crates/aether-app/ui/app.slint",
                   "text: S.chats;\n")
        self.check_blocked("BLOCKED settings")

    def test_unused_justified_ok(self):
        self.source(GOOD + [("stories", "স্টোরি", "Stories")])
        self.baseline(["chats", "settings", "stories"])
        self.write("tools/string-unused-justified.txt",
                   "stories\theading-less row by design\n")
        self.write("crates/aether-app/ui/app.slint",
                   "text: S.chats; other: S.settings;\n")
        self.assertEqual(self.run_tool("--check").returncode, 0)

    def test_stale_justification_blocked(self):
        self.source(GOOD + [("stories", "স্টোরি", "Stories")])
        self.baseline(["chats", "settings", "stories"])
        self.write("tools/string-unused-justified.txt",
                   "stories\theading-less row by design\n")
        self.write("crates/aether-app/ui/app.slint",
                   "text: S.chats; other: S.settings; "
                   "row: S.stories;\n")
        self.check_blocked("stale justified row")

    def test_used_undefined_blocked(self):
        self.source(GOOD)
        self.baseline(["chats", "settings"])
        self.write("crates/aether-app/ui/app.slint",
                   "text: S.renamed-away;\n")
        self.check_blocked("renamed-away")

    def test_empty_source_blocked(self):
        self.source([])
        self.baseline([])
        self.check_blocked("tombstone")


class TestUsedScanIgnoresCommentsAndStrings(Fixture):
    """Regression: USED_RE used to scan raw ui/*.slint
    text, so wildcard prose in comments (`S.route-*`
    app.slint:246, `S.dag-*` :906) was captured as the
    undefined keys route-/dag-, BLOCKED --write and
    froze the baseline. Only real code is a use."""

    def test_wildcard_prose_in_comments_and_strings_ok(self):
        self.source(GOOD)
        # settings is a pending ADD: --write must apply
        # it, not refuse over the comment prose below
        # (the baseline-freeze regression).
        self.baseline(["chats"])
        self.write(
            "crates/aether-app/ui/app.slint",
            "// labels render from S.route-* in Slint\n"
            "// labels come from S.dag-* so parity lives\n"
            "/* S.ghost-key\n"
            "   still a comment: S.other-ghost */\n"
            'text: "S.phantom-key";\n'
            'note: "a // b \\"S.escaped-ghost\\"";\n'
            "real: S.chats; other: S.settings;\n",
        )
        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertNotIn("BLOCKED", result.stdout)
        self.assertEqual(self.rows(), ["chats", "settings"])
        again = self.run_tool("--check")
        self.assertEqual(again.returncode, 0, again.stdout)
        self.assertIn("clean", again.stdout)

    def test_comment_or_string_mention_is_not_a_use(self):
        # The mirror false-negative: naming a declared
        # key only in a comment/string must not mask it
        # as used; it is still unused-unjustified.
        self.source(GOOD)
        self.baseline(["chats", "settings"])
        self.write(
            "crates/aether-app/ui/app.slint",
            "// TODO wire S.settings here\n"
            'text: S.chats; label: "S.settings";\n',
        )
        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("BLOCKED settings", result.stdout)

    def test_comment_mention_does_not_stale_justification(self):
        self.source(GOOD + [("stories", "স্টোরি", "Stories")])
        self.baseline(["chats", "settings", "stories"])
        self.write("tools/string-unused-justified.txt",
                   "stories\theading-less row by design\n")
        self.write(
            "crates/aether-app/ui/app.slint",
            "// S.stories is localised in Rust, not here\n"
            "text: S.chats; other: S.settings;\n",
        )
        result = self.run_tool("--check")
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_real_undefined_use_still_blocked(self):
        # Stripping must not blind the guard: a real
        # S.<undefined> next to comment prose still
        # blocks, and only for the real key.
        self.source(GOOD)
        self.baseline(["chats", "settings"])
        self.write(
            "crates/aether-app/ui/app.slint",
            "text: S.chats; other: S.settings;\n"
            "row: S.renamed-away; // cf. S.route-*\n",
        )
        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("BLOCKED renamed-away", result.stdout)
        self.assertNotIn("route-", result.stdout)


class TestParseErrors(Fixture):
    def test_unescaped_quote_is_parse_error(self):
        self.source(
            GOOD,
            extra='    out property <string> note: bn ? '
                  '"বলুন "হ্যাঁ"" : "Say "yes"";\n',
        )
        self.baseline(["chats", "settings"])
        result = self.run_tool("--check")
        self.assertEqual(result.returncode, 2)
        self.assertIn("unrecognised line", result.stderr)

    def test_computed_value_is_parse_error(self):
        self.source(
            GOOD,
            extra="    out property <string> note: "
                  "S.chats;\n",
        )
        self.baseline(["chats", "settings"])
        self.assertEqual(self.run_tool("--check").returncode, 2)

    def test_malformed_baseline_is_parse_error(self):
        self.source(GOOD)
        self.write("tools/string-baseline.txt",
                   HEADER + "Not A Key\n")
        self.assertEqual(self.run_tool("--check").returncode, 2)


class TestOverride(Fixture):
    def test_remove_needs_reason(self):
        self.source(GOOD)
        self.baseline(["chats", "gone", "settings"])
        result = self.run_tool("--write",
                               "--allow-remove=gone")
        self.assertEqual(result.returncode, 2)

    def test_remove_recorded_with_reason(self):
        self.source(GOOD)
        self.baseline(["chats", "gone", "settings"])
        result = self.run_tool(
            "--write", "--allow-remove=gone",
            "--reason=screen removed")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.rows(), ["chats", "settings"])
        text = (self.root / "tools/string-baseline.txt") \
            .read_text(encoding="utf-8")
        self.assertIn("remove gone reason: screen removed",
                      text)

    def test_remove_still_declared_blocked(self):
        self.source(GOOD)
        self.baseline(["chats", "settings"])
        result = self.run_tool(
            "--write", "--allow-remove=chats",
            "--reason=nope")
        self.assertEqual(result.returncode, 1)
        self.assertIn("still declared", result.stdout)

    def test_remove_unknown_blocked(self):
        self.source(GOOD)
        self.baseline(["chats", "settings"])
        result = self.run_tool(
            "--write", "--allow-remove=never-existed",
            "--reason=nope")
        self.assertEqual(result.returncode, 1)
        self.assertIn("no baseline row", result.stdout)


if __name__ == "__main__":
    unittest.main()
