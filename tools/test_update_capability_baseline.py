#!/usr/bin/env python3
"""Tests for update_capability_baseline.py.

Run: python3 tools/test_update_capability_baseline.py
Each test builds a throwaway repo fixture; the real tree
is never touched.
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parent / "update_capability_baseline.py"
HEADER = "# test baseline\n"


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "tools").mkdir()
        (self.root / "crates/aether-messaging/src").mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def source(self, ids, extra=""):
        body = "".join(f'    "{cap}",\n' for cap in ids)
        return self.write(
            "crates/aether-messaging/src/capabilities.rs",
            "pub const LOCAL_CAPABILITIES: &[&str] = &[\n"
            + body + extra + "];\n",
        )

    def baseline(self, ids):
        text = HEADER + "".join(f"{cap}\n" for cap in sorted(ids))
        return self.write("tools/capability-baseline.txt", text)

    def rows(self):
        text = (self.root / "tools/capability-baseline.txt").read_text()
        return [line for line in text.splitlines()
                if line and not line.startswith("#")]

    def run_tool(self, *args):
        return subprocess.run(
            [sys.executable, str(TOOL), "--root", str(self.root), *args],
            capture_output=True, text=True,
        )


class TestSafeUpdates(Fixture):
    def test_add_new_id_and_idempotent(self):
        self.source(["alpha", "beta_new"])
        self.baseline(["alpha"])
        dry = self.run_tool()
        self.assertEqual(dry.returncode, 1)
        self.assertIn("ADD    beta_new", dry.stdout)
        self.assertEqual(self.rows(), ["alpha"])  # dry-run writes nothing
        written = self.run_tool("--write")
        self.assertEqual(written.returncode, 0, written.stdout)
        self.assertEqual(self.rows(), ["alpha", "beta_new"])
        clean = self.run_tool("--check")
        self.assertEqual(clean.returncode, 0, clean.stdout)
        self.assertIn("clean", clean.stdout)

    def test_comment_id_is_not_advertised(self):
        self.source(["alpha"], extra='    // "ghost_feature",\n')
        self.baseline(["alpha"])
        result = self.run_tool("--check")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.rows(), ["alpha"])

    def test_block_comment_id_is_not_advertised(self):
        self.source(["alpha"],
                    extra='    /* "ghost_feature", */\n')
        self.baseline(["alpha"])
        result = self.run_tool("--check")
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_commented_out_array_does_not_mask_removal(self):
        # A whole commented-out copy of the array (line or
        # block comment) is not the advertised set: the
        # baseline id it names is still removed.
        for comment in (
            '// pub const LOCAL_CAPABILITIES: &[&str] = '
            '&["alpha", "gone_feature"];\n',
            '/* pub const LOCAL_CAPABILITIES: &[&str] = '
            '&["alpha", "gone_feature"]; */\n',
        ):
            self.write(
                "crates/aether-messaging/src/capabilities.rs",
                comment
                + 'pub const LOCAL_CAPABILITIES: &[&str] = '
                  '&["alpha"];\n',
            )
            self.baseline(["alpha", "gone_feature"])
            result = self.run_tool("--check")
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("BLOCKED gone_feature", result.stdout)

    def test_array_end_in_comment_does_not_truncate(self):
        self.write(
            "crates/aether-messaging/src/capabilities.rs",
            "pub const LOCAL_CAPABILITIES: &[&str] = &[\n"
            '    "alpha", // ];\n'
            '    "beta",\n];\n',
        )
        self.baseline(["alpha", "beta"])
        result = self.run_tool("--check")
        self.assertEqual(result.returncode, 0, result.stdout)


class TestBlocked(Fixture):
    def test_removed_capability_blocks_write(self):
        self.source(["alpha"])
        self.baseline(["alpha", "gone_feature"])
        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 1)
        self.assertIn("BLOCKED gone_feature", result.stdout)
        # All-or-nothing: baseline untouched.
        self.assertEqual(self.rows(), ["alpha", "gone_feature"])

    def test_add_and_remove_together_blocked(self):
        # A rename must not slip through as add+silent-remove.
        self.source(["alpha", "renamed_feature"])
        self.baseline(["alpha", "old_feature"])
        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.rows(), ["alpha", "old_feature"])

    def test_duplicate_and_malformed_blocked(self):
        self.source(["alpha", "alpha", "Bad-Id"])
        self.baseline(["alpha"])
        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 1)
        self.assertIn("duplicate", result.stdout)
        self.assertIn("malformed", result.stdout)
        self.assertEqual(self.rows(), ["alpha"])

    def test_empty_array_blocked(self):
        self.source([])
        self.baseline(["alpha"])
        result = self.run_tool("--write", "--allow-remove=alpha",
                               "--reason=test")
        self.assertEqual(result.returncode, 1)
        self.assertIn("empty", result.stdout)
        self.assertEqual(self.rows(), ["alpha"])

    def test_non_literal_array_is_parse_error(self):
        self.write(
            "crates/aether-messaging/src/capabilities.rs",
            "pub const LOCAL_CAPABILITIES: &[&str] = &[EXTRA];\n",
        )
        self.baseline(["alpha"])
        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.rows(), ["alpha"])

    def test_malformed_baseline_is_parse_error(self):
        self.source(["alpha"])
        self.write("tools/capability-baseline.txt",
                   HEADER + "alpha\nalpha\n")
        result = self.run_tool("--check")
        self.assertEqual(result.returncode, 2)


class TestOverride(Fixture):
    def test_remove_needs_reason(self):
        self.source(["alpha"])
        self.baseline(["alpha", "old_feature"])
        result = self.run_tool("--write", "--allow-remove=old_feature")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.rows(), ["alpha", "old_feature"])

    def test_remove_with_reason_recorded(self):
        self.source(["alpha"])
        self.baseline(["alpha", "old_feature"])
        result = self.run_tool(
            "--write", "--allow-remove=old_feature",
            "--reason=superseded by alpha",
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.rows(), ["alpha"])
        text = (self.root / "tools/capability-baseline.txt").read_text()
        self.assertIn("remove old_feature", text)
        self.assertIn("superseded by alpha", text)

    def test_remove_still_advertised_blocked(self):
        self.source(["alpha"])
        self.baseline(["alpha"])
        result = self.run_tool(
            "--write", "--allow-remove=alpha", "--reason=test",
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.rows(), ["alpha"])

    def test_remove_unknown_blocked(self):
        self.source(["alpha"])
        self.baseline(["alpha"])
        result = self.run_tool(
            "--write", "--allow-remove=nope", "--reason=test",
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.rows(), ["alpha"])


if __name__ == "__main__":
    unittest.main()
