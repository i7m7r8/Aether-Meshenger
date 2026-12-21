#!/usr/bin/env python3
"""Tests for update_feature_guard_manifest.py.

Run: python3 tools/test_update_feature_guard_manifest.py
Each test builds a throwaway repo fixture; the real tree
is never touched.
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parent / "update_feature_guard_manifest.py"
HEADER = "# test manifest\n"


def body(lines, marker=""):
    return "".join(f"// line {i}\n" for i in range(lines)) + marker


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "tools").mkdir()
        (self.root / "crates/demo/src").mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def manifest(self, rows):
        text = HEADER + "".join(
            f"{rel}\t{floor}\n" for rel, floor in sorted(rows.items())
        )
        return self.write("tools/feature-guard-manifest.tsv", text)

    def rows(self):
        out = {}
        for line in (self.root / "tools/feature-guard-manifest.tsv"
                     ).read_text().splitlines():
            if line and not line.startswith("#"):
                rel, floor = line.split("\t")
                out[rel] = int(floor)
        return out

    def run_tool(self, *args):
        return subprocess.run(
            [sys.executable, str(TOOL), "--root", str(self.root), *args],
            capture_output=True, text=True,
        )


class TestSafeUpdates(Fixture):
    def test_add_new_and_raise_grown_then_idempotent(self):
        self.write("crates/demo/src/old.rs", body(400))
        self.write("crates/demo/src/new_feature.rs", body(332))
        self.write("crates/demo/ui/app.slint", body(100))
        self.manifest({"crates/demo/src/old.rs": 100})
        # Dry-run reports drift, writes nothing.
        result = self.run_tool("--check")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(self.rows(), {"crates/demo/src/old.rs": 100})
        # Write adds at 50% and ratchets the grown floor up.
        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.rows(), {
            "crates/demo/src/new_feature.rs": 166,
            "crates/demo/src/old.rs": 200,
            "crates/demo/ui/app.slint": 50,
        })
        # Second run is a clean no-op.
        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("0 action(s)", result.stdout)

    def test_small_growth_no_manifest_churn(self):
        # Floor 100 on a 220-line file is 45% of current:
        # still strong, no ratchet until it drops under 40%.
        self.write("crates/demo/src/growing.rs", body(220))
        self.manifest({"crates/demo/src/growing.rs": 100})
        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("0 action(s)", result.stdout)
        self.assertEqual(self.rows(),
                         {"crates/demo/src/growing.rs": 100})

    def test_allowlisted_tombstone_never_added(self):
        self.write(
            "crates/aether-messaging/src/store_forward.rs",
            body(5, "// tombstone stub\n"),
        )
        self.write("crates/demo/src/main.rs", body(3))
        self.manifest({})
        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.rows(), {})


class TestBlocked(Fixture):
    def test_below_floor_refuses_whole_write(self):
        self.write("crates/demo/src/gutted.rs", body(10))
        self.write("crates/demo/src/brand_new.rs", body(100))
        self.manifest({"crates/demo/src/gutted.rs": 500})
        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 1)
        self.assertIn("BLOCKED", result.stdout)
        # All-or-nothing: the safe ADD was not applied either.
        self.assertEqual(self.rows(),
                         {"crates/demo/src/gutted.rs": 500})

    def test_missing_and_stub_and_marker_blocked(self):
        self.write("crates/demo/src/stub.rs", body(5))
        self.write("crates/demo/src/marked.rs",
                   body(100, "// todo!() later\n"))
        self.manifest({"crates/demo/src/gone.rs": 50})
        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 1)
        for name in ("gone.rs", "stub.rs", "marked.rs"):
            self.assertIn(name, result.stdout)
        self.assertEqual(self.rows(), {"crates/demo/src/gone.rs": 50})

    def test_shell_only_markers_blocked(self):
        # Marker list must match check-feature-guard.sh
        # check 3: a file this tool auto-adds must not be
        # one the shell guard then rejects.
        for name, marker in (
            ("stub_impl.rs", "// stub implementation\n"),
            ("not_yet.rs", "// not yet implemented\n"),
            ("fake_impl.rs", "// fake implementation\n"),
        ):
            self.write(f"crates/demo/src/{name}",
                       body(100, marker))
        self.manifest({})
        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 1, result.stdout)
        for name in ("stub_impl.rs", "not_yet.rs", "fake_impl.rs"):
            self.assertIn(name, result.stdout)
        self.assertEqual(self.rows(), {})

    def test_override_without_reason_is_usage_error(self):
        self.write("crates/demo/src/split.rs", body(60))
        self.manifest({"crates/demo/src/split.rs": 500})
        result = self.run_tool(
            "--write", "--allow-lower=crates/demo/src/split.rs")
        self.assertEqual(result.returncode, 2)

    def test_malformed_manifest_is_parse_error(self):
        self.write("tools/feature-guard-manifest.tsv",
                   HEADER + "not-a-row\n")
        result = self.run_tool("--check")
        self.assertEqual(result.returncode, 2)


class TestOverrides(Fixture):
    def test_allow_lower_records_reason(self):
        self.write("crates/demo/src/split.rs", body(60))
        self.write("crates/demo/src/split_part.rs", body(400))
        self.manifest({"crates/demo/src/split.rs": 500})
        result = self.run_tool(
            "--write",
            "--allow-lower=crates/demo/src/split.rs",
            "--reason=split into split.rs + split_part.rs",
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.rows(), {
            "crates/demo/src/split.rs": 30,
            "crates/demo/src/split_part.rs": 200,
        })
        text = (self.root / "tools/feature-guard-manifest.tsv"
                ).read_text()
        self.assertIn("manifest-update", text)
        self.assertIn("split into split.rs + split_part.rs", text)

    def test_allow_remove_records_reason(self):
        self.manifest({"crates/demo/src/renamed.rs": 50})
        result = self.run_tool(
            "--write",
            "--allow-remove=crates/demo/src/renamed.rs",
            "--reason=renamed to renamed_v2.rs",
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.rows(), {})
        text = (self.root / "tools/feature-guard-manifest.tsv"
                ).read_text()
        self.assertIn("renamed to renamed_v2.rs", text)

    def test_override_for_unknown_path_blocked(self):
        self.manifest({})
        result = self.run_tool(
            "--write",
            "--allow-remove=crates/demo/src/nope.rs",
            "--reason=typo check",
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("no manifest row", result.stdout)


if __name__ == "__main__":
    unittest.main()
