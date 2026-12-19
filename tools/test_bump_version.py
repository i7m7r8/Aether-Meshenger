#!/usr/bin/env python3
"""Fixture tests for tools/bump_version.py."""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import bump_version as bv

FILES = {
    "tools/version-baseline.txt":
        "# truth\nversion=2.0.0\nversion_code=100\n",
    "Cargo.toml":
        '[workspace]\nmembers = ["crates/aether-app", '
        '"crates/aether-crypto"]\n\n[workspace.package]\n'
        'version = "2.0.0"\nedition = "2024"\n',
    "Cargo.lock":
        '[[package]]\nname = "aether-app"\nversion = "2.0.0"\n\n'
        '[[package]]\nname = "aether-crypto"\nversion = "2.0.0"\n\n'
        '[[package]]\nname = "serde"\nversion = "1.0.0"\n',
    "crates/aether-app/android/AndroidManifest.xml":
        '<manifest android:versionCode="100" '
        'android:versionName="2.0.0">\n',
    "crates/aether-app/src/changelog_app.rs":
        'pub const RELEASE_NOTES: &[ReleaseNotes] = &[ReleaseNotes {\n'
        '    version: "2.0.0",\n'
        '    en: &["First."],\n'
        '    bn: &["প্রথম।"],\n'
        '}];\n',
    "docs/releases/v2.0.0.md":
        "# AetherMesh 2.0.0\n\n- First.\n\n<!-- bn -->\n\n"
        "# AetherMesh 2.0.0\n\n- প্রথম।\n",
    "README.md": "Package `x`, version 2.0.0, min SDK 26,\n",
    "README.bn.md": "Package `x`, version 2.0.0, min SDK 26,\n",
    ".github/workflows/rust-ci.yml":
        '    tags: ["v*"]\n'
        "    if: startsWith(github.ref, 'refs/tags/v')\n"
        "      - name: Refuse reused release tag\n",
    "docs/rust-ci-workflow.yml":
        '    tags: ["v*"]\n'
        "    if: startsWith(github.ref, 'refs/tags/v')\n"
        "      - name: Refuse reused release tag\n",
}


class BumpVersionTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        for rel, text in FILES.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.root)

    def edit(self, rel, old, new):
        path = self.root / rel
        path.write_text(path.read_text(encoding="utf-8").replace(old, new),
                        encoding="utf-8")

    def test_clean_tree_passes(self):
        problems, version, code = bv.check(self.root)
        self.assertEqual(problems, [])
        self.assertEqual((version, code), ("2.0.0", 100))

    def test_each_source_drift_is_caught(self):
        cases = [
            ("Cargo.toml", 'version = "2.0.0"', 'version = "2.0.1"'),
            ("crates/aether-app/android/AndroidManifest.xml",
             'versionCode="100"', 'versionCode="99"'),
            ("Cargo.lock", 'name = "aether-app"\nversion = "2.0.0"',
             'name = "aether-app"\nversion = "1.9.9"'),
            ("README.bn.md", "version 2.0.0", "version 1.2.1"),
            (".github/workflows/rust-ci.yml", "refs/tags/v'",
             "refs/tags/v2.'"),
            (".github/workflows/rust-ci.yml",
             "Refuse reused release tag", "Allow reused tag"),
            ("docs/rust-ci-workflow.yml", 'tags: ["v*"]',
             'tags: ["v2.*"]'),
        ]
        for rel, old, new in cases:
            with self.subTest(rel=rel):
                self.edit(rel, old, new)
                self.assertTrue(bv.check(self.root)[0])
                self.edit(rel, new, old)
        self.assertEqual(bv.check(self.root)[0], [])

    def test_clobber_upload_blocked(self):
        path = self.root / ".github/workflows/rust-ci.yml"
        path.write_text(path.read_text(encoding="utf-8")
                        + "gh release upload x --clobber\n",
                        encoding="utf-8")
        self.assertTrue(any("clobber" in p
                            for p in bv.check(self.root)[0]))

    def test_missing_bn_notes_blocked(self):
        self.edit("docs/releases/v2.0.0.md", "<!-- bn -->", "")
        self.assertTrue(any("bn" in p for p in bv.check(self.root)[0]))

    def test_patch_bump_with_notes_updates_everything(self):
        problems, result = bv.bump(
            self.root, "patch", None,
            ['Fixed "x".'], ["x ঠিক।"], False)
        self.assertEqual(problems, [])
        self.assertEqual(result[:4], ("2.0.0", 100, "2.0.1", 101))
        self.assertEqual(bv.check(self.root)[0], [])
        changelog = (self.root / bv.CHANGELOG).read_text(encoding="utf-8")
        self.assertIn('version: "2.0.1"', changelog)
        self.assertIn(r'"Fixed \"x\"."', changelog)
        self.assertTrue((self.root / "docs/releases/v2.0.1.md").exists())

    def test_minor_and_major_reset_lower_parts(self):
        problems, result = bv.bump(self.root, "minor", None,
                                   ["A."], ["ক।"], False)
        self.assertEqual(problems, [])
        self.assertEqual(result[2], "2.1.0")
        problems, result = bv.bump(self.root, "major", None,
                                   ["B."], ["খ।"], False)
        self.assertEqual(problems, [])
        self.assertEqual(result[2], "3.0.0")
        self.assertEqual(bv.check(self.root)[0], [])

    def test_refusals_change_nothing(self):
        before = {rel: (self.root / rel).read_text(encoding="utf-8")
                  for rel in FILES}
        for target, code, en, bn, pending in [
                ("2.0.0", None, ["A."], ["ক।"], False),
                ("1.9.9", None, ["A."], ["ক।"], False),
                ("patch", 100, ["A."], ["ক।"], False),
                ("patch", None, [], [], False),
                ("patch", None, ["A.", "B."], ["ক।"], False),
                ("bogus", None, ["A."], ["ক।"], False)]:
            problems, result = bv.bump(self.root, target, code,
                                       en, bn, pending)
            self.assertTrue(problems, target)
            self.assertIsNone(result)
        after = {rel: (self.root / rel).read_text(encoding="utf-8")
                 for rel in FILES}
        self.assertEqual(before, after)

    def test_pending_notes_bump_then_check_fails_until_written(self):
        problems, result = bv.bump(self.root, "patch", None,
                                   [], [], True)
        self.assertEqual(problems, [])
        self.assertEqual(result[2], "2.0.1")
        drift = bv.check(self.root)[0]
        self.assertTrue(any("changelog" in p for p in drift))
        self.assertTrue(any("release notes" in p for p in drift))
        # And a second bump is refused while notes are owed
        # only if other drift exists; pending alone is the
        # documented escape, so it must still refuse notes.
        problems, _ = bv.bump(self.root, "patch", None, [], [], False)
        self.assertTrue(problems)


if __name__ == "__main__":
    unittest.main()
