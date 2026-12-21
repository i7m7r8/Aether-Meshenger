#!/usr/bin/env python3
"""Tests for check_guard_wiring.py + shell delegation.

Run: python3 tools/test_check_guard_wiring.py
Each test builds a throwaway fixture; the real tree is
never touched (except reading the two shell guards to pin
their delegation). Counts are exact on purpose: the
masking bugs these regress were proven with counted
fixtures (5/5 orphan declarations masked, 22/22 DHT
wiring greps passed on comments/strings, 5/5 workflow
needles passed from YAML comments, 2026-12-21).
"""
import importlib.util
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


guard = load("check_guard_wiring")
capability = load("update_capability_baseline")


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def run_helper(self, *args):
        return subprocess.run(
            [sys.executable, str(TOOLS / "check_guard_wiring.py"),
             "--root", str(self.root), *args],
            capture_output=True, text=True)


class TestMaskEquivalence(unittest.TestCase):
    SNIPPETS = [
        "// mod foo;\nmod real;\n",
        "//! doc \"quoted\" mod foo;\nmod real;\n",
        "/* outer /* inner mod foo; */ still */ mod real;\n",
        "/* comment with \" quote */ mod real;\n",
        'const S: &str = "// not comment /* x */";\n',
        'const S: &str = "escaped \\" mod foo;";\n',
        'const S: &str = r#"raw " mod foo; "#;\n',
        'const S: &str = r"raw mod foo;";\n',
        'const S: &[u8] = br#"bytes " mod foo;"#;\n',
        'const S: &[u8] = b"bytes mod foo;";\n',
        'const S: &core::ffi::CStr = c"c mod foo;";\n',
        "let c = '\"'; let d = '\\''; mod real;\n",
        "fn f<'a, 'b>(x: &'a str) -> &'b str { x }\n",
        "let ab = \"x\"; let b = \"y\"; mod real;\n",
        "let c = b'a'; mod real;\n",
        "mod r#type;\n",
        "// apostrophe don't \" quote\nmod real;\n",
        'const S: &str = "line1\nline2 mod foo;";\n',
        'const S: &str = "unterminated mod foo;',
        "/* unterminated mod foo;",
        "let x = a / b; mod real; // trailing\n",
        "const S: &str = \"\\\\\"; mod real;\n",
        "fn f() { let s = format!(\"mod foo;\"); }\n",
    ]

    def test_mask_matches_capability_scanner_exactly(self):
        self.assertEqual(len(self.SNIPPETS), 23)
        for snippet in self.SNIPPETS:
            mine = guard.rust_code_mask(snippet)
            theirs = capability.rust_code_mask(snippet)
            self.assertEqual(mine, theirs, snippet)
            self.assertEqual(len(mine), len(snippet))
            self.assertEqual(mine.count("\n"),
                             snippet.count("\n"))


    def test_raw_c_string_masked_beyond_capability_scanner(self):
        # cr#"..."# is a raw C string; the capability/UI
        # scanners (br|r only) leave its contents exposed.
        # This helper masks it, so it cannot mask an orphan.
        text = 'const S: &core::ffi::CStr = cr#"c " mod foo;"#;\n'
        self.assertEqual(guard.declared_modules_in(text), set())
        self.assertNotIn("mod", guard.rust_code_mask(text))


class TestDeclaredModules(Fixture):
    def test_commented_and_quoted_declarations_mask_nothing(self):
        # The proven fixture: raw grep declared all 5.
        text = (
            "// mod foo;\n"
            "/* mod bar; */\n"
            'const S: &str = "mod baz;";\n'
            '// include!("qux.rs")\n'
            'const T: &str = r#"mod rawr;"#;\n'
        )
        self.assertEqual(guard.declared_modules_in(text), set())

    def test_real_declaration_forms_exact_set(self):
        text = (
            "pub mod a;\n"
            "mod b;\n"
            "pub(crate) mod c;\n"
            "#[cfg(test)] mod d;\n"
            "mod /* comment */ e;\n"
            'include!("f.rs");\n'
            'include!( "sub/g.rs" );\n'
            'include!(r#"h.rs"#);\n'
            "mod r#type;\n"
        )
        names = guard.declared_modules_in(text)
        self.assertEqual(
            names,
            {"a", "b", "c", "d", "e", "f", "g", "h", "type"})
        self.assertEqual(len(names), 9)

    def test_fake_forms_declare_nothing(self):
        text = (
            'mod "x" foo;\n'          # string between tokens
            "xmod foo;\n"             # not the mod keyword
            "mod foo {}\n"            # inline, no file
            "mod Foo;\n"              # outside the name policy
            'include!("foo.txt");\n'  # not a .rs include
            'const S: &str = "include!(\\"foo.rs\\")";\n'
        )
        self.assertEqual(guard.declared_modules_in(text), set())

    def test_cli_exact_output_and_missing_tree(self):
        self.write("crates/x/src/lib.rs",
                   "// mod foo;\nmod real;\n")
        self.write("crates/x/src/foo.rs", "// filler\n" * 25)
        self.write("crates/x/src/real.rs", "// filler\n" * 25)
        result = self.run_helper("declared-modules")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["real"])
        empty = Path(self.tmp.name) / "empty"
        empty.mkdir()
        result = subprocess.run(
            [sys.executable,
             str(TOOLS / "check_guard_wiring.py"),
             "--root", str(empty), "declared-modules"],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)


# DHT fixture: guarded files at their line floors plus the
# 22 wiring items, real or commented/quoted.
_GUARDED = [
    ("crates/aether-messaging/src/dht_mailbox.rs", 1000),
    ("crates/aether-messaging/src/dht_storage_check.rs", 300),
    ("crates/aether-messaging/src/dht_seed_keeper.rs", 80),
    ("crates/aether-messaging/src/story_dht_mailbox.rs", 150),
    ("crates/aether-messaging/src/sos_mailbox.rs", 80),
    ("crates/aether-messaging/src/media_mailbox.rs", 80),
    ("crates/aether-messaging/src/group_media_mailbox.rs", 200),
    ("crates/aether-app/src/story_dht_app.rs", 300),
    ("crates/aether-app/src/dht_storage_health_app.rs", 60),
    ("crates/aether-app/src/group_media_app.rs", 200),
]
_MSG_MODS = ["dht_mailbox", "dht_storage_check",
             "dht_seed_keeper", "story_dht_mailbox",
             "sos_mailbox", "media_mailbox",
             "group_media_mailbox"]
_APP_MODS = ["dht_mailbox_app", "story_dht_app",
             "dht_storage_health_app", "group_media_app"]
_CAPS = ["dht_mailbox", "media_dht_mailbox",
         "story_dht_mailbox", "sos_dht_mailbox",
         "group_media_dht_mailbox"]


class TestDhtWiring(Fixture):
    def build(self, real, sos_body=None, caps_body=None):
        for name in ("check-dht-mailbox-guard.sh",
                     "check_guard_wiring.py",
                     "update_capability_baseline.py"):
            dest = self.root / "tools" / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(TOOLS / name, dest)
        for rel, lines in _GUARDED:
            self.write(rel, "// filler line\n" * lines)
        self.write(
            "crates/aether-app/src/dht_mailbox_app.rs",
            ("ensure_seeded(state);\n" if real
             else "// ensure_seeded\n")
            + "// filler line\n" * 500)
        if real:
            self.write(
                "crates/aether-messaging/src/lib.rs",
                "".join(f"pub mod {m};\n" for m in _MSG_MODS))
            self.write(
                "crates/aether-app/src/lib.rs",
                "".join(f"mod {m};\n" for m in _APP_MODS)
                # Comment between path tokens is still code.
                + "dht_mailbox_app /*x*/ :: /*y*/ poll(s);\n"
                + "story_dht_app::poll(s);\n"
                + "dht_mailbox_app::publish_queued(s).await;\n")
            self.write(
                "crates/aether-app/src/sos_app.rs",
                sos_body if sos_body is not None
                else "crate::dht_mailbox_app::deposit_sos(s);\n")
            self.write(
                "crates/aether-app/src/stories_app.rs",
                "crate::story_dht_app::queue_story(s);\n")
            self.write(
                "crates/aether-messaging/src/capabilities.rs",
                caps_body if caps_body is not None
                else "pub const LOCAL_CAPABILITIES: &[&str] = &[\n"
                + "".join(f'    "{c}",\n' for c in _CAPS)
                + "];\n")
        else:
            self.write(
                "crates/aether-messaging/src/lib.rs",
                "".join(f"// pub mod {m};\n" for m in _MSG_MODS))
            self.write(
                "crates/aether-app/src/lib.rs",
                "".join(f"/* mod {m}; */\n" for m in _APP_MODS)
                + 'const A: &str = "dht_mailbox_app::poll";\n'
                + "// story_dht_app::poll\n"
                + "/* dht_mailbox_app::publish_queued */\n")
            self.write("crates/aether-app/src/sos_app.rs",
                       "// deposit_sos\n")
            self.write("crates/aether-app/src/stories_app.rs",
                       'const B: &str = "queue_story";\n')
            self.write(
                "crates/aether-messaging/src/capabilities.rs",
                "".join(f'// "{c}"\n' for c in _CAPS))

    def run_shell(self):
        return subprocess.run(
            ["sh", "tools/check-dht-mailbox-guard.sh"],
            cwd=self.root, capture_output=True, text=True)

    def test_all_commented_wiring_fails_exactly_22(self):
        # Proven fixture: the raw-grep guard exited 0 here.
        self.build(real=False)
        result = self.run_shell()
        self.assertEqual(result.returncode, 1)
        missing = [line for line in result.stdout.splitlines()
                   if line.startswith("WIRING MISSING:")]
        self.assertEqual(len(missing), 22)
        self.assertEqual(
            missing[0],
            "WIRING MISSING: 'pub mod dht_mailbox;' not in "
            "crates/aether-messaging/src/lib.rs")
        self.assertEqual(
            missing[-1],
            "WIRING MISSING: '\"group_media_dht_mailbox\"' "
            "not in crates/aether-messaging/src/capabilities.rs")
        self.assertEqual(len(guard.dht_missing(self.root)), 22)

    def test_all_real_wiring_passes(self):
        self.build(real=True)
        result = self.run_shell()
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)
        self.assertIn("DHT mailbox guard OK", result.stdout)
        self.assertEqual(guard.dht_missing(self.root), [])

    def test_longer_identifier_does_not_mask(self):
        self.build(
            real=True,
            sos_body="deposit_sos_one(s);\n// deposit_sos\n")
        self.assertEqual(
            guard.dht_missing(self.root),
            [("deposit_sos",
              "crates/aether-app/src/sos_app.rs")])

    def test_dead_capability_string_does_not_mask(self):
        caps = (
            'const DEAD: &str = "dht_mailbox";\n'
            "pub const LOCAL_CAPABILITIES: &[&str] = &[\n"
            + "".join(f'    "{c}",\n' for c in _CAPS[1:])
            + "];\n")
        self.build(real=True, caps_body=caps)
        self.assertEqual(
            guard.dht_missing(self.root),
            [('"dht_mailbox"',
              "crates/aether-messaging/src/capabilities.rs")])


REAL_YML = """\
name: Rust CI
jobs:
  feature-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - run: sh tools/check-feature-guard.sh
  android-apk:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@v7
        with:
          name: AetherMesh-rust-arm64-apk
          path: dist/
  release:
    needs: android-apk
    runs-on: ubuntu-latest
    steps:
      - run: echo release
"""

ALL_NEEDLES = ["feature-guard:", "check-feature-guard.sh",
               "android-apk:", "AetherMesh-rust-arm64-apk",
               "needs: android-apk"]


class TestWorkflow(Fixture):
    def test_real_structure_passes(self):
        missing, regated = guard.workflow_missing(REAL_YML)
        self.assertEqual(missing, [])
        self.assertEqual(regated, False)

    def test_comment_and_name_needles_mask_nothing(self):
        # Proven fixture: raw grep passed 5/5 here.
        text = (
            "# feature-guard:\n"
            "# check-feature-guard.sh\n"
            "# android-apk:\n"
            "# AetherMesh-rust-arm64-apk\n"
            "# needs: android-apk\n"
            "jobs:\n"
            "  other:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            '      - name: "feature-guard: '
            "check-feature-guard.sh android-apk: "
            'AetherMesh-rust-arm64-apk needs: android-apk"\n'
            "        run: echo hi\n")
        missing, regated = guard.workflow_missing(text)
        self.assertEqual(missing, ALL_NEEDLES)
        self.assertEqual(len(missing), 5)
        self.assertEqual(regated, False)

    def test_echoed_needles_in_wrong_places_mask_nothing(self):
        text = """\
jobs:
  feature-guard:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo check-feature-guard.sh
  android-apk:
    runs-on: ubuntu-latest
    steps:
      - run: echo AetherMesh-rust-arm64-apk
  release:
    runs-on: ubuntu-latest
    steps:
      - run: echo "needs: android-apk"
"""
        missing, regated = guard.workflow_missing(text)
        self.assertEqual(
            missing,
            ["check-feature-guard.sh",
             "AetherMesh-rust-arm64-apk", "needs: android-apk"])
        self.assertEqual(len(missing), 3)
        self.assertEqual(regated, False)

    def test_run_block_scalar_invocation_is_real(self):
        text = REAL_YML.replace(
            "      - run: sh tools/check-feature-guard.sh\n",
            "      - name: guard\n"
            "        run: |\n"
            "          sh tools/check-feature-guard.sh\n")
        missing, regated = guard.workflow_missing(text)
        self.assertEqual(missing, [])
        self.assertEqual(regated, False)

    def test_trailing_comment_is_not_a_regate(self):
        # Proven false failure of the raw re-gate grep.
        text = REAL_YML.replace(
            "    needs: android-apk\n",
            "    needs: android-apk "
            "# never clippy/test/android-check\n")
        missing, regated = guard.workflow_missing(text)
        self.assertEqual(missing, [])
        self.assertEqual(regated, False)

    def test_block_and_flow_needs_regate(self):
        # Proven miss: block-list needs escaped the grep.
        block = REAL_YML.replace(
            "    needs: android-apk\n",
            "    needs:\n      - android-apk\n      - clippy\n")
        missing, regated = guard.workflow_missing(block)
        self.assertEqual(missing, [])
        self.assertEqual(regated, True)
        flow = REAL_YML.replace(
            "    needs: android-apk\n",
            "    needs: [android-apk, test]\n")
        missing, regated = guard.workflow_missing(flow)
        self.assertEqual(missing, [])
        self.assertEqual(regated, True)
        scalar = REAL_YML.replace(
            "    needs: android-apk\n",
            "    needs: android-check\n")
        missing, regated = guard.workflow_missing(scalar)
        self.assertEqual(missing, ["needs: android-apk"])
        self.assertEqual(regated, True)

    def test_yaml_comment_stripping_exact(self):
        cases = [
            ("name: foo # bar", "name: foo"),
            ('name: "a # b" # c', 'name: "a # b"'),
            ("name: 'a # b'", "name: 'a # b'"),
            ("name: don't # comment", "name: don't"),
            ("run: echo a#b", "run: echo a#b"),
            ("# full line", ""),
        ]
        self.assertEqual(len(cases), 6)
        for raw, want in cases:
            self.assertEqual(
                guard._strip_yaml_comment(raw), want, raw)

    def test_cli_exact_lines(self):
        self.write(".github/workflows/rust-ci.yml",
                   "# feature-guard:\n# android-apk:\n"
                   "jobs:\n  other:\n    runs-on: x\n")
        result = self.run_helper("workflow")
        self.assertEqual(result.returncode, 1)
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 5)
        self.assertEqual(
            lines[0],
            "FEATURE GUARD: workflow guard wiring missing: "
            "feature-guard:")
        self.write(".github/workflows/rust-ci.yml", REAL_YML)
        result = self.run_helper("workflow")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout, "")


class TestShellDelegation(unittest.TestCase):
    """Pin the delegation so a raw grep cannot creep back,
    and the present-only marker policy stays raw."""

    @classmethod
    def setUpClass(cls):
        cls.feature = (TOOLS / "check-feature-guard.sh") \
            .read_text()
        cls.dht = (TOOLS / "check-dht-mailbox-guard.sh") \
            .read_text()

    def test_feature_guard_delegates_masking_checks(self):
        self.assertEqual(
            self.feature.count(
                "python3 tools/check_guard_wiring.py "
                "declared-modules"), 1)
        self.assertEqual(
            self.feature.count(
                "python3 tools/check_guard_wiring.py workflow"), 1)
        self.assertNotIn("grep -rhE 'mod", self.feature)
        self.assertNotIn('grep -qF "$needle"', self.feature)
        self.assertNotIn("needs:.*(clippy", self.feature)
        # Fail-closed python branches: declared, capability,
        # strings, workflow, version, contrast, touch (slice15).
        self.assertEqual(
            self.feature.count("python3 unavailable"), 7)
        self.assertEqual(
            self.feature.count(
                "python3 tools/check_touch_targets.py"), 1)

    def test_dht_guard_delegates_wiring(self):
        self.assertEqual(
            self.dht.count(
                "python3 tools/check_guard_wiring.py dht-wiring"),
            1)
        self.assertNotIn("check_grep", self.dht)
        self.assertEqual(
            self.dht.count("python3 unavailable"), 1)

    def test_marker_greps_stay_present_only_raw(self):
        self.assertEqual(
            self.feature.count('grep -rliE "$markers"'), 1)
        self.assertIn("present-only", self.feature.lower())
        self.assertEqual(
            self.dht.count(
                "grep -qi 'tombstone overwrites legacy'"), 1)


if __name__ == "__main__":
    unittest.main()
