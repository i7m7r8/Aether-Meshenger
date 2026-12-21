#!/usr/bin/env python3
"""Fixture tests for prepush_guard.py orchestration.

Fake update tools in a temp root: each --write appends a
row to its baseline once (then clean), one can be made to
report BLOCKED. No real tree is touched.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "prepush_guard.py"

FAKE = '''
import sys
from pathlib import Path
root = Path(sys.argv[sys.argv.index("--root") + 1])
baseline = root / {baseline!r}
blocked = (root / "BLOCKED").exists() and {label!r} == "capabilities"
if (root / "PARSE_ERROR").exists() and {label!r} == "strings":
    print("parse error: strings.slint line 9", file=sys.stderr)
    sys.exit(2)
if blocked:
    print("BLOCKED gone_id: baseline id vanished")
    sys.exit(1)
if "--write" in sys.argv and "row\\n" not in baseline.read_text():
    baseline.write_text(baseline.read_text() + "row\\n")
    print("ADD row")
elif "--check" in sys.argv and "row\\n" not in baseline.read_text():
    print("drift")
    sys.exit(1)
print("clean")
'''

TOOLS = [
    ("manifest", "update_feature_guard_manifest.py",
     "feature-guard-manifest.tsv"),
    ("capabilities", "update_capability_baseline.py",
     "capability-baseline.txt"),
    ("strings", "update_string_baseline.py", "string-baseline.txt"),
]


def make_root(blocked=False, guard_exit=0, parse_error=False,
              guard_touches_baseline=False):
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    (root / "tools").mkdir()
    # slice11: lock-pin check needs a clean Cargo.lock.
    (root / "Cargo.lock").write_text(
        '[[package]]\nname = "prettyplease"\n'
        'version = "0.2.37"\n')
    for label, script, baseline in TOOLS:
        (root / "tools" / script).write_text(FAKE.format(
            label=label, baseline=f"tools/{baseline}"))
        (root / "tools" / baseline).write_text("# header\n")
    touch = ("printf 'parallel\\n' >> "
             "tools/string-baseline.txt\n"
             if guard_touches_baseline else "")
    (root / "tools" / "check-feature-guard.sh").write_text(
        f"#!/bin/sh\necho guard-ran\n{touch}exit {guard_exit}\n")
    if blocked:
        (root / "BLOCKED").write_text("x")
    if parse_error:
        (root / "PARSE_ERROR").write_text("x")
    return tmp, root


def run(root, *extra):
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), *extra],
        capture_output=True, text=True)
    return proc.returncode, proc.stdout, proc.stderr


def test_write_fixes_drift_and_reports_push_include():
    tmp, root = make_root()
    code, out, _ = run(root)
    assert code == 0, out
    assert "guard-ran" in out and "Prepush guard OK" in out
    for _, _, baseline in TOOLS:
        assert baseline in out.split("PUSH INCLUDE")[1]
        assert "row" in (root / "tools" / baseline).read_text()
    # Second run: stable, no changes reported.
    code, out, _ = run(root)
    assert code == 0 and "PUSH INCLUDE" not in out
    tmp.cleanup()


def test_check_writes_nothing_and_fails_on_drift():
    tmp, root = make_root()
    code, out, _ = run(root, "--check")
    assert code == 1
    for _, _, baseline in TOOLS:
        assert "row" not in (root / "tools" / baseline).read_text()
    tmp.cleanup()


def test_blocked_never_auto_blessed_and_guard_skipped():
    tmp, root = make_root(blocked=True)
    code, out, err = run(root)
    assert code == 1
    assert "BLOCKED" in out and "auto-blessed" in err
    assert "guard-ran" not in out
    tmp.cleanup()


def test_guard_failure_fails_prepush():
    tmp, root = make_root(guard_exit=1)
    code, out, err = run(root)
    assert code == 1 and "do not push" in err
    tmp.cleanup()


def test_json_report():
    tmp, root = make_root()
    code, out, _ = run(root, "--json")
    report = json.loads(out)
    assert code == 0 and report["ok"] is True
    assert len(report["changed_files"]) == 3
    assert report["guard_exit"] == 0
    tmp.cleanup()



def test_parse_error_is_tooling_not_removal():
    tmp, root = make_root(parse_error=True)
    code, out, err = run(root)
    assert code == 2, (code, out, err)
    assert "update tool error" in err
    assert "possible feature" not in err
    assert "guard-ran" not in out
    tmp.cleanup()


def test_check_reports_parallel_change_not_update():
    # Baselines already clean, then a "parallel slice"
    # edits one while the guard runs: --check wrote
    # nothing, so it must not claim it updated anything.
    tmp, root = make_root(guard_touches_baseline=True)
    code, out, _ = run(root)  # write mode: drift fixed
    assert code == 0, out
    code, out, _ = run(root, "--check")
    assert code == 0, out
    assert "BASELINES CHANGED DURING CHECK" in out
    assert "string-baseline.txt" in out
    assert "PUSH INCLUDE" not in out
    tmp.cleanup()

if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print(f"{len(tests)}/{len(tests)} pass")
