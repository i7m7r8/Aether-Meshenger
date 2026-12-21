#!/usr/bin/env python3
"""One-command guard baseline drift fix + verify, pre-push.

Why: parallel feature slices keep adding a capability id,
an EN/BN string key, or a new source file without updating
the matching guard baseline. The drift is safe (pure adds /
floor raises) but CI's feature-guard job fails on it, and
the integrator had to remember three separate --write
commands before every snapshot push. Forgetting one burned
a whole CI cycle (e.g. whiteboard_rotation, 2026-12-19).

    python3 tools/prepush_guard.py           # fix + verify
    python3 tools/prepush_guard.py --check   # verify only

Default mode, in order:
  1. Run every baseline update tool with --write. Each tool
     applies only its SAFE changes (adds, floor raises) and
     refuses all-or-nothing on anything BLOCKED (a removal,
     a below-floor file, an untranslated string). This
     script never passes --allow-remove/--allow-lower: a
     blocked entry means a feature may have been removed,
     which needs a human decision and a recorded --reason,
     never an automatic bless.
  2. Repeat the pass until a full pass makes no change
     (parallel slices mutate this shared tree; a tool that
     reports "changed under us" is retried), at most
     MAX_PASSES times.
  3. Run tools/check-feature-guard.sh — the exact CI gate.
  4. Print which baseline files changed, so the integrator
     includes them in the push chunk (a fixed baseline that
     is not pushed still fails CI).

Exit 0 only if every baseline is clean AND the guard
passes. Exit 1 on blocked/drift/guard failure. Exit 2 on
usage, a missing tool, or an update tool parse error --
that is a tooling failure, not evidence a feature was
removed, and the report says so instead of crying removal.
"""

import argparse
import hashlib
import json
import subprocess
import sys
import tomllib
from pathlib import Path

MAX_PASSES = 5

# (label, update tool, baseline file it owns)
BASELINES = [
    ("manifest", "tools/update_feature_guard_manifest.py",
     "tools/feature-guard-manifest.tsv"),
    ("capabilities", "tools/update_capability_baseline.py",
     "tools/capability-baseline.txt"),
    ("strings", "tools/update_string_baseline.py",
     "tools/string-baseline.txt"),
]
GUARD = "tools/check-feature-guard.sh"
UI_WIRING = "tools/check_ui_wiring.py"  # slice11


def digest(path):
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def run(root, argv):
    proc = subprocess.run(
        argv, cwd=root, capture_output=True, text=True,
    )
    return proc.returncode, proc.stdout, proc.stderr


def tool_pass(root, write):
    """One pass over all update tools.

    Returns (results, changed) where results is a list of
    per-tool dicts and changed is True if any baseline file
    bytes differ from before the pass.
    """
    before = {rel: digest(root / rel) for _, _, rel in BASELINES}
    results = []
    for label, script, rel in BASELINES:
        mode = "--write" if write else "--check"
        code, out, err = run(
            root, [sys.executable, script, "--root", str(root), mode],
        )
        results.append({
            "label": label, "script": script, "baseline": rel,
            "exit": code, "stdout": out.strip(),
            "stderr": err.strip(),
        })
    changed = any(
        digest(root / rel) != before[rel] for _, _, rel in BASELINES
    )
    return results, changed


def lock_pin_errors(root):
    """bindgen/prettyplease/syn lock pins (CI265, CI516).

    bindgen 0.73.2 declares syn `>=2, <4` and prettyplease
    `>=0.2.7, <0.4`, but its code is syn-2 `ParseQuote`:
    prettyplease 0.3 (syn 3) breaks it, and so does the
    resolver flipping bindgen's own syn edge to 3.x while
    prettyplease stays 0.2.37 (syn 2) — CI516, after the
    p256/aes-gcm/hkdf/rand lock re-resolution. Neither pin
    is expressible in a manifest (both are transitive), so
    guard the lockfile directly: prettyplease must be
    0.2.37 and every bindgen that depends on prettyplease
    must resolve syn 2.x.
    """
    lock = root / "Cargo.lock"
    try:
        packages = tomllib.loads(lock.read_text())["package"]
    except (OSError, tomllib.TOMLDecodeError, KeyError) as exc:
        return [f"Cargo.lock unreadable for pin check: {exc}"]
    errors = []
    for pkg in packages:
        if pkg["name"] == "prettyplease" and pkg["version"] != "0.2.37":
            errors.append(
                f"prettyplease {pkg['version']} in Cargo.lock, "
                "must be 0.2.37 (syn-2; 0.3 breaks bindgen). "
                "Fix: cargo update -p "
                f"prettyplease@{pkg['version']} --precise 0.2.37"
            )
        if pkg["name"] == "bindgen":
            deps = pkg.get("dependencies", [])
            syn = [d for d in deps if d.startswith("syn ")]
            if "prettyplease" in deps and syn and not syn[0].startswith(
                "syn 2."
            ):
                errors.append(
                    f"bindgen {pkg['version']} resolves {syn[0]} "
                    "with prettyplease 0.2.37 (syn 2) — "
                    "parse_quote mismatch (CI516). Fix: edit "
                    "Cargo.lock bindgen syn edge back to "
                    "'syn 2.0.119' (inside its >=2, <4 range); "
                    "do not blanket cargo update."
                )
    return errors


def classify(results):
    """Split update-tool results into (blocked, errors).

    Exit 1 is the tools' drift/BLOCKED verdict. Any other
    nonzero exit (2 = usage/parse, a crash, ...) is a
    tooling error: it must not be reported as a possible
    feature removal, or the integrator chases a deletion
    that never happened.
    """
    blocked = [r for r in results if r["exit"] == 1]
    errors = [r for r in results if r["exit"] not in (0, 1)]
    return blocked, errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Fix guard baseline drift, then run the guard."
    )
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parent.parent),
        help="repo root (default: parent of tools/)",
    )
    parser.add_argument(
        "--check", action="store_true",
        help="verify only; write nothing, exit 1 on drift",
    )
    parser.add_argument(
        "--no-guard", action="store_true",
        help="skip the final check-feature-guard.sh run",
    )
    parser.add_argument("--json", action="store_true",
                        help="machine-readable report")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()

    missing = [script for _, script, _ in BASELINES
               if not (root / script).is_file()]
    if missing:
        if args.json:
            print(json.dumps({
                "ok": False, "check_only": args.check,
                "passes": [], "changed_files": [],
                "blocked": [], "errors": [
                    {"label": "prepush", "exit": 2,
                     "stdout": "",
                     "stderr": f"missing {script}"}
                    for script in missing],
                "guard_exit": None, "guard_output": "",
                "ui_wiring_exit": None, "ui_wiring_output": "",
            }, indent=2, sort_keys=True))
        else:
            for script in missing:
                print(f"prepush guard error: missing {script}",
                      file=sys.stderr)
        return 2

    start = {rel: digest(root / rel) for _, _, rel in BASELINES}
    passes = []
    blocked = []
    errors = []
    if args.check:
        results, _ = tool_pass(root, write=False)
        passes.append(results)
        blocked, errors = classify(results)
    else:
        for _ in range(MAX_PASSES):
            results, changed = tool_pass(root, write=True)
            passes.append(results)
            blocked, errors = classify(results)
            if blocked or errors or not changed:
                break
        else:
            blocked = blocked or [{
                "label": "prepush", "exit": 1,
                "stdout": "", "stderr":
                    f"baselines still changing after {MAX_PASSES} "
                    "passes (parallel slice mid-flight?); re-run",
            }]

    pin_errors = lock_pin_errors(root)
    if pin_errors:
        blocked = blocked + [{
            "label": "lock-pins", "exit": 1,
            "stdout": "", "stderr": "\n".join(pin_errors),
        }]

    # slice11: Slint callback<->handler + dead-property
    # check. Fixture roots without the UI file skip inside
    # the script; a missing script in a real tree is a
    # tooling error only when the UI file exists.
    ui_wiring_exit = None
    ui_wiring_out = ""
    if (root / UI_WIRING).is_file():
        ui_wiring_exit, out, err = run(
            root, [sys.executable, UI_WIRING, "--root", str(root)])
        ui_wiring_out = (out + err).strip()
        if ui_wiring_exit == 1:
            blocked = blocked + [{
                "label": "ui-wiring", "exit": 1,
                "stdout": ui_wiring_out, "stderr": "",
            }]
        elif ui_wiring_exit not in (0, None):
            errors = errors + [{
                "label": "ui-wiring", "exit": ui_wiring_exit,
                "stdout": "", "stderr": ui_wiring_out,
            }]

    guard_exit = None
    guard_out = ""
    if not args.no_guard and not blocked and not errors:
        if not (root / GUARD).is_file():
            guard_exit = 2
            guard_out = f"missing {GUARD}"
        else:
            # A parallel slice can add a capability/string/file
            # between the write passes and the guard run (seen
            # live 2026-12-19: clean 72/72, then guard found 2
            # new ids). On guard failure in write mode, try one
            # more write pass: if it changed a baseline, the
            # failure was fresh drift — re-run the guard. If
            # nothing changed, the failure is real (orphan,
            # tombstone, removal) and stands.
            for _ in range(MAX_PASSES):
                guard_exit, out, err = run(root, ["sh", GUARD])
                guard_out = (out + err).strip()
                if guard_exit == 0 or args.check:
                    break
                results, changed = tool_pass(root, write=True)
                passes.append(results)
                blocked, errors = classify(results)
                if blocked or errors:
                    break
                if not changed:
                    break

    changed_files = [
        rel for _, _, rel in BASELINES
        if digest(root / rel) != start[rel]
    ]
    ok = not blocked and not errors and guard_exit in (None, 0)
    # A missing guard script is a tooling error (exit 2),
    # same class as a missing update tool.
    tooling_error = bool(errors) or guard_exit == 2

    if args.json:
        print(json.dumps({
            "ok": ok, "check_only": args.check,
            "passes": passes, "changed_files": changed_files,
            "blocked": blocked, "errors": errors,
            "guard_exit": guard_exit, "guard_output": guard_out,
            "ui_wiring_exit": ui_wiring_exit,
            "ui_wiring_output": ui_wiring_out,
        }, indent=2, sort_keys=True))
        return 0 if ok else 2 if tooling_error else 1

    for i, results in enumerate(passes, 1):
        if len(passes) > 1:
            print(f"--- pass {i}")
        for r in results:
            for line in r["stdout"].splitlines():
                print(f"[{r['label']}] {line}")
            if r["exit"] != 0 and r["stderr"]:
                for line in r["stderr"].splitlines():
                    print(f"[{r['label']}] {line}", file=sys.stderr)
    if errors:
        print("PREPUSH GUARD: update tool error (parse/usage/"
              "crash) -- this is NOT evidence a feature was "
              "removed. Fix the tool input named above; do "
              "not push.", file=sys.stderr)
        return 2
    if pin_errors:
        for line in pin_errors:
            print(f"[lock-pins] {line}", file=sys.stderr)
        print("PREPUSH GUARD: BLOCKED — Cargo.lock pin drift "
              "(bindgen/prettyplease/syn); fix above, do not push.",
              file=sys.stderr)
        return 1
    if ui_wiring_exit == 1:
        print(ui_wiring_out, file=sys.stderr)
        print("PREPUSH GUARD: BLOCKED — UI wiring violations "
              "above; fix or retire explicitly, do not push.",
              file=sys.stderr)
        return 1
    if blocked:
        print("PREPUSH GUARD: BLOCKED — a baseline entry vanished "
              "or a value is invalid. That is a possible feature "
              "removal: restore it, or retire it explicitly with "
              "the tool's --allow-remove/--allow-lower + --reason. "
              "Nothing was auto-blessed.", file=sys.stderr)
        return 1
    if guard_out:
        print(guard_out)
    if guard_exit not in (None, 0):
        print("PREPUSH GUARD: feature guard failed — do not push.",
              file=sys.stderr)
        return 2 if guard_exit == 2 else 1
    if changed_files and args.check:
        # --check writes nothing, so a changed baseline was
        # edited under us by a parallel slice while the
        # (slow) guard ran. Say that plainly: claiming the
        # check "updated" it sends the integrator hunting
        # for a write that never happened. Re-run to verify
        # the new bytes, and include the file if it is part
        # of the round being pushed.
        print("BASELINES CHANGED DURING CHECK (parallel "
              "slice? re-run to verify): "
              + ", ".join(changed_files))
    elif changed_files:
        print("PUSH INCLUDE (baselines updated): "
              + ", ".join(changed_files))
    print("Prepush guard OK — safe to push"
          + (" (check only, nothing written)" if args.check else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
