#!/usr/bin/env python3
"""Auto-update tools/feature-guard-manifest.tsv — safely.

The manifest gives every feature source file a line floor
(50% of its size when added) so a parallel slice cannot
stub/gut a feature silently (tools/check-feature-guard.sh).
Keeping it current by hand does not scale: new feature files
land without a row (unprotected) and grown files keep a
stale, weak floor. This tool does the mechanical part while
refusing to bless a deletion:

  SAFE (applied by --write, no questions asked)
    ADD    a new in-scope file (>= 20 lines, no tombstone
           marker) at floor = lines // 2.
    RAISE  an existing floor to lines // 2 once it has gone
           stale (below 40% of the current size), so the
           guard stays strong without manifest churn on
           every small edit (ratchet up only).

  BLOCKED (never applied silently; --write refuses the
  whole run, all-or-nothing, so a manifest is never
  partially blessed)
    - a guarded file below its floor (stubbed/gutted, or a
      legitimate split/refactor);
    - a guarded file missing from disk;
    - a new in-scope file under 20 lines or containing a
      tombstone/prototype marker (same list as the guard);
    - an existing guarded file containing such a marker.

  EXPLICIT OVERRIDE (legitimate split/removal only)
    --allow-lower=PATH   lower that one floor to lines//2
    --allow-remove=PATH  drop that one row
    Both require --reason="..." and are recorded as a
    dated comment in the manifest header, so the deletion
    is explicit and reviewable in the diff — the same
    review point the manifest always required, now with
    the arithmetic done for you. Stub/marker files cannot
    be overridden; allowlisting one is a manual edit of
    the guard script, on purpose.

Usage:
  update_feature_guard_manifest.py            # dry-run report
  update_feature_guard_manifest.py --check    # exit 1 on drift
  update_feature_guard_manifest.py --write    # apply safe changes
  update_feature_guard_manifest.py --write \
      --allow-lower=crates/x/src/y.rs \
      --reason="split into y.rs + z.rs"

Exit codes: 0 clean/written, 1 drift or blocked, 2 usage
or manifest parse error. Line counts match the guard's
`wc -l` (newline count). The manifest is rewritten
atomically and only if it did not change under us
(parallel slices share this tree).
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

MANIFEST_REL = "tools/feature-guard-manifest.tsv"
MIN_NEW_LINES = 20
# Same marker list as tools/check-feature-guard.sh check 3
# (keep in sync: a file this tool auto-adds must not be one
# the shell guard then rejects). Present-only by design —
# a marker in a comment/string blocks too, matching the
# shell grep; see docs/audit/feature-tombstone-guard.md.
MARKERS = re.compile(
    r"tombstone overwrites legacy|tombstone stub|"
    r"intentionally removed|online-only stub|feature removed|"
    r"not implemented yet|not yet implemented|TODO: implement|"
    r"TODO: send media via relay|TODO: real QR scan|"
    r"TODO: real BLE scan|TODO: real WiFi-Direct discovery|"
    r"TODO: wire real relay upload|TODO: verify with real STUN|"
    r"unimplemented!|todo!|stub implementation|stub impl|"
    r"placeholder implementation|dummy implementation|"
    r"fake implementation|mock implementation",
    re.IGNORECASE,
)
# Intentional tombstones, mirroring the guard allowlist.
ALLOWLIST = {
    "crates/aether-messaging/src/store_forward.rs",
    "crates/aether-messaging/src/mesh_sync.rs",
    "crates/aether-messaging/src/mesh_vpn.rs",
    "crates/aether-app/src/mailbox_map_app.rs",
    "crates/aether-app/src/story_dht_health_app.rs",
    "crates/aether-app/src/plugin_app.rs",
    "crates/aether-app/ui/main.slint",
}
# In-scope source trees: Rust modules, Slint UI, Java glue.
SCOPE_GLOBS = (
    "crates/*/src/**/*.rs",
    "crates/*/ui/*.slint",
    "crates/*/android/java/**/*.java",
)


def allowlisted(rel):
    return rel in ALLOWLIST or (
        rel.startswith("crates/") and rel.endswith("/src/main.rs")
    )


def line_count(path):
    """Newline count, identical to the guard's `wc -l`."""
    with open(path, "rb") as fh:
        return fh.read().count(b"\n")


def has_marker(path):
    text = path.read_text(encoding="utf-8", errors="ignore")
    return MARKERS.search(text) is not None


def discover(root):
    found = set()
    for pattern in SCOPE_GLOBS:
        for path in root.glob(pattern):
            if path.is_file():
                found.add(path.relative_to(root).as_posix())
    return {rel for rel in found if not allowlisted(rel)}


def parse_manifest(text):
    """Return (header_lines, {path: floor}); raise ValueError."""
    header, rows = [], {}
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith("#"):
            if rows:
                raise ValueError(
                    f"manifest line {lineno}: comment/blank after rows"
                )
            header.append(line)
            continue
        parts = line.split("\t")
        if len(parts) != 2 or not parts[1].isdigit():
            raise ValueError(f"manifest line {lineno}: malformed {line!r}")
        rel, floor = parts[0], int(parts[1])
        if rel in rows:
            raise ValueError(f"manifest line {lineno}: duplicate {rel}")
        if allowlisted(rel):
            raise ValueError(f"manifest line {lineno}: allowlisted {rel}")
        rows[rel] = floor
    return header, rows


def plan(root, rows, allow_lower, allow_remove):
    """Classify every path. Returns (actions, blocked).

    actions: list of dicts {kind, path, old, new, lines}
    blocked: list of dicts {path, why}
    """
    actions, blocked = [], []
    on_disk = discover(root)
    for rel in sorted(on_disk - set(rows)):
        path = root / rel
        lines = line_count(path)
        if lines < MIN_NEW_LINES:
            blocked.append({
                "path": rel,
                "why": f"new file only {lines} lines "
                       f"(< {MIN_NEW_LINES}); suspect stub, "
                       "not auto-added",
            })
        elif has_marker(path):
            blocked.append({
                "path": rel,
                "why": "new file contains tombstone/prototype "
                       "marker; not auto-added",
            })
        else:
            actions.append({"kind": "add", "path": rel, "old": None,
                            "new": lines // 2, "lines": lines})
    for rel in sorted(rows):
        floor = rows[rel]
        path = root / rel
        if rel not in on_disk:
            if rel in allow_remove:
                actions.append({"kind": "remove", "path": rel,
                                "old": floor, "new": None, "lines": 0})
            else:
                blocked.append({
                    "path": rel,
                    "why": "guarded file missing from disk; "
                           "restore it or --allow-remove with "
                           "--reason",
                })
            continue
        lines = line_count(path)
        if has_marker(path):
            blocked.append({
                "path": rel,
                "why": "guarded file contains tombstone/prototype "
                       "marker; refusing to bless",
            })
        elif lines < floor:
            if rel in allow_lower and lines >= MIN_NEW_LINES:
                actions.append({"kind": "lower", "path": rel,
                                "old": floor, "new": lines // 2,
                                "lines": lines})
            else:
                blocked.append({
                    "path": rel,
                    "why": f"below floor ({lines} lines, floor "
                           f"{floor}); restore it or "
                           "--allow-lower with --reason if this "
                           "was a legitimate split",
                })
        elif lines * 2 > floor * 5:  # floor < 40% of current
            actions.append({"kind": "raise", "path": rel,
                            "old": floor, "new": lines // 2,
                            "lines": lines})
    for rel in sorted((allow_lower | allow_remove) - set(rows)):
        blocked.append({
            "path": rel,
            "why": "override names a path with no manifest row",
        })
    return actions, blocked


def render(header, rows, actions, reason, today):
    new_rows = dict(rows)
    notes = []
    for action in actions:
        if action["kind"] == "remove":
            del new_rows[action["path"]]
            notes.append(
                f"# manifest-update {today}: remove "
                f"{action['path']} (floor {action['old']}) "
                f"reason: {reason}"
            )
        else:
            new_rows[action["path"]] = action["new"]
            if action["kind"] == "lower":
                notes.append(
                    f"# manifest-update {today}: lower "
                    f"{action['path']} {action['old']}->"
                    f"{action['new']} reason: {reason}"
                )
    lines = list(header) + notes
    lines += [f"{rel}\t{new_rows[rel]}" for rel in sorted(new_rows)]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Safely auto-update the feature-guard manifest."
    )
    parser.add_argument("--root", default=str(Path(__file__).resolve().parent.parent),
                        help="repo root (default: parent of tools/)")
    parser.add_argument("--check", action="store_true",
                        help="report only; exit 1 if drift/blocked")
    parser.add_argument("--write", action="store_true",
                        help="apply safe changes atomically")
    parser.add_argument("--allow-lower", action="append", default=[],
                        metavar="PATH",
                        help="lower one floor (needs --reason)")
    parser.add_argument("--allow-remove", action="append", default=[],
                        metavar="PATH",
                        help="remove one row (needs --reason)")
    parser.add_argument("--reason", default="",
                        help="why a lower/remove is legitimate")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable report")
    args = parser.parse_args(argv)

    if args.check and args.write:
        parser.error("--check and --write are mutually exclusive")
    overrides = set(args.allow_lower) | set(args.allow_remove)
    if overrides and not args.reason.strip():
        parser.error("--allow-lower/--allow-remove require --reason")
    if set(args.allow_lower) & set(args.allow_remove):
        parser.error("a path cannot be both lowered and removed")

    root = Path(args.root).resolve()
    manifest = root / MANIFEST_REL
    try:
        original = manifest.read_bytes()
        header, rows = parse_manifest(original.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"manifest error: {exc}", file=sys.stderr)
        return 2
    digest = hashlib.sha256(original).hexdigest()

    actions, blocked = plan(
        root, rows, set(args.allow_lower), set(args.allow_remove)
    )

    def report(written):
        if args.json:
            print(json.dumps({
                "actions": actions, "blocked": blocked,
                "rows": len(rows), "written": written,
            }, indent=2, sort_keys=True))
            return
        for a in actions:
            if a["kind"] == "add":
                print(f"ADD    {a['path']}  floor {a['new']} "
                      f"({a['lines']} lines)")
            elif a["kind"] == "remove":
                print(f"REMOVE {a['path']}  (floor {a['old']})")
            else:
                print(f"{a['kind'].upper():6} {a['path']}  "
                      f"floor {a['old']} -> {a['new']} "
                      f"({a['lines']} lines)")
        for b in blocked:
            print(f"BLOCKED {b['path']}: {b['why']}")
        state = "written" if written else (
            "clean" if not actions and not blocked else "drift"
        )
        print(f"manifest: {len(rows)} rows, {len(actions)} "
              f"action(s), {len(blocked)} blocked — {state}")

    if blocked:
        report(written=False)
        if args.write:
            print("refusing to write: resolve BLOCKED entries "
                  "first (all-or-nothing)", file=sys.stderr)
        return 1
    if not actions:
        report(written=False)
        return 0
    if not args.write:
        report(written=False)
        print("run with --write to apply", file=sys.stderr)
        return 1

    today = datetime.date.today().isoformat()
    text = render(header, rows, actions, args.reason.strip(), today)
    # Parallel slices share this tree: never clobber a
    # manifest that changed while we were planning.
    if hashlib.sha256(manifest.read_bytes()).hexdigest() != digest:
        print("manifest changed under us; re-run", file=sys.stderr)
        return 1
    fd, tmp = tempfile.mkstemp(dir=manifest.parent,
                               prefix=".feature-guard-manifest.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, manifest.stat().st_mode)
        os.replace(tmp, manifest)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    report(written=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
