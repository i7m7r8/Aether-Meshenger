#!/usr/bin/env python3
"""Version bump + release-consistency guard.

Why: the release version lives in six places that nothing
cross-checked — workspace `Cargo.toml`, the Android
manifest (`versionName`/`versionCode`), `Cargo.lock`'s
workspace packages, the bundled changelog's top entry,
`docs/releases/v<version>.md`, and both READMEs. CI only
compared the git tag against the manifest, so a bump that
forgot one file shipped an APK whose in-app "What's new",
update manifest, and docs disagreed — and the release job
was gated on `refs/tags/v2.`, so a v3 tag would silently
never publish at all.

    python3 tools/bump_version.py --check
    python3 tools/bump_version.py patch \
        --notes-en "Fixed X." --notes-bn "X ঠিক হয়েছে।"
    python3 tools/bump_version.py minor --notes-en ... --notes-bn ...
    python3 tools/bump_version.py 2.1.0 --notes-en ... --notes-bn ...

`tools/version-baseline.txt` is the recorded truth
(version + versionCode). `--check` (wired into
tools/check-feature-guard.sh) fails if any source drifts
from it, if the release notes file is missing or lacks a
Bengali side, if changelog entries are not strictly
descending, if the workflow release trigger is pinned
to one major version again, or if the reused-release-tag
guard is removed / asset upload regains --clobber.

A bump refuses a version that is not greater than the
current one, refuses a versionCode that does not increase
(default: +1), and refuses to invent release notes: pass
matching `--notes-en`/`--notes-bn` bullets, or pass
`--allow-pending-notes` to bump versions only — the tree
then fails `--check` until a human writes the notes,
which is the point. Writes are all-or-nothing: every
file is validated first and restored on any error.

Exit 0 clean/bumped, 1 drift or refused bump, 2 usage or
parse error.
"""

import argparse
import json
import re
import sys
from pathlib import Path

BASELINE = "tools/version-baseline.txt"
CARGO_TOML = "Cargo.toml"
CARGO_LOCK = "Cargo.lock"
MANIFEST = "crates/aether-app/android/AndroidManifest.xml"
CHANGELOG = "crates/aether-app/src/changelog_app.rs"
READMES = ("README.md", "README.bn.md")
WORKFLOWS = (".github/workflows/rust-ci.yml",
             "docs/rust-ci-workflow.yml")
# Android refuses install-over at or below the last Kotlin
# release (v1.2.1 = code 13); keep the floor forever.
MIN_VERSION_CODE = 14

SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def parse_semver(text):
    match = SEMVER.match(text or "")
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def read(root, rel):
    path = root / rel
    return path.read_text(encoding="utf-8") if path.is_file() else None


def parse_baseline(text):
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or key.strip() in values:
            return None
        values[key.strip()] = value.strip()
    if set(values) != {"version", "version_code"}:
        return None
    if parse_semver(values["version"]) is None:
        return None
    if not values["version_code"].isdigit():
        return None
    return values["version"], int(values["version_code"])


def workspace_members(cargo_toml):
    block = re.search(r"members\s*=\s*\[(.*?)\]", cargo_toml, re.S)
    if not block:
        return []
    return [Path(p).name for p in re.findall(r'"([^"]+)"', block.group(1))]


def check(root):
    """Return (problems, version, version_code)."""
    problems = []
    baseline_text = read(root, BASELINE)
    if baseline_text is None:
        return [f"missing {BASELINE}"], None, None
    parsed = parse_baseline(baseline_text)
    if parsed is None:
        return [f"malformed {BASELINE}"], None, None
    version, code = parsed
    if code < MIN_VERSION_CODE:
        problems.append(
            f"version_code {code} below floor {MIN_VERSION_CODE} "
            "(must exceed Kotlin v1.2.1 = 13)")

    cargo = read(root, CARGO_TOML) or ""
    match = re.search(
        r"\[workspace\.package\][^\[]*?^version\s*=\s*\"([^\"]+)\"",
        cargo, re.S | re.M)
    if not match:
        problems.append("workspace version not found in Cargo.toml")
    elif match.group(1) != version:
        problems.append(
            f"Cargo.toml version {match.group(1)} != baseline {version}")

    manifest = read(root, MANIFEST) or ""
    name = re.search(r'android:versionName="([^"]+)"', manifest)
    mcode = re.search(r'android:versionCode="(\d+)"', manifest)
    if not name or name.group(1) != version:
        problems.append(
            f"AndroidManifest versionName "
            f"{name.group(1) if name else 'missing'} != {version}")
    if not mcode or int(mcode.group(1)) != code:
        problems.append(
            f"AndroidManifest versionCode "
            f"{mcode.group(1) if mcode else 'missing'} != {code}")

    lock = read(root, CARGO_LOCK) or ""
    lock_versions = dict(re.findall(
        r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"', lock))
    for member in workspace_members(cargo):
        if lock_versions.get(member) != version:
            problems.append(
                f"Cargo.lock {member} "
                f"{lock_versions.get(member, 'missing')} != {version} "
                "(run cargo update -w or tools/bump_version.py)")

    changelog = read(root, CHANGELOG) or ""
    entries = re.findall(r'^\s*version:\s*"([^"]+)",', changelog, re.M)
    if not entries:
        problems.append("no changelog entries found")
    else:
        if entries[0] != version:
            problems.append(
                f"changelog top entry {entries[0]} != {version} "
                "(release notes for this version are owed)")
        tuples = [parse_semver(e) for e in entries]
        if any(t is None for t in tuples):
            problems.append("changelog entry with malformed version")
        elif any(a <= b for a, b in zip(tuples, tuples[1:])):
            problems.append("changelog entries not strictly descending")

    notes_rel = f"docs/releases/v{version}.md"
    notes = read(root, notes_rel)
    if notes is None:
        problems.append(f"missing release notes {notes_rel}")
    else:
        if notes.count("<!-- bn -->") != 1:
            problems.append(f"{notes_rel} must contain exactly one "
                            "<!-- bn --> marker")
        else:
            en, bn = notes.split("<!-- bn -->")
            en_bullets = [l for l in en.splitlines()
                          if l.startswith("- ") and len(l) > 2]
            bn_bullets = [l for l in bn.splitlines()
                          if l.startswith("- ") and len(l) > 2]
            if not en_bullets or len(en_bullets) != len(bn_bullets):
                problems.append(
                    f"{notes_rel} EN/BN bullet counts "
                    f"{len(en_bullets)}/{len(bn_bullets)} "
                    "(both sides, same count, no empty notes)")

    for readme in READMES:
        text = read(root, readme) or ""
        found = re.search(r"version (\d+\.\d+\.\d+),", text)
        if not found or found.group(1) != version:
            problems.append(
                f"{readme} version "
                f"{found.group(1) if found else 'missing'} != {version}")

    for workflow in WORKFLOWS:
        text = read(root, workflow)
        if text is None:
            problems.append(f"missing {workflow}")
            continue
        if re.search(r"startsWith\(github\.ref, 'refs/tags/v\d", text):
            problems.append(
                f"{workflow} release trigger pinned to one major "
                "version; a later major tag would never publish")
        if "startsWith(github.ref, 'refs/tags/v')" not in text:
            problems.append(
                f"{workflow} release job not gated on version tags")
        if 'tags: ["v*"]' not in text:
            problems.append(
                f"{workflow} tag trigger not v*; a later major "
                "tag would never start CI")
        # Published versions are immutable: the tag-reuse
        # guard must stay, and asset upload must never clobber.
        if "Refuse reused release tag" not in text:
            problems.append(
                f"{workflow} missing reused-release-tag guard; "
                "re-tagging could replace published assets")
        if "--clobber" in text:
            problems.append(
                f"{workflow} uses gh release upload --clobber; "
                "published release assets must be immutable")
    return problems, version, code


def rust_escape(text):
    return text.replace("\\", "\\\\").replace('"', '\\"')


def bump(root, target, new_code, notes_en, notes_bn, allow_pending):
    problems, version, code = check(root)
    # A pending-notes tree may be bumped again only after the
    # notes land; any other drift must be fixed first so the
    # bump never papers over an inconsistent tree.
    blocking = [p for p in problems
                if "changelog top entry" not in p
                and "release notes" not in p]
    if version is None or blocking:
        return blocking or problems, None
    current = parse_semver(version)
    if target == "patch":
        new = (current[0], current[1], current[2] + 1)
    elif target == "minor":
        new = (current[0], current[1] + 1, 0)
    elif target == "major":
        new = (current[0] + 1, 0, 0)
    else:
        new = parse_semver(target)
        if new is None:
            return [f"malformed target version {target!r}"], None
    if new <= current:
        return [f"refusing non-increasing bump {version} -> "
                f"{'.'.join(map(str, new))}"], None
    new_version = ".".join(map(str, new))
    if new_code is None:
        new_code = code + 1
    if new_code <= code:
        return [f"refusing versionCode {code} -> {new_code} "
                "(must increase or Android/update ordering breaks)"], None
    if bool(notes_en) != bool(notes_bn) or len(notes_en) != len(notes_bn):
        return ["--notes-en and --notes-bn need the same bullet count"], None
    if not notes_en and not allow_pending:
        return ["refusing to invent release notes: pass matching "
                "--notes-en/--notes-bn bullets, or "
                "--allow-pending-notes (tree then fails --check "
                "until notes are written)"], None
    notes_rel = f"docs/releases/v{new_version}.md"
    if (root / notes_rel).exists():
        return [f"{notes_rel} already exists"], None

    edits = {}

    def sub(rel, pattern, repl, count=1, flags=0):
        text = edits.get(rel, read(root, rel))
        if text is None:
            raise ValueError(f"missing {rel}")
        new_text, made = re.subn(pattern, repl, text, count=count,
                                 flags=flags)
        if made == 0:
            raise ValueError(f"pattern not found in {rel}: {pattern}")
        edits[rel] = new_text

    try:
        edits[BASELINE] = (
            "# Recorded release truth. tools/bump_version.py owns\n"
            "# this file; --check fails if any version source\n"
            "# drifts from it. Never lower either value.\n"
            f"version={new_version}\nversion_code={new_code}\n")
        sub(CARGO_TOML,
            r"(\[workspace\.package\][^\[]*?^version\s*=\s*\")[^\"]+(\")",
            rf"\g<1>{new_version}\g<2>", flags=re.S | re.M)
        sub(MANIFEST, r'(android:versionName=")[^"]+(")',
            rf"\g<1>{new_version}\g<2>")
        sub(MANIFEST, r'(android:versionCode=")\d+(")',
            rf"\g<1>{new_code}\g<2>")
        cargo = read(root, CARGO_TOML) or ""
        for member in workspace_members(cargo):
            sub(CARGO_LOCK,
                rf'(\[\[package\]\]\nname = "{re.escape(member)}"\n'
                rf'version = ")[^"]+(")',
                rf"\g<1>{new_version}\g<2>")
        for readme in READMES:
            sub(readme, r"version \d+\.\d+\.\d+,",
                f"version {new_version},")
        if notes_en:
            en_lines = "\n".join(
                f'        "{rust_escape(n)}",' for n in notes_en)
            bn_lines = "\n".join(
                f'        "{rust_escape(n)}",' for n in notes_bn)
            entry = (
                "pub const RELEASE_NOTES: &[ReleaseNotes] = "
                "&[ReleaseNotes {\n"
                f'    version: "{new_version}",\n'
                f"    en: &[\n{en_lines}\n    ],\n"
                f"    bn: &[\n{bn_lines}\n    ],\n"
                "}, ReleaseNotes {")
            sub(CHANGELOG,
                r"pub const RELEASE_NOTES: &\[ReleaseNotes\] = "
                r"&\[ReleaseNotes \{",
                entry.replace("\\", "\\\\"))
            edits[notes_rel] = (
                f"# AetherMesh {new_version}\n\n"
                + "\n".join(f"- {n}" for n in notes_en)
                + "\n\n<!-- bn -->\n\n"
                + f"# AetherMesh {new_version}\n\n"
                + "\n".join(f"- {n}" for n in notes_bn) + "\n")
    except ValueError as error:
        return [str(error)], None

    originals = {rel: read(root, rel) for rel in edits}
    try:
        for rel, text in edits.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
    except OSError as error:
        for rel, text in originals.items():
            path = root / rel
            if text is None:
                path.unlink(missing_ok=True)
            else:
                path.write_text(text, encoding="utf-8")
        return [f"write failed, rolled back: {error}"], None
    return [], (version, code, new_version, new_code, sorted(edits))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", nargs="?",
                        help="patch | minor | major | X.Y.Z")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--code", type=int,
                        help="explicit versionCode (must increase)")
    parser.add_argument("--notes-en", action="append", default=[])
    parser.add_argument("--notes-bn", action="append", default=[])
    parser.add_argument("--allow-pending-notes", action="store_true")
    parser.add_argument("--root", default=".")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    root = Path(args.root)

    if args.check or not args.target:
        problems, version, code = check(root)
        if args.json:
            print(json.dumps({"version": version,
                              "version_code": code,
                              "problems": problems}))
        elif problems:
            for problem in problems:
                print(f"VERSION GUARD: {problem}")
        else:
            print(f"version guard OK: {version} (code {code})")
        return 1 if problems else 0

    problems, result = bump(root, args.target, args.code,
                            args.notes_en, args.notes_bn,
                            args.allow_pending_notes)
    if problems:
        for problem in problems:
            print(f"VERSION BUMP REFUSED: {problem}")
        return 1
    old_v, old_c, new_v, new_c, files = result
    print(f"bumped {old_v} (code {old_c}) -> {new_v} (code {new_c})")
    print("PUSH INCLUDE: " + " ".join(files))
    if args.allow_pending_notes and not args.notes_en:
        print("PENDING: changelog entry + "
              f"docs/releases/v{new_v}.md still owed; "
              "--check fails until they land")
    else:
        print(f"next: tag v{new_v} after CI green; release job "
              "publishes APK + delta + update manifest")
    return 0


if __name__ == "__main__":
    sys.exit(main())
