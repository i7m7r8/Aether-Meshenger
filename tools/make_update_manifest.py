#!/usr/bin/env python3
"""Generate aether-update.json + sha256sums for a GitHub Release.

Usage: make_update_manifest.py TAG VERSION_CODE VERSION_NAME CHANGELOG_FILE ASSET...
Each ASSET is a local file; delta files (*.aedelta) are matched to their APK
by stripping the suffix. URLs are tag-pinned GitHub release download URLs.
Previous-release info for deltas comes from env DELTA_FROM_VERSION_CODE and
per-ABI env DELTA_FROM_SHA256_<ABI with - and . as _> (set by CI).

The changelog file is bilingual: an English section followed by a
line containing only `<!-- bn -->` and the Bengali section. The
manifest carries them as `changelog` (EN) and `changelogBn` (BN);
a file without the marker is English-only (changelogBn empty, the
client falls back to English).
"""
import hashlib
import json
import os
import re
import sys

REPO = "i7m7r8/Aether-Meshenger"
ABIS = ("arm64-v8a",)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main(argv):
    tag, version_code, version_name, changelog_file = argv[1:5]
    files = argv[5:]
    changelog = ""
    changelog_bn = ""
    if changelog_file and os.path.exists(changelog_file):
        text = open(changelog_file, encoding="utf-8").read()
        parts = text.split("<!-- bn -->", 1)
        changelog = parts[0].strip()
        if len(parts) == 2:
            changelog_bn = parts[1].strip()

    def url(name):
        return f"https://github.com/{REPO}/releases/download/{tag}/{name}"

    assets = []
    sums = []
    by_name = {os.path.basename(f): f for f in files}
    for name, path in sorted(by_name.items()):
        sums.append(f"{sha256(path)}  {name}")
        if not name.endswith(".apk"):
            continue
        m = re.search(r"-(arm64-v8a|armeabi-v7a|x86_64|x86|universal)\.apk$", name)
        if m is None:
            raise SystemExit(f"APK {name} has no recognised ABI suffix; refusing silent drop")
        abi = m.group(1)
        if any(a["abi"] == abi for a in assets):
            raise SystemExit(f"duplicate ABI asset {abi}")
        entry = {
            "abi": abi,
            "file": name,
            "size": os.path.getsize(path),
            "sha256": sha256(path),
            "url": url(name),
            "delta": None,
        }
        delta_name = name[: -len(".apk")] + ".aedelta"
        if delta_name in by_name:
            env_key = "DELTA_FROM_SHA256_" + abi.replace("-", "_").replace(".", "_")
            from_code = os.environ.get("DELTA_FROM_VERSION_CODE", "")
            from_sha = os.environ.get(env_key, "")
            if not from_code.isdigit() or len(from_sha) != 64:
                raise SystemExit(
                    f"delta {delta_name} without valid "
                    "DELTA_FROM_VERSION_CODE/DELTA_FROM_SHA256; "
                    "refusing to publish an unusable delta"
                )
            entry["delta"] = {
                "file": delta_name,
                "size": os.path.getsize(by_name[delta_name]),
                "url": url(delta_name),
                "fromVersionCode": int(from_code),
                "fromSha256": from_sha,
            }
        assets.append(entry)

    manifest = {
        "applicationId": "com.aethermesh.p2p.qzkxvm",
        "versionCode": int(version_code),
        "versionName": version_name,
        "tag": tag,
        "changelog": changelog,
        "changelogBn": changelog_bn,
        "assets": assets,
    }
    with open("aether-update.json", "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)
    with open("sha256sums.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(sums)) + "\n")
    print(json.dumps(manifest, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
