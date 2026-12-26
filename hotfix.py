"""One-shot: Nostr event signatures must be BIP-340 over the event id (prehash), not SHA-256(id)."""
import base64
import gzip
import subprocess
import sys

BLOB = (
    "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"
    "DwAA"
)

patch = gzip.decompress(base64.b64decode(BLOB))
res = subprocess.run(["git", "apply", "--index", "-"], input=patch)
sys.exit(res.returncode)
