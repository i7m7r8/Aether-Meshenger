"""One-shot: apply the contact-request delivery + rustdoc fix patch."""
import base64
import gzip
import subprocess
import sys

BLOB = (
    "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"
)

raw = gzip.decompress(base64.b64decode(BLOB))
proc = subprocess.run(
    ["git", "apply", "--index", "-"],
    input=raw,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
)
if proc.returncode != 0:
    sys.stdout.buffer.write(proc.stdout)
    raise SystemExit(proc.returncode)
print("patch applied")
