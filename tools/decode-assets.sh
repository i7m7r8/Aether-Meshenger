#!/bin/sh
# Snapshot pushes are UTF-8 only; binary assets ship base64 and decode here.
set -eu
cd "$(dirname "$0")/.."
find tools/assets-b64 -name '*.b64' | while read -r f; do
  out=${f#tools/assets-b64/}; out=${out%.b64}
  mkdir -p "$(dirname "$out")"
  base64 -d "$f" > "$out"
done
echo "assets decoded"
