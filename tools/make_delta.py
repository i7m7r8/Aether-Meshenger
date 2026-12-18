#!/usr/bin/env python3
"""Create an Aether delta patch (AEDLT001) from an old APK to a new APK.

Content-defined chunking (gear hash) finds unchanged regions even when
offsets shift (dex growth moves stored native libs). The patch reconstructs
the new file byte-for-byte, so the APK v2/v3 signature stays valid. The app
verifies size + SHA-256 after applying and falls back to a full download on
any mismatch.

Format (gzip-compressed, big-endian):
  magic 8 bytes "AEDLT001"
  int64 new_size
  32 bytes new_sha256
  ops: 0x00 END
       0x01 COPY  int64 old_offset, int32 length
       0x02 DATA  int32 length, raw bytes
"""
import gzip
import hashlib
import struct
import sys

MIN_CHUNK = 8 * 1024
MAX_CHUNK = 128 * 1024
MASK = (1 << 15) - 1  # average ~32 KiB
GEAR = [((i * 2654435761) >> 8) & 0xFFFFFFFF for i in range(256)]


def chunks(data: bytes):
    """Yield (offset, length) content-defined chunks."""
    n = len(data)
    start = 0
    h = 0
    i = 0
    while i < n:
        h = ((h << 1) + GEAR[data[i]]) & 0xFFFFFFFF
        i += 1
        length = i - start
        if length >= MIN_CHUNK and (h & MASK) == 0 or length >= MAX_CHUNK:
            yield start, length
            start = i
            h = 0
    if start < n:
        yield start, n - start


def make_delta(old: bytes, new: bytes) -> bytes:
    index = {}
    for off, length in chunks(old):
        key = hashlib.sha256(old[off:off + length]).digest()
        index.setdefault(key, (off, length))

    ops = bytearray()
    literal = bytearray()
    copied = 0

    def flush_literal():
        if literal:
            ops.append(0x02)
            ops.extend(struct.pack(">i", len(literal)))
            ops.extend(literal)
            literal.clear()

    pending_copy = None  # [offset, length] coalescing adjacent copies
    for off, length in chunks(new):
        key = hashlib.sha256(new[off:off + length]).digest()
        hit = index.get(key)
        if hit is not None and hit[1] == length:
            if pending_copy and pending_copy[0] + pending_copy[1] == hit[0]:
                pending_copy[1] += length
            else:
                if pending_copy:
                    flush_literal()
                    ops.append(0x01)
                    ops.extend(struct.pack(">qi", pending_copy[0], pending_copy[1]))
                pending_copy = [hit[0], length]
            copied += length
        else:
            if pending_copy:
                flush_literal()
                ops.append(0x01)
                ops.extend(struct.pack(">qi", pending_copy[0], pending_copy[1]))
                pending_copy = None
            literal.extend(new[off:off + length])
    if pending_copy:
        flush_literal()
        ops.append(0x01)
        ops.extend(struct.pack(">qi", pending_copy[0], pending_copy[1]))
    flush_literal()
    ops.append(0x00)

    header = b"AEDLT001" + struct.pack(">q", len(new)) + hashlib.sha256(new).digest()
    return gzip.compress(header + bytes(ops), compresslevel=9, mtime=0), copied


def main(argv):
    if len(argv) != 4:
        print("usage: make_delta.py OLD NEW PATCH", file=sys.stderr)
        return 2
    old = open(argv[1], "rb").read()
    new = open(argv[2], "rb").read()
    patch, copied = make_delta(old, new)
    with open(argv[3], "wb") as f:
        f.write(patch)
    print(
        f"delta: old={len(old)} new={len(new)} patch={len(patch)} "
        f"copied_from_old={copied} ({copied * 100 // max(len(new),1)}% of new) "
        f"patch_is_{len(patch) * 100 // max(len(new),1)}%_of_full"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
