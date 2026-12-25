from pathlib import Path


def sub(path, old, new):
    p = Path(path)
    s = p.read_text()
    n = s.count(old)
    if n != 1:
        raise SystemExit(f"{path}: expected 1 match, got {n}: {old[:60]!r}")
    p.write_text(s.replace(old, new))


# Rustdoc with -D warnings: public docs must not link to a private item.
sub(
    "crates/aether-crypto/src/ratchet.rs",
    "    /// Identifier of `encapsulation_key` (see [`pq_key_id`]).\n",
    "    /// Identifier of `encapsulation_key` (see `pq_key_id`).\n",
)
