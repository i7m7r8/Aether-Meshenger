from pathlib import Path


def sub(path, old, new):
    p = Path(path)
    s = p.read_text()
    n = s.count(old)
    if n != 1:
        raise SystemExit(f"{path}: expected 1 match, got {n}: {old[:60]!r}")
    p.write_text(s.replace(old, new))


# Rustdoc with -D warnings: public docs must not link to private
# items, unresolved links, or redundant explicit link targets.
sub(
    "crates/aether-messaging/src/polls.rs",
    "//! message) plus one [`PollRecord`](aether_store::records::PollRecord)\n",
    "//! message) plus one [`PollRecord`]\n",
)
sub(
    "crates/aether-messaging/src/seen.rs",
    "//! [`Receipt`](crate::types::Receipt) envelope field (the\n",
    "//! [`Receipt`] envelope field (the\n",
)
sub(
    "crates/aether-messaging/src/session.rs",
    "    /// rate-bounded (extra8, [`MAX_REPLY_ELICITATIONS_BURST`]):\n",
    "    /// rate-bounded (extra8, `MAX_REPLY_ELICITATIONS_BURST`):\n",
)
sub(
    "crates/aether-messaging/src/sos_mailbox.rs",
    "/// (see [`verified_sos_frame`]).\n",
    "/// (see `verified_sos_frame`).\n",
)
sub(
    "crates/aether-p2p/src/connectivity_checks.rs",
    "/// `epoch + offset(role)` and lasts [`WINDOW`]. The\n",
    "/// `epoch + offset(role)` and lasts [`SIMULTANEOUS_WINDOW`]. The\n",
)
sub(
    "crates/aether-p2p/src/dht.rs",
    "/// (see [`select_bootstrap_window`]). Successive calls stride\n",
    "/// (see `select_bootstrap_window`). Successive calls stride\n",
)
sub(
    "crates/aether-p2p/src/dht.rs",
    "/// ([`bootstrap_seed`]) so the worldwide fleet spreads\n",
    "/// (`bootstrap_seed`) so the worldwide fleet spreads\n",
)
sub(
    "crates/aether-p2p/src/rendezvous.rs",
    "    /// A fresh cached answer (see [`LOOKUP_CACHE_POSITIVE_TTL`]\n    /// / [`LOOKUP_CACHE_NEGATIVE_TTL`]) returns immediately —\n",
    "    /// A fresh cached answer (see `LOOKUP_CACHE_POSITIVE_TTL`)\n    /// / `LOOKUP_CACHE_NEGATIVE_TTL`) returns immediately —\n",
)
sub(
    "crates/aether-p2p/src/rendezvous.rs",
    "    /// [`LOOKUP_EARLY_EXIT_GRACE`] remains for the other epochs.\n",
    "    /// `LOOKUP_EARLY_EXIT_GRACE` remains for the other epochs.\n",
)
