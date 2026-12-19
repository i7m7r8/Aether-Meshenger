# Passphrase entry privacy audit

Scope: every place a passphrase (or passphrase-like secret) is
typed — the store-unlock screen, Settings identity-passphrase
set/change, backup export/import/verify passphrase + confirm,
the CLI stdin prompt and `AETHER_PASSPHRASE`, and the TURN
credential field. PIN entry was audited separately in
`pin-entry-privacy.md`. No solo push; integrator runs
fmt/clippy/test + manual CI.

## Already sound (verified in code)

- All six secret `TextInput`s (unlock, backup, backup-confirm,
  identity current/new, TURN credential) are
  `input-type: password` (masked rendering); no show/hide
  toggle exists to leave a passphrase in plain sight.
- Passphrases are never stored or logged: only Argon2id
  derivation/wrapping (`derive_store_key`, `wrap_store_key`,
  backup AEAD). Error strings never include the passphrase.
- The unlock passphrase is always typed with the incognito
  keyboard anchor (`IME_FLAG_NO_PERSONALIZED_LEARNING`),
  whatever the Settings toggle says, installed before the
  first keyboard session.
- Incognito keyboard is on by default for Settings entry too.

## Gaps found and fixed in this slice

1. **Unlock field was never cleared.** The passphrase stayed
   in the bound `unlock-passphrase` property through the
   Argon2 wait, every failure, and — worst — behind the
   unlocked UI after success, for the whole session. Now the
   field clears at submit, one attempt runs at a time
   (double-tap drops and wipes its copy instead of spawning
   a parallel Argon2 attempt), and the worker copy is wiped
   after use.
2. **Unlock screen was screenshot/recents-visible.** The
   screenshot-block toggle lives in the encrypted store, so
   before unlock nothing forced Android `FLAG_SECURE`: a
   recents thumbnail or recording could capture the masked
   field and its length. The unlock flow now forces
   `FLAG_SECURE` on; `init_app` re-applies the user's own
   toggle after a successful unlock (same pattern as the
   PIN lock overlay).
3. **Settings passphrases cleared only on success.** A wrong
   current passphrase, a too-short/mismatched backup
   passphrase, a cancelled save/open picker, or a
   wrong-passphrase import error all left the entry sitting
   in Settings, masked but length-visible, and it stayed
   there during the whole background operation. Identity
   set/change, backup export, and backup import/verify now
   clear their fields at submit whatever the outcome;
   cancel-restore clears the backup passphrase too (after
   preview the decrypted payload is stashed, so the
   passphrase is never needed again).
4. **Partial entry survived backgrounding.** A half-typed
   backup/identity passphrase waited in bound UI properties
   across a background/foreground cycle. The 500 ms lock
   tick's foreground→background sweep (`clear_all_pin_fields`)
   now clears the four passphrase properties as well. The
   TURN credential is excluded on purpose: it is a persisted
   setting shown back to the user, not entry-only material.
5. **CLI prompt echoed the passphrase.** `prompt_passphrase`
   used `read_line` on the terminal, so every character was
   echoed to the screen and terminal scrollback/session
   logs, and the raw line buffer was dropped unwiped. Echo
   is now disabled while typing (Unix termios via `libc`,
   already in the lockfile at 0.2.191; Windows console mode
   via direct `SetConsoleMode` FFI), restored on drop
   including on read error, and the line buffer is wiped.
   If the mode cannot be set, entry still works echoed —
   never a hard failure that locks the user out.
6. **Passphrase strings were dropped unwiped.** The unlock,
   identity, backup export/import worker copies, the
   validation-failure copies, and every resolved-passphrase
   copy in `obtain_store_key_with_keychain` now go through
   `wipe_pin_string` (overwrite + `black_box` + clear).
7. **Secret fields had no accessible label** (the visible
   label is a separate `Text`). Unlock, backup, backup-
   confirm, identity current/new, and TURN credential now
   carry EN/BN `accessible-label`s from the existing strings.

## Honest limits (not fixed, by design or platform)

- **Masked length is visible** while typing and in any
  screenshot taken with the user's screenshot-block toggle
  off on Settings entry (only the unlock screen and PIN
  lock overlay force `FLAG_SECURE`). Shoulder surfing is
  inherent to passphrase entry; desktop has no `FLAG_SECURE`
  equivalent here.
- **Settings entry uses the system keyboard.** Incognito is
  on by default, but the user can turn it off, and a
  keyboard that ignores `IME_FLAG_NO_PERSONALIZED_LEARNING`
  can learn passphrase fragments. Only the unlock screen
  forces incognito.
- **`AETHER_PASSPHRASE` remains supported** for headless
  runs: environment variables are readable by other
  processes of the same user (`/proc/<pid>/environ` on
  Linux) and often end up in shell history/service files.
  The prompt is the private path; the env var is a
  documented convenience, not a recommendation.
- **Wiping is best-effort.** Slint `SharedString` property
  copies, IME buffers, terminal line discipline, and Argon2
  internal state are outside our reach; we wipe every copy
  we own. Clearing a bound property replaces the value; the
  old allocation's bytes are Slint's to reuse.
- **Clipboard behaviour of password `TextInput`s is
  unverified** on device (whether Slint allows copy/cut of
  masked text); paste-in is possible by design of text
  fields. Same open device check as the PIN audit.
- **Trim asymmetry (pre-existing, unchanged):** identity
  set/change and the CLI prompt trim surrounding whitespace,
  the unlock screen and backup passphrase do not. A
  passphrase set with surrounding spaces is stored trimmed;
  typing the spaces at unlock fails. Not changed here
  because silently trimming at unlock would also change
  which passphrases open existing backups.
- Screen-reader announcements during entry are audible to
  bystanders if TTS plays on speaker — inherent to
  accessible entry; headphones are the mitigation.

## Verification

- `rustfmt --edition 2024` clean on both touched Rust files;
  Slint brace balance unchanged (attribute additions only).
- Integrated compile/test not locally proven (parallel-agent
  build contention, as with sibling slices): integrator must
  run fmt, clippy `-D warnings`, workspace tests, refresh
  `Cargo.lock` for the new direct `libc` edge, and confirm
  Slint generation for the new `accessible-label`s and
  `set_unlock_passphrase`.
- Device proof owed: wrong unlock leaves the field empty and
  double-tap counts one attempt; screenshot/recents blocked
  on the unlock screen with the screenshot toggle off and
  restored to the toggle after unlock; wrong/mismatched/
  cancelled backup and identity entries leave fields empty;
  partial Settings passphrase is gone after backgrounding;
  CLI prompt shows no echo and the terminal echoes normally
  afterwards (also after Ctrl-C during entry).
