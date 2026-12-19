# PIN entry privacy audit

Scope: every place a PIN is typed — screen-lock pad and
Settings fields (`app_lock_app`), registration-lock Settings
fields and reminder overlay (`registration_lock_app`), and the
backup-restore registration PIN (`lib.rs` confirm-restore).
No solo push; integrator runs fmt/clippy/test + manual CI.

## Already sound (verified in code)

- PINs are never stored or logged: only Argon2id verifiers
  (64 MiB, t=3, random 16-byte salt) in the encrypted store,
  with persisted failed-attempt lockout (5 free, then 30 s
  doubling to 30 min). Log lines mention the record, never
  the digits.
- All eight PIN `TextInput`s are `input-type: password`
  (masked rendering); the unlock pad is an in-app pad, so
  unlock entry never reaches the Android IME at all.
- Reminder verify/snooze and successful set/change already
  cleared their fields; backup cancel already cleared the
  restore PIN.

## Gaps found and fixed in this slice

1. **Rejected entries stayed in the fields.** Wrong current
   PIN, mismatch, or weak-PIN rejection left current/new/
   confirm sitting in Settings (both locks), and a wrong
   backup-restore PIN stayed in the restore form — readable
   by whoever opened the app next, dots/mask showing length.
   Now every submit clears the fields first, before the
   Argon2 wait, whatever the outcome.
2. **Partial entry survived backgrounding.** A half-typed
   unlock PIN (dots showing how many digits), Settings PINs,
   reminder PIN, and restore PIN all waited in bound UI
   properties across a background/foreground cycle. The
   500 ms lock tick now sweeps every PIN property on the
   foreground→background transition.
3. **Unlock pad kept the PIN during verification**, so extra
   taps appended to / re-submitted the same PIN, spawning
   parallel Argon2 attempts that double-count lockout
   failures. The pad now clears at submit, and both lock
   modules run one verification at a time
   (`VERIFY_IN_FLIGHT`); a second submit is dropped and its
   PIN copy wiped.
4. **Lock screen was screenshot/recents-visible** when the
   user's screenshot-block toggle was off: pad dots reveal
   entry progress and PIN length. While the lock overlay is
   up, Android `FLAG_SECURE` is now forced on regardless of
   the toggle, and the user's own setting is restored on
   unlock (JNI only on change).
5. **PIN strings were dropped unwiped.** Verification,
   creation, validation digit/char buffers, and verifier
   byte arrays now go through `wipe_pin_string`/`wipe_bytes`
   (overwrite + `black_box` + clear) in `app_lock.rs`,
   `registration_lock.rs`, both app modules, and the backup
   restore path.
6. **PIN fields had no accessible label** (placeholder text
   is visual only). All eight fields now carry an EN/BN
   `accessible-label` from the existing strings.

## Honest limits (not fixed, by design or platform)

- **PIN length is stored** (`pin_len`, for Signal-style
  auto-submit) and the pad shows that many dots: anyone
  looking learns the length, never the digits. Shoulder
  surfing the pad itself is inherent to PIN entry.
- **Settings/reminder/restore entry uses the system
  keyboard.** Incognito keyboard is on by default
  (`IME_FLAG_NO_PERSONALIZED_LEARNING` request), but the
  user can turn it off, and a keyboard that ignores the
  request can learn an alphanumeric registration PIN. Only
  the unlock pad avoids the IME entirely.
- **FLAG_SECURE forcing covers the locked overlay only.**
  Settings/reminder/restore PIN entry follows the user's
  screenshot-block toggle; with it off, a screenshot or
  recents thumbnail can show masked fields and their length
  (never digits). The background sweep runs on a 500 ms
  tick, so a thumbnail captured in that window on a
  non-locked screen can still show field length. Desktop
  has no FLAG_SECURE equivalent here.
- **Wiping is best-effort.** Slint `SharedString` property
  copies, IME buffers, and the Argon2 internal state are
  outside our reach; we wipe every copy we own.
- **Clipboard behaviour of password `TextInput`s is
  unverified** on device (whether Slint allows copy/cut of
  masked text); paste-in is possible by design of text
  fields. Device check owed.
- Screen-reader digit announcements on the pad are audible
  to bystanders if TTS plays on speaker — inherent to
  accessible PIN entry; headphones are the mitigation.
- Biometric/device-PIN unlock is the OS prompt; its entry
  privacy is Android's, not ours.

## Verification

- `wipe_pin_string_zeroes_and_clears` unit test added.
- Integrated compile/test not locally proven (parallel-agent
  build contention, as with sibling slices): integrator must
  run fmt, clippy `-D warnings`, workspace tests, and the
  Slint generation for the new `accessible-label`s.
- Device proof owed: wrong/mismatched PIN leaves fields
  empty; partial pad entry is gone after backgrounding;
  screenshot/recents blocked on the lock screen with the
  screenshot toggle off, restored after unlock; double-tap
  unlock counts one attempt.
