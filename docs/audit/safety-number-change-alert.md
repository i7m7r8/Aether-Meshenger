# Safety-number change alert (identity-key change)

## Gap found

An accepted contact's identity key could change silently:

1. **Re-adding an invite** (`add_contact`) overwrote the pinned
   fingerprint (`record_expected_fingerprint`), the stored safety
   number and the verified flag with no warning — and also reset
   `blocked`, display name and `created_millis`. This is exactly
   the reinstall path (same endpoint, new identity key in a fresh
   invite) and also the impersonation path.
2. **Identity exchange with no pinned fingerprint**
   (`note_peer_identity`) overwrote the stored public identity
   while the contact kept the *old* safety number and its
   verified flag — the UI kept claiming verification for keys
   that were no longer in use.
3. **Identity exchange against a pin** was rejected, but only as
   a log line; the user never saw that a different key had been
   presented for a contact they had verified.

## Fix

New module `crates/aether-app/src/safety_change_app.rs`:

- Alert record `{peer_id, old_safety_number, new_safety_number,
  was_verified, kind: accepted|rejected, detected_millis}`
  persisted in the encrypted store (`app_state` key
  `safety_change_alerts`), so the warning survives restarts.
- First sight of a number is not a change (v1 invite gaining a
  fingerprint is the normal exchange) and never alerts.
- Same change re-detected does not re-alert / re-post history;
  an accepted change supersedes a rejected presentation.

Detection points (`crates/aether-app/src/lib.rs`):

- `add_contact`: old number/verified captured before the pin is
  overwritten. Changed number → accepted alert, verified reset.
  Unchanged number → verified kept. Blocked, display name,
  created time and push endpoint survive a bare re-add. A v1
  re-add (no fingerprint) keeps the old number/pin.
- `note_peer_identity` mismatch vs pin → keys still rejected,
  plus a rejected-presentation alert; stored number/verified
  untouched. The pinned identity returning clears it.
- `note_peer_identity` accepted with a different number →
  contact number updated, verified reset, accepted alert.
- Rejected identity exchange now repaints the UI so the banner
  appears immediately.

Surfacing:

- Persistent banner under the chat-header security line
  (`current-chat-safety-changed`, amber background, danger text,
  alert icon, assertive-accessible label, tap → verify screen).
- Same warning on the verify screen (`safety-verify-changed`).
- System message (`kind: "system"`, rendered as text) dropped
  into the direct conversation at detection, with old and new
  numbers, so history stays auditable after re-verification.
- Wording EN+BN, built in Rust: names the contact, says when
  the old number was verified, gives the benign explanation
  (reinstall/new phone) without endorsing it, and names the one
  clearing action (compare the new number out of band).
- Clearing: manual confirm or live QR scan of the *new* number
  (`clear_alert_if_verified` — verifying a stale number never
  silences the warning).

## Honest limits

- A peer who reinstalls with a **new endpoint id** and no
  signed key-rotation statement is a new contact here, not a
  changed one: nothing links the two identities, so no alert
  can fire. With a statement signed by the old key, the
  successor links to the old contact and this alert fires
  with signed-rotation wording (see
  `key-rotation-statement.md`). Username re-resolution to a
  new endpoint without a statement has the same shape (the
  claim is squattable by design; the contact stays
  unverified).
- Group members' identity changes surface in their direct chat
  banner; the group header verified count already drops because
  verified is reset, but there is no group-specific banner.
- The system message body is stored in the UI language at
  detection time; the banner re-localises live.
- Compile/test: see the slice report — integrated
  fmt/clippy `-D warnings`/workspace test + Slint generation
  (`current-chat-safety-changed`, `safety-verify-changed`) is
  the integrator's verdict. Two-phone proof owed: verify a
  contact, reinstall/re-key one side, re-add invite → banner +
  system message + verified reset; compare new number → banner
  clears; BN + 360px banner rendering.
