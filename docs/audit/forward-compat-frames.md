# Forward compatibility: unknown frames

Audit of what an older build does with frames from a newer build.

## Already correct

- `CustomFrame.kind` is a free-form string; every feature parser
  (`contact`, `channels_v2`, `stories`, `presence`, `seen`, `typing`,
  `disappearing`, `view_once`, `ephemeral_room`, `linked_devices`,
  live location) returns `Ok(None)` for kinds it does not own, and
  `handle_custom_frame` in the app ignores unknown kinds — never an
  error, no notification, no repaint. Cover decoys rely on this.
- Envelope optional fields are `#[serde(default)]`, so old envelopes
  parse on new builds; unknown top-level/nested JSON fields are
  ignored by serde (no `deny_unknown_fields` anywhere).
- Typing actions already had `#[serde(other)] Unknown` and are
  dropped, never displayed as a guessed action.

## Gap found and fixed

Unknown **enum variants inside known structures** failed the whole
envelope parse in `MessagingSession::handle_frame` — after the
ratchet had already decrypted/advanced — so the frame vanished
silently with no placeholder:

- future `MessageKind` type (e.g. a new media kind) → message lost;
- future `DeliveryStatus` in a message or receipt → frame lost;
- future `PresenceState` / `SeenStatus` / `StoryAction` → that
  custom frame errored (warn-log only, feature silently dead).

Fix: `#[serde(other)] Unknown` variants on `MessageKind`,
`DeliveryStatus`, `PresenceState`, `SeenStatus` (weakest, never
plausible, never recorded) and `StoryAction` (applies as
`Ignored`). An unknown message kind is stored as kind `unknown`
with the placeholder body "Unsupported message — update Aether to
view it" and renders as that bubble (Signal-style), instead of
disappearing. Unknown receipt statuses parse and are dropped by
the existing delivered/read gate. Unknown presence never displays
as online/away (last-seen fallback).

Envelope `version` is deliberately not gated: a version-2 envelope
with a compatible shape parses best-effort; incompatible semantics
must ride a new custom kind / message type, which now degrade as
above instead of breaking the frame.

## Remaining honest limits

- No capability negotiation: a sender cannot know the peer dropped
  an unknown custom kind (e.g. a future feature frame). The frame
  is authenticated and delivered; the feature just does not act.
  A capability advertisement (e.g. in presence/contact frames) is
  the future slice if a feature needs sender-side fallback UI.
- An unknown message kind's payload is not retained, so updating
  the app later does not resurrect the original content — same as
  Signal's unsupported-message placeholder.
- New required fields inside an existing struct would still fail
  that struct's parse; the wire rule is: new fields must be
  `#[serde(default)]`, new semantics a new kind/variant.
