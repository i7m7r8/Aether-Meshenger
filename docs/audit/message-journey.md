# Message journey — honest delivery-path timeline

Innovation (core + UI): long-press a message → **Message
journey / বার্তার যাত্রা** opens a vertical timeline of the
message's recorded journey, instead of ticks alone.

Steps, all from recorded data only:

- Written on this device (real `sent_millis`), or for incoming
  messages "Sent by X" (sender's clock, labelled as such) +
  "Arrived on this device — arrival time was not recorded".
- Waiting in the outbox (status `queued`), Sending failed
  (`failed`), or Left this device — exact send time is not
  stored, and the step says so.
- Sealed copy waiting for a carrier peer, from the real
  pending custody deposit (`pending_deposit_created`). Once a
  carrier receipts it the deposit is dropped, so past custody
  is never claimed afterwards; the step states a carrier
  receipt is not delivery.
- Delivered / Read / Viewed / Played from the seen book:
  first receipt time, group peer count, and elapsed time
  since sending ("took ~2 min"). A status-only confirmation
  without a timed receipt says the exact time was not
  recorded. Viewed/Played steps appear only for media kinds
  that can produce them.
- Read-receipt reciprocity: with receipts off, read/viewed/
  played collapse into one "Read times hidden" step, matching
  the ticks.
- Edited and disappearing-expiry steps when recorded.
- Footer note: only recorded events are shown; the route line
  is the route *right now* (direct known / via relay / group
  fan-out count), explicitly not a claim about the path this
  message took.

Implementation: `crates/aether-app/src/message_journey_app.rs`
(pure `build_steps`, 5 unit tests), `JourneyStepItem` +
journey `BottomSheet` in `ui/app.slint`, `S.message-journey`
EN/BN, custody accessor in `relay_forward_app.rs`.

Honest limits: no per-message historical route/hop record
exists in the store, so none is shown; send/arrival instants
are not recorded, so those steps carry no time. Compile/test
not locally proven (build-directory lock from parallel
agents; pure builder verified standalone 5/5, rustfmt clean,
Slint brace balance 0, no missing `S.*` keys). Integrator:
integrated fmt/clippy `-D warnings`/workspace test + Slint
generation (`on_open_message_journey`, `set_journey_*`,
`JourneyStepItem` fields), then two-phone journey check
(queued → custody → delivered → read times).
