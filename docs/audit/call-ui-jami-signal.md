# Call UI: Signal-minimal stage, Jami-rich sheet

The audio/video call screen keeps one Signal-style row of round controls
(mute, camera / add video, share when video, speaker on Android, end).
Everything else lives behind one overflow button at the top right, so the
stage stays clean on a 360px phone.

## What moved into the More sheet (all real controls)

- Hold / Resume (1:1, connected).
- Step away / Return (1:1, connected or reconnecting).
- Add people: opens the contact list and escalates the 1:1 call to a group.
- Message: opens the direct chat with the peer and minimises the call.
  A floating "Return to call · peer · timer" pill sits above every other
  page while the call stays live; it disappears when the call ends.
- Switch camera: Android flips front <-> back; desktop cycles listed
  cameras. Hidden when the device reports one camera or the camera is off.
  The media pipeline reopens its capture source live and forces a keyframe;
  the video thread's gate/mute/share rules are unchanged.
- Volume: opens the existing per-peer volume / audio-route / spatial-audio
  panel.
- Call details: connection route, duration, media status, security line
  and measured quality coach, plus copy diagnostics.

Group calls keep their tile grid, filmstrip, participant controls, detach
button and existing participant volume sheet.

## Honest limits

- This is a UI and camera-switch change; no device call was run for it.
- Switching cameras depends on the device reporting a second camera; with
  one camera the action is hidden.
- In-call "Message" keeps the call running and returns via the pill; it
  does not add a separate in-call chat overlay.
- Call recording, DTMF and blind transfer are not present because the
  media core has no backing for them; no fake buttons were added.
