# Incoming call: no-miss ringing persistence, wake, foreground service

Owner directive (2026-12-20): no single call may be missed.

## Gaps found

1. The foreground `CallService` started only on answer / outgoing.
   While an incoming call rang in the background, nothing held
   foreground importance or a wake lock, so Android could freeze
   or kill the process between offer and answer.
2. The pending offer / group invite lived only in memory. A
   process death mid-ring lost the call silently: no re-ring, no
   missed-call history row, no notification.
3. A refused foreground-service start (Android 12+ background
   start restriction, revoked permission) was one shot: no retry
   in Rust, no retry inside the service's promote path.
4. The active-call service claimed only microphone/camera types,
   so a revoked mic permission could refuse promotion entirely.

## Fixes

- Ringing foreground service: `start_ringing_call_service` starts
  `CallService` the moment a 1:1 offer or group invite rings
  (driven from `sync_incoming_call_notification`, which already
  converges on ring start and every node poll). It claims only
  the `phoneCall` foreground type (`FOREGROUND_SERVICE_PHONE_CALL`
  + `MANAGE_OWN_CALLS`, both normal/install-time), so no
  mic/camera runtime permission is needed before answer, and
  holds a bounded partial wake lock for the ring window.
  Answering upgrades the same service to the active-call types;
  settle stops it unless an active call owns it. Blocked
  callers, silencing notification profiles, and notifications
  off suppress the ringing service exactly like the ringing
  notification (rechecked once a minute).
- Retry everywhere: Rust retries a refused ringing-service start
  with backoff (0/2/5/10/20 s, then every 20 s for the whole
  ring window) on every poll; `IncomingCallActivity` also starts
  the ringing service itself, because the full-screen surface
  coming forward is the exemption that makes a background-refused
  start succeed; inside `CallService`, a refused `startForeground`
  type claim retries up to 6 times inside the ~5 s deadline
  before stopping, and the active-call claim now falls back
  camera → microphone → phoneCall-only instead of dying.
- Ringing persistence: the ringing episode (peer, group, call id,
  video, original ring-clock start) is written to the encrypted
  store (`ringing_episode_v1`) when the ring starts and cleared
  on settle. After a process death mid-ring, the caller's offer
  retransmit (or host re-invite) re-rings with the original ring
  clock; if no retransmit arrives before the 45 s ring timeout,
  the episode is recorded as a missed call with its notification
  and linked-device sync, never silently lost. While waiting for
  the retransmit, the ringing service holds wake importance.
- Sticky ringing service: the ringing service is `START_STICKY`
  with a persisted 55 s deadline. If the process is killed
  mid-ring, the system restarts it, it re-promotes and holds the
  wake lock until the deadline, and tapping its notification
  relaunches the app into the recovered-episode path above. It
  stops itself at the deadline; a normal stop clears the
  persisted deadline so a settled ring never revives.

## Honest limits

- If the app process is dead before the offer ever arrives
  (force-stop, no UnifiedPush distributor, node not running),
  nothing here can ring: serverless delivery still depends on
  the node being alive or a wake ping. The persisted episode
  only covers death after the ring started.
- A sticky-restarted ringing service cannot answer by itself;
  it holds wake importance and its tap relaunches the app,
  where the recovered episode plus offer retransmit re-rings.
  If the caller stopped retransmitting, the missed-call record
  is the outcome.
- OEM battery killers can still refuse foreground-service
  starts; the retry chain plus full-screen surface cover the
  stock Android paths, device proof on the owner's phones is
  the verdict: background/locked incoming call rings, answers,
  and a mid-ring process kill still ends in a re-ring or a
  missed-call notification.
