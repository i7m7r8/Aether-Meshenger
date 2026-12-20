# Activity lifecycle / splash-stuck relaunch (2026-12-20)

Video evidence: app runs, user leaves to recents/home, taps the
launcher/recents entry again — the black system splash (æ icon)
stays forever, no first frame; recents card is the same splash.

Root cause: Slint's Android platform installs once per process and
its window adapter is bound to the first NativeActivity. On
activity destroy the backend breaks the event loop, `run_app`
returns, but the process stayed alive (node/service threads).
Relaunch created a new activity in the same process:
`init_with_event_listener` failed (backend already installed,
tolerated), and the second `run_app` window was created on the
dead activity's adapter — never painted. `ANDROID_APP` was also a
`OnceLock`, so JNI helpers kept the destroyed activity forever.

Fix (`crates/aether-app/src/android.rs`):
- `android_main` exits the process after `run_app` returns (event
  loop ends only on destroy/quit/startup failure), so the next
  launcher/recents tap starts a fresh process/backend — same as a
  system process kill. Pause/stop backgrounding is unaffected.
- Defensive second `android_main` entry exits immediately.
- `ANDROID_APP` is now replaceable (`RwLock<Option<…>>`).
- Manifest + Cargo mirror `configChanges` completed
  (fontScale/locale/touchscreen/navigation/colorMode/mcc/mnc) so
  those changes no longer destroy the activity at all.

Honest limit: swiping the task away during an active call now ends
the process (and the call) instead of leaving a dead UI with audio;
a call-surviving recreation would need the Slint platform to be
reinstallable, which it is not. Device proof owed: swipe from
recents → tap icon → chats paint; home → recents → tap → same
process resumes; font-size change while running → no recreation.
