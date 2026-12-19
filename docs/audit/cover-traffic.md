# Cover traffic (innovation beyond Signal)

Opt-in decoy frames fill silence gaps (Light ~5–10 min,
Standard ~1–3 min, jittered) so a network observer sees a
steadier cadence instead of exact activity timing. Decoys
ride the ratchet `SendCustom` path to one random reachable
direct contact (never blocked/group/channel), same 256-byte
padding bucket as typing/receipt frames; receiver drops
silently (no message/notification/repaint/receipt).

Gates: off by default, daily caps (200/900), pauses on
metered links, power-saver / battery <=20% unplugged, and
during calls. Real sends restart the silence clock.

Honest limits: the receiving contact can tell a decoy is a
decoy (marker inside the encrypted frame); IP/endpoint stay
visible to the network; this is not Tor or a mixnet; long-
term both-ends correlation is raised in cost, not defeated.
Costs battery/data — stated in the Settings EN/BN note.

Core: `aether-messaging::cover` (5 unit tests, standalone
rustc pass). App: `cover_traffic_app` + Settings chips.
Integrated compile/CI + two-phone decoy-drop proof owed.
