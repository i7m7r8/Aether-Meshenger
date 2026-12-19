# Unlimited media / message / transfer / history (2026-12-19)

Owner directive: Jami-like, nothing capped for legitimate use. Only
anti-DoS rate/memory safety remains, adaptive where possible.

Removed: text 64 KiB, file 100 MiB (app) and 4 GiB (messaging
transfer), transfer count 8/32 and 1600 chunks, voice 600 s,
video-note 60 s, gallery 240 tiles (now paginated), constellation
8 plotted, read-receipt 100/open and seen log 2000, delivery
attempts 6, scheduled retries 288, call history, view-once entries,
route hops/tracked messages, poll/contact/profile/folder name and
text lengths, channel title/description, story filename, live
location duration presets. Pins, reactions, contacts already had
no count cap.

Adaptive instead of rejecting: file-transfer soft memory budget
(1/4 MemAvailable; over-budget only tightens idle pruning),
fragment reassembly evicts least-progressed partials under a
512 MiB RAM bound, frame 64 MiB, fragments u16::MAX (~2 GiB
envelope), ratchet skipped keys 65,536, relay ceilings at wire
maxima, group call uncapped with adaptive mesh budget.

Remaining finite bounds are wire-format maxima (username 245 via
u8 length, u32 chunk count ~256 TiB, BEP44 1000 B), anti-DoS
flood/rate guards, clock-skew anti-forgery, key-lifetime policy,
and caches (thumbnail) that re-decode on eviction. Practical:
multi-GiB media still buffers in RAM until streaming-to-disk
wiring lands; compile unproven locally (build-lock contention),
integrated CI is the verdict.
