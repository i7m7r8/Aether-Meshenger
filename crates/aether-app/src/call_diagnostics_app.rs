//! Call connection failure diagnostics (1:1): when a call
//! fails, "connection dropped" alone tells the user — and
//! whoever they report the bug to — nothing. This module
//! records the measured facts of one call episode (which
//! stage it reached, how many ICE candidates of each type
//! were gathered / received, whether an answer ever came,
//! the pre-call readiness verdict) and turns them into a
//! plain-language likely cause + next step and a copyable
//! report.
//!
//! Privacy: the report never contains a peer id, name, IP
//! address, or candidate string — candidate *types* and
//! counts only. It is safe to paste into a bug report.
//! Nothing here is persisted; the record lives in memory
//! for the latest episode and is replaced by the next call.
//!
//! Group-call legs get the same treatment per neighbour
//! leg (see [`GroupLegDiagBook`] below): a leg that fails
//! while the call stays up names its stage instead of
//! sitting at "connecting" forever.
//!
//! Honest scope: classification is from local facts only.
//! "No answer" cannot distinguish peer-offline from
//! peer-declined-silently from signalling loss, and the
//! text says so instead of inventing a cause.

use std::fmt::Write as _;

/// ICE candidate type counts. Types only — the candidate
/// strings themselves (which carry IP addresses) are never
/// stored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CandidateCounts {
    pub host: u32,
    pub srflx: u32,
    pub prflx: u32,
    pub relay: u32,
    pub unknown: u32,
}

impl CandidateCounts {
    #[must_use]
    pub fn total(self) -> u32 {
        self.host + self.srflx + self.prflx + self.relay + self.unknown
    }

    /// Any candidate that can cross NATs (public or relay).
    #[must_use]
    pub fn has_public_path(self) -> bool {
        self.srflx + self.prflx + self.relay > 0
    }

    fn note(&mut self, kind: &str) {
        match kind {
            "host" => self.host += 1,
            "srflx" => self.srflx += 1,
            "prflx" => self.prflx += 1,
            "relay" => self.relay += 1,
            _ => self.unknown += 1,
        }
    }
}

/// Extract the `typ <kind>` token from a candidate JSON
/// string (`{"candidate":"candidate:… typ srflx …"}`).
/// Returns only the kind word; addresses are discarded.
///
/// The candidate string is parsed even when it is the last
/// token before the closing quote/comma of a minified JSON
/// object, so a trailing `"` or `,` cannot turn a real
/// candidate type into `unknown`.
#[must_use]
pub fn candidate_kind(json: &str) -> &str {
    let mut search = 0;
    while let Some(rel) = json[search..].find("typ") {
        let idx = search + rel;
        // Word boundary before `typ`.
        let prev_ok = idx == 0
            || !json.as_bytes()[idx - 1].is_ascii_alphanumeric()
                && json.as_bytes()[idx - 1] != b'_';
        // `typ` must be followed by a space and the kind word.
        let space_ok = idx + 3 < json.len() && json.as_bytes()[idx + 3] == b' ';
        if prev_ok && space_ok {
            let mut after = idx + 4;
            if after < json.len() && json.as_bytes()[after] == b' ' {
                after += 1;
            }
            if after < json.len() {
                let end = json[after..]
                    .find(|c: char| !c.is_ascii_alphabetic())
                    .map_or(json.len(), |n| after + n);
                if after < end {
                    return &json[after..end];
                }
            }
        }
        search = idx + 3;
    }
    "unknown"
}

/// The stage at which the episode failed. `None` while the
/// call is live or ended normally (hangup / decline are
/// not failures and never show the diagnostics panel).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureStage {
    /// Pre-call readiness gate refused the dial (no
    /// address, no session, permission, blocked, relay
    /// policy).
    BlockedPreflight,
    /// WebRTC / media setup failed on this device.
    SetupFailed,
    /// The offer could not be delivered at all.
    OfferUndeliverable,
    /// Answering failed on this device (setup/permission).
    AnswerSetupFailed,
    /// Our answer could not be delivered to the caller.
    AnswerUndeliverable,
    /// Offer delivered (or unconfirmed), no answer before
    /// the ring timeout.
    NoAnswer,
    /// Answered both ways, but ICE never connected before
    /// the timeout — the classic NAT pair failure.
    IceNeverConnected,
    /// Media connected, then the call failed/dropped.
    DroppedAfterConnect,
}

impl FailureStage {
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::BlockedPreflight => "blocked-preflight",
            Self::SetupFailed => "setup-failed",
            Self::OfferUndeliverable => "offer-undeliverable",
            Self::AnswerSetupFailed => "answer-setup-failed",
            Self::AnswerUndeliverable => "answer-undeliverable",
            Self::NoAnswer => "no-answer",
            Self::IceNeverConnected => "ice-never-connected",
            Self::DroppedAfterConnect => "dropped-after-connect",
        }
    }
}

/// Measured facts of one 1:1 call episode.
#[derive(Clone, Debug)]
#[expect(clippy::struct_excessive_bools)] // measured facts, each bool independent
pub struct CallDiag {
    pub outgoing: bool,
    pub video: bool,
    pub started_millis: u64,
    /// Offer sent (outgoing) / received (incoming).
    pub offer_millis: Option<u64>,
    /// Answer received (outgoing) / sent (incoming).
    pub answer_millis: Option<u64>,
    pub connected_millis: Option<u64>,
    pub ended_millis: Option<u64>,
    pub failure: Option<FailureStage>,
    /// App-generated human error, when one was shown.
    pub error: Option<String>,
    pub local_candidates: CandidateCounts,
    pub remote_candidates: CandidateCounts,
    /// Remote candidates held for early-ICE flush.
    pub remote_held: u32,
    /// Local candidates that could not be sealed/sent.
    pub local_send_failed: u32,
    /// Pre-call readiness: verdict + blocker/warning check
    /// names (machine codes, e.g. `Route`, `NatDiscovery`).
    pub readiness_verdict: Option<&'static str>,
    pub readiness_blocker: Option<&'static str>,
    pub readiness_warning: Option<&'static str>,
    /// Expected route code (`direct` / `dht-lookup` /
    /// `relay-only` / `no-route`).
    pub route: Option<&'static str>,
    pub use_stun: bool,
    pub turn_configured: bool,
    pub always_relay: bool,
    /// Automatic secure-session setup before dialling:
    /// `not-needed` (session already existed),
    /// `established` (handshake completed during the
    /// wait), `timeout` (peer never answered it),
    /// `error` (setup could not even start), or
    /// `not-attempted` (no route / blocked / permission —
    /// another blocker fired first). `None` until the
    /// dial path decides; incoming episodes leave it
    /// unset. This is what separates "no session, call
    /// refused" from "session setup was tried and the
    /// peer did not answer" in a bug report.
    pub session_setup_outcome: Option<&'static str>,
    /// Whole seconds spent waiting for that setup.
    pub session_setup_waited_secs: Option<u64>,
}

impl CallDiag {
    #[must_use]
    pub fn new(outgoing: bool, video: bool, started_millis: u64) -> Self {
        Self {
            outgoing,
            video,
            started_millis,
            offer_millis: None,
            answer_millis: None,
            connected_millis: None,
            ended_millis: None,
            failure: None,
            error: None,
            local_candidates: CandidateCounts::default(),
            remote_candidates: CandidateCounts::default(),
            remote_held: 0,
            local_send_failed: 0,
            readiness_verdict: None,
            readiness_blocker: None,
            readiness_warning: None,
            route: None,
            use_stun: false,
            turn_configured: false,
            always_relay: false,
            session_setup_outcome: None,
            session_setup_waited_secs: None,
        }
    }

    pub fn note_local_candidate(&mut self, json: &str) {
        self.local_candidates.note(candidate_kind(json));
    }

    pub fn note_remote_candidate(&mut self, json: &str, held: bool) {
        self.remote_candidates.note(candidate_kind(json));
        if held {
            self.remote_held += 1;
        }
    }

    /// Record a failure. The first failure wins: later
    /// teardown errors must not overwrite the real stage.
    pub fn fail(&mut self, stage: FailureStage, error: Option<String>, now_millis: u64) {
        if self.failure.is_none() {
            self.failure = Some(stage);
            if error.is_some() {
                self.error = error;
            }
        }
        if self.ended_millis.is_none() {
            self.ended_millis = Some(now_millis);
        }
    }

    /// Record transport/media loss. The stage depends on
    /// whether media ever connected: a path that died
    /// before connect is an ICE failure, one that dropped
    /// a live call is not — conflating them sends the
    /// user (and the bug report) after NAT fixes for a
    /// call that had already connected fine.
    pub fn fail_transport_loss(&mut self, error: Option<String>, now_millis: u64) {
        let stage = if self.connected_millis.is_some() {
            FailureStage::DroppedAfterConnect
        } else {
            FailureStage::IceNeverConnected
        };
        self.fail(stage, error, now_millis);
    }

    /// Whether the diagnostics panel should show: only a
    /// recorded failure, never a normal hangup/decline.
    #[must_use]
    pub fn should_show(&self) -> bool {
        self.failure.is_some()
    }

    /// Likely cause + next step, EN or BN, from measured
    /// facts only. Returns `(cause, next_step)`.
    #[must_use]
    #[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
    pub fn cause_and_next(&self, bn: bool) -> (&'static str, &'static str) {
        let Some(stage) = self.failure else {
            return ("", "");
        };
        match stage {
            FailureStage::BlockedPreflight => match self.readiness_blocker {
                // The exact blocker is recorded; naming only
                // "the pre-call check" sent the user (and
                // the bug report) nowhere.
                Some("Session") if self.session_setup_outcome == Some("timeout") => (
                    pick(
                        bn,
                        "Secure-session setup was tried automatically, but the other phone did not answer the handshake in time — it may be offline, has not accepted the contact request yet, or runs an older build.",
                        "নিরাপদ সেশন স্বয়ংক্রিয়ভাবে তৈরি করার চেষ্টা হয়েছে, কিন্তু অন্য ফোন সময়মতো হ্যান্ডশেকের উত্তর দেয়নি — অফলাইন থাকতে পারে, কন্টাক্ট রিকোয়েস্ট এখনো গ্রহণ করেনি, বা পুরনো বিল্ড চলছে।",
                    ),
                    pick(
                        bn,
                        "Ask them to open AetherMesh and accept the contact request if shown, then call again — no message is needed first.",
                        "তাকে AetherMesh খুলে কন্টাক্ট রিকোয়েস্ট থাকলে গ্রহণ করতে বলুন, তারপর আবার কল করুন — আগে মেসেজ পাঠানোর দরকার নেই।",
                    ),
                ),
                Some("Session") => (
                    pick(
                        bn,
                        "No secure session exists with this peer yet, and automatic setup could not run.",
                        "এই পিয়ারের সঙ্গে এখনো নিরাপদ সেশন নেই, এবং স্বয়ংক্রিয় সেটআপ চলতে পারেনি।",
                    ),
                    pick(
                        bn,
                        "Ask them to open AetherMesh, then call again — the session is set up automatically.",
                        "তাকে AetherMesh খুলতে বলুন, তারপর আবার কল করুন — সেশন স্বয়ংক্রিয়ভাবে তৈরি হবে।",
                    ),
                ),
                Some("Route") => (
                    pick(
                        bn,
                        "No reachable address for the other phone was found, so there was nothing to dial.",
                        "অন্য ফোনের পৌঁছানো যায় এমন ঠিকানা পাওয়া যায়নি, তাই ডায়াল করার কিছু ছিল না।",
                    ),
                    pick(
                        bn,
                        "Ask them to come online, or re-add them with a fresh invite, then call again.",
                        "তাকে অনলাইনে আসতে বলুন, বা নতুন ইনভাইট দিয়ে আবার যোগ করে কল করুন।",
                    ),
                ),
                Some("Permissions") => (
                    pick(
                        bn,
                        "Microphone/camera permission is off, so the call could not start.",
                        "মাইক/ক্যামেরার অনুমতি বন্ধ, তাই কল শুরু করা যায়নি।",
                    ),
                    pick(
                        bn,
                        "Turn the permission on in Android Settings, then call again.",
                        "Android Settings-এ অনুমতি চালু করে আবার কল করুন।",
                    ),
                ),
                Some("NotBlocked") => (
                    pick(
                        bn,
                        "This contact is blocked on this device.",
                        "এই ডিভাইসে এই কন্টাক্ট ব্লক করা।",
                    ),
                    pick(
                        bn,
                        "Unblock them first if you want to call.",
                        "কল করতে চাইলে আগে আনব্লক করুন।",
                    ),
                ),
                Some("RelayPolicy") => (
                    pick(
                        bn,
                        "Always-relay is on but no relay is available, so the call was refused instead of leaking a direct connection.",
                        "অলওয়েজ-রিলে চালু কিন্তু কোনো রিলে নেই, তাই সরাসরি সংযোগ ফাঁস না করে কল আটকানো হয়েছে।",
                    ),
                    pick(
                        bn,
                        "Add a TURN relay in Settings, wait for a volunteer relay contact, or turn always-relay off.",
                        "Settings-এ TURN রিলে যোগ করুন, ভলান্টিয়ার রিলে কন্টাক্টের অপেক্ষা করুন, বা অলওয়েজ-রিলে বন্ধ করুন।",
                    ),
                ),
                _ => (
                    pick(
                        bn,
                        "The call was stopped before dialling by the pre-call check.",
                        "কল ডায়ালের আগেই প্রি-কল চেকে থামানো হয়েছে।",
                    ),
                    pick(
                        bn,
                        "Fix the item in the message above, then call again.",
                        "উপরের বার্তার বিষয়টি ঠিক করে আবার কল করুন।",
                    ),
                ),
            },
            FailureStage::SetupFailed | FailureStage::AnswerSetupFailed => (
                pick(
                    bn,
                    "Call setup failed on this device (media/permission).",
                    "এই ডিভাইসে কল সেটআপ ব্যর্থ হয়েছে (মিডিয়া/অনুমতি)।",
                ),
                pick(
                    bn,
                    "Check mic/camera permission, then try again; restart the app if it repeats.",
                    "মাইক/ক্যামেরার অনুমতি দেখে আবার চেষ্টা করুন; বারবার হলে অ্যাপ রিস্টার্ট করুন।",
                ),
            ),
            FailureStage::OfferUndeliverable | FailureStage::AnswerUndeliverable => (
                pick(
                    bn,
                    "The other phone could not be reached at all — it may be offline or on a network that blocks direct connections.",
                    "অন্য ফোনে পৌঁছানোই যায়নি — অফলাইন থাকতে পারে, বা নেটওয়ার্ক সরাসরি সংযোগ আটকাচ্ছে।",
                ),
                pick(
                    bn,
                    "Ask them to open AetherMesh, check both networks, then call again.",
                    "তাকে AetherMesh খুলতে বলুন, দুই নেটওয়ার্ক দেখে আবার কল করুন।",
                ),
            ),
            FailureStage::NoAnswer => (
                pick(
                    bn,
                    "No answer came back. From here that looks the same whether they are offline, did not pick up, or the signalling was lost.",
                    "কোনো উত্তর আসেনি। তারা অফলাইন, ধরেননি, নাকি সিগন্যালিং হারিয়েছে — এখান থেকে একই দেখায়।",
                ),
                pick(
                    bn,
                    "Send a message first to confirm they are online, then call again.",
                    "আগে মেসেজ পাঠিয়ে অনলাইন কিনা নিশ্চিত হয়ে আবার কল করুন।",
                ),
            ),
            FailureStage::IceNeverConnected => {
                if self.remote_candidates.total() == 0 {
                    if self.local_send_failed > 0 && self.local_candidates.total() > 0 {
                        (
                            pick(
                                bn,
                                "Your phone could not send its network candidates to them (local send failed).",
                                "আপনার ফোন তাদের কাছে নেটওয়ার্ক ক্যান্ডিডেট পাঠাতে পারেনি (লোকাল সেন্ড ব্যর্থ)।",
                            ),
                            pick(
                                bn,
                                "Try again; a message first can warm up the route. If it keeps failing, check the network or add a TURN relay.",
                                "আবার চেষ্টা করুন; আগে মেসেজ পাঠালে রুট তৈরি হতে পারে। বারবার ব্যর্থ হলে নেটওয়ার্ক দেখুন বা TURN রিলে যোগ করুন।",
                            ),
                        )
                    } else {
                        (
                            pick(
                                bn,
                                "They answered, but no network candidates arrived from their side.",
                                "তারা উত্তর দিয়েছেন, কিন্তু তাদের দিক থেকে কোনো নেটওয়ার্ক ক্যান্ডিডেট আসেনি।",
                            ),
                            pick(
                                bn,
                                "Ask them to update the app and try again; a message first can warm up the route.",
                                "তাকে অ্যাপ আপডেট করে আবার চেষ্টা করতে বলুন; আগে মেসেজ পাঠালে রুট তৈরি হতে পারে।",
                            ),
                        )
                    }
                } else if !self.local_candidates.has_public_path()
                    && !self.remote_candidates.has_public_path()
                {
                    (
                        pick(
                            bn,
                            "Both sides only had local-network addresses, so the call could not cross between networks (NAT).",
                            "দুই দিকেই শুধু লোকাল-নেটওয়ার্ক ঠিকানা ছিল, তাই কল নেটওয়ার্ক পেরোতে পারেনি (NAT)।",
                        ),
                        pick(
                            bn,
                            "Turn on STUN in Settings, add a TURN relay, or join the same Wi-Fi and retry.",
                            "Settings-এ STUN চালু করুন, TURN রিলে যোগ করুন, বা একই Wi-Fi-তে এসে আবার চেষ্টা করুন।",
                        ),
                    )
                } else {
                    (
                        pick(
                            bn,
                            "Both sides exchanged network candidates, but no pair could carry media — strict NAT/firewall on one side is likely.",
                            "দুই দিকে ক্যান্ডিডেট বিনিময় হয়েছে, কিন্তু কোনো জোড়া মিডিয়া বহন করতে পারেনি — একদিকে কঠোর NAT/ফায়ারওয়াল সম্ভবত।",
                        ),
                        pick(
                            bn,
                            "Try the other network (Wi-Fi vs mobile data), or add a TURN relay in Settings.",
                            "অন্য নেটওয়ার্কে (Wi-Fi বনাম মোবাইল ডেটা) চেষ্টা করুন, বা Settings-এ TURN রিলে যোগ করুন।",
                        ),
                    )
                }
            }
            FailureStage::DroppedAfterConnect => (
                pick(
                    bn,
                    "The call connected, then the media path dropped.",
                    "কল যুক্ত হয়েছিল, তারপর মিডিয়া পথ ছিন্ন হয়েছে।",
                ),
                pick(
                    bn,
                    "Check signal/Wi-Fi stability and call again.",
                    "সিগন্যাল/Wi-Fi স্থিতি দেখে আবার কল করুন।",
                ),
            ),
        }
    }

    /// Short panel text: stage line, cause, next step, and
    /// the candidate facts in one glance.
    #[must_use]
    pub fn summary_text(&self, bn: bool) -> String {
        let (cause, next) = self.cause_and_next(bn);
        let stage = self.failure.map_or("none", FailureStage::code);
        format!(
            "{}: {stage}\n{cause}\n{}: {next}\n{}",
            pick(bn, "Stage", "ধাপ"),
            pick(bn, "Next", "পরবর্তী"),
            self.candidate_line(bn),
        )
    }

    fn candidate_line(&self, bn: bool) -> String {
        format!(
            "{} {} (host {}, srflx {}, relay {}) · {} {} (host {}, srflx {}, relay {})",
            pick(bn, "Our candidates", "আমাদের ক্যান্ডিডেট"),
            self.local_candidates.total(),
            self.local_candidates.host,
            self.local_candidates.srflx,
            self.local_candidates.relay,
            pick(bn, "Their candidates", "তাদের ক্যান্ডিডেট"),
            self.remote_candidates.total(),
            self.remote_candidates.host,
            self.remote_candidates.srflx,
            self.remote_candidates.relay,
        )
    }

    /// Copyable bug-report text. No peer id, name, IP, or
    /// candidate string — types, counts, stages, timings.
    #[must_use]
    pub fn report_text(&self, bn: bool) -> String {
        let (cause, next) = self.cause_and_next(bn);
        let mut out = String::new();
        out.push_str(pick(
            bn,
            "AetherMesh call diagnostics (no peer id / IP included)\n",
            "AetherMesh কল ডায়াগনস্টিকস (পিয়ার আইডি / IP নেই)\n",
        ));
        let _ = writeln!(
            out,
            "direction={} media={} stage={}",
            if self.outgoing {
                "outgoing"
            } else {
                "incoming"
            },
            if self.video { "video" } else { "audio" },
            self.failure.map_or("none", FailureStage::code),
        );
        let _ = writeln!(
            out,
            "offer_at={} answer_at={} connected_at={} ended_at={} (seconds from start)",
            fmt_secs(
                self.offer_millis
                    .map(|millis| millis.saturating_sub(self.started_millis) / 1000),
            ),
            fmt_secs(
                self.answer_millis
                    .map(|millis| millis.saturating_sub(self.started_millis) / 1000),
            ),
            fmt_secs(
                self.connected_millis
                    .map(|millis| millis.saturating_sub(self.started_millis) / 1000),
            ),
            fmt_secs(
                self.ended_millis
                    .map(|millis| millis.saturating_sub(self.started_millis) / 1000),
            ),
        );
        let _ = writeln!(
            out,
            "local_candidates host={} srflx={} prflx={} relay={} unknown={} send_failed={}",
            self.local_candidates.host,
            self.local_candidates.srflx,
            self.local_candidates.prflx,
            self.local_candidates.relay,
            self.local_candidates.unknown,
            self.local_send_failed,
        );
        let _ = writeln!(
            out,
            "remote_candidates host={} srflx={} prflx={} relay={} unknown={} held_early={}",
            self.remote_candidates.host,
            self.remote_candidates.srflx,
            self.remote_candidates.prflx,
            self.remote_candidates.relay,
            self.remote_candidates.unknown,
            self.remote_held,
        );
        let _ = writeln!(
            out,
            "readiness verdict={} blocker={} warning={} route={}",
            self.readiness_verdict.unwrap_or("-"),
            self.readiness_blocker.unwrap_or("-"),
            self.readiness_warning.unwrap_or("-"),
            self.route.unwrap_or("-"),
        );
        let _ = writeln!(
            out,
            "stun={} turn_configured={} always_relay={}",
            self.use_stun, self.turn_configured, self.always_relay,
        );
        let _ = writeln!(
            out,
            "session_setup outcome={} waited_s={}",
            self.session_setup_outcome.unwrap_or("-"),
            fmt_secs(self.session_setup_waited_secs),
        );
        if let Some(error) = &self.error {
            let _ = writeln!(out, "error={error}");
        }
        let _ = writeln!(out, "likely_cause={cause}\nnext_step={next}");
        out
    }
}

fn pick(bn: bool, en: &'static str, bn_text: &'static str) -> &'static str {
    if bn { bn_text } else { en }
}

fn fmt_secs(secs: Option<u64>) -> String {
    secs.map_or_else(|| "-".to_string(), |secs| secs.to_string())
}

// ---------------------------------------------------------------------
// Group-call leg diagnostics
// ---------------------------------------------------------------------
//
// A group call is one leg per relay-tree neighbour, and a
// leg can fail while the call itself stays up: the roster
// line said "failed" (or worse, "connecting" forever) and
// nothing said which stage died — offer never delivered,
// neighbour never answered, answered but ICE never
// connected (the NAT case), or our own setup. This book
// records the same measured facts as the 1:1 record, per
// leg, so the call screen can name the failed leg and the
// copyable report can carry the evidence.
//
// Privacy: peer ids key the records internally (the roster
// already shows who failed on this device), but the
// summary names are resolved by the caller and the
// copyable report anonymises legs as `leg-1`, `leg-2`, …
// in the order they were first noted — no peer id, name,
// call id, IP, or candidate string ever reaches it. Error
// text is scrubbed of the leg's own peer id before it is
// stored. In-memory only; replaced by the next group call.

/// How long an answered leg may stay unconnected before
/// it is classified `ice-never-connected`. Matches the
/// 1:1 ring/connect timeout.
pub const LEG_ICE_DEADLINE_MILLIS: u64 = 45_000;
/// How long an offered leg may go unanswered (or an
/// awaited offer may fail to arrive) before classification.
/// Longer than the ring timeout: the neighbour may still
/// be ringing when our leg is created, and they get the
/// full ring window plus slack to accept and answer.
pub const LEG_ANSWER_DEADLINE_MILLIS: u64 = 60_000;
/// Minimum spacing between repair re-offers on one leg
/// (anti-spam under a join storm; not a count cap).
pub const REOFFER_MIN_INTERVAL_MILLIS: u64 = 5_000;

/// The stage at which one group leg failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegFailureStage {
    /// Leg peer-connection / media setup failed here
    /// (we were the offerer).
    SetupFailed,
    /// Our leg offer could not be delivered.
    OfferUndeliverable,
    /// Answering their leg offer failed here (leg setup
    /// or `create_answer`), or no answer ever got out.
    AnswerSetupFailed,
    /// Our leg answer could not be delivered.
    AnswerUndeliverable,
    /// Their answer arrived but could not be applied.
    AnswerApplyFailed,
    /// We waited for their leg offer and it never came.
    OfferNeverArrived,
    /// Our offer went out; no answer came back.
    NoAnswer,
    /// Offer and answer exchanged; ICE never connected.
    IceNeverConnected,
}

impl LegFailureStage {
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::SetupFailed => "leg-setup-failed",
            Self::OfferUndeliverable => "leg-offer-undeliverable",
            Self::AnswerSetupFailed => "leg-answer-setup-failed",
            Self::AnswerUndeliverable => "leg-answer-undeliverable",
            Self::AnswerApplyFailed => "leg-answer-apply-failed",
            Self::OfferNeverArrived => "leg-offer-never-arrived",
            Self::NoAnswer => "leg-no-answer",
            Self::IceNeverConnected => "leg-ice-never-connected",
        }
    }
}

/// Measured facts of one group leg episode.
#[derive(Clone, Debug)]
#[expect(clippy::struct_excessive_bools)] // measured facts, each bool independent
pub struct GroupLegDiag {
    /// We create the offer (glare-free rule); otherwise we
    /// answer theirs.
    pub we_offer: bool,
    /// This leg runs through the shared media pipeline.
    pub first_leg: bool,
    pub started_millis: u64,
    /// Offer sent (we offer) / received (we answer).
    pub offer_millis: Option<u64>,
    /// Answer received (we offer) / sent (we answer).
    pub answer_millis: Option<u64>,
    pub connected_millis: Option<u64>,
    pub failed_millis: Option<u64>,
    pub failure: Option<LegFailureStage>,
    /// App-generated error, peer id scrubbed out.
    pub error: Option<String>,
    pub local_candidates: CandidateCounts,
    pub remote_candidates: CandidateCounts,
    /// Remote candidates held for early-ICE flush.
    pub remote_held: u32,
    /// Held remote candidates the stack refused at flush.
    pub remote_apply_failed: u32,
    /// Remote candidates dropped (early-ICE buffer full).
    pub remote_dropped: u32,
    /// Local candidates that could not be sealed/sent.
    pub local_send_failed: u32,
    /// Video track failed; leg continued audio-only.
    pub degraded_audio_only: bool,
    /// No media pipeline existed to wire this leg into:
    /// it can negotiate but carries no media.
    pub media_unwired: bool,
    /// The leg ended without failing (peer left, tree
    /// repair moved it, call ended): never classified.
    pub retired: bool,
    /// Repair re-offers sent on this leg (join repair:
    /// the first offer may predate the peer joining, so
    /// it was dropped with no session to answer on).
    pub reoffer_count: u32,
    pub last_reoffer_millis: Option<u64>,
}

impl GroupLegDiag {
    #[must_use]
    pub fn new(we_offer: bool, first_leg: bool, started_millis: u64) -> Self {
        Self {
            we_offer,
            first_leg,
            started_millis,
            offer_millis: None,
            answer_millis: None,
            connected_millis: None,
            failed_millis: None,
            failure: None,
            error: None,
            local_candidates: CandidateCounts::default(),
            remote_candidates: CandidateCounts::default(),
            remote_held: 0,
            remote_apply_failed: 0,
            remote_dropped: 0,
            local_send_failed: 0,
            degraded_audio_only: false,
            media_unwired: false,
            retired: false,
            reoffer_count: 0,
            last_reoffer_millis: None,
        }
    }

    /// Whether join/leave repair should re-offer on this
    /// leg. Only the offering side can repair, only while
    /// unanswered and unconnected, and only when there is
    /// evidence the outstanding offer cannot land: the
    /// peer has just joined (any earlier offer reached a
    /// ringing phone with no session and was dropped),
    /// the leg already failed, or no offer ever went out.
    /// A leg merely awaiting its answer is left alone —
    /// re-offering into it would glare with the answer.
    /// Re-offers are rate-spaced so a join storm cannot
    /// spam signalling; there is no count cap.
    #[must_use]
    pub fn needs_reoffer(&self, peer_just_joined: bool, now_millis: u64) -> bool {
        if !self.we_offer
            || self.retired
            || self.connected_millis.is_some()
            || self.answer_millis.is_some()
        {
            return false;
        }
        if !(peer_just_joined || self.failure.is_some() || self.offer_millis.is_none()) {
            return false;
        }
        self.last_reoffer_millis
            .is_none_or(|last| now_millis.saturating_sub(last) >= REOFFER_MIN_INTERVAL_MILLIS)
    }

    /// Record a repair re-offer going out: the failure it
    /// repairs is cleared (the leg is connecting again,
    /// not failed), the answer clock restarts from the
    /// new offer, and the count stays for the report.
    pub fn note_reoffer(&mut self, now_millis: u64) {
        self.reoffer_count = self.reoffer_count.saturating_add(1);
        self.last_reoffer_millis = Some(now_millis);
        self.offer_millis = Some(now_millis);
        self.answer_millis = None;
        self.failure = None;
        self.failed_millis = None;
        self.error = None;
    }

    pub fn note_local_candidate(&mut self, json: &str) {
        self.local_candidates.note(candidate_kind(json));
    }

    pub fn note_remote_candidate(&mut self, json: &str, held: bool) {
        self.remote_candidates.note(candidate_kind(json));
        if held {
            self.remote_held += 1;
        }
    }

    /// Record a failure. First failure wins, and a leg
    /// that already connected is never reclassified by a
    /// later renegotiation error — the media path proved
    /// itself; a dropped-after-connect stage would need a
    /// disconnect signal the WebRTC layer does not expose
    /// (its connected flag only latches on), so none is
    /// invented here.
    pub fn fail(
        &mut self,
        stage: LegFailureStage,
        error: Option<String>,
        peer_id: &str,
        now_millis: u64,
    ) {
        if self.failure.is_none() && self.connected_millis.is_none() && !self.retired {
            self.failure = Some(stage);
            self.failed_millis = Some(now_millis);
            if let Some(error) = error {
                self.error = Some(scrub_peer_id(&error, peer_id));
            }
        }
    }

    /// Classify a leg that has been stuck past its
    /// deadline. Returns `true` when this call newly
    /// failed the leg. Connected / failed / retired legs
    /// are never touched.
    pub fn expire(&mut self, peer_id: &str, now_millis: u64) -> bool {
        if self.failure.is_some() || self.connected_millis.is_some() || self.retired {
            return false;
        }
        let stage = if let Some(answer) = self.answer_millis {
            (now_millis.saturating_sub(answer) >= LEG_ICE_DEADLINE_MILLIS)
                .then_some(LegFailureStage::IceNeverConnected)
        } else if self.we_offer {
            // Offer not even out after the answer deadline
            // is our own setup stalling, not their silence.
            let anchor = self.offer_millis.unwrap_or(self.started_millis);
            (now_millis.saturating_sub(anchor) >= LEG_ANSWER_DEADLINE_MILLIS).then_some(
                if self.offer_millis.is_some() {
                    LegFailureStage::NoAnswer
                } else {
                    LegFailureStage::SetupFailed
                },
            )
        } else if let Some(offer) = self.offer_millis {
            (now_millis.saturating_sub(offer) >= LEG_ICE_DEADLINE_MILLIS)
                .then_some(LegFailureStage::AnswerSetupFailed)
        } else {
            (now_millis.saturating_sub(self.started_millis) >= LEG_ANSWER_DEADLINE_MILLIS)
                .then_some(LegFailureStage::OfferNeverArrived)
        };
        match stage {
            Some(stage) => {
                self.fail(stage, None, peer_id, now_millis);
                true
            }
            None => false,
        }
    }

    /// Likely cause + next step, EN or BN, measured facts
    /// only — the group-leg twin of `CallDiag::cause_and_next`.
    #[must_use]
    #[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
    pub fn cause_and_next(&self, bn: bool) -> (&'static str, &'static str) {
        let Some(stage) = self.failure else {
            return ("", "");
        };
        match stage {
            LegFailureStage::SetupFailed | LegFailureStage::AnswerSetupFailed => (
                pick(
                    bn,
                    "This leg's call setup failed on this device (media/permission).",
                    "এই সংযোগের কল সেটআপ এই ডিভাইসে ব্যর্থ হয়েছে (মিডিয়া/অনুমতি)।",
                ),
                pick(
                    bn,
                    "Check mic/camera permission; leaving and rejoining the call rebuilds the leg.",
                    "মাইক/ক্যামেরার অনুমতি দেখুন; কল ছেড়ে আবার যোগ দিলে সংযোগ নতুন করে তৈরি হবে।",
                ),
            ),
            LegFailureStage::OfferUndeliverable | LegFailureStage::AnswerUndeliverable => (
                pick(
                    bn,
                    "That member could not be reached at all — they may be offline or on a network that blocks direct connections.",
                    "ওই সদস্যের কাছে পৌঁছানোই যায়নি — অফলাইন থাকতে পারেন, বা নেটওয়ার্ক সরাসরি সংযোগ আটকাচ্ছে।",
                ),
                pick(
                    bn,
                    "Ask them to open AetherMesh and rejoin; the tree repairs around a missing leg.",
                    "তাকে AetherMesh খুলে আবার যোগ দিতে বলুন; একটি সংযোগ না থাকলেও ট্রি নিজে মেরামত হয়।",
                ),
            ),
            LegFailureStage::AnswerApplyFailed => (
                pick(
                    bn,
                    "Their answer arrived but could not be applied — the two sides may be on incompatible builds.",
                    "তাদের উত্তর এসেছে কিন্তু প্রয়োগ করা যায়নি — দুই দিকে অসামঞ্জস্যপূর্ণ বিল্ড থাকতে পারে।",
                ),
                pick(
                    bn,
                    "Both sides update the app, then rejoin the call.",
                    "দুই দিকেই অ্যাপ আপডেট করে আবার কলে যোগ দিন।",
                ),
            ),
            LegFailureStage::OfferNeverArrived => (
                pick(
                    bn,
                    "Their leg offer never arrived. From here that looks the same whether they never joined, left early, or the signalling was lost.",
                    "তাদের সংযোগের অফার আসেনি। তারা যোগ দেননি, আগেই ছেড়েছেন, নাকি সিগন্যালিং হারিয়েছে — এখান থেকে একই দেখায়।",
                ),
                pick(
                    bn,
                    "Check they are in the call; a message first can warm up the route.",
                    "তারা কলে আছেন কিনা দেখুন; আগে মেসেজ পাঠালে রুট তৈরি হতে পারে।",
                ),
            ),
            LegFailureStage::NoAnswer => (
                pick(
                    bn,
                    "No answer came back for this leg. From here that looks the same whether they are offline, did not join, or the signalling was lost.",
                    "এই সংযোগের কোনো উত্তর আসেনি। তারা অফলাইন, যোগ দেননি, নাকি সিগন্যালিং হারিয়েছে — এখান থেকে একই দেখায়।",
                ),
                pick(
                    bn,
                    "Send a message first to confirm they are online, then rejoin.",
                    "আগে মেসেজ পাঠিয়ে অনলাইন কিনা নিশ্চিত হয়ে আবার যোগ দিন।",
                ),
            ),
            LegFailureStage::IceNeverConnected => {
                if self.remote_candidates.total() == 0 {
                    (
                        pick(
                            bn,
                            "They answered this leg, but no network candidates arrived from their side.",
                            "তারা এই সংযোগের উত্তর দিয়েছেন, কিন্তু তাদের দিক থেকে কোনো নেটওয়ার্ক ক্যান্ডিডেট আসেনি।",
                        ),
                        pick(
                            bn,
                            "Ask them to update the app and rejoin; a message first can warm up the route.",
                            "তাকে অ্যাপ আপডেট করে আবার যোগ দিতে বলুন; আগে মেসেজ পাঠালে রুট তৈরি হতে পারে।",
                        ),
                    )
                } else if !self.local_candidates.has_public_path()
                    && !self.remote_candidates.has_public_path()
                {
                    (
                        pick(
                            bn,
                            "Both sides of this leg only had local-network addresses, so it could not cross between networks (NAT).",
                            "এই সংযোগের দুই দিকেই শুধু লোকাল-নেটওয়ার্ক ঠিকানা ছিল, তাই এটি নেটওয়ার্ক পেরোতে পারেনি (NAT)।",
                        ),
                        pick(
                            bn,
                            "Turn on STUN in Settings, add a TURN relay, or join the same Wi-Fi and rejoin.",
                            "Settings-এ STUN চালু করুন, TURN রিলে যোগ করুন, বা একই Wi-Fi-তে এসে আবার যোগ দিন।",
                        ),
                    )
                } else {
                    (
                        pick(
                            bn,
                            "Both sides exchanged network candidates, but no pair could carry media — strict NAT/firewall on one side is likely.",
                            "দুই দিকে ক্যান্ডিডেট বিনিময় হয়েছে, কিন্তু কোনো জোড়া মিডিয়া বহন করতে পারেনি — একদিকে কঠোর NAT/ফায়ারওয়াল সম্ভবত।",
                        ),
                        pick(
                            bn,
                            "Try the other network (Wi-Fi vs mobile data), or add a TURN relay in Settings.",
                            "অন্য নেটওয়ার্কে (Wi-Fi বনাম মোবাইল ডেটা) চেষ্টা করুন, বা Settings-এ TURN রিলে যোগ করুন।",
                        ),
                    )
                }
            }
        }
    }
}

/// Remove every occurrence of `peer_id` — and any
/// IPv4-looking token an underlying stack error may have
/// embedded — from an error string before it can reach a
/// report. Empty ids scrub nothing (splitting on ""
/// would mangle the text).
fn scrub_peer_id(error: &str, peer_id: &str) -> String {
    let without_peer = if peer_id.is_empty() {
        error.to_string()
    } else {
        error.replace(peer_id, "<peer>")
    };
    // Scan maximal digit/dot runs; a run that parses as
    // four 0..=255 octets is an address, not a version or
    // a count, and is replaced whole.
    let mut out = String::with_capacity(without_peer.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.is_empty() {
            return;
        }
        let octets: Vec<&str> = run.split('.').collect();
        let is_ipv4 = octets.len() == 4
            && octets
                .iter()
                .all(|octet| !octet.is_empty() && octet.parse::<u8>().is_ok());
        out.push_str(if is_ipv4 { "<ip>" } else { run.as_str() });
        run.clear();
    };
    for ch in without_peer.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            run.push(ch);
        } else {
            flush(&mut run, &mut out);
            out.push(ch);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// All leg records of the latest group call, keyed by
/// peer id, in first-noted order for stable anonymised
/// `leg-N` labels in the report.
#[derive(Clone, Debug, Default)]
#[expect(clippy::struct_excessive_bools)] // measured facts, each bool independent
pub struct GroupLegDiagBook {
    /// Identity of the call these records belong to
    /// (compared only, never rendered).
    call_key: Option<u128>,
    pub video: bool,
    /// Roster size including us, when known.
    pub roster_size: Option<usize>,
    /// Invitees the invite definitely reached (host only).
    pub invite_reached: Option<usize>,
    pub use_stun: bool,
    pub turn_configured: bool,
    pub always_relay: bool,
    order: Vec<String>,
    legs: std::collections::HashMap<String, GroupLegDiag>,
}

impl GroupLegDiagBook {
    /// Start records for a new group call. A different
    /// call replaces the previous call's records whole —
    /// a stale failure must never label a new call. The
    /// same call (re-entry) keeps its records.
    pub fn begin_call(&mut self, call_key: u128, video: bool, roster_size: Option<usize>) {
        if self.call_key == Some(call_key) {
            return;
        }
        *self = Self {
            call_key: Some(call_key),
            video,
            roster_size,
            ..Self::default()
        };
    }

    /// Note a leg episode starting. A live (unfailed,
    /// unconnected, unretired) record is kept — its start
    /// clock is the honest deadline anchor. A failed /
    /// connected / retired record is replaced: tree
    /// repair rebuilt the leg, and the new episode is
    /// what the panel must describe.
    pub fn note_leg(&mut self, peer_id: &str, we_offer: bool, first_leg: bool, now_millis: u64) {
        match self.legs.get_mut(peer_id) {
            Some(existing)
                if existing.failure.is_none()
                    && existing.connected_millis.is_none()
                    && !existing.retired =>
            {
                // Refresh role facts a pre-offer record may
                // have guessed; keep the original clock.
                existing.we_offer = we_offer;
                existing.first_leg = existing.first_leg || first_leg;
            }
            Some(existing) => {
                *existing = GroupLegDiag::new(we_offer, first_leg, now_millis);
            }
            None => {
                self.order.push(peer_id.to_string());
                self.legs.insert(
                    peer_id.to_string(),
                    GroupLegDiag::new(we_offer, first_leg, now_millis),
                );
            }
        }
    }

    /// Mutate one leg's record, creating it (role unknown,
    /// assumed answering) when signalling beats leg
    /// creation — early candidates must count somewhere.
    pub fn with_leg(&mut self, peer_id: &str, now_millis: u64, f: impl FnOnce(&mut GroupLegDiag)) {
        if !self.legs.contains_key(peer_id) {
            self.note_leg(peer_id, false, false, now_millis);
        }
        if let Some(leg) = self.legs.get_mut(peer_id) {
            f(leg);
        }
    }

    /// Record a leg failure (creating the record first if
    /// signalling raced ahead of leg creation).
    pub fn fail_leg(
        &mut self,
        peer_id: &str,
        stage: LegFailureStage,
        error: Option<String>,
        now_millis: u64,
    ) {
        self.with_leg(peer_id, now_millis, |leg| {
            leg.fail(stage, error, peer_id, now_millis);
        });
    }

    /// Retire a leg that ended without failing (peer
    /// left, tree repair, call end). Failed legs keep
    /// their failure for the panel.
    pub fn retire_leg(&mut self, peer_id: &str) {
        if let Some(leg) = self.legs.get_mut(peer_id)
            && leg.failure.is_none()
        {
            leg.retired = true;
        }
    }

    /// Retire every unfailed leg (call ended normally);
    /// failures stay for the post-call panel.
    pub fn retire_all(&mut self) {
        for leg in self.legs.values_mut() {
            if leg.failure.is_none() {
                leg.retired = true;
            }
        }
    }

    /// Whether repair should re-offer on this leg (see
    /// `GroupLegDiag::needs_reoffer`); no record, no
    /// re-offer — leg creation owns that case.
    #[must_use]
    pub fn leg_needs_reoffer(
        &self,
        peer_id: &str,
        peer_just_joined: bool,
        now_millis: u64,
    ) -> bool {
        self.legs
            .get(peer_id)
            .is_some_and(|leg| leg.needs_reoffer(peer_just_joined, now_millis))
    }

    /// Classify every stuck leg past its deadline.
    /// Returns the peer ids newly failed, in noted order.
    pub fn expire(&mut self, now_millis: u64) -> Vec<String> {
        let mut newly = Vec::new();
        for peer_id in &self.order {
            if let Some(leg) = self.legs.get_mut(peer_id)
                && leg.expire(peer_id, now_millis)
            {
                newly.push(peer_id.clone());
            }
        }
        newly
    }

    #[must_use]
    pub fn failed_count(&self) -> usize {
        self.legs
            .values()
            .filter(|leg| leg.failure.is_some())
            .count()
    }

    #[must_use]
    pub fn should_show(&self) -> bool {
        self.failed_count() > 0
    }

    /// Stage code of the first failed leg (panel icon /
    /// machine channel), empty when none failed.
    #[must_use]
    pub fn first_failure_code(&self) -> &'static str {
        self.order
            .iter()
            .filter_map(|peer_id| self.legs.get(peer_id))
            .find_map(|leg| leg.failure)
            .map_or("", LegFailureStage::code)
    }

    /// Panel text: how many legs failed of how many, each
    /// failed leg named (display name resolved by the
    /// caller — this device's roster already shows it)
    /// with its stage, then the first failure's likely
    /// cause + next step. Empty when nothing failed.
    #[must_use]
    pub fn summary_text(&self, bn: bool, name_of: impl Fn(&str) -> String) -> String {
        if !self.should_show() {
            return String::new();
        }
        let mut lines = vec![if bn {
            format!(
                "{}টি সংযোগের মধ্যে {}টি ব্যর্থ",
                self.legs.len(),
                self.failed_count()
            )
        } else {
            format!(
                "{} of {} leg(s) failed",
                self.failed_count(),
                self.legs.len()
            )
        }];
        let mut first: Option<&GroupLegDiag> = None;
        for peer_id in &self.order {
            let Some(leg) = self.legs.get(peer_id) else {
                continue;
            };
            if let Some(stage) = leg.failure {
                lines.push(format!("{} · {}", name_of(peer_id), stage.code()));
                if first.is_none() {
                    first = Some(leg);
                }
            }
        }
        if let Some(leg) = first {
            let (cause, next) = leg.cause_and_next(bn);
            lines.push(cause.to_string());
            lines.push(format!("{}: {next}", pick(bn, "Next", "পরবর্তী")));
        }
        lines.join("\n")
    }

    /// Copyable bug-report text. Legs are anonymised
    /// `leg-1`, `leg-2`, … — no peer id, name, call id,
    /// IP, or candidate string. `None` when no leg failed
    /// (nothing to report; a healthy call copies nothing).
    #[must_use]
    pub fn report_text(&self, bn: bool) -> Option<String> {
        if !self.should_show() {
            return None;
        }
        let mut out = String::new();
        out.push_str(pick(
            bn,
            "AetherMesh group-call leg diagnostics (no peer id / name / IP included)\n",
            "AetherMesh গ্রুপ-কল সংযোগ ডায়াগনস্টিকস (পিয়ার আইডি / নাম / IP নেই)\n",
        ));
        let _ = writeln!(
            out,
            "media={} roster={} invite_reached={} legs={} failed={}",
            if self.video { "video" } else { "audio" },
            self.roster_size
                .map_or_else(|| "-".to_string(), |n| n.to_string()),
            self.invite_reached
                .map_or_else(|| "-".to_string(), |n| n.to_string()),
            self.legs.len(),
            self.failed_count(),
        );
        let _ = writeln!(
            out,
            "stun={} turn_configured={} always_relay={}",
            self.use_stun, self.turn_configured, self.always_relay,
        );
        for (index, peer_id) in self.order.iter().enumerate() {
            let Some(leg) = self.legs.get(peer_id) else {
                continue;
            };
            let secs = |to: Option<u64>| {
                fmt_secs(to.map(|to| to.saturating_sub(leg.started_millis) / 1000))
            };
            let _ = writeln!(
                out,
                "leg-{} role={} first={} stage={} reoffers={} offer_at={} answer_at={} connected_at={} failed_at={} (seconds from leg start)",
                index + 1,
                if leg.we_offer { "offer" } else { "answer" },
                leg.first_leg,
                leg.failure.map_or("none", LegFailureStage::code),
                leg.reoffer_count,
                secs(leg.offer_millis),
                secs(leg.answer_millis),
                secs(leg.connected_millis),
                secs(leg.failed_millis),
            );
            let _ = writeln!(
                out,
                "leg-{} local_candidates host={} srflx={} prflx={} relay={} unknown={} send_failed={}",
                index + 1,
                leg.local_candidates.host,
                leg.local_candidates.srflx,
                leg.local_candidates.prflx,
                leg.local_candidates.relay,
                leg.local_candidates.unknown,
                leg.local_send_failed,
            );
            let _ = writeln!(
                out,
                "leg-{} remote_candidates host={} srflx={} prflx={} relay={} unknown={} held_early={} apply_failed={} dropped={}",
                index + 1,
                leg.remote_candidates.host,
                leg.remote_candidates.srflx,
                leg.remote_candidates.prflx,
                leg.remote_candidates.relay,
                leg.remote_candidates.unknown,
                leg.remote_held,
                leg.remote_apply_failed,
                leg.remote_dropped,
            );
            if leg.degraded_audio_only || leg.media_unwired {
                let _ = writeln!(
                    out,
                    "leg-{} degraded_audio_only={} media_unwired={}",
                    index + 1,
                    leg.degraded_audio_only,
                    leg.media_unwired,
                );
            }
            if let Some(error) = &leg.error {
                let _ = writeln!(out, "leg-{} error={error}", index + 1);
            }
            if leg.failure.is_some() {
                let (cause, next) = leg.cause_and_next(bn);
                let _ = write!(
                    out,
                    "leg-{} likely_cause={cause}\nleg-{} next_step={next}\n",
                    index + 1,
                    index + 1,
                );
            }
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(kind: &str) -> String {
        format!(
            "{{\"candidate\":\"candidate:1 1 udp 123 192.168.0.5 5000 typ {kind} generation 0\"}}"
        )
    }

    #[test]
    fn candidate_kind_extracts_type_only() {
        assert_eq!(candidate_kind(&cand("host")), "host");
        assert_eq!(candidate_kind(&cand("srflx")), "srflx");
        assert_eq!(candidate_kind(&cand("relay")), "relay");
        assert_eq!(
            candidate_kind("{\"candidate\":\"candidate:1 1 udp 123 192.168.0.5 5000 typ host\"}"),
            "host"
        );
        assert_eq!(candidate_kind("{}"), "unknown");
        assert_eq!(candidate_kind(""), "unknown");
    }

    #[test]
    fn ice_never_connected_without_public_path_names_nat() {
        let mut diag = CallDiag::new(true, false, 0);
        diag.offer_millis = Some(1_000);
        diag.answer_millis = Some(3_000);
        diag.note_local_candidate(&cand("host"));
        diag.note_remote_candidate(&cand("host"), false);
        diag.fail(FailureStage::IceNeverConnected, None, 48_000);
        let (cause, next) = diag.cause_and_next(false);
        assert!(cause.contains("NAT"), "{cause}");
        assert!(next.contains("STUN"), "{next}");
        assert!(diag.should_show());
    }

    #[test]
    fn ice_never_connected_no_remote_candidates_is_distinct() {
        let mut diag = CallDiag::new(true, true, 0);
        diag.note_local_candidate(&cand("srflx"));
        diag.fail(FailureStage::IceNeverConnected, None, 45_000);
        let (cause, _) = diag.cause_and_next(false);
        assert!(cause.contains("no network candidates"), "{cause}");
    }

    #[test]
    fn ice_never_connected_local_send_failure_blames_local_side() {
        let mut diag = CallDiag::new(true, true, 0);
        diag.note_local_candidate(&cand("srflx"));
        diag.local_send_failed = 1;
        diag.fail(FailureStage::IceNeverConnected, None, 45_000);
        let (cause, next) = diag.cause_and_next(false);
        assert!(cause.contains("could not send"), "{cause}");
        assert!(next.contains("TURN"), "{next}");
    }

    #[test]
    fn report_contains_no_ip_or_peer_identity() {
        let mut diag = CallDiag::new(true, false, 10_000);
        diag.offer_millis = Some(11_000);
        diag.note_local_candidate(&cand("srflx"));
        diag.note_remote_candidate(&cand("host"), true);
        diag.fail(
            FailureStage::NoAnswer,
            Some("no answer".to_string()),
            55_000,
        );
        let report = diag.report_text(false);
        assert!(!report.contains("192.168"), "{report}");
        assert!(report.contains("stage=no-answer"), "{report}");
        assert!(report.contains("held_early=1"), "{report}");
        assert!(report.contains("offer_at=1"), "{report}");
        assert!(report.contains("ended_at=45"), "{report}");
    }

    #[test]
    fn blocked_session_timeout_report_names_setup_attempt() {
        // Device report 2026-12-20: blocked-preflight,
        // blocker=Session — the report must say setup was
        // tried automatically and timed out, not repeat
        // the old "message them first" dead end.
        let mut diag = CallDiag::new(true, false, 0);
        diag.readiness_verdict = Some("blocked");
        diag.readiness_blocker = Some("Session");
        diag.readiness_warning = Some("LinkBudget");
        diag.route = Some("direct");
        diag.use_stun = true;
        diag.session_setup_outcome = Some("timeout");
        diag.session_setup_waited_secs = Some(20);
        diag.fail(FailureStage::BlockedPreflight, None, 20_000);
        let (cause, next) = diag.cause_and_next(false);
        assert!(cause.contains("tried automatically"), "{cause}");
        assert!(next.contains("no message is needed first"), "{next}");
        let report = diag.report_text(false);
        assert!(
            report.contains("session_setup outcome=timeout waited_s=20"),
            "{report}"
        );
        assert!(report.contains("blocker=Session"), "{report}");
    }

    #[test]
    fn transport_loss_stage_depends_on_whether_it_connected() {
        // Died before connect: ICE failure.
        let mut diag = CallDiag::new(true, false, 0);
        diag.answer_millis = Some(3_000);
        diag.fail_transport_loss(Some("transport lost".to_string()), 9_000);
        assert_eq!(diag.failure, Some(FailureStage::IceNeverConnected));
        // Dropped a live call: not an ICE/NAT failure.
        let mut diag = CallDiag::new(true, false, 0);
        diag.connected_millis = Some(4_000);
        diag.fail_transport_loss(Some("transport lost".to_string()), 64_000);
        assert_eq!(diag.failure, Some(FailureStage::DroppedAfterConnect));
        let (cause, _) = diag.cause_and_next(false);
        assert!(cause.contains("connected, then"), "{cause}");
    }

    #[test]
    fn first_failure_wins_and_normal_end_shows_nothing() {
        let mut diag = CallDiag::new(false, false, 0);
        assert!(!diag.should_show());
        diag.fail(FailureStage::AnswerUndeliverable, None, 2_000);
        diag.fail(FailureStage::DroppedAfterConnect, None, 9_000);
        assert_eq!(diag.failure, Some(FailureStage::AnswerUndeliverable));
        assert_eq!(diag.ended_millis, Some(2_000));
    }

    #[test]
    fn bengali_summary_is_bengali() {
        let mut diag = CallDiag::new(true, false, 0);
        diag.fail(FailureStage::NoAnswer, None, 45_000);
        let summary = diag.summary_text(true);
        assert!(summary.contains("ধাপ"), "{summary}");
        assert!(summary.contains("no-answer"), "{summary}");
    }

    #[test]
    fn group_leg_expire_classifies_by_milestone() {
        let mut book = GroupLegDiagBook::default();
        book.begin_call(7, false, Some(4));
        // Offered, never answered.
        book.note_leg("alice-peer", true, true, 0);
        book.with_leg("alice-peer", 0, |leg| leg.offer_millis = Some(1_000));
        // Answered, ICE never connected, host-only both sides.
        book.note_leg("bob-peer", true, false, 0);
        book.with_leg("bob-peer", 0, |leg| {
            leg.offer_millis = Some(1_000);
            leg.answer_millis = Some(3_000);
            leg.note_local_candidate(&cand("host"));
            leg.note_remote_candidate(&cand("host"), true);
        });
        // Awaited offer never arrived.
        book.note_leg("carol-peer", false, false, 0);
        // Connected leg and retired leg never expire.
        book.note_leg("dave-peer", true, false, 0);
        book.with_leg("dave-peer", 0, |leg| {
            leg.offer_millis = Some(1_000);
            leg.connected_millis = Some(2_000);
        });
        book.note_leg("erin-peer", true, false, 0);
        book.retire_leg("erin-peer");
        // Nothing is past deadline yet.
        assert_eq!(book.expire(40_000).len(), 0);
        let newly = book.expire(61_000);
        assert_eq!(newly, vec!["alice-peer", "bob-peer", "carol-peer"]);
        assert_eq!(book.failed_count(), 3);
        assert_eq!(book.first_failure_code(), "leg-no-answer");
        let summary = book.summary_text(false, |id| format!("Name({id})"));
        assert!(summary.contains("3 of 5 leg(s) failed"), "{summary}");
        assert!(summary.contains("leg-ice-never-connected"), "{summary}");
        assert!(summary.contains("leg-offer-never-arrived"), "{summary}");
        // Expiring again is a no-op (first failure wins).
        assert_eq!(book.expire(999_000).len(), 0);
    }

    #[test]
    fn group_leg_report_is_anonymised_and_scrubbed() {
        let mut book = GroupLegDiagBook::default();
        book.begin_call(42, true, Some(3));
        book.invite_reached = Some(1);
        book.note_leg("secret-peer-id", true, true, 10_000);
        book.with_leg("secret-peer-id", 10_000, |leg| {
            leg.offer_millis = Some(11_000);
            leg.note_local_candidate(&cand("srflx"));
            leg.note_remote_candidate(&cand("host"), true);
        });
        book.fail_leg(
            "secret-peer-id",
            LegFailureStage::IceNeverConnected,
            Some("leg to secret-peer-id died at 192.168.0.5".to_string()),
            55_000,
        );
        // A connected leg failing later (renegotiation) is
        // not reclassified.
        book.note_leg("other-peer", false, false, 10_000);
        book.with_leg("other-peer", 10_000, |leg| {
            leg.connected_millis = Some(12_000);
        });
        book.fail_leg(
            "other-peer",
            LegFailureStage::AnswerSetupFailed,
            None,
            60_000,
        );
        assert_eq!(book.failed_count(), 1);
        let report = book.report_text(false).expect("failure report");
        assert!(!report.contains("secret-peer-id"), "{report}");
        assert!(!report.contains("other-peer"), "{report}");
        assert!(!report.contains("192.168"), "{report}");
        assert!(report.contains("leg-1 role=offer"), "{report}");
        assert!(report.contains("leg-2 role=answer"), "{report}");
        assert!(report.contains("error=leg to <peer> died"), "{report}");
        assert!(report.contains("held_early=1"), "{report}");
        assert!(report.contains("invite_reached=1"), "{report}");
        // Bengali report + summary render.
        let bn = book.report_text(true).expect("bn report");
        assert!(bn.contains("গ্রুপ-কল"), "{bn}");
        let summary = book.summary_text(true, |_| "আলিস".to_string());
        assert!(summary.contains("ব্যর্থ"), "{summary}");
        assert!(summary.contains("আলিস"), "{summary}");
    }

    #[test]
    fn group_leg_book_resets_per_call_and_rebuilt_leg_replaces() {
        let mut book = GroupLegDiagBook::default();
        book.begin_call(1, false, Some(2));
        book.note_leg("alice-peer", true, true, 0);
        book.fail_leg("alice-peer", LegFailureStage::NoAnswer, None, 61_000);
        assert!(book.should_show());
        // Same call re-entry keeps records.
        book.begin_call(1, false, Some(2));
        assert!(book.should_show());
        // Tree repair rebuilds the failed leg: fresh
        // episode, panel clears until it fails again.
        book.note_leg("alice-peer", true, true, 70_000);
        assert!(!book.should_show());
        assert!(book.report_text(false).is_none());
        // A new call replaces everything.
        book.fail_leg("alice-peer", LegFailureStage::SetupFailed, None, 71_000);
        book.begin_call(2, true, Some(5));
        assert!(!book.should_show());
        assert_eq!(book.first_failure_code(), "");
    }

    #[test]
    fn group_leg_reoffer_only_when_offer_cannot_land() {
        // Offer sent at invite time, peer still ringing:
        // no repair until they actually join.
        let mut leg = GroupLegDiag::new(true, true, 0);
        leg.offer_millis = Some(1_000);
        assert!(!leg.needs_reoffer(false, 2_000));
        // They join: the invite-time offer was dropped
        // with no session to answer on — re-offer.
        assert!(leg.needs_reoffer(true, 2_000));
        leg.note_reoffer(2_000);
        assert_eq!(leg.reoffer_count, 1);
        assert_eq!(leg.offer_millis, Some(2_000));
        // Rate-spaced: an immediate second join event
        // does not spam another offer…
        assert!(!leg.needs_reoffer(true, 3_000));
        // …but after the interval a still-unanswered leg
        // whose peer joins again may re-offer (no cap).
        assert!(leg.needs_reoffer(true, 7_000));
        // Answered / connected / answering legs never do.
        leg.answer_millis = Some(8_000);
        assert!(!leg.needs_reoffer(true, 20_000));
        let mut answering = GroupLegDiag::new(false, false, 0);
        assert!(!answering.needs_reoffer(true, 20_000));
        answering.failure = Some(LegFailureStage::OfferNeverArrived);
        assert!(!answering.needs_reoffer(true, 20_000));
        // Failed or never-offered legs repair on any
        // join/leave reconcile, joined peer or not.
        let mut failed = GroupLegDiag::new(true, false, 0);
        failed.offer_millis = Some(1_000);
        failed.fail(LegFailureStage::NoAnswer, None, "peer", 61_000);
        assert!(failed.needs_reoffer(false, 62_000));
        failed.note_reoffer(62_000);
        assert!(failed.failure.is_none());
        let never_offered = GroupLegDiag::new(true, false, 0);
        assert!(never_offered.needs_reoffer(false, 1_000));
        // Retired legs are done.
        let mut retired = GroupLegDiag::new(true, false, 0);
        retired.retired = true;
        assert!(!retired.needs_reoffer(true, 1_000));
    }
}
