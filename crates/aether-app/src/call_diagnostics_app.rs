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
//! Honest scope: classification is from local facts only.
//! "No answer" cannot distinguish peer-offline from
//! peer-declined-silently from signalling loss, and the
//! text says so instead of inventing a cause.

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
#[must_use]
pub fn candidate_kind(json: &str) -> &str {
    let mut words = json.split_whitespace();
    while let Some(word) = words.next() {
        if word == "typ" {
            return match words.next() {
                Some(kind) => kind.trim_matches(|c: char| !c.is_ascii_alphabetic()),
                None => "unknown",
            };
        }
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

    /// Whether the diagnostics panel should show: only a
    /// recorded failure, never a normal hangup/decline.
    #[must_use]
    pub fn should_show(&self) -> bool {
        self.failure.is_some()
    }

    fn secs(from: u64, to: Option<u64>) -> Option<u64> {
        to.map(|to| to.saturating_sub(from) / 1000)
    }

    /// Likely cause + next step, EN or BN, from measured
    /// facts only. Returns `(cause, next_step)`.
    #[must_use]
    pub fn cause_and_next(&self, bn: bool) -> (&'static str, &'static str) {
        let Some(stage) = self.failure else {
            return ("", "");
        };
        match stage {
            FailureStage::BlockedPreflight => (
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
        out.push_str(&format!(
            "direction={} media={} stage={}\n",
            if self.outgoing {
                "outgoing"
            } else {
                "incoming"
            },
            if self.video { "video" } else { "audio" },
            self.failure.map_or("none", FailureStage::code),
        ));
        out.push_str(&format!(
            "offer_at={} answer_at={} connected_at={} ended_at={} (seconds from start)\n",
            fmt_secs(Self::secs(self.started_millis, self.offer_millis)),
            fmt_secs(Self::secs(self.started_millis, self.answer_millis)),
            fmt_secs(Self::secs(self.started_millis, self.connected_millis)),
            fmt_secs(Self::secs(self.started_millis, self.ended_millis)),
        ));
        out.push_str(&format!(
            "local_candidates host={} srflx={} prflx={} relay={} unknown={} send_failed={}\n",
            self.local_candidates.host,
            self.local_candidates.srflx,
            self.local_candidates.prflx,
            self.local_candidates.relay,
            self.local_candidates.unknown,
            self.local_send_failed,
        ));
        out.push_str(&format!(
            "remote_candidates host={} srflx={} prflx={} relay={} unknown={} held_early={}\n",
            self.remote_candidates.host,
            self.remote_candidates.srflx,
            self.remote_candidates.prflx,
            self.remote_candidates.relay,
            self.remote_candidates.unknown,
            self.remote_held,
        ));
        out.push_str(&format!(
            "readiness verdict={} blocker={} warning={} route={}\n",
            self.readiness_verdict.unwrap_or("-"),
            self.readiness_blocker.unwrap_or("-"),
            self.readiness_warning.unwrap_or("-"),
            self.route.unwrap_or("-"),
        ));
        out.push_str(&format!(
            "stun={} turn_configured={} always_relay={}\n",
            self.use_stun, self.turn_configured, self.always_relay,
        ));
        if let Some(error) = &self.error {
            out.push_str(&format!("error={error}\n"));
        }
        out.push_str(&format!("likely_cause={cause}\nnext_step={next}\n"));
        out
    }
}

fn pick(bn: bool, en: &'static str, bn_text: &'static str) -> &'static str {
    if bn { bn_text } else { en }
}

fn fmt_secs(secs: Option<u64>) -> String {
    secs.map_or_else(|| "-".to_string(), |secs| secs.to_string())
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
}
