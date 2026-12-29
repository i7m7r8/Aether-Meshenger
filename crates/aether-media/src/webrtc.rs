//! WebRTC calling via the `webrtc` crate (0.21).
//!
//! Signalling (offer / answer / ICE exchange) is carried over the
//! P2P messaging layer — there is no call server. ICE uses the
//! servers in [`IceConfig`]: by default the public STUN servers
//! in [`DEFAULT_STUN_URLS`] (Google + Cloudflare), so calls gather
//! server-reflexive (srflx) candidates and can cross NAT without
//! any setup — the same public STUN hosts the DHT-mode bind probe
//! already asks for this device's public address at launch. STUN
//! only ever learns the peers' public addresses for NAT
//! discovery — no media is relayed through it and no account or
//! registration is involved. The user can turn STUN off in
//! Settings (host candidates only), and a TURN server is used
//! only when the user configures one (URL + username + credential
//! in the encrypted settings); with `relay_only` the connection
//! is forced through that TURN relay and STUN is suppressed.
//!
//! `CallEventHandler` forwards every gathered ICE candidate over
//! the signalling channel as `CallSignaling::IceCandidate`, and
//! forwards remote-track RTP payloads to a `RemoteTrackSink`. It
//! also sets the shared connected flag when the peer connection
//! (or its ICE transport) reaches Connected, so the app can move
//! the call to `Connected` without polling SDP state.
//! Media tracks are `TrackLocalStaticRTP` over Opus (audio) and
//! VP8 (video), built from `MediaStreamTrack` as the 0.21 API
//! requires.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize, Ordering}; // slice6

use rtc::peer_connection::configuration::interceptor_registry::{
    CongestionFeedback, Registry, configure_congestion_control, configure_rtcp_reports,
}; // slice7:
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, mpsc};
use webrtc::media_stream::MediaStreamTrack;
use webrtc::media_stream::track_local::TrackLocal;
use webrtc::media_stream::track_local::static_rtp::TrackLocalStaticRTP;
use webrtc::media_stream::track_remote::{TrackRemote, TrackRemoteEvent};
use webrtc::peer_connection::{
    MediaEngine, PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler,
    RTCConfigurationBuilder, RTCIceCandidateInit, RTCIceConnectionState, RTCIceServer,
    RTCIceTransportPolicy, RTCPeerConnectionIceEvent, RTCPeerConnectionState,
    RTCSessionDescription, SettingEngineBuilder, crypto,
};
use webrtc::runtime::TokioRuntime;

use aether_crypto::SecretString;

use crate::{MediaError, Result};

/// The first default public STUN server. Kept under its old
/// name for call sites that name a single server; the full
/// default set is [`DEFAULT_STUN_URLS`].
pub const OPT_IN_STUN_URL: &str = "stun:stun.l.google.com:19302";

/// Default public STUN servers for calls, on unless the user
/// turns STUN off in Settings or enables always-relay. Two
/// independent providers (Google, Cloudflare) plus a second
/// Google host, so one unreachable server does not leave a
/// call with host candidates only behind NAT. These are the
/// same hosts the DHT-mode bind probe uses
/// (`aether_p2p::stun::DEFAULT_STUN_SERVERS`); they learn only
/// the device's public address, never call content or media.
pub const DEFAULT_STUN_URLS: [&str; 3] = [
    OPT_IN_STUN_URL,
    "stun:stun.cloudflare.com:3478",
    "stun:stun1.l.google.com:19302",
];

/// Retired public TURN endpoint (metered.ca openrelay). Metered
/// retired the shared `openrelayproject` credentials, so this
/// server no longer relays anything. Kept only so the app can
/// recognise and clear the dead values older builds wrote.
pub const RETIRED_DEFAULT_TURN_URL: &str = "turn:openrelay.metered.ca:80";
/// Retired TURN username for [`RETIRED_DEFAULT_TURN_URL`].
pub const RETIRED_DEFAULT_TURN_USERNAME: &str = "openrelayproject";
/// Retired TURN credential for [`RETIRED_DEFAULT_TURN_URL`].
pub const RETIRED_DEFAULT_TURN_CREDENTIAL: &str = "openrelayproject";

/// No default TURN server. A public relay needs live credentials;
/// the old openrelay default is dead, so calls use STUN (and the
/// voluntary peer relay) unless the user configures a real TURN.
pub const DEFAULT_TURN_URL: &str = "";
/// Default TURN username for [`DEFAULT_TURN_URL`].
pub const DEFAULT_TURN_USERNAME: &str = "";
/// Default TURN credential for [`DEFAULT_TURN_URL`].
pub const DEFAULT_TURN_CREDENTIAL: &str = "";

/// Whether these TURN values are the retired openrelay defaults
/// written by older builds. Such a server can never gather a
/// relay candidate and only delays ICE gathering.
#[must_use]
pub fn is_retired_default_turn(url: &str, username: &str, credential: &str) -> bool {
    url.trim().eq_ignore_ascii_case(RETIRED_DEFAULT_TURN_URL)
        && username.trim() == RETIRED_DEFAULT_TURN_USERNAME
        && credential == RETIRED_DEFAULT_TURN_CREDENTIAL
}

/// A user-configured TURN server (relay). All three fields come
/// from the encrypted settings store; an empty URL means "no
/// TURN configured" and is never sent anywhere.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TurnConfig {
    /// TURN server URL, e.g. `turn:turn.example.com:3478`.
    pub url: String,
    /// TURN username.
    pub username: String,
    /// TURN credential (password).
    pub credential: SecretString,
}

impl TurnConfig {
    /// Whether a TURN server is actually configured.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        !self.url.trim().is_empty()
    }
}

/// ICE server configuration for one peer connection.
///
/// The default carries [`DEFAULT_STUN_URLS`] so calls gather
/// srflx candidates and cross NAT out of the box; an empty
/// `stun_urls` (see [`IceConfig::direct_only`], or STUN turned
/// off in Settings) means host candidates only.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct IceConfig {
    /// STUN server URLs used for NAT discovery. Empty means
    /// "direct (host candidates) only".
    pub stun_urls: Vec<String>,
    /// Optional user-configured TURN relay.
    pub turn: TurnConfig,
    /// Signal's "Always relay calls": when `true`, only relay
    /// candidates are used so the contact never learns our IP.
    /// Fail-closed: without a TURN server the call cannot
    /// connect — it never silently falls back to direct.
    pub relay_only: bool,
}

impl Default for IceConfig {
    /// Default ICE: public STUN ([`DEFAULT_STUN_URLS`]) for
    /// srflx NAT discovery, no TURN, not relay-only.
    fn default() -> Self {
        Self {
            stun_urls: DEFAULT_STUN_URLS.iter().map(ToString::to_string).collect(),
            turn: TurnConfig::default(),
            relay_only: false,
        }
    }
}

impl IceConfig {
    /// ICE configuration with no servers at all: direct
    /// host-candidate connections only, no third-party contact.
    /// Explicit opt-out (STUN off in Settings, tests); never
    /// the silent default, or calls behind NAT cannot connect.
    #[must_use]
    pub fn direct_only() -> Self {
        Self {
            stun_urls: Vec::new(),
            turn: TurnConfig::default(),
            relay_only: false,
        }
    }

    /// ICE configuration with the default public STUN servers
    /// ([`DEFAULT_STUN_URLS`]) for NAT discovery, and nothing
    /// else. Same as [`IceConfig::default`]; kept under its
    /// old name for existing call sites.
    #[must_use]
    pub fn with_opt_in_stun() -> Self {
        Self::default()
    }

    /// Validate user-configured ICE servers. A malformed TURN
    /// URL must fail the call setup loudly: silently dropping
    /// it would fall back to direct candidates and leak the
    /// address the user configured a relay to hide. Bounds
    /// also cap what a corrupt settings store can make the
    /// ICE agent resolve / contact.
    ///
    /// # Errors
    ///
    /// Returns an error on an overlong / wrong-scheme /
    /// whitespace-bearing server URL or credential, or too
    /// many STUN servers.
    pub fn validate(&self) -> Result<()> {
        const MAX_STUN_SERVERS: usize = 4;
        const MAX_ICE_URL_BYTES: usize = 512;
        const MAX_TURN_CREDENTIAL_BYTES: usize = 512;
        let url_ok = |url: &str, schemes: &[&str]| {
            url.len() <= MAX_ICE_URL_BYTES
                && !url.chars().any(|c| c.is_whitespace() || c.is_control())
                && schemes.iter().any(|scheme| {
                    url.get(..scheme.len())
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
                        && url.len() > scheme.len()
                })
        };
        if self.stun_urls.len() > MAX_STUN_SERVERS
            || self
                .stun_urls
                .iter()
                .filter(|url| !url.trim().is_empty())
                .any(|url| !url_ok(url.trim(), &["stun:", "stuns:"]))
        {
            return Err(MediaError::Invalid(
                "invalid STUN server configuration".into(),
            ));
        }
        if self.turn.is_configured()
            && (!url_ok(self.turn.url.trim(), &["turn:", "turns:"])
                || self.turn.username.len() > MAX_TURN_CREDENTIAL_BYTES
                || self.turn.credential.expose_secret().len() > MAX_TURN_CREDENTIAL_BYTES)
        {
            return Err(MediaError::Invalid(
                "invalid TURN server configuration".into(),
            ));
        }
        if self.relay_only && !self.turn.is_configured() {
            // Not an error: fail-closed by design (see
            // `use_relay_only`) — the call simply cannot
            // connect rather than leaking direct.
        }
        Ok(())
    }

    /// The `RTCIceServer` list for this configuration: the STUN
    /// servers first, then the TURN server when configured.
    /// Invalid entries are filtered here as defence in depth;
    /// `create_peer_connection_configured` rejects them first
    /// via [`IceConfig::validate`].
    #[must_use]
    pub fn ice_servers(&self) -> Vec<RTCIceServer> {
        // Always-relay: no STUN either — a STUN query would hand
        // our public address to a third party for candidates we
        // are about to discard anyway.
        let stun_urls: &[String] = if self.relay_only {
            &[]
        } else {
            &self.stun_urls
        };
        let mut servers: Vec<RTCIceServer> = stun_urls
            .iter()
            .filter(|url| !url.trim().is_empty())
            .take(4)
            .map(|url| RTCIceServer {
                urls: vec![url.trim().to_string()],
                ..Default::default()
            })
            .collect();
        if self.turn.is_configured() && self.validate().is_ok() {
            servers.push(RTCIceServer {
                urls: vec![self.turn.url.trim().to_string()],
                username: self.turn.username.clone(),
                credential: self.turn.credential.expose_secret().to_string(),
            });
        }
        servers
    }

    /// Whether relay-only mode applies. Deliberately NOT gated
    /// on a TURN server being configured: "Always relay calls"
    /// is a privacy promise, so with no relay available ICE
    /// gets the relay transport policy and no candidates, and
    /// the call fails — it never leaks our address direct.
    #[must_use]
    pub fn use_relay_only(&self) -> bool {
        self.relay_only
    }

    /// Whether a gathered candidate may be signalled to the
    /// peer under this config. In always-relay mode only
    /// `typ relay` candidates leave the device; host/srflx
    /// candidates (our LAN/public IP) are dropped here even if
    /// the ICE agent gathered them despite the relay policy.
    #[must_use]
    pub fn candidate_may_be_signalled(&self, candidate: &str) -> bool {
        // Parse the `typ` field exactly: a substring search
        // for " typ relay" would also match that text inside
        // a later extension value of a host/srflx candidate.
        !self.relay_only || candidate_type(candidate) == Some("relay")
    }
}

/// The `typ` value of an ICE candidate string
/// (`candidate:… typ <type> …`), parsed by field position.
fn candidate_type(candidate: &str) -> Option<&str> {
    if candidate.len() > 1024 {
        return None;
    }
    let candidate = candidate.trim();
    let candidate = candidate.strip_prefix("a=").unwrap_or(candidate);
    let rest = candidate.strip_prefix("candidate:")?;
    let mut fields = rest.split_whitespace();
    if fields.nth(6)? != "typ" {
        return None;
    }
    fields.next()
}

/// Strip the `raddr` / `rport` extension pair from a locally
/// gathered candidate before it is signalled. The related
/// address is the base (host / server-reflexive) address the
/// candidate was derived from — for a relay candidate it is
/// our own public/LAN address, so signalling it verbatim
/// would hand the contact exactly the address always-relay
/// mode promises to hide (and leak the LAN address behind a
/// srflx candidate in normal mode). The peer probes the
/// candidate address itself; `raddr` is informational only,
/// so removing it costs no connectivity.
fn strip_related_address(candidate: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut fields = candidate.split_whitespace();
    while let Some(field) = fields.next() {
        if field == "raddr" || field == "rport" {
            // Skip the extension value as well.
            let _ = fields.next();
        } else {
            out.push(field);
        }
    }
    out.join(" ")
}

/// Sanitise candidate lines embedded in locally generated
/// SDP: strip `raddr` / `rport` (see
/// [`strip_related_address`]) and drop candidates the peer's
/// address policy would refuse anyway (our loopback socket's
/// 127.0.0.1 candidate above all — signalling it only gets
/// the whole offer rejected by the authenticated-signalling
/// validator, and no peer may probe it). An offer/answer
/// created after gathering started carries candidates
/// inline; trickled candidates get the same treatment in
/// `on_ice_candidate`.
fn strip_sdp_related_addresses(sdp: &str, relay_only: bool) -> String {
    strip_local_sdp(sdp, relay_only)
}

/// Sanitise locally generated SDP before it is signalled:
/// strip candidate `raddr`/`rport`, drop candidates the
/// peer's policy would refuse, rewrite the `o=`/`c=`
/// connection addresses to the unspecified address (they can
/// carry our LAN/public IP even when every candidate is a
/// relay candidate), and drop `a=rtcp:` (same leak; RTCP is
/// multiplexed onto the RTP candidate). In always-relay mode
/// only `typ relay` candidates survive — an offer/answer
/// created after gathering started (ICE restart above all)
/// carries candidates inline, and signalling a host/srflx
/// candidate there would defeat the relay policy the
/// trickle path enforces.
fn strip_local_sdp(sdp: &str, relay_only: bool) -> String {
    let mut out = String::with_capacity(sdp.len());
    for line in sdp.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("a=candidate:") {
            let candidate = strip_related_address(trimmed);
            if !remote_ice_candidate_allowed(&candidate)
                || (relay_only && candidate_type(&candidate) != Some("relay"))
            {
                continue;
            }
            out.push_str(&candidate);
        } else if trimmed.starts_with("a=rtcp:") {
            continue;
        } else if let Some(rest) = trimmed.strip_prefix("c=") {
            // c=IN IP4 <addr> / c=IN IP6 <addr>
            let mut fields = rest.split_whitespace();
            match (fields.next(), fields.next()) {
                (Some(net), Some(kind)) => {
                    let _ = write!(
                        out,
                        "c={net} {kind} {}",
                        if kind.eq_ignore_ascii_case("IP6") {
                            "::"
                        } else {
                            "0.0.0.0"
                        }
                    );
                }
                _ => continue,
            }
        } else if let Some(rest) = trimmed.strip_prefix("o=") {
            // o=<user> <sess-id> <sess-version> IN IP4 <addr>
            let fields: Vec<&str> = rest.split_whitespace().collect();
            if fields.len() >= 6 {
                let _ = write!(
                    out,
                    "o={} {} {} {} {} {}",
                    fields[0],
                    fields[1],
                    fields[2],
                    fields[3],
                    fields[4],
                    if fields[4].eq_ignore_ascii_case("IP6") {
                        "::"
                    } else {
                        "0.0.0.0"
                    }
                );
            } else {
                out.push_str(line);
            }
        } else {
            out.push_str(line);
        }
        out.push_str("\r\n");
    }
    out
}

/// Relay-only flag per live peer connection, so
/// `create_offer` / `create_answer` / ICE-restart offers —
/// which receive only the connection, not the `IceConfig` —
/// can strip non-relay candidates from inline SDP. Weak
/// references: entries for dropped connections are pruned on
/// the next insert/lookup, so the registry cannot leak.
type RelayRegistry = Vec<(usize, std::sync::Weak<dyn PeerConnection>, bool)>;
static RELAY_REGISTRY: std::sync::OnceLock<std::sync::Mutex<RelayRegistry>> =
    std::sync::OnceLock::new();

fn register_relay_only(pc: &Arc<dyn PeerConnection>, relay_only: bool) {
    let registry = RELAY_REGISTRY.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    if let Ok(mut guard) = registry.lock() {
        guard.retain(|(_, weak, _)| weak.upgrade().is_some());
        let key = Arc::as_ptr(pc).cast::<()>() as usize;
        guard.retain(|(existing, _, _)| *existing != key);
        guard.push((key, Arc::downgrade(pc), relay_only));
    }
}

fn pc_relay_only(pc: &Arc<dyn PeerConnection>) -> bool {
    let Some(registry) = RELAY_REGISTRY.get() else {
        return false;
    };
    let Ok(mut guard) = registry.lock() else {
        // A poisoned registry must not silently downgrade
        // always-relay to direct: fail closed.
        return true;
    };
    guard.retain(|(_, weak, _)| weak.upgrade().is_some());
    let key = Arc::as_ptr(pc).cast::<()>() as usize;
    guard
        .iter()
        .find(|(existing, weak, _)| {
            *existing == key && weak.upgrade().is_some_and(|live| Arc::ptr_eq(&live, pc))
        })
        .is_some_and(|(_, _, relay_only)| *relay_only)
}

/// An SDP offer / answer, as carried over P2P messaging.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SdpOffer {
    /// "offer" or "answer".
    pub sdp_type: String,
    /// SDP text.
    pub sdp: String,
}

impl SdpOffer {
    /// Whether this offer / answer carries a video media section.
    /// The callee uses it to answer an audio-only offer with
    /// audio only: an offer's SDP is the only place the media
    /// kind travels (the signalling enum carries no kind), so a
    /// callee that always answers with video would add a video
    /// section the caller never offered.
    #[must_use]
    pub fn has_video(&self) -> bool {
        self.sdp
            .lines()
            .any(|line| line.trim_start().starts_with("m=video "))
    }
}

/// Signalling messages exchanged over P2P to set up a call.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CallSignaling {
    /// Initiator -> responder: SDP offer.
    Offer(SdpOffer),
    /// Responder -> initiator: SDP answer.
    Answer(SdpOffer),
    /// Responder -> initiator: your offer arrived and this
    /// device is ringing now. The only thing that may move
    /// the caller's screen from "Calling" to "Ringing" —
    /// sent when the pending offer is stored and the ring
    /// surface is up, never before. Bound to the offer like
    /// an answer, so it cannot be forged or replayed from
    /// another call.
    Ringing,
    /// Either side: ICE candidate (JSON string in v1).
    IceCandidate(String),
    /// Either side: hang up.
    Hangup,
    /// Responder -> initiator: I cannot take this call
    /// because another call is live (SIP 486). Terminal
    /// like [`Self::Hangup`], but the caller can honestly
    /// show "Busy" instead of guessing from a hangup.
    /// Only sent to peers advertising the
    /// `call_busy_decline_hold` capability; older builds
    /// get a plain Hangup they understand.
    Busy,
    /// Responder -> initiator: the user explicitly
    /// declined this call (SIP 603). Terminal like
    /// [`Self::Hangup`]; distinct so the caller shows
    /// "Declined", not "No answer", and does not
    /// auto-retry. Capability-gated like [`Self::Busy`].
    Decline,
    /// Either side: I put the connected call on hold
    /// (`held: true`, my media pauses) or resumed it
    /// (`held: false`). State only — the sender pauses
    /// its own capture; this tells the peer why the
    /// media stopped so their screen can say "On hold"
    /// instead of showing a frozen peer. Capability-
    /// gated like [`Self::Busy`]; an old peer simply
    /// sees the media pause.
    Hold {
        /// True = now on hold, false = resumed.
        held: bool,
    },
    /// Either side: I started (`true`) or stopped (`false`)
    /// sharing my screen on this video call. The video itself
    /// travels on the VP8 track either way — this only tells
    /// the peer which source is live, so their call screen can
    /// say "Peer is sharing their screen" instead of showing a
    /// screen as if it were a camera.
    ScreenShare(bool),
    /// Either side: my decoder lost the reference frame —
    /// send a keyframe (the RTCP PLI/FIR mechanism, carried
    /// here because this stack's RTCP feedback is not
    /// negotiated end to end). Authenticated like every
    /// other signal, so a stranger cannot force keyframe
    /// spam; the sender additionally rate-limits accepting
    /// it (`MediaPipeline::request_local_keyframe`) and the
    /// receiver rate-limits asking
    /// (`MediaPipeline::take_keyframe_request_due`).
    KeyframeRequest,
    /// Either side: my media state changed (mute / camera).
    /// The peer's call screen shows it instead of guessing
    /// from silence or a frozen last frame. State only —
    /// the media itself still stops/starts in the pipeline.
    MediaState {
        /// Microphone muted.
        muted: bool,
        /// Camera on (false = camera off / audio only).
        video_on: bool,
    },
    // slice6: media-change consent. Either side asks to
    /// add video to an audio call; the peer explicitly
    /// accepts or refuses, and refusal leaves the call
    /// unchanged. Only sent to peers advertising
    /// `call_media_change_consent`; authenticated and
    /// offer-bound like every other signal, so consent
    /// cannot be forged or replayed from another call.
    /// Ask to add video (`request_id` names the exchange).
    MediaChangeRequest {
        /// Exchange id the response must name.
        request_id: uuid::Uuid,
    },
    /// Answer to a media-change request.
    MediaChangeResponse {
        /// Exchange id being answered.
        request_id: uuid::Uuid,
        /// True = accepted, false = refused (call unchanged).
        accepted: bool,
    },
    // slice6: stepped-away presence on a 1:1 call (the
    /// group roster carries the same fact per participant).
    /// Self-announced only; media gates locally either way.
    /// Sender stepped away (`true`) or returned (`false`).
    SteppedAway(bool),
}

/// One remote-track payload: track kind, RTP payload
/// bytes, and the RTP header facts the audio jitter
/// buffer needs to reorder, detect loss, and conceal —
/// sequence number and timestamp. They used to be
/// dropped here, which made loss/reordering invisible
/// to the pipeline: every packet played on arrival, in
/// arrival order, holes and all. `None` for payloads
/// injected without a header (tests); the pipeline
/// assigns those a synthetic sequence in arrival order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteTrackPayload {
    /// `"audio"` or `"video"`.
    pub kind: String,
    /// RTP payload bytes.
    pub payload: Vec<u8>,
    /// RTP sequence number, when the packet had one.
    pub sequence: Option<u16>,
    /// RTP timestamp, when the packet had one.
    pub timestamp: Option<u32>,
    /// RTP marker bit (last packet of a video frame);
    /// relay forwarding must preserve it or the next
    /// hop's assembler never sees frame boundaries.
    pub marker: bool,
    // slice7: RTP SSRC, so the pipeline assembler can
    // reset when a leg's stream restarts under a new SSRC
    // instead of treating the new sequence space as loss.
    pub ssrc: Option<u32>,
}

impl RemoteTrackPayload {
    /// Payload without RTP header facts (tests / local
    /// injection).
    #[must_use]
    pub fn new(kind: &str, payload: Vec<u8>) -> Self {
        Self {
            kind: kind.to_string(),
            payload,
            sequence: None,
            timestamp: None,
            marker: false,
            ssrc: None, // slice7:
        }
    }

    /// Payload with its RTP sequence number and timestamp.
    #[must_use]
    pub fn with_rtp(kind: &str, payload: Vec<u8>, sequence: u16, timestamp: u32) -> Self {
        Self {
            kind: kind.to_string(),
            payload,
            sequence: Some(sequence),
            timestamp: Some(timestamp),
            marker: false,
            ssrc: None, // slice7:
        }
    }

    /// Payload with sequence, timestamp and marker bit.
    #[must_use]
    pub fn with_rtp_marker(
        kind: &str,
        payload: Vec<u8>,
        sequence: u16,
        timestamp: u32,
        marker: bool,
    ) -> Self {
        Self {
            kind: kind.to_string(),
            payload,
            sequence: Some(sequence),
            timestamp: Some(timestamp),
            marker,
            ssrc: None, // slice7:
        }
    }
}
/// Sender half of a remote-track channel.
pub type RemoteTrackSender = mpsc::Sender<RemoteTrackPayload>;
/// Receiver half of a remote-track channel.
pub type RemoteTrackReceiver = mpsc::Receiver<RemoteTrackPayload>;

/// Sink for remote-track media: a channel of (track kind,
/// RTP payload bytes), where kind is `"audio"` or `"video"`.
///
/// Created with `RemoteTrackSink::new()`; the sink itself is
/// cheap to clone (the channel sender is shared, the receiver
/// lives behind one shared lock, so there is a single consumer).
#[derive(Clone)]
pub struct RemoteTrackSink {
    sender: RemoteTrackSender,
    receiver: Arc<Mutex<Option<RemoteTrackReceiver>>>,
    // slice7: live remote video tracks on this leg by
    // media SSRC, kept so the pipeline can send a real
    // RTCP PLI/NACK back naming the exact source stream
    // that lost packets. The old single `(track, ssrc)`
    // slot was overwritten by every arriving packet, so
    // on a group-relay leg (several sources multiplexed
    // onto one track) feedback named whichever source
    // sent last — the wrong encoder got the PLI and the
    // responder retransmitted the wrong source's packet.
    // Bounded: a peer inventing SSRCs cannot grow it.
    remote_video: Arc<std::sync::Mutex<std::collections::BTreeMap<u32, Arc<dyn TrackRemote>>>>,
    // slice7: most recently seen media SSRC (legacy
    // no-SSRC feedback calls name this stream).
    last_video_ssrc: Arc<AtomicU32>,
    // slice7: per-SSRC PLI throttle. The pipeline-wide
    // throttle let one group leg's PLI suppress every
    // other leg's for a second; each source stream gets
    // its own budget here.
    last_pli_millis: Arc<std::sync::Mutex<std::collections::BTreeMap<u32, u64>>>,
    // slice7: SSRC identifying this feedback sender in
    // PLI/NACK. rtc does not rewrite sender_ssrc on
    // write_rtcp, and 0 is not a valid sender identity.
    feedback_ssrc: u32,
}

impl std::fmt::Debug for RemoteTrackSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteTrackSink").finish_non_exhaustive()
    }
}

impl Default for RemoteTrackSink {
    fn default() -> Self {
        Self::new()
    }
}

/// slice7: encode missing sequences as RFC 4585 `NackPairs`
/// (base + 16-bit following bitmap), wrap-aware: a missing
/// run crossing 65535 -> 0 groups under one base instead
/// of splitting at the wrap. Exact cover — every missing
/// sequence is named once, none invented — capped so a
/// crafted report cannot build an unbounded RTCP packet
/// (the assembler already caps its report at 256).
fn nack_pairs(
    missing: &[u16],
) -> Vec<rtc::rtcp::transport_feedbacks::transport_layer_nack::NackPair> {
    const MAX_NACK_SEQUENCES: usize = 512;
    let mut remaining: std::collections::BTreeSet<u16> =
        missing.iter().copied().take(MAX_NACK_SEQUENCES).collect();
    let mut pairs = Vec::new();
    while !remaining.is_empty() {
        // Base with the widest following coverage, so a
        // run crossing the 65535 -> 0 wrap groups under
        // its pre-wrap base instead of splitting.
        let base = remaining
            .iter()
            .copied()
            .max_by_key(|candidate| {
                (1..=16u16)
                    .filter(|offset| remaining.contains(&candidate.wrapping_add(*offset)))
                    .count()
            })
            .unwrap_or(0);
        remaining.remove(&base);
        let mut bitmap: u16 = 0;
        for offset in 1..=16u16 {
            if remaining.remove(&base.wrapping_add(offset)) {
                bitmap |= 1u16 << (offset - 1);
            }
        }
        pairs.push(
            rtc::rtcp::transport_feedbacks::transport_layer_nack::NackPair {
                packet_id: base,
                lost_packets: bitmap,
            },
        );
    }
    pairs
}

impl RemoteTrackSink {
    /// Create a sink with a 128-message channel.
    #[must_use]
    pub fn new() -> Self {
        let (sender, receiver) = mpsc::channel(128);
        Self {
            sender,
            receiver: Arc::new(Mutex::new(Some(receiver))),
            remote_video: Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new())),
            last_video_ssrc: Arc::new(AtomicU32::new(0)),
            last_pli_millis: Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new())),
            feedback_ssrc: NEXT_SSRC.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// A sender for the same channel (for producers that only
    /// hold the sender half).
    #[must_use]
    pub fn sender(&self) -> RemoteTrackSender {
        self.sender.clone()
    }

    /// Send one remote-track payload. Drops (never blocks)
    /// when the queue is full, the payload is oversized, or
    /// the kind is not audio/video: this is live media, and a
    /// producer blocked on a full sink leaks its task once
    /// the pipeline stops consuming.
    pub fn send(&self, kind: &str, payload: Vec<u8>) {
        self.try_send_payload(RemoteTrackPayload::new(kind, payload));
    }

    fn try_send_payload(&self, payload: RemoteTrackPayload) {
        const MAX_RTP_PAYLOAD_BYTES: usize = 16 * 1024;
        if payload.payload.len() > MAX_RTP_PAYLOAD_BYTES
            || (payload.kind != "audio" && payload.kind != "video")
        {
            return;
        }
        let _ = self.sender.try_send(payload);
    }

    /// Send one payload with its RTP header facts.
    pub fn send_rtp(&self, kind: &str, payload: Vec<u8>, sequence: u16, timestamp: u32) {
        self.try_send_payload(RemoteTrackPayload::with_rtp(
            kind, payload, sequence, timestamp,
        ));
    }

    /// Send one payload with sequence, timestamp, marker.
    pub fn send_rtp_marker(
        &self,
        kind: &str,
        payload: Vec<u8>,
        sequence: u16,
        timestamp: u32,
        marker: bool,
    ) {
        self.try_send_payload(RemoteTrackPayload::with_rtp_marker(
            kind, payload, sequence, timestamp, marker,
        ));
    }

    // slice7: register one media SSRC on the leg's remote
    // video track for PLI/NACK. Called on track arrival
    // and per packet; the map insert is skipped when the
    // SSRC is already registered to the same track, so
    // the per-packet call is a lock + lookup, never an
    // allocation storm. SSRC 0 (undeclared at track
    // arrival) is kept only as a fallback track handle —
    // feedback never names SSRC 0 on the wire.
    pub(crate) fn register_remote_video_track(&self, track: Arc<dyn TrackRemote>, media_ssrc: u32) {
        if media_ssrc != 0 {
            self.last_video_ssrc.store(media_ssrc, Ordering::Release);
        }
        if let Ok(mut guard) = self.remote_video.lock() {
            const MAX_FEEDBACK_SSRCS: usize = 16;
            if !guard.contains_key(&media_ssrc) && guard.len() >= MAX_FEEDBACK_SSRCS {
                // Evict the undeclared fallback first, then
                // the oldest-inserted (lowest) entry: the
                // leg peer's own stream re-registers on its
                // next packet either way.
                if guard.remove(&0).is_none()
                    && let Some(oldest) = guard.keys().next().copied()
                {
                    guard.remove(&oldest);
                }
            }
            guard.insert(media_ssrc, track);
        }
    }

    // slice7: resolve the (track, media_ssrc) one feedback
    // packet must name. An explicit SSRC is named verbatim
    // even when this sink has not registered it yet (the
    // RTCP still routes to the leg peer, whose responder /
    // PLI handler attributes by media_ssrc); `None` names
    // the most recently seen stream. `None` back when no
    // track is registered or the only SSRC known is 0 —
    // naming SSRC 0 would be feedback about no stream.
    fn feedback_target(&self, media_ssrc: Option<u32>) -> Option<(Arc<dyn TrackRemote>, u32)> {
        let guard = self.remote_video.lock().ok()?;
        if guard.is_empty() {
            return None;
        }
        let wanted = media_ssrc
            .filter(|ssrc| *ssrc != 0)
            .unwrap_or_else(|| self.last_video_ssrc.load(Ordering::Acquire));
        if wanted == 0 {
            return None;
        }
        let track = guard
            .get(&wanted)
            .or_else(|| guard.values().next())
            .map(Arc::clone)?;
        Some((track, wanted))
    }

    // slice7: claim this source stream's PLI budget for
    // `now_millis`; false while the previous PLI for the
    // same SSRC is inside `interval_millis`. Per-SSRC, so
    // one group leg/source cannot starve another's PLI.
    #[must_use]
    pub fn claim_pli(
        &self,
        media_ssrc: Option<u32>,
        now_millis: u64,
        interval_millis: u64,
    ) -> bool {
        const MAX_PLI_THROTTLE_SSRCS: usize = 16;
        let key = media_ssrc
            .filter(|ssrc| *ssrc != 0)
            .unwrap_or_else(|| self.last_video_ssrc.load(Ordering::Acquire));
        let Ok(mut guard) = self.last_pli_millis.lock() else {
            return false;
        };
        if let Some(last) = guard.get(&key)
            && *last != 0
            && now_millis.saturating_sub(*last) < interval_millis
        {
            return false;
        }
        if !guard.contains_key(&key) && guard.len() >= MAX_PLI_THROTTLE_SSRCS {
            guard.clear();
        }
        guard.insert(key, now_millis.max(1));
        true
    }

    // slice7: send one RTCP Picture Loss Indication naming
    // `media_ssrc` (the stream that lost a frame). Returns
    // whether a track was registered and the write was
    // accepted; the caller keeps the authenticated-
    // signalling `KeyframeRequest` as fallback either way.
    pub async fn send_picture_loss_indication_for(&self, media_ssrc: Option<u32>) -> bool {
        let Some((track, media_ssrc)) = self.feedback_target(media_ssrc) else {
            return false;
        };
        track
            .write_rtcp(vec![Box::new(
                rtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication {
                    sender_ssrc: self.feedback_ssrc, // slice7:
                    media_ssrc,
                },
            )])
            .await
            .is_ok()
    }

    /// PLI for the most recently seen video stream.
    pub async fn send_picture_loss_indication(&self) -> bool {
        self.send_picture_loss_indication_for(None).await
    }

    // slice7: send one RTCP Transport Layer NACK naming
    // `media_ssrc` for the assembler's missing sequences
    // on that stream. Returns whether a track was
    // registered and the write was accepted. This
    // assembler report is the only NACK generator (the
    // chain carries the responder cache only), so nothing
    // double-NACKs.
    pub async fn send_nack_for(&self, media_ssrc: Option<u32>, missing: &[u16]) -> bool {
        if missing.is_empty() {
            return false;
        }
        let Some((track, media_ssrc)) = self.feedback_target(media_ssrc) else {
            return false;
        };
        let nacks = nack_pairs(missing);
        if nacks.is_empty() {
            return false;
        }
        track
            .write_rtcp(vec![Box::new(
                rtc::rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack {
                    sender_ssrc: self.feedback_ssrc, // slice7:
                    media_ssrc,
                    nacks,
                },
            )])
            .await
            .is_ok()
    }

    /// NACK for the most recently seen video stream.
    pub async fn send_nack(&self, missing: &[u16]) -> bool {
        self.send_nack_for(None, missing).await
    }

    /// Receive the next remote-track payload, or `None` when the
    /// channel is closed. Single consumer: concurrent callers
    /// share one receiver.
    pub async fn recv(&self) -> Option<RemoteTrackPayload> {
        let mut guard = self.receiver.lock().await;
        let receiver = guard.as_mut()?;
        receiver.recv().await
    }
}

/// Event handler for a peer connection.
///
/// Every gathered ICE candidate is serialised to JSON and sent
/// over the signalling channel as `CallSignaling::IceCandidate`.
/// When a track sink is attached, every RTP packet on a remote
/// track is forwarded to it as (kind, payload). When a connected
/// flag is attached, it is set the moment the peer connection (or
/// its ICE transport) reaches Connected, so the app can move the
/// call to `Connected`.
#[derive(Clone, Debug, Default)]
pub struct CallEventHandler {
    signalling: Option<mpsc::Sender<CallSignaling>>,
    track_sink: Option<RemoteTrackSink>,
    connected: Option<Arc<AtomicBool>>,
    // slice6: transport axis shared with the app:
    /// 0=Live, 1=Reconnecting, 2=Dead (see
    /// `crate::call::TransportState`). ICE/PC Disconnected
    /// sets Reconnecting, Failed/Closed sets Dead,
    /// Connected/Completed restores Live — the app polls
    /// this beside the connected flag.
    transport: Option<Arc<AtomicU8>>,
    /// Tokio runtime the remote-track pump is spawned on. The
    /// peer-connection driver invokes `on_track` from its own
    /// task, which runs on the runtime the connection was built
    /// with — but an ambient `tokio::spawn` there only works
    /// while that task happens to run inside a tokio context.
    /// A driver on another executor (the mock runtime in tests,
    /// or any future driver change) has no tokio context, and
    /// `tokio::spawn` panics on its thread — killing the driver
    /// task and stalling the call at Connecting with no error
    /// anywhere. Capturing the handle at build time (when the
    /// builder runs on the app's runtime) and spawning on it
    /// explicitly removes that assumption. `None` keeps the old
    /// ambient-spawn behaviour for handlers built outside a
    /// runtime.
    spawn_handle: Option<tokio::runtime::Handle>,
    /// Always-relay-calls: drop non-relay candidates instead
    /// of signalling them (see `IceConfig::candidate_may_be_signalled`).
    relay_only: bool,
    allow_loopback_candidates: bool,
    /// Live remote-track pump tasks. A leg carries one audio
    /// and one video track; a peer offering many m-lines
    /// must not be able to spawn unbounded pump tasks (each
    /// holding a track and buffering into the sink).
    active_track_pumps: Arc<AtomicUsize>,
    /// Candidates already handed to signalling, by exact
    /// candidate string. Gathering reports the same srflx
    /// candidate once per STUN server (three by default) and
    /// the same host candidate once per socket family, and
    /// every duplicate used to burn a slot in the app's
    /// 32-deep signalling channel — which is drained by a
    /// forwarder that only starts after the offer send, and
    /// that retries each send for seconds. A full channel
    /// silently dropped the late-arriving srflx candidates
    /// (the ones that cross NAT) while the duplicates of
    /// the early host candidates got through. Dedupe here,
    /// at the source, so the channel only ever carries
    /// distinct candidates plus one end-of-candidates.
    signalled_candidates: Arc<std::sync::Mutex<HashSet<String>>>,
}

impl CallEventHandler {
    /// Handler that forwards ICE candidates to `signalling`.
    /// Pass `None` when no signalling channel is attached yet.
    #[must_use]
    pub fn new(signalling: Option<mpsc::Sender<CallSignaling>>) -> Self {
        Self {
            signalling,
            track_sink: None,
            connected: None,
            transport: None, // slice6
            spawn_handle: None,
            relay_only: false,
            allow_loopback_candidates: false,
            active_track_pumps: Arc::new(AtomicUsize::new(0)),
            signalled_candidates: Arc::new(std::sync::Mutex::new(HashSet::new())),
        }
    }

    /// Handler that forwards ICE candidates to `signalling` and
    /// remote-track frames to `track_sink`.
    #[must_use]
    pub fn with_track_sink(
        signalling: Option<mpsc::Sender<CallSignaling>>,
        track_sink: RemoteTrackSink,
    ) -> Self {
        Self {
            signalling,
            track_sink: Some(track_sink),
            connected: None,
            transport: None, // slice6
            spawn_handle: None,
            relay_only: false,
            allow_loopback_candidates: false,
            active_track_pumps: Arc::new(AtomicUsize::new(0)),
            signalled_candidates: Arc::new(std::sync::Mutex::new(HashSet::new())),
        }
    }

    /// Handler that also sets `connected` when the connection
    /// reaches Connected (peer-connection or ICE state).
    #[must_use]
    pub fn with_connected_flag(
        signalling: Option<mpsc::Sender<CallSignaling>>,
        track_sink: Option<RemoteTrackSink>,
        connected: Arc<AtomicBool>,
    ) -> Self {
        Self {
            signalling,
            track_sink,
            connected: Some(connected),
            transport: None, // slice6
            spawn_handle: None,
            relay_only: false,
            allow_loopback_candidates: false,
            active_track_pumps: Arc::new(AtomicUsize::new(0)),
            signalled_candidates: Arc::new(std::sync::Mutex::new(HashSet::new())),
        }
    }

    // slice6: attach the shared transport-axis flag.
    /// Attach the transport flag (0 Live / 1 Reconnecting
    /// / 2 Dead) the ICE/PC state callbacks maintain.
    #[must_use]
    pub fn with_transport_flag(mut self, transport: Arc<AtomicU8>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Always-relay-calls: only `typ relay` candidates are
    /// signalled; host/srflx candidates never leave the device.
    #[must_use]
    pub fn with_relay_only(mut self, relay_only: bool) -> Self {
        self.relay_only = relay_only;
        self
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_loopback_candidates_for_tests(mut self) -> Self {
        self.allow_loopback_candidates = true;
        self
    }

    /// Attach the tokio runtime the remote-track pump is
    /// spawned on (see the `spawn_handle` field): callers that
    /// build the handler on a runtime pass its handle here, so
    /// `on_track` never depends on an ambient tokio context.
    #[must_use]
    pub fn with_spawn_handle(mut self, handle: tokio::runtime::Handle) -> Self {
        self.spawn_handle = Some(handle);
        self
    }

    /// Claim one candidate string for signalling: `true`
    /// the first time it is seen on this connection, `false`
    /// for every duplicate gathering report of it. The
    /// empty end-of-candidates marker is claimed once too.
    fn claim_candidate(&self, candidate: &str) -> bool {
        self.signalled_candidates
            .lock()
            .map_or(true, |mut seen| seen.insert(candidate.to_string()))
    }

    /// Mark the attached connected flag, if any.
    fn mark_connected(&self) {
        if let Some(connected) = self.connected.as_ref() {
            connected.store(true, Ordering::Release);
        }
        self.mark_transport(0);
    }

    // slice6: record one transport-axis transition.
    fn mark_transport(&self, code: u8) {
        if let Some(transport) = self.transport.as_ref() {
            // Dead is sticky within one connection: a late
            // Disconnected after Failed must not resurrect
            // a reconnecting claim for a dead path. Live
            // (a successful restart on the same connection)
            // still clears it.
            if code == 1 && transport.load(Ordering::Acquire) == 2 {
                return;
            }
            transport.store(code, Ordering::Release);
        }
    }
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for CallEventHandler {
    async fn on_ice_candidate(&self, event: RTCPeerConnectionIceEvent) {
        let Some(signalling) = self.signalling.as_ref() else {
            return;
        };
        let Ok(mut init) = event.candidate.to_json() else {
            return;
        };
        if self.relay_only && candidate_type(&init.candidate) != Some("relay") {
            return;
        }
        // Never signal the related (base) address: for a
        // relay candidate it is our own address, which
        // always-relay mode exists to hide. Candidates the
        // peer's policy would refuse (loopback, link-local)
        // are not signalled at all.
        // The gathering-server URL (our TURN server) is
        // local-only metadata; the peer never needs it.
        init.url = None;
        init.candidate = strip_related_address(&init.candidate);
        if !self.allow_loopback_candidates
            && !init.candidate.is_empty()
            && !remote_ice_candidate_allowed(&init.candidate)
        {
            return;
        }
        if !self.claim_candidate(&init.candidate) {
            return;
        }
        let Ok(json) = serde_json::to_string(&init) else {
            return;
        };
        // Never block the ICE driver task on a full
        // signalling channel (that stalls gathering itself:
        // STUN responses stop being processed and srflx
        // candidates never arrive), but never drop the
        // candidate either — WebRTC does not re-trickle, so
        // a dropped srflx candidate can be the difference
        // between connecting and the ring timeout. On a
        // full channel, hand the send to a spawned task
        // that waits for room; the forwarder drains within
        // seconds, and a closed channel ends the task.
        match signalling.try_send(CallSignaling::IceCandidate(json)) {
            Err(tokio::sync::mpsc::error::TrySendError::Full(signal)) => {
                let signalling = signalling.clone();
                let deliver = async move {
                    let _ = signalling.send(signal).await;
                };
                match &self.spawn_handle {
                    Some(handle) => {
                        handle.spawn(deliver);
                    }
                    None => {
                        if let Ok(handle) = tokio::runtime::Handle::try_current() {
                            handle.spawn(deliver);
                        }
                    }
                }
            }
            Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    async fn on_ice_connection_state_change(&self, state: RTCIceConnectionState) {
        tracing::info!("call ICE state: {state:?}");
        // slice6: transport axis from real ICE state.
        match state {
            RTCIceConnectionState::Connected | RTCIceConnectionState::Completed => {
                // ICE proves a pair, not DTLS/media:
                // transport axis only. Connected is claimed
                // solely by on_connection_state_change (PC
                // Connected = ICE + DTLS), so a DTLS-dead
                // call stays Connecting and fails honestly.
                self.mark_transport(0);
            }
            RTCIceConnectionState::Disconnected => self.mark_transport(1),
            RTCIceConnectionState::Failed | RTCIceConnectionState::Closed => {
                self.mark_transport(2);
            }
            _ => {}
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        tracing::info!("call peer-connection state: {state:?}");
        // slice6: same axis from the PC state (DTLS death
        // shows here even when ICE still claims connected).
        match state {
            RTCPeerConnectionState::Connected => self.mark_connected(),
            RTCPeerConnectionState::Disconnected => self.mark_transport(1),
            RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed => {
                self.mark_transport(2);
            }
            _ => {}
        }
    }

    async fn on_track(&self, track: Arc<dyn TrackRemote>) {
        tracing::info!("remote media track received");
        struct PumpSlot(Arc<AtomicUsize>);
        impl Drop for PumpSlot {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        const MAX_TRACK_PUMPS: usize = 16;
        let Some(sink) = self.track_sink.clone() else {
            return;
        };
        // Bound pump tasks per connection (one audio + one
        // video track per leg, with headroom for
        // renegotiation): extra remote tracks are refused
        // rather than spawning a task each.
        if self.active_track_pumps.fetch_add(1, Ordering::AcqRel) >= MAX_TRACK_PUMPS {
            self.active_track_pumps.fetch_sub(1, Ordering::AcqRel);
            return;
        }
        // Decrement on drop, not only on clean exit: a
        // panicking pump must not leak its slot forever.
        let slot = PumpSlot(Arc::clone(&self.active_track_pumps));
        // Spawn the pump on the captured runtime handle when
        // there is one; only fall back to the ambient `tokio::
        // spawn` for handlers built outside a runtime (which
        // panics when the driver thread has no tokio context —
        // see the `spawn_handle` field).
        let pump = async move {
            const MAX_RTP_PAYLOAD_BYTES: usize = 16 * 1024;
            let kind = if matches!(track.kind().await, RtpCodecKind::Audio) {
                "audio"
            } else {
                "video"
            };
            // slice7: remember the remote video track so the
            // pipeline can PLI its sender (media SSRC from
            // the track's declared SSRCs, refreshed from the
            // first packet below when undeclared).
            if kind == "video" {
                let ssrc = track.ssrcs().await.into_iter().next().unwrap_or(0);
                sink.register_remote_video_track(Arc::clone(&track), ssrc);
            }
            while let Some(event) = track.poll().await {
                if let TrackRemoteEvent::OnRtpPacket(packet) = event {
                    if kind == "video" {
                        sink.register_remote_video_track(Arc::clone(&track), packet.header.ssrc);
                    }
                    // A real Opus/VP8 RTP payload is at most
                    // ~1.2 KiB of media plus relay/SFrame
                    // overhead; anything far larger is not a
                    // frame this pipeline can use, and copying
                    // it into the 128-deep sink would let one
                    // peer pin megabytes per track.
                    if packet.payload.len() > MAX_RTP_PAYLOAD_BYTES {
                        continue;
                    }
                    // Drop, never block, when the sink is
                    // full: this is live media (a queued
                    // packet is already stale), and blocking
                    // here stalls the track pump — and, once
                    // the pipeline has stopped consuming,
                    // leaks the task holding the track.
                    let mut payload = RemoteTrackPayload::with_rtp_marker(
                        kind,
                        packet.payload.to_vec(),
                        packet.header.sequence_number,
                        packet.header.timestamp,
                        packet.header.marker,
                    );
                    payload.ssrc = Some(packet.header.ssrc); // slice7:
                    let _ = sink.sender().try_send(payload);
                }
            }
            drop(slot);
        };
        match &self.spawn_handle {
            Some(handle) => {
                handle.spawn(pump);
            }
            None => {
                // Never `tokio::spawn` blindly: on a driver
                // thread without a tokio context it panics
                // and kills the driver. Drop the track
                // instead (the slot guard frees the count).
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(pump);
                }
            }
        }
    }
}

/// SSRCs handed out to locally created tracks, unique per
/// process so two tracks on one connection never collide.
static NEXT_SSRC: AtomicU32 = AtomicU32::new(0x10_00_00_00);

/// Build a local static-RTP track for one codec.
fn local_track(
    kind: RtpCodecKind,
    mime_type: &str,
    clock_rate: u32,
    channels: u16,
    label: &str,
) -> TrackLocalStaticRTP {
    let codec = RTCRtpCodec {
        mime_type: mime_type.to_string(),
        clock_rate,
        channels,
        sdp_fmtp_line: String::new(),
        rtcp_feedback: Vec::new(),
    };
    let ssrc = NEXT_SSRC.fetch_add(1, Ordering::Relaxed);
    let track = MediaStreamTrack::new(
        uuid::Uuid::now_v7().to_string(),
        uuid::Uuid::now_v7().to_string(),
        label.to_string(),
        kind,
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(ssrc),
                ..Default::default()
            },
            codec,
            ..Default::default()
        }],
    );
    TrackLocalStaticRTP::new(track)
}

/// Create a WebRTC peer connection with the default ICE
/// configuration (public STUN for srflx NAT discovery, no
/// TURN). `signalling`
/// receives every gathered ICE candidate as
/// `CallSignaling::IceCandidate`; pass `None` to gather without
/// forwarding. Returns an `Arc<dyn PeerConnection>` so the initiator
/// can share it across tasks.
///
/// # Errors
///
/// Returns an error if the operation fails.
// The future is large because it holds the peer-connection builder
// state; it is awaited exactly once by the initiator.
#[expect(clippy::large_futures)]
pub async fn create_peer_connection(
    signalling: Option<mpsc::Sender<CallSignaling>>,
) -> Result<Arc<dyn PeerConnection>> {
    create_peer_connection_with_sink(signalling, None).await
}

/// Like `create_peer_connection`, but also forwards remote-track
/// RTP payloads to `track_sink`.
///
/// # Errors
///
/// Returns an error if the operation fails.
#[expect(clippy::large_futures)]
pub async fn create_peer_connection_with_sink(
    signalling: Option<mpsc::Sender<CallSignaling>>,
    track_sink: Option<RemoteTrackSink>,
) -> Result<Arc<dyn PeerConnection>> {
    create_peer_connection_configured(signalling, track_sink, None, &IceConfig::default()).await
}

/// Create a peer connection with explicit ICE servers and an
/// optional connected flag (set when the connection reaches
/// Connected). `ice` carries the STUN servers and the optional
/// user-configured TURN relay; `relay_only` on the config forces
/// relay candidates when a TURN server is configured.
///
/// # Errors
///
/// Returns an error if the operation fails.
// slice7: marks inbound PLI for delivery to the
// application. Inbound RTCP otherwise stops at the
// interceptor chain terminus, so without this the local
// track never sees the peer's keyframe requests. Only PLI
// is marked: receiver reports, NACKs and TWCC feedback are
// acted on by the chain itself (stats, retransmission,
// GCC) and must not also flood the application.
#[derive(Default)]
struct PliDeliveryInterceptor {
    read_queue: std::collections::VecDeque<rtc::interceptor::TaggedPacket>,
    write_queue: std::collections::VecDeque<rtc::interceptor::TaggedPacket>,
}

impl rtc::sansio::Protocol<rtc::interceptor::TaggedPacket, rtc::interceptor::TaggedPacket, ()>
    for PliDeliveryInterceptor
{
    type Rout = rtc::interceptor::TaggedPacket;
    type Wout = rtc::interceptor::TaggedPacket;
    type Eout = ();
    type Error = rtc::shared::error::Error;
    type Time = std::time::Instant;

    fn handle_read(
        &mut self,
        mut msg: rtc::interceptor::TaggedPacket,
    ) -> std::result::Result<(), Self::Error> {
        if let rtc::interceptor::Packet::Rtcp(packets) = &msg.message.packet
            && packets.iter().any(|packet| {
                packet
                    .as_any()
                    .downcast_ref::<rtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication>()
                    .is_some()
            })
        {
            msg.message
                .attributes
                .push(rtc::interceptor::Attribute::DeliverToApplication);
        }
        self.read_queue.push_back(msg);
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.read_queue.pop_front()
    }

    fn handle_write(
        &mut self,
        msg: rtc::interceptor::TaggedPacket,
    ) -> std::result::Result<(), Self::Error> {
        self.write_queue.push_back(msg);
        Ok(())
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        self.write_queue.pop_front()
    }
}

impl rtc::interceptor::Interceptor for PliDeliveryInterceptor {
    fn bind_local_stream(&mut self, _info: &rtc::interceptor::StreamInfo) {}
    fn unbind_local_stream(&mut self, _info: &rtc::interceptor::StreamInfo) {}
    fn bind_remote_stream(&mut self, _info: &rtc::interceptor::StreamInfo) {}
    fn unbind_remote_stream(&mut self, _info: &rtc::interceptor::StreamInfo) {}
}

/// slice7: register only the codecs this stack actually
/// encodes/decodes — Opus (PT 111) and VP8 (PT 96). The
/// rtc default set also advertises G.722/PCMU/PCMA, VP9,
/// H.264, AV1, H.265 and an RTX repair codec per video
/// codec, none of which the pipeline can produce or
/// consume; advertising them invites a peer to negotiate
/// media we would silently drop. Feedback advertised is
/// exactly what the interceptor chain implements: `nack`,
/// `nack pli` (see `configure_nack`) and `transport-cc`
/// (see `configure_congestion_control`). No REMB, no FIR,
/// no RTX until each is implemented end to end.
fn register_implemented_codecs(media_engine: &mut MediaEngine) -> Result<()> {
    use rtc::rtp_transceiver::rtp_sender::RTCRtpCodecParameters;
    media_engine
        .register_codec(
            RTCRtpCodecParameters {
                rtp_codec: RTCRtpCodec {
                    mime_type: "audio/opus".to_string(),
                    clock_rate: 48_000,
                    channels: 2,
                    // inband FEC + DTX are both driven by the
                    // loss estimate in `audio.rs`.
                    sdp_fmtp_line: "minptime=10;useinbandfec=1;usedtx=1".to_string(),
                    rtcp_feedback: Vec::new(),
                },
                payload_type: 111,
            },
            RtpCodecKind::Audio,
        )
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    media_engine
        .register_codec(
            RTCRtpCodecParameters {
                rtp_codec: RTCRtpCodec {
                    mime_type: "video/VP8".to_string(),
                    clock_rate: 90_000,
                    channels: 0,
                    sdp_fmtp_line: String::new(),
                    rtcp_feedback: Vec::new(),
                },
                payload_type: 96,
            },
            RtpCodecKind::Video,
        )
        .map_err(|e| MediaError::WebRtc(e.to_string()))
}

/// RTCP interceptor chain for every peer connection
/// (slice7):
/// - Sender/Receiver Reports (loss/jitter/RTT for the
///   adaptive loop, NTP mapping for lip-sync),
/// - NACK responder cache + assembler-generated NACKs
///   (the VP8 assembler
///   is sequence-aware now — `vp8_reorder` — so a
///   retransmitted fragment lands in its reorder buffer
///   instead of corrupting the frame),
/// - send-side congestion control: GCC estimator over
///   TWCC feedback, with its pacer. The estimate reaches
///   the adaptive ladder through outbound-rtp
///   `target_bitrate` stats (see
///   `collect_counter_snapshot`), so the ladder and the
///   pacer share one measured budget instead of the
///   ladder probing blindly,
/// - PLI delivery marking, so a peer's keyframe request
///   reaches the local track's poll loop.
fn rtcp_interceptor_registry(media_engine: &mut MediaEngine) -> Result<Registry> {
    let registry = configure_rtcp_reports(Registry::new());
    // slice7: NACK responder only — the assembler
    // (`vp8_reorder`) is the single NACK generator. It
    // knows frame boundaries, the reorder deadline and
    // per-source sequence spaces; the interceptor
    // generator would double-NACK on 1:1 legs and, on
    // group legs, NACK the multiplexed relay sequence
    // space as if it were one stream (see pipeline
    // feedback attribution note). Feedback registration
    // mirrors `configure_nack`'s SDP claims.
    for parameter in ["", "pli"] {
        media_engine.register_feedback(
            rtc::rtp_transceiver::rtp_sender::RTCPFeedback {
                typ: "nack".to_string(),
                parameter: parameter.to_string(),
            },
            RtpCodecKind::Video,
        );
    }
    let registry = registry.with(
        rtc::interceptor::Slot::NackResponder,
        rtc::interceptor::NackResponderBuilder::new().build(),
    );
    // Start at a 720p-class rate (the ladder's unknown-link
    // ceiling), floor below audio+lowest video so a
    // collapse can still pace, cap at the ladder's top.
    let gcc = rtc::interceptor::Gcc::new(1_200_000.0, 50_000.0, 50_000_000.0);
    let registry =
        configure_congestion_control(registry, gcc, CongestionFeedback::Twcc, media_engine)
            .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    Ok(registry.with(
        rtc::interceptor::Slot::from(12_500usize),
        PliDeliveryInterceptor::default(),
    ))
}

/// Create a peer connection with the given ICE config,
/// signalling sender, remote-track sink and connected flag.
///
/// # Errors
///
/// Returns `MediaError::WebRtc` when the underlying peer
/// connection cannot be created or configured.
#[expect(clippy::large_futures)]
pub async fn create_peer_connection_configured(
    signalling: Option<mpsc::Sender<CallSignaling>>,
    track_sink: Option<RemoteTrackSink>,
    connected: Option<Arc<AtomicBool>>,
    ice: &IceConfig,
) -> Result<Arc<dyn PeerConnection>> {
    // slice6: delegate, no transport flag attached.
    create_peer_connection_configured_with_transport(signalling, track_sink, connected, None, ice)
        .await
}

/// slice6: like [`create_peer_connection_configured`], plus
/// the shared transport-axis flag (0 Live / 1 Reconnecting
/// / 2 Dead) maintained from ICE/PC state changes.
///
/// # Errors
///
/// Returns an error if the operation fails.
#[expect(clippy::large_futures)]
pub async fn create_peer_connection_configured_with_transport(
    signalling: Option<mpsc::Sender<CallSignaling>>,
    track_sink: Option<RemoteTrackSink>,
    connected: Option<Arc<AtomicBool>>,
    transport: Option<Arc<AtomicU8>>,
    ice: &IceConfig,
) -> Result<Arc<dyn PeerConnection>> {
    ice.validate()?;
    let mut media_engine = MediaEngine::default();
    register_implemented_codecs(&mut media_engine)?; // slice7:
    let interceptor_registry = rtcp_interceptor_registry(&mut media_engine)?;
    let mut config_builder = RTCConfigurationBuilder::default().with_ice_servers(ice.ice_servers());
    if ice.use_relay_only() {
        config_builder = config_builder.with_ice_transport_policy(RTCIceTransportPolicy::Relay);
    }
    let config = config_builder.build();
    let setting_engine = SettingEngineBuilder::default()
        .with_crypto_provider(Arc::new(crypto::providers::RingProvider::new()))
        .build();
    let mut handler = match connected {
        Some(flag) => CallEventHandler::with_connected_flag(signalling, track_sink, flag),
        None => match track_sink {
            Some(sink) => CallEventHandler::with_track_sink(signalling, sink),
            None => CallEventHandler::new(signalling),
        },
    };
    // The builder runs on the caller's runtime: capture its
    // handle so `on_track` spawns the remote-track pump there
    // instead of assuming an ambient tokio context on the
    // driver thread (see `CallEventHandler::spawn_handle`).
    handler = handler.with_relay_only(ice.use_relay_only());
    if let Some(transport) = transport {
        handler = handler.with_transport_flag(transport); // slice6
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handler = handler.with_spawn_handle(handle);
    }
    let pc = PeerConnectionBuilder::new()
        .with_configuration(config)
        .with_media_engine(media_engine)
        .with_interceptor_registry(interceptor_registry)
        .with_setting_engine(setting_engine)
        .with_runtime(Arc::new(TokioRuntime))
        .with_handler(Arc::new(handler))
        // Dedicated reactor pool (bounded, process-global,
        // lazily threaded): with the default pool size 0 the
        // crate's `Drop` does NOT stop the driver task, and
        // the app drops peer connections without an async
        // `close()` on every path that is not a live call —
        // warm pre-gather refresh evicts two PCs every 40 s,
        // chat switches and call cleanup drop theirs. Each
        // leaked driver kept its three UDP sockets, ICE
        // agent and handler (holding the shared connected
        // flag) alive for the process lifetime, so a day of
        // chat opens accumulated hundreds of sockets toward
        // FD exhaustion, after which new PCs fail to build.
        // A non-zero pool makes Drop signal the driver to
        // stop and release its sockets. Four slots bound the
        // parked reactor threads; group-call legs share them
        // round-robin.
        .with_dedicated_reactor_pool_size(4)
        // Three UDP sockets: the IPv4 wildcard gathers the
        // device's LAN address (the candidate a remote peer on
        // the same Wi-Fi dials), the IPv6 wildcard gathers its
        // global/ULA IPv6 addresses (without it an IPv6-only
        // or dual-stack mobile network produced no IPv6 host
        // or srflx candidate at all — gathering was IPv4-only
        // while the peer may be reachable over IPv6 first),
        // and the loopback socket gathers
        // a 127.0.0.1 candidate. The wildcard socket alone only
        // ever yields the default-route address, so two aether
        // instances on the same device (or a test pair in one
        // process) had no loopback pair to check — ICE sat in
        // Checking forever with a candidate pair that could never
        // answer, and every call failed at the 45 s ring timeout.
        // A loopback candidate is useless to a remote peer, but
        // harmless: only a pair whose checks get answered is ever
        // nominated, so the LAN candidate still wins on real
        // devices.
        .with_udp_addrs(vec!["0.0.0.0:0", "[::]:0", "127.0.0.1:0"])
        .build()
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    let pc: Arc<dyn PeerConnection> = Arc::new(pc);
    register_relay_only(&pc, ice.use_relay_only());
    Ok(pc)
}

/// Add an Opus audio track to a peer connection and return it so
/// the initiator can write RTP packets to it.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub async fn add_audio_track(pc: &Arc<dyn PeerConnection>) -> Result<Arc<TrackLocalStaticRTP>> {
    let track = Arc::new(local_track(
        RtpCodecKind::Audio,
        "audio/opus",
        48_000,
        2,
        "audio",
    ));
    pc.add_track(Arc::clone(&track) as Arc<dyn TrackLocal>)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    Ok(track)
}

/// Add a VP8 video track to a peer connection and return it so
/// the initiator can write RTP packets to it.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub async fn add_video_track(pc: &Arc<dyn PeerConnection>) -> Result<Arc<TrackLocalStaticRTP>> {
    let track = Arc::new(local_track(
        RtpCodecKind::Video,
        "video/VP8",
        90_000,
        0,
        "video",
    ));
    pc.add_track(Arc::clone(&track) as Arc<dyn TrackLocal>)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    Ok(track)
}

/// How long offer/answer creation waits for ICE gathering
/// so the returned SDP carries candidates inline. Host
/// candidates are immediate and srflx is one STUN round
/// trip; the cap only bites when STUN/TURN is unreachable,
/// where waiting longer gathers nothing anyway — late
/// candidates still trickle via `on_ice_candidate`.
const INLINE_ICE_GATHER_WAIT: std::time::Duration = std::time::Duration::from_millis(1_500);

async fn inline_gathered_sdp(
    pc: &Arc<dyn PeerConnection>,
    fallback: String,
    relay_only: bool,
) -> String {
    // Tiered: EOC or NAT-crossing (srflx/relay) exits
    // immediately; host-only waits cap; no candidate waits
    // longer (empty SDP is the failure mode); relay-only
    // waits longest for TURN allocation.
    let started = tokio::time::Instant::now();
    let mut best = fallback;
    loop {
        if let Some(desc) = pc.local_description().await {
            let stripped = strip_sdp_related_addresses(&desc.sdp, relay_only);
            let has_candidate = stripped.contains("a=candidate:");
            let nat_crossing = stripped.contains(" typ srflx") || stripped.contains(" typ relay");
            let done = stripped.lines().any(|l| l.trim() == "a=end-of-candidates")
                || (nat_crossing && !relay_only)
                || (relay_only && stripped.contains(" typ relay"));
            if has_candidate {
                best = stripped;
            }
            if done {
                return best;
            }
            let cap_ms = if relay_only {
                4_000
            } else if has_candidate {
                1_500
            } else {
                2_500
            };
            if started.elapsed() >= std::time::Duration::from_millis(cap_ms) {
                return best;
            }
        } else if started.elapsed() >= INLINE_ICE_GATHER_WAIT {
            return best;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

/// Create an SDP offer on a peer connection and set it as the local
/// description. Returns the offer as text.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub async fn create_offer(pc: &Arc<dyn PeerConnection>) -> Result<SdpOffer> {
    let offer = pc
        .create_offer(None)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    let sdp_type = offer.sdp_type.to_string();
    let relay_only = pc_relay_only(pc);
    let fallback = strip_sdp_related_addresses(&offer.sdp, relay_only);
    pc.set_local_description(offer)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    let sdp = inline_gathered_sdp(pc, fallback, relay_only).await;
    Ok(SdpOffer { sdp_type, sdp })
}

/// Create an ICE-restart offer (new ufrag, candidates
/// re-gathered on the current network) and set it as the
/// local description. Used when the network path changes
/// mid-call (Wi-Fi↔cellular, roam, offline→online — see
/// `adaptive::NetworkChangeDetector`); the caller sends the
/// returned offer over the same authenticated signalling
/// channel as the original offer, and the peer answers it
/// like any renegotiation.
///
/// # Errors
///
/// Returns an error if the offer cannot be created or set.
pub async fn create_ice_restart_offer(pc: &Arc<dyn PeerConnection>) -> Result<SdpOffer> {
    let offer = pc
        .create_offer(Some(rtc::peer_connection::configuration::RTCOfferOptions {
            ice_restart: true,
        }))
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    let sdp_type = offer.sdp_type.to_string();
    let relay_only = pc_relay_only(pc);
    let fallback = strip_sdp_related_addresses(&offer.sdp, relay_only);
    pc.set_local_description(offer)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    let sdp = inline_gathered_sdp(pc, fallback, relay_only).await;
    Ok(SdpOffer { sdp_type, sdp })
}

/// Collect one cumulative-counter snapshot from the peer
/// connection's stats for the adaptive controller: outbound
/// RTP bytes/packets summed over streams, remote-inbound
/// (RTCP RR) packets lost / jitter / round-trip, and the
/// nominated candidate pair's available-bitrate estimate and
/// current RTT when the transport reports them (0/absent
/// without congestion feedback — the controller's throughput
/// estimator covers that case). Missing stats stay `None`,
/// never invented.
pub async fn collect_counter_snapshot(
    pc: &Arc<dyn PeerConnection>,
    taken_at_ms: u64,
) -> crate::adaptive::CounterSnapshot {
    use rtc::statistics::StatsSelector;
    use rtc::statistics::report::RTCStatsReportEntry;
    let report = pc
        .get_stats(std::time::Instant::now(), StatsSelector::None)
        .await;
    let mut snapshot = crate::adaptive::CounterSnapshot {
        taken_at_ms,
        ..crate::adaptive::CounterSnapshot::default()
    };
    let seconds_to_ms = |seconds: f64| -> Option<u32> {
        if seconds.is_finite() && seconds > 0.0 {
            // Bounded before the cast: stats seconds are small,
            // and anything absurd clamps instead of wrapping.
            #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let millis = (seconds * 1000.0).round().clamp(0.0, f64::from(u32::MAX)) as u32;
            Some(millis)
        } else {
            None
        }
    };
    for entry in report.iter() {
        match entry {
            RTCStatsReportEntry::OutboundRtp(outbound) => {
                snapshot.bytes_sent = snapshot
                    .bytes_sent
                    .saturating_add(outbound.sent_rtp_stream_stats.bytes_sent);
                snapshot.packets_sent = snapshot
                    .packets_sent
                    .saturating_add(outbound.sent_rtp_stream_stats.packets_sent);
                // slice7: the GCC congestion-control estimate
                // is reported per outbound stream as
                // `target_bitrate` — the same connection-wide
                // estimate on every stream, so take the max,
                // never the sum (summing audio+video would
                // double the measured budget).
                let target = outbound.target_bitrate;
                if target.is_finite() && target > 0.0 {
                    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let bps = target as u64;
                    snapshot.available_outgoing_bps = Some(
                        snapshot
                            .available_outgoing_bps
                            .map_or(bps, |prev| prev.max(bps)),
                    );
                }
            }
            RTCStatsReportEntry::RemoteInboundRtp(remote) => {
                let lost = remote.received_rtp_stream_stats.packets_lost;
                if lost > 0 {
                    snapshot.packets_lost =
                        snapshot.packets_lost.saturating_add(lost.unsigned_abs());
                }
                if snapshot.jitter_ms.is_none() {
                    snapshot.jitter_ms = seconds_to_ms(remote.received_rtp_stream_stats.jitter);
                }
                if snapshot.round_trip_ms.is_none() {
                    snapshot.round_trip_ms = seconds_to_ms(remote.round_trip_time);
                }
            }
            RTCStatsReportEntry::IceCandidatePair(pair) => {
                if pair.available_outgoing_bitrate.is_finite()
                    && pair.available_outgoing_bitrate > 0.0
                {
                    // Finite and positive, checked just above;
                    // a bitrate estimate never nears u64 range.
                    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let bps = pair.available_outgoing_bitrate as u64;
                    // slice7: GCC's estimate (outbound
                    // target_bitrate, above) wins; the
                    // candidate-pair figure only fills in
                    // when no congestion estimate exists.
                    if snapshot.available_outgoing_bps.is_none() {
                        snapshot.available_outgoing_bps = Some(bps);
                    }
                }
                if snapshot.round_trip_ms.is_none() {
                    snapshot.round_trip_ms = seconds_to_ms(pair.current_round_trip_time);
                }
            }
            _ => {}
        }
    }
    snapshot
}

/// Run adaptive call quality for one call until `stop` is
/// set: every 2 s, collect stats, feed the controller with
/// the app's current context (network kind, metered, battery
/// — the platform facts only the app can read) plus the
/// device's local address identity, and apply the decision
/// to the pipeline (Opus/VP8 bitrate ladder, rung scaling and
/// pacing). A detected network change resets the link
/// estimate and, when `restart_tx` is given, sends an
/// ICE-restart offer there for the app to forward over
/// authenticated signalling. Without `restart_tx` the
/// quality still adapts; only the path recovery is skipped.
///
/// `budget_cap` is the mesh fan-out accountant: called each
/// tick with the transport-*reported* available outgoing
/// bitrate (`None` when unreported — deliberately not the
/// throughput estimate, which measures one copy and would
/// double-divide); a returned cap becomes
/// the encode ceiling (`user_max_bitrate_bps`, tightened
/// against any user ceiling already in the context). `None`
/// = no group call live, the 1:1 budget stands.
pub async fn run_adaptive_loop<F, G>(
    pc: Arc<dyn PeerConnection>,
    pipeline: Arc<crate::pipeline::MediaPipeline>,
    starting_rung: usize,
    context: F,
    budget_cap: G,
    restart_tx: Option<mpsc::Sender<SdpOffer>>,
    stop: Arc<AtomicBool>,
) where
    F: Fn() -> (crate::adaptive::CallContext, Option<String>) + Send,
    G: Fn(Option<u64>) -> Option<u64> + Send,
{
    use crate::adaptive::{
        AdaptiveController, AdaptivePolicy, NetworkChangeAction, NetworkChangeDetector, StatsSample,
    };
    let mut controller =
        AdaptiveController::with_starting_rung(AdaptivePolicy::default(), starting_rung);
    let mut detector = NetworkChangeDetector::default();
    let mut previous: Option<crate::adaptive::CounterSnapshot> = None;
    let started = std::time::Instant::now();
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while !stop.load(Ordering::Acquire) && !pipeline.is_stopped() {
        tick.tick().await;
        if stop.load(Ordering::Acquire) || pipeline.is_stopped() {
            break;
        }
        let now_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (mut call_context, local_addr) = context();
        if detector.observe(call_context.network, local_addr.as_deref(), now_ms)
            == NetworkChangeAction::IceRestart
        {
            controller.on_network_change();
            previous = None;
            if let Some(tx) = &restart_tx
                && let Ok(offer) = create_ice_restart_offer(&pc).await
            {
                // Bounded: a full restart channel (app not
                // draining) must not wedge this loop forever,
                // past `stop` and past every later adaptation.
                let _ =
                    tokio::time::timeout(std::time::Duration::from_secs(5), tx.send(offer)).await;
            }
        }
        let snapshot = collect_counter_snapshot(&pc, now_ms).await;
        let sample = match &previous {
            Some(previous) => StatsSample::from_counters_with_estimate(previous, &snapshot),
            None => StatsSample {
                taken_at_ms: now_ms,
                available_outgoing_bps: snapshot.available_outgoing_bps,
                round_trip_ms: snapshot.round_trip_ms,
                jitter_ms: snapshot.jitter_ms,
                packet_loss_permille: None,
            },
        };
        let reported_uplink_bps = snapshot.available_outgoing_bps;
        previous = Some(snapshot);
        if let Some(cap) = budget_cap(reported_uplink_bps) {
            call_context.user_max_bitrate_bps = Some(
                call_context
                    .user_max_bitrate_bps
                    .map_or(cap, |user_max| user_max.min(cap)),
            );
        }
        let decision = controller.update(&sample, &call_context);
        pipeline.apply_adaptation(decision, sample.packet_loss_permille);
    }
}

/// Largest remote SDP handed to the stack. A real
/// audio+video offer/answer is a few KiB; the cap bounds the
/// parser (and the number of m-lines / remote tracks a peer
/// can make us allocate) even for callers that bypass the
/// authenticated-signalling size check.
const MAX_REMOTE_SDP_BYTES: usize = 256 * 1024;
/// Largest trickled ICE candidate JSON handed to the stack.
const MAX_ICE_CANDIDATE_JSON_BYTES: usize = 8 * 1024;

/// Validate a remote SDP before it reaches the ICE agent:
/// size-capped, and inline `a=candidate:` lines obey the
/// same address policy as trickled candidates (a candidate
/// embedded in SDP is probed exactly like a trickled one, so
/// checking only the trickle path would leave loopback /
/// metadata probing open through the offer). Disallowed
/// candidate lines are dropped, not fatal — the call
/// continues on its remaining candidates, as with trickle.
fn sanitize_remote_sdp(sdp: &str) -> Result<String> {
    const MAX_SDP_LINES: usize = 4096;
    const MAX_MEDIA_SECTIONS: usize = 16;
    const MAX_SDP_CANDIDATES: usize = 256;
    if sdp.is_empty() || sdp.len() > MAX_REMOTE_SDP_BYTES {
        return Err(MediaError::WebRtc("remote SDP size out of range".into()));
    }
    // Structural caps, not just bytes: 256 KiB of tiny
    // m-lines would otherwise make the stack allocate
    // thousands of transceivers / remote tracks. A real
    // audio+video(+data) offer has a handful of each.
    let mut lines = 0usize;
    let mut media_sections = 0usize;
    let mut candidates = 0usize;
    let mut out = String::with_capacity(sdp.len());
    for line in sdp.lines() {
        lines += 1;
        if lines > MAX_SDP_LINES {
            return Err(MediaError::WebRtc("remote SDP has too many lines".into()));
        }
        let trimmed = line.trim();
        if trimmed.starts_with("m=") {
            media_sections += 1;
            if media_sections > MAX_MEDIA_SECTIONS {
                return Err(MediaError::WebRtc(
                    "remote SDP has too many media sections".into(),
                ));
            }
        }
        if trimmed.starts_with("a=candidate:") {
            candidates += 1;
            if candidates > MAX_SDP_CANDIDATES {
                return Err(MediaError::WebRtc(
                    "remote SDP has too many candidates".into(),
                ));
            }
            if !remote_ice_candidate_allowed(trimmed) {
                continue;
            }
        }
        if trimmed.starts_with("a=rtcp:") {
            // An rtcp address is probed like a candidate;
            // RTCP is multiplexed, so drop the line rather
            // than letting it aim probes at loopback /
            // metadata addresses the candidate check refused.
            continue;
        }
        if trimmed.starts_with("a=x-aether-pq-media:") {
            // Direct post-quantum media negotiation (see
            // `auth_signaling::DIRECT_PQ_MEDIA_SDP_ATTRIBUTE`):
            // signalling metadata for the app, already read
            // from the authenticated SDP — the WebRTC stack
            // must never see an attribute it does not speak.
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("c=") {
            // The connection address can be synthesised into
            // a default candidate by some stacks: rewrite it
            // to unspecified, ICE candidates carry the real
            // addresses (already policy-checked above).
            let mut fields = rest.split_whitespace();
            match (fields.next(), fields.next()) {
                (Some(net), Some(kind)) => {
                    let _ = write!(
                        out,
                        "c={net} {kind} {}",
                        if kind.eq_ignore_ascii_case("IP6") {
                            "::"
                        } else {
                            "0.0.0.0"
                        }
                    );
                    out.push_str("\r\n");
                    continue;
                }
                _ => continue,
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    if media_sections == 0 {
        return Err(MediaError::WebRtc(
            "remote SDP without a media section".into(),
        ));
    }
    Ok(out)
}

/// Set a remote SDP offer on a peer connection.
///
/// # Errors
///
/// Returns an error if the offer does not parse or cannot be
/// applied.
pub async fn set_remote_offer(pc: &Arc<dyn PeerConnection>, offer: &SdpOffer) -> Result<()> {
    if offer.sdp_type != "offer" {
        return Err(MediaError::WebRtc("SDP type is not offer".into()));
    }
    let desc = RTCSessionDescription::offer(sanitize_remote_sdp(&offer.sdp)?)
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    pc.set_remote_description(desc)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))
}

/// Create an SDP answer to `offer`: set it as the remote
/// description, create the answer, and set it as the local
/// description. Returns the answer as text.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub async fn create_answer(pc: &Arc<dyn PeerConnection>, offer: &SdpOffer) -> Result<SdpOffer> {
    set_remote_offer(pc, offer).await?;
    let answer = pc
        .create_answer(None)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    let sdp_type = answer.sdp_type.to_string();
    let relay_only = pc_relay_only(pc);
    let fallback = strip_sdp_related_addresses(&answer.sdp, relay_only);
    pc.set_local_description(answer)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    let sdp = inline_gathered_sdp(pc, fallback, relay_only).await;
    Ok(SdpOffer { sdp_type, sdp })
}

/// Roll back our outstanding local offer (glare yield on
/// a live call): the connection returns to its previous
/// stable state, so the peer's winning offer can then be
/// answered with [`create_answer`] instead of failing in
/// have-local-offer. Tracks and the media pipeline are
/// untouched — only the pending negotiation is abandoned.
///
/// # Errors
///
/// Returns an error if there is no pending local offer to
/// roll back or the rollback is rejected.
pub async fn rollback_local_offer(pc: &Arc<dyn PeerConnection>) -> Result<()> {
    let desc =
        RTCSessionDescription::rollback(None).map_err(|e| MediaError::WebRtc(e.to_string()))?;
    pc.set_local_description(desc)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))
}

/// Apply a remote SDP answer to a peer connection.
///
/// # Errors
///
/// Returns an error if the answer does not parse or cannot be
/// applied.
pub async fn handle_answer(pc: &Arc<dyn PeerConnection>, answer: &SdpOffer) -> Result<()> {
    if answer.sdp_type != "answer" {
        return Err(MediaError::WebRtc("SDP type is not answer".into()));
    }
    let desc = RTCSessionDescription::answer(sanitize_remote_sdp(&answer.sdp)?)
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    pc.set_remote_description(desc)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))
}

/// Whether a remote ICE candidate may be handed to the ICE
/// agent. A candidate is an instruction to send UDP/TCP
/// probes to an address of the sender's choosing, so an
/// authenticated-but-hostile peer must not be able to aim
/// those probes at this device's loopback services, the
/// cloud-metadata link-local address, multicast/broadcast,
/// or documentation/reserved space that can never be a real
/// peer. Hostnames (including mDNS `.local`) are refused:
/// Aether candidates are always IP literals, and resolving a
/// peer-chosen name would let it steer probes through DNS.
/// Private LAN and unique-local/link-local IPv6 candidates
/// stay allowed — same-Wi-Fi calls depend on them.
#[must_use]
pub fn remote_ice_candidate_allowed(candidate: &str) -> bool {
    // One candidate, bounded: a real candidate is ~100
    // bytes. Rejecting newlines also stops a second,
    // unchecked candidate riding inside the first string.
    if candidate.len() > 1024 || candidate.contains(['\r', '\n']) {
        return false;
    }
    let candidate = candidate.trim();
    let candidate = candidate.strip_prefix("a=").unwrap_or(candidate);
    let Some(rest) = candidate.strip_prefix("candidate:") else {
        return false;
    };
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // foundation component transport priority address port
    // typ type [extensions...]
    if fields.len() < 8 || fields[6] != "typ" {
        return false;
    }
    if !matches!(fields[1], "1" | "2") {
        return false;
    }
    if !fields[2].eq_ignore_ascii_case("udp") && !fields[2].eq_ignore_ascii_case("tcp") {
        return false;
    }
    if !matches!(fields[7], "host" | "srflx" | "prflx" | "relay") {
        return false;
    }
    let Ok(port) = fields[5].parse::<u16>() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    let Ok(address) = fields[4].parse::<std::net::IpAddr>() else {
        return false;
    };
    if !ip_may_be_probed(address) {
        return false;
    }
    // Extension pairs: a related address, when present, must
    // obey the same policy — it must not smuggle a loopback
    // or metadata address past the candidate-address check
    // for any stack path that reads it.
    let mut extensions = fields[8..].iter();
    while let Some(name) = extensions.next() {
        let Some(value) = extensions.next() else {
            return false;
        };
        if *name == "raddr" {
            let Ok(related) = value.parse::<std::net::IpAddr>() else {
                return false;
            };
            if !ip_may_be_probed(related) {
                return false;
            }
        }
        if *name == "rport" && value.parse::<u16>().is_err() {
            return false;
        }
    }
    true
}

fn ip_may_be_probed(address: std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(ip) => {
            let octets = ip.octets();
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_link_local()
                || ip.is_documentation()
                // 0.0.0.0/8 "this host on this network":
                // 0.0.0.1 and friends route locally on
                // Linux/Android, like loopback.
                || octets[0] == 0
                // 198.18.0.0/15 benchmarking space.
                || (octets[0] == 198 && (octets[1] & 0xfe) == 18)
                || octets[0] >= 240)
        }
        std::net::IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return ip_may_be_probed(std::net::IpAddr::V4(mapped));
            }
            let segments = ip.segments();
            // IPv4-embedding forms must not smuggle a
            // disallowed IPv4 address past the check:
            // IPv4-compatible ::a.b.c.d, NAT64
            // 64:ff9b::/96 (the
            // well-known prefix is how 169.254.169.254
            // would be reached from an IPv6-only path),
            // and 6to4 2002::/16 (embedded in bits 16-48).
            let embedded_v4 = if segments[..6] == [0, 0, 0, 0, 0, 0]
                || segments[..6] == [0x0064, 0xff9b, 0, 0, 0, 0]
            {
                Some([segments[6], segments[7]])
            } else if segments[0] == 0x2002 {
                Some([segments[1], segments[2]])
            } else {
                None
            };
            if let Some([hi, lo]) = embedded_v4 {
                let v4 = std::net::Ipv4Addr::from(u32::from(hi) << 16 | u32::from(lo));
                return ip_may_be_probed(std::net::IpAddr::V4(v4));
            }
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                // Deprecated site-local fec0::/10.
                || (segments[0] & 0xffc0) == 0xfec0
                // 2001:0000::/23 special-purpose (Teredo,
                // benchmarking, AMT, AS112, ORCHID): none is
                // a reachable peer address.
                || (segments[0] == 0x2001 && segments[1] < 0x0200)
                || segments[..2] == [0x2001, 0x0db8]
                // Teredo 2001:0000::/32 tunnels to an
                // embedded, obfuscated IPv4 endpoint, and
                // local-use NAT64 64:ff9b:1::/48 embeds
                // IPv4 at a prefix-dependent offset.
                || segments[..2] == [0x2001, 0x0000]
                || segments[..3] == [0x0064, 0xff9b, 0x0001])
        }
    }
}

/// Apply one remote ICE candidate, given as the JSON string
/// carried by `CallSignaling::IceCandidate`. A candidate
/// aimed at a disallowed address (see
/// [`remote_ice_candidate_allowed`]) is dropped, not an
/// error: the call continues on its other candidates.
///
/// # Errors
///
/// Returns an error if the JSON does not parse or the candidate
/// cannot be added.
pub async fn handle_ice_candidate(
    pc: &Arc<dyn PeerConnection>,
    candidate_json: &str,
) -> Result<()> {
    if candidate_json.len() > MAX_ICE_CANDIDATE_JSON_BYTES {
        return Err(MediaError::WebRtc(
            "ICE candidate JSON size out of range".into(),
        ));
    }
    let init: RTCIceCandidateInit =
        serde_json::from_str(candidate_json).map_err(|e| MediaError::WebRtc(e.to_string()))?;
    if init.sdp_mid.as_ref().is_some_and(|mid| mid.len() > 256)
        || init
            .username_fragment
            .as_ref()
            .is_some_and(|ufrag| ufrag.len() > 256)
        || init.url.as_ref().is_some_and(|url| url.len() > 512)
    {
        return Err(MediaError::WebRtc(
            "ICE candidate field size out of range".into(),
        ));
    }
    // An empty candidate is the end-of-candidates marker:
    // apply it so ICE can finish gathering checks instead
    // of waiting for a timeout.
    if !init.candidate.is_empty() && !remote_ice_candidate_allowed(&init.candidate) {
        return Ok(());
    }
    pc.add_ice_candidate(init)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::call::{CallSession, MediaKind};
    use tokio::time::{Duration, Instant, timeout};
    use webrtc::media_stream::Track;

    /// Two peer connections wired to signalling channels.
    /// Returns (initiator, responder, initiator signalling, responder signalling).
    #[expect(clippy::large_futures)]
    async fn make_pair() -> (
        Arc<dyn PeerConnection>,
        Arc<dyn PeerConnection>,
        mpsc::Receiver<CallSignaling>,
        mpsc::Receiver<CallSignaling>,
    ) {
        let (initiator_tx, initiator_rx) = mpsc::channel(64);
        let (responder_tx, responder_rx) = mpsc::channel(64);
        let initiator = create_peer_connection(Some(initiator_tx)).await.unwrap();
        let responder = create_peer_connection(Some(responder_tx)).await.unwrap();
        (initiator, responder, initiator_rx, responder_rx)
    }

    /// Forward ICE candidates arriving on `rx` to `peer` until
    /// 300 ms pass with no candidate. Returns how many were
    /// forwarded.
    async fn forward_candidates(
        rx: &mut mpsc::Receiver<CallSignaling>,
        peer: &Arc<dyn PeerConnection>,
    ) -> Result<usize> {
        let mut forwarded = 0;
        loop {
            match timeout(Duration::from_millis(300), rx.recv()).await {
                Ok(Some(CallSignaling::IceCandidate(json))) => {
                    handle_ice_candidate(peer, &json).await?;
                    forwarded += 1;
                }
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
        Ok(forwarded)
    }

    /// A live pair: two peer connections with track sinks and
    /// shared connected flags, plus their signalling receivers.
    /// The `direct_only` ICE config keeps gathering to host
    /// candidates (loopback), so no STUN server is contacted.
    #[expect(clippy::large_futures)]
    async fn make_live_pair() -> (
        Arc<dyn PeerConnection>,
        Arc<dyn PeerConnection>,
        RemoteTrackSink,
        RemoteTrackSink,
        Arc<AtomicBool>,
        Arc<AtomicBool>,
        mpsc::Receiver<CallSignaling>,
        mpsc::Receiver<CallSignaling>,
    ) {
        let (initiator_tx, initiator_rx) = mpsc::channel(64);
        let (responder_tx, responder_rx) = mpsc::channel(64);
        let initiator_sink = RemoteTrackSink::new();
        let responder_sink = RemoteTrackSink::new();
        let initiator_connected = Arc::new(AtomicBool::new(false));
        let responder_connected = Arc::new(AtomicBool::new(false));
        let ice = IceConfig::direct_only();
        let initiator = create_peer_connection_configured(
            Some(initiator_tx),
            Some(initiator_sink.clone()),
            Some(Arc::clone(&initiator_connected)),
            &ice,
        )
        .await
        .unwrap();
        let responder = create_peer_connection_configured(
            Some(responder_tx),
            Some(responder_sink.clone()),
            Some(Arc::clone(&responder_connected)),
            &ice,
        )
        .await
        .unwrap();
        (
            initiator,
            responder,
            initiator_sink,
            responder_sink,
            initiator_connected,
            responder_connected,
            initiator_rx,
            responder_rx,
        )
    }

    /// Pump ICE candidates from `rx` into `peer` until the
    /// channel closes. Spawned per direction; the pump ends when
    /// the peer connection (and its handler's sender) is dropped.
    async fn pump_candidates(mut rx: mpsc::Receiver<CallSignaling>, peer: Arc<dyn PeerConnection>) {
        while let Some(signal) = rx.recv().await {
            if let CallSignaling::IceCandidate(json) = signal {
                let _ = handle_ice_candidate(&peer, &json).await;
            }
        }
    }

    /// Wait until both connected flags are set, or `limit`
    /// elapses. Returns `true` when both sides connected.
    async fn wait_connected(
        initiator: &Arc<AtomicBool>,
        responder: &Arc<AtomicBool>,
        limit: Duration,
    ) -> bool {
        let start = Instant::now();
        while start.elapsed() < limit {
            if initiator.load(Ordering::Acquire) && responder.load(Ordering::Acquire) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        initiator.load(Ordering::Acquire) && responder.load(Ordering::Acquire)
    }

    /// Send one Opus frame on `track` (20 ms of 440 Hz stereo
    /// PCM, encoded with the real Opus encoder) and wait for it
    /// to arrive on `sink` as an `"audio"` payload. Returns the
    /// decoded PCM on the receiving side, so the test proves the
    /// bytes survived the round trip and still decode.
    async fn opus_round_trip(
        track: &Arc<TrackLocalStaticRTP>,
        sink: &mut RemoteTrackSink,
    ) -> Vec<i16> {
        use bytes::Bytes;
        use rtc::rtp::Packet as RtpPacket;
        use rtc::rtp::header::Header as RtpHeader;
        let mut opus = crate::audio::OpusAudio::new().unwrap();
        let pcm: Vec<i16> = (0..960)
            .flat_map(|n| {
                #[expect(clippy::cast_precision_loss)]
                let phase = n as f32 * 440.0 * 2.0 * std::f32::consts::PI / 48_000.0;
                #[expect(clippy::cast_possible_truncation)]
                // Test data: a 440 Hz sine at amplitude 8000, well
                // inside i16 range, so the truncation cannot fire.
                let sample = (phase.sin() * 8000.0) as i16;
                [sample, sample]
            })
            .collect();
        let packet = opus.encode_pcm(&pcm).unwrap();
        assert!(!packet.is_empty(), "Opus encoded an empty packet");
        let ssrc = track.ssrcs().await.into_iter().next().unwrap_or(0);
        // Send the frame repeatedly until one lands, or the
        // deadline passes — a single RTP packet is not a reliable
        // probe of the media path. ICE Connected fires before the
        // DTLS handshake finishes, and until it does the SRTP
        // layer has no keys: the stack drops the packet with only
        // a log line (`local_srtp_context is not set yet`), and
        // `write_rtp` still returns Ok — it only queues the packet
        // to the driver. On an idle host DTLS finishes within
        // milliseconds of ICE Connected so the first packet lands;
        // on a loaded host (CI run #206) the gap is wide enough
        // that the one packet is lost and the 10 s wait expires
        // with nothing ever re-sent. Real media is a continuous
        // stream, so re-sending the same 20 ms frame — with fresh
        // sequence numbers / timestamps, as the pipeline does —
        // until one arrives models the real path. The assertions
        // below are unchanged, so a genuinely broken track still
        // delivers nothing within the deadline and fails here.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut sequence_number: u16 = 1;
        let mut timestamp: u32 = 0;
        let received = loop {
            let rtp = RtpPacket {
                header: RtpHeader {
                    version: 2,
                    padding: false,
                    extension: false,
                    marker: false,
                    payload_type: crate::pipeline::OPUS_PAYLOAD_TYPE,
                    sequence_number,
                    timestamp,
                    ssrc,
                    csrc: Vec::new(),
                    extension_profile: 0,
                    extensions: Vec::new(),
                    extensions_padding: 0,
                },
                payload: Bytes::from(packet.clone()),
            };
            track.write_rtp(rtp).await.unwrap();
            sequence_number = sequence_number.wrapping_add(1);
            timestamp = timestamp.wrapping_add(960);
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "no remote-track payload arrived within 10s"
            );
            tokio::select! {
                received = sink.recv() => {
                    break received.expect("remote-track sink closed");
                }
                () = tokio::time::sleep(Duration::from_millis(250).min(remaining)) => {}
            }
        };
        assert_eq!(received.kind, "audio");
        assert_eq!(received.payload, packet, "Opus payload changed in transit");
        assert!(received.sequence.is_some(), "RTP sequence must survive");
        let mut decoder = crate::audio::OpusAudio::new().unwrap();
        decoder.decode_frame(&received.payload).unwrap()
    }

    /// Full offer/answer exchange between two in-process peers,
    /// then exchange of the ICE candidates gathered on each side.
    ///
    /// Deterministic assertions: the offer is type "offer" with
    /// audio and video sections, the answer is type "answer", both
    /// remote descriptions are set afterwards, and at least one
    /// host ICE candidate is forwarded in each direction (both
    /// peers bind UDP on loopback, so host candidates are
    /// gathered). Media flow and the connected state are *not*
    /// asserted here: they depend on network timing.
    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn offer_answer_negotiates_opus_on_payload_type_111() {
        // The pipeline hardcodes Opus PT 111 when it writes RTP
        // (`pipeline::OPUS_PAYLOAD_TYPE`), so the SDP the stack
        // negotiates must agree: if the offer or the answer put
        // Opus on any other payload type, the peer's stack would
        // not recognise our audio packets as Opus and both
        // directions would go silent while video (PT 96) still
        // flowed. Both directions are asserted: the offer the
        // caller sends and the answer the callee returns.
        let (initiator, responder, _initiator_rx, _responder_rx) = make_pair().await;
        let _audio = add_audio_track(&initiator).await.unwrap();
        let _video = add_video_track(&initiator).await.unwrap();
        let offer = create_offer(&initiator).await.unwrap();
        assert!(
            offer.sdp.contains("a=rtpmap:111 opus/48000/2"),
            "offer SDP must negotiate Opus on PT 111: {}",
            offer.sdp
        );
        let answer = create_answer(&responder, &offer).await.unwrap();
        assert!(
            answer.sdp.contains("a=rtpmap:111 opus/48000/2"),
            "answer SDP must negotiate Opus on PT 111: {}",
            answer.sdp
        );
        initiator.close().await.unwrap();
        responder.close().await.unwrap();
    }

    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn offer_answer_exchange_with_ice() {
        let (initiator, responder, mut initiator_rx, mut responder_rx) = make_pair().await;
        let audio = add_audio_track(&initiator).await.unwrap();
        let video = add_video_track(&initiator).await.unwrap();
        let offer = create_offer(&initiator).await.unwrap();
        assert_eq!(offer.sdp_type, "offer");
        assert!(offer.sdp.contains("m=audio"), "offer SDP: {}", offer.sdp);
        assert!(offer.sdp.contains("m=video"), "offer SDP: {}", offer.sdp);
        // VP8 is negotiated on payload type 96: the pipeline's
        // VP8 sender hardcodes that PT (like the Opus sender
        // hardcodes 111), so the SDP must agree.
        assert!(
            offer.sdp.contains("a=rtpmap:96 VP8/90000"),
            "offer SDP: {}",
            offer.sdp
        );
        // Opus is negotiated on payload type 111: the
        // pipeline's Opus sender hardcodes that PT, so the SDP
        // must agree on both sides — otherwise the peer would
        // never deliver the audio track's packets as Opus and
        // the call would be silent with a healthy-looking
        // "Connected".
        assert!(
            offer.sdp.contains("a=rtpmap:111 opus/48000/2"),
            "offer SDP: {}",
            offer.sdp
        );
        // slice7: SDP honesty — only implemented codecs and
        // feedback are advertised. No VP9/H264/AV1/H265, no
        // RTX repair codec, no REMB/FIR; NACK, PLI and
        // transport-cc are implemented by the chain.
        for forbidden in [
            "VP9",
            "H264",
            "AV1",
            "H265",
            "rtx",
            "goog-remb",
            "ccm fir",
            "G722",
            "PCMU",
            "PCMA",
        ] {
            assert!(
                !offer.sdp.contains(forbidden),
                "offer SDP must not advertise {forbidden}: {}",
                offer.sdp
            );
        }
        for required in ["nack", "nack pli", "transport-cc"] {
            assert!(
                offer.sdp.contains(required),
                "offer SDP must advertise implemented feedback {required}: {}",
                offer.sdp
            );
        }
        let answer = create_answer(&responder, &offer).await.unwrap();
        assert_eq!(answer.sdp_type, "answer");
        assert_ne!(answer.sdp, "");
        assert!(
            answer.sdp.contains("a=rtpmap:111 opus/48000/2"),
            "answer SDP: {}",
            answer.sdp
        );
        // slice7: answer-side honesty too — the same
        // implemented feedback/codecs, the transport-cc
        // header extension the GCC/TWCC loop needs, and
        // the Opus FEC/DTX fmtp the encoder actually
        // drives. Nothing unimplemented on either side.
        for required in ["nack", "nack pli", "transport-cc", "transport-wide-cc"] {
            assert!(
                answer.sdp.contains(required),
                "answer SDP must advertise implemented feedback {required}: {}",
                answer.sdp
            );
        }
        for forbidden in ["VP9", "H264", "AV1", "H265", "rtx", "goog-remb", "ccm fir"] {
            assert!(
                !answer.sdp.contains(forbidden),
                "answer SDP must not advertise {forbidden}: {}",
                answer.sdp
            );
        }
        assert!(
            offer.sdp.contains("useinbandfec=1") && offer.sdp.contains("usedtx=1"),
            "offer SDP must carry the Opus FEC/DTX fmtp: {}",
            offer.sdp
        );
        handle_answer(&initiator, &answer).await.unwrap();
        assert!(initiator.remote_description().await.is_some());
        assert!(responder.remote_description().await.is_some());
        // Give gathering a moment to fill the channels, then
        // forward everything each side gathered to the other.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let to_responder = forward_candidates(&mut initiator_rx, &responder)
            .await
            .unwrap();
        let to_initiator = forward_candidates(&mut responder_rx, &initiator)
            .await
            .unwrap();
        assert!(to_responder >= 1, "no ICE candidate from initiator");
        assert!(to_initiator >= 1, "no ICE candidate from responder");
        assert_eq!(audio.track_id().await.len(), 36);
        assert_ne!(audio.track_id().await, video.track_id().await);
        initiator.close().await.unwrap();
        responder.close().await.unwrap();
    }

    // --- Mock-network pair tests (feature `runtime-mock`) ---
    //
    // A real-socket pair cannot reach ICE Connected in this
    // sandbox: unconnected UDP sends (`sendto` / `sendmsg` with a
    // per-packet destination, which is how ICE checks are sent)
    // return EPERM here — only `send` on a connected socket
    // works — so the driver logs "Failed to write packet ...
    // Operation not permitted" and ICE sits in Checking forever
    // even though pairs form and checks are paced. (Plain tokio
    // UDP and iroh both work here because they use connected
    // sockets.) On a real phone unconnected UDP sends work, so
    // this is a sandbox property, not an app bug — but it means
    // no real-socket test can prove the call chain here. The
    // mock network proves the same chain deterministically
    // instead: offer/answer, trickled ICE candidates, ICE
    // Connected on both sides, and one Opus frame each way, with
    // no real socket involved. The one real-socket test below
    // (`real_udp_audio_offer_video_answer_connects`) runs the
    // same scenario on the real driver wherever the host allows
    // unconnected UDP sends, and skips with a clear message
    // where it does not.
    struct MockPeer {
        pc: Arc<dyn PeerConnection>,
        rt: Arc<webrtc::runtime::MockRuntime>,
        sink: RemoteTrackSink,
        connected: Arc<AtomicBool>,
        rx: mpsc::Receiver<CallSignaling>,
    }

    /// One peer on a shared mock UDP network: the same
    /// `CallEventHandler` (signalling + track sink + connected
    /// flag), the same codecs and crypto provider as the
    /// production peer connection, but driven by a
    /// [`webrtc::runtime::MockRuntime`] under a virtual clock.
    /// mDNS is disabled: two peers on one mock network would
    /// collide on the fixed port 5353.
    #[expect(clippy::large_futures)]
    async fn make_mock_peer(network: &Arc<webrtc::runtime::MockUDPNetwork>) -> MockPeer {
        use webrtc::runtime::Runtime;
        let rt = Arc::new(webrtc::runtime::MockRuntime::with_network(Arc::clone(
            network,
        )));
        // Offset the virtual clock an hour ahead of the wall
        // clock, so a driver read of the wall clock behaves
        // nothing like a virtual-clock read and the test cannot
        // pass by accident (the webrtc crate's own pair test
        // does the same).
        rt.clock().advance(Duration::from_hours(1));
        let (tx, rx) = mpsc::channel(64);
        let sink = RemoteTrackSink::new();
        let connected = Arc::new(AtomicBool::new(false));
        let mut media_engine = MediaEngine::default();
        register_implemented_codecs(&mut media_engine).unwrap(); // slice7:
        let interceptor_registry = rtcp_interceptor_registry(&mut media_engine).unwrap();
        let config = RTCConfigurationBuilder::default()
            .with_ice_servers(Vec::new())
            .build();
        let setting_engine = SettingEngineBuilder::new()
            .with_multicast_dns_mode(rtc::ice::mdns::MulticastDnsMode::Disabled)
            .with_crypto_provider(Arc::new(crypto::providers::RingProvider::new()))
            .build();
        let handler = CallEventHandler::with_connected_flag(
            Some(tx),
            Some(sink.clone()),
            Arc::clone(&connected),
        )
        // The test runs on the tokio test runtime: capture its
        // handle so `on_track` spawns the remote-track pump
        // there, exactly as `create_peer_connection_configured`
        // does for the production path.
        .with_spawn_handle(tokio::runtime::Handle::current())
        .with_loopback_candidates_for_tests();
        let pc = PeerConnectionBuilder::new()
            .with_configuration(config)
            .with_media_engine(media_engine)
            .with_interceptor_registry(interceptor_registry)
            .with_setting_engine(setting_engine)
            .with_runtime(Arc::clone(&rt) as Arc<dyn Runtime>)
            .with_handler(Arc::new(handler))
            .with_udp_addrs(vec!["127.0.0.1:0"])
            .build()
            .await
            .unwrap();
        MockPeer {
            pc: Arc::new(pc),
            rt,
            sink,
            connected,
            rx,
        }
    }

    /// Drive two mock peers until both report Connected: trickle
    /// each side's gathered candidates to the other, then advance
    /// both virtual clocks 50 ms and let the driver threads run.
    /// Returns `true` when both sides connected.
    async fn add_mock_candidate(pc: &Arc<dyn PeerConnection>, json: &str) {
        if let Ok(init) = serde_json::from_str::<RTCIceCandidateInit>(json) {
            let _ = pc.add_ice_candidate(init).await;
        }
    }

    async fn drive_mock_pair(a: &mut MockPeer, b: &mut MockPeer) -> bool {
        for _ in 0..200 {
            while let Ok(signal) = a.rx.try_recv() {
                if let CallSignaling::IceCandidate(json) = signal {
                    add_mock_candidate(&b.pc, &json).await;
                }
            }
            while let Ok(signal) = b.rx.try_recv() {
                if let CallSignaling::IceCandidate(json) = signal {
                    add_mock_candidate(&a.pc, &json).await;
                }
            }
            if a.connected.load(Ordering::Acquire) && b.connected.load(Ordering::Acquire) {
                return true;
            }
            a.rt.clock().advance(Duration::from_millis(50));
            b.rt.clock().advance(Duration::from_millis(50));
            std::thread::yield_now();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        a.connected.load(Ordering::Acquire) && b.connected.load(Ordering::Acquire)
    }

    /// Whether a peer's DTLS transport reports Connected in its
    /// stats: the peer-connection state (and therefore SRTP media
    /// flow) needs DTLS, not just ICE. ICE Connected alone is not
    /// enough to send Opus.
    async fn dtls_connected(pc: &Arc<dyn PeerConnection>) -> bool {
        use rtc::statistics::StatsSelector;
        let report = pc
            .get_stats(std::time::Instant::now(), StatsSelector::None)
            .await;
        format!("{report:?}").contains("dtls_state: Connected")
    }

    /// Keep advancing both virtual clocks until DTLS reports
    /// Connected on both peers (up to 400 x 25 ms of virtual
    /// time, the webrtc crate's own DTLS pattern), trickling
    /// any late ICE candidates as they appear. Returns `true`
    /// when DTLS completed on both sides.
    async fn drive_mock_pair_dtls(a: &mut MockPeer, b: &mut MockPeer) -> bool {
        for _ in 0..400 {
            if dtls_connected(&a.pc).await && dtls_connected(&b.pc).await {
                return true;
            }
            while let Ok(signal) = a.rx.try_recv() {
                if let CallSignaling::IceCandidate(json) = signal {
                    add_mock_candidate(&b.pc, &json).await;
                }
            }
            while let Ok(signal) = b.rx.try_recv() {
                if let CallSignaling::IceCandidate(json) = signal {
                    add_mock_candidate(&a.pc, &json).await;
                }
            }
            a.rt.clock().advance(Duration::from_millis(25));
            b.rt.clock().advance(Duration::from_millis(25));
            std::thread::yield_now();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        dtls_connected(&a.pc).await && dtls_connected(&b.pc).await
    }

    /// Advance both mock peers' virtual clocks in the background
    /// while `fut` runs: DTLS and RTP need virtual time to move
    /// even after ICE reports Connected, and the test thread
    /// cannot advance the clocks while it awaits the sink. The
    /// advancer stops when the returned handle is aborted.
    fn spawn_clock_advancer(
        a_rt: &Arc<webrtc::runtime::MockRuntime>,
        b_rt: &Arc<webrtc::runtime::MockRuntime>,
    ) -> tokio::task::JoinHandle<()> {
        let a_rt = Arc::clone(a_rt);
        let b_rt = Arc::clone(b_rt);
        tokio::spawn(async move {
            loop {
                a_rt.clock().advance(Duration::from_millis(50));
                b_rt.clock().advance(Duration::from_millis(50));
                std::thread::yield_now();
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
    }
    /// the callee answers with audio + video tracks
    /// (`answer_call_offer` always builds video media). The pair
    /// must reach ICE Connected on both sides and carry one Opus
    /// frame each way.
    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn mock_audio_offer_video_answer_connects_and_carries_opus() {
        let network = Arc::new(webrtc::runtime::MockUDPNetwork::new());
        let mut initiator = make_mock_peer(&network).await;
        let mut responder = make_mock_peer(&network).await;
        let initiator_audio = add_audio_track(&initiator.pc).await.unwrap();
        // Callee side, as `answer_call_offer` builds it: audio
        // AND video tracks, even though the offer is audio-only.
        let responder_audio = add_audio_track(&responder.pc).await.unwrap();
        let _responder_video = add_video_track(&responder.pc).await.unwrap();
        let offer = create_offer(&initiator.pc).await.unwrap();
        assert!(!offer.sdp.contains("m=video"), "offer SDP: {}", offer.sdp);
        let answer = create_answer(&responder.pc, &offer).await.unwrap();
        handle_answer(&initiator.pc, &answer).await.unwrap();
        assert!(
            drive_mock_pair(&mut initiator, &mut responder).await,
            "audio offer / video answer never reached ICE Connected on the mock network"
        );
        assert!(
            drive_mock_pair_dtls(&mut initiator, &mut responder).await,
            "audio offer / video answer never reached DTLS Connected on the mock network"
        );
        let advancer = spawn_clock_advancer(&initiator.rt, &responder.rt);
        assert_ne!(
            opus_round_trip(&initiator_audio, &mut responder.sink).await,
            [] as [i16; 0]
        );
        assert_ne!(
            opus_round_trip(&responder_audio, &mut initiator.sink).await,
            [] as [i16; 0]
        );
        advancer.abort();
        initiator.pc.close().await.unwrap();
        responder.pc.close().await.unwrap();
    }

    /// Control for the audio test, on the mock network: a video
    /// offer answered with video tracks (the symmetric path the
    /// "Video" button takes). Must also reach Connected and carry
    /// Opus both ways.
    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn mock_video_offer_video_answer_connects_and_carries_opus() {
        let network = Arc::new(webrtc::runtime::MockUDPNetwork::new());
        let mut initiator = make_mock_peer(&network).await;
        let mut responder = make_mock_peer(&network).await;
        let initiator_audio = add_audio_track(&initiator.pc).await.unwrap();
        let _initiator_video = add_video_track(&initiator.pc).await.unwrap();
        let responder_audio = add_audio_track(&responder.pc).await.unwrap();
        let _responder_video = add_video_track(&responder.pc).await.unwrap();
        let offer = create_offer(&initiator.pc).await.unwrap();
        assert!(offer.sdp.contains("m=video"), "offer SDP: {}", offer.sdp);
        let answer = create_answer(&responder.pc, &offer).await.unwrap();
        handle_answer(&initiator.pc, &answer).await.unwrap();
        assert!(
            drive_mock_pair(&mut initiator, &mut responder).await,
            "video offer / video answer never reached ICE Connected on the mock network"
        );
        assert!(
            drive_mock_pair_dtls(&mut initiator, &mut responder).await,
            "video offer / video answer never reached DTLS Connected on the mock network"
        );
        let advancer = spawn_clock_advancer(&initiator.rt, &responder.rt);
        assert_ne!(
            opus_round_trip(&initiator_audio, &mut responder.sink).await,
            [] as [i16; 0]
        );
        assert_ne!(
            opus_round_trip(&responder_audio, &mut initiator.sink).await,
            [] as [i16; 0]
        );
        advancer.abort();
        initiator.pc.close().await.unwrap();
        responder.pc.close().await.unwrap();
    }

    /// PLI receive pump on a sender track, like the
    /// pipeline's `spawn_pli_pump`: forwards each RTCP
    /// Picture Loss Indication as a unit on the channel.
    fn spawn_pli_observer(track: &Arc<TrackLocalStaticRTP>) -> mpsc::Receiver<()> {
        use webrtc::media_stream::track_local::{TrackLocal, TrackLocalEvent};
        let (pli_tx, pli_rx) = mpsc::channel::<()>(4);
        let track = Arc::clone(track);
        tokio::spawn(async move {
            while let Some(event) = track.poll().await {
                if let TrackLocalEvent::OnRtcpPacket(packets) = event
                    && packets.iter().any(|packet| {
                        packet
                            .as_any()
                            .downcast_ref::<rtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication>()
                            .is_some()
                    })
                {
                    let _ = pli_tx.try_send(());
                }
            }
        });
        pli_rx
    }

    /// slice7 e2e: assembler-style NACK repairs a lost VP8
    /// fragment via the responder cache, and a real RTCP
    /// PLI reaches the sender's local track. Mock network,
    /// same chain/codecs as production.
    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn mock_nack_retransmission_and_pli_delivery() {
        use bytes::Bytes;
        use rtc::rtp::Packet as RtpPacket;
        use rtc::rtp::header::Header as RtpHeader;
        use webrtc::media_stream::track_local::TrackLocal;

        let network = Arc::new(webrtc::runtime::MockUDPNetwork::new());
        let mut initiator = make_mock_peer(&network).await;
        let mut responder = make_mock_peer(&network).await;
        let initiator_video = add_video_track(&initiator.pc).await.unwrap();
        let _responder_video = add_video_track(&responder.pc).await.unwrap();
        let offer = create_offer(&initiator.pc).await.unwrap();
        let answer = create_answer(&responder.pc, &offer).await.unwrap();
        handle_answer(&initiator.pc, &answer).await.unwrap();
        assert!(drive_mock_pair(&mut initiator, &mut responder).await);
        assert!(drive_mock_pair_dtls(&mut initiator, &mut responder).await);
        let advancer = spawn_clock_advancer(&initiator.rt, &responder.rt);

        let mut pli_rx = spawn_pli_observer(&initiator_video);

        let ssrc = initiator_video
            .ssrcs()
            .await
            .into_iter()
            .next()
            .unwrap_or(0);
        // One VP8 frame in three fragments; seq 101 is
        // "lost" (never sent first time) — the receiver
        // NACKs it after seeing 100 and 102.
        let send_fragment = |sequence: u16, marker: bool, byte: u8| {
            let track = Arc::clone(&initiator_video);
            async move {
                let packet = RtpPacket {
                    header: RtpHeader {
                        version: 2,
                        padding: false,
                        extension: false,
                        marker,
                        payload_type: 96,
                        sequence_number: sequence,
                        timestamp: 90_000,
                        ssrc,
                        csrc: Vec::new(),
                        extension_profile: 0,
                        extensions: Vec::new(),
                        extensions_padding: 0,
                    },
                    // VP8 descriptor: S bit on first fragment.
                    payload: Bytes::from(vec![if sequence == 100 { 0x10 } else { 0x00 }, byte]),
                };
                track.write_rtp(packet).await.unwrap();
            }
        };
        // Resend until the receiver sees both fragments
        // (DTLS/SRTP warm-up drops early packets, as in
        // opus_round_trip); duplicates are fine here.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut seen: Vec<u16> = Vec::new();
        while Instant::now() < deadline && !(seen.contains(&100) && seen.contains(&102)) {
            send_fragment(100, false, 0xAA).await;
            send_fragment(102, true, 0xCC).await;
            while let Ok(Some(payload)) =
                timeout(Duration::from_millis(200), responder.sink.recv()).await
            {
                if payload.kind == "video"
                    && let Some(seq) = payload.sequence
                {
                    seen.push(seq);
                }
            }
        }
        assert!(
            seen.contains(&100) && seen.contains(&102),
            "fragments never arrived: {seen:?}"
        );
        assert!(!seen.contains(&101), "seq 101 was never sent");

        // The lost fragment is not in the sender's send buffer
        // (it was never sent). To prove the NACK path — the
        // receiver's NACK reaches the sender and the sender's
        // NackResponder puts the cached packet back on the wire
        // — NACK a packet that was sent (100) and watch the
        // sender's outbound RTP packet counter grow.
        // The retransmission itself cannot reach the sink a
        // second time: the receiver's SRTP replay window drops
        // a duplicate sequence number, and the mock network has
        // no loss knob to make 100 genuinely missing.
        let before = collect_counter_snapshot(&initiator.pc, 0)
            .await
            .packets_sent;
        assert!(
            responder.sink.send_nack(&[100]).await,
            "NACK write refused (no remote video track registered)"
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut retransmitted = false;
        while Instant::now() < deadline && !retransmitted {
            if collect_counter_snapshot(&initiator.pc, 0)
                .await
                .packets_sent
                > before
            {
                retransmitted = true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            retransmitted,
            "NACKed packet was not retransmitted (packets_sent before={before})"
        );

        // Real PLI: receiver -> sender local track event.
        assert!(
            responder.sink.send_picture_loss_indication().await,
            "PLI write refused"
        );
        let pli = timeout(Duration::from_secs(10), pli_rx.recv()).await;
        assert!(
            matches!(pli, Ok(Some(()))),
            "PLI never reached sender track"
        );

        advancer.abort();
        initiator.pc.close().await.unwrap();
        responder.pc.close().await.unwrap();
    }

    /// The matched audio path, on the mock network: audio-only
    /// offer answered with audio only. Must reach Connected and
    /// carry Opus both ways — this is the behaviour the callee
    /// must have once it derives the media kind from the offer
    /// SDP.
    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn mock_audio_offer_audio_answer_connects_and_carries_opus() {
        let network = Arc::new(webrtc::runtime::MockUDPNetwork::new());
        let mut initiator = make_mock_peer(&network).await;
        let mut responder = make_mock_peer(&network).await;
        let initiator_audio = add_audio_track(&initiator.pc).await.unwrap();
        let responder_audio = add_audio_track(&responder.pc).await.unwrap();
        let offer = create_offer(&initiator.pc).await.unwrap();
        let answer = create_answer(&responder.pc, &offer).await.unwrap();
        assert!(
            !answer.sdp.contains("m=video"),
            "audio answer must not carry a video section: {}",
            answer.sdp
        );
        handle_answer(&initiator.pc, &answer).await.unwrap();
        assert!(
            drive_mock_pair(&mut initiator, &mut responder).await,
            "audio offer / audio answer never reached ICE Connected on the mock network"
        );
        assert!(
            drive_mock_pair_dtls(&mut initiator, &mut responder).await,
            "audio offer / audio answer never reached DTLS Connected on the mock network"
        );
        let advancer = spawn_clock_advancer(&initiator.rt, &responder.rt);
        assert_ne!(
            opus_round_trip(&initiator_audio, &mut responder.sink).await,
            [] as [i16; 0]
        );
        assert_ne!(
            opus_round_trip(&responder_audio, &mut initiator.sink).await,
            [] as [i16; 0]
        );
        advancer.abort();
        initiator.pc.close().await.unwrap();
        responder.pc.close().await.unwrap();
    }

    /// Fake microphone for the end-to-end audio tests: produces
    /// a continuous 440 Hz tone at the configured sample rate /
    /// channel count, 20 ms a frame, and counts the frames it
    /// produced (so the test can prove the mic kept being
    /// drained while muted). The frame length uses the same
    /// integer math as the real backends (`rate / 1000 * 20`),
    /// so a 44.1 kHz mic yields 880 samples per channel — the
    /// short frame that used to fail Opus encoding outright.
    struct FakeToneMic {
        phase: u32,
        sample_rate: u32,
        channels: u16,
        frames_produced: Arc<std::sync::atomic::AtomicU64>,
    }

    impl FakeToneMic {
        fn new() -> Self {
            Self::with_rate(48_000, 2)
        }

        fn with_rate(sample_rate: u32, channels: u16) -> Self {
            Self {
                phase: 0,
                sample_rate,
                channels,
                frames_produced: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            }
        }

        fn frames_produced(&self) -> Arc<std::sync::atomic::AtomicU64> {
            Arc::clone(&self.frames_produced)
        }
    }

    impl crate::audio::MicSource for FakeToneMic {
        fn capture_frame(&mut self) -> crate::Result<Vec<i16>> {
            std::thread::sleep(Duration::from_millis(20));
            let per_channel = usize::try_from(self.sample_rate / 1000 * 20).unwrap_or(0);
            let channels = usize::from(self.channels);
            let pcm: Vec<i16> = (0..per_channel)
                .flat_map(|_| {
                    #[expect(clippy::cast_precision_loss)]
                    let phase = self.phase as f32 * 440.0 * 2.0 * std::f32::consts::PI
                        / self.sample_rate as f32;
                    self.phase = self.phase.wrapping_add(1);
                    #[expect(clippy::cast_possible_truncation)]
                    let sample = (phase.sin() * 8000.0) as i16;
                    (0..channels).map(move |_| sample)
                })
                .collect();
            self.frames_produced
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(pcm)
        }

        fn frame_len(&self) -> usize {
            usize::try_from(self.sample_rate / 1000 * 20)
                .unwrap_or(0)
                .saturating_mul(usize::from(self.channels))
        }

        fn input_sample_rate(&self) -> u32 {
            self.sample_rate
        }

        fn input_channels(&self) -> u16 {
            self.channels
        }

        fn input_name(&self) -> Option<&str> {
            Some("test tone mic")
        }
    }

    /// Fake speaker for the end-to-end audio tests: records
    /// every PCM sample handed to it, so the test can prove the
    /// tone survived the whole chain and was played, not just
    /// decoded.
    struct FakeRecordingSpeaker {
        recorded: Arc<std::sync::Mutex<Vec<i16>>>,
    }

    impl FakeRecordingSpeaker {
        fn new() -> Self {
            Self {
                recorded: Arc::new(std::sync::Mutex::new(Vec::new())),
            }
        }

        fn recorded(&self) -> Arc<std::sync::Mutex<Vec<i16>>> {
            Arc::clone(&self.recorded)
        }
    }

    impl crate::audio::SpeakerSink for FakeRecordingSpeaker {
        fn play_pcm(&self, samples: &[i16]) -> crate::Result<()> {
            if let Ok(mut guard) = self.recorded.lock() {
                guard.extend_from_slice(samples);
            }
            Ok(())
        }

        fn output_name(&self) -> Option<&str> {
            Some("test recording speaker")
        }
    }

    /// Root-mean-square amplitude of recorded i16 samples.
    fn recorded_rms(recorded: &std::sync::Mutex<Vec<i16>>) -> f64 {
        let Ok(guard) = recorded.lock() else {
            return 0.0;
        };
        if guard.is_empty() {
            return 0.0;
        }
        let count = f64::from(u32::try_from(guard.len()).unwrap_or(u32::MAX));
        (guard.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>() / count).sqrt()
    }

    /// End-to-end audio chain on the mock network, both
    /// directions at once, with the real pipeline loops:
    /// fake tone mic -> `mic_loop` (Opus encode + RTP) -> mock
    /// network -> `on_track` pump -> `remote_media_loop` (Opus
    /// decode) -> fake recording speaker. The loops start
    /// before ICE/DTLS completes, as in production (the pipeline
    /// starts when the call starts), so the first frames hit the
    /// DTLS window and are dropped — the tone must still arrive
    /// once DTLS completes, proving the window only eats the
    /// start of a call, never the whole call. `with_video`
    /// adds VP8 tracks on both sides first, so the same chain is
    /// proven for a video call's audio: adding video must not
    /// drop, mute, or starve the audio track.
    // The helper drives both directions, both pipelines, and
    // both wait loops; splitting it would scatter that setup
    // across helpers and make the assertions harder to follow.
    #[expect(clippy::large_futures)]
    #[expect(clippy::too_many_lines)]
    async fn run_full_audio_chain(with_video: bool) {
        use crate::pipeline::{MediaPipeline, mic_loop, remote_media_loop};
        let network = Arc::new(webrtc::runtime::MockUDPNetwork::new());
        let mut initiator = make_mock_peer(&network).await;
        let mut responder = make_mock_peer(&network).await;
        let initiator_audio = add_audio_track(&initiator.pc).await.unwrap();
        let responder_audio = add_audio_track(&responder.pc).await.unwrap();
        if with_video {
            let _initiator_video = add_video_track(&initiator.pc).await.unwrap();
            let _responder_video = add_video_track(&responder.pc).await.unwrap();
        }
        let offer = create_offer(&initiator.pc).await.unwrap();
        assert_eq!(
            offer.sdp.contains("m=video"),
            with_video,
            "offer SDP: {}",
            offer.sdp
        );
        let answer = create_answer(&responder.pc, &offer).await.unwrap();
        handle_answer(&initiator.pc, &answer).await.unwrap();

        let initiator_pipeline = MediaPipeline::new_for_test();
        let responder_pipeline = MediaPipeline::new_for_test();
        let initiator_mic = FakeToneMic::new();
        let responder_mic = FakeToneMic::new();
        let initiator_mic_frames = initiator_mic.frames_produced();
        let responder_mic_frames = responder_mic.frames_produced();
        let initiator_speaker = Arc::new(FakeRecordingSpeaker::new());
        let responder_speaker = Arc::new(FakeRecordingSpeaker::new());
        let initiator_recorded = initiator_speaker.recorded();
        let responder_recorded = responder_speaker.recorded();

        let runtime = tokio::runtime::Handle::current();
        let initiator_ssrc = initiator_audio
            .ssrcs()
            .await
            .into_iter()
            .next()
            .unwrap_or(0);
        let responder_ssrc = responder_audio
            .ssrcs()
            .await
            .into_iter()
            .next()
            .unwrap_or(0);
        // Microphone loops on blocking threads, as in
        // production (`MediaPipeline::start` spawns plain
        // threads for them); remote-audio loops as tasks.
        let initiator_mic_task = {
            let pipeline = Arc::clone(&initiator_pipeline);
            let track = Arc::clone(&initiator_audio);
            let handle = runtime.clone();
            tokio::task::spawn_blocking(move || {
                mic_loop(
                    pipeline,
                    Box::new(initiator_mic),
                    track,
                    initiator_ssrc,
                    &handle,
                );
            })
        };
        let responder_mic_task = {
            let pipeline = Arc::clone(&responder_pipeline);
            let track = Arc::clone(&responder_audio);
            let handle = runtime.clone();
            tokio::task::spawn_blocking(move || {
                mic_loop(
                    pipeline,
                    Box::new(responder_mic),
                    track,
                    responder_ssrc,
                    &handle,
                );
            })
        };
        let initiator_remote_task = {
            let pipeline = Arc::clone(&initiator_pipeline);
            let sink = initiator.sink.clone();
            let speaker = Arc::clone(&initiator_speaker) as Arc<dyn crate::audio::SpeakerSink>;
            // This chain sends no video (no VP8 encoder runs
            // here), so the decode task has nothing to do: the
            // receiver is dropped and the loop drops any frame
            // that ever arrives. The decode task itself is
            // covered by the pipeline tests.
            let (video_frame_tx, video_frame_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
            drop(video_frame_rx);
            tokio::spawn(async move {
                remote_media_loop(pipeline, sink, Some(speaker), video_frame_tx).await;
            })
        };
        let responder_remote_task = {
            let pipeline = Arc::clone(&responder_pipeline);
            let sink = responder.sink.clone();
            let speaker = Arc::clone(&responder_speaker) as Arc<dyn crate::audio::SpeakerSink>;
            let (video_frame_tx, video_frame_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
            drop(video_frame_rx);
            tokio::spawn(async move {
                remote_media_loop(pipeline, sink, Some(speaker), video_frame_tx).await;
            })
        };
        assert!(
            drive_mock_pair(&mut initiator, &mut responder).await,
            "mock pair never reached ICE Connected"
        );
        assert!(
            drive_mock_pair_dtls(&mut initiator, &mut responder).await,
            "mock pair never reached DTLS Connected"
        );
        let advancer = spawn_clock_advancer(&initiator.rt, &responder.rt);
        // Wait for the tone to arrive at both speakers (10 s
        // deadline): each side must have played real tone PCM,
        // not just counted a packet.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let initiator_rms = recorded_rms(&initiator_recorded);
            let responder_rms = recorded_rms(&responder_recorded);
            if initiator_rms > 1000.0 && responder_rms > 1000.0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "tone never arrived: initiator RMS {initiator_rms}, responder RMS {responder_rms}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // Both directions really sent and received: the mic was
        // drained, Opus packets left on the audio track, and the
        // remote loop decoded them.
        assert!(
            initiator_mic_frames.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "initiator mic was never drained"
        );
        assert!(
            responder_mic_frames.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "responder mic was never drained"
        );
        assert!(
            initiator_pipeline.stats().sent_audio_packets >= 1,
            "initiator sent no audio packets"
        );
        assert!(
            responder_pipeline.stats().sent_audio_packets >= 1,
            "responder sent no audio packets"
        );
        assert!(
            initiator_pipeline.stats().remote_audio_frames >= 1,
            "initiator decoded no remote audio"
        );
        assert!(
            responder_pipeline.stats().remote_audio_frames >= 1,
            "responder decoded no remote audio"
        );
        advancer.abort();
        initiator_pipeline.stop();
        responder_pipeline.stop();
        initiator_mic_task.abort();
        responder_mic_task.abort();
        initiator_remote_task.abort();
        responder_remote_task.abort();
        initiator.pc.close().await.unwrap();
        responder.pc.close().await.unwrap();
    }

    /// Audio-only call: the full chain carries a live tone both
    /// ways.
    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn mock_full_audio_chain_audio_call_carries_tone() {
        run_full_audio_chain(false).await;
    }

    /// Video call: the full chain carries a live tone both ways
    /// with VP8 tracks negotiated — adding video must not drop
    /// the audio.
    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn mock_full_audio_chain_video_call_carries_tone() {
        run_full_audio_chain(true).await;
    }

    /// A 44.1 kHz microphone sends audio: the frame length uses
    /// the backends' integer math (`44100 / 1000 * 20` = 880
    /// samples per channel), which resamples to 957 frames at
    /// 48 kHz — not a valid Opus frame size, so `encode_pcm`
    /// used to reject every outbound frame and a call on such
    /// a device was silently one-way (the mic was drained, the
    /// counters stayed at zero, no error anywhere). The mic
    /// loop must normalise the frame first (`opus_frame_20ms`),
    /// so packets leave, the peer hears the tone, and no encode
    /// error is counted. Same mechanism as a 22.05 kHz mic.
    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn mock_44khz_mic_sends_audio() {
        use crate::pipeline::{MediaPipeline, mic_loop, remote_media_loop};
        let network = Arc::new(webrtc::runtime::MockUDPNetwork::new());
        let mut initiator = make_mock_peer(&network).await;
        let mut responder = make_mock_peer(&network).await;
        let initiator_audio = add_audio_track(&initiator.pc).await.unwrap();
        let _responder_audio = add_audio_track(&responder.pc).await.unwrap();
        let offer = create_offer(&initiator.pc).await.unwrap();
        let answer = create_answer(&responder.pc, &offer).await.unwrap();
        handle_answer(&initiator.pc, &answer).await.unwrap();

        let pipeline = MediaPipeline::new_for_test();
        let responder_pipeline = MediaPipeline::new_for_test();
        let responder_speaker = Arc::new(FakeRecordingSpeaker::new());
        let responder_recorded = responder_speaker.recorded();
        let runtime = tokio::runtime::Handle::current();
        let ssrc = initiator_audio
            .ssrcs()
            .await
            .into_iter()
            .next()
            .unwrap_or(0);
        let pipeline_for_loop = Arc::clone(&pipeline);
        let track = Arc::clone(&initiator_audio);
        let handle = runtime.clone();
        let mic_task = tokio::task::spawn_blocking(move || {
            mic_loop(
                pipeline_for_loop,
                Box::new(FakeToneMic::with_rate(44_100, 2)),
                track,
                ssrc,
                &handle,
            );
        });
        let responder_remote_task = {
            let pipeline = Arc::clone(&responder_pipeline);
            let sink = responder.sink.clone();
            let speaker = Arc::clone(&responder_speaker) as Arc<dyn crate::audio::SpeakerSink>;
            let (video_frame_tx, video_frame_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
            drop(video_frame_rx);
            tokio::spawn(async move {
                remote_media_loop(pipeline, sink, Some(speaker), video_frame_tx).await;
            })
        };
        assert!(
            drive_mock_pair(&mut initiator, &mut responder).await,
            "mock pair never reached ICE Connected"
        );
        assert!(
            drive_mock_pair_dtls(&mut initiator, &mut responder).await,
            "mock pair never reached DTLS Connected"
        );
        let advancer = spawn_clock_advancer(&initiator.rt, &responder.rt);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let stats = pipeline.stats();
            if stats.sent_audio_packets >= 5 && responder_pipeline.stats().remote_audio_frames >= 1
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "44.1 kHz mic sent nothing: stats {stats:?}, responder heard {}",
                responder_pipeline.stats().remote_audio_frames
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            pipeline.stats().mic_encode_errors,
            0,
            "44.1 kHz frames must encode: {:?}",
            pipeline.stats()
        );
        assert_eq!(
            pipeline.stats().mic_capture_errors,
            0,
            "44.1 kHz mic must not fail capture: {:?}",
            pipeline.stats()
        );
        assert!(
            recorded_rms(&responder_recorded) > 1000.0,
            "peer heard no tone from the 44.1 kHz mic"
        );
        advancer.abort();
        pipeline.stop();
        responder_pipeline.stop();
        mic_task.abort();
        responder_remote_task.abort();
        initiator.pc.close().await.unwrap();
        responder.pc.close().await.unwrap();
    }

    /// Stops a mute-test mic pipeline when dropped, so a failing
    /// assertion mid-test can never leave the `mic_loop` blocking
    /// thread running: `pipeline.stop()` is what makes the loop
    /// exit, and without it the tokio runtime shutdown hangs
    /// waiting for the blocking thread. The normal path drops the
    /// guard at the end of the test (same stop + abort); the
    /// panic path drops it during unwind.
    struct MicMuteTestTeardown {
        pipeline: Arc<crate::pipeline::MediaPipeline>,
        mic_task: tokio::task::JoinHandle<()>,
        advancer: Option<tokio::task::JoinHandle<()>>,
    }

    impl MicMuteTestTeardown {
        fn new(
            pipeline: Arc<crate::pipeline::MediaPipeline>,
            mic_task: tokio::task::JoinHandle<()>,
        ) -> Self {
            Self {
                pipeline,
                mic_task,
                advancer: None,
            }
        }
    }

    impl Drop for MicMuteTestTeardown {
        fn drop(&mut self) {
            self.pipeline.stop();
            self.mic_task.abort();
            if let Some(advancer) = &self.advancer {
                advancer.abort();
            }
        }
    }

    /// Mute stops the send but keeps draining the mic, so
    /// un-muting is instant and no stale audio is sent: on a
    /// connected mock pair, muting freezes `sent_audio_packets`
    /// while the mic frame counter keeps growing, and un-muting
    /// resumes sending.
    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn mock_mute_freezes_send_but_keeps_draining_mic() {
        use crate::pipeline::{MediaPipeline, mic_loop};
        let network = Arc::new(webrtc::runtime::MockUDPNetwork::new());
        let mut initiator = make_mock_peer(&network).await;
        let mut responder = make_mock_peer(&network).await;
        let initiator_audio = add_audio_track(&initiator.pc).await.unwrap();
        let _responder_audio = add_audio_track(&responder.pc).await.unwrap();
        let offer = create_offer(&initiator.pc).await.unwrap();
        let answer = create_answer(&responder.pc, &offer).await.unwrap();
        handle_answer(&initiator.pc, &answer).await.unwrap();
        let pipeline = MediaPipeline::new_for_test();
        let mic = FakeToneMic::new();
        let mic_frames = mic.frames_produced();
        let runtime = tokio::runtime::Handle::current();
        let ssrc = initiator_audio
            .ssrcs()
            .await
            .into_iter()
            .next()
            .unwrap_or(0);
        let pipeline_for_loop = Arc::clone(&pipeline);
        let track = Arc::clone(&initiator_audio);
        let handle = runtime.clone();
        let mic_task = tokio::task::spawn_blocking(move || {
            mic_loop(pipeline_for_loop, Box::new(mic), track, ssrc, &handle);
        });
        // Teardown guard: stops the mic loop even if an assert
        // below panics (see `MicMuteTestTeardown`).
        let mut teardown = MicMuteTestTeardown::new(Arc::clone(&pipeline), mic_task);
        assert!(
            drive_mock_pair(&mut initiator, &mut responder).await,
            "mock pair never reached ICE Connected"
        );
        assert!(
            drive_mock_pair_dtls(&mut initiator, &mut responder).await,
            "mock pair never reached DTLS Connected"
        );
        let advancer = spawn_clock_advancer(&initiator.rt, &responder.rt);
        teardown.advancer = Some(advancer);
        // Let a few frames flow first: the send path is proven
        // live before mute is applied.
        let deadline = Instant::now() + Duration::from_secs(10);
        while pipeline.stats().sent_audio_packets < 5 {
            assert!(
                Instant::now() < deadline,
                "audio never started flowing before mute"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        pipeline.set_muted(true);
        assert!(pipeline.is_muted());
        let sent_while_muted = pipeline.stats().sent_audio_packets;
        let frames_while_muted = mic_frames.load(std::sync::atomic::Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            pipeline.stats().sent_audio_packets,
            sent_while_muted,
            "muted mic still sent audio packets"
        );
        assert!(
            mic_frames.load(std::sync::atomic::Ordering::Relaxed) > frames_while_muted,
            "muted mic stopped being drained"
        );
        pipeline.set_muted(false);
        let deadline = Instant::now() + Duration::from_secs(10);
        while pipeline.stats().sent_audio_packets <= sent_while_muted {
            assert!(
                Instant::now() < deadline,
                "audio did not resume after un-mute"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // The guard owns the stop + abort: dropping it here
        // stops the mic loop and aborts its tasks before the
        // peer connections close.
        drop(teardown);
        initiator.pc.close().await.unwrap();
        responder.pc.close().await.unwrap();
    }

    /// Whether this host blocks unconnected UDP sends: a plain
    /// `sendto` to the socket's own loopback address. In this
    /// sandbox it fails with `PermissionDenied` (EPERM) while
    /// `send` on a connected socket works; on a normal host it
    /// succeeds. The real-socket ICE test skips when this is
    /// true, instead of failing on an environment property.
    fn udp_unconnected_send_blocked() -> bool {
        use std::net::UdpSocket;
        let Ok(sock) = UdpSocket::bind("127.0.0.1:0") else {
            return false;
        };
        let Ok(addr) = sock.local_addr() else {
            return false;
        };
        matches!(
            sock.send_to(b"probe", addr),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied
        )
    }

    /// The audio-call path on real sockets: the caller offers
    /// audio-only, the callee answers with audio + video tracks
    /// (the app's current behaviour). Asserts ICE Connected on
    /// both sides and one Opus frame each way — but only on a
    /// host that allows unconnected UDP sends. Where the sandbox
    /// blocks them (see `udp_unconnected_send_blocked`), the
    /// test skips: the mock-network tests above prove the same
    /// chain there instead.
    ///
    /// No STUN is involved: `make_live_pair` uses the direct-only
    /// ICE config (host candidates on loopback), so this test
    /// proves the loopback path with zero server contact.
    ///
    /// CI run #206 failed this test once at the sink wait ("no
    /// remote-track payload arrived within 10s") after ICE
    /// Connected had already passed — a load flake, not a wiring
    /// bug: the offer/answer, ICE, and candidate exchange had all
    /// succeeded, and the mock-network tests prove the same
    /// track wiring end to end. The flake is the DTLS window:
    /// ICE Connected fires before the DTLS handshake finishes,
    /// and a packet sent in that window is silently dropped by
    /// the SRTP layer (no keys yet). `opus_round_trip` therefore
    /// re-sends the frame until one lands instead of betting the
    /// test on a single packet; the 10 s deadline and the
    /// byte-exact / decodes assertions are unchanged, so a
    /// genuinely broken track still fails here.
    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn real_udp_audio_offer_video_answer_connects_and_carries_opus() {
        if udp_unconnected_send_blocked() {
            eprintln!(
                "skipping real-UDP ICE test: this host blocks unconnected UDP sends (EPERM); \
                 the mock-network tests prove the same chain instead"
            );
            return;
        }
        let (
            initiator,
            responder,
            mut initiator_sink,
            mut responder_sink,
            initiator_connected,
            responder_connected,
            initiator_rx,
            responder_rx,
        ) = make_live_pair().await;
        let initiator_audio = add_audio_track(&initiator).await.unwrap();
        let responder_audio = add_audio_track(&responder).await.unwrap();
        let _responder_video = add_video_track(&responder).await.unwrap();
        let offer = create_offer(&initiator).await.unwrap();
        assert!(!offer.sdp.contains("m=video"), "offer SDP: {}", offer.sdp);
        let answer = create_answer(&responder, &offer).await.unwrap();
        handle_answer(&initiator, &answer).await.unwrap();
        let pump_a = tokio::spawn(pump_candidates(initiator_rx, Arc::clone(&responder)));
        let pump_b = tokio::spawn(pump_candidates(responder_rx, Arc::clone(&initiator)));
        assert!(
            wait_connected(
                &initiator_connected,
                &responder_connected,
                Duration::from_secs(20),
            )
            .await,
            "audio offer / video answer never reached ICE Connected on real UDP"
        );
        assert_ne!(
            opus_round_trip(&initiator_audio, &mut responder_sink).await,
            [] as [i16; 0]
        );
        assert_ne!(
            opus_round_trip(&responder_audio, &mut initiator_sink).await,
            [] as [i16; 0]
        );
        pump_a.abort();
        pump_b.abort();
        initiator.close().await.unwrap();
        responder.close().await.unwrap();
    }

    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn peer_connection_creation() {
        let pc = create_peer_connection(None).await.unwrap();
        assert!(pc.get_senders().await.is_empty());
        assert!(pc.local_description().await.is_none());
        let (tx, _rx) = mpsc::channel(8);
        let with_signalling = create_peer_connection(Some(tx)).await.unwrap();
        assert!(with_signalling.get_senders().await.is_empty());
        pc.close().await.unwrap();
        with_signalling.close().await.unwrap();
    }

    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn add_tracks_registers_senders() {
        let pc = create_peer_connection(None).await.unwrap();
        let audio = add_audio_track(&pc).await.unwrap();
        let video = add_video_track(&pc).await.unwrap();
        assert_eq!(pc.get_senders().await.len(), 2);
        assert_ne!(audio.track_id().await, video.track_id().await);
        assert_eq!(audio.kind().await, RtpCodecKind::Audio);
        assert_eq!(video.kind().await, RtpCodecKind::Video);
        pc.close().await.unwrap();
    }

    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn set_remote_offer_stores_description() {
        let (initiator, responder, _initiator_rx, _responder_rx) = make_pair().await;
        // An offer needs at least one media section to carry an
        // ICE ufrag; a bare connection offers nothing to answer.
        let _audio = add_audio_track(&initiator).await.unwrap();
        let offer = create_offer(&initiator).await.unwrap();
        set_remote_offer(&responder, &offer).await.unwrap();
        let remote = responder.remote_description().await.unwrap();
        assert_eq!(remote.sdp_type.to_string(), "offer");
        assert_eq!(remote.sdp, offer.sdp);
        initiator.close().await.unwrap();
        responder.close().await.unwrap();
    }

    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn invalid_offer_and_candidate_are_rejected() {
        let pc = create_peer_connection(None).await.unwrap();
        let bad_offer = SdpOffer {
            sdp_type: "offer".to_string(),
            sdp: "this is not sdp".to_string(),
        };
        assert!(set_remote_offer(&pc, &bad_offer).await.is_err());
        assert!(create_answer(&pc, &bad_offer).await.is_err());
        assert!(handle_ice_candidate(&pc, "not json").await.is_err());
        assert!(
            handle_ice_candidate(&pc, "{\"candidate\": 1}")
                .await
                .is_err()
        );
        pc.close().await.unwrap();
    }

    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn ice_restart_offer_has_new_ufrag_and_snapshot_collects() {
        let (initiator, responder, _initiator_rx, _responder_rx) = make_pair().await;
        let _audio = add_audio_track(&initiator).await.unwrap();
        let offer = create_offer(&initiator).await.unwrap();
        let ufrag = |sdp: &str| {
            sdp.lines()
                .find_map(|line| line.strip_prefix("a=ice-ufrag:"))
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        assert_ne!(ufrag(&offer.sdp), "");
        let restart = create_ice_restart_offer(&initiator).await.unwrap();
        assert_ne!(ufrag(&restart.sdp), ufrag(&offer.sdp));
        // Snapshot on a fresh connection: honest zeros, no panic.
        let snapshot = collect_counter_snapshot(&initiator, 42).await;
        assert_eq!(snapshot.taken_at_ms, 42);
        initiator.close().await.unwrap();
        responder.close().await.unwrap();
    }

    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn ice_candidate_json_round_trip() {
        let (initiator, responder, mut initiator_rx, _responder_rx) = make_pair().await;
        let _audio = add_audio_track(&initiator).await.unwrap();
        let offer = create_offer(&initiator).await.unwrap();
        set_remote_offer(&responder, &offer).await.unwrap();
        // Take one real gathered candidate off the channel and
        // feed it to the other peer: it must parse and apply.
        let start = Instant::now();
        let mut applied = 0;
        while start.elapsed() < Duration::from_secs(5) {
            if let Ok(Some(CallSignaling::IceCandidate(json))) =
                timeout(Duration::from_millis(500), initiator_rx.recv()).await
            {
                let init: RTCIceCandidateInit = serde_json::from_str(&json).unwrap();
                assert_ne!(init.candidate, "");
                handle_ice_candidate(&responder, &json).await.unwrap();
                applied += 1;
                break;
            }
        }
        assert_eq!(applied, 1, "no ICE candidate gathered in 5s");
        initiator.close().await.unwrap();
        responder.close().await.unwrap();
    }

    #[test]
    fn slice7_nack_pairs_exact_cover_across_wrap() {
        let decode = |missing: &[u16]| {
            let mut named: Vec<u16> = Vec::new();
            for pair in nack_pairs(missing) {
                named.push(pair.packet_id);
                for offset in 1..=16u16 {
                    if pair.lost_packets & (1u16 << (offset - 1)) != 0 {
                        named.push(pair.packet_id.wrapping_add(offset));
                    }
                }
            }
            named.sort_unstable();
            named
        };
        // Wrap-crossing run groups under the pre-wrap base.
        let pairs = nack_pairs(&[65534, 65535, 0, 1, 3]);
        assert_eq!(pairs.len(), 1, "{pairs:?}");
        assert_eq!(pairs[0].packet_id, 65534);
        assert_eq!(
            decode(&[65534, 65535, 0, 1, 3]),
            vec![0, 1, 3, 65534, 65535]
        );
        // Duplicates collapse; gaps stay gaps; empty is empty.
        assert_eq!(decode(&[10, 10, 12, 40]), vec![10, 12, 40]);
        assert_eq!(nack_pairs(&[]).len(), 0);
        // Bounded report even for a crafted huge list.
        let huge: Vec<u16> = (0..5000).collect();
        assert!(decode(&huge).len() <= 512);
    }

    #[test]
    fn slice7_pli_claim_is_per_source_ssrc() {
        let sink = RemoteTrackSink::new();
        assert!(sink.claim_pli(Some(111), 10_000, 1_000));
        // Same stream inside the interval: throttled.
        assert!(!sink.claim_pli(Some(111), 10_500, 1_000));
        // A different group source/leg is not starved by it.
        assert!(sink.claim_pli(Some(222), 10_500, 1_000));
        // After the interval the first stream may PLI again.
        assert!(sink.claim_pli(Some(111), 11_000, 1_000));
    }

    #[tokio::test]
    async fn slice7_feedback_without_track_or_ssrc_is_refused() {
        let sink = RemoteTrackSink::new();
        assert!(!sink.send_picture_loss_indication_for(Some(123)).await);
        assert!(!sink.send_nack_for(Some(123), &[1]).await);
        assert!(!sink.send_picture_loss_indication_for(Some(0)).await);
        assert!(!sink.send_nack_for(None, &[]).await);
    }

    #[test]
    fn duplicate_candidates_are_claimed_once() {
        // Gathering reports one srflx candidate per STUN
        // server; only the first report may reach the
        // signalling channel (see `signalled_candidates`).
        let handler = CallEventHandler::new(None);
        let srflx = "candidate:2 1 udp 1694498815 45.67.89.10 6000 typ srflx";
        assert!(handler.claim_candidate(srflx));
        assert!(!handler.claim_candidate(srflx));
        assert!(handler.claim_candidate("candidate:1 1 udp 2130706431 192.168.0.5 5000 typ host"));
        // The end-of-candidates marker goes out exactly once.
        assert!(handler.claim_candidate(""));
        assert!(!handler.claim_candidate(""));
    }

    #[test]
    fn screen_share_signaling_round_trips() {
        // The screen-share flag travels as JSON over P2P, like
        // every other `CallSignaling` message: start and stop
        // must survive serialisation, and must not be confused
        // with a hangup.
        for sharing in [true, false] {
            let signal = CallSignaling::ScreenShare(sharing);
            let json = serde_json::to_string(&signal).unwrap();
            let back: CallSignaling = serde_json::from_str(&json).unwrap();
            assert_eq!(back, signal);
            assert_ne!(back, CallSignaling::Hangup);
        }
    }

    #[test]
    fn ice_config_defaults_to_public_stun() {
        // Production default: public STUN (two providers) for
        // srflx NAT discovery, no TURN (the old public openrelay
        // is retired), not relay-only.
        let config = IceConfig::default();
        assert_eq!(
            config.stun_urls,
            DEFAULT_STUN_URLS
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        );
        assert!(!config.turn.is_configured());
        assert!(!config.use_relay_only());
        let servers = config.ice_servers();
        assert_eq!(servers.len(), DEFAULT_STUN_URLS.len());
        for (server, url) in servers.iter().zip(DEFAULT_STUN_URLS) {
            assert_eq!(server.urls, vec![url.to_string()]);
            assert_eq!(server.username, "");
        }
        // `direct_only` is the explicit opt-out: no servers.
        let direct = IceConfig::direct_only();
        assert_eq!(direct.stun_urls, Vec::<String>::new());
        assert_eq!(
            direct.ice_servers(),
            [] as [webrtc::peer_connection::RTCIceServer; 0]
        );
    }

    #[test]
    fn retired_openrelay_default_is_recognised() {
        assert!(is_retired_default_turn(
            RETIRED_DEFAULT_TURN_URL,
            RETIRED_DEFAULT_TURN_USERNAME,
            RETIRED_DEFAULT_TURN_CREDENTIAL
        ));
        assert!(!is_retired_default_turn(
            "turn:turn.example.org:3478",
            "ada",
            "secret"
        ));
    }

    #[test]
    fn ice_config_opt_in_stun_uses_public_stun() {
        // The legacy name resolves to the default public STUN
        // set (Google + Cloudflare), NAT discovery only.
        let config = IceConfig::with_opt_in_stun();
        assert_eq!(config, IceConfig::default());
        assert_eq!(config.stun_urls[0], OPT_IN_STUN_URL);
        assert!(!config.turn.is_configured());
        assert!(!config.use_relay_only());
    }

    #[test]
    fn remote_ice_candidate_address_policy() {
        let allowed = [
            // LAN host, public srflx, relay, IPv6 ULA/link-local.
            "candidate:1 1 udp 2130706431 192.168.0.5 5000 typ host",
            "candidate:2 1 udp 1694498815 45.67.89.10 6000 typ srflx raddr 192.168.0.5 rport 5000",
            "candidate:3 1 udp 16777215 45.67.89.11 3478 typ relay",
            "candidate:4 1 udp 2130706431 fd00::5 5000 typ host",
            "a=candidate:5 1 udp 2130706431 fe80::1 5000 typ host",
        ];
        for candidate in allowed {
            assert!(remote_ice_candidate_allowed(candidate), "{candidate}");
        }
        let refused = [
            // Loopback (incl. v4-mapped), metadata link-local,
            // unspecified, multicast, broadcast, documentation,
            // reserved, hostname/mDNS, port 0, junk.
            "candidate:1 1 udp 2130706431 127.0.0.1 5000 typ host",
            "candidate:1 1 udp 2130706431 ::1 5000 typ host",
            "candidate:1 1 udp 2130706431 ::ffff:127.0.0.1 5000 typ host",
            "candidate:1 1 udp 2130706431 169.254.169.254 80 typ host",
            "candidate:1 1 udp 2130706431 0.0.0.0 5000 typ host",
            "candidate:1 1 udp 2130706431 224.0.0.1 5000 typ host",
            "candidate:1 1 udp 2130706431 255.255.255.255 5000 typ host",
            "candidate:1 1 udp 2130706431 192.0.2.1 5000 typ host",
            "candidate:1 1 udp 2130706431 240.0.0.1 5000 typ host",
            "candidate:1 1 udp 2130706431 2001:db8::1 5000 typ host",
            "candidate:1 1 udp 2130706431 abc123.local 5000 typ host",
            "candidate:1 1 udp 2130706431 example.com 5000 typ host",
            "candidate:1 1 udp 2130706431 192.168.0.5 0 typ host",
            "candidate:1 1 udp 2130706431 192.168.0.5 5000 typ bogus",
            // 0.0.0.0/8 routes locally; benchmarking space;
            // IPv4-embedded forms of loopback/metadata;
            // Teredo; a loopback related address.
            "candidate:1 1 udp 2130706431 0.0.0.1 5000 typ host",
            "candidate:1 1 udp 2130706431 198.18.0.1 5000 typ host",
            "candidate:1 1 udp 2130706431 ::127.0.0.1 5000 typ host",
            "candidate:1 1 udp 2130706431 64:ff9b::a9fe:a9fe 80 typ host",
            "candidate:1 1 udp 2130706431 2002:7f00:1::1 5000 typ host",
            "candidate:1 1 udp 2130706431 2001:0::1 5000 typ host",
            "candidate:1 1 udp 2130706431 45.67.89.10 6000 typ srflx raddr 127.0.0.1 rport 5000",
            "candidate:1 1 udp 2130706431 192.168.0.5 5000 typ host\r\na=candidate:2 1 udp 1 127.0.0.1 5000 typ host",
            "x",
            "",
        ];
        for candidate in refused {
            assert!(!remote_ice_candidate_allowed(candidate), "{candidate}");
        }
    }

    #[test]
    fn ice_config_turn_and_relay_only() {
        let mut config = IceConfig::direct_only();
        assert_eq!(
            config.ice_servers(),
            [] as [webrtc::peer_connection::RTCIceServer; 0]
        );
        config.turn = TurnConfig {
            url: "turn:turn.example.com:3478".to_string(),
            username: "user".to_string(),
            credential: "secret".into(),
        };
        assert!(config.turn.is_configured());
        assert!(!config.use_relay_only());
        config.relay_only = true;
        assert!(config.use_relay_only());
        // Fail-closed: relay-only with no TURN still applies
        // (call cannot connect, never falls back to direct),
        // STUN servers are dropped, and only relay candidates
        // may be signalled.
        let mut no_turn = IceConfig::with_opt_in_stun();
        no_turn.relay_only = true;
        assert!(no_turn.use_relay_only());
        assert_eq!(
            no_turn.ice_servers(),
            [] as [webrtc::peer_connection::RTCIceServer; 0]
        );
        assert!(
            !no_turn.candidate_may_be_signalled("candidate:1 1 udp 1 192.168.0.5 5000 typ host")
        );
        assert!(!no_turn.candidate_may_be_signalled(
            "candidate:2 1 udp 1 203.0.113.9 5000 typ srflx raddr 192.168.0.5 rport 5000"
        ));
        assert!(no_turn.candidate_may_be_signalled(
            "candidate:3 1 udp 1 198.51.100.7 6000 typ relay raddr 203.0.113.9 rport 5000"
        ));
        assert!(
            IceConfig::direct_only()
                .candidate_may_be_signalled("candidate:1 1 udp 1 192.168.0.5 5000 typ host")
        );
        let servers = config.ice_servers();
        assert_eq!(servers.len(), 1);
        assert_eq!(
            servers[0].urls,
            vec!["turn:turn.example.com:3478".to_string()]
        );
        assert_eq!(servers[0].username, "user");
        assert_eq!(servers[0].credential, "secret");
    }

    #[test]
    fn signalled_candidates_never_carry_the_related_address() {
        // A relay candidate's raddr is our own base address:
        // signalling it would defeat always-relay mode.
        assert_eq!(
            strip_related_address(
                "candidate:3 1 udp 16777215 45.67.89.11 3478 typ relay raddr 203.0.113.9 rport 5000 generation 0"
            ),
            "candidate:3 1 udp 16777215 45.67.89.11 3478 typ relay generation 0"
        );
        // SDP-embedded candidates are stripped the same way;
        // other lines pass through untouched.
        let sdp = "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=candidate:3 1 udp 16777215 45.67.89.11 3478 typ relay raddr 192.168.0.5 rport 5000\r\na=ice-ufrag:abcd\r\n";
        let stripped = strip_sdp_related_addresses(sdp, false);
        assert!(!stripped.contains("raddr"), "{stripped}");
        assert!(!stripped.contains("192.168.0.5"), "{stripped}");
        assert!(stripped.contains("a=ice-ufrag:abcd"), "{stripped}");
        // The relay-only gate parses `typ` by position: the
        // text " typ relay" inside an extension value of a
        // host candidate does not pass it.
        let mut config = IceConfig::direct_only();
        config.relay_only = true;
        assert!(!config.candidate_may_be_signalled(
            "candidate:1 1 udp 1 192.168.0.5 5000 typ host generation 0 note typ relay"
        ));
        // Inline SDP in always-relay mode: host/srflx
        // candidates and the o=/c= addresses must not leak.
        let inline = "v=0\r\no=- 1 1 IN IP4 192.168.0.5\r\nc=IN IP4 192.168.0.5\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=candidate:1 1 udp 1 192.168.0.5 5000 typ host\r\na=candidate:2 1 udp 1 45.67.89.11 3478 typ relay raddr 192.168.0.5 rport 5000\r\na=rtcp:5001 IN IP4 192.168.0.5\r\n";
        let stripped = strip_local_sdp(inline, true);
        assert!(!stripped.contains("192.168.0.5"), "{stripped}");
        assert!(stripped.contains("typ relay"), "{stripped}");
        assert!(stripped.contains("c=IN IP4 0.0.0.0"), "{stripped}");
        // Remote SDP: c=/a=rtcp cannot smuggle a probe target.
        let remote = sanitize_remote_sdp(
            "v=0\r\nc=IN IP4 169.254.169.254\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtcp:80 IN IP4 169.254.169.254\r\n",
        )
        .unwrap();
        assert!(!remote.contains("169.254.169.254"), "{remote}");
    }

    #[test]
    fn remote_sdp_inline_candidates_obey_the_address_policy() {
        let sdp = "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=candidate:1 1 udp 1 127.0.0.1 5000 typ host\r\na=candidate:2 1 udp 1 192.168.0.5 5000 typ host\r\n";
        let sanitized = sanitize_remote_sdp(sdp).unwrap();
        assert!(!sanitized.contains("127.0.0.1"), "{sanitized}");
        assert!(sanitized.contains("192.168.0.5"), "{sanitized}");
        assert!(sanitize_remote_sdp("").is_err());
        assert!(sanitize_remote_sdp(&"x".repeat(MAX_REMOTE_SDP_BYTES + 1)).is_err());
    }

    #[tokio::test]
    #[expect(clippy::large_futures)]
    async fn peer_connection_with_opt_in_stun_still_exchanges_offers() {
        // A STUN server that cannot be reached (no network in
        // this sandbox) must not break offer/answer: host
        // candidates are still gathered and the exchange works.
        let ice = IceConfig::with_opt_in_stun();
        let (initiator_tx, _initiator_rx) = mpsc::channel(64);
        let (responder_tx, _responder_rx) = mpsc::channel(64);
        let initiator = create_peer_connection_configured(Some(initiator_tx), None, None, &ice)
            .await
            .unwrap();
        let responder = create_peer_connection_configured(Some(responder_tx), None, None, &ice)
            .await
            .unwrap();
        let _audio = add_audio_track(&initiator).await.unwrap();
        let offer = create_offer(&initiator).await.unwrap();
        let answer = create_answer(&responder, &offer).await.unwrap();
        handle_answer(&initiator, &answer).await.unwrap();
        assert!(initiator.remote_description().await.is_some());
        initiator.close().await.unwrap();
        responder.close().await.unwrap();
    }

    #[tokio::test]
    async fn remote_track_sink_round_trip() {
        let sink = RemoteTrackSink::new();
        let sender = sink.sender();
        sender
            .send(crate::webrtc::RemoteTrackPayload::new(
                "audio",
                vec![1, 2, 3],
            ))
            .await
            .unwrap();
        sink.send("video", vec![4, 5]);
        assert_eq!(
            sink.recv().await,
            Some(crate::webrtc::RemoteTrackPayload::new(
                "audio",
                vec![1, 2, 3]
            ))
        );
        assert_eq!(
            sink.recv().await,
            Some(crate::webrtc::RemoteTrackPayload::new("video", vec![4, 5]))
        );
        // RTP header facts survive the sink: the jitter
        // buffer's loss/reorder detection depends on them.
        sink.send_rtp("audio", vec![9], 65_535, 960);
        let payload = sink.recv().await.unwrap();
        assert_eq!(payload.sequence, Some(65_535));
        assert_eq!(payload.timestamp, Some(960));
    }

    #[test]
    fn call_state_machine_end_to_end_signalling_only() {
        let mut call = CallSession::outgoing("peer".into(), MediaKind::Video);
        // Dialling: Connecting ("Calling") until the peer
        // device's ringing ack, never optimistic Ringing.
        assert_eq!(call.state, crate::call::CallState::Connecting);
        let ringing_json = serde_json::to_string(&CallSignaling::Ringing).unwrap();
        let decoded: CallSignaling = serde_json::from_str(&ringing_json).unwrap();
        assert_eq!(decoded, CallSignaling::Ringing);
        assert!(call.mark_peer_ringing());
        assert_eq!(call.state, crate::call::CallState::Ringing);
        let offer = SdpOffer {
            sdp_type: "offer".to_string(),
            sdp: "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n".to_string(),
        };
        let offer_json = serde_json::to_string(&CallSignaling::Offer(offer)).unwrap();
        let decoded: CallSignaling = serde_json::from_str(&offer_json).unwrap();
        assert!(matches!(decoded, CallSignaling::Offer(_)));
        call.connect().unwrap();
        let answer = SdpOffer {
            sdp_type: "answer".to_string(),
            sdp: "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n".to_string(),
        };
        let answer_json = serde_json::to_string(&CallSignaling::Answer(answer)).unwrap();
        let decoded: CallSignaling = serde_json::from_str(&answer_json).unwrap();
        assert!(matches!(decoded, CallSignaling::Answer(_)));
        call.mark_connected().unwrap();
        assert_eq!(call.state, crate::call::CallState::Connected);
        let hangup_json = serde_json::to_string(&CallSignaling::Hangup).unwrap();
        let decoded: CallSignaling = serde_json::from_str(&hangup_json).unwrap();
        assert_eq!(decoded, CallSignaling::Hangup);
        call.end();
        assert_eq!(call.state, crate::call::CallState::Ended);
    }
}
