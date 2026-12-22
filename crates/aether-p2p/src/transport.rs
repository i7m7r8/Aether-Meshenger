//! QUIC transport tuning for the aether workload.
//!
//! Until this module existed the endpoint ran on iroh/noq
//! defaults, which are tuned for a generic internet
//! application, not for a phone messenger that is mostly
//! small sealed frames with occasional unlimited-size file
//! transfers over lossy mobile / CGNAT paths. The audit
//! (`docs/audit/quic-transport-tuning.md`) compared every
//! default against that workload; this is the result.
//!
//! Principles, per the owner's unlimited directive: no
//! setting here caps legitimate use. Windows and stream
//! counts are sized so flow control is never the reason a
//! legitimate transfer is slow; the only bounds left are
//! memory-safety bounds (a peer cannot make us buffer
//! without limit), and each is far above real use.

use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{AckFrequencyConfig, QuicTransportConfig, VarInt};

use crate::protocol::MAX_STREAMS_PER_CONNECTION;

/// Incoming bidirectional streams per connection. Matches
/// the application-layer stream bound
/// ([`MAX_STREAMS_PER_CONNECTION`]): the noq default of 100
/// silently capped a busy peer (group fan-out, parallel
/// media chunks, backlog sync) well below what the app
/// layer admits.
#[expect(clippy::cast_possible_truncation, reason = "1024 fits in u32")]
pub const MAX_BIDI_STREAMS: u32 = MAX_STREAMS_PER_CONNECTION as u32;
/// Incoming unidirectional streams: the aether protocol is
/// bidirectional-only (`accept_bi` is the only accept
/// path), so uni streams are refused at the transport
/// layer instead of buffering state for a stream type no
/// legitimate peer opens.
pub const MAX_UNI_STREAMS: u32 = 0;
/// Connection idle timeout. The 30s default plus iroh's 5s
/// keep-alive heartbeat means idle only bites when the
/// path is truly dead or the phone slept; 60s rides out a
/// brief network switch / doze wake without a redial,
/// while a dead peer is still reaped in a minute.
pub const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Per-stream receive window: 4 `MiB`. The noq default
/// (~1.25 `MiB`, sized for 100 Mbps at 100 ms) caps a single
/// file stream at ~33 Mbps on a 300 ms path; 4 `MiB` keeps
/// over 100 Mbps possible at that RTT, beyond phone uplinks,
/// so flow control never throttles a legitimate transfer.
pub const STREAM_RECEIVE_WINDOW: u32 = 4 * 1024 * 1024;
/// Whole-connection receive window: 16 `MiB`, so several
/// parallel streams (media chunks + messages) are not
/// starved by one bulk stream, while worst-case buffered
/// memory per connection stays bounded.
pub const RECEIVE_WINDOW: u32 = 16 * 1024 * 1024;
/// Send window: 16 `MiB` of unacknowledged data. The 10 `MiB`
/// default is close, but matching the receive window
/// keeps a fast LAN peer from ever waiting on us.
pub const SEND_WINDOW: u64 = 16 * 1024 * 1024;
/// Initial RTT estimate before the first sample. The
/// RFC 9002 default (333 ms) makes first-loss recovery
/// sluggish on LAN/mobile paths; 150 ms recovers sooner
/// while staying above typical mobile RTTs, so spurious
/// retransmits stay rare. The estimator replaces this
/// after the first ACK either way.
pub const INITIAL_RTT: Duration = Duration::from_millis(150);
/// ACK frequency requested from the peer: one ACK per 10
/// ack-eliciting packets (default: every other packet),
/// at most 25 ms delayed. On a bulk upload this cuts
/// reverse-path ACK traffic ~5x — battery and metered
/// uplink — with no measurable throughput cost; small
/// message bursts still ACK within 25 ms. Ignored by
/// peers without the ACK-frequency extension.
pub const ACK_ELICITING_THRESHOLD: u32 = 10;
/// See [`ACK_ELICITING_THRESHOLD`].
pub const MAX_ACK_DELAY: Duration = Duration::from_millis(25);
/// Outgoing QUIC-datagram buffer. The aether protocol
/// never sends QUIC datagrams (everything is streams;
/// relay "datagrams" are sealed frames on streams), so
/// this only needs to exist, not to be large. Incoming
/// datagrams are disabled outright in the config below,
/// saving the default ~1.25 `MiB` per-connection buffer.
pub const DATAGRAM_SEND_BUFFER: usize = 64 * 1024;

/// The tuned transport config every aether endpoint binds
/// with, in every mode (local, DHT, relay).
///
/// Deliberately left at iroh/noq defaults, after audit:
/// - keep-alive heartbeat (5s) and path idle timeout
///   (15s): iroh's NAT-traversal tuning; fighting it
///   breaks hole-punch path maintenance.
/// - initial/min MTU (1200) with DPLPMTUD discovery on:
///   probes find the real path MTU safely; raising the
///   floor risks catastrophic black-hole loss on
///   VPN/CGNAT paths.
/// - multipath paths (8) and NAT-traversal addresses
///   (32): iroh's overrides, already generous.
/// - GSO segmentation offload on, persistent-congestion
///   threshold 3, crypto buffer 16 `KiB`: correct defaults.
///
/// # Panics
///
/// Panics if the constant 60s idle timeout is not a valid
/// QUIC idle timeout (it is; this cannot happen in practice).
#[must_use]
pub fn aether_transport_config() -> QuicTransportConfig {
    let mut ack = AckFrequencyConfig::default();
    ack.ack_eliciting_threshold(VarInt::from_u32(ACK_ELICITING_THRESHOLD));
    ack.max_ack_delay(Some(MAX_ACK_DELAY));
    // Reordering threshold stays at the recommended
    // packet_threshold - 1 = 2 (the default).
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(MAX_BIDI_STREAMS))
        .max_concurrent_uni_streams(VarInt::from_u32(MAX_UNI_STREAMS))
        .max_idle_timeout(Some(
            MAX_IDLE_TIMEOUT
                .try_into()
                .expect("60s is a valid QUIC idle timeout"),
        ))
        .stream_receive_window(VarInt::from_u32(STREAM_RECEIVE_WINDOW))
        .receive_window(VarInt::from_u32(RECEIVE_WINDOW))
        .send_window(SEND_WINDOW)
        .initial_rtt(INITIAL_RTT)
        .ack_frequency_config(Some(ack))
        // BBR3 over the default Cubic: models bottleneck
        // bandwidth + RTT instead of reacting to loss, so
        // random mobile/CGNAT loss does not collapse the
        // window and bufferbloat queues stay short — the
        // two failure modes that dominate phone paths.
        // `noq-proto` is already in the tree as iroh's own
        // transport; naming its config type is the only
        // way iroh exposes the choice.
        .congestion_controller_factory(Arc::new(noq_proto::congestion::Bbr3Config::default()))
        // Spin bit off: it exists so passive observers can
        // measure our RTT. A messenger gains nothing from
        // broadcasting that; the noq default is on.
        .allow_spin(false)
        // No QUIC datagrams in this protocol (see
        // DATAGRAM_SEND_BUFFER): refuse incoming, keep the
        // outgoing buffer minimal.
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(DATAGRAM_SEND_BUFFER)
        // pad_to_mtu stays off: padding every packet to
        // full MTU would multiply mobile data/battery for
        // small frames. Size hiding is done at the app
        // layer (ratchet padding buckets, cover traffic),
        // where it is opt-in and bounded.
        .pad_to_mtu(false)
        .build()
}

/// Live QUIC/BBR3 diagnostics snapshot for the UI.
///
/// Every number is read from real connection state (iroh
/// `Connection::stats`, selected-path `PathStats`, and the
/// BBR3 controller's own `metrics()`); nothing is estimated
/// by the app layer. Scope is honest: per-path figures cover
/// the warm pooled outbound connections this node holds —
/// inbound connections are counted (`inbound_connections`)
/// but their paths are not retained by the protocol handler,
/// so no RTT/window is invented for them. `None` fields mean
/// "no selected path has reported this yet", never zero.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuicDiagnostics {
    /// Warm pooled outbound connections currently held.
    pub pooled_connections: usize,
    /// Inbound connections currently admitted.
    pub inbound_connections: usize,
    /// Outbound dials in flight right now.
    pub dials_in_flight: usize,
    /// Selected paths across pooled connections.
    pub selected_paths: usize,
    /// Selected paths that are direct IP paths.
    pub direct_paths: usize,
    /// Selected paths that go through a relay.
    pub relay_paths: usize,
    /// Lowest RTT among selected paths, milliseconds.
    pub best_rtt_ms: Option<u64>,
    /// Highest RTT among selected paths, milliseconds.
    pub worst_rtt_ms: Option<u64>,
    /// Sum of BBR3 congestion windows over selected paths.
    pub total_cwnd_bytes: u64,
    /// Best (highest) BBR3 bottleneck-bandwidth estimate
    /// among selected paths, bits per second.
    pub max_bandwidth_bps: Option<u64>,
    /// Sum of BBR3 pacing rates over selected paths,
    /// bits per second.
    pub total_pacing_bps: Option<u64>,
    /// Smallest current path MTU among selected paths.
    pub min_mtu: Option<u16>,
    /// QUIC packets sent on pooled connections (all paths).
    pub sent_packets: u64,
    /// QUIC packets declared lost on pooled connections.
    pub lost_packets: u64,
    /// QUIC bytes sent on pooled connections (all paths).
    pub sent_bytes: u64,
    /// QUIC bytes declared lost on pooled connections.
    pub lost_bytes: u64,
    /// Congestion events on selected paths.
    pub congestion_events: u64,
}

impl QuicDiagnostics {
    /// Packet loss in permille (parts per thousand) over
    /// pooled connections, or `None` before anything was
    /// sent — a fresh node has no loss rate, not 0%.
    #[must_use]
    pub fn loss_permille(&self) -> Option<u64> {
        if self.sent_packets == 0 {
            return None;
        }
        // Clamp: inconsistent counters (lost > sent across
        // paths) must not report more than 100% loss.
        Some((self.lost_packets.saturating_mul(1000) / self.sent_packets).min(1000))
    }

    /// Whether any selected path has reported live figures.
    #[must_use]
    pub fn has_live_path(&self) -> bool {
        self.selected_paths > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_bound_matches_app_layer() {
        // The transport must never be the tighter bound:
        // the app semaphore is the admission policy.
        assert_eq!(
            usize::try_from(MAX_BIDI_STREAMS).unwrap_or(usize::MAX),
            MAX_STREAMS_PER_CONNECTION
        );
        assert_eq!(MAX_UNI_STREAMS, 0);
    }

    #[test]
    fn windows_never_throttle_a_phone_uplink() {
        // Single-stream throughput ceiling at a slow-path
        // 300 ms RTT must stay above 100 Mbps.
        let ceiling_bps = u64::from(STREAM_RECEIVE_WINDOW) * 8 * 1000 / 300;
        assert!(ceiling_bps > 100_000_000, "ceiling {ceiling_bps} bps");
        // Connection window holds several full streams.
        const { assert!(RECEIVE_WINDOW >= 4 * STREAM_RECEIVE_WINDOW) };
        assert_eq!(SEND_WINDOW, u64::from(RECEIVE_WINDOW));
    }

    #[test]
    fn diagnostics_loss_is_honest_before_any_send() {
        let fresh = QuicDiagnostics::default();
        assert_eq!(fresh.loss_permille(), None);
        assert!(!fresh.has_live_path());
        let busy = QuicDiagnostics {
            selected_paths: 2,
            sent_packets: 2000,
            lost_packets: 10,
            ..QuicDiagnostics::default()
        };
        assert_eq!(busy.loss_permille(), Some(5));
        assert!(busy.has_live_path());
    }

    #[test]
    fn config_builds() {
        // Building exercises every setter against the real
        // iroh/noq validation (VarInt bounds, idle timeout
        // encoding, BBR factory type).
        let _config = aether_transport_config();
    }
}
