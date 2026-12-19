package com.example.p2p

/**
 * Pure decision logic for auto-reconnect on network changes (unit-testable,
 * no Android types). The engine feeds it fingerprints of the default
 * network; it decides whether the change invalidates our NAT mapping / DHT
 * announce / pooled sockets.
 *
 * Why this exists: on WiFi everything worked, but switching to mobile data
 * left the DHT announce, STUN reflexive endpoint, hole-punch targets and
 * pooled TCP sockets pointing at the old network until the user pressed
 * "refresh network" manually. A transport change (WiFi<->cellular), a new
 * default network, or losing/regaining validated internet must trigger the
 * same refresh automatically.
 */
data class NetworkFingerprint(
    /** ConnectivityManager Network handle hash; -1 when no network. */
    val networkId: Long,
    val hasWifi: Boolean,
    val hasCellular: Boolean,
    val hasEthernet: Boolean,
    val hasVpn: Boolean,
    /** NET_CAPABILITY_VALIDATED: internet actually reachable. */
    val validated: Boolean,
    /** NET_CAPABILITY_INTERNET present. */
    val hasInternet: Boolean
) {
    val isUsable: Boolean get() = networkId >= 0 && hasInternet
}

enum class ReconnectAction {
    /** Nothing material changed. */
    NONE,

    /** New/changed usable network: re-run STUN, DHT re-announce, re-punch
     *  known peers, drop pooled sockets, retry outbox, ICE-restart calls. */
    FULL_REFRESH,

    /** Network lost: mark offline; refresh will fire when one returns. */
    WENT_OFFLINE
}

object ReconnectPolicy {

    fun decide(previous: NetworkFingerprint?, current: NetworkFingerprint?): ReconnectAction {
        if (current == null || !current.isUsable) {
            return if (previous != null && previous.isUsable) {
                ReconnectAction.WENT_OFFLINE
            } else {
                ReconnectAction.NONE
            }
        }
        if (previous == null || !previous.isUsable) return ReconnectAction.FULL_REFRESH
        // Different default network object (WiFi -> mobile data handover
        // creates a new Network even when both stay up).
        if (previous.networkId != current.networkId) return ReconnectAction.FULL_REFRESH
        // Same network, transport set changed (e.g. VPN came up over it).
        if (previous.hasWifi != current.hasWifi ||
            previous.hasCellular != current.hasCellular ||
            previous.hasEthernet != current.hasEthernet ||
            previous.hasVpn != current.hasVpn
        ) {
            return ReconnectAction.FULL_REFRESH
        }
        // Internet became validated after being captive/unvalidated: routes
        // that failed before may work now.
        if (!previous.validated && current.validated) return ReconnectAction.FULL_REFRESH
        return ReconnectAction.NONE
    }

    /**
     * Exponential backoff for transport reconnect attempts: 2s, 4s, 8s, ...
     * capped at 2 minutes, with deterministic jitter derived from [seed]
     * (peer nodeId hash) so many peers do not retry in lockstep.
     */
    fun backoffMs(attempt: Int, seed: Int = 0): Long {
        val exp = attempt.coerceIn(0, 6)
        val base = minOf(MAX_BACKOFF_MS, BASE_BACKOFF_MS shl exp)
        val jitterRange = (base / 4).coerceAtLeast(1L)
        val jitter = ((seed.toLong() * 2654435761L) ushr 16) % jitterRange
        return base + jitter
    }

    const val BASE_BACKOFF_MS: Long = 2_000L
    const val MAX_BACKOFF_MS: Long = 120_000L

    /**
     * Backoff between DHT bootstrap attempts that ended with zero routing
     * nodes: 15s after the first empty run, 30s after the second, then
     * 60s. Without it the 15s keepalive re-ran a full (doomed) bootstrap
     * every tick on networks where UDP/DNS is blocked, burning battery
     * and flooding diagnostics. Zero (or negative) failures means no wait.
     */
    fun dhtBootstrapBackoffMs(consecutiveZeroNodeRuns: Int): Long = when {
        consecutiveZeroNodeRuns <= 0 -> 0L
        consecutiveZeroNodeRuns == 1 -> 15_000L
        consecutiveZeroNodeRuns == 2 -> 30_000L
        else -> 60_000L
    }
}
