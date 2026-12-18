package com.example.p2p

import kotlinx.coroutines.CompletableDeferred
import java.util.concurrent.ConcurrentHashMap

/**
 * Pure endpoint-integrity policy (v1.1.5 root-cause fix).
 *
 * The bug: presence HELLO sightings carried the peer's *listen* port
 * (42420), and every layer merged it over the peer's NAT-mapped public
 * port. ACK-required frames (SECURE / CONTACT_REQ / call OFFER) then went
 * to publicIp:42420 — a dead endpoint — while HELLO (no ACK needed) kept
 * presence looking online. These rules make that class of clobber
 * impossible at the merge layer regardless of which caller reports what:
 *
 *  - a port is only ever written together with its own IP (a candidate
 *    with a null public IP cannot change the public port, ditto LAN);
 *  - LAN fields only accept private IPs, public fields only public IPs
 *    (a private IP reported as "public" is reclassified as LAN and vice
 *    versa, never paired with the other side's port);
 *  - a reachable/authenticated public port is never downgraded to the
 *    well-known listen port by an unverified hint;
 *  - the last authenticated HELLO source endpoint is kept separately and
 *    is the most trusted route of all.
 */
object EndpointPolicy {

    const val LISTEN_PORT = 42420

    fun isPrivateIp(ip: String?): Boolean {
        if (ip.isNullOrBlank()) return false
        val host = ip.trim()
        return host.startsWith("10.") || host.startsWith("192.168.") ||
            host.startsWith("127.") || host.startsWith("169.254.") ||
            (host.startsWith("172.") &&
                (host.split(".").getOrNull(1)?.toIntOrNull() ?: 0) in 16..31)
    }

    fun isUsablePublicIp(ip: String?): Boolean =
        !ip.isNullOrBlank() && !isPrivateIp(ip) && !ip.endsWith(".onion", true)

    fun isUsableLanIp(ip: String?): Boolean =
        !ip.isNullOrBlank() && isPrivateIp(ip) && !ip.endsWith(".onion", true)

    /** Reclassify a freshly reported candidate so IP/port pairs are sane. */
    fun sanitize(candidate: PeerEndpointCandidate): PeerEndpointCandidate {
        var lanIp = candidate.lanIp?.takeIf { isUsableLanIp(it) }
        var lanPort = if (lanIp != null) candidate.lanPort else 0
        var publicIp = candidate.publicIp?.takeIf { isUsablePublicIp(it) }
        var publicPort = if (publicIp != null) candidate.publicPort else 0
        // A private IP reported in the public slot is a LAN endpoint; its
        // port belongs with it as the LAN port, never as a public port.
        if (lanIp == null && isUsableLanIp(candidate.publicIp)) {
            lanIp = candidate.publicIp
            lanPort = candidate.publicPort
        }
        // A public IP reported in the LAN slot is a public endpoint.
        if (publicIp == null && isUsablePublicIp(candidate.lanIp)) {
            publicIp = candidate.lanIp
            publicPort = candidate.lanPort
        }
        val authIp = candidate.lastAuthenticatedIp?.takeIf {
            isUsableLanIp(it) || isUsablePublicIp(it)
        }
        return candidate.copy(
            lanIp = lanIp,
            lanPort = lanPort.coerceIn(0, 65535),
            publicIp = publicIp,
            publicPort = publicPort.coerceIn(0, 65535),
            lastAuthenticatedIp = authIp,
            lastAuthenticatedPort = if (authIp != null) {
                candidate.lastAuthenticatedPort.coerceIn(0, 65535)
            } else {
                0
            }
        )
    }

    /**
     * Merge [incoming] into [existing] without ever letting a weaker
     * report destroy a stronger endpoint. See class doc for the rules.
     */
    fun merge(
        existing: PeerEndpointCandidate?,
        incomingRaw: PeerEndpointCandidate,
        nowMs: Long = System.currentTimeMillis()
    ): PeerEndpointCandidate {
        val incoming = sanitize(incomingRaw)
        if (existing == null) return incoming

        val protectIdentity = existing.verified && !incoming.verified

        // LAN: only moves when the report actually carries a LAN IP.
        val lanIp = incoming.lanIp ?: existing.lanIp
        val lanPort = when {
            incoming.lanIp != null && incoming.lanPort > 0 -> incoming.lanPort
            incoming.lanIp != null -> existing.lanPort
            else -> existing.lanPort
        }

        // Public: only moves when the report carries a public IP, and a
        // reachable/authenticated mapped port is never downgraded to the
        // listen port by a hint (the v1.1.4 poison).
        val existingPublicTrusted = existing.reachable ||
            existing.lastAuthenticatedIp == existing.publicIp &&
            existing.lastAuthenticatedPort == existing.publicPort &&
            existing.publicPort > 0
        val downgradeToListenPort = incoming.publicPort == LISTEN_PORT &&
            existing.publicPort > 0 && existing.publicPort != LISTEN_PORT &&
            existingPublicTrusted && !incoming.verified
        val publicIp: String?
        val publicPort: Int
        when {
            incoming.publicIp == null -> {
                publicIp = existing.publicIp
                publicPort = existing.publicPort
            }
            downgradeToListenPort && incoming.publicIp == existing.publicIp -> {
                publicIp = existing.publicIp
                publicPort = existing.publicPort
            }
            incoming.publicPort > 0 -> {
                publicIp = incoming.publicIp
                publicPort = incoming.publicPort
            }
            else -> {
                // New public IP without a port: keep the old pair rather
                // than pairing the new IP with a stale/listen port.
                publicIp = existing.publicIp ?: incoming.publicIp
                publicPort = existing.publicPort
            }
        }

        val authIp = incoming.lastAuthenticatedIp ?: existing.lastAuthenticatedIp
        val authPort = if (incoming.lastAuthenticatedIp != null &&
            incoming.lastAuthenticatedPort > 0
        ) {
            incoming.lastAuthenticatedPort
        } else {
            existing.lastAuthenticatedPort
        }
        val authMs = if (incoming.lastAuthenticatedIp != null) {
            maxOf(existing.lastAuthenticatedMs, incoming.lastAuthenticatedMs, nowMs)
        } else {
            existing.lastAuthenticatedMs
        }

        val endpointUnchanged = lanIp == existing.lanIp && lanPort == existing.lanPort &&
            publicIp == existing.publicIp && publicPort == existing.publicPort
        val reachable = incoming.reachable ||
            (existing.reachable && endpointUnchanged) ||
            (authIp != null && authPort > 0)

        return existing.copy(
            displayName = if (protectIdentity) {
                existing.displayName
            } else {
                incoming.displayName.ifBlank { existing.displayName }
            },
            lanIp = lanIp,
            lanPort = lanPort,
            publicIp = publicIp,
            publicPort = publicPort,
            onionAddress = if (protectIdentity) {
                existing.onionAddress
            } else {
                incoming.onionAddress ?: existing.onionAddress
            },
            publicKeyHex = if (!protectIdentity &&
                incoming.publicKeyHex != incoming.nodeId && incoming.publicKeyHex.length > 16
            ) {
                incoming.publicKeyHex
            } else {
                existing.publicKeyHex
            },
            lastHeardMs = if (incoming.verified || incoming.reachable ||
                incoming.lastAuthenticatedIp != null
            ) {
                nowMs
            } else {
                existing.lastHeardMs
            },
            verified = existing.verified || incoming.verified,
            reachable = reachable,
            lastPunchAckMs = maxOf(existing.lastPunchAckMs, incoming.lastPunchAckMs),
            lastAuthenticatedIp = authIp,
            lastAuthenticatedPort = authPort,
            lastAuthenticatedMs = authMs
        )
    }

    /**
     * Ordered send targets for a peer: last authenticated source first
     * (proven to reach the peer's live socket), then LAN, then public,
     * then the caller-supplied primary — unless the primary is the
     * poisoned publicIp:listenPort shape and a better endpoint exists,
     * in which case it goes last.
     */
    fun orderedEndpoints(
        candidate: PeerEndpointCandidate?,
        primaryHost: String?,
        primaryPort: Int
    ): List<Pair<String, Int>> {
        val out = linkedSetOf<Pair<String, Int>>()
        candidate?.lastAuthenticatedIp?.takeIf { it.isNotBlank() }
            ?.takeIf { candidate.lastAuthenticatedPort > 0 }
            ?.let { out.add(it to candidate.lastAuthenticatedPort) }
        candidate?.lanIp?.takeIf { isUsableLanIp(it) && candidate.lanPort > 0 }
            ?.let { out.add(it to candidate.lanPort) }
        candidate?.publicIp?.takeIf { isUsablePublicIp(it) && candidate.publicPort > 0 }
            ?.let { out.add(it to candidate.publicPort) }
        if (!primaryHost.isNullOrBlank() && primaryPort in 1..65535 &&
            !primaryHost.endsWith(".onion", true)
        ) {
            out.add(primaryHost to primaryPort)
        }
        // Deprioritize (never drop) a public listen-port endpoint when a
        // non-listen-port alternative exists: it is almost always the
        // poisoned shape, but on a LAN/port-forwarded peer it can work.
        val hasBetter = out.any { (h, p) -> p != LISTEN_PORT && isUsablePublicIp(h) } ||
            out.any { (h, _) -> isUsableLanIp(h) }
        if (!hasBetter) return out.toList()
        val (poisoned, rest) = out.partition { (h, p) ->
            p == LISTEN_PORT && isUsablePublicIp(h)
        }
        return rest + poisoned
    }

    /**
     * Rank DHT-resolved endpoints: known/reachable/authenticated first,
     * publicIp:listenPort last, duplicates removed.
     */
    fun rankResolvedEndpoints(
        resolved: List<Pair<String, Int>>,
        candidate: PeerEndpointCandidate?
    ): List<Pair<String, Int>> {
        val known = mutableSetOf<Pair<String, Int>>()
        candidate?.let {
            it.lastAuthenticatedIp?.let { ip ->
                if (it.lastAuthenticatedPort > 0) known.add(ip to it.lastAuthenticatedPort)
            }
            it.publicIp?.let { ip -> if (it.publicPort > 0) known.add(ip to it.publicPort) }
            it.lanIp?.let { ip -> if (it.lanPort > 0) known.add(ip to it.lanPort) }
        }
        return resolved
            .filter { (ip, port) -> ip.isNotBlank() && port in 1..65535 }
            .distinct()
            .sortedWith(
                compareByDescending<Pair<String, Int>> { it in known }
                    .thenBy { (ip, port) ->
                        if (port == LISTEN_PORT && isUsablePublicIp(ip)) 1 else 0
                    }
            )
    }
}

/**
 * Shared-deferred ACK registry. Parallel endpoint sends and overlapping
 * retries for the same frame share ONE deferred per ack key
 * (computeIfAbsent); a waiter only ever removes its own registration
 * (remove(key, value)), so one attempt finishing can never strand or
 * steal another attempt's ACK. First ACK/NACK wins for every waiter.
 */
class PendingAckRegistry {
    private val pending = ConcurrentHashMap<String, CompletableDeferred<Long>>()

    /** The shared deferred for [key], created atomically if absent. */
    fun acquire(key: String): CompletableDeferred<Long> =
        pending.computeIfAbsent(key) { CompletableDeferred() }

    /** Complete every waiter for [key]; returns true if anyone waited. */
    fun complete(key: String, value: Long = System.currentTimeMillis()): Boolean {
        val deferred = pending.remove(key) ?: return false
        deferred.complete(value)
        return true
    }

    /** Fail-fast (NACK): waiters observe a non-positive result. */
    fun fail(key: String): Boolean = complete(key, -1L)

    /** Remove only if [own] is still the registered deferred. */
    fun release(key: String, own: CompletableDeferred<Long>) {
        pending.remove(key, own)
    }

    fun isPending(key: String): Boolean = pending.containsKey(key)

    fun size(): Int = pending.size
}

/** Pure outbox scheduling policy: backoff, parking, force scoping. */
object OutboxPolicy {
    /** Entries at/above this attempt count are parked (FAILED). */
    const val PARK_AFTER_ATTEMPTS = 40

    fun backoffMs(attempts: Int): Long =
        minOf(300_000L, 20_000L * (1L shl minOf(attempts.coerceAtLeast(0), 4)))

    /**
     * Whether an entry is due. [forcePeerNodeId] forces only that peer's
     * entries (a sighting must not flush every peer past its backoff);
     * [forceAll] is reserved for explicit user/network-refresh actions.
     * Parked entries only move on an explicit force for their peer.
     */
    fun isDue(
        peerNodeId: String,
        attempts: Int,
        nextRetryAt: Long,
        nowMs: Long,
        forceAll: Boolean = false,
        forcePeerNodeId: String? = null
    ): Boolean {
        val forced = forceAll || (forcePeerNodeId != null && forcePeerNodeId == peerNodeId)
        if (attempts >= PARK_AFTER_ATTEMPTS) return forced
        if (forced) return true
        return nextRetryAt <= nowMs
    }

    fun isParked(attempts: Int): Boolean = attempts >= PARK_AFTER_ATTEMPTS
}

/** Pure Tor routing policy: SOCKS is for onion hosts / paranoid mode only. */
object TorPolicy {
    fun shouldUseSocks(host: String, torParanoidMode: Boolean, socksPort: Int): Boolean {
        if (socksPort <= 0) return false
        return host.endsWith(".onion", true) || torParanoidMode
    }

    /** DHT fallback is allowed whenever we are not in paranoid mode,
     *  regardless of the (possibly sticky) SOCKS bridge toggle. */
    fun dhtFallbackAllowed(torParanoidMode: Boolean): Boolean = !torParanoidMode

    /** Turning paranoid mode off must clear the SOCKS bridge it forced on. */
    fun socksBridgeAfterParanoidToggle(enabled: Boolean, previousBridge: Boolean): Boolean =
        if (enabled) true else false
}
