package com.example.p2p

import kotlinx.coroutines.CompletableDeferred
import java.security.MessageDigest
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

    /** A hint may not move a LAN pair heard from within this window. */
    const val LAN_HINT_BLOCK_FRESH_MS = 120_000L

    /** Authenticated source pair is deprioritized after this age when a
     *  fresher alternative endpoint exists. */
    const val AUTH_ENDPOINT_TTL_MS = 300_000L

    /** The poisoned shape: a usable public IP paired with the bare
     *  listen port (almost always a LAN listen port filed as public). */
    fun isPoisonPublicPair(ip: String?, port: Int): Boolean =
        isUsablePublicIp(ip) && port == LISTEN_PORT

    fun isPrivateIp(ip: String?): Boolean {
        if (ip.isNullOrBlank()) return false
        val host = ip.trim()
        val second = host.split(".").getOrNull(1)?.toIntOrNull() ?: 0
        return host.startsWith("10.") || host.startsWith("192.168.") ||
            host.startsWith("127.") || host.startsWith("169.254.") ||
            // 100.64.0.0/10 CGNAT shared address space: never public.
            (host.startsWith("100.") && second in 64..127) ||
            (host.startsWith("172.") && second in 16..31)
    }

    fun isUsablePublicIp(ip: String?): Boolean =
        FeaturePolicy.isStrictIpv4(ip) && !isPrivateIp(ip)

    fun isUsableLanIp(ip: String?): Boolean =
        FeaturePolicy.isStrictIpv4(ip) && isPrivateIp(ip) &&
            !ip!!.startsWith("127.")

    /** RFC1918 only: QR LAN hint must be a WiFi/Ethernet address, never
     *  CGNAT (100.64/10, carrier) or link-local. */
    fun isWifiLanIp(ip: String?): Boolean {
        if (ip.isNullOrBlank()) return false
        val second = ip.trim().split(".").getOrNull(1)?.toIntOrNull() ?: return false
        return ip.startsWith("192.168.") || ip.startsWith("10.") ||
            (ip.startsWith("172.") && second in 16..31)
    }

    fun isLoopbackIp(ip: String?): Boolean =
        ip.isNullOrBlank() || ip.startsWith("127.") || ip == "::1"

    /** Same /24 (the home-WiFi shape): 192.168.0.111 and 192.168.0.5 are
     *  same-subnet; a 192.168.1.x peer is not assumed reachable by LAN. */
    fun sameSubnet(a: String?, b: String?): Boolean {
        if (!isUsableLanIp(a) || !isUsableLanIp(b)) return false
        val pa = a!!.trim().split(".")
        val pb = b!!.trim().split(".")
        if (pa.size != 4 || pb.size != 4) return false
        return pa[0] == pb[0] && pa[1] == pb[1] && pa[2] == pb[2]
    }

    /** Normalize any LAN pair to the canonical listen port. */
    fun normalizeLanPair(ip: String, port: Int): Pair<String, Int> =
        if (isUsableLanIp(ip)) ip to LISTEN_PORT else ip to port

    /** Reclassify a freshly reported candidate so IP/port pairs are sane. */
    fun sanitize(candidate: PeerEndpointCandidate): PeerEndpointCandidate {
        var lanIp = candidate.lanIp?.takeIf { isUsableLanIp(it) }
        // v1.1.9: LAN port is canonical LISTEN_PORT on every write. An
        // ephemeral LAN source port (owner: 192.168.0.111:36423) is not
        // a listen endpoint; the peer's TCP+UDP listen socket is 42420.
        var lanPort = if (lanIp != null) LISTEN_PORT else 0
        var publicIp = candidate.publicIp?.takeIf { isUsablePublicIp(it) }
        var publicPort = if (publicIp != null) candidate.publicPort else 0
        // A private IP reported in the public slot is a LAN endpoint; its
        // port belongs with it as the LAN port, never as a public port.
        if (lanIp == null && isUsableLanIp(candidate.publicIp)) {
            lanIp = candidate.publicIp
            lanPort = LISTEN_PORT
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
            lastAuthenticatedPort = when {
                authIp == null -> 0
                // Authenticated LAN source: canonical listen port, never
                // the ephemeral source port it happened to arrive from.
                isUsableLanIp(authIp) -> LISTEN_PORT
                else -> candidate.lastAuthenticatedPort.coerceIn(0, 65535)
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
        // v1.1.7 (endpoint lock-in fix): a pure hint is unverified AND
        // unreachable. A reachable report (PUNCH/PUNCH_ACK source pair,
        // DHT endpoint that just ACKed) is evidence, not a hint, and may
        // correct a stale/poisoned pair. Even a hint may correct:
        //  - a LAN pair that is stale (>=120s since last heard/auth), and
        //  - a poisoned public pair (usable public IP + listen port).
        // v1.1.6 blocked every hint forever once the existing candidate
        // was trusted, so one poisoned/stale pair could never heal.
        val existingTrusted = existing.reachable || existing.verified ||
            (existing.lastAuthenticatedIp != null && existing.lastAuthenticatedPort > 0)
        val hintOnly = !incoming.verified && !incoming.reachable && existingTrusted
        val existingLanUsable = isUsableLanIp(existing.lanIp) && existing.lanPort > 0
        // v1.1.8: block a LAN hint only when the existing LAN pair is
        // reachable/authenticated, not merely fresh — a hint-seeded pair
        // refreshed lastHeardMs and then blocked every correcting hint.
        val existingLanProven = existing.reachable ||
            (existing.lastAuthenticatedIp == existing.lanIp &&
                existing.lastAuthenticatedPort == existing.lanPort &&
                existing.lastAuthenticatedPort > 0)
        val existingLanFresh = existingLanUsable && existingLanProven &&
            nowMs - maxOf(existing.lastHeardMs, existing.lastAuthenticatedMs) <
            LAN_HINT_BLOCK_FRESH_MS
        val lanHintBlocked = hintOnly && existingLanFresh
        val existingPublicUsable = isUsablePublicIp(existing.publicIp) &&
            existing.publicPort > 0
        val existingPublicPoison = isUsablePublicIp(existing.publicIp) &&
            existing.publicPort == LISTEN_PORT
        val publicHintBlocked = hintOnly && existingPublicUsable &&
            !existingPublicPoison

        // LAN: only moves when the report actually carries a LAN IP.
        val lanIp = if (lanHintBlocked && incoming.lanIp != null) existing.lanIp
            else incoming.lanIp ?: existing.lanIp
        val lanPort = when {
            lanHintBlocked && incoming.lanIp != null -> LISTEN_PORT
            incoming.lanIp != null -> LISTEN_PORT
            existing.lanIp != null -> LISTEN_PORT
            else -> 0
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
            publicHintBlocked && incoming.publicIp != null -> {
                publicIp = existing.publicIp
                publicPort = existing.publicPort
            }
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
            existingPublicPoison && incoming.publicIp == existing.publicIp -> {
                // DB re-seed of the poisoned IP with no port: de-poison
                // to ip + unknown port instead of retaining :42420.
                publicIp = incoming.publicIp
                publicPort = 0
            }
            existing.publicIp == null -> {
                publicIp = incoming.publicIp
                publicPort = 0
            }
            else -> {
                // New public IP without a port: keep the old pair rather
                // than pairing the new IP with a stale/listen port.
                publicIp = existing.publicIp
                publicPort = existing.publicPort
            }
        }

        val authIp = if (incoming.verified) {
            incoming.lastAuthenticatedIp ?: existing.lastAuthenticatedIp
        } else {
            existing.lastAuthenticatedIp
        }
        val authPort = if (incoming.verified && incoming.lastAuthenticatedIp != null &&
            incoming.lastAuthenticatedPort > 0
        ) {
            incoming.lastAuthenticatedPort
        } else {
            existing.lastAuthenticatedPort
        }
        val authMs = if (incoming.verified && incoming.lastAuthenticatedIp != null) {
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
     * Ordered send targets for a peer (v1.1.9): a synthesized same-subnet
     * LAN endpoint (lanIp:42420) FIRST — the owner case had the peer on
     * the same WiFi while sends chased ephemeral/DHT ports — then the
     * fresh authenticated source, LAN, public, primary. LAN pairs are
     * normalized to [LISTEN_PORT] and deduplicated by IP (one LAN try
     * per address, never :36423 then :38513 then :36655 for one peer).
     * A poisoned publicIp:listenPort goes last when alternatives exist.
     */
    fun orderedEndpoints(
        candidate: PeerEndpointCandidate?,
        primaryHost: String?,
        primaryPort: Int,
        nowMs: Long = System.currentTimeMillis(),
        localLanIp: String? = null
    ): List<Pair<String, Int>> {
        fun norm(pair: Pair<String, Int>): Pair<String, Int> =
            normalizeLanPair(pair.first, pair.second)
        val auth = candidate?.lastAuthenticatedIp?.takeIf { it.isNotBlank() }
            ?.takeIf { candidate.lastAuthenticatedPort > 0 }
            ?.let { norm(it to candidate.lastAuthenticatedPort) }
        val lan = candidate?.lanIp?.takeIf { isUsableLanIp(it) }
            ?.let { it to LISTEN_PORT }
        val public = candidate?.publicIp
            ?.takeIf { isUsablePublicIp(it) && candidate.publicPort > 0 }
            ?.let { it to candidate.publicPort }
        val primary = if (!primaryHost.isNullOrBlank() && primaryPort in 1..65535 &&
            !isLoopbackIp(primaryHost) && !primaryHost.endsWith(".onion", true)
        ) {
            norm(primaryHost to primaryPort)
        } else {
            null
        }
        // Synthesized LAN: any known LAN IP for this peer (candidate,
        // primary, or authenticated source) on our own subnet, at the
        // canonical listen port, tried before everything else.
        val synthesizedLan = listOfNotNull(lan?.first, primary?.first, auth?.first)
            .firstOrNull { isUsableLanIp(it) && sameSubnet(it, localLanIp) }
            ?.let { it to LISTEN_PORT }
        val authStale = candidate == null ||
            candidate.lastAuthenticatedMs <= 0L ||
            nowMs - candidate.lastAuthenticatedMs > AUTH_ENDPOINT_TTL_MS
        val ordered = linkedSetOf<Pair<String, Int>>()
        synthesizedLan?.let { ordered.add(it) }
        if (auth != null && !authStale) ordered.add(auth)
        lan?.let { ordered.add(it) }
        public?.let { ordered.add(it) }
        primary?.let { ordered.add(it) }
        if (auth != null && authStale) ordered.add(auth)
        // Dedupe LAN by IP: first (best) pair per LAN address wins.
        val seenLanIps = mutableSetOf<String>()
        val deduped = ordered.filter { (host, _) ->
            if (isUsableLanIp(host)) seenLanIps.add(host) else true
        }
        val hasBetter = deduped.any { (h, p) -> p != LISTEN_PORT && isUsablePublicIp(h) } ||
            deduped.any { (h, _) -> isUsableLanIp(h) }
        if (!hasBetter) return deduped
        val (poisoned, rest) = deduped.partition { (h, p) ->
            p == LISTEN_PORT && isUsablePublicIp(h)
        }
        // Synthesized LAN stays first even after poison demotion (it is
        // in `rest` at index 0 by construction).
        return rest + poisoned
    }

    /**
     * Rank DHT-resolved endpoints (v1.1.9): vote count desc (how many
     * DHT nodes returned this exact endpoint — the freshest announce
     * wins over 7 stale ephemeral ports on one IP), freshness-gated
     * known bonus, poison last, recently-failed endpoints demoted, and
     * a per-IP wave cap: at most [WAVE_PER_IP_CAP] endpoints per IP in
     * the first wave, the rest after other IPs have had their turn.
     */
    fun rankResolvedEndpoints(
        resolved: List<Pair<String, Int>>,
        candidate: PeerEndpointCandidate?,
        votes: Map<Pair<String, Int>, Int> = emptyMap(),
        demoted: Set<Pair<String, Int>> = emptySet(),
        nowMs: Long = System.currentTimeMillis()
    ): List<Pair<String, Int>> {
        val candidateFresh = candidate != null &&
            maxOf(candidate.lastAuthenticatedMs, candidate.lastHeardMs) > 0L &&
            nowMs - maxOf(candidate.lastAuthenticatedMs, candidate.lastHeardMs) <=
            AUTH_ENDPOINT_TTL_MS
        val known = mutableSetOf<Pair<String, Int>>()
        if (candidateFresh) {
            candidate?.let {
                it.lastAuthenticatedIp?.let { ip ->
                    if (it.lastAuthenticatedPort > 0) {
                        known.add(normalizeLanPair(ip, it.lastAuthenticatedPort))
                    }
                }
                it.publicIp?.let { ip -> if (it.publicPort > 0) known.add(ip to it.publicPort) }
                it.lanIp?.let { ip -> known.add(ip to LISTEN_PORT) }
            }
        }
        // DHT values are unauthenticated: anyone can announce an
        // endpoint under a peer's infohash, and stale announces linger
        // ~30 min. Endpoints on an IP we already associate with this
        // peer (authenticated/public) outrank foreign IPs regardless
        // of votes; foreign endpoints stay as later fallbacks.
        val knownIps = setOfNotNull(
            candidate?.lastAuthenticatedIp, candidate?.publicIp
        ).filter { isUsablePublicIp(it) }.toSet()
        val ranked = resolved
            .filter { (ip, port) -> ip.isNotBlank() && port in 1..65535 }
            .map { normalizeLanPair(it.first, it.second) }
            .distinct()
            .sortedWith(
                compareBy<Pair<String, Int>> { if (it in demoted) 1 else 0 }
                    .thenBy { (ip, port) -> if (isPoisonPublicPair(ip, port)) 1 else 0 }
                    .thenByDescending { it.first in knownIps }
                    .thenByDescending { votes[it] ?: 0 }
                    .thenByDescending { it in known }
            )
        return waveCapPerIp(ranked, WAVE_PER_IP_CAP)
    }

    const val WAVE_PER_IP_CAP = 2

    /** First wave holds at most [cap] endpoints per IP (rank order
     *  preserved); overflow follows after every IP's first wave. */
    fun waveCapPerIp(
        ranked: List<Pair<String, Int>>,
        cap: Int = WAVE_PER_IP_CAP
    ): List<Pair<String, Int>> {
        val counts = mutableMapOf<String, Int>()
        val firstWave = mutableListOf<Pair<String, Int>>()
        val overflow = mutableListOf<Pair<String, Int>>()
        for (endpoint in ranked) {
            val seen = counts[endpoint.first] ?: 0
            if (seen < cap) {
                firstWave.add(endpoint)
                counts[endpoint.first] = seen + 1
            } else {
                overflow.add(endpoint)
            }
        }
        return firstWave + overflow
    }

    /**
     * NAT hairpin candidates for AP-isolation / same-router peers:
     * when the peer is on our LAN subnet (or shares our public IP)
     * but LAN unicast/broadcast is blocked by AP isolation, the
     * router's public IP at the listen port may loop back to the
     * peer (UPnP mapping / NAT loopback). This is the poison shape
     * as a stored pair, so it is only ever an extra race attempt,
     * never persisted as the peer route.
     */
    fun hairpinEndpoints(
        candidate: PeerEndpointCandidate?,
        primaryHost: String?,
        myPublicIp: String?,
        localLanIp: String?
    ): List<Pair<String, Int>> {
        val lanIps = listOfNotNull(candidate?.lanIp, primaryHost)
            .filter { isUsableLanIp(it) }
        val sameLan = lanIps.any { sameSubnet(it, localLanIp) }
        val peerPublicIp = candidate?.publicIp?.takeIf { isUsablePublicIp(it) }
        val samePublic = peerPublicIp != null && peerPublicIp == myPublicIp
        if (!sameLan && !samePublic) return emptyList()
        val ips = linkedSetOf<String>()
        peerPublicIp?.let { ips.add(it) }
        myPublicIp?.takeIf { isUsablePublicIp(it) }?.let { ips.add(it) }
        return ips.map { it to LISTEN_PORT }
    }

    /** A DHT-resolved endpoint is unverified until an authenticated
     *  HELLO_ACK from the peer proves it. SECURE frames must not be
     *  sprayed at foreign/stale DHT values without that proof;
     *  endpoints already known/authenticated for this peer skip it. */
    fun dhtEndpointNeedsHello(
        endpoint: Pair<String, Int>,
        candidate: PeerEndpointCandidate?
    ): Boolean {
        if (candidate == null) return true
        val known = setOfNotNull(
            candidate.lastAuthenticatedIp?.takeIf {
                candidate.lastAuthenticatedPort > 0
            }?.let { normalizeLanPair(it, candidate.lastAuthenticatedPort) },
            candidate.publicIp?.takeIf { candidate.publicPort > 0 }
                ?.let { it to candidate.publicPort },
            candidate.lanIp?.let { it to LISTEN_PORT }
        )
        return endpoint !in known
    }

    /** Punch targets for a candidate: authenticated first, then LAN,
     *  then public; a poisoned public pair is skipped when any
     *  alternative exists. */
    fun punchEndpoints(
        candidate: PeerEndpointCandidate?,
        primaryHost: String? = null,
        primaryPort: Int = 0,
        nowMs: Long = System.currentTimeMillis(),
        localLanIp: String? = null
    ): List<Pair<String, Int>> {
        val ordered = orderedEndpoints(candidate, primaryHost, primaryPort, nowMs, localLanIp)
        val hasAlternative = ordered.any { (h, p) -> !isPoisonPublicPair(h, p) }
        return if (hasAlternative) {
            ordered.filter { (h, p) -> !isPoisonPublicPair(h, p) }
        } else {
            ordered
        }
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
    private val refCounts = ConcurrentHashMap<String, Int>()
    private val nackReasons = ConcurrentHashMap<String, String>()
    /** v1.1.9: NACKs are per-endpoint, never global. A NACK from the
     *  public route must not kill a parallel LAN attempt (and vice
     *  versa); only the attempt to that endpoint/IP aborts early. */
    private val nackEndpoints = ConcurrentHashMap<String, MutableSet<String>>()

    /** Refcounted lease: releasing one waiter never strands another. */
    inner class Lease internal constructor(
        val key: String,
        val deferred: CompletableDeferred<Long>
    ) {
        @Volatile private var released = false
        fun release() {
            if (released) return
            released = true
            releaseRef(key, deferred)
        }
    }

    fun acquireLease(key: String): Lease = Lease(key, acquire(key))

    /** The shared deferred for [key], created atomically if absent. */
    @Synchronized
    fun acquire(key: String): CompletableDeferred<Long> {
        val deferred = pending.computeIfAbsent(key) { CompletableDeferred() }
        refCounts[key] = (refCounts[key] ?: 0) + 1
        return deferred
    }

    /** Complete every waiter for [key]; returns true if anyone waited. */
    @Synchronized
    fun complete(key: String, value: Long = System.currentTimeMillis()): Boolean {
        val deferred = pending.remove(key) ?: return false
        refCounts.remove(key)
        if (value > 0) {
            nackReasons.remove(key)
            nackEndpoints.remove(key)
        }
        deferred.complete(value)
        return true
    }

    /** Fail-fast (NACK): waiters observe a non-positive result. */
    fun fail(key: String, reason: String? = null): Boolean {
        if (reason != null) nackReasons[key] = reason
        return complete(key, -1L)
    }

    fun nackReason(key: String): String? = nackReasons[key]

    /** Record a NACK reason without completing. */
    fun noteNack(key: String, reason: String?) {
        if (reason != null) nackReasons[key] = reason
    }

    /** Record a NACK from one specific endpoint ("ip:port"). Never
     *  completes the shared deferred: other endpoints may still ACK. */
    fun noteNackFromEndpoint(key: String, endpoint: String, reason: String?) {
        noteNack(key, reason)
        nackEndpoints.computeIfAbsent(key) {
            ConcurrentHashMap.newKeySet<String>()
        }.add(endpoint)
    }

    fun nackEndpointsFor(key: String): Set<String> =
        nackEndpoints[key]?.toSet() ?: emptySet()

    /** True when a NACK arrived from this attempt's endpoint or IP. */
    fun nackedFrom(key: String, host: String, port: Int): Boolean {
        val endpoints = nackEndpoints[key] ?: return false
        return endpoints.any { it == "$host:$port" || it.substringBeforeLast(":") == host }
    }

    /** Remove only if [own] is still registered AND this was the last ref. */
    @Synchronized
    fun release(key: String, own: CompletableDeferred<Long>) = releaseRef(key, own)

    @Synchronized
    private fun releaseRef(key: String, own: CompletableDeferred<Long>) {
        if (pending[key] !== own) return
        val remaining = (refCounts[key] ?: 1) - 1
        if (remaining <= 0) {
            refCounts.remove(key)
            pending.remove(key, own)
            nackEndpoints.remove(key)
        } else {
            refCounts[key] = remaining
        }
    }

    fun refCount(key: String): Int = refCounts[key] ?: 0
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
        if (attempts >= PARK_AFTER_ATTEMPTS) return forced || nextRetryAt <= nowMs
        if (forced) return true
        return nextRetryAt <= nowMs
    }

    fun isParked(attempts: Int): Boolean = attempts >= PARK_AFTER_ATTEMPTS

    /** Parked entries still retry on the timer at the cap interval —
     *  never permanently dead (v1.1.6: FAILED parked forever). */
    fun isDueParkedTimer(attempts: Int, nextRetryAt: Long, nowMs: Long): Boolean =
        isParked(attempts) && nextRetryAt <= nowMs

    /** Frame-type priority (v1.1.9): ACCEPT/DECLINE first (they unblock
     *  the peer), then CONTACT_REQ, then SECURE, then call/receipts.
     *  Lower = earlier. */
    fun framePriority(frameType: String): Int = when (frameType) {
        "CONTACT_ACCEPT", "CONTACT_DECLINE" -> 0
        "CONTACT_REQ" -> 1
        "SECURE", "SECURE_PENDING" -> 2
        "CALL_SIGNAL" -> 3
        else -> 4
    }

    /** Circuit-breaker lane (v1.1.9): a CONTACT failure must not skip
     *  the SECURE probe and vice versa. */
    fun lane(frameType: String): String = when {
        frameType.startsWith("CONTACT") -> "CONTACT"
        frameType == "SECURE" || frameType == "SECURE_PENDING" ||
            frameType == "CALL_SIGNAL" -> "SECURE"
        else -> "OTHER"
    }

    fun isContactFrame(frameType: String): Boolean =
        frameType.startsWith("CONTACT")

    /** CONTACT frames are NEVER breaker-skipped (owner: CONTACT_ACCEPT
     *  SKIPPED_PEER_UNREACHABLE); other lanes skip only within lane. */
    fun breakerSkips(failedLane: String?, frameType: String): Boolean =
        failedLane != null && !isContactFrame(frameType) &&
            lane(frameType) == failedLane

    /** A skipped row's nextRetryAt may only move earlier, never later. */
    fun skippedNextRetryAt(currentNextRetryAt: Long, breakerAt: Long): Long =
        minOf(currentNextRetryAt, breakerAt)

    /** A forced retry inside the backoff window must not burn an attempt
     *  (sightings fire often; burning attempts parked live entries). */
    fun shouldBurnAttempt(
        forced: Boolean,
        nextRetryAt: Long,
        nowMs: Long,
        attempts: Int
    ): Boolean = !(forced && nextRetryAt > nowMs && !isParked(attempts))

    /** Next retry for a parked entry: cap interval from now. */
    fun parkedNextRetryAt(nowMs: Long): Long = nowMs + backoffMs(PARK_AFTER_ATTEMPTS)
}

/** Pure dedup policy: a duplicate sighting NEVER refreshes the
 *  timestamp (refreshing made a lost first arrival un-retryable). */
object DedupPolicy {
    const val WINDOW_MS = 300_000L
    fun isDuplicate(seenAtMs: Long?, nowMs: Long): Boolean =
        seenAtMs != null && nowMs - seenAtMs < WINDOW_MS
}

/** Pure UDP fragmentation policy. Frames must fit a single safe MTU
 *  datagram; oversize frames fragment with a 7-field header whose
 *  chunk may itself contain '|'. */
object FragPolicy {
    const val MAX_UDP_FRAME_CHARS = 1_100
    const val FRAG_CHUNK_CHARS = 900
    /** Incomplete reassembly expires this long after its LAST fragment
     *  (not after creation: a slow-but-progressing transfer survives). */
    const val FRAG_EXPIRY_MS = 20_000L
    /** A completed fragId is tombstoned this long so retransmitted
     *  copies of an already-reassembled frame are dropped instead of
     *  being reassembled and re-processed. Deterministic fragIds make
     *  retransmits collide with the tombstone by construction. */
    const val FRAG_TOMBSTONE_MS = 120_000L
    fun needsFragment(frame: String): Boolean = frame.length > MAX_UDP_FRAME_CHARS
    fun chunk(frame: String): List<String> = frame.chunked(FRAG_CHUNK_CHARS)
    /** Deterministic fragId: sha256(frame).take(16). Every retransmit /
     *  parallel copy of the same frame mints the SAME id, so copies
     *  merge into one reassembly buffer (and hit the completed
     *  tombstone) instead of racing rival buffers that each starve. */
    fun fragIdFor(frame: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest(frame.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }.take(16)
    fun buildFrag(senderNodeId: String, fragId: String, idx: Int, total: Int, chunk: String): String =
        "A2|FRAG|$senderNodeId|$fragId|$idx|$total|$chunk"
    /** Returns (fragId, idx, total, chunk) or null. split limit=7 keeps
     *  '|' characters inside the chunk intact. The sender must be a
     *  canonical 40-hex nodeId: anything else can never verify after
     *  reassembly and only wastes a buffer slot. */
    fun parseFrag(line: String): FragParts? {
        val parts = line.split("|", limit = 7)
        if (parts.size < 7 || parts[0] != "A2" || parts[1] != "FRAG") return null
        val sender = NodeIdPolicy.canonical(parts[2]) ?: return null
        val idx = parts[4].toIntOrNull() ?: return null
        val total = parts[5].toIntOrNull() ?: return null
        if (total <= 0 || total > MAX_FRAG_TOTAL || idx !in 0 until total) return null
        if (parts[3].isBlank() || parts[6].length > FRAG_CHUNK_CHARS + 64) return null
        return FragParts(parts[3], idx, total, parts[6], senderNodeId = sender)
    }
    const val MAX_FRAG_TOTAL = 128
    /** Reassembly key: sender-scoped so two peers reusing a fragId (or a
     *  hostile peer spraying a victim's fragId) cannot corrupt buffers. */
    fun bufferKey(senderNodeId: String, fragId: String): String =
        "${NodeIdPolicy.canonical(senderNodeId) ?: senderNodeId.trim().lowercase()}|$fragId"
    data class FragParts(
        val fragId: String, val idx: Int, val total: Int, val chunk: String,
        val senderNodeId: String = ""
    )
}

/** Typed send outcome / NACK reasons (v1.1.6: no silent drops). */
enum class NackReason {
    VERIFY_FAILED, UNKNOWN_SENDER, DECRYPT_FAILED, KEY_CHANGED,
    SESSION_RESET, NOT_HANDLED;
    companion object {
        fun parse(raw: String?): NackReason? =
            entries.firstOrNull { it.name == raw?.trim()?.uppercase() }
    }
}

sealed interface SendOutcome {
    data class Acked(val rttMs: Int) : SendOutcome
    data class Nacked(val reason: NackReason?) : SendOutcome
    data object TimedOut : SendOutcome
    data object NoRoute : SendOutcome
}

/**
 * Pure TCP-source endpoint policy (v1.1.6 critical): a frame arriving
 * over TCP carries an EPHEMERAL client source port. Recording it as the
 * peer route poisoned every later send. TCP-sourced registration uses
 * remoteIp + advertised listenPort for LAN, keeps the known LAN port
 * for SECURE (no advertised port), and never sets public/authenticated
 * from the TCP source port.
 */
object TcpEndpointPolicy {
    data class Registration(
        val lanIp: String?, val lanPort: Int,
        val publicIp: String?, val publicPort: Int,
        val lastAuthenticatedIp: String?, val lastAuthenticatedPort: Int
    )
    fun registration(
        remoteIp: String,
        remotePort: Int,
        advertisedListenPort: Int,
        viaTcp: Boolean,
        knownLanPort: Int = 0
    ): Registration {
        val isLan = EndpointPolicy.isUsableLanIp(remoteIp)
        return if (viaTcp) {
            Registration(
                lanIp = if (isLan) remoteIp else null,
                // v1.1.9: LAN port is always the canonical listen port.
                lanPort = if (isLan) EndpointPolicy.LISTEN_PORT else 0,
                publicIp = null, publicPort = 0,
                lastAuthenticatedIp = null, lastAuthenticatedPort = 0
            )
        } else {
            Registration(
                lanIp = if (isLan) remoteIp else null,
                lanPort = if (isLan) EndpointPolicy.LISTEN_PORT else 0,
                publicIp = if (isLan) null else remoteIp,
                publicPort = if (isLan) 0 else remotePort,
                lastAuthenticatedIp = remoteIp,
                lastAuthenticatedPort = if (isLan) {
                    EndpointPolicy.LISTEN_PORT
                } else {
                    remotePort
                }
            )
        }
    }
    /** Row port to persist for a peer: LAN rows use listenPort, never a
     *  TCP ephemeral port. */
    fun rowPort(
        remoteIp: String, remotePort: Int, advertisedListenPort: Int,
        viaTcp: Boolean, knownPort: Int = 0
    ): Int {
        val isLan = EndpointPolicy.isUsableLanIp(remoteIp)
        return when {
            // v1.1.9: a LAN row always stores the canonical listen port.
            isLan -> EndpointPolicy.LISTEN_PORT
            viaTcp && knownPort in 1..65535 -> knownPort
            // v1.1.7: TCP from a non-LAN source with no known port has
            // NO usable row port (0) — inventing the listen port here
            // created the publicIp:42420 poison pair.
            viaTcp && !isLan -> 0
            viaTcp -> EndpointPolicy.LISTEN_PORT
            else -> remotePort
        }
    }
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

    /**
     * v1.1.7 one-time sticky-Tor migration: installs that once enabled
     * paranoid mode kept tor_socks_bridge/preload persisted forever.
     * Until the migration has run (or the user toggles manually, which
     * marks it run), a stored bridge/preload value is not trusted
     * outside paranoid mode.
     */
    fun shouldClearStickyTorOnMigration(paranoid: Boolean, migrated: Boolean): Boolean =
        !migrated && !paranoid

    /** Read normalization for the SOCKS bridge toggle. */
    fun socksBridgeNormalized(paranoid: Boolean, migrated: Boolean, stored: Boolean): Boolean =
        paranoid || (migrated && stored)

    /** Read normalization for the Tor preload toggle (same sticky bug). */
    fun preloadNormalized(paranoid: Boolean, migrated: Boolean, stored: Boolean): Boolean =
        paranoid || (migrated && stored)

    /**
     * v1.1.8: a paranoid QR/onion contact is honored even when the
     * scanner is not in paranoid mode — scanning a paranoid QR must not
     * silently downgrade that contact to clearnet. Onion is used when
     * we are paranoid, the QR was paranoid, or only an onion is known.
     */
    fun useOnionForContact(
        scannerParanoid: Boolean, qrParanoid: Boolean, hasOnion: Boolean, hasClearnetEndpoint: Boolean
    ): Boolean = hasOnion && (scannerParanoid || qrParanoid || !hasClearnetEndpoint)

    /** Diagnostic route label for a send attempt. */
    fun routeLabel(torParanoidMode: Boolean): String =
        if (torParanoidMode) "socks-onion" else "direct-udp+tcp"
}

/** Pure node-id validation: nodeId = sha256(ed25519Public).take(40) hex. */
object NodeIdPolicy {
    fun isValidNodeId(raw: String?): Boolean {
        val id = raw?.trim()?.lowercase() ?: return false
        return id.length == 40 && id.all { it in '0'..'9' || it in 'a'..'f' }
    }
    /** The ONE canonical form (trim+lowercase, 40 hex) used at every
     *  boundary: QR, DHT infohash, NSD TXT, PUNCH, DB rows. Mixed-case
     *  ids previously split one peer into two candidates/rows. */
    fun canonical(raw: String?): String? =
        raw?.trim()?.lowercase()?.takeIf { isValidNodeId(it) }
}

/** Pure contact-frame acceptance policy (v1.1.9 one-sided accept). */
object ContactPolicy {
    /**
     * CONTACT_ACCEPT applies with ANY requestId when we have an
     * outgoing PENDING/ACCEPTED request, or a peer row with no request
     * row (QR/direct add). Owner UX: one-sided request -> accept is
     * enough; requestId rotation/mismatch must not strand the accept.
     * Refused: INCOMING PENDING (they asked us; an ACCEPT from them is
     * not our acceptance) and DECLINED either direction. Already
     * ACCEPTED is idempotent-true.
     */
    fun acceptApplies(
        direction: String?, status: String?, hasPeerRow: Boolean
    ): Boolean = when {
        status == "ACCEPTED" -> true
        direction == "OUTGOING" && status == "PENDING" -> true
        direction == null && status == null && hasPeerRow -> true
        else -> false
    }

    /**
     * CONTACT_DECLINE stays strict: only an outgoing PENDING request
     * with the matching requestId (a stray DECLINE must not kill a
     * live/accepted contact).
     */
    fun declineApplies(
        direction: String?, status: String?, storedRequestId: String?, frameRequestId: String
    ): Boolean {
        if (storedRequestId.isNullOrBlank() || storedRequestId != frameRequestId) return false
        return direction == "OUTGOING" && status == "PENDING"
    }

    /** Back-compat name; now decline-strict semantics. */
    fun acceptDeclineApplies(
        direction: String?, status: String?, storedRequestId: String?, frameRequestId: String
    ): Boolean = declineApplies(direction, status, storedRequestId, frameRequestId)

    /**
     * SECURE known gate, status-based (v1.1.9): ACCEPTED (either
     * direction) or our outgoing PENDING. Legacy grandfather: a peer
     * row with NO request row (pre-contact-flow contacts) stays known.
     * A peer row beside an INCOMING PENDING/DECLINED row is NOT trust.
     */
    fun secureSenderKnown(hasPeer: Boolean, direction: String?, status: String?): Boolean =
        when {
            status == "ACCEPTED" -> true
            direction == "OUTGOING" && status == "PENDING" -> true
            status == null && direction == null -> hasPeer
            else -> false
        }

    /** Broadcast CONTACT frames carry a recipient binding; receivers
     *  ignore frames addressed to someone else (LAN broadcast fallback). */
    fun addressedToMe(toField: String?, myNodeId: String?): Boolean {
        if (toField.isNullOrBlank()) return true // legacy unicast frame
        val me = NodeIdPolicy.canonical(myNodeId) ?: return false
        return NodeIdPolicy.canonical(toField) == me
    }
}

/**
 * Pure decrypt-failure counting policy (v1.1.7): only failures that
 * indicate a genuinely desynced session count toward reset. Replays,
 * malformed envelopes, signature failures and unknown-session frames
 * must never brick a healthy session (a retrying peer replays by
 * design, and forged/malformed frames are unauthenticated noise).
 */
object DecryptFailurePolicy {
    fun shouldCount(failureMessage: String?, isIllegalArgument: Boolean = false): Boolean {
        if (isIllegalArgument) return false
        val msg = failureMessage?.lowercase() ?: return true
        return when {
            "replay" in msg -> false
            "already-consumed" in msg -> false
            "signature" in msg -> false
            "unknown session" in msg -> false
            "malformed" in msg -> false
            "bad " in msg -> false
            "unsupported" in msg -> false
            "identity mismatch" in msg -> false
            "does not belong" in msg -> false
            else -> true
        }
    }
}

/** One outbox row as plain data for the shared diagnostics builder. */
data class OutboxRowDiag(
    val outboxId: String,
    val peerNodeId: String,
    val frameType: String,
    val attempts: Int,
    val nextRetryAt: Long,
    val lastError: String,
    val createdAt: Long,
    val messageId: String? = null
)

/**
 * Shared outbox-diagnostics builder (v1.1.7): repository and UI use
 * this one implementation. lastError is the newest NON-BLANK error —
 * the old builder took the newest row's error, which was often blank
 * (owner saw lastError empty with 6 queued / 34 attempts).
 */
object DiagnosticsPolicy {
    data class Summary(
        val peerNodeId: String,
        val queuedCount: Int,
        val maxAttempts: Int,
        val nextRetryAt: Long,
        val lastError: String,
        val frameTypes: List<String>,
        val parked: Boolean,
        val rowDetails: List<String>
    )

    fun newestNonBlankError(rows: List<OutboxRowDiag>): String =
        rows.filter { it.lastError.isNotBlank() }
            .maxByOrNull { it.createdAt }?.lastError ?: ""

    fun summarize(peerNodeId: String, rows: List<OutboxRowDiag>): Summary {
        val mine = rows.filter { it.peerNodeId == peerNodeId }
            .sortedBy { it.createdAt }
        return Summary(
            peerNodeId = peerNodeId,
            queuedCount = mine.size,
            maxAttempts = mine.maxOfOrNull { it.attempts } ?: 0,
            nextRetryAt = mine.minOfOrNull { it.nextRetryAt } ?: 0L,
            lastError = newestNonBlankError(mine),
            frameTypes = mine.map { it.frameType }.distinct(),
            parked = mine.any { OutboxPolicy.isParked(it.attempts) },
            rowDetails = mine.map { row ->
                "row id=${row.outboxId} type=${row.frameType} " +
                    "attempts=${row.attempts} nextRetryAt=${row.nextRetryAt} " +
                    "createdAt=${row.createdAt} messageId=${row.messageId ?: "-"} " +
                    "lastError=${row.lastError.ifBlank { "-" }}"
            }
        )
    }

    /** Breadcrumb lines mentioning this peer (full id or 8-char prefix). */
    fun breadcrumbsForPeer(peerNodeId: String, lines: List<String>): List<String> =
        lines.filter { it.contains(peerNodeId) || it.contains(peerNodeId.take(8)) }
}

/**
 * Pure NAT/STUN policy (v1.1.9 port churn): carrier NAT mappings die in
 * 30-60s, so the STUN keepalive runs every tick (<=20s) on the shared
 * UDP socket; a reflexive change re-announces immediately; two STUN
 * servers disagreeing on the mapped port = symmetric NAT (flagged in
 * diagnostics, hole punching to a guessed port cannot work there).
 */
object NatPolicy {
    const val STUN_KEEPALIVE_INTERVAL_MS: Long = 15_000L

    fun reflexiveChanged(
        oldIp: String?, oldPort: Int, newIp: String?, newPort: Int
    ): Boolean =
        newIp != null && newPort in 1..65535 &&
            (oldIp != newIp || oldPort != newPort)

    /** Symmetric when two servers see different mapped endpoints for
     *  the same socket. Null (unknown) unless both answered. */
    fun symmetricNat(
        first: Pair<String, Int>?, second: Pair<String, Int>?
    ): Boolean? {
        if (first == null || second == null) return null
        return first != second
    }

    /** DHT announce `port` field: the reflexive port when known (nodes
     *  ignoring implied_port must still store a reachable port), else
     *  the bound listen port. implied_port stays 1. */
    fun announcePort(reflexivePort: Int, boundPort: Int): Int =
        reflexivePort.takeIf { it in 1..65535 } ?: boundPort

    /** Watchdog rebind guard: a UDP/listen port mismatch alone never
     *  rebinds (fallback bind is stable); only a dead socket does, and
     *  rebinds back off exponentially. */
    fun watchdogShouldRebind(
        udpAlive: Boolean, nowMs: Long, lastRebindMs: Long, backoffMs: Long
    ): Boolean = !udpAlive && nowMs - lastRebindMs >= backoffMs

    fun nextRebindBackoffMs(currentMs: Long): Long =
        minOf(300_000L, maxOf(45_000L, currentMs * 2))
}

/** Pure send-race policy (v1.1.9 single race, no serial gauntlet). */
object RacePolicy {
    const val CONTACT_DEADLINE_MS: Long = 10_000L
    const val SECURE_DEADLINE_MS: Long = 12_000L
    const val PER_ATTEMPT_TIMEOUT_MS: Long = 4_000L
    const val STAGGER_MS: Long = 250L
    const val SECURE_BROADCAST_DELAY_MS: Long = 400L
    const val DHT_RACE_CAP: Int = 4

    fun deadlineMs(frameType: String): Long = when {
        frameType.startsWith("CONTACT") -> CONTACT_DEADLINE_MS
        else -> SECURE_DEADLINE_MS
    }

    /** CONTACT broadcasts on LAN at t=0; SECURE waits briefly so a
     *  directed route can win without spraying the envelope. */
    fun broadcastDelayMs(frameType: String): Long =
        if (frameType.startsWith("CONTACT")) 0L else SECURE_BROADCAST_DELAY_MS
}

/**
 * Negative endpoint cache (v1.1.9): endpoints that just failed a whole
 * race are demoted for 5 minutes so the next send tries fresh routes
 * first instead of re-chasing the same dead ephemeral ports.
 */
class NegativeEndpointCache(
    private val ttlMs: Long = 300_000L
) {
    private val failedAtMs = ConcurrentHashMap<Pair<String, Int>, Long>()

    fun markFailed(
        endpoints: Collection<Pair<String, Int>>,
        nowMs: Long = System.currentTimeMillis()
    ) {
        endpoints.forEach { failedAtMs[it] = nowMs }
        prune(nowMs)
    }

    fun markSucceeded(endpoint: Pair<String, Int>) {
        failedAtMs.remove(endpoint)
    }

    fun isDemoted(
        endpoint: Pair<String, Int>,
        nowMs: Long = System.currentTimeMillis()
    ): Boolean {
        val at = failedAtMs[endpoint] ?: return false
        if (nowMs - at >= ttlMs) {
            failedAtMs.remove(endpoint, at)
            return false
        }
        return true
    }

    fun demotedSet(nowMs: Long = System.currentTimeMillis()): Set<Pair<String, Int>> {
        prune(nowMs)
        return failedAtMs.keys.toSet()
    }

    private fun prune(nowMs: Long) {
        failedAtMs.entries.removeIf { nowMs - it.value >= ttlMs }
        if (failedAtMs.size > 512) {
            failedAtMs.entries.sortedBy { it.value }
                .take(failedAtMs.size - 512)
                .forEach { failedAtMs.remove(it.key) }
        }
    }
}
