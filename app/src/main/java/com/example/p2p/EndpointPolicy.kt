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
        val second = host.split(".").getOrNull(1)?.toIntOrNull() ?: 0
        return host.startsWith("10.") || host.startsWith("192.168.") ||
            host.startsWith("127.") || host.startsWith("169.254.") ||
            // 100.64.0.0/10 CGNAT shared address space: never public.
            (host.startsWith("100.") && second in 64..127) ||
            (host.startsWith("172.") && second in 16..31)
    }

    fun isUsablePublicIp(ip: String?): Boolean =
        !ip.isNullOrBlank() && !isPrivateIp(ip) && !ip.endsWith(".onion", true)

    fun isUsableLanIp(ip: String?): Boolean =
        !ip.isNullOrBlank() && isPrivateIp(ip) && !ip.startsWith("127.") &&
            !ip.endsWith(".onion", true)

    fun isLoopbackIp(ip: String?): Boolean =
        ip.isNullOrBlank() || ip.startsWith("127.") || ip == "::1"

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
        // v1.1.6: an unverified hint (DHT/gossip/PUNCH/DB row) may only
        // FILL a missing pair; it never overwrites a reachable or
        // authenticated pair (that clobber killed same-WiFi delivery).
        val existingTrusted = existing.reachable || existing.verified ||
            (existing.lastAuthenticatedIp != null && existing.lastAuthenticatedPort > 0)
        val hintOnly = !incoming.verified && existingTrusted

        // LAN: only moves when the report actually carries a LAN IP.
        val lanIp = if (hintOnly && existing.lanIp != null) existing.lanIp
            else incoming.lanIp ?: existing.lanIp
        val lanPort = when {
            hintOnly && existing.lanIp != null -> existing.lanPort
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
            hintOnly && existing.publicIp != null -> {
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
            else -> {
                // New public IP without a port: keep the old pair rather
                // than pairing the new IP with a stale/listen port.
                publicIp = existing.publicIp ?: incoming.publicIp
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
            !isLoopbackIp(primaryHost) && !primaryHost.endsWith(".onion", true)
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
    private val refCounts = ConcurrentHashMap<String, Int>()
    private val nackReasons = ConcurrentHashMap<String, String>()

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
        if (value > 0) nackReasons.remove(key)
        deferred.complete(value)
        return true
    }

    /** Fail-fast (NACK): waiters observe a non-positive result. */
    fun fail(key: String, reason: String? = null): Boolean {
        if (reason != null) nackReasons[key] = reason
        return complete(key, -1L)
    }

    fun nackReason(key: String): String? = nackReasons[key]

    /** Record a NACK reason without completing (grace window: a parallel
     *  LAN copy may still ACK; only fail after the grace expires). */
    fun noteNack(key: String, reason: String?) {
        if (reason != null) nackReasons[key] = reason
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

    /** Frame-type priority partition: CONTACT first, then SECURE/media,
     *  then receipts/call. Lower = earlier. */
    fun framePriority(frameType: String): Int = when {
        frameType.startsWith("CONTACT") -> 0
        frameType == "SECURE" || frameType == "SECURE_PENDING" -> 1
        frameType == "CALL_SIGNAL" -> 2
        else -> 3
    }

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
    fun needsFragment(frame: String): Boolean = frame.length > MAX_UDP_FRAME_CHARS
    fun chunk(frame: String): List<String> = frame.chunked(FRAG_CHUNK_CHARS)
    fun buildFrag(senderNodeId: String, fragId: String, idx: Int, total: Int, chunk: String): String =
        "A2|FRAG|$senderNodeId|$fragId|$idx|$total|$chunk"
    /** Returns (fragId, idx, total, chunk) or null. split limit=7 keeps
     *  '|' characters inside the chunk intact. */
    fun parseFrag(line: String): FragParts? {
        val parts = line.split("|", limit = 7)
        if (parts.size < 7 || parts[0] != "A2" || parts[1] != "FRAG") return null
        val idx = parts[4].toIntOrNull() ?: return null
        val total = parts[5].toIntOrNull() ?: return null
        if (total <= 0 || total > 512 || idx !in 0 until total) return null
        return FragParts(parts[3], idx, total, parts[6])
    }
    data class FragParts(val fragId: String, val idx: Int, val total: Int, val chunk: String)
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
                lanPort = if (isLan) {
                    advertisedListenPort.takeIf { it in 1..65535 }
                        ?: knownLanPort.takeIf { it in 1..65535 } ?: 0
                } else 0,
                publicIp = null, publicPort = 0,
                lastAuthenticatedIp = null, lastAuthenticatedPort = 0
            )
        } else {
            Registration(
                lanIp = if (isLan) remoteIp else null,
                lanPort = if (isLan) {
                    advertisedListenPort.takeIf { it in 1..65535 } ?: remotePort
                } else 0,
                publicIp = if (isLan) null else remoteIp,
                publicPort = if (isLan) 0 else remotePort,
                lastAuthenticatedIp = remoteIp,
                lastAuthenticatedPort = remotePort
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
            isLan && advertisedListenPort in 1..65535 -> advertisedListenPort
            viaTcp && knownPort in 1..65535 -> knownPort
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
}
