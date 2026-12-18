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
        !ip.isNullOrBlank() && !isPrivateIp(ip) && !ip.endsWith(".onion", true)

    fun isUsableLanIp(ip: String?): Boolean =
        !ip.isNullOrBlank() && isPrivateIp(ip) && !ip.startsWith("127.") &&
            !ip.endsWith(".onion", true)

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
            lanHintBlocked && incoming.lanIp != null -> existing.lanPort
            incoming.lanIp != null && incoming.lanPort > 0 -> incoming.lanPort
            incoming.lanIp != null && incoming.lanIp == existing.lanIp ->
                existing.lanPort
            incoming.lanIp != null -> LISTEN_PORT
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
     * Ordered send targets for a peer: last authenticated source first
     * (proven to reach the peer's live socket), then LAN, then public,
     * then the caller-supplied primary — unless the primary is the
     * poisoned publicIp:listenPort shape and a better endpoint exists,
     * in which case it goes last.
     */
    fun orderedEndpoints(
        candidate: PeerEndpointCandidate?,
        primaryHost: String?,
        primaryPort: Int,
        nowMs: Long = System.currentTimeMillis()
    ): List<Pair<String, Int>> {
        val alternatives = linkedSetOf<Pair<String, Int>>()
        candidate?.lanIp?.takeIf { isUsableLanIp(it) && candidate.lanPort > 0 }
            ?.let { alternatives.add(it to candidate.lanPort) }
        candidate?.publicIp?.takeIf { isUsablePublicIp(it) && candidate.publicPort > 0 }
            ?.let { alternatives.add(it to candidate.publicPort) }
        if (!primaryHost.isNullOrBlank() && primaryPort in 1..65535 &&
            !isLoopbackIp(primaryHost) && !primaryHost.endsWith(".onion", true)
        ) {
            alternatives.add(primaryHost to primaryPort)
        }
        val auth = candidate?.lastAuthenticatedIp?.takeIf { it.isNotBlank() }
            ?.takeIf { candidate.lastAuthenticatedPort > 0 }
            ?.let { it to candidate.lastAuthenticatedPort }
        // v1.1.7: a stale authenticated pair (>300s, or no timestamp)
        // must not shadow fresher LAN/public routes forever; it goes
        // last (never dropped) when any alternative exists.
        val authStale = candidate == null ||
            candidate.lastAuthenticatedMs <= 0L ||
            nowMs - candidate.lastAuthenticatedMs > AUTH_ENDPOINT_TTL_MS
        val out = linkedSetOf<Pair<String, Int>>()
        if (auth != null && !(authStale && alternatives.any { it != auth })) {
            out.add(auth)
        }
        out.addAll(alternatives)
        // Deprioritize (never drop) a public listen-port endpoint when a
        // non-listen-port alternative exists: it is almost always the
        // poisoned shape, but on a LAN/port-forwarded peer it can work.
        val hasBetter = out.any { (h, p) -> p != LISTEN_PORT && isUsablePublicIp(h) } ||
            out.any { (h, _) -> isUsableLanIp(h) }
        val ordered = if (!hasBetter) {
            out.toList()
        } else {
            val (poisoned, rest) = out.partition { (h, p) ->
                p == LISTEN_PORT && isUsablePublicIp(h)
            }
            rest + poisoned
        }
        return if (auth != null && authStale && alternatives.any { it != auth }) {
            ordered.filter { it != auth } + auth
        } else {
            ordered
        }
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
                // v1.1.7: poison penalty BEFORE the known bonus — a
                // known poisoned pair must not outrank a fresh
                // non-poison DHT endpoint.
                compareBy<Pair<String, Int>> { (ip, port) ->
                    if (isPoisonPublicPair(ip, port)) 1 else 0
                }.thenByDescending { it in known }
            )
    }

    /** Punch targets for a candidate: authenticated first, then LAN,
     *  then public; a poisoned public pair is skipped when any
     *  alternative exists. */
    fun punchEndpoints(
        candidate: PeerEndpointCandidate?,
        primaryHost: String? = null,
        primaryPort: Int = 0,
        nowMs: Long = System.currentTimeMillis()
    ): List<Pair<String, Int>> {
        val ordered = orderedEndpoints(candidate, primaryHost, primaryPort, nowMs)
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
        if (total <= 0 || total > MAX_FRAG_TOTAL || idx !in 0 until total) return null
        if (parts[3].isBlank() || parts[6].length > FRAG_CHUNK_CHARS + 64) return null
        return FragParts(parts[3], idx, total, parts[6], senderNodeId = parts[2])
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

/** Pure contact-frame acceptance policy (v1.1.8). */
object ContactPolicy {
    /**
     * CONTACT_ACCEPT/DECLINE only apply to an outgoing PENDING request
     * with the matching requestId. A stray/forged ACCEPT for a peer we
     * never asked (or an old requestId) must not create trust.
     * Already-ACCEPTED with same requestId is idempotent-true.
     */
    fun acceptDeclineApplies(
        direction: String?, status: String?, storedRequestId: String?, frameRequestId: String
    ): Boolean {
        if (storedRequestId.isNullOrBlank() || storedRequestId != frameRequestId) return false
        return (direction == "OUTGOING" && status == "PENDING") || status == "ACCEPTED"
    }
    /** SECURE known gate: known peer, or outgoing pending/accepted we
     *  initiated. An incoming-only/declined row is NOT trust. */
    fun secureSenderKnown(hasPeer: Boolean, direction: String?, status: String?): Boolean =
        hasPeer || (direction == "OUTGOING" && (status == "PENDING" || status == "ACCEPTED"))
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
