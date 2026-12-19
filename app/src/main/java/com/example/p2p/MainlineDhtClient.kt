package com.example.p2p

import android.util.Log
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

sealed class BencodeValue {
    data class BBytes(val bytes: ByteArray) : BencodeValue() {
        val utf8: String get() = String(bytes, Charsets.UTF_8)
        override fun equals(other: Any?): Boolean = other is BBytes && bytes.contentEquals(other.bytes)
        override fun hashCode(): Int = bytes.contentHashCode()
    }
    data class BInt(val value: Long) : BencodeValue()
    data class BList(val items: List<BencodeValue>) : BencodeValue()
    data class BDict(val entries: Map<String, BencodeValue>) : BencodeValue()
}

object BencodeCodec {

    /** Nesting cap so a hostile datagram cannot exhaust the stack via `llll...`. */
    private const val MAX_DEPTH = 32

    fun encode(value: BencodeValue): ByteArray {
        val out = ByteArrayOutputStream(128)
        writeValue(value, out)
        return out.toByteArray()
    }

    private fun writeValue(value: BencodeValue, out: ByteArrayOutputStream) {
        when (value) {
            is BencodeValue.BBytes -> {
                val lenBytes = value.bytes.size.toString().toByteArray(Charsets.US_ASCII)
                out.write(lenBytes)
                out.write(':'.code)
                out.write(value.bytes)
            }
            is BencodeValue.BInt -> {
                out.write('i'.code)
                out.write(value.value.toString().toByteArray(Charsets.US_ASCII))
                out.write('e'.code)
            }
            is BencodeValue.BList -> {
                out.write('l'.code)
                value.items.forEach { writeValue(it, out) }
                out.write('e'.code)
            }
            is BencodeValue.BDict -> {
                out.write('d'.code)
                value.entries.toSortedMap().forEach { (k, v) ->
                    val kb = k.toByteArray(Charsets.UTF_8)
                    out.write(kb.size.toString().toByteArray(Charsets.US_ASCII))
                    out.write(':'.code)
                    out.write(kb)
                    writeValue(v, out)
                }
                out.write('e'.code)
            }
        }
    }

    fun decode(data: ByteArray, length: Int = data.size): BencodeValue? {
        if (length <= 0 || length > data.size) return null
        val cursor = intArrayOf(0)
        val value = runCatching { readValue(data, length, cursor, 0) }.getOrNull() ?: return null
        // A KRPC datagram is exactly one bencoded value; trailing bytes mean
        // corruption or a non-DHT payload that happens to start with 'd'.
        if (cursor[0] != length) return null
        return value
    }

    private fun readValue(data: ByteArray, limit: Int, cursor: IntArray, depth: Int): BencodeValue {
        if (depth > MAX_DEPTH) throw IllegalArgumentException("Bencode nesting too deep")
        val pos = cursor[0]
        if (pos >= limit) throw IllegalArgumentException("Unexpected EOF")
        return when (val ch = data[pos].toInt().toChar()) {
            'i' -> {
                cursor[0] = pos + 1
                var end = cursor[0]
                while (end < limit && data[end].toInt().toChar() != 'e') end++
                if (end >= limit) throw IllegalArgumentException("Unterminated int")
                val numStr = String(data, cursor[0], end - cursor[0], Charsets.US_ASCII)
                cursor[0] = end + 1
                BencodeValue.BInt(numStr.toLong())
            }
            'l' -> {
                cursor[0] = pos + 1
                val list = ArrayList<BencodeValue>()
                while (cursor[0] < limit && data[cursor[0]].toInt().toChar() != 'e') {
                    list.add(readValue(data, limit, cursor, depth + 1))
                }
                if (cursor[0] >= limit) throw IllegalArgumentException("Unterminated list")
                cursor[0]++
                BencodeValue.BList(list)
            }
            'd' -> {
                cursor[0] = pos + 1
                val dict = LinkedHashMap<String, BencodeValue>()
                while (cursor[0] < limit && data[cursor[0]].toInt().toChar() != 'e') {
                    val key = readBytes(data, limit, cursor)
                    val valItem = readValue(data, limit, cursor, depth + 1)
                    dict[String(key.bytes, Charsets.UTF_8)] = valItem
                }
                if (cursor[0] >= limit) throw IllegalArgumentException("Unterminated dict")
                cursor[0]++
                BencodeValue.BDict(dict)
            }
            in '0'..'9' -> readBytes(data, limit, cursor)
            else -> throw IllegalArgumentException("Invalid bencode token '$ch' at $pos")
        }
    }

    private fun readBytes(data: ByteArray, limit: Int, cursor: IntArray): BencodeValue.BBytes {
        var pos = cursor[0]
        var len = 0L
        while (pos < limit && data[pos].toInt().toChar() in '0'..'9') {
            len = len * 10 + (data[pos].toInt().toChar() - '0')
            if (len > limit) throw IllegalArgumentException("Byte string length exceeds datagram")
            pos++
        }
        if (pos >= limit || data[pos].toInt().toChar() != ':') {
            throw IllegalArgumentException("Missing ':' at $pos")
        }
        pos++
        if (len < 0 || pos + len > limit) {
            throw IllegalArgumentException("Invalid byte string length $len")
        }
        val slice = data.copyOfRange(pos, pos + len.toInt())
        cursor[0] = pos + len.toInt()
        return BencodeValue.BBytes(slice)
    }

    fun dictOf(vararg pairs: Pair<String, BencodeValue>): BencodeValue.BDict =
        BencodeValue.BDict(linkedMapOf(*pairs))

    fun str(value: String): BencodeValue.BBytes =
        BencodeValue.BBytes(value.toByteArray(Charsets.UTF_8))

    fun bytes(value: ByteArray): BencodeValue.BBytes =
        BencodeValue.BBytes(value)
}

data class DhtNodeEntry(
    val nodeId: ByteArray,
    val ip: String,
    val port: Int,
    val lastSeenMs: Long = System.currentTimeMillis()
) {
    val key: String get() = "$ip:$port"
    override fun equals(other: Any?): Boolean = other is DhtNodeEntry && key == other.key
    override fun hashCode(): Int = key.hashCode()
}

data class PublicDhtStatus(
    val isBootstrapped: Boolean = false,
    val routingNodesCount: Int = 0,
    val announcedSwarmKeys: Int = 0,
    val resolvedPeersCount: Int = 0,
    val lastAnnounceAtMs: Long = 0L,
    val statusText: String = "Public BitTorrent BEP-5 DHT standby",
    /** v1.1.8 diagnostics: last lookup result count/endpoints, announce acks. */
    val lastLookupCount: Int = 0,
    val lastLookupEndpoints: String = "",
    val lastAnnounceAcks: Int = 0,
    val lastLookupAtMs: Long = 0L,
    /** v1.2.1 bootstrap forensics: a wedged bootstrap (inFlight stuck,
     *  startedAt old), DNS failure, or send-path failure must be visible
     *  in one diagnostics line instead of reading as "DHT just quiet". */
    val enabled: Boolean = true,
    val bootstrapInFlight: Boolean = false,
    val bootstrapStartedAtMs: Long = 0L,
    val lastError: String = "",
    val seedsResolved: Int = 0,
    val queriesSent: Long = 0L,
    val responsesRx: Long = 0L,
    val sendFailures: Long = 0L
) {
    fun diagnosticsLine(): String =
        "dht nodes=$routingNodesCount bootstrapped=$isBootstrapped " +
            "enabled=$enabled inFlight=$bootstrapInFlight startedAt=$bootstrapStartedAtMs " +
            "lastError=${lastError.ifBlank { "-" }.replace(Regex("[^A-Za-z0-9._:/-]"), "_").take(80)} " +
            "seedsResolved=$seedsResolved queriesSent=$queriesSent " +
            "responsesRx=$responsesRx sendFailures=$sendFailures " +
            "lastLookup=$lastLookupCount endpoints=$lastLookupEndpoints " +
            "announceAcks=$lastAnnounceAcks lastAnnounceAt=$lastAnnounceAtMs"
}

private fun ByteArray.toHexString(): String = joinToString("") { "%02x".format(it) }

/**
 * BEP-5 write tokens: `HMAC-SHA1(secret, senderIp || timeWindow)` where the
 * window rotates every [WINDOW_MS]. Validation accepts the current and the
 * previous window (so a token issued just before rotation still works), which
 * gives every token a usable life of between one and two windows. The secret
 * is random per process, so tokens cannot be forged or replayed across runs,
 * and a token is bound to the IP it was issued to.
 */
class DhtWriteToken(private val secret: ByteArray) {

    fun issue(senderIp: String, nowMs: Long = System.currentTimeMillis()): ByteArray =
        tokenFor(senderIp, nowMs / WINDOW_MS)

    fun validate(senderIp: String, token: ByteArray?, nowMs: Long = System.currentTimeMillis()): Boolean {
        if (token == null || token.isEmpty()) return false
        val window = nowMs / WINDOW_MS
        // Constant-time comparison; check both windows without early exit on
        // the first so timing does not reveal which window matched.
        val current = MessageDigest.isEqual(token, tokenFor(senderIp, window))
        val previous = MessageDigest.isEqual(token, tokenFor(senderIp, window - 1))
        return current || previous
    }

    private fun tokenFor(senderIp: String, window: Long): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(secret, "HmacSHA1"))
        mac.update(ipBytes(senderIp))
        val windowBytes = ByteArray(8)
        var w = window
        for (i in 7 downTo 0) {
            windowBytes[i] = (w and 0xFF).toByte()
            w = w ushr 8
        }
        mac.update(windowBytes)
        return mac.doFinal()
    }

    private fun ipBytes(ip: String): ByteArray {
        val parts = ip.split(".")
        if (parts.size == 4) {
            val bytes = ByteArray(4)
            for (i in 0 until 4) {
                val octet = parts[i].toIntOrNull() ?: return ip.toByteArray(Charsets.UTF_8)
                if (octet !in 0..255) return ip.toByteArray(Charsets.UTF_8)
                bytes[i] = octet.toByte()
            }
            return bytes
        }
        return ip.toByteArray(Charsets.UTF_8)
    }

    companion object {
        const val WINDOW_MS: Long = 5 * 60_000L

        fun random(): DhtWriteToken =
            DhtWriteToken(ByteArray(32).also { SecureRandom().nextBytes(it) })
    }
}

/**
 * Responder-side peer store: `infohash -> announced endpoints`, each entry
 * expiring [ttlMs] after its last announce (BEP-5 peers re-announce well
 * inside that window). Bounded both per infohash (oldest evicted first) and
 * in total infohashes, so unauthenticated `announce_peer` traffic cannot grow
 * memory without limit. Pure logic with an injectable clock for tests.
 */
class DhtPeerStore(
    private val maxPerInfoHash: Int = DEFAULT_MAX_PER_INFO_HASH,
    private val maxInfoHashes: Int = DEFAULT_MAX_INFO_HASHES,
    private val ttlMs: Long = DEFAULT_TTL_MS
) {
    // infoHashHex -> (endpoint -> lastAnnounceMs). Guarded by `lock`; the maps
    // are small and operations are O(cap), so a plain lock beats concurrent
    // structures here and keeps eviction atomic with insertion.
    private val lock = Any()
    private val store = LinkedHashMap<String, LinkedHashMap<InetSocketAddress, Long>>()

    fun put(infoHash: ByteArray, endpoint: InetSocketAddress, nowMs: Long = System.currentTimeMillis()) {
        if (infoHash.size != 20 || endpoint.port !in 1..65535) return
        val key = infoHash.toHexString()
        synchronized(lock) {
            pruneLocked(nowMs)
            val peers = store.getOrPut(key) { LinkedHashMap() }
            // Re-announce refreshes expiry and recency.
            peers.remove(endpoint)
            peers[endpoint] = nowMs
            while (peers.size > maxPerInfoHash) {
                val oldest = peers.entries.minByOrNull { it.value }?.key ?: break
                peers.remove(oldest)
            }
            while (store.size > maxInfoHashes) {
                // Evict the infohash whose freshest entry is oldest.
                val victim = store.entries
                    .minByOrNull { entry -> entry.value.values.maxOrNull() ?: 0L }
                    ?.key ?: break
                if (victim == key && store.size > 1) {
                    val second = store.keys.firstOrNull { it != key } ?: break
                    store.remove(second)
                } else {
                    store.remove(victim)
                }
            }
        }
    }

    /** Live (unexpired) endpoints for [infoHash]; expired entries are pruned. */
    fun get(infoHash: ByteArray, nowMs: Long = System.currentTimeMillis()): List<InetSocketAddress> {
        if (infoHash.size != 20) return emptyList()
        val key = infoHash.toHexString()
        synchronized(lock) {
            val peers = store[key] ?: return emptyList()
            val expired = peers.entries.filter { nowMs - it.value > ttlMs }.map { it.key }
            expired.forEach { peers.remove(it) }
            if (peers.isEmpty()) {
                store.remove(key)
                return emptyList()
            }
            return peers.keys.toList()
        }
    }

    fun infoHashCount(nowMs: Long = System.currentTimeMillis()): Int = synchronized(lock) {
        pruneLocked(nowMs)
        store.size
    }

    fun clear() = synchronized(lock) { store.clear() }

    private fun pruneLocked(nowMs: Long) {
        val emptyHashes = ArrayList<String>()
        for ((hash, peers) in store) {
            val expired = peers.entries.filter { nowMs - it.value > ttlMs }.map { it.key }
            expired.forEach { peers.remove(it) }
            if (peers.isEmpty()) emptyHashes.add(hash)
        }
        emptyHashes.forEach { store.remove(it) }
    }

    companion object {
        const val DEFAULT_TTL_MS: Long = 30 * 60_000L
        const val DEFAULT_MAX_PER_INFO_HASH: Int = 64
        const val DEFAULT_MAX_INFO_HASHES: Int = 256
    }
}

/**
 * Pure-Kotlin Mainline BitTorrent Kademlia BEP-5 DHT client + responder.
 *
 * Multiplexes UDP KRPC queries (`ping`, `find_node`, `get_peers`,
 * `announce_peer`) on the SAME UDP socket used by [GlobalP2pTransport] so the
 * NAT mapping the DHT learns is the mapping peers punch to. Rendezvous is the
 * public Mainline DHT (bootstrap routers below, like Jami/OpenDHT bootstrap
 * nodes): no Aether server, domain, or account is involved.
 *
 * Lookups are proper iterative Kademlia: alpha=[ALPHA] parallel queries per
 * round, XOR-distance ordering, iterating until the closest-[K] set is fully
 * queried and stable (max [MAX_LOOKUP_ROUNDS] rounds). Announcing first finds
 * the nodes closest to the *infohash*, then `get_peers` + `announce_peer` to
 * the closest [K] of them and counts only real `announce_peer` responses.
 *
 * The responder side keeps a real [DhtPeerStore] and issues HMAC write
 * tokens ([DhtWriteToken]); `announce_peer` without a valid token is refused.
 *
 * Ultra-paranoid (Tor onion-only) mode: [setClearnetEnabled]`(false)` stops
 * originating queries AND answering incoming ones. Incoming KRPC datagrams are
 * still consumed (return true) so the transport does not forward them to the
 * text-frame layer, but nothing is sent back and no state is learned.
 *
 * Honest limit: this finds endpoints; it cannot make an endpoint reachable.
 * Behind CGNAT or symmetric NAT, hole punching usually fails and the Tor
 * onion relay path remains the fallback.
 */
class MainlineDhtClient {

    @Volatile
    private var scope: CoroutineScope = newScope()

    private val random = SecureRandom()

    @Volatile
    private var localDhtId: ByteArray = ByteArray(20).also { random.nextBytes(it) }

    @Volatile
    private var udpSocketProvider: (() -> DatagramSocket?)? = null

    @Volatile
    private var enabled: Boolean = true

    private val routingTable = ConcurrentHashMap<String, DhtNodeEntry>()
    private val nodeFailures = ConcurrentHashMap<String, Int>()
    /** Referral candidates (unverified): never admitted to routing,
     *  never refresh lastSeen; only a direct response verifies. */
    private val referralCandidates = ConcurrentHashMap<String, DhtNodeEntry>()
    private val discoveredEndpointsByInfoHash = ConcurrentHashMap<String, MutableSet<InetSocketAddress>>()
    private val peerStore = DhtPeerStore()
    private val tokenIssuer = DhtWriteToken.random()
    private val bootstrapInFlight = AtomicBoolean(false)
    /** Generation + start time of the current bootstrap run. The
     *  watchdog resets a run wedged >[BOOTSTRAP_WATCHDOG_MS] (e.g. DNS
     *  or a lookup that never returns); the generation stops the stale
     *  run's finally-block from clearing its successor's in-flight flag. */
    private val bootstrapGeneration = AtomicLong(0L)
    @Volatile private var bootstrapStartedAtMs: Long = 0L
    @Volatile private var lastError: String = ""
    /** Last bootstrap-router addresses that resolved to public IPv4.
     *  Reused when DNS fails outright, so a transient resolver outage
     *  does not strand a client that joined fine minutes earlier. */
    @Volatile private var cachedSeeds: List<DhtNodeEntry> = emptyList()
    private val seedsResolved = AtomicInteger(0)
    private val queriesSent = AtomicLong(0L)
    private val responsesRx = AtomicLong(0L)
    private val sendFailures = AtomicLong(0L)
    /** Zero-node bootstrap backoff (15s -> 30s -> 60s, see
     *  [ReconnectPolicy.dhtBootstrapBackoffMs]). */
    private val zeroNodeRuns = AtomicInteger(0)
    @Volatile private var nextBootstrapAllowedAtMs: Long = 0L
    private val backoffRetryScheduled = AtomicBoolean(false)
    /** Set when an announce is requested while one is already running
     *  (e.g. network changed mid-announce): the running announce reruns
     *  once instead of the request collapsing into a stale announce. */
    private val announceDirty = AtomicBoolean(false)
    @Volatile private var pendingAnnounceNodeId: String = ""
    @Volatile private var pendingAnnouncePort: Int = 0

    /** One outstanding KRPC query, bound to the node it was sent to. */
    private class PendingQuery(
        val expectedIp: String,
        val expectedPort: Int,
        /** Bootstrap routers may answer from a sibling port; everyone else may not. */
        val allowPortMismatch: Boolean,
        val deferred: CompletableDeferred<BencodeValue.BDict?>
    )

    private val pendingQueries = ConcurrentHashMap<String, PendingQuery>()

    // Responder rate limit: senderIp -> query timestamps inside the window.
    private val responderHits = ConcurrentHashMap<String, ArrayDeque<Long>>()

    private val _status = MutableStateFlow(PublicDhtStatus())
    val status: StateFlow<PublicDhtStatus> = _status.asStateFlow()

    private fun newScope(): CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private fun ensureScope(): CoroutineScope {
        val current = scope
        if (current.coroutineContext[Job]?.isActive == true) return current
        val fresh = newScope()
        scope = fresh
        return fresh
    }

    fun isClearnetEnabled(): Boolean = enabled

    /** Mirrors the atomic/volatile diagnostics counters into [status] so
     *  `status.value.diagnosticsLine()` always carries live values. */
    private fun syncDiagnostics() {
        _status.update {
            it.copy(
                enabled = enabled,
                bootstrapInFlight = bootstrapInFlight.get(),
                bootstrapStartedAtMs = bootstrapStartedAtMs,
                lastError = lastError,
                seedsResolved = seedsResolved.get(),
                queriesSent = queriesSent.get(),
                responsesRx = responsesRx.get(),
                sendFailures = sendFailures.get()
            )
        }
    }

    fun configure(
        localNodeId: String,
        socketProvider: () -> DatagramSocket?,
        isClearnetEnabled: Boolean
    ) {
        ensureScope()
        localDhtId = deriveDhtSelfId(localNodeId)
        udpSocketProvider = socketProvider
        setClearnetEnabled(isClearnetEnabled)
    }

    fun setClearnetEnabled(isClearnetEnabled: Boolean) {
        enabled = isClearnetEnabled
        if (!isClearnetEnabled) {
            // Paranoid mode: abandon outstanding queries and forget write
            // tokens so nothing clearnet-shaped lingers or completes later.
            pendingQueries.values.forEach { it.deferred.cancel() }
            pendingQueries.clear()
            referralCandidates.clear()
            _status.update {
                it.copy(
                    isBootstrapped = false,
                    statusText = "Public BitTorrent DHT paused (Tor Onion-only)"
                )
            }
        } else {
            ensureScope()
            _status.update {
                it.copy(statusText = "Public BitTorrent BEP-5 DHT active")
            }
        }
        syncDiagnostics()
    }

    /** Cancels background work and outstanding queries. [configure] revives the client. */
    fun shutdown() {
        pendingQueries.values.forEach { it.deferred.cancel() }
        pendingQueries.clear()
        scope.coroutineContext[Job]?.cancel()
        // Invalidate any running bootstrap so its finally-block cannot
        // resurrect state (dirty rerun) after shutdown.
        bootstrapGeneration.incrementAndGet()
        bootstrapInFlight.set(false)
        bootstrapStartedAtMs = 0L
        syncDiagnostics()
    }

    fun routingTableSnapshot(): List<DhtNodeEntry> = routingTable.values.toList()

    /**
     * Entry point for every UDP datagram that might be KRPC. Returns true when
     * the datagram was a DHT packet (handled, or deliberately dropped in
     * paranoid mode) so the transport must not treat it as a text frame.
     */
    fun onIncomingUdpPacket(data: ByteArray, length: Int, senderIp: String, senderPort: Int): Boolean {
        if (length < 5 || data[0].toInt().toChar() != 'd') return false
        val root = BencodeCodec.decode(data, length) as? BencodeValue.BDict ?: return false
        val y = (root.entries["y"] as? BencodeValue.BBytes)?.utf8 ?: return false
        if (y !in setOf("r", "q", "e")) return false

        // Paranoid mode answers nothing and learns nothing.
        if (!enabled) return true

        val tBytes = (root.entries["t"] as? BencodeValue.BBytes)?.bytes
        val tHex = tBytes?.toHexString()

        when (y) {
            "r", "e" -> {
                if (tHex == null) return true
                val pending = pendingQueries[tHex] ?: return true
                // The response must come from the node we queried; a matching
                // 4-byte random transaction id from any other address is a
                // spoof attempt (or a misdirected packet) and is ignored,
                // leaving the real query to complete or time out on its own.
                if (senderIp != pending.expectedIp) return true
                if (!pending.allowPortMismatch && senderPort != pending.expectedPort) return true
                pendingQueries.remove(tHex)
                responsesRx.incrementAndGet()
                syncDiagnostics()
                if (y == "e") {
                    pending.deferred.complete(null)
                    return true
                }
                val rDict = root.entries["r"] as? BencodeValue.BDict
                if (rDict == null) {
                    pending.deferred.complete(null)
                    return true
                }
                val remoteId = (rDict.entries["id"] as? BencodeValue.BBytes)?.bytes
                if (remoteId != null && remoteId.size == 20) {
                    addRoutingNode(DhtNodeEntry(remoteId, senderIp, senderPort))
                }
                // Referrals are NOT verified: cache as candidates only
                // (capped), never routing admission / lastSeen refresh.
                val compactNodes = (rDict.entries["nodes"] as? BencodeValue.BBytes)?.bytes
                if (compactNodes != null) {
                    decodeCompactNodes(compactNodes).take(MAX_NODES_PER_RESPONSE)
                        .forEach { noteReferral(it) }
                }
                pending.deferred.complete(rDict)
            }
            "q" -> {
                if (!responderRateLimitAllows(senderIp)) return true
                val response = handleDhtQuery(root, senderIp, senderPort) ?: return true
                sendRawUdp(senderIp, senderPort, response)
            }
        }
        return true
    }

    /**
     * Builds the KRPC response for an incoming query, applying responder-side
     * state (peer store, tokens, routing table). Returns null to stay silent.
     * Public so tests and embedders can exercise the responder without a socket.
     */
    fun handleDhtQuery(root: BencodeValue.BDict, senderIp: String, senderPort: Int): ByteArray? {
        val q = (root.entries["q"] as? BencodeValue.BBytes)?.utf8 ?: return null
        val tBytes = (root.entries["t"] as? BencodeValue.BBytes)?.bytes ?: return null
        val aDict = root.entries["a"] as? BencodeValue.BDict
        val queryNodeId = (aDict?.entries?.get("id") as? BencodeValue.BBytes)?.bytes
        if (queryNodeId != null && queryNodeId.size == 20) {
            addRoutingNode(DhtNodeEntry(queryNodeId, senderIp, senderPort))
        }

        fun response(rEntries: Map<String, BencodeValue>): ByteArray = BencodeCodec.encode(
            BencodeCodec.dictOf(
                "t" to BencodeCodec.bytes(tBytes),
                "y" to BencodeCodec.str("r"),
                "r" to BencodeValue.BDict(rEntries)
            )
        )

        fun error(code: Long, message: String): ByteArray = BencodeCodec.encode(
            BencodeCodec.dictOf(
                "t" to BencodeCodec.bytes(tBytes),
                "y" to BencodeCodec.str("e"),
                "e" to BencodeValue.BList(listOf(BencodeValue.BInt(code), BencodeCodec.str(message)))
            )
        )

        return when (q) {
            "ping" -> response(mapOf("id" to BencodeCodec.bytes(localDhtId)))
            "find_node" -> {
                val target = (aDict?.entries?.get("target") as? BencodeValue.BBytes)?.bytes
                if (target == null || target.size != 20) {
                    error(203, "Invalid target")
                } else {
                    response(
                        mapOf(
                            "id" to BencodeCodec.bytes(localDhtId),
                            "nodes" to BencodeCodec.bytes(encodeCompactNodes(closestNodes(target, K)))
                        )
                    )
                }
            }
            "get_peers" -> {
                val infoHash = (aDict?.entries?.get("info_hash") as? BencodeValue.BBytes)?.bytes
                if (infoHash == null || infoHash.size != 20) {
                    error(203, "Invalid info_hash")
                } else {
                    val token = tokenIssuer.issue(senderIp)
                    // Only hand out publicly reachable endpoints; a LAN address
                    // announced to us is useless to a WAN querier and leaks the
                    // announcer's local topology.
                    val values = peerStore.get(infoHash)
                        .filter { isPublicIpv4(it.address?.hostAddress ?: "") }
                        .take(K)
                    if (values.isNotEmpty()) {
                        response(
                            mapOf(
                                "id" to BencodeCodec.bytes(localDhtId),
                                "token" to BencodeCodec.bytes(token),
                                "values" to BencodeValue.BList(
                                    values.map { BencodeCodec.bytes(encodeCompactPeer(it)) }
                                )
                            )
                        )
                    } else {
                        response(
                            mapOf(
                                "id" to BencodeCodec.bytes(localDhtId),
                                "token" to BencodeCodec.bytes(token),
                                "nodes" to BencodeCodec.bytes(
                                    encodeCompactNodes(closestNodes(infoHash, K))
                                )
                            )
                        )
                    }
                }
            }
            "announce_peer" -> {
                val infoHash = (aDict?.entries?.get("info_hash") as? BencodeValue.BBytes)?.bytes
                val token = (aDict?.entries?.get("token") as? BencodeValue.BBytes)?.bytes
                if (infoHash == null || infoHash.size != 20) {
                    error(203, "Invalid info_hash")
                } else if (!tokenIssuer.validate(senderIp, token)) {
                    // BEP-5: announce is only accepted with a token this node
                    // issued to this IP, proving the announcer can receive at
                    // the address it claims.
                    error(203, "Invalid token")
                } else {
                    val impliedPort =
                        (aDict?.entries?.get("implied_port") as? BencodeValue.BInt)?.value == 1L
                    val announcedPort =
                        (aDict?.entries?.get("port") as? BencodeValue.BInt)?.value?.toInt()
                    val port = if (impliedPort) senderPort else (announcedPort ?: senderPort)
                    if (port !in 1..65535) {
                        error(203, "Invalid port")
                    } else {
                        runCatching { InetAddress.getByName(senderIp) }.getOrNull()?.let { addr ->
                            peerStore.put(infoHash, InetSocketAddress(addr, port))
                        }
                        response(mapOf("id" to BencodeCodec.bytes(localDhtId)))
                    }
                }
            }
            else -> error(204, "Method unknown")
        }
    }

    private fun responderRateLimitAllows(senderIp: String): Boolean {
        val now = System.currentTimeMillis()
        val hits = responderHits.getOrPut(senderIp) { ArrayDeque() }
        synchronized(hits) {
            while (hits.isNotEmpty() && now - hits.first() > RESPONDER_WINDOW_MS) hits.removeFirst()
            if (hits.size >= RESPONDER_MAX_QUERIES_PER_WINDOW) return false
            hits.addLast(now)
        }
        // Opportunistic cleanup so the map itself stays bounded.
        if (responderHits.size > 512) {
            responderHits.entries.removeIf { (_, deque) ->
                synchronized(deque) { deque.isEmpty() || now - deque.last() > RESPONDER_WINDOW_MS }
            }
        }
        return true
    }

    /**
     * Joins the public DHT (iterative `find_node` for our own id, seeded from
     * the bootstrap routers with one retry each), evicts dead routing entries,
     * then announces our peer infohash and the global-mesh infohash to the
     * nodes closest to each. Safe to call periodically as the re-announce
     * keepalive (the transport does so every 5 minutes, inside the ~30 minute
     * peer-store expiry of the nodes holding our announce); overlapping calls
     * set a dirty flag and rerun once instead of collapsing into a stale
     * announce (network-change mid-announce).
     */
    suspend fun bootstrapAndAnnounceSelf(localNodeId: String, listenPort: Int) {
        if (!enabled || listenPort !in 1..65535) return
        val now = System.currentTimeMillis()
        // Watchdog: a bootstrap wedged past the limit (hung DNS, lookup
        // that never returns) must not block every later announce for
        // the life of the process. Reset it; the stale run's finally
        // sees a newer generation and leaves the successor alone.
        if (bootstrapInFlight.get() && bootstrapStartedAtMs > 0L &&
            now - bootstrapStartedAtMs > BOOTSTRAP_WATCHDOG_MS
        ) {
            Log.w(TAG, "DHT bootstrap watchdog reset (wedged ${now - bootstrapStartedAtMs}ms)")
            lastError = "bootstrap-watchdog-reset"
            bootstrapGeneration.incrementAndGet()
            bootstrapInFlight.set(false)
            bootstrapStartedAtMs = 0L
            syncDiagnostics()
        }
        // Zero-node backoff: after empty bootstraps, wait 15s/30s/60s
        // between attempts instead of re-running on every keepalive
        // tick. The request is remembered and retried when the window
        // opens, never dropped.
        if (routingTable.isEmpty() && now < nextBootstrapAllowedAtMs) {
            pendingAnnounceNodeId = localNodeId
            pendingAnnouncePort = listenPort
            announceDirty.set(true)
            if (backoffRetryScheduled.compareAndSet(false, true)) {
                val waitMs = (nextBootstrapAllowedAtMs - now).coerceAtLeast(1L)
                ensureScope().launch {
                    try {
                        delay(waitMs)
                        if (announceDirty.compareAndSet(true, false) && enabled &&
                            pendingAnnouncePort in 1..65535 &&
                            pendingAnnounceNodeId.isNotBlank()
                        ) {
                            bootstrapAndAnnounceSelf(
                                pendingAnnounceNodeId, pendingAnnouncePort
                            )
                        }
                    } finally {
                        backoffRetryScheduled.set(false)
                    }
                }
            }
            return
        }
        if (!bootstrapInFlight.compareAndSet(false, true)) {
            pendingAnnounceNodeId = localNodeId
            pendingAnnouncePort = listenPort
            announceDirty.set(true)
            return
        }
        val generation = bootstrapGeneration.incrementAndGet()
        bootstrapStartedAtMs = System.currentTimeMillis()
        syncDiagnostics()
        try {
            var runNodeId = localNodeId
            var runPort = listenPort
            do {
                announceDirty.set(false)
                announceOnce(runNodeId, runPort)
                // Zero-node backoff bookkeeping for the NEXT attempt.
                if (routingTable.isEmpty()) {
                    val runs = zeroNodeRuns.incrementAndGet()
                    nextBootstrapAllowedAtMs = System.currentTimeMillis() +
                        ReconnectPolicy.dhtBootstrapBackoffMs(runs)
                } else {
                    zeroNodeRuns.set(0)
                    nextBootstrapAllowedAtMs = 0L
                }
                // Dirty rerun uses the PENDING (newest) identity/port,
                // not the stale values this run started with.
                if (pendingAnnounceNodeId.isNotBlank()) runNodeId = pendingAnnounceNodeId
                if (pendingAnnouncePort in 1..65535) runPort = pendingAnnouncePort
            } while (announceDirty.get() && enabled && runPort in 1..65535 &&
                generation == bootstrapGeneration.get() &&
                !(routingTable.isEmpty() &&
                    System.currentTimeMillis() < nextBootstrapAllowedAtMs)
            )
        } finally {
            // Only the current generation owns the in-flight flag; a
            // watchdog-reset stale run must not clear its successor's.
            if (generation == bootstrapGeneration.get()) {
                bootstrapInFlight.set(false)
                bootstrapStartedAtMs = 0L
                syncDiagnostics()
                // A request that arrived in the tiny window after the
                // loop check must not be lost.
                if (announceDirty.compareAndSet(true, false) && enabled &&
                    pendingAnnouncePort in 1..65535 && pendingAnnounceNodeId.isNotBlank()
                ) {
                    val nodeId = pendingAnnounceNodeId
                    val port = pendingAnnouncePort
                    ensureScope().launch {
                        bootstrapAndAnnounceSelf(nodeId, port)
                    }
                }
            }
        }
    }

    /**
     * One bootstrap+announce pass under an overall ~45s ceiling: DNS,
     * the iterative join, dead-node eviction and both announces share
     * the budget, so no single hung stage can wedge [bootstrapInFlight]
     * until the watchdog. External cancellation still propagates.
     */
    private suspend fun announceOnce(localNodeId: String, listenPort: Int) {
        val finished = withTimeoutOrNull(ANNOUNCE_OVERALL_TIMEOUT_MS) {
            announceOnceInner(localNodeId, listenPort)
            true
        }
        if (finished == null) {
            lastError = "announce-timeout-${ANNOUNCE_OVERALL_TIMEOUT_MS}ms"
            Log.w(TAG, "DHT announce exceeded ${ANNOUNCE_OVERALL_TIMEOUT_MS}ms; abandoning run")
            _status.update {
                it.copy(
                    isBootstrapped = routingTable.isNotEmpty(),
                    routingNodesCount = routingTable.size,
                    statusText = "Public DHT announce timed out (retrying with backoff)"
                )
            }
            syncDiagnostics()
        }
    }

    private suspend fun announceOnceInner(localNodeId: String, listenPort: Int) {
        try {
            localDhtId = deriveDhtSelfId(localNodeId)
            _status.update { it.copy(statusText = "Bootstrapping free public BitTorrent DHT routers...") }

            val seeds = resolveBootstrapRouters()
            iterativeLookup(
                target = localDhtId,
                method = "find_node",
                seedNodes = seeds,
                seedRetries = 1,
                timeoutMs = BOOTSTRAP_QUERY_TIMEOUT_MS
            )
            evictDeadRoutingNodes()

            val ownInfoHash = derivePeerInfoHash(localNodeId)
            val (ownAcks, meshAcks) = coroutineScope {
                val own = async(Dispatchers.IO) { announceInfoHash(ownInfoHash, listenPort) }
                val mesh = async(Dispatchers.IO) { announceInfoHash(GLOBAL_MESH_INFO_HASH, listenPort) }
                own.await() to mesh.await()
            }
            val totalAcks = ownAcks + meshAcks
            val announcedKeys = listOf(ownAcks, meshAcks).count { it > 0 }

            _status.update {
                val nodeCount = routingTable.size
                val ok = nodeCount > 0
                it.copy(
                    isBootstrapped = ok,
                    routingNodesCount = nodeCount,
                    announcedSwarmKeys = announcedKeys,
                    lastAnnounceAcks = totalAcks,
                    lastAnnounceAtMs = if (totalAcks > 0) {
                        System.currentTimeMillis()
                    } else {
                        it.lastAnnounceAtMs
                    },
                    statusText = when {
                        ok && totalAcks > 0 ->
                            "Public BEP-5 DHT Live ($nodeCount nodes • announce acks own $ownAcks/$K, mesh $meshAcks/$K)"
                        ok ->
                            "Public BEP-5 DHT joined ($nodeCount nodes • announce unacknowledged)"
                        else -> "Public DHT unreachable (LAN/UDP fallback active)"
                    }
                )
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            lastError = "bootstrap:${e.message ?: e.javaClass.simpleName}"
            Log.w(TAG, "DHT bootstrap failed: ${e.message}")
            _status.update {
                it.copy(
                    isBootstrapped = routingTable.isNotEmpty(),
                    routingNodesCount = routingTable.size,
                    statusText = "Public DHT bootstrap error (${e.message ?: "unknown"})"
                )
            }
            syncDiagnostics()
        }
    }

    /** Iterative `get_peers` for one peer's infohash; returns every endpoint learned. */
    suspend fun lookupPeerEndpoints(targetNodeId: String): List<InetSocketAddress> =
        lookupPeerEndpointsWithVotes(targetNodeId).map { it.first }

    /**
     * Same lookup with per-endpoint vote counts, votes descending
     * (v1.1.9): ranking must see that 5 nodes vouch for the current
     * reflexive port while 1 stale node still holds an old ephemeral.
     */
    suspend fun lookupPeerEndpointsWithVotes(
        targetNodeId: String
    ): List<Pair<InetSocketAddress, Int>> {
        if (!enabled || targetNodeId.isBlank()) return emptyList()
        val infoHash = derivePeerInfoHash(targetNodeId.trim())
        val result = iterativeLookup(
            target = infoHash,
            method = "get_peers",
            seedNodes = emptyList(),
            seedRetries = 0,
            timeoutMs = LOOKUP_QUERY_TIMEOUT_MS
        )
        val found = result.values.entries
            .sortedByDescending { it.value }
            .map { it.key to it.value }
        if (found.isNotEmpty()) {
            if (discoveredEndpointsByInfoHash.size > 128) discoveredEndpointsByInfoHash.clear()
            discoveredEndpointsByInfoHash
                .getOrPut(infoHash.toHexString()) { ConcurrentHashMap.newKeySet() }
                .addAll(found.map { it.first })
        }
        _status.update {
            it.copy(
                resolvedPeersCount = found.size,
                lastLookupCount = found.size,
                lastLookupEndpoints = found.take(8).joinToString(",") { (a, votes) ->
                    "${a.address?.hostAddress}:${a.port}x$votes"
                },
                lastLookupAtMs = System.currentTimeMillis()
            )
        }
        return found
    }

    /** Iterative `get_peers` for the shared global-mesh infohash. */
    suspend fun lookupGlobalMeshEndpoints(): List<InetSocketAddress> {
        if (!enabled) return emptyList()
        val result = iterativeLookup(
            target = GLOBAL_MESH_INFO_HASH,
            method = "get_peers",
            seedNodes = emptyList(),
            seedRetries = 0,
            timeoutMs = LOOKUP_QUERY_TIMEOUT_MS
        )
        return result.values.keys.toList()
    }

    /** Sends one KRPC `ping`; true only if that exact node answers in time. */
    suspend fun sendPing(ip: String, port: Int, timeoutMs: Long = LOOKUP_QUERY_TIMEOUT_MS): Boolean {
        if (!enabled) return false
        return sendQuery(
            ip = ip,
            port = port,
            method = "ping",
            args = mapOf("id" to BencodeCodec.bytes(localDhtId)),
            timeoutMs = timeoutMs,
            retries = 0,
            allowPortMismatch = false
        ) != null
    }

    private class LookupResult(
        /** Endpoint -> vote count (how many responders returned it). */
        val values: Map<InetSocketAddress, Int>,
        /** Responders that issued a write token, closest first. */
        val tokenHolders: List<Pair<DhtNodeEntry, ByteArray>>,
        /** Every node that answered, closest first. */
        val responders: List<DhtNodeEntry>
    )

    /**
     * Iterative Kademlia lookup toward [target].
     *
     * Each round queries the [ALPHA] closest not-yet-queried known nodes in
     * parallel; answers contribute peer values, write tokens, and closer node
     * candidates. The walk stops when the closest-[K] known set is unchanged
     * between rounds and fully queried (stabilized), when enough values are
     * in hand, or after [MAX_LOOKUP_ROUNDS] rounds. Seed nodes (bootstrap
     * routers, whose ids are unknown placeholders) are all queried in the
     * first round regardless of distance.
     */
    private suspend fun iterativeLookup(
        target: ByteArray,
        method: String,
        seedNodes: List<DhtNodeEntry>,
        seedRetries: Int,
        timeoutMs: Long,
        /** Peer lookups may return early once values are in hand;
         *  announce lookups must NOT (they need closest token holders). */
        earlyValueReturn: Boolean = true
    ): LookupResult {
        val known = LinkedHashMap<String, DhtNodeEntry>()
        closestNodes(target, ROUTING_TABLE_MAX).forEach { known[it.key] = it }
        seedNodes.forEach { if (!known.containsKey(it.key)) known[it.key] = it }
        if (known.isEmpty()) {
            // Cold start with an empty routing table: fall back to the public
            // bootstrap routers so a lookup can still join the DHT on demand.
            resolveBootstrapRouters().forEach { known[it.key] = it }
            if (known.isEmpty()) return LookupResult(emptyMap(), emptyList(), emptyList())
        }

        val queried = HashSet<String>()
        val responders = LinkedHashMap<String, DhtNodeEntry>()
        val tokensByNode = HashMap<String, ByteArray>()
        val values = LinkedHashMap<InetSocketAddress, Int>()
        val seedKeys = seedNodes.map { it.key }.toSet()
        var previousClosestKeys: List<String>? = null

        var round = 0
        while (round < MAX_LOOKUP_ROUNDS && enabled) {
            round++
            val batch: List<DhtNodeEntry> = if (round == 1 && seedKeys.isNotEmpty()) {
                known.values.filter { it.key in seedKeys && it.key !in queried }
            } else {
                closestUnqueried(known.values, queried, target, ALPHA)
            }
            if (batch.isEmpty()) break
            batch.forEach { queried.add(it.key) }

            val outcomes = coroutineScope {
                batch.map { node ->
                    async(Dispatchers.IO) {
                        val args = if (method == "get_peers") {
                            mapOf(
                                "id" to BencodeCodec.bytes(localDhtId),
                                "info_hash" to BencodeCodec.bytes(target)
                            )
                        } else {
                            mapOf(
                                "id" to BencodeCodec.bytes(localDhtId),
                                "target" to BencodeCodec.bytes(target)
                            )
                        }
                        val r = sendQuery(
                            ip = node.ip,
                            port = node.port,
                            method = method,
                            args = args,
                            timeoutMs = timeoutMs,
                            retries = if (node.key in seedKeys) seedRetries else 0,
                            allowPortMismatch = node.key in seedKeys
                        )
                        node to r
                    }
                }.awaitAll()
            }

            for ((node, r) in outcomes) {
                if (r == null) {
                    noteNodeFailure(node)
                    continue
                }
                nodeFailures.remove(node.key)
                // Prefer the id the node itself reported over any placeholder.
                val reportedId = (r.entries["id"] as? BencodeValue.BBytes)?.bytes
                if (node.key !in seedKeys && !isPlaceholderId(node.nodeId) &&
                    reportedId != null && reportedId.size == 20 &&
                    !reportedId.contentEquals(node.nodeId)
                ) {
                    // r.id mismatch from a known node: spoof/misdirected,
                    // ignore the whole response.
                    continue
                }
                val responder = if (reportedId != null && reportedId.size == 20) {
                    DhtNodeEntry(reportedId, node.ip, node.port)
                } else {
                    node
                }
                if (!isPlaceholderId(responder.nodeId)) {
                    responders[responder.key] = responder
                    known[responder.key] = responder
                }
                val token = (r.entries["token"] as? BencodeValue.BBytes)?.bytes
                if (token != null && token.isNotEmpty()) {
                    tokensByNode[node.key] = token
                }
                // Values: public-IP only (private/CGNAT values are
                // unreachable poison), capped per response.
                // Vote counting (v1.1.9): one vote per responder per
                // endpoint; the freshest announce is returned by the
                // most nodes, stale ephemeral ports by few.
                extractCompactValues(r).take(MAX_VALUES_PER_RESPONSE)
                    .filter { isPublicIpv4(it.address?.hostAddress ?: "") }
                    .distinct()
                    .forEach { endpoint ->
                        values[endpoint] = (values[endpoint] ?: 0) + 1
                    }
                val nodesBytes = (r.entries["nodes"] as? BencodeValue.BBytes)?.bytes
                if (nodesBytes != null) {
                    for (candidate in decodeCompactNodes(nodesBytes).take(MAX_NODES_PER_RESPONSE)) {
                        noteReferral(candidate)
                        if (isPlaceholderId(candidate.nodeId)) continue
                        if (candidate.nodeId.contentEquals(localDhtId)) continue
                        if (!isPublicIpv4(candidate.ip)) continue
                        if (!known.containsKey(candidate.key)) known[candidate.key] = candidate
                    }
                }
            }

            if (earlyValueReturn && values.isNotEmpty() && round >= 2) break
            if (values.size >= MAX_VALUES_PER_LOOKUP) break

            // Stabilization: the closest-K set did not change this round and
            // every member of it has been queried — walking further cannot
            // get closer to the target.
            val closestKeys = sortByXorDistance(
                known.values.filter { !isPlaceholderId(it.nodeId) },
                target
            ).take(K).map { it.key }
            if (closestKeys.isNotEmpty() &&
                closestKeys == previousClosestKeys &&
                closestKeys.all { it in queried }
            ) {
                break
            }
            previousClosestKeys = closestKeys
        }

        val sortedResponders = sortByXorDistance(responders.values.toList(), target)
        val tokenHolders = sortedResponders.mapNotNull { node ->
            tokensByNode[node.key]?.let { token -> node to token }
        }
        return LookupResult(values, tokenHolders, sortedResponders)
    }

    /**
     * Announces [infoHash] to the [K] nodes closest to it: iterative
     * `get_peers` toward the infohash first (collecting per-node write
     * tokens), then `announce_peer` to the closest token holders, awaiting
     * each response. Returns the number of real acknowledgements.
     */
    private suspend fun announceInfoHash(infoHash: ByteArray, listenPort: Int): Int {
        if (!enabled) return 0
        var lookup = iterativeLookup(
            target = infoHash,
            method = "get_peers",
            seedNodes = emptyList(),
            seedRetries = 0,
            timeoutMs = LOOKUP_QUERY_TIMEOUT_MS,
            earlyValueReturn = false
        )
        var targets = lookup.tokenHolders.take(K)
        if (targets.isEmpty()) {
            // Retry once with fresh tokens (cold table / token rotation).
            lookup = iterativeLookup(
                target = infoHash, method = "get_peers", seedNodes = emptyList(),
                seedRetries = 0, timeoutMs = LOOKUP_QUERY_TIMEOUT_MS,
                earlyValueReturn = false
            )
            targets = lookup.tokenHolders.take(K)
        }
        if (targets.isEmpty()) return 0
        val acks = coroutineScope {
            targets.map { (node, token) ->
                async(Dispatchers.IO) {
                    sendQuery(
                        ip = node.ip,
                        port = node.port,
                        method = "announce_peer",
                        args = mapOf(
                            "id" to BencodeCodec.bytes(localDhtId),
                            // implied_port=1 (correct, keep): peers use our
                            // NAT-mapped source port. The port field carries
                            // the REFLEXIVE port (v1.1.9, passed in as
                            // listenPort by the transport) so nodes that
                            // ignore implied_port still store a reachable
                            // endpoint instead of the LAN listen port.
                            "implied_port" to BencodeValue.BInt(1L),
                            "info_hash" to BencodeCodec.bytes(infoHash),
                            "port" to BencodeValue.BInt(listenPort.toLong()),
                            "token" to BencodeCodec.bytes(token)
                        ),
                        timeoutMs = LOOKUP_QUERY_TIMEOUT_MS,
                        retries = 1,
                        allowPortMismatch = false
                    ) != null
                }
            }.awaitAll()
        }
        return acks.count { it }
    }

    /**
     * Resolves the public bootstrap routers. Each host gets its own
     * 2s budget (a hung resolver for one host must not stall the
     * rest), all A records are considered, and only public IPv4
     * addresses become seeds — a poisoned/hijacked answer pointing at
     * a LAN address is never queried. The last good seed set is
     * cached and reused when DNS fails outright.
     */
    private suspend fun resolveBootstrapRouters(): List<DhtNodeEntry> {
        if (!enabled) return emptyList()
        val failedHosts = mutableListOf<String>()
        val fresh = coroutineScope {
            PUBLIC_DHT_ROUTERS.map { (host, port) ->
                async(Dispatchers.IO) {
                    // getAllByName blocks in native DNS and cannot be
                    // interrupted; the timeout abandons the wait so the
                    // bootstrap proceeds with whatever else resolved.
                    val addresses = withTimeoutOrNull(DNS_TIMEOUT_MS) {
                        withContext(Dispatchers.IO) {
                            runCatching { InetAddress.getAllByName(host).toList() }
                                .getOrDefault(emptyList())
                        }
                    }
                    if (addresses.isNullOrEmpty()) {
                        synchronized(failedHosts) { failedHosts.add(host) }
                        emptyList()
                    } else {
                        addresses
                            .filterIsInstance<Inet4Address>()
                            .mapNotNull { it.hostAddress }
                            .filter { isPublicIpv4(it) }
                            .distinct()
                            // Placeholder id (all zero): distance is
                            // meaningless until the router answers.
                            .map { DhtNodeEntry(ByteArray(20), it, port, lastSeenMs = 0L) }
                    }
                }
            }.awaitAll().flatten()
        }.distinctBy { it.key }
        if (fresh.isNotEmpty()) {
            cachedSeeds = fresh
            seedsResolved.set(fresh.size)
            if (failedHosts.isNotEmpty()) {
                lastError = "dns-partial:${failedHosts.joinToString(",")}"
            }
            syncDiagnostics()
            return fresh
        }
        lastError = "dns-failed:${failedHosts.joinToString(",")}"
        val cached = cachedSeeds
        seedsResolved.set(cached.size)
        syncDiagnostics()
        if (cached.isNotEmpty()) {
            Log.w(TAG, "DHT DNS failed for all routers; reusing ${cached.size} cached seeds")
        }
        return cached
    }

    /** Pings the stalest routing entries and evicts the ones that stay silent. */
    private suspend fun evictDeadRoutingNodes() {
        val now = System.currentTimeMillis()
        val stale = routingTable.values
            .filter { now - it.lastSeenMs > STALE_NODE_MS }
            .sortedBy { it.lastSeenMs }
            .take(MAX_STALE_PINGS_PER_BOOTSTRAP)
        if (stale.isEmpty()) return
        coroutineScope {
            stale.map { node ->
                async(Dispatchers.IO) {
                    if (!sendPing(node.ip, node.port, timeoutMs = LOOKUP_QUERY_TIMEOUT_MS)) {
                        // Evict only if nobody refreshed the entry meanwhile.
                        val current = routingTable[node.key]
                        if (current != null && current.lastSeenMs == node.lastSeenMs) {
                            routingTable.remove(node.key)
                            nodeFailures.remove(node.key)
                        }
                    }
                }
            }.awaitAll()
        }
        _status.update { it.copy(routingNodesCount = routingTable.size) }
    }

    private fun noteNodeFailure(node: DhtNodeEntry) {
        if (!routingTable.containsKey(node.key)) return
        val failures = nodeFailures.merge(node.key, 1) { a, b -> a + b } ?: 1
        if (failures >= MAX_NODE_FAILURES) {
            routingTable.remove(node.key)
            nodeFailures.remove(node.key)
            _status.update { it.copy(routingNodesCount = routingTable.size) }
        }
    }

    /**
     * Sends one KRPC query and awaits its `r` dict (null on timeout, error
     * response, or send failure). Transaction ids are 4 random bytes, unique
     * among outstanding queries. [retries] re-sends with a fresh id after a
     * timeout — used for bootstrap-router queries, where one dropped datagram
     * should not abort joining the DHT.
     */
    private suspend fun sendQuery(
        ip: String,
        port: Int,
        method: String,
        args: Map<String, BencodeValue>,
        timeoutMs: Long,
        retries: Int,
        allowPortMismatch: Boolean
    ): BencodeValue.BDict? {
        if (!enabled) return null
        var attempt = 0
        var sendFailureRetried = false
        while (true) {
            val tx = nextTxId()
            val txHex = tx.toHexString()
            val deferred = CompletableDeferred<BencodeValue.BDict?>()
            val pending = PendingQuery(ip, port, allowPortMismatch, deferred)
            if (pendingQueries.putIfAbsent(txHex, pending) != null) {
                if (++attempt > retries + 4) return null
                continue
            }
            val req = BencodeCodec.dictOf(
                "t" to BencodeCodec.bytes(tx),
                "y" to BencodeCodec.str("q"),
                "q" to BencodeCodec.str(method),
                "a" to BencodeValue.BDict(args),
                // BEP-42 read-only: mobile leaf node, do not add us to
                // routing tables we cannot serve reliably.
                "ro" to BencodeValue.BInt(1L)
            )
            try {
                if (!sendRawUdp(ip, port, BencodeCodec.encode(req))) {
                    pendingQueries.remove(txHex)
                    // One immediate retry on send failure (transient
                    // socket/network churn), independent of the
                    // timeout-retry budget.
                    if (!sendFailureRetried && enabled) {
                        sendFailureRetried = true
                        delay(SEND_FAILURE_RETRY_DELAY_MS)
                        continue
                    }
                    return null
                }
                attempt++
                queriesSent.incrementAndGet()
                syncDiagnostics()
                val result = withTimeoutOrNull(timeoutMs) { deferred.await() }
                pendingQueries.remove(txHex)
                if (result != null) return result
                // Error responses complete with null immediately; only a
                // timeout (deferred still incomplete when we gave up, or
                // completed null by an error) reaches here. Retry either way
                // while attempts remain — a fresh token/id may succeed.
                if (attempt > retries) return null
                if (!enabled) return null
            } catch (e: CancellationException) {
                pendingQueries.remove(txHex)
                throw e
            }
        }
    }

    private fun sendRawUdp(ip: String, port: Int, bytes: ByteArray): Boolean {
        if (!enabled) return false
        val sock = udpSocketProvider?.invoke()
        if (sock == null || sock.isClosed || port !in 1..65535) {
            sendFailures.incrementAndGet()
            lastError = "send:no-socket"
            syncDiagnostics()
            return false
        }
        return runCatching {
            val addr = InetAddress.getByName(ip)
            sock.send(DatagramPacket(bytes, bytes.size, addr, port))
            true
        }.getOrElse {
            sendFailures.incrementAndGet()
            lastError = "send:${it.message ?: it.javaClass.simpleName}"
            syncDiagnostics()
            Log.v(TAG, "DHT send skipped for $ip:$port (${it.message})")
            false
        }
    }

    /**
     * Admits a node to the routing table. Only publicly routable IPv4 nodes
     * are kept: compact-node lists are unauthenticated, and admitting private
     * addresses would let a poisoned response aim our queries at LAN hosts.
     * The table keeps the nodes closest to our own id; when full, a newcomer
     * only displaces the current farthest node if it is closer to us.
     */
    private fun noteReferral(entry: DhtNodeEntry) {
        if (entry.port !in 1..65535 || entry.nodeId.size != 20) return
        if (isPlaceholderId(entry.nodeId) || entry.nodeId.contentEquals(localDhtId)) return
        if (!isPublicIpv4(entry.ip)) return
        if (routingTable.containsKey(entry.key)) return
        if (referralCandidates.size >= ROUTING_TABLE_MAX * 2) referralCandidates.clear()
        // No lastSeen refresh: referral time is not verification time.
        referralCandidates.putIfAbsent(entry.key, entry.copy(lastSeenMs = 0L))
    }

    /** Verified-only admission (direct response/query from the node). */
    private fun addRoutingNode(entry: DhtNodeEntry) {
        if (entry.port !in 1..65535) return
        if (entry.nodeId.size != 20 || isPlaceholderId(entry.nodeId)) return
        if (entry.nodeId.contentEquals(localDhtId)) return
        if (!isPublicIpv4(entry.ip)) return
        val refreshed = entry.copy(lastSeenMs = System.currentTimeMillis())
        referralCandidates.remove(entry.key)
        // Diversity cap: at most 16 nodes sharing the first XOR byte
        // prefix vs our id, so one prefix cluster cannot crowd out the
        // spread needed for lookups toward arbitrary targets.
        if (!routingTable.containsKey(entry.key)) {
            val prefix = (entry.nodeId[0].toInt() xor localDhtId[0].toInt()) and 0xFF
            val samePrefix = routingTable.values.count {
                ((it.nodeId[0].toInt() xor localDhtId[0].toInt()) and 0xFF) == prefix
            }
            if (samePrefix >= MAX_PER_XOR_PREFIX && routingTable.size >= ROUTING_TABLE_MAX / 2) return
        }
        if (!routingTable.containsKey(entry.key) && routingTable.size >= ROUTING_TABLE_MAX) {
            val farthest = routingTable.values.maxWithOrNull { a, b ->
                compareXorDistance(a.nodeId, b.nodeId, localDhtId)
            } ?: return
            if (compareXorDistance(entry.nodeId, farthest.nodeId, localDhtId) >= 0) return
            routingTable.remove(farthest.key)
            nodeFailures.remove(farthest.key)
        }
        routingTable[entry.key] = refreshed
        nodeFailures.remove(entry.key)
        _status.update { it.copy(routingNodesCount = routingTable.size) }
    }

    private fun closestNodes(target: ByteArray, count: Int): List<DhtNodeEntry> =
        sortByXorDistance(routingTable.values.toList(), target).take(count)

    private fun nextTxId(): ByteArray = ByteArray(4).also { random.nextBytes(it) }

    companion object {
        private const val TAG = "MainlineDhtClient"

        /** Kademlia bucket/closest-set size (BEP-5 K). */
        const val K: Int = 8

        /** Parallel queries per lookup round (Kademlia alpha). */
        const val ALPHA: Int = 3

        const val MAX_LOOKUP_ROUNDS: Int = 10
        const val ROUTING_TABLE_MAX: Int = 128

        private const val MAX_VALUES_PER_LOOKUP: Int = 32
        private const val MAX_NODES_PER_RESPONSE: Int = 16
        private const val MAX_VALUES_PER_RESPONSE: Int = 16
        private const val MAX_PER_XOR_PREFIX: Int = 16
        private const val MAX_NODE_FAILURES: Int = 3
        private const val STALE_NODE_MS: Long = 15 * 60_000L
        private const val MAX_STALE_PINGS_PER_BOOTSTRAP: Int = 8
        private const val BOOTSTRAP_QUERY_TIMEOUT_MS: Long = 1_600L
        private const val LOOKUP_QUERY_TIMEOUT_MS: Long = 900L
        private const val RESPONDER_WINDOW_MS: Long = 10_000L
        private const val RESPONDER_MAX_QUERIES_PER_WINDOW: Int = 60
        private const val DNS_TIMEOUT_MS: Long = 2_000L
        private const val ANNOUNCE_OVERALL_TIMEOUT_MS: Long = 45_000L
        private const val BOOTSTRAP_WATCHDOG_MS: Long = 60_000L
        private const val SEND_FAILURE_RETRY_DELAY_MS: Long = 50L

        val PUBLIC_DHT_ROUTERS = listOf(
            "router.bittorrent.com" to 6881,
            "router.utorrent.com" to 6881,
            "dht.transmissionbt.com" to 6881,
            "dht.libtorrent.org" to 25401,
            "dht.aelitis.com" to 6881
        )

        val GLOBAL_MESH_INFO_HASH: ByteArray by lazy {
            sha1("aethermesh-global-mesh-v1".toByteArray(Charsets.UTF_8))
        }

        fun derivePeerInfoHash(nodeId: String): ByteArray {
            return sha1("aethermesh-node-v1:${nodeId.trim().lowercase()}".toByteArray(Charsets.UTF_8))
        }

        fun deriveDhtSelfId(nodeId: String): ByteArray {
            return sha1("aethermesh-dht-id:$nodeId".toByteArray(Charsets.UTF_8))
        }

        fun sha1(input: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-1").digest(input)

        /**
         * Compares the XOR distances of [a] and [b] to [target]: negative when
         * [a] is closer, positive when [b] is closer, zero when equidistant.
         * Byte-wise unsigned comparison of the XORs, most significant first.
         */
        fun compareXorDistance(a: ByteArray, b: ByteArray, target: ByteArray): Int {
            val len = minOf(a.size, b.size, target.size)
            for (i in 0 until len) {
                val da = (a[i].toInt() xor target[i].toInt()) and 0xFF
                val db = (b[i].toInt() xor target[i].toInt()) and 0xFF
                if (da != db) return da.compareTo(db)
            }
            return 0
        }

        /** Nodes ordered closest-first by XOR distance to [target]. */
        fun sortByXorDistance(nodes: List<DhtNodeEntry>, target: ByteArray): List<DhtNodeEntry> =
            nodes.sortedWith { a, b -> compareXorDistance(a.nodeId, b.nodeId, target) }

        /** The [count] closest nodes to [target] whose key is not in [queriedKeys]. */
        fun closestUnqueried(
            nodes: Collection<DhtNodeEntry>,
            queriedKeys: Set<String>,
            target: ByteArray,
            count: Int
        ): List<DhtNodeEntry> =
            sortByXorDistance(nodes.filter { it.key !in queriedKeys }, target).take(count)

        fun isPlaceholderId(nodeId: ByteArray): Boolean = nodeId.all { it == 0.toByte() }

        /**
         * True for globally routable IPv4 addresses. Rejects private, loopback,
         * link-local, CGNAT (100.64/10 — inbound-unreachable by construction),
         * multicast, and reserved ranges.
         */
        fun isPublicIpv4(ip: String): Boolean {
            val parts = ip.split(".")
            if (parts.size != 4) return false
            val octets = IntArray(4)
            for (i in 0 until 4) {
                // Reject leading-zero forms ("010.0.0.1") some parsers read as octal.
                if (parts[i].length > 1 && parts[i].startsWith("0")) return false
                octets[i] = parts[i].toIntOrNull() ?: return false
                if (octets[i] !in 0..255) return false
            }
            val a = octets[0]
            val b = octets[1]
            return when {
                a == 0 || a == 10 || a == 127 -> false
                a == 100 && b in 64..127 -> false
                a == 169 && b == 254 -> false
                a == 172 && b in 16..31 -> false
                a == 192 && b == 0 -> false
                a == 192 && b == 168 -> false
                a == 198 && (b == 18 || b == 19) -> false
                a >= 224 -> false
                else -> true
            }
        }

        fun decodeCompactNodes(raw: ByteArray): List<DhtNodeEntry> {
            val out = ArrayList<DhtNodeEntry>(minOf(raw.size / 26, 64))
            var i = 0
            while (i + 26 <= raw.size && out.size < 64) {
                val id = raw.copyOfRange(i, i + 20)
                val ipBytes = raw.copyOfRange(i + 20, i + 24)
                val port = ((raw[i + 24].toInt() and 0xFF) shl 8) or (raw[i + 25].toInt() and 0xFF)
                val ip = runCatching { InetAddress.getByAddress(ipBytes).hostAddress }.getOrNull()
                if (!ip.isNullOrBlank() && port in 1..65535 && !ip.startsWith("0.")) {
                    out.add(DhtNodeEntry(id, ip, port))
                }
                i += 26
            }
            return out
        }

        fun encodeCompactNodes(nodes: List<DhtNodeEntry>): ByteArray {
            val out = ByteArrayOutputStream(nodes.size * 26)
            for (n in nodes) {
                val ipBytes = runCatching { InetAddress.getByName(n.ip).address }.getOrNull() ?: continue
                if (ipBytes.size != 4) continue
                out.write(n.nodeId.copyOf(20))
                out.write(ipBytes)
                out.write((n.port shr 8) and 0xFF)
                out.write(n.port and 0xFF)
            }
            return out.toByteArray()
        }

        /** Compact peer value: 4-byte IPv4 + 2-byte big-endian port (BEP-5 `values`). */
        fun encodeCompactPeer(endpoint: InetSocketAddress): ByteArray {
            val ipBytes = endpoint.address?.address ?: ByteArray(4)
            val out = ByteArray(6)
            if (ipBytes.size == 4) System.arraycopy(ipBytes, 0, out, 0, 4)
            out[4] = ((endpoint.port shr 8) and 0xFF).toByte()
            out[5] = (endpoint.port and 0xFF).toByte()
            return out
        }

        fun decodeCompactPeer(raw: ByteArray): InetSocketAddress? {
            if (raw.size != 6) return null
            val port = ((raw[4].toInt() and 0xFF) shl 8) or (raw[5].toInt() and 0xFF)
            if (port !in 1..65535) return null
            val addr = runCatching { InetAddress.getByAddress(raw.copyOfRange(0, 4)) }.getOrNull()
                ?: return null
            if (addr.isAnyLocalAddress) return null
            return InetSocketAddress(addr, port)
        }

        fun extractCompactValues(rDict: BencodeValue.BDict): List<InetSocketAddress> {
            val list = (rDict.entries["values"] as? BencodeValue.BList)?.items ?: return emptyList()
            return list.take(64).mapNotNull { item ->
                (item as? BencodeValue.BBytes)?.bytes?.let { decodeCompactPeer(it) }
            }
        }
    }
}
